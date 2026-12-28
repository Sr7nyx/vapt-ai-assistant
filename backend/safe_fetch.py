"""Sending one harmless request to a host the tester named, and nowhere else.

A server that fetches addresses its users type is a way into whatever that server
can reach. So this does not use a general HTTP client. It decides where to connect
before connecting:

  * the name is resolved once, every address it gives must be public, and the
    connection goes to the address that was checked. A second lookup could be
    answered differently, which is how such checks are usually got around;
  * redirects are reported, never followed;
  * only methods that read are possible, the caller cannot add credentials, and the
    body is never anything but empty;
  * size and total time are capped, whatever the other side does.

The reply comes back as the server sent it, header order and repeats included,
because that is what the checks read.
"""
import http.client
import ipaddress
import os
import re
import socket
import ssl
import threading
import time
import zlib
from urllib.parse import quote, urlsplit

METHODS = ("GET", "HEAD", "OPTIONS", "TRACE")
# Says who is calling, so that a client's own monitoring can recognise the check.
USER_AGENT = "vapt.console-retest/1.0 (authorised retest of a reported finding)"
ALLOWED_HEADERS = {"host", "accept", "accept-language", "origin", "x-check"}
WEB_PORTS = {80, 443, 591, 3000, 3001, 4443, 5000, 5001, 7443, 8000, 8001, 8008, 8080, 8081, 8088, 8090, 8443,
             8888, 9000, 9090, 9443, 10443}
CONNECT_S, TOTAL_S = 8, 20
MAX_BODY = 600_000

_HOSTNAME = re.compile(r"^(?=.{1,253}$)[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)*$")


class Refused(Exception):
    """This request will not be sent, and why."""


class Unreachable(Exception):
    """It was allowed, and nothing answered."""


def split_url(url):
    """(scheme, host, port, target) or Refused."""
    try:
        u = urlsplit(str(url or "").strip())
        port = u.port
    except ValueError:
        raise Refused("The address is not valid.")
    if u.scheme not in ("http", "https") or not u.hostname:
        raise Refused("The address must start with http:// or https://.")
    if u.username or u.password:
        raise Refused("The address carries a username or password, and those are not sent from the server.")
    host = u.hostname.rstrip(".").lower()
    try:
        ipaddress.ip_address(host)
    except ValueError:
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            raise Refused("The host name is not valid.")
        if not _HOSTNAME.match(host):
            raise Refused("The host name is not valid.")
    port = port or (443 if u.scheme == "https" else 80)
    if port not in WEB_PORTS:
        raise Refused(f"Port {port} is not one that websites normally use, so the server does not connect to it.")
    # Non-ASCII is encoded; what is already encoded stays exactly as captured.
    target = quote((u.path or "/") + (f"?{u.query}" if u.query else ""), safe="%/:=&?~#+!$,;'@()*[]{}|\\^`<>\"")
    if not re.fullmatch(r"/[\x21-\x7e]*", target) or len(target) > 6000:
        raise Refused("The address holds characters that cannot be sent.")
    return u.scheme, host, port, target


def is_public(address):
    ip = ipaddress.ip_address(address)
    # An IPv6 address can carry an IPv4 one inside it; what matters is where it ends.
    inner = getattr(ip, "ipv4_mapped", None) or getattr(ip, "sixtofour", None)
    if ip.version == 6 and ip in ipaddress.ip_network("64:ff9b::/96"):
        inner = ipaddress.ip_address(int(ip) & 0xFFFFFFFF)
    if ip.version == 6 and ip in ipaddress.ip_network("2001::/32"):
        return False
    if inner is not None:
        return is_public(str(inner))
    return ip.is_global and not (ip.is_multicast or ip.is_reserved or ip.is_unspecified or ip.is_loopback
                                 or ip.is_link_local or ip.is_private)


def resolve(host, port):
    """The checked addresses for a host. All of them must be public: a name that
    gives one public and one internal address is not a mistake to work around."""
    own = {h.strip().lower() for h in (os.environ.get("RENDER_EXTERNAL_HOSTNAME", ""),
                                       os.environ.get("VAPT_SELF_HOST", "")) if h.strip()}
    if host in own:
        raise Refused("That is this server itself.")
    try:
        found = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError):
        raise Unreachable(f"{host} could not be found. It may exist only inside the client's network.")
    addresses = list(dict.fromkeys(i[4][0].split("%")[0] for i in found))
    if not addresses or not all(is_public(a) for a in addresses):
        raise Refused(f"{host} points to an internal address. The server only contacts public ones.")
    # IPv4 first: many hosts, this one included, have no working IPv6 route.
    return sorted(addresses, key=lambda a: ":" in a)


def _connect(address, port, deadline):
    return socket.create_connection((address, port), timeout=max(0.5, min(CONNECT_S, deadline - time.monotonic())))


def _tls(sock, host, verify):
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        # Old test servers are exactly what gets retested. Nothing secret is sent.
        ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
        try:
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        except ssl.SSLError:
            pass
    return ctx.wrap_socket(sock, server_hostname=host)


def _open(host, port, scheme, deadline):
    """A connected socket and a note about the certificate."""
    last = None
    for address in resolve(host, port)[:3]:
        try:
            sock = _connect(address, port, deadline)
            if scheme == "http":
                return sock, ""
            try:
                return _tls(sock, host, True), ""
            except ssl.SSLError as exc:
                sock.close()
                why = getattr(exc, "verify_message", "") or "an old or unusual TLS setup"
                return _tls(_connect(address, port, deadline), host, False), f"The certificate was not accepted ({why})."
        except (OSError, ssl.SSLError) as exc:
            last = exc
    if isinstance(last, TimeoutError):
        raise Unreachable(f"{host} did not answer in time. It may only allow its own network or certain addresses.")
    raise Unreachable(f"{host} refused the connection. It may only allow its own network or certain addresses.")


class _Whole:
    """The reply's stream, noting whether the headers ended or were cut off. The
    standard parser takes an early end as the end of the headers, and a header lost
    that way would read as one the site does not send."""

    def __init__(self, fp):
        self._fp, self.cut = fp, False

    def readline(self, *a):
        line = self._fp.readline(*a)
        self.cut = self.cut or not line.endswith(b"\n")
        return line

    def __getattr__(self, name):
        return getattr(self._fp, name)


def _read(resp, sock, deadline):
    """The body up to the cap, and whether it was cut."""
    chunks, size = [], 0
    while size < MAX_BODY:
        left = deadline - time.monotonic()
        if left <= 0:
            return b"".join(chunks), True
        sock.settimeout(left)
        try:
            chunk = resp.read1(min(65536, MAX_BODY - size))
        except TimeoutError:
            return b"".join(chunks), True
        if not chunk:
            return b"".join(chunks), False
        chunks.append(chunk)
        size += len(chunk)
    return b"".join(chunks), True


def _decode(body, encoding):
    encoding = encoding.strip().lower()
    if encoding in ("", "identity"):
        return body
    if encoding in ("gzip", "x-gzip", "deflate"):
        for bits in ((47,) if "gzip" in encoding else (15, -15)):
            try:
                # Capped: a small reply can unpack into gigabytes.
                return zlib.decompressobj(bits).decompress(body, MAX_BODY)
            except zlib.error:
                continue
    raise Unreachable("The reply came back compressed in a way that cannot be read here.")


def send(method, url, headers=()):
    """Send it. Returns {status, reason, headers, body, cut, tls_note, request, ms}."""
    if method not in METHODS:
        raise Refused(f"{method} can change data, so the server does not send it.")
    scheme, host, port, target = split_url(url)
    default = (scheme, port) in (("http", 80), ("https", 443))
    authority = (f"[{host}]" if ":" in host else host) + ("" if default else f":{port}")
    sending = [("Host", authority), ("User-Agent", USER_AGENT)]
    for name, value in headers:
        if name.lower() not in ALLOWED_HEADERS:
            raise Refused(f"The {name} header is not sent from the server.")
        if re.search(r"[\x00-\x1f\x7f]|[^\x00-\xff]", value):
            raise Refused(f"The {name} header holds characters that cannot be sent.")
        if name.lower() != "host":
            sending.append((name, value))
    sending += [("Accept-Encoding", "identity"), ("Connection", "close")]

    started = time.monotonic()
    deadline = started + TOTAL_S
    sock, note = _open(host, port, scheme, deadline)
    # A server that sends one byte at a time never trips a read timeout. This ends the
    # exchange at the deadline whatever is going on.
    def cut_off():
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
    timer = threading.Timer(max(0.1, deadline + 0.5 - time.monotonic()), cut_off)
    timer.daemon = True
    timer.start()
    try:
        sock.settimeout(max(0.5, deadline - time.monotonic()))
        head = "\r\n".join([f"{method} {target} HTTP/1.1"] + [f"{k}: {v}" for k, v in sending]) + "\r\n\r\n"
        sock.sendall(head.encode("latin-1"))
        resp = http.client.HTTPResponse(sock, method=method)
        resp.fp = whole = _Whole(resp.fp)
        resp.begin()
        if whole.cut:
            raise Unreachable(f"{host} stopped in the middle of its answer.")
        raw, cut = _read(resp, sock, deadline)
        got = [(k, re.sub(r"\s*[\r\n]+\s*", " ", v)) for k, v in resp.getheaders()]
        body = _decode(raw, resp.getheader("Content-Encoding") or "")
    except Unreachable:
        raise
    except TimeoutError:
        raise Unreachable(f"{host} accepted the connection and then did not answer in time.")
    except (OSError, http.client.HTTPException) as exc:
        raise Unreachable(f"{host} closed the connection without a usable answer ({type(exc).__name__}).")
    finally:
        timer.cancel()
        sock.close()
    charset = re.search(r"charset=[\"']?([\w-]+)", resp.getheader("Content-Type") or "", re.I)
    try:
        text = body.decode(charset.group(1) if charset else "utf-8", "replace")
    except LookupError:
        text = body.decode("utf-8", "replace")
    return {"status": resp.status, "reason": resp.reason or "", "headers": got, "body": text.replace("\x00", ""),
            "cut": cut, "tls_note": note, "request": head.replace("\r\n", "\n").rstrip() + "\n",
            "ms": int((time.monotonic() - started) * 1000)}
