"""Retest now: what may be sent, where, and how each reply is read.

A real local HTTP server plays the client's site. The address guard is tested on its
own, and swapped out only where the tests need to reach that local server.
"""
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import retest_now as rn
import safe_fetch as sf

HOST = "shop.example.test"


# --- the guard ------------------------------------------------------------------
@pytest.mark.parametrize("address,ok", [
    ("8.8.8.8", True), ("2606:4700::1111", True), ("127.0.0.1", False), ("10.1.2.3", False), ("192.168.0.1", False),
    ("172.16.0.1", False), ("169.254.169.254", False), ("100.64.0.1", False), ("0.0.0.0", False), ("224.0.0.1", False),
    ("::1", False), ("fd00::1", False), ("fe80::1", False), ("::ffff:127.0.0.1", False), ("::ffff:169.254.169.254", False),
    ("64:ff9b::a9fe:a9fe", False), ("2002:7f00:1::", False), ("2001:0:4136:e378:8000:63bf:3fff:fdd2", False)])
def test_only_public_addresses(address, ok):
    assert sf.is_public(address) is ok


def test_one_internal_address_among_public_ones_refuses_the_host(monkeypatch):
    monkeypatch.setattr(sf.socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("8.8.8.8", 80)), (2, 1, 6, "", ("10.0.0.5", 80))])
    with pytest.raises(sf.Refused, match="internal"):
        sf.resolve(HOST, 80)


def test_the_name_is_looked_up_once_and_the_checked_address_is_used(monkeypatch):
    looked, went = [], []
    monkeypatch.setattr(sf.socket, "getaddrinfo", lambda h, *a, **k: looked.append(h) or [(2, 1, 6, "", ("8.8.8.8", 80))])

    def connect(addr, timeout=0):
        went.append(addr)
        raise ConnectionRefusedError()
    monkeypatch.setattr(sf.socket, "create_connection", connect)
    with pytest.raises(sf.Unreachable):
        sf.send("GET", f"http://{HOST}/")
    assert looked == [HOST] and went == [("8.8.8.8", 80)]


@pytest.mark.parametrize("url", ["file:///etc/passwd", "ftp://a.test/", "http://a.test:22/", "http://a.test:6379/", "http://u:p@a.test/",
                                 "http://a b.test/", "http://", "http://a.test:99999/", "gopher://a.test/", "http://a_b..test/"])
def test_addresses_that_are_refused(url):
    with pytest.raises(sf.Refused):
        sf.split_url(url)


def test_nothing_can_be_smuggled_into_the_request():
    assert sf.split_url("http://a.test/x\r\nX-Evil: 1")[3] == "/xX-Evil:%201"      # urlsplit drops the breaks.
    for name, value in (("Origin", "a\r\nCookie: x"), ("Cookie", "sid=1"), ("Authorization", "Bearer x"), ("X-Forwarded-For", "1")):
        with pytest.raises(sf.Refused):
            sf.send("GET", "http://a.test/", [(name, value)])
    for method in ("POST", "PUT", "DELETE", "PATCH", "CONNECT", "GET / HTTP/1.1\r\nX: 1"):
        with pytest.raises(sf.Refused):
            sf.send(method, "http://a.test/")


def test_this_server_is_not_a_target(monkeypatch):
    monkeypatch.setenv("RENDER_EXTERNAL_HOSTNAME", "api.example.test")
    with pytest.raises(sf.Refused, match="itself"):
        sf.resolve("api.example.test", 443)


# --- scope ------------------------------------------------------------------------
@pytest.mark.parametrize("host,scope,ok", [
    ("acme.test", "acme.test", True), ("acme.test", "https://acme.test/app, other.test", True), ("ACME.test".lower(), "ACME.TEST", True),
    ("a.acme.test", "*.acme.test", True), ("a.acme.test", "acme.test", False), ("evilacme.test", "*.acme.test", False),
    ("acme.test.evil.example", "acme.test", False), ("admin.acme.test", "*.acme.test, not admin.acme.test", False),
    ("b.acme.test", "*.acme.test (excluding admin.acme.test)", True), ("x.test", "Out of scope: x.test", False), ("x.test", "", False),
    ("x.test", None, False), ("203.0.113.9", "203.0.113.9:8443", True)])
def test_scope(host, scope, ok):
    assert rn.in_scope(host, scope) is ok


# --- a client's site -----------------------------------------------------------------
class Site:
    def __init__(self):
        self.answers, self.seen = {}, []
        site = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _do(self):
                site.seen.append((self.command, self.path, dict(self.headers)))
                a = site.answers.get(self.path.split("?")[0], (404, {}, "none"))
                if isinstance(a, list):
                    a = a.pop(0) if len(a) > 1 else a[0]
                status, headers, body = a(self) if callable(a) else a
                data = body if isinstance(body, bytes) else body.encode()
                self.send_response_only(status)
                for k, v in headers.items():
                    for one in (v if isinstance(v, list) else [v]):
                        self.send_header(k, one)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)
            do_GET = do_HEAD = do_TRACE = do_POST = _do

            def log_message(self, *a):
                pass
        self.http = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.http.serve_forever, daemon=True).start()


HTML = {"Content-Type": "text/html"}
PAGE = "<html><body>" + "hello " * 20 + "</body></html>"


@pytest.fixture
def site(monkeypatch):
    s = Site()
    port = s.http.server_address[1]
    s.answers["/"] = (200, HTML, PAGE)
    monkeypatch.setattr(sf, "resolve", lambda host, p: ["127.0.0.1"])
    real = socket.create_connection
    monkeypatch.setattr(sf.socket, "create_connection", lambda addr, timeout=0: real((addr[0], port), timeout=timeout))
    yield s
    s.http.shutdown()
    s.http.server_close()


def finding(title, path="/", evidence="", **kw):
    return {"id": 1, "title": title, "status": "Confirmed", "affected_host": HOST, "affected_url": f"http://{HOST}{path}",
            "http_method": "GET", "parameter": "", "evidence": evidence, "additional_remarks": "", "instances": [], **kw}


def go(f, scope=HOST):
    outcome, said, results = rn.run(f, scope)
    return outcome, said, results


XFO, COOKIE = "Missing X-Frame-Options Header", "Cookie Without HttpOnly Flag Set"


@pytest.mark.parametrize("title,path,extra,vulnerable,fixed", [
    (XFO, "/", {}, (200, HTML, PAGE), (200, {**HTML, "X-Frame-Options": "DENY"}, PAGE)),
    (COOKIE, "/", {"parameter": "sid"}, (200, {**HTML, "Set-Cookie": "sid=1"}, PAGE),
     (200, {**HTML, "Set-Cookie": ["lang=en", "sid=1; HttpOnly"]}, PAGE)),
    ("CORS Misconfiguration", "/api", {}, lambda h: (200, {"Access-Control-Allow-Origin": h.headers["Origin"],
     "Access-Control-Allow-Credentials": "true"}, "{}"), (200, {"Content-Type": "application/json"}, "{}")),
    ("Open Redirect", "/go?to=/a", {"parameter": "to"}, lambda h: (302, {"Location": "https://redirect-check.example/"}, ""),
     (302, {"Location": "/home"}, "")),
    ("Directory Listing", "/files/", {}, (200, HTML, "<title>Index of /files</title><a href=\"x\">"), (403, HTML, "no")),
    ("Server Leaks Version Information via Server Header", "/", {}, (200, {**HTML, "Server": "nginx/1.18.0"}, PAGE), (200, {**HTML, "Server": "nginx"}, PAGE)),
    ("TRACE Method Enabled", "/", {}, lambda h: (200, {"Content-Type": "message/http"}, f"TRACE / HTTP/1.1\r\nHost: {HOST}\r\n") if h.command == "TRACE" else (200, HTML, PAGE),
     lambda h: (405, {}, "") if h.command == "TRACE" else (200, HTML, PAGE)),
])
def test_still_there_and_fixed(site, title, path, extra, vulnerable, fixed):
    f = finding(title, path, **extra)
    site.answers[path.split("?")[0]] = vulnerable
    assert go(f)[0] == "open", go(f)
    site.answers[path.split("?")[0]] = fixed
    assert go(f)[0] == "fixed", go(f)


@pytest.mark.parametrize("answer", [(401, HTML, "sign in"), (403, HTML, "no"), (302, {"Location": "/login"}, ""), (404, HTML, "gone"), (500, HTML, "x"),
                                    (429, HTML, "slow"), (200, HTML, "<title>Just a moment...</title>"),
                                    (200, {**HTML, "cf-mitigated": "challenge"}, PAGE)])
@pytest.mark.parametrize("title,path,extra", [(XFO, "/p", {}), (COOKIE, "/p", {"parameter": "sid"}), ("CORS Misconfiguration", "/p", {}),
                                              ("Content Security Policy (CSP) Header Not Set", "/p", {})])
def test_an_answer_from_anything_but_the_page_never_says_fixed(site, title, path, extra, answer):
    site.answers["/p"] = answer
    assert go(finding(title, path, **extra))[0] == "unknown"


def test_a_site_that_blocks_this_server_is_not_fixed(site):
    site.answers["/files/"] = site.answers["/"] = (403, HTML, "Forbidden")
    outcome, said, _ = go(finding("Directory Listing", "/files/"))
    assert outcome == "unknown" and "front page" in said


def test_a_cookie_that_was_not_set_this_time_is_not_fixed(site):
    site.answers["/"] = (200, {**HTML, "Set-Cookie": "__cf=1; HttpOnly"}, PAGE)
    ev = f"GET / HTTP/1.1\nHost: {HOST}\n\nHTTP/1.1 200 OK\nSet-Cookie: JSESSIONID=1; Path=/\n\nok"
    outcome, said, _ = go(finding(COOKIE, evidence=ev))
    assert outcome == "unknown" and "jsessionid" in said


def test_a_fix_on_only_some_servers(site):
    site.answers["/"] = [(200, {**HTML, "X-Frame-Options": "DENY"}, PAGE), (200, HTML, PAGE)]
    outcome, said, _ = go(finding(XFO))
    assert outcome == "open" and "every server" in said


def test_a_library_is_read_from_the_file_not_from_its_name(site):
    f = finding("Vulnerable JS Library", "/js/jquery-1.8.1.min.js")
    site.answers["/js/jquery-1.8.1.min.js"] = (200, {}, "/*! jQuery v1.8.1 */")
    assert go(f)[0] == "open"
    site.answers["/js/jquery-1.8.1.min.js"] = (200, {}, "/*! jQuery v3.7.1 */")
    assert go(f)[0] == "unknown" and "3.7.1" in go(f)[1]
    site.answers["/js/jquery-1.8.1.min.js"] = (404, {}, "")
    assert go(f)[0] == "unknown"


def test_captured_logins_are_never_sent(site):
    ev = ("GET /p HTTP/1.1\nHost: shop.example.test\nCookie: sid=SECRET\nAuthorization: Bearer SECRET\nX-Api-Key: SECRET\n"
          "X-Custom: SECRET\n\nHTTP/1.1 200 OK\nContent-Type: text/html\n\nx")
    site.answers["/p"] = (200, HTML, PAGE)
    f = finding(XFO, "/p", ev)
    assert "without the login" in rn.preview(f, HOST)["requests"][0]["note"]
    go(f)
    assert site.seen and "SECRET" not in str(site.seen)


@pytest.mark.parametrize("f,said", [
    (finding("Reflected XSS", "/?q=1", parameter="q"), "attack payload"), (finding("SQL Injection", "/?q=1", parameter="q"), "attack payload"),
    (finding("IDOR on orders", "/o/1"), "signed-in session"), (finding("Weak password policy"), "retest guide"),
    (finding(XFO, "/user/delete?id=3"), "changes something"), (finding(XFO, "/logout"), "changes something"),
    (finding(XFO, "/r?access_token=abc"), "login token"), (finding(XFO, http_method="POST"), "POST"),
    (finding(XFO, status="False Positive"), "false positive"),
])
def test_what_is_never_sent(site, f, said):
    p = rn.preview(f, HOST)
    assert not p["available"] and said in p["reason"], p
    assert go(f)[2] == [] and not site.seen


def test_out_of_scope_is_never_contacted(site):
    p = rn.preview(finding(XFO), "other.test")
    assert p["out_of_scope"] == [HOST] and go(finding(XFO), "other.test")[2] == [] and not site.seen


def test_a_redirect_is_reported_and_not_followed(site):
    site.answers["/p"] = (302, {"Location": "http://169.254.169.254/latest/meta-data/"}, "")
    assert go(finding(XFO, "/p"))[0] == "unknown"
    assert [s[1] for s in site.seen] == ["/p"]


def test_the_routes(site, monkeypatch):
    """Preview, scope, run, record once; another account sees nothing."""
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    import auth
    import main
    f = dict(finding(XFO), project_id=5)
    project, events, recorded, who = {"id": 5, "scope": "a.test, not b.test"}, [], [], {"id": "owner"}
    st = main.store
    monkeypatch.setattr(st, "get_finding", lambda u, i: dict(f) if u == "owner" and i == 1 else None)
    monkeypatch.setattr(st, "get_project", lambda u, i: dict(project) if u == "owner" and i == 5 else None)
    monkeypatch.setattr(st, "update_project", lambda u, i, **k: project.update(k))
    monkeypatch.setattr(st, "record_event", lambda *a, **k: events.append(k))
    monkeypatch.setattr(st, "set_retest_result", lambda *a, **k: recorded.append(a) or True)
    monkeypatch.setattr(main, "_sends", {})
    main.app.dependency_overrides[auth.get_current_user] = lambda: auth.User(id=who["id"], email="t@example.test")
    try:
        c = TestClient(main.app)
        assert c.get("/findings/1/retest-now").json()["out_of_scope"] == [HOST]
        assert c.post("/findings/1/retest-now").status_code == 403 and not site.seen
        assert c.post("/projects/5/scope", json={"host": HOST}).status_code == 400
        assert c.post("/projects/5/scope", json={"host": "b.test", "authorised": True}).status_code == 409
        assert c.post("/projects/5/scope", json={"host": "x\r\ny", "authorised": True}).status_code == 400
        assert c.post("/projects/5/scope", json={"host": HOST, "authorised": True}).json()["scope"] == f"{HOST}, a.test, not b.test"
        assert events[-1]["action"] == "scope_added"
        r = c.post("/findings/1/retest-now").json()
        assert r["outcome"] == "open" and r["records_as"] == "Open" and events[-1]["action"] == "retest_sent"
        who["id"] = "stranger"
        assert c.post("/findings/1/retest-now/record", json={"run": r["run"]}).status_code == 410
        assert c.post("/findings/1/retest-now").status_code == 404
        who["id"] = "owner"
        assert c.post("/findings/1/retest-now/record", json={"run": r["run"]}).json()["retest_status"] == "Open"
        assert "X-Frame-Options is absent" in recorded[0][5]
        assert c.post("/findings/1/retest-now/record", json={"run": r["run"]}).status_code == 410 and len(recorded) == 1
        main._sends["owner"] = [__import__("time").time()] * 60
        assert c.post("/findings/1/retest-now").status_code == 429
    finally:
        main.app.dependency_overrides.clear()


def test_several_assets(site):
    inst = [{"affected_host": HOST, "affected_url": f"http://{HOST}/{p}", "http_method": "GET", "parameter": "", "evidence": ""} for p in "ab"]
    f = finding(XFO, instances=inst)
    good, bad = (200, {**HTML, "X-Frame-Options": "DENY"}, PAGE), (200, HTML, PAGE)
    site.answers.update({"/a": good, "/b": bad})
    outcome, said, results = go(f)
    assert outcome == "partial" and rn.retest_status(outcome, f) == "Partially Fixed" and "1 still there, 1 fixed" in said
    site.answers["/b"] = (503, {}, "")
    assert go(f)[0] == "unknown"            # One fixed and one unknown is not a fixed finding.
    site.answers["/b"] = good
    assert go(f)[0] == "fixed"


def test_a_reply_cut_off_in_its_headers_is_no_reply(monkeypatch):
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)

    def answer():
        c, _ = server.accept()
        c.recv(4000)
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-Fra")
        c.close()
    threading.Thread(target=answer, daemon=True).start()
    monkeypatch.setattr(sf, "_open", lambda *a: (_dial(server), ""))
    with pytest.raises(sf.Unreachable, match="middle"):
        sf.send("GET", f"http://{HOST}/")
    server.close()


def test_what_gets_recorded():
    assert rn.retest_status("open", {"status": "Retest Passed"}) == "Regressed"
    assert rn.retest_status("open", {"status": "Confirmed"}) == "Open" and rn.retest_status("fixed", {}) == "Fixed"
    assert rn.retest_status("unknown", {}) == "" == rn.retest_status("unreachable", {})


def test_a_huge_or_dripping_reply_ends(site, monkeypatch):
    site.answers["/"] = (200, HTML, b"x" * 2_000_000)
    r = sf.send("GET", f"http://{HOST}/")
    assert r["cut"] and len(r["body"]) <= sf.MAX_BODY
    import gzip
    site.answers["/"] = (200, {**HTML, "Content-Encoding": "gzip"}, gzip.compress(b"x" * 50_000_000))
    assert len(sf.send("GET", f"http://{HOST}/")["body"]) <= sf.MAX_BODY

    drip = socket.socket()
    drip.bind(("127.0.0.1", 0))
    drip.listen(1)

    def slow():
        import time
        c, _ = drip.accept()
        try:
            for ch in "HTTP/1.1 200 OK\r\nX: " + "a" * 500:
                c.sendall(ch.encode())
                time.sleep(0.1)
        except OSError:
            pass
    threading.Thread(target=slow, daemon=True).start()
    monkeypatch.setattr(sf, "TOTAL_S", 1)
    monkeypatch.setattr(sf, "_open", lambda *a: (_dial(drip), ""))
    import time
    t = time.monotonic()
    with pytest.raises(sf.Unreachable):
        sf.send("GET", f"http://{HOST}/")
    assert time.monotonic() - t < 4
    drip.close()


def _dial(server):
    s = socket.socket()
    s.connect(server.getsockname())
    return s
