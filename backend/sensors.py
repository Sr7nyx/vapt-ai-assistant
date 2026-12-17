"""Sensors: a deterministic first pass over the evidence, before any model reads it.

A forensic examiner does not start by forming a theory. They sweep the surface
with a light and mark everything that fluoresces, and only then decide what each
mark means. This module is that sweep.

Each sensor looks for one observable fact -- a response with no CSP, a cookie
set without HttpOnly, a stack trace in a body -- and records it as a LEAD with the
line it was seen on. A lead is not a finding. It is proof that something is in
the data, located precisely, at zero cost:

  * The interface shows leads as markers on the evidence while it is being pasted,
    before anything is spent, and replays them during a run.
  * The extraction prompt is told about them, so a model that skims a long paste
    is pointed at what code already saw there.
  * After extraction, leads no finding accounts for are reported back as
    "not reported" -- a recall check on the model, made by something that cannot
    hallucinate.

Sensors are deliberately literal. Anything that needs judgement (is this header
missing on a page that matters? is this reflection exploitable?) is left to the
extraction and review passes; a sensor only says "this is here, on this line".
"""
import base64
import bisect
import json
import re

import evidence_model

# A response is treated as a page -- where browser-enforced headers matter -- when
# it says it is HTML, or says nothing about its type.
_HTML_TYPE = re.compile(r"text/html|application/xhtml", re.I)

_SECURITY_HEADERS = (
    # header, label, cwe, extra header that also satisfies it (or None)
    ("content-security-policy", "Content-Security-Policy", "CWE-693", None),
    ("x-frame-options", "X-Frame-Options", "CWE-1021", "content-security-policy:frame-ancestors"),
    ("strict-transport-security", "Strict-Transport-Security", "CWE-319", None),
    ("x-content-type-options", "X-Content-Type-Options", "CWE-693", None),
)

_VERSIONED = re.compile(r"[A-Za-z][\w.-]*/\d+(?:\.\d+)+")
_STACK = re.compile(
    r"(Traceback \(most recent call last\)|\bat [\w.$]+\([\w.]+:\d+\)|"
    r"\b\w+(?:Exception|Error): |"
    r"System\.\w+Exception|org\.springframework\.|java\.lang\.\w+|"
    r"in /\w[\w/]*\.php on line \d+|Fatal error: )"
)
_SQL_ERROR = re.compile(
    r"(You have an error in your SQL syntax|ORA-\d{5}|SQLSTATE\[\w+\]|PG::\w+Error|"
    r"psycopg2\.\w+|SQLite3?::|Unclosed quotation mark after the character string|"
    r"quoted string not properly terminated|syntax error at or near)",
    re.I,
)
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")
_PRIVATE_IP = re.compile(
    r"\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b"
)
_SECRETS = (
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key id"),
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), "Private key block"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), "GitHub token"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "Slack token"),
    (re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b"), "Stripe live secret key"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "Google API key"),
)
_PASSWORD_PARAM = re.compile(r"[?&](pass(?:word|wd)?|pwd|secret|api_?key|token)=[^&\s]{3,}", re.I)
_DIR_LISTING = re.compile(r"<title>\s*Index of /|<h1>\s*Index of /", re.I)
_SPECIAL = re.compile(r"[<>\"'`]")

MAX_LEADS = 60


class _Lines:
    """Offset to 1-based line number, and the text of a line."""

    def __init__(self, text):
        self.text = text
        self.starts = [0] + [m.end() for m in re.finditer(r"\n", text)]

    def line_of(self, offset):
        return bisect.bisect_right(self.starts, max(0, offset)) if self.starts else 1

    def text_of(self, line):
        i = max(1, line) - 1
        if i >= len(self.starts):
            return ""
        end = self.starts[i + 1] - 1 if i + 1 < len(self.starts) else len(self.text)
        return self.text[self.starts[i]:end]

    def find(self, needle, start=0, end=None):
        pos = self.text.find(needle, start, end if end is not None else len(self.text))
        return pos


def _excerpt(lines, line):
    return lines.text_of(line).strip()[:160]


def _lead(kind, label, line, lines, cwe="", severity="Info", title="", detail="", exchange=None):
    return {
        "kind": kind,
        "label": label,
        "line": int(line),
        "excerpt": _excerpt(lines, line),
        "cwe": cwe,
        "severity": severity,
        "title": title or label,
        "detail": detail,
        "exchange": (exchange or {}).get("id"),
    }


def _status_line(ex, lines):
    """Line of the exchange's status line, falling back to its first line."""
    start = ex.get("start", 0)
    raw = ex.get("raw") or ""
    m = re.search(r"^[ \t]*HTTP/\d(?:\.\d)?[ \t]+\d{3}", raw, re.M)
    return lines.line_of(start + (m.start() if m else 0))


def _header_line(ex, lines, name):
    """Line on which a response header appears inside this exchange."""
    start = ex.get("start", 0)
    raw = ex.get("raw") or ""
    resp_at = re.search(r"^[ \t]*HTTP/\d(?:\.\d)?[ \t]+\d{3}", raw, re.M)
    base = resp_at.start() if resp_at else 0
    m = re.search(rf"^[ \t]*{re.escape(name)}[ \t]*:", raw[base:], re.I | re.M)
    return lines.line_of(start + base + m.start()) if m else _status_line(ex, lines)


def _is_page(resp):
    ctype = " ".join((resp.get("headers") or {}).get("content-type") or [])
    return not ctype or bool(_HTML_TYPE.search(ctype))


def _headers(resp, name):
    return (resp.get("headers") or {}).get(name) or []


# --- per-exchange sensors -------------------------------------------------------

def _missing_headers(exchanges, lines):
    """One lead per security header, at the first page that lacks it, counting the
    rest -- twelve leads saying the same header is absent would bury the others."""
    out = []
    for header, label, cwe, alt in _SECURITY_HEADERS:
        first, count = None, 0
        for ex in exchanges:
            resp = ex.get("response")
            if not resp or resp.get("status", 0) >= 300 or not _is_page(resp):
                continue
            if _headers(resp, header):
                continue
            if alt:
                alt_name, alt_token = alt.split(":")
                if any(alt_token in v.lower() for v in _headers(resp, alt_name)):
                    continue
            if header == "strict-transport-security":
                target = ((ex.get("request") or {}).get("target") or "")
                if target.startswith("http://"):
                    continue  # HSTS is only meaningful over TLS
            count += 1
            first = first or ex
        if first:
            more = f" (and {count - 1} more response{'s' if count > 2 else ''})" if count > 1 else ""
            out.append(_lead(
                "missing_header", f"{label} absent{more}", _status_line(first, lines), lines,
                cwe=cwe, severity="Low", title=f"Missing {label} header",
                detail=f"{count} page response(s) carry no {label} header.", exchange=first,
            ))
    return out


def _cookies(exchanges, lines):
    out, seen = [], set()
    for ex in exchanges:
        resp = ex.get("response") or {}
        for value in _headers(resp, "set-cookie"):
            name = value.split("=", 1)[0].strip()
            attrs = value.lower()
            missing = [flag for flag, token in (("Secure", "secure"), ("HttpOnly", "httponly"), ("SameSite", "samesite"))
                       if token not in attrs]
            if not missing or name in seen:
                continue
            seen.add(name)
            line = _header_line(ex, lines, "set-cookie")
            pos = lines.find(value[:40], lines.starts[line - 1] if line - 1 < len(lines.starts) else 0)
            if pos >= 0:
                line = lines.line_of(pos)
            out.append(_lead(
                "cookie_flags", f"Cookie {name} without {', '.join(missing)}", line, lines,
                cwe="CWE-614" if "Secure" in missing else "CWE-1004", severity="Low",
                title=f"Cookie Without {missing[0]} Flag",
                detail=f"Set-Cookie for {name} lacks {', '.join(missing)}.", exchange=ex,
            ))
    return out


def _versions(exchanges, lines):
    out, seen = [], set()
    for ex in exchanges:
        resp = ex.get("response") or {}
        for name in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
            for value in _headers(resp, name):
                if not (_VERSIONED.search(value) or re.search(r"\d+\.\d+", value)):
                    continue
                key = (name, value)
                if key in seen:
                    continue
                seen.add(key)
                out.append(_lead(
                    "version_disclosure", f"{name.title()}: {value[:60]}", _header_line(ex, lines, name), lines,
                    cwe="CWE-200", severity="Low", title="Server Version Disclosure",
                    detail=f"The {name} header discloses a product version.", exchange=ex,
                ))
    return out


def _cors(exchanges, lines):
    out = []
    for ex in exchanges:
        resp = ex.get("response") or {}
        origin = (_headers(resp, "access-control-allow-origin") or [""])[0].strip()
        if not origin:
            continue
        creds = (_headers(resp, "access-control-allow-credentials") or [""])[0].strip().lower() == "true"
        req_origin = ((ex.get("request") or {}).get("headers") or {}).get("origin") or [""]
        reflected = origin != "*" and origin == req_origin[0].strip() and origin.lower() != "null"
        if origin == "null" or (origin == "*" and creds) or (reflected and creds):
            why = "reflects the request Origin" if reflected else f"allows {origin}"
            out.append(_lead(
                "cors", f"CORS {why}{' with credentials' if creds else ''}",
                _header_line(ex, lines, "access-control-allow-origin"), lines,
                cwe="CWE-942", severity="Medium", title="Permissive CORS Policy",
                detail=f"Access-Control-Allow-Origin {why}" + (" and credentials are allowed." if creds else "."),
                exchange=ex,
            ))
    return out


def _bodies(exchanges, lines):
    """Things visible in response bodies: traces, SQL errors, listings, reflection."""
    out = []
    for ex in exchanges:
        resp = ex.get("response") or {}
        body = resp.get("body") or ""
        if not body.strip():
            continue
        raw = ex.get("raw") or ""
        base = ex.get("start", 0) + max(0, raw.find(body[:80])) if body[:80] else ex.get("start", 0)

        def at(m):
            return lines.line_of(base + m.start())

        m = _SQL_ERROR.search(body)
        if m:
            out.append(_lead("sql_error", f"Database error: {m.group(0)[:60]}", at(m), lines,
                             cwe="CWE-89", severity="High", title="Possible SQL Injection (database error in response)",
                             detail="A database error message is returned in the response body.", exchange=ex))
        else:
            m = _STACK.search(body)
            if m:
                out.append(_lead("stack_trace", f"Error trace: {m.group(0)[:60]}", at(m), lines,
                                 cwe="CWE-209", severity="Low", title="Information Disclosure - Debug Error Messages",
                                 detail="The response body contains an error or stack trace.", exchange=ex))
        m = _DIR_LISTING.search(body)
        if m:
            out.append(_lead("dir_listing", "Directory listing", at(m), lines,
                             cwe="CWE-548", severity="Low", title="Directory Listing Enabled",
                             detail="The response is an auto-generated directory index.", exchange=ex))

        # Reflection: a request parameter value carrying markup characters that
        # comes back verbatim. Only values with special characters count -- an id
        # echoed in JSON is not a lead.
        req = ex.get("request") or {}
        values = []
        for vals in (req.get("params") or {}).values():
            values.extend(vals)
        for chunk in re.split(r"[&\n]", req.get("body") or ""):
            if "=" in chunk:
                values.append(chunk.split("=", 1)[1])
        for v in values:
            v = v.strip()
            if len(v) < 4 or not _SPECIAL.search(v):
                continue
            pos = body.find(v)
            if pos >= 0:
                line = lines.line_of(base + pos)
                out.append(_lead("reflection", f"Input reflected unencoded: {v[:40]}", line, lines,
                                 cwe="CWE-79", severity="Medium", title="Reflected Input (possible Cross-Site Scripting)",
                                 detail="A request value containing markup characters appears verbatim in the response.",
                                 exchange=ex))
                break
    return out


def _redirects(exchanges, lines):
    out = []
    for ex in exchanges:
        resp = ex.get("response") or {}
        if not (300 <= resp.get("status", 0) < 400):
            continue
        loc = (_headers(resp, "location") or [""])[0].strip()
        if not loc.startswith(("http://", "https://", "//")):
            continue
        req = ex.get("request") or {}
        for vals in (req.get("params") or {}).values():
            for v in vals:
                vv = (v or "").strip()
                if vv and ("://" in vv or vv.startswith("//")) and loc.startswith(vv[:30]):
                    out.append(_lead("open_redirect", f"Redirect to request-supplied URL: {loc[:50]}",
                                     _header_line(ex, lines, "location"), lines, cwe="CWE-601", severity="Medium",
                                     title="Open Redirect", exchange=ex,
                                     detail="The Location header takes its value from a request parameter."))
                    return out
    return out


# --- whole-text sensors -----------------------------------------------------------

def _b64json(part):
    try:
        pad = "=" * (-len(part) % 4)
        return json.loads(base64.urlsafe_b64decode(part + pad).decode("utf-8", "replace"))
    except Exception:
        return None


def _tokens(text, lines):
    out, seen = [], set()
    for m in _JWT.finditer(text):
        tok = m.group(0)
        if tok in seen:
            continue
        seen.add(tok)
        head = _b64json(tok.split(".")[0]) or {}
        alg = str(head.get("alg", "")).lower()
        line = lines.line_of(m.start())
        if alg == "none":
            out.append(_lead("jwt_none", "JWT signed with alg=none", line, lines, cwe="CWE-347", severity="High",
                             title="JWT Accepts Unsigned Tokens (alg=none)",
                             detail="A JSON Web Token in the evidence declares alg none."))
        elif "?" in lines.text_of(line) and re.search(r"[?&][\w-]+=" + re.escape(tok[:20]), lines.text_of(line)):
            out.append(_lead("token_in_url", "JWT carried in a URL", line, lines, cwe="CWE-598", severity="Medium",
                             title="Session Token in URL",
                             detail="A bearer token is passed in a query string, where it is logged and leaked via Referer."))
        if len(out) >= 6:
            break
    return out


def _secrets(text, lines):
    out = []
    for rx, label in _SECRETS:
        m = rx.search(text)
        if m:
            out.append(_lead("secret", f"{label} in evidence", lines.line_of(m.start()), lines, cwe="CWE-798",
                             severity="High", title=f"Exposed Secret ({label})",
                             detail=f"Text matching a {label} appears in the evidence."))
    m = _PASSWORD_PARAM.search(text)
    if m:
        out.append(_lead("credential_in_url", f"Credential in URL parameter: {m.group(1)}", lines.line_of(m.start()),
                         lines, cwe="CWE-598", severity="Medium", title="Sensitive Data in URL Query String",
                         detail=f"A {m.group(1)} value is sent in a URL query string."))
    return out


def _internal_ips(exchanges, lines):
    for ex in exchanges:
        resp = ex.get("response") or {}
        blob = "\n".join(f"{k}: {' '.join(v)}" for k, v in (resp.get("headers") or {}).items()) + "\n" + (resp.get("body") or "")
        m = _PRIVATE_IP.search(blob)
        if m:
            pos = lines.find(m.group(0), ex.get("start", 0))
            line = lines.line_of(pos) if pos >= 0 else _status_line(ex, lines)
            return [_lead("internal_ip", f"Internal address disclosed: {m.group(0)}", line, lines, cwe="CWE-200",
                          severity="Low", title="Private IP Address Disclosure",
                          detail="A private (RFC 1918) address appears in a response.", exchange=ex)]
    return []


# --- entry point -------------------------------------------------------------------

def sweep(text):
    """Run every sensor. Returns a summary and the leads, ordered by line.

    Never raises: a sensor that trips over malformed evidence is skipped, because
    the sweep is an aid and must not be able to stop an analysis.
    """
    text = text or ""
    lines = _Lines(text)
    try:
        exchanges = evidence_model.parse_exchanges(text)
    except Exception:
        exchanges = []

    leads = []
    for sensor in (_missing_headers, _cookies, _versions, _cors, _bodies, _redirects, _internal_ips):
        try:
            leads.extend(sensor(exchanges, lines))
        except Exception:
            continue
    for sensor in (_tokens, _secrets):
        try:
            leads.extend(sensor(text, lines))
        except Exception:
            continue

    leads.sort(key=lambda l: (l["line"], l["kind"]))
    leads = leads[:MAX_LEADS]
    for i, lead in enumerate(leads):
        lead["id"] = f"L{i + 1}"

    files = re.findall(r"^--- (.+?) ---$", text, re.M)
    return {
        "lines": len(lines.starts),
        "chars": len(text),
        "exchanges": len(exchanges),
        "requests": sum(1 for e in exchanges if e.get("request")),
        "responses": sum(1 for e in exchanges if e.get("response")),
        "files": files,
        "leads": leads,
    }


# --- after extraction --------------------------------------------------------------

_STOP = {"the", "a", "an", "of", "in", "on", "to", "and", "or", "with", "without", "header", "missing", "possible",
         "flag", "information", "disclosure", "via", "for", "is", "not", "set"}


def _words(text):
    return {w for w in re.findall(r"[a-z0-9-]{3,}", (text or "").lower()) if w not in _STOP}


def covered(lead, finding):
    """Whether a finding accounts for a lead: same weakness class, or a title that
    names the same thing, or evidence quoted from the lead's line."""
    cwe = str(finding.get("cwe") or "").upper().replace(" ", "")
    if lead.get("cwe") and cwe and lead["cwe"].upper() == cwe:
        return True
    lw = _words(lead.get("title")) | _words(lead.get("label"))
    fw = _words(finding.get("title"))
    if lw and len(lw & fw) >= max(1, min(2, len(lw) // 2)):
        return True
    excerpt = (lead.get("excerpt") or "").strip()
    if len(excerpt) >= 12 and excerpt[:60] in str(finding.get("evidence") or ""):
        return True
    return False


def uncovered(leads, findings):
    return [l for l in (leads or []) if not any(covered(l, f) for f in (findings or []))]


def hints_block(leads, limit=25):
    """Leads as context for the extraction prompt. Phrased as observations, not
    conclusions: the model is still the one deciding what is a vulnerability."""
    if not leads:
        return ""
    rows = [f"- line {l['line']}: {l['label']}" for l in leads[:limit]]
    return (
        "Deterministic observations (made by code, each verified to be present in the data at the line given). "
        "They are leads, not conclusions: report one only if the data supports it as a security issue, and quote "
        "the evidence verbatim from that line.\n" + "\n".join(rows)
    )


def locate(snippet, text, limit=6):
    """1-based line numbers on which lines of `snippet` appear verbatim in `text`."""
    if not snippet or not text:
        return []
    lines = _Lines(text)
    found = []
    for part in str(snippet).splitlines():
        part = part.strip()
        if len(part) < 8:
            continue
        pos = text.find(part[:120])
        if pos >= 0:
            ln = lines.line_of(pos)
            if ln not in found:
                found.append(ln)
        if len(found) >= limit:
            break
    return sorted(found)
