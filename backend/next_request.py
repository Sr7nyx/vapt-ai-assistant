"""The one request that would settle a finding still held for review.

"Needs review" used to end with a sentence about what evidence was missing. This
writes the request that would collect it, ready to paste into Burp Repeater, and
reads the answer back.

The request is chosen from the answer backwards. Each plan here exists because a
check in verifiers.py can decide the claim from the reply, so sending it ends in
"proven" or "disproven" rather than in more reading. A claim no check can decide
gets no request and says so.

Built from what the finding already holds: its captured request where there is one,
otherwise its URL. Nothing about the target is guessed. What only the tester knows
(a second account's record number) is left as a named blank.

Nothing is sent from here. The payloads are inert: the script one shows a box, and
the SQL ones use AND, which can narrow a query but never widen it. A captured POST
stays a POST, so the plan warns that repeating it may save something.
"""
import json
import re
from datetime import datetime, timezone
from urllib.parse import quote, unquote_plus, urlparse

import evidence_model as em
import finding_merge
import qa_utils
import verdict_engine
import verifiers

CHECK_ORIGIN = "https://origin-check.example"
CHECK_REDIRECT = "https://redirect-check.example/"
XSS_PAYLOAD = "<script>alert(1)</script>"
RATE_TIMES = 12
MAX_ANSWER = 400_000

HELD = {"", "draft", "need review", "needs more evidence", "likely valid"}

BLANKS = {
    "<YOUR_ID>": "The ID of a record that belongs to the account you are signed in with",
    "<OTHER_ID>": "The ID of a record that belongs to a second test account you control",
    "<SESSION>": "The Cookie header value of a signed-in test account",
}

# A live session has no place in evidence, which ends up in a client's report. The
# page sends only that one was filled in, and this is what is kept.
SESSION_KEPT = "[session of a signed-in test account]"

# Hop-by-hop, cache validators and anything recalculated: replayed as they were,
# they turn a full page into a 304 or a mismatched body.
_DROP = {"content-length", "accept-encoding", "if-none-match", "if-modified-since", "if-range", "range",
         "connection", "proxy-connection", "transfer-encoding"}


class NoPlan(Exception):
    """Why there is no request to suggest, in words for the tester."""


# --- requests ------------------------------------------------------------------
class Request:
    def __init__(self, method, target, headers, body="", scheme="https"):
        self.method, self.target, self.headers, self.body, self.scheme = method, target, headers, body, scheme

    def copy(self, **changes):
        out = Request(self.method, self.target, list(self.headers), self.body, self.scheme)
        for k, v in changes.items():
            setattr(out, k, v)
        return out

    def get(self, name):
        return next((v for k, v in self.headers if k.lower() == name.lower()), "")

    def without(self, *names):
        drop = {n.lower() for n in names}
        return self.copy(headers=[(k, v) for k, v in self.headers if k.lower() not in drop])

    def with_header(self, name, value):
        out = self.without(name)
        out.headers.append((name, value))
        return out

    @property
    def path(self):
        return urlparse(self.target).path or "/"

    def text(self):
        lines = [f"{self.method} {self.target} HTTP/1.1"] + [f"{k}: {v}" for k, v in self.headers]
        if self.body:
            lines.append(f"Content-Length: {len(self.body.encode('utf-8'))}")
        return "\n".join(lines) + "\n\n" + self.body

    # Where a value sits decides how it is written, and everything else in the
    # request is left byte for byte as it was captured.
    def value_of(self, name):
        got = self._edit(name, lambda v: v)
        return got[1] if got else None

    def with_value(self, name, value):
        got = self._edit(name, lambda _: value)
        return got[0] if got else None

    def _edit(self, name, change):
        path, _, query = self.target.partition("?")
        hit = _edit_pairs(query, name, change)
        if hit:
            return self.copy(target=f"{path}?{hit[0]}"), hit[1]
        body = self.body.strip()
        if body.startswith("{"):
            try:
                data = json.loads(body)
            except ValueError:
                return None
            if name in data and isinstance(data[name], (str, int, float)) and not isinstance(data[name], bool):
                old = data[name]
                new = change(str(old))
                data[name] = old if new == str(old) else new
                return self.copy(body=json.dumps(data, ensure_ascii=False)), str(old)
            return None
        hit = _edit_pairs(self.body, name, change) if "=" in body and "\n" not in body else None
        return (self.copy(body=hit[0]), hit[1]) if hit else None


def _encode(value):
    # A blank stays readable until the tester fills it in.
    return value if value in BLANKS else quote(value, safe="")


def _edit_pairs(text, name, change):
    parts, found = text.split("&") if text else [], None
    for i, part in enumerate(parts):
        k, _, v = part.partition("=")
        if found is None and unquote_plus(k) == name:
            found = unquote_plus(v)
            new = change(found)
            if new != found:
                parts[i] = f"{k}={_encode(new)}"
    return None if found is None else ("&".join(parts), found)


_HEADER = re.compile(r"^([A-Za-z0-9!#$%&'*+.^_`|~-]+)[ \t]*:[ \t]*(.*?)[ \t]*$")


def _captured(finding, ex):
    """The exchange's own request, names and order kept."""
    req = ex["request"]
    lines = ex["raw"].splitlines()
    start = next((i for i, ln in enumerate(lines) if em._REQUEST_LINE.match(ln)), 0)
    headers = []
    for ln in lines[start + 1:]:
        m = _HEADER.match(ln.strip())
        if not m:
            break
        if m.group(1).lower() not in _DROP:
            headers.append((m.group(1), m.group(2)))
    target = req["target"]
    scheme = _scheme(finding, target)
    if target.startswith(("http://", "https://")):
        u = urlparse(target)
        if not any(k.lower() == "host" for k, _ in headers):
            headers.insert(0, ("Host", u.netloc))
        target = (u.path or "/") + (f"?{u.query}" if u.query else "")
    if not any(k.lower() == "host" for k, _ in headers):
        host = _host(finding)
        if not host:
            raise NoPlan("The finding does not say which host it is about. Add the affected URL, then come back.")
        headers.insert(0, ("Host", host))
    return Request(req["method"], target, headers,
                   em._SEPARATOR_TAIL.sub("", "\n" + req["body"]).strip(), scheme)


def _url(finding):
    raw = str(finding.get("affected_url") or "").strip().split("\n")[0].strip()
    if raw.startswith(("http://", "https://")):
        return urlparse(raw)
    host = str(finding.get("affected_host") or "").strip().split("\n")[0].strip()
    if host and "://" not in host:
        host = "https://" + host
    if host and raw.startswith("/"):
        return urlparse(host.rstrip("/") + raw)
    return urlparse(host) if host else None


def _host(finding):
    u = _url(finding)
    return u.netloc if u else ""


def _scheme(finding, target=""):
    for raw in (target, str(finding.get("affected_url") or ""), str(finding.get("affected_host") or "")):
        m = re.match(r"\s*(https?)://", raw)
        if m:
            return m.group(1)
    return "https"


def _exchanges(finding):
    return em.parse_exchanges(str(finding.get("evidence") or "").replace("\r\n", "\n"))


def _base(finding):
    """The request the finding is about: captured, or built from its URL."""
    exchanges = [e for e in _exchanges(finding) if e.get("request")]
    if exchanges:
        ex, _ = em.bind(finding, exchanges)
        if ex is None or not ex.get("request"):
            ex = max(exchanges, key=lambda e: em.score_exchange(finding, e))
            if len(exchanges) > 1 and em.score_exchange(finding, ex) == 0:
                ex = None
        if ex is not None:
            return _captured(finding, ex), True
    u = _url(finding)
    if not u or not u.netloc:
        raise NoPlan("The finding has no URL and no captured request, so there is nothing to build a request from. "
                     "Add the affected URL, then come back.")
    method = str(finding.get("http_method") or "GET").split(",")[0].strip().upper()
    if method not in ("GET", "HEAD", "OPTIONS"):
        raise NoPlan(f"This finding is about a {method} request, and its body was not captured. Add the request to "
                     "the evidence, then come back.")
    return Request("GET", (u.path or "/") + (f"?{u.query}" if u.query else ""),
                   [("Host", u.netloc), ("Accept", "*/*")], "", u.scheme or "https"), False


# --- plans ------------------------------------------------------------------------
def _step(label, req, note="", baseline=False):
    return {"label": label, "request": req, "note": note, "baseline": baseline}


def _parameter(finding, req):
    name = str(finding.get("parameter") or "").split(",")[0].strip()
    if name.upper() in ("", "N/A", "NONE", "-"):
        raise NoPlan("The finding does not name the parameter it is about. Fill in the parameter, then come back.")
    if req.value_of(name) is not None:
        return name, req
    if req.method == "GET" and re.fullmatch(r"[\w.\-\[\]]+", name) and not req.get(name):
        return name, req.copy(target=req.target + ("&" if "?" in req.target else "?") + f"{name}=1")
    raise NoPlan(f"\u201c{name}\u201d is not in the captured request's address or body, so there is no safe place to "
                 "put a test value.")


def _reflection(finding, seen):
    req, _ = _base(finding)
    if "INSUFFICIENT" in seen and re.search(r"payload was submitted but|Reflection is demonstrated|without an "
                                            r"executable context", seen["INSUFFICIENT"]):
        raise NoPlan("The payload has already been sent, and what is left to show is it running in a browser. Open "
                     "the page with the payload in place and keep a screenshot of the result.")
    name, req = _parameter(finding, req)
    return dict(
        why="The evidence does not show the page's own answer to a payload, so whether it encodes the value is "
            "still open.",
        steps=[_step(f"Send a script tag in \u201c{name}\u201d", req.with_value(name, XSS_PAYLOAD),
                     "The payload only opens a message box, and only if the page is opened in a browser.")],
        proves="The script tag comes back unencoded in an HTML page.",
        disproves="It comes back encoded, for example as &lt;script&gt;.",
        undecided="It does not come back at all. The value may be stored and shown on another page.",
    )


def _cors(finding, seen):
    req, _ = _base(finding)
    title = str(finding.get("title") or "").lower()
    origin = "null" if "null" in title else CHECK_ORIGIN
    if any((em.request_header(e, "origin") or [""])[0].strip() for e in _exchanges(finding) if e.get("response")):
        raise NoPlan("A request from another origin has already been tried and the answer is in the evidence. What is "
                     "left is a judgement: is the data in this response meant to be public?")
    signed_in = bool(req.get("cookie") or req.get("authorization"))
    if not signed_in:
        req = req.with_header("Cookie", "<SESSION>")
    return dict(
        why="The evidence shows the headers, but not how the server treats a request from someone else's site.",
        steps=[_step("Ask from another site", req.with_header("Origin", origin),
                     "origin-check.example is a reserved name that nobody can own." if origin != "null" else
                     "A sandboxed frame on any site can send the origin \u201cnull\u201d.")],
        proves="The answer repeats that Origin in Access-Control-Allow-Origin and also allows credentials.",
        disproves="No Access-Control-Allow-Origin comes back, or it names a fixed site.",
        undecided="It answers with * or without credentials. Other sites can then read only what any visitor can, and "
                  "whether that matters is your call.",
    )


def _access(finding, seen):
    req, captured = _base(finding)
    named = str(finding.get("parameter") or "").split(",")[0].strip()
    query = [unquote_plus(p.partition("=")[0]) for p in urlparse(req.target).query.split("&") if p]
    key = named if named in query and verifiers.ID_KEY.search(named) else \
        next((k for k in query if verifiers.ID_KEY.search(k)), "")
    seg = verifiers.ID_SEGMENT.search(req.path)
    if not key and not seg and not captured and verifiers.ID_KEY.search(named):
        # Named by the finding, with no request showing where it goes. On a GET that
        # is the address; which record is whose, only the tester knows.
        key, req = named, req.copy(target=f"{req.target}{'&' if '?' in req.target else '?'}{named}=<YOUR_ID>")
    if key:
        other = req.with_value(key, "<OTHER_ID>")
    elif seg:
        other = req.copy(target=req.target[:seg.start(1)] + "<OTHER_ID>" + req.target[seg.end(1):])
    else:
        raise NoPlan("The request has no record ID in its address, so there is no second record to ask for in a way "
                     "code can compare. Show it with two requests from one account, one of them for another "
                     "account's data.")
    if req.method != "GET":
        raise NoPlan(f"This is a {req.method} request, which may change the record it names. Try it by hand on two test "
                     "accounts you control.")
    if not (req.get("cookie") or req.get("authorization") or req.get("x-api-key")):
        req, other = req.with_header("Cookie", "<SESSION>"), other.with_header("Cookie", "<SESSION>")
    return dict(
        why="One successful request may just be the account reading its own record. It takes a second record, owned "
            "by someone else, asked for with the same session.",
        steps=[_step("Your own record", req, "Shows that the session works.", baseline=True),
               _step("Another account's record, same session", other,
                     "Use a second test account you control. Do not count up from your own number: that may open a "
                     "real customer's record.")],
        proves="Both records come back, with different content.",
        disproves="The second one is refused with 401 or 403.",
        undecided="The second one answers 404. That can be a refusal or a wrong ID, so check it from the account that "
                  "owns it.",
    )


def _sql(finding, seen):
    req, _ = _base(finding)
    name, req = _parameter(finding, req)
    value = req.value_of(name) or "1"
    # Text the check reads from: a value that already holds a payload is stripped back.
    value = re.split(r"['\"]|\s+(?:and|or|union)\b|--", value, maxsplit=1, flags=re.I)[0].strip() or "1"
    tried = unquote_plus("\n".join((e["request"] or {}).get("target", "") + "\n" + (e["request"] or {}).get("body", "")
                                   for e in _exchanges(finding) if e.get("request")))
    number = value.isdigit()
    did = (bool(re.search(r"\d and 1=1", tried, re.I)), bool(re.search(r"' and '1'='1", tried, re.I)))
    if did[1] and (did[0] or not number):
        raise NoPlan("The database error, number and text conditions have all been tried and the answers settle "
                     "nothing. The page may change on its own between requests, so a timing test or a look at the "
                     "query in the code is the next step.")
    text_form = did[0] or not number
    true = f"{value}' AND '1'='1" if text_form else f"{value} AND 1=1"
    false = f"{value}' AND '1'='2" if text_form else f"{value} AND 1=2"
    why = ("The number form changed nothing useful, so this tries the value as text." if did[0] else
           "One request cannot show that the database is reading the input. Comparing a true and a false condition can.")
    return dict(
        why=why,
        steps=[_step("Normal value", req.with_value(name, value), baseline=True),
               _step("Same value, with a condition that is true", req.with_value(name, true),
                     "AND can only narrow a query, so this cannot return or change extra rows."),
               _step("Same value, with a condition that is false", req.with_value(name, false)),
               _step("A single quote", req.with_value(name, value + "'"))],
        proves="The true one answers like normal and the false one does not, or the quote brings back a database error.",
        disproves="All four answers are identical.",
        undecided="The page changes on its own between requests, for example because it prints the time.",
    )


def _redirect(finding, seen):
    req, _ = _base(finding)
    name, req = _parameter(finding, req)
    if any(CHECK_REDIRECT.split("//")[1].strip("/") in e["raw"] for e in _exchanges(finding)):
        raise NoPlan("An off-site address has already been tried and the server did not answer with a redirect. If the "
                     "page redirects with a script instead, show that in a browser.")
    return dict(
        why="The evidence does not show whether the caller can choose where the redirect goes.",
        steps=[_step(f"Point \u201c{name}\u201d at another site", req.with_value(name, CHECK_REDIRECT),
                     "Turn off \u201cfollow redirects\u201d. The address is a reserved name that nobody can own.")],
        proves="The Location header points to redirect-check.example.",
        disproves="The Location stays on this site, or the server rejects the value with 400.",
        undecided="There is no Location header and no error. The page may redirect with a script.",
    )


def _trace(finding, seen):
    host = _base(finding)[0]
    req = Request("TRACE", host.path, [("Host", host.get("host")), ("X-Check", "trace")], "", host.scheme)
    return dict(
        why="TRACE itself has not been sent.",
        steps=[_step("Send TRACE", req)],
        proves="The answer is 200 and repeats your request back.",
        disproves="The server refuses the method, for example with 405.",
        undecided="",
    )


def _rate(finding, seen):
    req, captured = _base(finding)
    if not captured:
        raise NoPlan("The sign-in request was not captured. Add it to the evidence, then come back.")
    return dict(
        why=f"Most limits sit above a handful of tries, so it takes {RATE_TIMES} to show that there is none.",
        steps=[_step(f"Send this {RATE_TIMES} times in a row", req,
                     f"Use a test account with a wrong password: a working lockout will lock it. Paste all "
                     f"{RATE_TIMES} answers, one after another.")],
        proves="Every attempt is processed.",
        disproves="An attempt gets 429, a lockout message or a captcha.",
        undecided="",
        repeat=RATE_TIMES,
    )


# Claims readable off one ordinary response: the request is simply the page itself,
# worth sending only if the evidence does not already hold the whole answer.
_PAGE = {
    "missing_header": ("The header is not in the answer.", "The header is there."),
    "cookie_flags": ("The cookie is set without the flag.", "Every cookie is set with it."),
    "directory_listing": ("The answer is a list of files.", "It is a normal page, or it is refused."),
    "cacheable": ("A signed-in page comes back with no Cache-Control: no-store.", "It says no-store or private."),
    "error_disclosure": ("The answer holds a stack trace or a query.", "The error is a generic message."),
    "version_disclosure": ("The answer names a product and version.", "It does not."),
    "private_ip": ("An internal address is in the answer.", "There is none in the full answer."),
    "comments": ("A comment holds something sensitive.", "The comments are ordinary developer notes."),
    "csp_directive": ("The policy allows it.", "The policy does not."),
    "component": ("The library and version are visible in the file.", ""),
    "csrf": ("", "Every form that changes something carries a token."),
}


def _page(kind):
    proves, disproves = _PAGE[kind]

    def plan(finding, seen):
        req, _ = _base(finding)
        ex = [e for e in _exchanges(finding) if e.get("response")]
        cut = any(verifiers._EXCERPT_MARKER.search(e["raw"]) for e in ex)
        bound = em.bind(finding, ex)[0] if ex else None
        if bound is not None and not cut and (kind != "cookie_flags" or em.header(bound, "set-cookie")):
            raise NoPlan(seen.get("INSUFFICIENT") or "The whole answer is already in the evidence.")
        if kind == "cookie_flags":
            # A browser that already holds the cookie is not sent it again.
            req = req.without("cookie")
        if kind == "cacheable" and not (req.get("cookie") or req.get("authorization")):
            req = req.with_header("Cookie", "<SESSION>")
        return dict(
            why="The evidence holds only part of the answer." if cut else
                "The evidence does not hold the server's answer for this page.",
            steps=[_step("Send this and copy the whole answer", req)],
            proves=proves, disproves=disproves, undecided="")
    return plan


PLANS = {"reflection": _reflection, "cors": _cors, "access_control": _access, "sql_injection": _sql,
         "open_redirect": _redirect, "trace": _trace, "rate_limiting": _rate,
         **{k: _page(k) for k in _PAGE}}


def _kind(finding):
    """The check that claims this finding, or ''. Asked of the checks themselves, so
    this can never suggest a request for a claim they do not recognise."""
    u = _url(finding)
    probe = em.parse_exchanges(f"GET {(u.path if u else '') or '/'} HTTP/1.1\nHost: {(u.netloc if u else '') or 'x'}\n\n"
                               "HTTP/1.1 200 OK\n\n-")[0]
    title_only = {k: v for k, v in finding.items() if k not in ("evidence", "instances")}
    for fn in verifiers.SET_VERIFIERS:
        r = fn(title_only, [])
        if r:
            return r["verifier"]
    for fn in verifiers.SINGLE_EXCHANGE_VERIFIERS:
        r = fn(title_only, probe)
        if r:
            return r["verifier"]
    return ""


def _targets(finding):
    """(index, finding-as-seen-from-one-asset) for each asset not settled yet."""
    parts = finding_merge.split(finding)
    if len(parts) == 1:
        return [(0, parts[0])], 1
    out = []
    for i, part in enumerate(parts):
        r = verifiers.verify_finding(part)
        if not r or r["status"] not in verifiers.SETTLED:
            out.append((i, part))
    return out, len(parts)


def _plan(part):
    kind = _kind(part)
    if kind not in PLANS:
        raise NoPlan("No single answer settles this kind of finding in code. It needs a person's judgement"
                     + (f". What would help: {part['_needs']}" if part.get("_needs") else "."))
    seen = verifiers.verify_finding(part) or {}
    return kind, PLANS[kind](part, {seen["status"]: seen["summary"]} if seen else {})


def build(finding, needs=""):
    """What to send next for a held finding, for the page to show."""
    if str(finding.get("status") or "").strip().lower() not in HELD:
        return {"available": False, "reason": "This finding is already decided."}
    targets, total = _targets(finding)
    reason = "Every asset has been checked."
    for index, part in targets:
        try:
            kind, plan = _plan(dict(part, _needs=needs))
        except NoPlan as exc:
            reason = str(exc)
            continue
        steps = [{"label": s["label"], "note": s["note"], "request": s["request"].text()} for s in plan["steps"]]
        text = "\n".join(s["request"] for s in steps)
        first = plan["steps"][0]["request"]
        writes = any(s["request"].method not in ("GET", "HEAD", "OPTIONS", "TRACE") for s in plan["steps"])
        return {
            "available": True, "kind": kind, "why": plan["why"], "steps": steps,
            "scheme": first.scheme, "host": first.get("host"),
            "blanks": [{"name": b, "means": m} for b, m in BLANKS.items() if b in text],
            "proves": plan["proves"], "disproves": plan["disproves"], "undecided": plan["undecided"],
            "caution": f"This repeats a {first.method} request, so it may save or change something. Use a test account."
                       if writes else "",
            "asset": index, "assets": total, "asset_label": part.get("affected_url") or part.get("affected_host") or "",
        }
    return {"available": False, "reason": reason}


# --- the answer ---------------------------------------------------------------------
class BadAnswer(ValueError):
    """Why the pasted text cannot be used, in words for the tester."""


def _host_only(value):
    return re.sub(r":(?:80|443)$", "", str(value or "").strip().lower())


def _assemble(plan, answers, blanks):
    """The pasted answers as one piece of evidence, each with the request it answers."""
    if len(answers) != len(plan["steps"]):
        raise BadAnswer("The finding changed since this request was written. Reload it and try again.")
    out = []
    for n, (step, raw) in enumerate(zip(plan["steps"], answers), 1):
        text = str(raw or "").replace("\r\n", "\n").replace("\x00", "").strip()
        where = f"Answer {n}" if len(answers) > 1 else "The answer"
        if not text:
            raise BadAnswer(f"{where} is empty. Paste the server's full response, starting with its HTTP/ line.")
        if len(text) > MAX_ANSWER:
            raise BadAnswer(f"{where} is too long. Paste the response headers and the part of the body that matters.")
        # HTTP/2, as Burp shows it.
        text = re.sub(r"^(HTTP/2)(?= )", "HTTP/2.0", text, flags=re.M)
        text = re.sub(r"^([A-Z]+ \S+ HTTP/2)[ \t]*$", r"\1.0", text, flags=re.M)
        exchanges = em.parse_exchanges(text)
        # Checked by its first line as well: an answer to TRACE repeats the request, and
        # then reads as a request with nothing after it.
        bare = bool(re.match(r"HTTP/\d(?:\.\d)? \d{3}\b", text))
        if not bare and not any(e.get("response") for e in exchanges):
            raise BadAnswer(f"{where} has no response in it. It should start with a line such as \u201cHTTP/1.1 200 OK\u201d.")
        want = step["request"].text()
        for blank, value in (blanks or {}).items():
            if blank in BLANKS and str(value).strip():
                kept = SESSION_KEPT if blank == "<SESSION>" else str(value).strip().replace("\n", " ")
                want = want.replace(blank, kept)
        if bare:
            left = [b for b in BLANKS if b in want]
            if left:
                raise BadAnswer(f"Fill in {left[0]} first, so the evidence shows what was really sent.")
            answers_only = re.split(r"\n(?=HTTP/\d(?:\.\d)? \d{3})", text) if plan.get("repeat") else [text]
            text = "\n\n".join(want.rstrip() + "\n\n" + a.strip() for a in answers_only)
        else:
            asked = _host_only(step["request"].get("host"))
            for e in exchanges:
                got = _host_only((e.get("request") or {}).get("host"))
                if e.get("response") and got and got != asked:
                    raise BadAnswer(f"{where} came from {got}, but this finding is about {asked}.")
            path = step["request"].path
            if "<" not in path and not any((e.get("request") or {}).get("path") == path for e in exchanges):
                raise BadAnswer(f"{where} is for a different address. This request goes to {path}.")
            if any(b in text for b in BLANKS):
                raise BadAnswer(f"{where} still has a blank in its request.")
        out.append(text)
    return "\n\n".join(out)


def _today():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def judge(finding, asset, answers, blanks=None):
    """Read the answers. Returns (reading for the page, fields to store if recorded)."""
    if str(finding.get("status") or "").strip().lower() not in HELD:
        raise BadAnswer("This finding is already decided. Reload it to see where it stands.")
    parts = finding_merge.split(finding)
    if not 0 <= asset < len(parts):
        raise BadAnswer("That asset is no longer part of this finding. Reload it and try again.")
    part = parts[asset]
    try:
        _, plan = _plan(part)
    except NoPlan as exc:
        raise BadAnswer(str(exc))
    text = _assemble(plan, answers, blanks)
    check = verifiers.verify_answer(part, text) or {"status": verifiers.INSUFFICIENT, "checks": [],
                                                    "summary": "The answer does not settle the claim."}

    evidence = em.with_answer(part.get("evidence"), text, _today())
    if len(parts) > 1:
        instances = [dict(i) for i in finding_merge.instances_of(finding)]
        instances[asset]["evidence"] = evidence
        updated = finding_merge.apply_instances(finding, instances)
        fields = {"instances": updated["instances"], "evidence": updated["evidence"]}
    else:
        fields = {"evidence": evidence}

    after = {**finding, **fields}
    decision = verdict_engine.resolve_verdict(after, qa_utils.review_summary(after), verifiers.verify_finding(after))
    if check["status"] in verifiers.SETTLED and decision["resolved_status"] != verdict_engine.STATUS_NEEDS_REVIEW:
        fields["status"] = decision["resolved_status"]
    if check["status"] not in verifiers.SETTLED:
        outcome = "open"
    else:
        outcome = "proven" if check["status"] == verifiers.CONFIRMED else "disproven"
    return {"outcome": outcome, "summary": check["summary"], "status": fields.get("status", finding.get("status")),
            "decides": "status" in fields, "why": decision["rationale"],
            "assets": len(parts)}, fields
