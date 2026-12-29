"""Deterministic verification of a finding's claim against its own evidence.

Every check runs against ONE exchange, chosen by evidence_model.bind() from the
finding's own URL, parameter and method. That scoping is the substance of this
module, not a detail of it: the previous version searched the whole submission, so
a header present on /login refuted a finding about /admin, a 200 belonging to the
authorised baseline "confirmed" an IDOR, and a payload from a later request
appeared to be reflected by an earlier one. Those were false CONFIRMATIONS and
false REFUTATIONS from the component the verdict engine weights above the
reviewer, which is worse than having no verifier at all.

Three answers, and the third is the important one:

    CONFIRMED     the bound exchange demonstrably supports the claim
    REFUTED       the bound exchange demonstrably contradicts it
    INSUFFICIENT  the evidence does not settle it -- including when the finding
                  cannot be tied to a specific exchange

Refusing to decide is a feature. A verifier that guesses which exchange a finding
meant has reintroduced the bug this scoping removes.
"""
import re
from urllib.parse import unquote_plus

import access_matrix
import evidence_model as em

CONFIRMED = "CONFIRMED"
REFUTED = "REFUTED"
INSUFFICIENT = "INSUFFICIENT"
# The fact is as claimed, but it is not a weakness on this response: CSP missing
# from a JSON body, HSTS missing over plain HTTP, a Unix timestamp. Decided like a
# refutation, worded differently, because the scanner was not wrong about the
# header -- it was wrong that it matters.
NOT_APPLICABLE = "NOT APPLICABLE"
SETTLED = (CONFIRMED, REFUTED, NOT_APPLICABLE)

# Findings say "CSP" and "HSTS" far more often than the full header name, so the
# abbreviations have to resolve or the check silently never fires.
HEADER_ALIASES = {
    "csp": "content-security-policy",
    "hsts": "strict-transport-security",
    "xfo": "x-frame-options",
    "x-frame options": "x-frame-options",
    "nosniff": "x-content-type-options",
    "content type options": "x-content-type-options",
    "referrer policy": "referrer-policy",
    "permissions policy": "permissions-policy",
    "content security policy": "content-security-policy",
    "strict transport security": "strict-transport-security",
    "strict-transport": "strict-transport-security",
    "anti-clickjacking": "x-frame-options",
    "clickjacking": "x-frame-options",
    "frameable": "x-frame-options",
    "permissions policy": "permissions-policy",
    "feature policy": "permissions-policy",
}

# Headers that only do anything on a document the browser renders. Absent from a
# JSON body, an image or a redirect, they are not a weakness.
DOCUMENT_ONLY = {"content-security-policy", "x-frame-options", "permissions-policy", "referrer-policy"}

SECURITY_HEADERS = {
    "x-frame-options": "X-Frame-Options",
    "content-security-policy": "Content-Security-Policy",
    "strict-transport-security": "Strict-Transport-Security",
    "x-content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
}

_MISSING_WORDS = re.compile(
    r"\b(missing|absent|not\s+set|not\s+present|not\s+enforced|no\b|lacks?|without|fails?\s+to\s+set)\b", re.I
)


def _result(status, verifier, detail, exchange=None, evidence="", basis=""):
    return {
        "status": status,
        "verifier": verifier,
        "detail": detail,
        "exchange_id": (exchange or {}).get("id", ""),
        "evidence": evidence[:300],
        # What the check read: one bound exchange, a set of them, the string a
        # scanner captured, or a timing the scanner measured. Shown to the reader,
        # because "checked against the response" and "checked against the
        # scanner's note" are not the same strength of proof.
        "basis": basis or ("exchange" if exchange else "evidence"),
    }


def _title(finding):
    return f"{(finding or {}).get('title','')} {(finding or {}).get('description','')}".lower()


def _claim(finding):
    """The title alone. Class detection reads this, not the description: scanner
    descriptions are boilerplate that mention every header and the word "no" in
    passing, and a CSP-wildcard finding must not be read as a missing-CSP claim
    because its description says what happens when the header is not set."""
    return str((finding or {}).get("title") or "").lower()


def _ctype(ex):
    return ((em.header(ex, "content-type") or [""])[0] or "").lower()


def _is_document(ex):
    return bool(re.search(r"text/html|application/xhtml|image/svg", _ctype(ex)))


def _body(ex):
    return ((ex.get("response") or {}).get("body")) or ""


def _scheme(finding, ex):
    """http or https, from the request line if absolute, else the finding's URL."""
    target = ((ex or {}).get("request") or {}).get("target", "") or ""
    for raw in (target, str((finding or {}).get("affected_url") or "")):
        m = re.match(r"^(https?)://", raw.strip(), re.I)
        if m:
            return m.group(1).lower()
    return ""


_SCANNER_FIELD = re.compile(r"^(Evidence|Attack|Other info|Parameter):[ \t]*(.+)$", re.M)


def scanner_field(finding, name):
    """A field the importer wrote above the exchange (ZAP: Evidence, Attack, Other
    info). The scanner's own record of what it matched -- evidence in its own
    right, not the model's paraphrase."""
    for m in _SCANNER_FIELD.finditer(str((finding or {}).get("evidence") or "")):
        if m.group(1).lower() == name.lower():
            return m.group(2).strip()
    return ""


def _complete(body):
    """False when the importer cut the body to an excerpt: absence in an excerpt
    is not absence in the response."""
    return not _EXCERPT_MARKER.search(body or "")


# --- individual verifiers, each scoped to one exchange ------------------------

def _named_header(title):
    hyphenated = title.replace(" ", "-")
    for key in SECURITY_HEADERS:
        if key in hyphenated:
            return key
    for alias, key in HEADER_ALIASES.items():
        if re.search(rf"\b{re.escape(alias)}\b", title):
            return key
    return None


def verify_missing_header(finding, ex):
    """A header claimed absent: absent, present, or absent where it does nothing."""
    title = _claim(finding)
    target = _named_header(title)
    frame_claim = bool(re.search(r"frameable|clickjack", title))
    if not target or not (_MISSING_WORDS.search(title) or frame_claim):
        return None
    resp = ex.get("response") or {}
    if not resp:
        return _result(INSUFFICIENT, "missing_header",
                       "The bound exchange has no response, so header absence cannot be established.", ex)

    name = SECURITY_HEADERS.get(target, target)
    values = em.header(ex, target)
    status = resp.get("status", 0)
    body = _body(ex)

    if target == "strict-transport-security" and _scheme(finding, ex) == "http":
        return _result(NOT_APPLICABLE, "missing_header",
                       "HSTS is ignored on a plain-HTTP response, so its absence here is not a weakness. "
                       "The header belongs on the HTTPS origin.", ex)
    if target == "strict-transport-security" and values and re.search(r"max-age\s*=\s*\"?0+\b", values[0]):
        return _result(CONFIRMED, "missing_header",
                       f"{name} is sent with max-age=0, which tells browsers to forget it.", ex, f"{name}: {values[0]}")
    if values:
        return _result(REFUTED, "missing_header",
                       f"{name} is claimed missing but is present on this response.",
                       ex, f"{name}: {values[0]}")
    if target == "x-frame-options":
        csp = " ".join(em.header(ex, "content-security-policy")).lower()
        if "frame-ancestors" in csp:
            fa = re.search(r"frame-ancestors[^;]*", csp).group(0)
            return _result(REFUTED, "missing_header",
                           "X-Frame-Options is absent, but the CSP frame-ancestors directive provides the "
                           "same protection and takes precedence.", ex, fa)

    no_body = not body.strip()
    if 300 <= status < 400 and no_body:
        return _result(NOT_APPLICABLE, "missing_header",
                       f"This is a {status} redirect with no body; {name} has nothing to protect here.", ex)
    if status in (204, 304):
        return _result(NOT_APPLICABLE, "missing_header", f"A {status} response has no body to protect.", ex)
    if target in DOCUMENT_ONLY and _ctype(ex) and not _is_document(ex):
        return _result(NOT_APPLICABLE, "missing_header",
                       f"{name} only acts on documents a browser renders; this response is "
                       f"{_ctype(ex).split(';')[0]}, so its absence is not a weakness here.", ex)
    if target in DOCUMENT_ONLY and not _ctype(ex) and no_body:
        return _result(INSUFFICIENT, "missing_header",
                       "The response has no content type and no body, so whether the header applies "
                       "cannot be told.", ex)
    return _result(CONFIRMED, "missing_header", f"{name} is absent from this response.", ex)


_SENSITIVE_COOKIE = re.compile(
    r"(sess|sid|auth|token|jwt|bearer|login|remember|csrf|xsrf|identity|account|user|refresh|"
    r"connect\.|asp\.net_|jsession|phpsess|laravel|ci_session|_session|\bid\b)", re.I)
_BENIGN_COOKIE = re.compile(
    r"^(lang|language|locale|theme|currency|tz|timezone|consent|cookie_?consent|_ga\w*|_gid|_gat\w*|"
    r"_fbp|_hj\w*|ab_?test\w*|utm_\w+|dark_?mode|font\w*|sidebar\w*)$", re.I)


def _cookie_name(c):
    return (c.split("=", 1)[0] or "").strip()


def _has_attr(cookie, flag):
    return bool(re.search(rf"(^|;)\s*{flag}\b", cookie, re.I))


def verify_cookie_flags(finding, ex):
    """A cookie attribute claimed missing, checked on the cookies this response sets.

    Which cookie matters: a session cookie without HttpOnly is a finding, a
    language preference without it is a footnote. The check names the cookie it
    judged, and holds rather than decides when only low-value cookies are bare.
    """
    title = _claim(finding).replace("-", "")
    if "cookie" not in title or not (_MISSING_WORDS.search(title) or "flag set" in title):
        return None
    flags = [f for f in ("secure", "httponly", "samesite") if f in title]
    if not flags:
        return None

    cookies = em.header(ex, "set-cookie")
    if not cookies:
        return _result(INSUFFICIENT, "cookie_flags",
                       "This response sets no cookie, so its attributes cannot be checked.", ex)
    named = str(finding.get("parameter") or "").strip()
    if named and named.upper() != "N/A":
        own = [c for c in cookies if _cookie_name(c).lower() == named.lower()]
        cookies = own or cookies

    flag = flags[0]
    label = {"secure": "Secure", "httponly": "HttpOnly", "samesite": "SameSite"}[flag]
    bare = [c for c in cookies if not _has_attr(c, flag)]
    if not bare:
        return _result(REFUTED, "cookie_flags",
                       f"The cookie is claimed to lack {label}, but every cookie set here has it.",
                       ex, cookies[0])
    if flag == "secure" and _scheme(finding, ex) == "http":
        return _result(INSUFFICIENT, "cookie_flags",
                       "The site was tested over plain HTTP, where the Secure flag cannot be honoured; "
                       "the underlying issue is the lack of HTTPS.", ex, bare[0])
    names = [_cookie_name(c) for c in bare]
    sensitive = [n for n in names if _SENSITIVE_COOKIE.search(n) and not _BENIGN_COOKIE.match(n)]
    if sensitive:
        return _result(CONFIRMED, "cookie_flags",
                       f"{', '.join(sensitive[:3])} is set without {label}, and its name marks it as a "
                       "session or authentication cookie.", ex, next(c for c in bare if _cookie_name(c) in sensitive))
    if all(_BENIGN_COOKIE.match(n) for n in names):
        return _result(INSUFFICIENT, "cookie_flags",
                       f"Only {', '.join(names[:3])} lacks {label}. It looks like a preference or analytics "
                       "cookie, so whether this matters depends on what it holds.", ex, bare[0])
    return _result(CONFIRMED, "cookie_flags",
                   f"{', '.join(names[:3])} is set without {label}.", ex, bare[0])


def verify_cors(finding, ex):
    title = _claim(finding)
    if not any(k in title for k in ("cors", "access-control", "cross-origin", "cross-domain misconfig")):
        return None

    origin = em.header(ex, "access-control-allow-origin")
    creds = em.header(ex, "access-control-allow-credentials")
    if not origin:
        asked = (em.request_header(ex, "origin") or [""])[0].strip()
        own = ((em.request_header(ex, "host") or [""])[0]).split(":")[0].lower()
        status = (ex.get("response") or {}).get("status", 0)
        # The named special cases (null, a subdomain, a sloppy pattern) need that
        # very origin tried; any other foreign origin would not show them.
        special = re.search(r"\bnull\b|subdomain|regex|prefix|suffix", title) and asked.lower() != "null"
        foreign = asked and own and re.sub(r"^\w+://", "", asked).split(":")[0].lower() != own
        if foreign and not special and 200 <= status < 300:
            return _result(REFUTED, "cors",
                           f"The request came from another origin ({asked[:80]}) and the response grants it "
                           "nothing, so a browser will not let that site read it.", ex, f"Origin: {asked[:80]}")
        return _result(INSUFFICIENT, "cors",
                       "This response sets no Access-Control-Allow-Origin.", ex)

    wildcard = any(v.strip() == "*" for v in origin)
    creds_true = any(v.strip().lower() == "true" for v in creds)
    sent = em.request_header(ex, "origin")
    reflected = bool(sent) and any(v.strip() == sent[0].strip() for v in origin)
    null_origin = any(v.strip().lower() == "null" for v in origin)

    if reflected and creds_true:
        return _result(CONFIRMED, "cors",
                       "The request's Origin is echoed back in Access-Control-Allow-Origin with credentials "
                       "enabled, so any site can read this response with the user's session.",
                       ex, f"Origin: {sent[0]} -> {origin[0]}")
    if null_origin and creds_true:
        return _result(CONFIRMED, "cors",
                       "The null origin is trusted with credentials; a sandboxed iframe can send it.",
                       ex, origin[0])
    if wildcard and creds_true:
        return _result(INSUFFICIENT, "cors",
                       "Wildcard origin with credentials enabled: browsers refuse this combination, so no "
                       "credentialed read is possible as configured.", ex, f"{origin[0]} / credentials: {creds[0]}")
    if wildcard:
        return _result(INSUFFICIENT, "cors",
                       "Access-Control-Allow-Origin is a wildcard without credentials. Any site can read "
                       "the response, which matters only if the data is not public.", ex, origin[0])
    if reflected:
        return _result(INSUFFICIENT, "cors",
                       "The request's Origin is echoed back, but credentials are not enabled, so only "
                       "public data is readable.", ex, f"Origin: {sent[0]} -> {origin[0]}")
    own = ((em.request_header(ex, "host") or [""])[0]).split(":")[0].lower()
    allowed = re.sub(r"^\w+://", "", origin[0].strip()).split(":")[0].lower()
    if not sent and (not own or allowed != own):
        # Without the Origin that was sent, an echo and a fixed value look the same.
        return _result(INSUFFICIENT, "cors",
                       f"The response allows {origin[0].strip()[:80]}, but the request does not show which Origin was "
                       "sent, so this may be a fixed value or an echo.", ex, origin[0])
    if sent or re.search(r"wildcard|arbitrary|any origin|reflect|misconfig", title):
        return _result(REFUTED, "cors",
                       "A permissive policy is claimed, but this response allows a fixed origin and neither "
                       "uses a wildcard nor reflects the requesting origin.", ex, origin[0])
    return _result(INSUFFICIENT, "cors", "CORS headers present but they do not settle the claim.", ex)


_CTX_SCRIPT = "inside a script block"
_CTX_ATTR = "inside an HTML attribute"
_CTX_HTML = "in the HTML body"
_CTX_TEXT = "in a non-HTML response"

_PAYLOAD = re.compile(
    r"(<script[^>]*>.*?</script>|<img[^>]+on\w+\s*=[^>]*>|<svg[^>]+on\w+\s*=[^>]*>|javascript:[^\s\"'<>]+|['\"][^'\"]*\balert\s*\()",
    re.I | re.S,
)


def _context_of(body, payload):
    """Where in the response the payload landed."""
    idx = body.lower().find(payload.lower())
    if idx < 0:
        return None
    before = body[:idx]
    open_script = before.lower().rfind("<script")
    close_script = before.lower().rfind("</script>")
    if open_script > close_script:
        return _CTX_SCRIPT
    tag_open = before.rfind("<")
    tag_close = before.rfind(">")
    if tag_open > tag_close:
        return _CTX_ATTR
    return _CTX_HTML


def verify_reflection(finding, ex):
    title = _claim(finding)
    if not re.search(r"\b(reflect\w*|xss|cross[- ]site scripting)\b", title) or "redirect" in title:
        return None         # Burp's "Open redirection (reflected)" is about where a redirect goes.

    req = ex.get("request") or {}
    resp = ex.get("response") or {}
    if not resp:
        return _result(INSUFFICIENT, "reflection", "The bound exchange has no response.", ex)

    body = resp.get("body") or ""
    # Only payloads submitted in THIS request count. The previous version searched
    # the whole submission, so a payload from a later request looked reflected here.
    submitted = " ".join(
        [req.get("target", ""), req.get("body", ""), unquote_plus(req.get("body", ""))]
        + [v for vs in (req.get("params") or {}).values() for v in vs]
    )
    payloads = list(dict.fromkeys(_PAYLOAD.findall(submitted)))
    if not payloads:
        return _result(INSUFFICIENT, "reflection",
                       "This request submits no recognisable payload, so reflection cannot be checked.", ex)

    for p in payloads:
        ctx = _context_of(body, p)
        if ctx:
            executable = ctx in (_CTX_SCRIPT, _CTX_ATTR) or p.lower().startswith("<script")
            if not (resp.get("headers") or {}).get("content-type"):
                ctype = ""
            else:
                ctype = (resp["headers"]["content-type"][0] or "").lower()
            if ctype and "html" not in ctype:
                return _result(INSUFFICIENT, "reflection",
                               f"The payload is returned verbatim, but the response is {ctype.split(';')[0]}, "
                               "so it is reflection without an executable context.", ex, p[:120])
            if executable:
                return _result(CONFIRMED, "reflection",
                               f"The payload is returned unencoded {ctx}, which is an executable context.",
                               ex, p[:120])
            return _result(INSUFFICIENT, "reflection",
                           f"The payload is returned unencoded {ctx}. Reflection is demonstrated; "
                           "execution in a browser is not, and needs a proof of concept.", ex, p[:120])

    for p in payloads:
        for form in (
            p.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"),
            p.replace("<", "%3C").replace(">", "%3E"),
            p.replace("<", "\\u003c").replace(">", "\\u003e"),
        ):
            if form != p and form.lower() in body.lower():
                return _result(REFUTED, "reflection",
                               "The payload is returned encoded rather than raw, which is what a response "
                               "that handles the input correctly does.", ex, form[:120])
    return _result(INSUFFICIENT, "reflection",
                   "A payload was submitted but does not appear in this response.", ex)


ID_KEY = re.compile(r"(?i:(?:^|_)(?:id|uid|user|account|order|doc|file|obj))|[a-z0-9]I[dD]$")
ID_SEGMENT = re.compile(r"/(\d{1,12}|[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12})(?:/|$)")


def _principal(ex):
    """Whatever identifies the caller. Not authentication -- just enough to tell
    two requests apart, which is all the access-control check needs."""
    for name in ("authorization", "cookie", "x-api-key"):
        vals = em.request_header(ex, name)
        if vals:
            # Whole value: two users' tokens from one application share their first
            # sixty characters or more, and cut there they looked like one caller.
            return f"{name}:{vals[0]}"
    return ""


def _object_ref(ex):
    """The object being addressed: an id-like parameter, or the path itself."""
    req = ex.get("request") or {}
    for key, vals in (req.get("params") or {}).items():
        if ID_KEY.search(key) and vals:
            return f"{key}={vals[0]}"
    m = ID_SEGMENT.search(req.get("path") or "")
    return f"path:{m.group(1)}" if m else ""


def verify_access_control(finding, exchanges):
    """An access-control claim is about a RELATIONSHIP between exchanges.

    This one deliberately does not take a bound exchange. Headers and reflection are
    properties of a single response, so binding to one is right; "principal A
    reached principal B's object" is a property of a SET, and asking which single
    exchange it belongs to has no answer -- both of them, or neither.

    A 200 proves nothing alone. It may be the authorised baseline, a login page, an
    error rendered with status 200, a public object, or the same caller fetching
    their own record. What the claim needs is: one caller, two different objects,
    both retrieved, different content back.
    """
    title = _claim(finding)
    if access_matrix.MARK in str((finding or {}).get("evidence") or ""):
        return None         # Two accounts on purpose; read by the matrix's own check.
    if not re.search(
        r"\b(idor|bola|broken (object|function) level|unauthori[sz]ed access|access control|"
        r"privilege escalation|authenticat\w* bypass)\b", title):
        return None

    usable = [e for e in exchanges if (e.get("request") and e.get("response"))]
    if not usable:
        return _result(INSUFFICIENT, "access_control",
                       "The evidence contains no complete request/response pair.")

    # Group by caller, then look for one caller touching two distinct objects.
    by_principal = {}
    for e in usable:
        by_principal.setdefault(_principal(e), []).append(e)

    denied = []
    for principal, group in by_principal.items():
        if not principal:
            continue
        seen = {}
        for e in group:
            obj = _object_ref(e)
            status = (e["response"] or {}).get("status", 0)
            if not obj:
                continue
            if 200 <= status < 300:
                seen[obj] = e
            elif status in (401, 403):
                denied.append((obj, status))

        if len(seen) >= 2:
            objs = list(seen.items())
            for i in range(len(objs)):
                for j in range(i + 1, len(objs)):
                    (oa, ea), (ob, eb) = objs[i], objs[j]
                    ba = ((ea["response"] or {}).get("body") or "").strip()
                    bb = ((eb["response"] or {}).get("body") or "").strip()
                    if ba and bb and ba != bb:
                        return _result(CONFIRMED, "access_control",
                                       f"One caller retrieved two different objects ({oa} and {ob}) and "
                                       "received different content for each, which is the pattern this "
                                       "finding claims.", ea, f"{oa} vs {ob}")
            return _result(INSUFFICIENT, "access_control",
                           "The same caller retrieved several objects, but the responses are identical, "
                           "so no protected content belonging to another principal is shown.", None)

    # Every cross-object attempt was refused: the claim is contradicted.
    successes = [e for e in usable if 200 <= (e["response"] or {}).get("status", 0) < 300]
    if denied and len(successes) <= 1:
        codes = ", ".join(str(c) for _, c in denied)
        return _result(REFUTED, "access_control",
                       f"The claim is that access succeeded, but every request for another object was "
                       f"refused ({codes}). The successful response is the caller's own baseline.")

    if successes:
        return _result(INSUFFICIENT, "access_control",
                       "A successful response alone does not establish an access-control failure: it may be "
                       "the authorised baseline, a public object, or the caller's own record. Evidence needs "
                       "one caller retrieving another principal's object.")

    return _result(INSUFFICIENT, "access_control",
                   "No successful response, so unauthorised access is not demonstrated.")


def verify_access_matrix(finding, exchanges):
    """A finding from the access matrix: the two stored answers are compared again.

    Who may open the page is the tester's statement and is taken as given. What is
    checked is the fact it rests on, that both accounts received the same content.
    """
    got = access_matrix.reread(str((finding or {}).get("evidence") or ""))
    if not got:
        return None
    allowed, other, score = got
    if score >= access_matrix.SAME:
        return _result(CONFIRMED, "access_matrix",
                       f"{other} received the same content as {allowed}, on a page the tester marked as not meant for {other}.",
                       None, f"{round(score * 100)}% of the stored content matches", basis="exchanges")
    return _result(INSUFFICIENT, "access_matrix",
                   f"The stored parts of the two answers match only {round(score * 100)}%, so the comparison cannot be repeated from them.")


def verify_directory_listing(finding, ex):
    title = _claim(finding)
    if not any(k in title for k in ("directory listing", "directory browsing", "autoindex", "index of")):
        return None
    resp = ex.get("response") or {}
    body = _body(ex)
    if not resp:
        return _result(INSUFFICIENT, "directory_listing", "The bound exchange has no response.", ex)
    if re.search(r"<title>\s*Index of|<h1>\s*Index of|Directory listing for", body, re.I):
        entries = len(re.findall(r'<a\s+href="[^"]+"', body, re.I))
        if entries <= 1:
            return _result(CONFIRMED, "directory_listing",
                           "An index page is present but lists no files, which bears on severity.", ex)
        return _result(CONFIRMED, "directory_listing", f"An index page listing {entries} entries.", ex)
    status = resp.get("status", 0)
    if status in (401, 403, 404) or (body.strip() and _complete(body)):
        return _result(REFUTED, "directory_listing",
                       f"The response ({status}) is not a directory index.", ex)
    return _result(INSUFFICIENT, "directory_listing", "No index page in this response.", ex)


# --- classes the structured evidence model made possible ----------------------
#
# Each of these needs something the old text-search could not reach: the request
# that produced a response, or the relationship between two exchanges. They are
# short because the parsing is done; that is the point of having done it.


def verify_open_redirect(finding, ex):
    """A redirect claim: the Location must actually be attacker-controlled.

    Needs the request, not just the response -- the question is whether a value the
    caller supplied ended up in Location, and a response alone cannot answer that.
    """
    title = _claim(finding)
    if not re.search(r"\b(open redirect(ion)?|unvalidated redirect|url redirection)\b", title) or "dom-based" in title:
        return None

    resp = ex.get("response") or {}
    status = resp.get("status", 0)
    location = em.header(ex, "location")
    offered = " ".join(v for vs in ((ex.get("request") or {}).get("params") or {}).values() for v in vs)
    offered += " " + unquote_plus((ex.get("request") or {}).get("body") or "")
    if not location and status in (400, 422) and re.search(r"(?:^|[\s=])(?:https?:)?//[\w.-]+", offered):
        return _result(REFUTED, "open_redirect",
                       f"The off-site address was rejected ({status}) and no redirect was issued.", ex)
    if not location:
        return _result(INSUFFICIENT, "open_redirect",
                       "This response sets no Location header.", ex)
    if not (300 <= status < 400):
        return _result(INSUFFICIENT, "open_redirect",
                       f"Location is present but the status is {status}, so no redirect was issued.", ex)

    target = location[0].strip()
    req = ex.get("request") or {}
    supplied = [v for vs in (req.get("params") or {}).values() for v in vs]
    supplied += re.findall(r"=([^&\s]+)", req.get("body") or "")

    host = ((em.request_header(ex, "host") or [""])[0] or "").split(":")[0].lower()
    if not host:
        m = re.match(r"^https?://([^/:]+)", req.get("target", "") or "", re.I)
        host = m.group(1).lower() if m else ""
    loc = re.match(r"^(?:https?:)?//([^/:?#]+)", target, re.I)
    external = bool(loc) and (not host or loc.group(1).lower() != host)
    controlled = any(
        val and (val in target or _unquote(val) in target)
        for val in supplied
        if len(val) > 3
    )

    if external and controlled:
        return _result(CONFIRMED, "open_redirect",
                       "A caller-supplied value appears in a Location pointing off-site.",
                       ex, f"{status} -> {target[:120]}")
    if external and not controlled:
        return _result(INSUFFICIENT, "open_redirect",
                       "The redirect leaves the site, but no request parameter matches the target, so "
                       "caller control is not shown.", ex, target[:120])
    if controlled and not external:
        return _result(REFUTED, "open_redirect",
                       "The redirect target is caller-influenced but stays on this host, which is not an "
                       "open redirect.", ex, target[:120])
    return _result(REFUTED, "open_redirect",
                   "The redirect is to a fixed same-site location.", ex, target[:120])


def _unquote(v):
    from urllib.parse import unquote
    try:
        return unquote(v)
    except Exception:
        return v


def verify_jwt_alg_none(finding, ex):
    """A JWT algorithm claim, checked by decoding the token's own header."""
    title = _claim(finding)
    if not re.search(r"\bjwt\b|json web token|\balg\b", title):
        return None

    blob = " ".join(
        [ex.get("raw", "")]
    )
    tokens = re.findall(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.?[A-Za-z0-9_-]*", blob)
    if not tokens:
        return _result(INSUFFICIENT, "jwt_alg", "No JWT appears in this exchange.", ex)

    import base64
    import json as _json

    for tok in tokens:
        head_b64 = tok.split(".")[0]
        try:
            pad = head_b64 + "=" * (-len(head_b64) % 4)
            header = _json.loads(base64.urlsafe_b64decode(pad).decode("utf-8", "replace"))
        except Exception:
            continue
        alg = str(header.get("alg", "")).lower()
        if not alg:
            continue
        if alg == "none":
            return _result(CONFIRMED, "jwt_alg",
                           "The token's own header declares alg: none, so its signature is not checked.",
                           ex, f"header: {header}")
        if "none" in title or "unsigned" in title:
            return _result(REFUTED, "jwt_alg",
                           f"The claim is that the token is unsigned, but its header declares alg: {header.get('alg')}.",
                           ex, f"header: {header}")
        return _result(INSUFFICIENT, "jwt_alg",
                       f"The token declares alg: {header.get('alg')}. Whether it is verified cannot be "
                       "determined from the token alone.", ex, f"header: {header}")
    return _result(INSUFFICIENT, "jwt_alg", "A JWT-shaped string is present but its header could not be decoded.", ex)


def verify_cacheable_sensitive(finding, ex):
    """A response carrying a session may not be cached. Needs both directions."""
    title = _claim(finding)
    if not re.search(r"\bcache\w*|cacheable\b", title):
        return None

    resp = ex.get("response") or {}
    if not resp:
        return _result(INSUFFICIENT, "cacheable", "The bound exchange has no response.", ex)

    cache = " ".join(em.header(ex, "cache-control")).lower()
    pragma = " ".join(em.header(ex, "pragma")).lower()
    # Only no-store (and, for shared caches, private) prevents storage. no-cache
    # does not: RFC 9111 lets a cache store the response and reuse it after
    # revalidation. Treating no-cache as "prevented" refuted exactly the case
    # scanners raise ("Re-examine Cache-control Directives").
    prevented = any(d in cache for d in ("no-store", "private"))
    revalidate_only = "no-cache" in cache or "no-cache" in pragma

    authenticated = bool(em.request_header(ex, "authorization") or em.request_header(ex, "cookie"))
    sets_session = any(
        re.search(r"\b(session|sid|jsessionid|phpsessid|auth|token)\b", c, re.I)
        for c in em.header(ex, "set-cookie")
    )

    if prevented:
        return _result(REFUTED, "cacheable",
                       f"The response prevents caching ({cache or pragma}).", ex)
    if revalidate_only:
        return _result(INSUFFICIENT, "cacheable",
                       "The response sets no-cache, which still permits a cache to store it (it must "
                       "revalidate before reuse). That is weaker than no-store, but nothing here shows "
                       "a stored copy being served to another user.", ex,
                       f"cache-control: {cache or 'absent'}; pragma: {pragma or 'absent'}")
    if authenticated or sets_session:
        return _result(CONFIRMED, "cacheable",
                       "The response carries authenticated content and sets no directive preventing "
                       "storage, so a shared cache may retain it.", ex,
                       f"cache-control: {cache or 'absent'}")
    return _result(INSUFFICIENT, "cacheable",
                   "No caching directive, but nothing shows the content is user-specific, so this may be "
                   "correctly cacheable.", ex)


_SQL_ERROR = re.compile(
    r"(You have an error in your SQL syntax|ORA-\d{5}|SQLSTATE\[\w+\]|PG::\w+Error|psycopg2\.\w+|SQLite3?::|"
    r"Unclosed quotation mark after the character string|quoted string not properly terminated|"
    r"syntax error at or near|Microsoft OLE DB Provider for SQL Server|ODBC SQL Server Driver|"
    r"Warning: mysqli?_|valid MySQL result|PostgreSQL query failed|SQLITE_ERROR)",
    re.I,
)

_STACK_MARKERS = re.compile(
    r"(Traceback \(most recent call last\)|\bat [\w.$]+\([\w.]+:\d+\)|"
    r"\w+Exception\b|\w+Error:\s|Warning: \w+\(\)|"
    r"ORA-\d{5}|SQLSTATE\[|You have an error in your SQL syntax|"
    r"System\.\w+Exception|org\.springframework|java\.lang\.|"
    r"in /\w[\w/]*\.php on line \d+)",
)


# Written by scan_import when a long body is cut down to an excerpt.
_EXCERPT_MARKER = re.compile(r"\[(?:excerpt|truncated): [\d,]+ (?:of|chars)")


def verify_error_disclosure(finding, ex):
    """A verbose-error claim: the response body must actually contain one."""
    title = _claim(finding)
    # Error and debug output only. A bare "information disclosure" also covers
    # storage contents, comments and version strings; claiming those meant
    # refuting them for lacking a stack trace they were never about.
    if not re.search(r"\b(stack trace|error (message|disclosure)|verbose error|debug (output|information)|"
                     r"exception (message|disclosure))", title):
        return None
    if re.search(r"enumerat|login|authentication|sign.?in", title):
        # "Distinct login error messages" is account enumeration, a comparison of
        # two answers, not a trace in one.
        return None

    body = ((ex.get("response") or {}).get("body")) or ""
    if not body.strip():
        return _result(INSUFFICIENT, "error_disclosure", "The bound exchange has no response body.", ex)

    m = _STACK_MARKERS.search(body)
    if m:
        return _result(CONFIRMED, "error_disclosure",
                       "The response body contains an interpreter or framework error trace.",
                       ex, m.group(0)[:120])
    if _EXCERPT_MARKER.search(body):
        # Imported scanner evidence carries part of a long body. Absence in an
        # excerpt is not absence in the response.
        return _result(INSUFFICIENT, "error_disclosure",
                       "Only an excerpt of the response body is available and it carries no recognisable "
                       "trace; the full body may.", ex)
    status = (ex.get("response") or {}).get("status", 0)
    if _SQL_ERROR.search(body) or re.search(r"\b(stack|trace|line \d+|\.java|\.py\b|\.php\b|debug)", body, re.I):
        return _result(INSUFFICIENT, "error_disclosure",
                       "The body carries diagnostic-looking text that does not match a known trace format.", ex)
    return _result(REFUTED, "error_disclosure",
                   f"The {status or ''} response body is a generic message with no trace, query, path or "
                   "version in it, so nothing is disclosed.".replace("  ", " "), ex)


def verify_session_fixation(finding, exchanges):
    """Set-level: the session identifier must CHANGE across authentication.

    Cannot be answered by one exchange. The claim is about what happened between
    two of them, which is only checkable now that they are ordered and parsed.
    """
    title = _claim(finding)
    if not re.search(r"session fixation|session (id|identifier) (not )?(re)?generat", title):
        return None

    def session_of(e):
        for c in em.header(e, "set-cookie"):
            m = re.match(r"\s*([\w.-]*(?:session|sid|jsessionid|phpsessid)[\w.-]*)\s*=\s*([^;]+)", c, re.I)
            if m:
                return m.group(1), m.group(2).strip()
        return None, None

    def is_login(e):
        req = e.get("request") or {}
        path = (req.get("path") or "").lower()
        body = (req.get("body") or "").lower()
        return "login" in path or "signin" in path or "auth" in path or "password=" in body

    def submits_credentials(e):
        req = e.get("request") or {}
        return req.get("method") == "POST" and (is_login(e) or re.search(r"pass(word|wd)?=", req.get("body") or "", re.I))

    issued = [(i, *session_of(e), e) for i, e in enumerate(exchanges)]
    issued = [t for t in issued if t[1]]
    if len(issued) < 2:
        return _result(INSUFFICIENT, "session_fixation",
                       "Fewer than two session cookies were issued in this evidence, so a change across "
                       "authentication cannot be observed.")

    # The authentication step is the request that submits credentials; fetching
    # the login page is not it, and treating it as such leaves no "before".
    login_idx = next((i for i, e in enumerate(exchanges) if submits_credentials(e)), None)
    if login_idx is None:
        login_idx = next((i for i, e in enumerate(exchanges) if is_login(e)), None)
    if login_idx is None:
        return _result(INSUFFICIENT, "session_fixation",
                       "No authentication request is present, so there is nothing to compare across.")

    before = [t for t in issued if t[0] < login_idx]
    after = [t for t in issued if t[0] >= login_idx]
    if not before or not after:
        return _result(INSUFFICIENT, "session_fixation",
                       "The evidence does not contain a session cookie both before and after the "
                       "authentication request.")

    if before[-1][2] == after[0][2]:
        return _result(CONFIRMED, "session_fixation",
                       f"The {before[-1][1]} value is unchanged across authentication, so a session fixed "
                       "before login remains valid after it.", after[0][3], before[-1][2][:60])
    return _result(REFUTED, "session_fixation",
                   f"The {before[-1][1]} value is regenerated at authentication, which is the correct "
                   "behaviour.", after[0][3])


_RATE_MIN = 10
_LOCKOUT_TEXT = re.compile(r"too many|locked|lockout|try again (later|in)|rate.?limit|captcha|slow down", re.I)


def verify_rate_limiting(finding, exchanges):
    """Set-level: repeated attempts must eventually be refused.

    A 401 for a wrong password is the attempt being processed, not throttled, so
    it counts toward the absence of a limit. Throttling shows as 429, a lockout
    message, or a captcha. Fewer than ten attempts shows nothing either way: most
    limits sit above that.
    """
    title = _claim(finding)
    if not re.search(r"rate limit|brute[- ]?force|account lockout|throttl|credential stuffing", title):
        return None

    usable = [e for e in exchanges if e.get("request") and e.get("response")]
    groups = {}
    for e in usable:
        req = e["request"]
        groups.setdefault((req["method"], req["path"]), []).append(e)
    if not groups:
        return _result(INSUFFICIENT, "rate_limiting", "No complete request/response pairs in the evidence.")
    (method, path), group = max(groups.items(), key=lambda kv: len(kv[1]))
    codes = [(g["response"] or {}).get("status", 0) for g in group]
    throttled = [g for g in group if (g["response"] or {}).get("status") == 429
                 or _LOCKOUT_TEXT.search((g["response"] or {}).get("body") or "")]
    if throttled:
        return _result(REFUTED, "rate_limiting",
                       f"{method} {path} was repeated {len(group)} times and attempt "
                       f"{group.index(throttled[0]) + 1} was throttled, so a limit is enforced.",
                       group[0], f"statuses: {codes}")
    if len(group) < _RATE_MIN:
        return _result(INSUFFICIENT, "rate_limiting",
                       f"{method} {path} appears {len(group)} time(s). Most limits sit above that, so "
                       f"at least {_RATE_MIN} attempts are needed to show there is none.", group[0])
    if all(c < 500 for c in codes):
        return _result(CONFIRMED, "rate_limiting",
                       f"{method} {path} was repeated {len(group)} times and every attempt was processed "
                       f"({', '.join(sorted({str(c) for c in codes}))}), with no throttling, lockout or captcha.",
                       group[0], f"statuses: {codes}", basis="exchanges")
    return _result(INSUFFICIENT, "rate_limiting", "Server errors among the attempts muddy the result.", group[0])


# --- classes scanners raise most often -----------------------------------------

_VERSION = re.compile(r"\d+\.\d+(?:\.\d+)*|/\d+\b")
_DISCLOSING_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator",
                       "x-runtime", "x-version")


def verify_version_disclosure(finding, ex):
    """A banner claim: the header carries a product and version, or it does not.

    Runs on the scanner's captured string when there is no exchange (ZAP JSON
    reports only the matched text), labelled as such.
    """
    title = _claim(finding)
    if not re.search(r"server leaks|leaks? (version|information)|version (disclosure|information|leak)|"
                     r"x-powered-by|banner|server header|aspnet.?version|technology disclosure", title):
        return None
    if "x-powered-by" in title:
        names = ("x-powered-by",)
    elif "aspnet" in title:
        names = ("x-aspnet-version", "x-aspnetmvc-version")
    elif "server" in title:
        names = ("server",)
    else:
        names = _DISCLOSING_HEADERS
    wants_version = "version" in title and "x-powered-by" not in title

    if ex is None:
        captured = scanner_field(finding, "Evidence") or str(finding.get("evidence") or "").strip()
        if captured and "\n" not in captured and len(captured) < 160 and _VERSION.search(captured):
            return _result(CONFIRMED, "version_disclosure",
                           f"The scanner captured \"{captured}\", which names a product version.",
                           None, captured, basis="scanner capture")
        return None

    if not (ex.get("response") or {}):
        return _result(INSUFFICIENT, "version_disclosure", "The bound exchange has no response.", ex)
    found = [(n, v) for n in names for v in em.header(ex, n)]
    if not found:
        return _result(REFUTED, "version_disclosure",
                       f"The response carries no {'/'.join(n.title() for n in names[:2])} header.", ex)
    versioned = [(n, v) for n, v in found if _VERSION.search(v)]
    if versioned:
        n, v = versioned[0]
        return _result(CONFIRMED, "version_disclosure", f"{n.title()} discloses \"{v}\".", ex, f"{n}: {v}")
    n, v = found[0]
    if wants_version:
        return _result(REFUTED, "version_disclosure",
                       f"{n.title()} names the product (\"{v}\") but no version.", ex, f"{n}: {v}")
    return _result(CONFIRMED, "version_disclosure", f"{n.title()} discloses \"{v}\".", ex, f"{n}: {v}")


_RFC1918 = re.compile(
    r"\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b")


def verify_private_ip(finding, ex):
    title = _claim(finding)
    if not re.search(r"(private|internal) ip|private address|internal (host|address)", title):
        return None
    resp = ex.get("response") or {}
    if not resp:
        return _result(INSUFFICIENT, "private_ip", "The bound exchange has no response.", ex)
    text = "\n".join(f"{k}: {v}" for k, vs in (resp.get("headers") or {}).items() for v in vs) + "\n" + _body(ex)
    claimed = scanner_field(finding, "Evidence")
    hits = _RFC1918.findall(text)
    if claimed and claimed in text:
        return _result(CONFIRMED, "private_ip", f"The response contains the internal address {claimed}.", ex, claimed)
    if hits:
        return _result(CONFIRMED, "private_ip", f"The response contains the internal address {hits[0]}.", ex, hits[0])
    if _complete(_body(ex)):
        return _result(REFUTED, "private_ip",
                       f"No private address{' (' + claimed + ')' if claimed else ''} appears in this response.", ex)
    return _result(INSUFFICIENT, "private_ip", "Only an excerpt of the body is available and it holds no address.", ex)


_COMMENT = re.compile(r"<!--(.*?)-->|/\*(.*?)\*/|(?<![:\"'])//([^\n]*)", re.S)
_SENSITIVE_COMMENT = re.compile(
    r"pass(word|wd)?\s*[:=]|pwd\s*[:=]|secret|api[_ -]?key|token\s*[:=]|credential|private key|BEGIN [A-Z ]*KEY|"
    r"(admin|root|db|database) (user|login|pass)|connection ?string|jdbc:|mongodb://|\b(?:\d{1,3}\.){3}\d{1,3}\b|"
    r"internal|staging|backdoor|bypass|debug=|hardcoded",
    re.I)


def verify_suspicious_comment(finding, ex):
    """A comment flagged for its words: sensitive content, or a developer's note."""
    title = _claim(finding)
    if "suspicious comment" not in title and "comment" not in title:
        return None
    if not re.search(r"suspicious|sensitive|disclos|information", title):
        return None
    body = _body(ex)
    if not body:
        return _result(INSUFFICIENT, "comments", "The bound exchange has no response body.", ex)
    word = scanner_field(finding, "Evidence")
    comments = [next(g for g in m.groups() if g is not None).strip() for m in _COMMENT.finditer(body)]
    relevant = [c for c in comments if not word or word.lower() in c.lower()] or comments
    if not relevant:
        if word and word.lower() in body.lower() and _complete(body):
            return _result(NOT_APPLICABLE, "comments",
                           f"\"{word}\" appears in code, not in a comment, which is how this rule misfires "
                           "on minified scripts.", ex, word)
        return _result(INSUFFICIENT, "comments", "No comment found in the available body.", ex)
    sensitive = [c for c in relevant if _SENSITIVE_COMMENT.search(c)]
    if sensitive:
        return _result(CONFIRMED, "comments",
                       "A comment in the response carries sensitive content.", ex, sensitive[0][:120])
    return _result(NOT_APPLICABLE, "comments",
                   f"The flagged comment is a developer note (\"{relevant[0][:80]}\") with no credential, "
                   "address, key or internal detail in it.", ex, relevant[0][:120])


def verify_timestamp(finding, ex):
    """ZAP's Unix-timestamp rule is noise by its own rating: a timestamp in a
    response discloses nothing unless it seeds something secret, which the
    response alone cannot show."""
    title = _claim(finding)
    if not re.search(r"timestamp disclosure", title):
        return None
    return _result(NOT_APPLICABLE, "timestamp",
                   "A timestamp in a response is not a weakness on its own. This rule is raised at low "
                   "confidence and belongs in a report only if the value seeds a secret (a reset token, a "
                   "session id), which needs separate evidence.", ex, basis="class rule")


_SQLI_PAYLOAD = re.compile(r"'|%27|\"|\b(or|and)\b\s*\d|sleep\(|pg_sleep|waitfor\s+delay|benchmark\(|"
                           r"union\s+select|--|#|/\*", re.I)
_TIMING = re.compile(r"took\s+([\d,]+)\s*(?:ms|milliseconds).{0,80}?compared with\s+([\d,]+)\s*(?:ms|milliseconds)",
                     re.I | re.S)
_SLEEP = re.compile(r"(?:sleep|pg_sleep|delay\s*'0:0:|benchmark)\s*\(?\s*'?(\d+)", re.I)


_TRUE_COND = re.compile(r"('?)\s+and\s+('?)1\2=\2 ?1", re.I)


def _boolean_pair(group):
    """The always-true exchange, when it answers exactly like the untouched request
    and its always-false twin does not. Exact equality is asked for: a page that
    varies on its own (a clock, a token) then proves nothing, rather than something.
    """
    def sent(e):
        return unquote_plus(e["request"].get("target", "") + "\n" + e["request"].get("body", ""))

    def answer(e):
        return e["response"].get("status"), _body(e).strip()

    by_sent = {sent(e): e for e in group}
    for text, e in by_sent.items():
        m = _TRUE_COND.search(text)
        if not m:
            continue
        plain = by_sent.get(text[:m.start()] + text[m.end():])
        false = by_sent.get(text[:m.end() - 1] + "2" + text[m.end():])
        if not plain or not false or not 200 <= answer(plain)[0] < 300:
            continue
        # A filter answering 403 or 429 to one of them is not the database.
        if answer(plain) == answer(e) != answer(false) and answer(false)[0] not in (401, 403, 406, 429):
            return e
    return None


def verify_sql_injection(finding, exchanges):
    """Set-level, because the three ways SQL injection shows need different things:

      error-based    a database error in the response to a quoting payload
      boolean-based  true and false conditions giving DIFFERENT responses
      time-based     a delay matching the injected sleep, measured by the scanner
    """
    title = _claim(finding)
    if not re.search(r"sql ?injection|\bsqli\b", title):
        return None
    text = str(finding.get("evidence") or "")

    m = _TIMING.search(text) or _TIMING.search(str(finding.get("description") or ""))
    if m:
        slow, base = (int(x.replace(",", "")) for x in m.groups())
        sleep = _SLEEP.search(text)
        wanted = int(sleep.group(1)) * 1000 if sleep else 0
        delta = slow - base
        if wanted and delta >= 0.8 * wanted:
            return _result(CONFIRMED, "sql_injection",
                           f"The scanner measured {slow:,} ms against a {base:,} ms baseline after injecting a "
                           f"{wanted // 1000} s delay: the database executed the payload.",
                           None, m.group(0)[:160], basis="scanner measurement")
        if wanted and delta < 0.3 * wanted:
            return _result(REFUTED, "sql_injection",
                           f"A {wanted // 1000} s delay was injected but the response took only {delta:,} ms "
                           "longer than the baseline.", None, m.group(0)[:160], basis="scanner measurement")

    usable = [e for e in exchanges if e.get("request") and e.get("response")]
    for e in usable:
        body = _body(e)
        err = _SQL_ERROR.search(body)
        req = e["request"]
        sent = _unquote(" ".join([req.get("target", ""), req.get("body", "")]))
        if err and _SQLI_PAYLOAD.search(sent):
            return _result(CONFIRMED, "sql_injection",
                           "A database syntax error is returned in response to a quoting payload, so the input "
                           "reaches the query unescaped.", e, err.group(0)[:120])

    by_path = {}
    for e in usable:
        by_path.setdefault(e["request"].get("path"), []).append(e)
    for path, group in by_path.items():
        if len(group) < 2:
            continue
        bodies = {(_body(g) or "").strip() for g in group}
        statuses = {(g["response"] or {}).get("status") for g in group}
        pair = _boolean_pair(group)
        if pair is not None:
            return _result(CONFIRMED, "sql_injection",
                           "A condition added to the value changes the answer: with one that is always true the "
                           "response is the same as normal, with one that is always false it is not. The database "
                           "is evaluating the input.", pair, basis="exchanges")
        payloads = [g for g in group
                    if _SQLI_PAYLOAD.search(_unquote(g["request"].get("target", "") + " " + g["request"].get("body", "")))]
        if payloads and len(bodies) == 1 and len(statuses) == 1:
            return _result(REFUTED, "sql_injection",
                           f"{len(group)} requests to {path}, with and without the injected condition, return "
                           "the identical response, so the condition has no effect on the query.",
                           group[0], basis="exchanges")
    return _result(INSUFFICIENT, "sql_injection",
                   "No database error, no differing true/false responses and no measured delay in the evidence.")


def verify_trace(finding, ex):
    title = _claim(finding)
    if not re.search(r"\btrace\b.*(method|enabled)|cross[- ]site tracing|\bxst\b", title):
        return None
    req = ex.get("request") or {}
    resp = ex.get("response") or {}
    if not resp:
        return _result(INSUFFICIENT, "trace", "The bound exchange has no response.", ex)
    status = resp.get("status", 0)
    if req.get("method") and req["method"] != "TRACE":
        return _result(INSUFFICIENT, "trace", "The bound request is not a TRACE request.", ex)
    # The echo is itself a request line, so the parser may have split it off as an
    # exchange of its own; it is still the text after this response's status line.
    echoed = _body(ex)
    if not re.search(r"^TRACE\s", echoed, re.M):
        text = str(finding.get("evidence") or "")
        at = _STATUS_LINE_RE.search(text)
        echoed = text[at.end():] if at else ""
    if 200 <= status < 300 and re.search(r"^TRACE\s", echoed, re.M):
        line = re.search(r"^TRACE\s[^\n]*", echoed, re.M).group(0)
        return _result(CONFIRMED, "trace", "The server answers TRACE by echoing the request back.", ex, line[:120])
    if status in (403, 404, 405, 501) or status >= 400:
        return _result(REFUTED, "trace", f"The server refuses TRACE ({status}).", ex)
    return _result(INSUFFICIENT, "trace", "The response neither echoes the request nor refuses the method.", ex)


_STATUS_LINE_RE = re.compile(r"^[ \t]*HTTP/\d(?:\.\d)?[ \t]+2\d\d[^\n]*$", re.M)
_FORM = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.I | re.S)
_TOKEN_INPUT = re.compile(r"<input[^>]+name\s*=\s*[\"']?[^\"'>]*(csrf|xsrf|token|nonce|authenticity|__requestverification)",
                          re.I)


def verify_csrf_tokens(finding, ex):
    title = _claim(finding)
    if not re.search(r"anti-?csrf|csrf token|absence of anti", title):
        return None
    body = _body(ex)
    forms = _FORM.findall(body)
    if not forms:
        return _result(INSUFFICIENT, "csrf", "No form in the available response body.", ex)
    claimed = scanner_field(finding, "Evidence").lower()
    if claimed:
        own = [f for f in forms if claimed.strip("<>").split()[0:3] and claimed[:40] in ("<form" + f[0]).lower()]
        forms = own or forms
    posts = [f for f in forms if re.search(r"method\s*=\s*[\"']?post", f[0], re.I)]
    if not posts:
        return _result(NOT_APPLICABLE, "csrf",
                       "The form submits with GET. Anti-CSRF tokens protect state-changing requests; a GET "
                       "form (search, filter) does not need one.", ex, ("<form" + forms[0][0] + ">")[:120])
    if all(_TOKEN_INPUT.search(f[1]) for f in posts):
        return _result(REFUTED, "csrf", "Every POST form carries a token field.", ex)
    return _result(INSUFFICIENT, "csrf",
                   "A POST form has no token field. Whether it is forgeable depends on SameSite cookies and "
                   "server-side checks that the response does not show.", ex, ("<form" + posts[0][0] + ">")[:120])


def _csp_sources(policy):
    out = {}
    for part in policy.split(";"):
        bits = part.strip().split()
        if bits:
            out[bits[0].lower()] = [b.lower() for b in bits[1:]]
    return out


def verify_csp_directive(finding, ex):
    title = _claim(finding)
    if not re.search(r"csp|content security policy", title) or not re.search(r"wildcard|unsafe|inline|eval", title):
        return None
    policy = " ".join(em.header(ex, "content-security-policy"))
    if not policy:
        return _result(INSUFFICIENT, "csp_directive", "The response carries no enforced CSP to inspect.", ex)
    src = _csp_sources(policy)
    fetch = {k: v for k, v in src.items() if k.endswith("-src") or k == "default-src"}
    if "wildcard" in title:
        loose = [f"{k} {s}" for k, vs in fetch.items() for s in vs if s in ("*", "http:", "https:", "data:")]
        if loose:
            return _result(CONFIRMED, "csp_directive", f"The policy allows any source: {loose[0]}.", ex, policy[:160])
        return _result(REFUTED, "csp_directive", "No directive in the policy uses a wildcard source.", ex, policy[:160])
    word = "'unsafe-eval'" if "eval" in title else "'unsafe-inline'"
    hits = [k for k, vs in fetch.items() if word in vs]
    if hits:
        return _result(CONFIRMED, "csp_directive", f"{hits[0]} allows {word}.", ex, policy[:160])
    return _result(REFUTED, "csp_directive", f"No directive allows {word}.", ex, policy[:160])


_LIB_INFO = re.compile(r"library\s+([\w.@/-]+),?\s+version\s+([\w.\-]+)", re.I)
_LIB_FILE = re.compile(r"([a-z][\w.-]*?)[-.@]v?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js", re.I)


def verify_vulnerable_library(finding, ex):
    """The component and version must be observable in the response or its URL;
    the mapping from version to CVE is the scanner's (and is checked by the
    enrichment step against NVD/KEV, not here)."""
    title = _claim(finding)
    if not re.search(r"vulnerable (js|javascript) (library|dependency)|vulnerable component|outdated (js |javascript )?library|"
                     r"retire\.js|known vulnerabilit", title):
        return None
    info = scanner_field(finding, "Other info") + " " + str(finding.get("description") or "")
    m = _LIB_INFO.search(info)
    url = str(finding.get("affected_url") or "")
    if m:
        lib, ver = m.group(1), m.group(2)
    else:
        f = _LIB_FILE.search(url) or _LIB_FILE.search(scanner_field(finding, "Evidence"))
        if not f:
            # "nginx Version with Known Vulnerabilities" names a server, not a
            # script: what can be checked is the version the server reports.
            server = _server_component(finding, title, ex)
            if server is not None:
                return server
            return None
        lib, ver = f.group(1), f.group(2)
    body = _body(ex) if ex else ""
    hay = (url + "\n" + scanner_field(finding, "Evidence") + "\n" + body).lower()
    if ver.lower() in hay and (lib.split("/")[-1].lower().split(".")[0][:4] in hay):
        return _result(CONFIRMED, "component", f"{lib} {ver} is visible in the served file or its path.",
                       ex, f"{lib} {ver}")
    return _result(INSUFFICIENT, "component",
                   f"The scanner names {lib} {ver}, but that version is not visible in the evidence available "
                   "(the body may be an excerpt or bundled).", ex)


_PRODUCT = re.compile(r"^\s*([a-z][\w.+-]{1,40})\s+(?:server\s+)?version\b", re.I)


def _server_component(finding, title, ex):
    """A server product claimed to run a vulnerable version: confirmed when the
    response reports that product with a version, held when it reports the product
    without one (the scanner may have fingerprinted it another way), and left
    unclaimed when nothing names it."""
    m = _PRODUCT.match(title)
    if not m or ex is None or not (ex.get("response") or {}):
        return None
    product = m.group(1).lower()
    for name in ("server", "x-powered-by"):
        for value in em.header(ex, name):
            if product in value.lower():
                if _VERSION.search(value):
                    return _result(CONFIRMED, "component",
                                   f"The server reports \"{value}\": {product} and the version the scanner matched to "
                                   "known vulnerabilities are visible in the response.", ex, f"{name}: {value}")
                return _result(INSUFFICIENT, "component",
                               f"The server names {product} (\"{value}\") but reports no version, so the version the "
                               "scanner matched cannot be read from this response.", ex, f"{name}: {value}")
    return None


_CRED_PARAM = re.compile(r"(?:^|[?&;])(pass(?:word|wd)?|pwd|passcode|secret|api_?key|access_?token|token|auth)=([^&\s#]{3,})",
                         re.I)


def verify_credentials_in_url(finding, ex):
    title = _claim(finding)
    if not re.search(r"(password|credential|token|secret|session id).*(url|query|get request)|sent in (the )?url", title):
        return None
    req = ex.get("request") or {}
    target = req.get("target", "") or ""
    m = _CRED_PARAM.search(target)
    if m:
        return _result(CONFIRMED, "credentials_in_url",
                       f"The request URL carries {m.group(1)}=…, which ends up in logs, history and Referer headers.",
                       ex, m.group(1))
    if req:
        return _result(REFUTED, "credentials_in_url", "The request URL carries no credential parameter.", ex)
    return None


SET_VERIFIERS = (verify_access_matrix, verify_access_control, verify_session_fixation, verify_rate_limiting, verify_sql_injection)

SINGLE_EXCHANGE_VERIFIERS = (
    verify_missing_header,
    verify_cookie_flags,
    verify_cors,
    verify_reflection,
    verify_directory_listing,
    verify_open_redirect,
    verify_jwt_alg_none,
    verify_cacheable_sensitive,
    verify_error_disclosure,
    verify_version_disclosure,
    verify_private_ip,
    verify_suspicious_comment,
    verify_timestamp,
    verify_trace,
    verify_csrf_tokens,
    verify_csp_directive,
    verify_vulnerable_library,
    verify_credentials_in_url,
)

# Verifiers that can still say something with no parsed exchange: the scanner's
# captured string, a timing it measured, or a rule about the class itself.
NO_EXCHANGE_VERIFIERS = (verify_version_disclosure, verify_timestamp, verify_vulnerable_library)


def _combine(results):
    statuses = {r["status"] for r in results}
    if CONFIRMED in statuses and (REFUTED in statuses or NOT_APPLICABLE in statuses):
        # Two checks reading the same evidence disagree. That is a reason to look,
        # never a reason to decide.
        return INSUFFICIENT
    for s in (CONFIRMED, REFUTED, NOT_APPLICABLE):
        if s in statuses:
            return s
    return INSUFFICIENT


def _whole_or_marked(evidence):
    """Evidence as stored, with the mark that Burp imports made before December 2026
    are missing: their responses were cut at 1,500 characters without saying so, and
    a string past the cut would read as absent."""
    text = str(evidence or "")
    _, sep, response = text.rpartition("--- Response (head) ---\n")
    if sep and 1450 <= len(response) <= 1500 and not _EXCERPT_MARKER.search(response):
        text += "\n[excerpt: 1,500 of more chars]"
    return text


def verify_finding(finding, raw_input=""):
    """Check a finding against the exchange it is about.

    A merged finding (several instances) is checked one instance at a time, each
    against its own evidence, and the results combined -- see _verify_merged.

    Returns None when no verifier handles this class of claim -- the common case,
    and not a failure. Most finding classes cannot be settled from text, and saying
    so is more useful than guessing.
    """
    finding = finding or {}
    instances = finding.get("instances")
    if isinstance(instances, list) and len(instances) > 1:
        return _verify_merged(finding, instances, raw_input)
    answer, earlier = em.split_answer(finding.get("evidence"))
    if answer:
        asked = verify_answer(finding, answer)
        if asked and asked["status"] in SETTLED:
            return asked
        before = verify_finding(dict(finding, evidence=earlier), raw_input)
        return before if before and before["status"] in SETTLED else asked or before
    text = "\n\n".join(
        t for t in (_whole_or_marked(finding.get("evidence")), str(raw_input or "")) if t.strip()
    ).replace("\r\n", "\n")
    exchanges = em.parse_exchanges(text)
    results = []

    if not exchanges:
        for fn in NO_EXCHANGE_VERIFIERS + SET_VERIFIERS:
            try:
                r = fn(finding, None) if fn in NO_EXCHANGE_VERIFIERS else fn(finding, [])
            except Exception:
                r = None
            if r and r["status"] != INSUFFICIENT:
                results.append(r)
        if not results:
            return None
        return {"status": _combine(results), "checks": results,
                "summary": "; ".join(r["detail"] for r in results), "exchange_id": "", "exchange_count": 0}

    ex, why = em.bind(finding, exchanges)
    if ex is None:
        quoted = em.bind_by_quote(finding, exchanges, text)
        if quoted is not None:
            ex, why = quoted, ""

    # Set-level claims first: they describe a relationship between exchanges, so
    # they run whether or not a single exchange could be identified.
    for fn in SET_VERIFIERS:
        try:
            r = fn(finding, exchanges)
        except Exception as exc:
            r = _result(INSUFFICIENT, fn.__name__, f"Verifier error: {exc}")
        if r:
            results.append(r)

    probe = ex or exchanges[0]

    def _claims(fn):
        """Whether a verifier handles this finding. Guarded: this runs before the
        main loop, so an exception here would escape the loop's own protection."""
        try:
            return fn(finding, probe) is not None
        except Exception:
            return True     # it claimed the finding and then failed; report that

    per_exchange_claims = any(_claims(fn) for fn in SINGLE_EXCHANGE_VERIFIERS)

    if not results and not per_exchange_claims:
        return None

    if per_exchange_claims:
        if ex is None:
            results.append(_result(INSUFFICIENT, "binding", why))
        else:
            for fn in SINGLE_EXCHANGE_VERIFIERS:
                try:
                    r = fn(finding, ex)
                except Exception as exc:
                    r = _result(INSUFFICIENT, fn.__name__, f"Verifier error: {exc}", ex)
                if r:
                    results.append(r)

    if not results:
        return None

    return {
        "status": _combine(results),
        "checks": results,
        "summary": "; ".join(r["detail"] for r in results),
        "exchange_id": (ex or {}).get("id", ""),
        "exchange_count": len(exchanges),
    }


# Checks about the page itself: an error page or a login redirect in its place says
# nothing about them, in either direction.
_ABOUT_PAGE = {"missing_header", "cors", "csp_directive", "csrf", "cacheable"}
# Checks where only an absence needs the real page; a presence counts anywhere.
_ABSENCE_NEEDS_PAGE = _ABOUT_PAGE | {"reflection", "cookie_flags", "version_disclosure", "private_ip", "comments",
                                     "component", "sql_injection"}


def verify_answer(finding, text):
    """Check evidence a tester collected to settle this finding.

    Stricter than reading a scanner's capture. The request was sent just now, by
    hand, often with an old session, so "the server said 401" is a likely answer and
    must not be read as "the weakness is gone".
    """
    probe = {k: v for k, v in (finding or {}).items() if k != "instances"}
    probe["evidence"] = text
    r = verify_finding(probe)
    if not r or r["status"] not in SETTLED:
        return r
    exchanges = [e for e in em.parse_exchanges(text) if e.get("response")]
    names = {c["verifier"] for c in r["checks"] if c["status"] == r["status"]}

    def hold(why):
        return dict(r, status=INSUFFICIENT, summary=why,
                    checks=[dict(c, status=INSUFFICIENT, detail=why) for c in r["checks"]])

    codes = [e["response"]["status"] for e in exchanges]
    if "access_control" in names and r["status"] == REFUTED and not any(200 <= c < 300 for c in codes):
        return hold(f"Your own record was refused as well ({codes[0]}), so the session has probably expired. "
                    "Sign in again and resend both requests.")
    if len(names) == 1 and names <= (_ABOUT_PAGE if r["status"] == CONFIRMED else _ABSENCE_NEEDS_PAGE):
        bound = next((e for e in exchanges if e["id"] == r["exchange_id"]), exchanges[0] if exchanges else None)
        code = bound["response"]["status"] if bound else 0
        redirect_ok = names <= {"cookie_flags"}
        if code >= 400 or (300 <= code < 400 and not redirect_ok):
            where = f" to {em.header(bound, 'location')[0][:80]}" if code < 400 and em.header(bound, "location") else ""
            return hold(f"The server answered {code}{where} instead of the page this finding is about, so nothing "
                        "is shown either way. Check the session and the address, then resend.")
    return r


def _verify_merged(finding, instances, raw_input=""):
    """Verify each instance of a merged finding on its own evidence.

    Combined evidence holds one exchange per instance, so binding the merged
    finding to a single exchange is ambiguous by construction. Checking instances
    separately keeps every verdict exact. The issue stands if it is confirmed on
    any asset; it is refuted only if refuted on every asset that could be checked.
    """
    base = {k: v for k, v in finding.items() if k != "instances"}
    per = []
    for n, inst in enumerate(instances, 1):
        one = dict(base)
        for k in ("affected_host", "affected_url", "http_method", "parameter", "evidence"):
            one[k] = (inst or {}).get(k, "") or ""
        cached = (inst or {}).get("_verification")
        r = cached if isinstance(cached, dict) else verify_finding(
            one, raw_input if not one["evidence"].strip() else "")
        if r:
            where = one["affected_url"] or one["affected_host"] or f"instance {n}"
            r = dict(r, index=n - 1)
            per.append((where, r))
    if not per:
        return None

    statuses = [r["status"] for _, r in per]
    confirmed = [w for w, r in per if r["status"] == CONFIRMED]
    refuted = [w for w, r in per if r["status"] in (REFUTED, NOT_APPLICABLE)]
    if confirmed:
        overall = CONFIRMED
    elif refuted and len(refuted) == len(per) == len(instances):
        # Dismissed only when every instance was checked and every one failed.
        overall = REFUTED if any(r["status"] == REFUTED for _, r in per) else NOT_APPLICABLE
    else:
        overall = INSUFFICIENT

    def _names(ws):
        return ", ".join(ws[:4]) + (f" (+{len(ws) - 4} more)" if len(ws) > 4 else "")

    parts = []
    if confirmed:
        parts.append(f"confirmed on {len(confirmed)} of {len(instances)} instance(s): {_names(confirmed)}")
    only_refuted = [w for w, r in per if r["status"] == REFUTED]
    not_applicable = [w for w, r in per if r["status"] == NOT_APPLICABLE]
    if only_refuted:
        parts.append(f"refuted on {len(only_refuted)}: {_names(only_refuted)}")
    if not_applicable:
        parts.append(f"not applicable on {len(not_applicable)}: {_names(not_applicable)}")
    other = len(per) - len(confirmed) - len(refuted)
    if other:
        parts.append(f"inconclusive on {other}")
    if len(per) < len(instances):
        parts.append(f"no check applies to {len(instances) - len(per)}")

    checks = []
    for where, r in per:
        for c in r.get("checks", []):
            checks.append({**c, "detail": f"[{where}] {c.get('detail', '')}"})
    return {
        "status": overall,
        "checks": checks,
        "summary": "Merged finding " + "; ".join(parts) + ".",
        "exchange_id": "",
        "exchange_count": sum(r.get("exchange_count", 0) for _, r in per),
        "instances": [{"where": w, "status": r["status"], "index": r.get("index")} for w, r in per],
        "statuses": statuses,
    }
