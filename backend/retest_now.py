"""Retest now: send the check again and say whether the fix worked.

The same deterministic checks that judged the finding read a fresh answer from the
live site. What may be sent is narrow on purpose:

  * only claims readable from one public response (headers, cookies, CORS, redirects,
    banners, listings and the like). Findings that need an attack payload or a login
    get the request to run in Burp instead;
  * only to hosts written in the project's scope;
  * never with the session, token or form that was in the captured evidence.

"Fixed" is only said when the page the finding is about really answered. A block
page, a login redirect or an error in its place is "can't tell", because the most
likely reason for a missing weakness is that the site refused this server.
"""
import re
import time
from datetime import datetime, timezone
from urllib.parse import unquote_plus, urlsplit

import evidence_model as em
import finding_merge
import next_request as nr
import safe_fetch
import verifiers

MAX_ASSETS = 10
_KEEP_BODY = 6000

# Claims one anonymous request can answer.
PAGE_KINDS = {"missing_header", "cookie_flags", "directory_listing", "cacheable", "error_disclosure",
              "version_disclosure", "private_ip", "comments", "csp_directive", "component"}
KINDS = PAGE_KINDS | {"cors", "open_redirect", "trace"}
NEEDS_PAYLOAD = {"reflection", "sql_injection", "rate_limiting"}
NEEDS_LOGIN = {"access_control", "session_fixation", "jwt_alg"}

_CHANGES = re.compile(r"(?:^|[/_.=&?-])(?:delete|remove|destroy|drop|reset|logout|log-?out|sign-?out|unsubscribe|cancel|"
                      r"approve|transfer|pay|purchase|checkout|disable|enable|activate|deactivate|revoke|send)(?:$|[/_.=&?-])", re.I)
_SECRET_KEY = re.compile(r"(?:^|_|-)(?:token|access_?token|id_?token|session(?:id)?|sid|password|passwd|pwd|secret|api_?key|"
                         r"auth|jwt|signature|sig|code)$", re.I)
# Pages that a firewall or bot filter serves in place of the site's own, often with 200.
_BLOCKED = re.compile(r"<title>\s*(?:just a moment|attention required|access denied|request rejected|"
                      r"blocked|security check|are you a robot)|cf-chl-|_incapsula_resource|"
                      r"the requested url was rejected", re.I)


class CannotSend(Exception):
    """Why the server will not send this one, for the tester."""


# --- scope ----------------------------------------------------------------------
_NOT = re.compile(r"\b(?:not|no|except|excluding|excludes?|exclusions?|without|out[- ]of[- ]scope|"
                  r"do not test|off[- ]limits)\b", re.I)
_HOST_WORD = re.compile(r"(?:https?://)?(\*\.)?((?:[a-z0-9_-]+\.)+[a-z0-9-]+|\d{1,3}(?:\.\d{1,3}){3})(:\d+)?", re.I)


def scope_hosts(scope):
    """(allowed, excluded) host patterns in a project's free-text scope.

    Everything after a word like "except" is taken as excluded. Someone who writes
    "acme.test, not admin.acme.test" must never have the second one contacted, and
    refusing one host too many costs a click.
    """
    text = str(scope or "")
    m = _NOT.search(text)
    head, tail = (text[:m.start()], text[m.start():]) if m else (text, "")

    def hosts(part):
        return {((a or "") + b).lower() for a, b, _ in _HOST_WORD.findall(part)}
    return hosts(head), hosts(tail)


def _matches(host, pattern):
    if pattern.startswith("*."):
        return host.endswith(pattern[1:])
    return host == pattern


def in_scope(host, scope):
    allowed, excluded = scope_hosts(scope)
    return any(_matches(host, p) for p in allowed) and not any(_matches(host, p) for p in excluded)


# --- what would be sent --------------------------------------------------------------
def _request(part):
    """(kind, method, url, headers, note) for one asset, or CannotSend."""
    kind = nr._kind(part)
    if kind in NEEDS_PAYLOAD:
        raise CannotSend("Checking this again takes an attack payload, and the server never sends those. Use the "
                         "commands in the retest guide below.")
    if kind in NEEDS_LOGIN:
        raise CannotSend("Checking this again takes a signed-in session, and the server never holds one. Use the "
                         "commands in the retest guide below.")
    if kind not in KINDS:
        raise CannotSend("No single public page shows whether this is fixed. Use the retest guide below.")
    try:
        req, captured = nr._base(part)
    except nr.NoPlan as exc:
        raise CannotSend(str(exc))

    if kind != "trace" and req.method not in ("GET", "HEAD"):
        raise CannotSend(f"This finding is about a {req.method} request, which can change data. Use the retest guide below.")
    if _CHANGES.search(unquote_plus(req.target)):
        raise CannotSend("The address looks like it changes something when opened, so the server does not open it.")
    keys = [unquote_plus(p.partition("=")[0]) for p in urlsplit(req.target).query.split("&") if p]
    if any(_SECRET_KEY.search(k) for k in keys):
        raise CannotSend("The address carries a login token or key, and the server does not send those.")
    if kind == "error_disclosure" and not captured:
        raise CannotSend("The request that caused the error was not captured, so there is nothing to repeat.")

    note = ""
    if req.get("authorization") or req.get("x-api-key"):
        note = "The finding was captured while signed in. This is sent without the login."
    method, headers = "GET", [("Accept", req.get("accept") or "*/*")]
    if kind == "cors":
        title = str(part.get("title") or "").lower()
        headers.append(("Origin", "null" if "null" in title else nr.CHECK_ORIGIN))
    elif kind == "open_redirect":
        try:
            name, req = nr._parameter(part, req)
        except nr.NoPlan as exc:
            raise CannotSend(str(exc))
        req = req.with_value(name, nr.CHECK_REDIRECT)
    elif kind == "trace":
        method, headers = "TRACE", [("X-Check", "trace")]
    host = req.get("host").strip()
    return kind, method, f"{req.scheme}://{host}{req.target}", headers, note


def preview(finding, scope):
    """What Retest now would send for this finding, before anything is sent."""
    if str(finding.get("status") or "").strip().lower() == "false positive":
        return {"available": False, "reason": "This finding is marked as a false positive, so there is nothing to retest.",
                "requests": [], "skipped": [], "out_of_scope": []}
    requests, skipped, outside = [], [], []
    parts = finding_merge.split(finding)
    for i, part in enumerate(parts):
        where = part.get("affected_url") or part.get("affected_host") or f"Asset {i + 1}"
        try:
            kind, method, url, headers, note = _request(part)
            _, host, _, _ = safe_fetch.split_url(url)
        except (CannotSend, safe_fetch.Refused) as exc:
            skipped.append({"where": where, "reason": str(exc)})
            continue
        ok = in_scope(host, scope)
        if not ok and host not in outside:
            outside.append(host)
        requests.append({"asset": i, "method": method, "url": url, "host": host, "in_scope": ok, "note": note,
                         "headers": [f"{k}: {v}" for k, v in headers if k != "Accept"]})
    left = len(requests) - MAX_ASSETS
    if left > 0:
        skipped.append({"where": f"{left} more", "reason": f"At most {MAX_ASSETS} are checked at a time."})
        requests = requests[:MAX_ASSETS]
        outside = [h for h in outside if any(r["host"] == h for r in requests)]
    reasons = list(dict.fromkeys(s["reason"] for s in skipped))
    return {"available": bool(requests), "reason": "" if requests else (reasons[0] if reasons else "There is nothing to send."),
            "requests": requests, "skipped": skipped if requests else [], "out_of_scope": outside,
            "assets": len(parts)}


# --- sending and reading ----------------------------------------------------------------
def _response_text(reply):
    lines = [f"HTTP/1.1 {reply['status']} {reply['reason']}".rstrip()] + [f"{k}: {v}" for k, v in reply["headers"]]
    return "\n".join(lines) + "\n\n" + reply["body"]


def _evidence(reply, kept=True):
    """Request and response as stored: the head whole, a long body cut and marked."""
    body = reply["body"]
    if kept and len(body) > _KEEP_BODY:
        reply = dict(reply, body=body[:_KEEP_BODY] + f"\n[excerpt: {_KEEP_BODY:,} of {len(body):,} chars]")
    elif not kept and reply["cut"]:
        # The checks take a missing string as absence only in a whole body.
        reply = dict(reply, body=body + f"\n[truncated: {len(body):,} chars]")
    return reply["request"] + "\n" + _response_text(reply)


def _site_answers(url):
    """Whether the site's front page is served to this server at all."""
    scheme, host, port, _ = safe_fetch.split_url(url)
    try:
        r = safe_fetch.send("GET", f"{scheme}://{host}:{port}/", [("Accept", "*/*")])
    except safe_fetch.Unreachable:
        return False
    return r["status"] < 400 and not _BLOCKED.search(r["body"][:20000])


_LOGIN = re.compile(r"(?:^|[/_.?=&-])(?:log-?in|sign-?in|sso|auth|oauth2?|authorize|account/login)(?:$|[/_.?=&-])", re.I)


def _upgraded(url, reply):
    """The same page over HTTPS, when that is all the redirect does. A redirect
    anywhere else is an answer, and is not followed."""
    where = next((v for k, v in reply["headers"] if k.lower() == "location"), "")
    if not 300 <= reply["status"] < 400 or not url.startswith("http://"):
        return ""
    a, b = urlsplit(url), urlsplit(where)
    same = b.scheme == "https" and b.hostname == a.hostname and (b.path or "/").rstrip("/") == (a.path or "/").rstrip("/")
    return where.split("#")[0] if same else ""


def _claimed_cookies(part):
    """The cookies the finding is about: named by it, or bare in its evidence."""
    named = str(part.get("parameter") or "").strip()
    if named and named.upper() not in ("N/A", "NONE", "-"):
        return {n.strip().lower() for n in named.split(",") if n.strip()}
    title = str(part.get("title") or "").lower().replace("-", "")
    flag = next((f for f in ("secure", "httponly", "samesite") if f in title), "")
    return {verifiers._cookie_name(c).lower() for e in nr._exchanges(part) for c in em.header(e, "set-cookie")
            if flag and not verifiers._has_attr(c, flag)}


def _read(part, kind, url, reply):
    """(outcome, sentence) for one reply."""
    code = reply["status"]
    if _BLOCKED.search(reply["body"][:20000]) or any(k.lower() == "cf-mitigated" for k, _ in reply["headers"]):
        return "unknown", "A firewall or bot filter answered instead of the site, so nothing is shown either way."
    text = _evidence(reply, kept=False)
    where = next((v for k, v in reply["headers"] if k.lower() == "location"), "")
    if kind in ("open_redirect", "error_disclosure") and 300 <= code < 400 and _LOGIN.search(urlsplit(where).path):
        return "unknown", "The site asks for a login first, so the check never reached the page."

    if kind == "component":
        # The check accepts a version in the file's name. Here the file itself has to
        # say it: an address that still answers may be serving something else.
        found = verifiers.verify_finding(part) or {}
        lib, _, version = next((c["evidence"] for c in found.get("checks", []) if c["status"] == verifiers.CONFIRMED),
                               "").rpartition(" ")
        if code >= 400:
            return "unknown", f"The file is no longer there ({code}). Check which version the site loads now."
        if version and version in reply["body"]:
            return "open", f"The file still says it is {lib} {version}."
        now = re.search(re.escape(lib.split("/")[-1].split(".")[0]) + r"[^\n]{0,60}?v?(\d+\.\d+(?:\.\d+)?)", reply["body"], re.I) if lib else None
        if now:
            return "unknown", f"The file now says {now.group(1)}. Check that this version is not affected too."
        return "unknown", "The file does not say which version it is."

    read = verifiers.verify_answer(part, text)
    if not read or read["status"] == verifiers.INSUFFICIENT:
        return "unknown", (read or {}).get("summary") or "The reply does not show whether the weakness is still there."
    if read["status"] == verifiers.CONFIRMED:
        return "open", read["summary"]
    if read["status"] == verifiers.NOT_APPLICABLE:
        return "unknown", f"This check does not apply to the reply that came back. {read['summary']}"

    if kind == "cookie_flags":
        want = _claimed_cookies(part)
        sent = {verifiers._cookie_name(v).lower() for k, v in reply["headers"] if k.lower() == "set-cookie"}
        gone = sorted(want - sent)
        if not want or gone:
            what = ", ".join(gone) or "the cookie in question"
            return "unknown", f"The site did not set {what} this time. It may only be set after a login."
    # An error code is a real "no" for these, unless the site says it to everything
    # this server asks.
    if kind == "error_disclosure" and (300 <= code < 400 or code in (401, 403, 404, 429)):
        return "unknown", f"The server answered {code}, so the request never reached the page that used to fail."
    if kind in ("directory_listing", "trace", "open_redirect") and code >= 400 and not _site_answers(url):
        return "unknown", (f"The server answered {code}, but it refuses its front page to this server too, so this may be "
                           "a block and not a fix.")
    return "fixed", read["summary"]


def check(part):
    """Send for one asset and read the reply. Never raises for the network."""
    kind, method, url, headers, _ = _request(part)
    out = {"url": url, "status": 0, "outcome": "unknown", "summary": "", "evidence": "", "tls_note": "", "ms": 0}

    def ask():
        reply, at = safe_fetch.send(method, url, headers), url
        secure = _upgraded(url, reply) if kind in PAGE_KINDS else ""
        if secure:
            reply, at = safe_fetch.send(method, secure, headers), secure
        outcome, summary = _read(part, kind, at, reply)
        return dict(out, url=at, status=reply["status"], outcome=outcome, summary=summary, evidence=_evidence(reply),
                    tls_note=reply["tls_note"], ms=reply["ms"])
    try:
        first = ask()
        if first["outcome"] != "fixed":
            return first
        # Sites run on several servers, and a fix may have reached only some of them.
        second = ask()
    except (safe_fetch.Unreachable, safe_fetch.Refused) as exc:
        return dict(out, outcome="unreachable", summary=str(exc))
    if second["outcome"] == "open":
        return dict(second, summary=f"Fixed in one reply and still there in the next, so the fix has not reached every "
                                    f"server. {second['summary']}")
    if second["outcome"] != "fixed":
        return dict(second, summary=f"The first reply looked fixed, the second did not settle it. {second['summary']}")
    return dict(first, summary=first["summary"] + " Asked twice, same answer.")


def run(finding, scope, budget_s=70):
    """Check every asset that may be checked. Returns (outcome, sentence, results)."""
    plan = preview(finding, scope)
    parts, results, down, started = finding_merge.split(finding), [], {}, time.monotonic()
    for r in plan["requests"]:
        if not r["in_scope"]:
            continue
        if r["host"] in down:
            results.append(dict(down[r["host"]], url=r["url"]))
            continue
        if time.monotonic() - started > budget_s:
            break
        got = dict(check(parts[r["asset"]]), asset=r["asset"])
        if got["outcome"] == "unreachable":
            down[r["host"]] = got
        results.append(got)
    outcome, said = overall(results, len(parts))
    return outcome, said, results


def overall(results, assets):
    """(outcome, sentence) for the finding from its assets' results."""
    if not results:
        return "unknown", "Nothing was sent."
    n = {k: sum(r["outcome"] == k for r in results) for k in ("open", "fixed", "unknown", "unreachable")}
    if assets == 1 and results:
        return results[0]["outcome"], results[0]["summary"]
    said = [f"{n[k]} {word}" for k, word in (("open", "still there"), ("fixed", "fixed"), ("unknown", "can't tell"),
                                             ("unreachable", "can't be reached")) if n[k]]
    missed = assets - len(results)
    if missed:
        said.append(f"{missed} not checked")
    text = f"Of {assets} assets: " + ", ".join(said) + "."
    if n["open"]:
        return ("partial" if n["fixed"] else "open"), text
    if n["fixed"] == assets:
        return "fixed", text
    return ("unreachable" if n["unreachable"] == len(results) else "unknown"), text


def retest_status(outcome, finding):
    """The retest outcome to record, or '' when the result decides nothing."""
    was_closed = str(finding.get("status") or "").strip().lower() in ("fixed", "retest passed")
    if outcome == "fixed":
        return "Fixed"
    if outcome in ("open", "partial"):
        return "Regressed" if was_closed else "Partially Fixed" if outcome == "partial" else "Open"
    return ""


def stored_evidence(results):
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    blocks = []
    for r in results:
        head = f"=== {r['url']} ({now}, sent by vapt.console) ===\n{r['summary']}"
        blocks.append(head + (f"\n{r['tls_note']}" if r["tls_note"] else "") + (f"\n\n{r['evidence']}" if r["evidence"] else ""))
    return "\n\n".join(blocks)[:60000]
