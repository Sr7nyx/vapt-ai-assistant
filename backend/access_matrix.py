"""The access matrix: the same requests, made from different accounts, side by side.

Scanners miss broken access control because nothing in one response is wrong. The
page is only a problem because of who received it. So this reads one capture per
account, lines the requests up, and works out for every account whether it got in,
was refused, or received something else.

Two things are kept apart on purpose:

  WHAT HAPPENED is settled in code. "Got in" means a success status with the same
  content the more privileged account received. A login page answered with 200, a
  "not allowed" message in a 200, and the empty shell a single-page app returns for
  every address are not access, and are not counted as it.

  WHAT SHOULD HAPPEN is the tester's to say. Code can point at rows worth a look; it
  cannot know who a page is for. Once a row is marked, any account that got in
  against the mark is proven, and becomes a finding with both answers as evidence.

Sessions are removed as captures are read. Nothing here can replay a login.
"""
import base64
import binascii
import hashlib
import html
import json
import re
import xml.etree.ElementTree as ET
from collections import Counter
from urllib.parse import unquote_plus, urlsplit

import evidence_model as em

LEVELS = {"admin": 2, "user": 1, "guest": 0}
MAX_ROLES = 6
MAX_ROWS = 400
MAX_FILE = 40 * 1024 * 1024
KEEP_REQUEST, KEEP_BODY = 3000, 4000
_SKETCH = 160
SAME, SIMILAR = 0.9, 0.5

_STATIC = re.compile(r"\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|otf|eot|mp4|webm|mp3)$", re.I)
_STATIC_TYPE = re.compile(r"^(?:image|font|audio|video)/|text/css|javascript", re.I)
_VOLATILE = re.compile(r"^(?:_|cb|ts|t|time(?:stamp)?|nonce|rand(?:om)?|cache.?bust\w*|x?csrf\w*|xsrf\w*|_?token|authenticity_token|"
                       r"__requestverificationtoken|__viewstate\w*|__eventvalidation|state|session(?:id)?|sid|utm_\w+|(?:access|id|refresh|auth)_?token|jwt|api_?key)$", re.I)
_LOGIN = re.compile(r"(?:^|[/_.?=&-])(?:log-?in|sign-?in|sso|auth|oauth2?|authorize)(?:$|[/_.?=&-])", re.I)
_DENIED = re.compile(r"\b(?:access (?:is )?denied|permission denied|forbidden|unauthori[sz]ed|not (?:authori[sz]ed|allowed|permitted)|"
                     r"insufficient (?:permission|privilege|right)s?|(?:please|must|need to) (?:log|sign) ?-?in|login required|"
                     r"not logged in|session (?:has )?expired|akses ditolak|tidak dibenarkan)\b", re.I)
_ADMIN = re.compile(r"(?:^|[/_.-])(?:admin\w*|administrator|manage(?:ment|r)?|backoffice|back-office|console|config(?:uration)?|settings|"
                    r"users?|accounts?|roles?|permissions?|audit\w*|logs?|reports?|export\w*|internal|billing|payroll|staff)(?:$|[/_.-])", re.I)
_PERSONAL = re.compile(r"[\"'](?:e-?mail|phone\w*|mobile\w*|address\w*|dob|date_?of_?birth|birth\w*|nric|ic_?(?:no|number)|passport\w*|ssn|"
                       r"salary|balance|card\w*|iban|account_?(?:no|number)|password\w*|api_?key|secret\w*)[\"']\s*:", re.I)
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_SECRET_HEADER = re.compile(r"^(?:cookie|set-cookie|authorization|proxy-authorization|x-api-key|api-key|x-auth-token|x-access-token|"
                            r"x-csrf-token|x-xsrf-token|x-session\S*)$", re.I)
_SECRET_FIELD = re.compile(r"(?i)([\"']?\b(?:password|passwd|pwd|secret|(?:access_|refresh_|id_)?token|api_?key|otp)\b[\"']?\s*[:=]\s*[\"']?)"
                           r"([^\"'&\s,}]{3,})")
_JWT = re.compile(r"\beyJ[\w-]{6,}\.[\w-]{4,}\.?[\w-]*")


class BadCapture(ValueError):
    """Why a capture could not be used, in words for the tester."""


# --- reading captures ------------------------------------------------------------
def _head_body(raw):
    raw = raw.replace("\r\n", "\n")
    head, _, body = raw.partition("\n\n")
    lines = head.split("\n")
    headers = []
    for ln in lines[1:]:
        k, sep, v = ln.partition(":")
        if sep:
            headers.append((k.strip(), v.strip()))
    return lines[0].strip(), headers, body


def _header(headers, name):
    return next((v for k, v in headers if k.lower() == name), "")


def _exchange(method, url, req_headers, req_body, status, resp_headers, body):
    return {"method": method.upper(), "url": url, "req_headers": req_headers, "req_body": req_body or "",
            "status": int(status), "resp_headers": resp_headers, "body": body or ""}


def _burp_items(root):
    def raw(el):
        text = (el.text or "") if el is not None else ""
        if el is not None and (el.get("base64") or "").lower() == "true":
            try:
                return base64.b64decode(text).decode("utf-8", "replace")
            except (binascii.Error, ValueError):
                return ""
        return text
    for item in root.findall("item"):
        request, response = raw(item.find("request")), raw(item.find("response"))
        line, headers, body = _head_body(request)
        first, resp_headers, resp_body = _head_body(response)
        m = re.match(r"HTTP/\S+\s+(\d{3})", first)
        url = (item.findtext("url") or "").strip()
        if m and url and line:
            yield _exchange(line.split(" ")[0], url, headers, body, m.group(1), resp_headers, resp_body)


def _har(data):
    for e in (data.get("log") or {}).get("entries") or []:
        q, r = e.get("request") or {}, e.get("response") or {}
        if not r.get("status") or not q.get("url"):
            continue                                    # Blocked, or served from cache.
        content = r.get("content") or {}
        text = content.get("text") or ""
        if content.get("encoding") == "base64":
            try:
                text = base64.b64decode(text).decode("utf-8", "replace")
            except (binascii.Error, ValueError):
                text = ""
        def pairs(hs):
            return [(str(h.get("name") or ""), str(h.get("value") or "")) for h in hs or [] if not str(h.get("name", "")).startswith(":")]
        headers = pairs(r.get("headers"))
        if content.get("mimeType") and not _header(headers, "content-type"):
            headers.append(("Content-Type", content["mimeType"]))
        yield _exchange(q.get("method") or "GET", q["url"], pairs(q.get("headers")), (q.get("postData") or {}).get("text"), r["status"],
                        headers, text)


def _raw(text):
    text = re.sub(r"^(HTTP/2)(?= )", "HTTP/2.0", text.replace("\r\n", "\n"), flags=re.M)
    text = re.sub(r"^([A-Z]+ \S+ HTTP/2)[ \t]*$", r"\1.0", text, flags=re.M)
    for e in em.parse_exchanges(text):
        q, r = e.get("request"), e.get("response")
        if not q or not r:
            continue
        target = q["target"]
        url = target if target.startswith("http") else f"https://{q['host']}{target}"
        flat = [[(k, v) for k, vs in x["headers"].items() for v in vs] for x in (q, r)]
        yield _exchange(q["method"], url, flat[0], q["body"], r["status"], flat[1], r["body"])


def read_capture(name, data):
    """The exchanges in one uploaded file: Burp "Save items", a HAR, or raw text."""
    if len(data) > MAX_FILE:
        raise BadCapture(f"{name} is larger than {MAX_FILE // 1024 // 1024} MB. Save only the requests to this site and try again.")
    start = data.lstrip(b"\xef\xbb\xbf \t\r\n")[:200]
    if start[:1] == b"{":
        try:
            found = list(_har(json.loads(data.decode("utf-8-sig", "replace"))))
        except (ValueError, AttributeError, TypeError):
            raise BadCapture(f"{name} is not a HAR file this can read.")
    elif start[:1] == b"<":
        # Burp's own files declare a DTD but no entities; a file with them is not one.
        if b"<!ENTITY" in data:
            raise BadCapture(f"{name} is not a Burp file this can read.")
        try:
            root = ET.fromstring(data)
        except ET.ParseError:
            raise BadCapture(f"{name} is not a complete XML file. Save it from Burp again.")
        if root.tag == "issues":
            raise BadCapture(f"{name} is a Burp scan report. For the matrix, select the requests in Proxy history and choose "
                             "\u201cSave items\u201d.")
        if root.tag != "items":
            raise BadCapture(f"{name} is not a Burp \u201cSave items\u201d file.")
        found = list(_burp_items(root))
    else:
        found = list(_raw(data.decode("utf-8", "replace")))
    if not found:
        raise BadCapture(f"{name} has no request with a response in it.")
    return found


# --- lining requests up -----------------------------------------------------------------
def _pairs(text):
    out = []
    for p in (text or "").split("&"):
        if p:
            k, _, v = p.partition("=")
            out.append((unquote_plus(k), unquote_plus(v)))
    return sorted((k, v) for k, v in out if not _VOLATILE.match(k))


def _body_key(ex):
    body, ctype = ex["req_body"].strip(), _header(ex["req_headers"], "content-type").lower()
    if not body:
        return ""
    if body[:1] in "{[":
        try:
            data = json.loads(body)
            if isinstance(data, dict):
                data = {k: v for k, v in data.items() if not _VOLATILE.match(str(k))}
            body = json.dumps(data, sort_keys=True)
        except ValueError:
            pass
    elif "multipart/" in ctype:
        body = "&".join(sorted(re.findall(r'name="([^"]+)"', body)))      # Its boundary differs every time.
    elif "=" in body and "\n" not in body:
        body = repr(_pairs(body))
    return hashlib.blake2b(body.encode("utf-8", "replace"), digest_size=6).hexdigest()


def is_page(ex):
    """Worth a row: not a picture, a script, or the browser asking permission."""
    if ex["method"] in ("OPTIONS", "HEAD", "CONNECT") or not ex["url"].startswith("http"):
        return False
    return not _STATIC.search(urlsplit(ex["url"]).path) and not _STATIC_TYPE.search(_header(ex["resp_headers"], "content-type"))


def row_of(ex):
    """What makes two requests the same request, whoever sent them."""
    u = urlsplit(ex["url"])
    query = "&".join(f"{k}={v}" for k, v in _pairs(u.query))
    host = (u.hostname or "").lower() + (f":{u.port}" if u.port and u.port not in (80, 443) else "")
    key = f"{ex['method']} {host} {u.path or '/'}?{query}#{_body_key(ex)}"
    return {"row": hashlib.blake2b(key.encode("utf-8", "replace"), digest_size=8).hexdigest(), "method": ex["method"], "scheme": u.scheme, "host": host,
            "path": _mask(u.path or "/")[:1000], "query": _mask(query)[:1000]}


# --- what an answer says --------------------------------------------------------------------
_CHANGING = re.compile(r"\b(?:[0-9a-f]{16,}|\d{9,}|\d{4}-\d\d-\d\d[T ]\d\d:\d\d[\d:.+Z-]*|\d\d:\d\d:\d\d|[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12})\b", re.I)


def _leaves(node, path=""):
    if isinstance(node, dict):
        for k, v in node.items():
            if not _VOLATILE.match(str(k)):
                yield from _leaves(v, f"{path}.{k}")
    elif isinstance(node, list):
        for v in node:
            yield from _leaves(v, path + "[]")
    elif node is not None and node != "":
        yield f"{path}={node}"


def _tokens(body, ctype):
    body = body[:400_000]
    if "json" in ctype or body.lstrip()[:1] in ("{", "["):
        try:
            return set(_leaves(json.loads(body)))
        except (ValueError, RecursionError):
            pass
    text = re.sub(r"(?is)<(script|style|noscript)\b.*?</\1>|<!--.*?-->", " ", body)
    links = re.findall(r"(?i)\b(?:href|src|action|name)\s*=\s*[\"']([^\"'?#]+)", text)
    lines = re.sub(r"<[^>]+>", "\n", text).split("\n")
    out = {_CHANGING.sub("#", re.sub(r"\s+", " ", html.unescape(x)).strip().lower()) for x in lines}
    return {x for x in out if x} | {"@" + x for x in links}


def sketch(body, ctype=""):
    """A small fixed-size summary two answers can be compared by. The lowest hashes of
    a set are a fair sample of it, so the overlap of two sketches estimates the overlap
    of the sets, and for short answers it is exact."""
    hashes = sorted(hashlib.blake2b(t.encode("utf-8", "replace"), digest_size=5).hexdigest() for t in _tokens(body, ctype.lower()))
    return {"n": len(hashes), "h": hashes[:_SKETCH]}


def alike(a, b):
    """How much of two answers is the same, 0 to 1."""
    if not a["n"] or not b["n"]:
        return 1.0 if a["n"] == b["n"] else 0.0
    x, y = set(a["h"]), set(b["h"])
    sample = set(sorted(x | y)[:_SKETCH])
    return len(sample & x & y) / len(sample)


def _holds_personal(body):
    body = body[:200_000]
    # One address is a contact link in a footer; several are a list of people.
    return bool(_PERSONAL.search(body)) or len({m.lower() for m in _EMAIL.findall(body)}) >= 3


def _state(ex):
    """(state, why) from one answer alone."""
    code, body = ex["status"], ex["body"]
    if code in (401, 403, 407):
        return "refused", f"Refused with {code}"
    if 300 <= code < 400:
        where = _header(ex["resp_headers"], "location")
        if _LOGIN.search(urlsplit(where).path or ""):
            return "refused", "Sent to the login page"
        # The path alone: what follows it can carry a one-time code.
        return "redirect", f"Redirected to {_mask(urlsplit(where).path)[:120] or 'another page'}"
    if code in (404, 410):
        return "missing", f"Not found ({code})"
    if code >= 400 or code < 200:
        return "error", f"Answered with {code}"
    if re.search(r"<input[^>]+type\s*=\s*[\"']?password", body, re.I) and not _LOGIN.search(urlsplit(ex["url"]).path):
        return "refused", "Shown a login form"
    words = re.sub(r"\s+", " ", re.sub(r"(?is)<(script|style)\b.*?</\1>|<[^>]+>", " ", body)).strip()
    if len(words) < 600 and _DENIED.search(words):
        return "refused", f"Told \u201c{_DENIED.search(words).group(0)}\u201d in a {code} answer"
    return "in", f"Answered with {code}"


def _mask(text):
    return _JWT.sub("[token]", _SECRET_FIELD.sub(r"\1[removed]", text)) if text else ""


def _headers_text(headers, who):
    return "\n".join(f"{k}: [session of {who}]" if _SECRET_HEADER.match(k) else f"{k}: {v}" for k, v in headers
                     if k.lower() not in ("content-length", "accept-encoding"))


def cell_of(ex, who):
    """What is stored for one account on one row. No session survives this."""
    u, ctype = urlsplit(ex["url"]), _header(ex["resp_headers"], "content-type")
    state, why = _state(ex)
    target = (u.path or "/") + (f"?{u.query}" if u.query else "")
    head = ex["req_headers"] if _header(ex["req_headers"], "host") else [("Host", u.netloc.rpartition("@")[2])] + ex["req_headers"]
    request = f"{ex['method']} {_mask(target)} HTTP/1.1\n{_headers_text(head, who)}\n\n{_mask(ex['req_body'])}"[:KEEP_REQUEST]
    body = _mask(ex["body"][:KEEP_BODY]) + (f"\n[excerpt: {KEEP_BODY:,} of {len(ex['body']):,} chars]" if len(ex["body"]) > KEEP_BODY else "")
    return {"status": ex["status"], "state": state, "why": why, "size": len(ex["body"]), "sketch": sketch(ex["body"], ctype),
            "html": "html" in ctype.lower() or ex["body"].lstrip()[:15].lower().startswith(("<!doctype", "<html")),
            "personal": _holds_personal(ex["body"]),
            "request": request.rstrip() + "\n", "response": f"HTTP/1.1 {ex['status']}\n{_headers_text(ex['resp_headers'], who)}\n\n{body}"}


def collect(exchanges, who):
    """One cell per row from a capture. A page fetched twice keeps the visit that got
    in: a session that later ran out says nothing about what the account may do."""
    cells, skipped = {}, 0
    for ex in exchanges:
        if not is_page(ex):
            skipped += 1
            continue
        row = row_of(ex)
        cell = {**row, **cell_of(ex, who)}
        old = cells.get(row["row"])
        if old is None and len(cells) >= MAX_ROWS:
            skipped += 1
        elif old is None or old["state"] != "in" or cell["state"] == "in":
            cells[row["row"]] = cell
    return list(cells.values()), skipped


# --- the matrix ------------------------------------------------------------------------------
WRITES = {"POST", "PUT", "PATCH", "DELETE"}


def permitted(policy, role):
    if policy.startswith("only:"):
        return str(role["id"]) == policy[5:] or role["level"] == "admin"
    return LEVELS[role["level"]] >= LEVELS[policy]


def valid_policy(policy, roles):
    return policy in ("", *LEVELS) or (policy.startswith("only:") and policy[5:] in {str(r["id"]) for r in roles})


def policy_words(policy, roles):
    if policy.startswith("only:"):
        return next((r["name"] for r in roles if str(r["id"]) == policy[5:]), "one account")
    return {"admin": " and ".join(r["name"] for r in roles if r["level"] == "admin") or "administrators", "user": "signed-in users",
            "guest": "everyone"}[policy]


def _shells(cells):
    """(role, sketch) of a page one account received for several different addresses:
    the frame a single-page app returns for any address. It carries no one's data."""
    seen = {}
    for c in cells:
        if c["state"] == "in" and c["html"]:
            seen.setdefault((c["role_id"], tuple(c["sketch"]["h"])), set()).add((c["host"], c["path"]))
    return {k for k, paths in seen.items() if len(paths) >= 3}


def build(roles, cells, policies):
    """Rows for the page. roles are ordered most privileged first."""
    roles = sorted(roles, key=lambda r: (-LEVELS[r["level"]], r["id"]))
    shells, rows = _shells(cells), {}
    for c in cells:
        rows.setdefault(c["row"], {})[c["role_id"]] = c
    out = []
    for rid, by_role in rows.items():
        any_cell = next(iter(by_role.values()))
        policy = policies.get(rid, "")
        got_in = {i: c for i, c in by_role.items()
                  if c["state"] == "in" and (i, tuple(c["sketch"]["h"])) not in shells}
        # Compared against the most privileged account that got in and may.
        ref = next((r for r in roles if r["id"] in got_in and (not policy or permitted(policy, r))), None)
        view, flagged, look, compared = {}, [], [], 0
        for r in roles:
            c = by_role.get(r["id"])
            if c is None:
                view[str(r["id"])] = {"state": "none", "why": "This account did not make this request", "status": 0}
                continue
            v = {"state": c["state"], "why": c["why"], "status": c["status"], "size": c["size"]}
            view[str(r["id"])] = v
            if c["state"] == "in" and r["id"] not in got_in:
                v.update(state="shell", why="The same frame this account receives for every address. The data comes from other requests")
                continue
            if c["state"] == "missing" and ref and ref["id"] != r["id"]:
                v.update(state="refused", why=f"Told it does not exist ({c['status']}), while {ref['name']} received it")
            if v["state"] != "in" or not ref or ref["id"] == r["id"]:
                continue
            compared += 1
            top = got_in[ref["id"]]
            score = alike(c["sketch"], top["sketch"])
            v["alike"] = round(score, 2)
            # Two empty lists are equal and show nobody anything.
            empty = c["sketch"]["n"] == 0 and any_cell["method"] not in WRITES
            v["match"] = "empty" if empty else "same" if score >= SAME else "similar" if score >= SIMILAR else "different"
            v["why"] = {"empty": f"Got in, and like {ref['name']} received nothing",
                        "same": f"Received the same content as {ref['name']}",
                        "similar": f"Got in, and {round(score * 100)}% of the content matches {ref['name']}\u2019s",
                        "different": f"Got in, with different content from {ref['name']}\u2019s"}[v["match"]]
            if policy:
                if not permitted(policy, r):
                    flagged.append((r["id"], v["match"]))
                    v["breaks"] = "proven" if v["match"] == "same" else "check"
                continue
            if v["match"] in ("same", "similar"):
                lower = LEVELS[r["level"]] < LEVELS[ref["level"]]
                path = any_cell["path"]
                if lower and _ADMIN.search(path) and not _LOGIN.search(path):
                    look.append("the address looks like it is for staff")
                if lower and any_cell["method"] in WRITES and not _LOGIN.search(path):
                    look.append("it changes something")
                if c["personal"] and r["level"] == "guest":
                    look.append("it holds personal details")
        # Ordinary accounts against each other, whoever else was let in: an
        # administrator may see every record, and two customers seeing the same one is
        # how one reads the other's.
        peers = [r for r in roles if r["level"] == "user" and r["id"] in got_in and got_in[r["id"]]["personal"]]
        twins = next(((a, b) for i, a in enumerate(peers) for b in peers[i + 1:]
                      if alike(got_in[a["id"]]["sketch"], got_in[b["id"]]["sketch"]) >= SAME), None)
        if twins and not policy:
            look.append(f"{twins[0]['name']} and {twins[1]['name']} both see the same personal details")
        states = [v["state"] for v in view.values()]
        if any(v.get("breaks") == "proven" for v in view.values()):
            flag, note = "broken", "An account got in that should not"
        elif any(v.get("breaks") for v in view.values()):
            flag, note = "check", "An account got in that should not, but its content differs. Compare the answers"
        elif policy and not ref:
            flag, note = "open", "No account that may open this did, so there is nothing to compare with"
        elif policy:
            flag, note = "holds", "Works as you marked it" + (", for the accounts tested" if "none" in states else "")
        elif look:
            flag, note = "look", "Worth a look: " + " and ".join(dict.fromkeys(look))
        elif not ref:
            flag, note = "open", "No account received this page"
        elif "none" in states:
            flag, note = "open", "Not tried from every account yet"
        elif compared:
            flag, note = "shared", "Several accounts see this, and nothing suggests they should not"
        else:
            flag, note = "refused", f"Only {ref['name']} got in"
        out.append({"row": rid, "method": any_cell["method"], "scheme": any_cell["scheme"], "host": any_cell["host"], "path": any_cell["path"],
                    "query": any_cell["query"], "policy": policy, "cells": view, "flag": flag, "note": note, "reference": str(ref["id"]) if ref else ""})
    order = {"broken": 0, "check": 1, "look": 2, "open": 3, "refused": 4, "shared": 5, "holds": 6}
    out.sort(key=lambda r: (order[r["flag"]], r["host"], r["path"], r["method"], r["query"]))
    return {"roles": [{"id": r["id"], "name": r["name"], "level": r["level"]} for r in roles], "rows": out,
            "counts": dict(Counter(r["flag"] for r in out))}


# --- findings ----------------------------------------------------------------------------------
MARK = "--- Access matrix ---"


def evidence(row, ref, other, words, score):
    return (f"{MARK}\nMeant for: {words}\n{other['name']} received the same content as {ref['name']} ({round(score * 100)}% of the whole answer)\n\n"
            f"--- As {ref['name']} ---\n{ref['request']}\n{ref['response']}\n\n"
            f"--- As {other['name']} ---\n{other['request']}\n{other['response']}")


def reread(text):
    """(allowed name, other name, how alike) from stored evidence, or None."""
    if MARK not in text:
        return None
    parts = re.split(r"^--- As (.{1,60}?) ---$", text.split(MARK, 1)[1], flags=re.M)
    if len(parts) != 5:
        return None
    answers = []
    for block in (parts[2], parts[4]):
        m = re.search(r"^HTTP/1\.1 (\d{3})$", block, re.M)
        if not m:
            return None
        _, headers, body = _head_body(block[m.start():].strip("\n"))
        answers.append((int(m.group(1)), sketch(re.sub(r"\n\[excerpt: [^\]]*\]\s*$", "", body), _header(headers, "content-type"))))
    if not all(200 <= code < 300 for code, _ in answers):
        return None
    return parts[1], parts[3], alike(answers[0][1], answers[1][1])


def candidates(matrix, texts, policies):
    """A finding per proven break, ready to commit. `texts` holds each cell's request
    and response as {(row, role_id): cell}."""
    import gemini_client as gc
    roles, out = {str(r["id"]): r for r in matrix["roles"]}, []
    for row in matrix["rows"]:
        for role_id, v in row["cells"].items():
            if v.get("breaks") != "proven":
                continue
            other, ref = roles[role_id], roles[row["reference"]]
            policy, writes = policies[row["row"]], row["method"] in WRITES
            words = policy_words(policy, matrix["roles"])
            a, b = texts[(row["row"], ref["id"])], texts[(row["row"], other["id"])]
            grave = b["personal"] or bool(_ADMIN.search(row["path"]))
            guest = other["level"] == "guest"
            vector = {"AV": "N", "AC": "L", "PR": "N" if guest else "L", "UI": "N", "S": "U", "C": "H" if grave else "L", "I": "H" if writes else "N", "A": "N"}
            score = gc.compute_cvss31_base(vector)
            if guest:
                title, cwe = "Missing Access Control: Pages Open Without Signing In", "CWE-306"
                desc = f"Pages meant for {words} answer visitors who have not signed in."
                fix = "Check for a valid session on the server before answering, for every page and API route that is not meant to be public."
            elif policy.startswith("only:"):
                title, cwe = "Broken Access Control: One Account Can Reach Another Account's Records (IDOR)", "CWE-639"
                desc = f"{other['name']} receives records that belong to {words}, by sending the same request from its own session."
                fix = "On every request, check on the server that the record belongs to the account asking for it. Hiding or scrambling the ID is not enough."
            else:
                title, cwe = f"Broken Access Control: {other['name']} Can Reach Functions Meant for {words}", "CWE-862"
                desc = f"The server answers {other['name']} on pages and actions meant for {words}. Hiding the link does not stop the request."
                fix = "Check the account's role on the server for every request, refuse by default, and answer 403 when the role does not match."
            url = f"{row['scheme']}://{row['host']}{row['path']}" + (f"?{row['query']}" if row["query"] else "")
            named = {"name": ref["name"], **a}, {"name": other["name"], **b}
            out.append((score, {
                "title": title, "severity": gc.cvss_band(score), "cwe": cwe, "status": "Need Review",
                "cvss": f"{gc.format_base_vector(vector)}  (Base {score:.1f}, {gc.cvss_band(score)})",
                "category": "Web Application/API Vulnerability", "affected_host": row["host"], "affected_url": url, "http_method": row["method"],
                "parameter": "", "description": desc, "evidence": evidence(row, *named, words, v["alike"]),
                "impact": ("Anyone on the internet" if guest else "An ordinary account") + " can " +
                          ("change data" if writes else "read data") + f" that is meant only for {words}.",
                "remediation": fix, "steps": f"1. Sign in as {ref['name']} and capture the request.\n2. Send the same request "
                               + ("without a session" if guest else f"with the session of {other['name']}") + ".\n3. Compare the two answers.",
                "references_data": f"{cwe}\nOWASP Top 10 A01 Broken Access Control",
                "additional_remarks": "[ACCESS MATRIX] Who the page is meant for was stated by the tester. Whether the accounts received the same "
                                      "content was compared in code.",
            }))
    # Worst first: findings of one kind are merged into the first, which lends the
    # merged one its score.
    return [f for _, f in sorted(out, key=lambda x: -x[0])]
