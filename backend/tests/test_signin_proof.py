"""The four questions on the sign-in page, answered by the engine itself.

frontend/src/lib/signinProof.ts holds what a visitor is shown when they try each
one. Every outcome and every sentence there has to be what the engine returns for
the same exchange, so a change on either side fails here."""
import json
import os
import re

import pytest

import next_request
import retest_now
import safe_fetch
from test_access_matrix import ex, matrix, row

PAGE = os.path.join(os.path.dirname(__file__), "..", "..", "frontend", "src", "lib", "signinProof.ts")
HOST = "shop.example.test"


@pytest.fixture(scope="module")
def page():
    if not os.path.exists(PAGE):
        pytest.skip("frontend not checked out")
    return open(PAGE, encoding="utf-8").read()


XSS = {"id": 1, "title": "Cross Site Scripting (Reflected)", "severity": "High", "status": "Need Review", "parameter": "q",
       "affected_url": f"https://{HOST}/search?q=shoes", "description": "Reflected XSS in q parameter.",
       "evidence": f"GET /search?q=shoes HTTP/1.1\nHost: {HOST}\n\nHTTP/1.1 200 OK\nContent-Type: text/html\n\n<p>Results for shoes</p>"}


def test_is_it_real(page):
    plan = next_request.build(XSS)
    assert plan["steps"][0]["request"].split("\n")[0] in page and plan["why"] in page
    answers = re.findall(r'body: "([^"]+)",\s*status: "([^"]+)",\s*said: "([^"]+)"', page)
    assert [a[1] for a in answers] == ["Confirmed", "False Positive", "Need Review"]
    for body, status, said in answers:
        got, _ = next_request.judge(XSS, 0, ["HTTP/1.1 200 OK\nContent-Type: text/html\n\n" + body])
        assert (got["status"], got["summary"]) == (status, said)


USERS = json.dumps([{"id": i, "email": f"p{i}@example.test", "role": "buyer"} for i in range(20)])
ORDER = json.dumps({"id": 1001, "email": "alice@example.test", "address": "12 Harbour Road", "phone": "+44 20 7946 0958",
                    "items": [{"sku": f"S{i}", "qty": i} for i in range(1, 6)]})
SHOP = json.dumps([{"sku": f"S{i}", "name": f"Shoe {i}", "price": 10 + i} for i in range(12)])
BODY = {"/api/orders/1001": ORDER, "/api/admin/users": USERS, "/api/products": SHOP}


def test_who_else_gets_in(page):
    rows = re.findall(r'path: "([^"]+)",\s*got: \[([^\]]+)\],\s*unmarked: "([^"]+)",\s*choices: \[(.*?)\],\s*\}', page, re.S)
    assert [r[0] for r in rows] == list(BODY)
    captures = {rid: [ex(path, body=BODY[path]) if got.split(",")[rid - 1].strip() == "true" else ex(path, 403) for path, got, _, _ in rows]
                for rid in (1, 2, 3, 4)}
    m, _, _ = matrix(captures)
    for path, got, unmarked, choices in rows:
        assert row(m, path)["note"] == unmarked
        for policy, allow in re.findall(r'policy: "([^"]+)".*?allow: \[([^\]]+)\]', choices):
            r = row(matrix(captures, {("GET", path): policy})[0], path)
            broken = [r["cells"][str(i)].get("breaks") == "proven" for i in (1, 2, 3, 4)]
            may = [a.strip() == "true" for a in allow.split(",")]
            assert broken == [g.strip() == "true" and not a for g, a in zip(got.split(","), may)], (path, policy)
            assert r["note"] == re.search(r'export const %s = "([^"]+)"' % ("BROKEN" if any(broken) else "HOLDS"), page).group(1)


def test_is_it_fixed(page, monkeypatch):
    finding = {"title": "Missing Anti-clickjacking Header", "severity": "Medium", "affected_url": f"https://{HOST}/account",
               "evidence": f"GET /account HTTP/1.1\nHost: {HOST}\n\nHTTP/1.1 200 OK\nContent-Type: text/html\n\n<html><body>Account</body></html>"}
    cases = re.findall(r'headers: \[(true|false), (true|false)\],\s*outcome: "([^"]+)",\s*said: "([^"]+)"', page)
    assert [c[2] for c in cases] == ["fixed", "open"]
    for first, second, outcome, said in cases:
        replies = iter([first, second])

        def send(method, url, headers=()):
            has = [("X-Frame-Options", "DENY")] if next(replies) == "true" else []
            return {"status": 200, "reason": "OK", "headers": [("Content-Type", "text/html"), *has], "body": "<html><body>Account</body></html>",
                    "tls_note": "", "ms": 5, "cut": False, "request": f"GET /account HTTP/1.1\nHost: {HOST}\n\n"}
        monkeypatch.setattr(safe_fetch, "send", send)
        got = retest_now.check(finding)
        assert (got["outcome"], got["summary"]) == (outcome, said)
