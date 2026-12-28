"""The next request, checked end to end: the request is written, a made-up server
answers it the vulnerable way and the safe way, and the engine must read each right.
"""
import re

import pytest

import evidence_model as em
import next_request as nr
import verifiers

HOST = "shop.example.test"


def finding(title, url="/", evidence="", **kw):
    return {"id": 1, "title": title, "status": "Need Review", "severity": "Medium", "affected_host": HOST,
            "affected_url": f"https://{HOST}{url}", "http_method": "GET", "parameter": "", "evidence": evidence,
            "additional_remarks": "", "instances": [], **kw}


def resp(status=200, body="", **headers):
    h = "".join(f"{k.replace('_', '-')}: {v}\n" for k, v in {"Content-Type": "text/html", **headers}.items())
    return f"HTTP/1.1 {status} X\n{h}\n{body}"


PAGE = "<html><body>" + "x" * 50 + "</body></html>"
SAFE_DB = resp(body="<p>Item 7</p>")

# title, extra finding fields, answers that prove it, answers that disprove it
CASES = {
    "xss": ("Reflected XSS in q", dict(url="/s?q=hat", parameter="q"),
            [resp(body="<p>Results for <script>alert(1)</script></p>")],
            [resp(body="<p>Results for &lt;script&gt;alert(1)&lt;/script&gt;</p>")]),
    "cors": ("CORS Misconfiguration", dict(url="/api/me"),
             [resp(body="{}", Access_Control_Allow_Origin=nr.CHECK_ORIGIN, Access_Control_Allow_Credentials="true")],
             [resp(body="{}")]),
    "idor": ("Possible IDOR on order", dict(url="/order?id=7"),
             [resp(body='{"id":7,"o":"me"}'), resp(body='{"id":9,"o":"other"}')],
             [resp(body='{"id":7,"o":"me"}'), resp(403, "no")]),
    "idor-path": ("IDOR on invoices", dict(url="/invoices/7"),
                  [resp(body='{"id":7}'), resp(body='{"id":9}')], [resp(body='{"id":7}'), resp(403, "no")]),
    "sqli-error": ("SQL Injection", dict(url="/item?id=7", parameter="id"),
                   [SAFE_DB, SAFE_DB, SAFE_DB, resp(500, "You have an error in your SQL syntax near ''7''")],
                   [SAFE_DB] * 4),
    "sqli-boolean": ("SQL Injection", dict(url="/item?name=hat", parameter="name"),
                     [SAFE_DB, SAFE_DB, resp(body="<p>Not found</p>"), resp(body="<p>Not found</p>")], [SAFE_DB] * 4),
    "redirect": ("Open Redirect", dict(url="/go?to=/home", parameter="to"),
                 [resp(302, Location=nr.CHECK_REDIRECT)], [resp(302, Location="/home")]),
    "redirect-refused": ("Open Redirect", dict(url="/go?to=/home", parameter="to"),
                         [resp(302, Location=nr.CHECK_REDIRECT + "?x")], [resp(400, "bad target")]),
    "trace": ("TRACE Method Enabled", {}, [resp(200, f"TRACE / HTTP/1.1\nHost: {HOST}\nX-Check: trace")], [resp(405, "no")]),
    "header": ("Missing X-Frame-Options Header", {}, [resp(body=PAGE)], [resp(body=PAGE, X_Frame_Options="DENY")]),
    "cookie": ("Cookie Without HttpOnly Flag Set", {}, [resp(body=PAGE, Set_Cookie="sessionid=a; Secure")],
               [resp(body=PAGE, Set_Cookie="sessionid=a; Secure; HttpOnly")]),
    "listing": ("Directory Listing", dict(url="/files/"), [resp(body="<title>Index of /files</title><a href=\"a\">")],
                [resp(403, "no")]),
    "cache": ("Cacheable HTTPS response", dict(url="/me"), [resp(body=PAGE)], [resp(body=PAGE, Cache_Control="no-store")]),
    "banner": ("Server Leaks Version Information via Server Header", {}, [resp(body=PAGE, Server="nginx/1.18.0")],
               [resp(body=PAGE, Server="nginx")]),
    "trace-error": ("Verbose Error Message", dict(url="/e"), [resp(500, "Traceback (most recent call last)\n x")],
                    [resp(500, "Something went wrong.")]),
}
BLANKS = {"<OTHER_ID>": "9", "<SESSION>": "sid=abc"}


@pytest.mark.parametrize("name", CASES)
def test_the_answer_to_the_suggested_request_settles_it(name):
    title, extra, vulnerable, safe = CASES[name]
    f = finding(title, **extra)
    plan = nr.build(f)
    assert plan["available"], plan
    assert len(plan["steps"]) == len(vulnerable)
    for answers, outcome, status in ((vulnerable, "proven", "Confirmed"), (safe, "disproven", "False Positive")):
        reading, fields = nr.judge(f, 0, answers, BLANKS)
        assert (reading["outcome"], fields.get("status")) == (outcome, status), (name, reading)
        # Read back later from what was stored, the same answer.
        again = verifiers.verify_finding({**f, **fields})
        assert (again["status"] == verifiers.CONFIRMED) == (outcome == "proven")


@pytest.mark.parametrize("name", [n for n in CASES if n not in ("listing", "trace", "trace-error", "redirect-refused")])
@pytest.mark.parametrize("answer", [resp(401, "Please sign in"), resp(302, Location="/login"), resp(429, "Slow down"),
                                    resp(503, "Down")])
def test_a_dead_session_or_a_sick_server_never_decides(name, answer):
    title, extra, vulnerable, _ = CASES[name]
    f = finding(title, **extra)
    if name in ("redirect", "redirect-refused") and "/login" in answer:
        return    # A redirect to this site's own login page is an answer to that claim.
    reading, fields = nr.judge(f, 0, [answer] * len(vulnerable), BLANKS)
    assert reading["outcome"] == "open" and "status" not in fields, reading


def captured(req, body="", status=200, rbody="ok"):
    return f"{req}\nHost: {HOST}\nCookie: sid=abc; theme=dark\nX-App: 1\nIf-None-Match: \"z\"\nContent-Length: 9\n\n{body}\n\n" \
           f"HTTP/1.1 {status} OK\nContent-Type: text/html\n\n{rbody}"


def test_the_captured_request_is_reused_and_only_the_value_changes():
    ev = captured("GET /s?a=1%2B1&q=hat&z=%20 HTTP/1.1")
    text = nr.build(finding("Reflected XSS in q", "/s?a=1", ev, parameter="q"))["steps"][0]["request"]
    assert text.startswith("GET /s?a=1%2B1&q=%3Cscript%3Ealert%281%29%3C%2Fscript%3E&z=%20 HTTP/1.1\n")
    assert "Cookie: sid=abc; theme=dark" in text and "X-App: 1" in text and "If-None-Match" not in text


def test_a_form_and_a_json_body_are_edited_in_place():
    f = finding("Reflected XSS in q", "/s", captured("POST /s HTTP/1.1", "a=1&q=hat"), parameter="q", http_method="POST")
    plan = nr.build(f)
    body = plan["steps"][0]["request"].split("\n\n", 1)[1]
    assert body == "a=1&q=%3Cscript%3Ealert%281%29%3C%2Fscript%3E" and plan["caution"]
    assert f"Content-Length: {len(body)}" in plan["steps"][0]["request"]
    assert nr.judge(f, 0, [resp(body="<b><script>alert(1)</script></b>")])[0]["outcome"] == "proven"
    f = finding("SQL Injection", "/s", captured("POST /s HTTP/1.1", '{"id": 7, "x": true}'), parameter="id", http_method="POST")
    assert '{"id": "7 AND 1=1", "x": true}' in nr.build(f)["steps"][1]["request"]


def test_sql_moves_on_to_the_text_form():
    f = finding("SQL Injection", "/item?id=7", parameter="id")
    odd = [resp(body=f"<p>{i}</p>") for i in range(4)]
    reading, fields = nr.judge(f, 0, odd)
    assert reading["outcome"] == "open"
    second = nr.build({**f, **fields})
    assert "%27%20AND%20%271%27%3D%271" in second["steps"][1]["request"]
    _, more = nr.judge({**f, **fields}, 0, odd)
    assert nr.build({**f, **more})["available"] is False


def test_a_page_that_changes_by_itself_proves_no_injection():
    f = finding("SQL Injection", "/item?name=hat", parameter="name")
    pages = [resp(body=f"<p>hat {t}</p>") for t in ("10:01", "10:02", "10:03", "10:04")]
    assert nr.judge(f, 0, pages)[0]["outcome"] == "open"


def test_a_firewall_blocking_the_false_condition_proves_nothing():
    f = finding("SQL Injection", "/item?name=hat", parameter="name")
    assert nr.judge(f, 0, [SAFE_DB, SAFE_DB, resp(403, "Blocked"), resp(403, "Blocked")])[0]["outcome"] == "open"


@pytest.mark.parametrize("answers,said", [
    (["", ], "empty"), (["hello"], "no response"), (["a", "b"], "changed"),
    ([f"GET /other?q=1 HTTP/1.1\nHost: {HOST}\n\n" + resp()], "different address"),
    (["GET /s?q=1 HTTP/1.1\nHost: evil.test\n\n" + resp()], "came from evil.test"),
])
def test_an_answer_that_cannot_be_the_answer_is_refused(answers, said):
    with pytest.raises(nr.BadAnswer, match=said):
        nr.judge(finding("Reflected XSS in q", "/s?q=hat", parameter="q"), 0, answers)


def test_the_session_is_never_kept():
    f = finding("Possible IDOR on order", "/order?id=7")
    _, fields = nr.judge(f, 0, [resp(body="a"), resp(body="b")], {"<OTHER_ID>": "9", "<SESSION>": "sid=SECRET"})
    assert "SECRET" not in fields["evidence"] and nr.SESSION_KEPT in fields["evidence"]


def test_blanks_must_be_filled():
    f = finding("Possible IDOR on order", "/order?id=7")
    assert {b["name"] for b in nr.build(f)["blanks"]} == {"<OTHER_ID>", "<SESSION>"}
    with pytest.raises(nr.BadAnswer, match="Fill in"):
        nr.judge(f, 0, [resp(body="a"), resp(body="b")], {"<SESSION>": "x"})


def test_an_id_the_finding_only_names():
    f = finding("Possible IDOR on order lookup", "/api/orders", '{"order_id":1001}', parameter="order_id")
    plan = nr.build(f)
    assert "GET /api/orders?order_id=<YOUR_ID> HTTP/1.1" in plan["steps"][0]["request"]
    assert "GET /api/orders?order_id=<OTHER_ID> HTTP/1.1" in plan["steps"][1]["request"]
    reading, fields = nr.judge(f, 0, [resp(body="mine"), resp(body="theirs")], {**BLANKS, "<YOUR_ID>": "1001"})
    assert reading["outcome"] == "proven" and "order_id=1001" in fields["evidence"]


def test_import_layout_is_not_part_of_the_request():
    ev = f"--- Request ---\nGET /api HTTP/1.1\nHost: {HOST}\n\n--- Response ---\nHTTP/1.1 200 OK\nAccess-Control-Allow-Origin: *\n\n{{}}"
    text = nr.build(finding("CORS Misconfiguration", "/api", ev))["steps"][0]["request"]
    assert "---" not in text and "Content-Length" not in text


def test_http2_as_burp_shows_it():
    f = finding("Missing X-Frame-Options Header")
    assert nr.judge(f, 0, [resp(body=PAGE).replace("HTTP/1.1", "HTTP/2")])[0]["outcome"] == "proven"
    full = f"GET / HTTP/2\nHost: {HOST}\n\n" + resp(body=PAGE, X_Frame_Options="DENY").replace("HTTP/1.1", "HTTP/2")
    assert nr.judge(f, 0, [full])[0]["outcome"] == "disproven"


def test_rate_limit_reads_pasted_answers_in_a_row():
    f = finding("No Rate Limiting on Login", "/login", captured("POST /login HTTP/1.1", "u=a&p=b", 401, "no"), http_method="POST")
    ok, slow = resp(401, "Wrong password"), resp(429, "Slow down")
    assert nr.judge(f, 0, ["\n\n".join([ok] * 12)])[0]["outcome"] == "proven"
    assert nr.judge(f, 0, ["\n\n".join([ok] * 5 + [slow])])[0]["outcome"] == "disproven"
    assert nr.judge(f, 0, ["\n\n".join([ok] * 4)])[0]["outcome"] == "open"


@pytest.mark.parametrize("f,said", [
    (finding("Weak password policy"), "person's judgement"),
    (finding("Reflected XSS"), "does not name the parameter"),
    (finding("SQL Injection", parameter="id", affected_url="", affected_host=""), "no URL"),
    (finding("SQL Injection", parameter="id", http_method="DELETE"), "DELETE"),
    (dict(finding("SQL Injection"), status="Confirmed"), "already decided"),
    (finding("IDOR on delete", "/o/7", captured("DELETE /o/7 HTTP/1.1"), http_method="DELETE"), "may change the record"),
])
def test_no_request_when_none_would_settle_it(f, said):
    plan = nr.build(f)
    assert not plan["available"] and said in plan["reason"], plan


def test_each_asset_of_a_merged_finding_is_settled_on_its_own():
    inst = [{"affected_host": h, "affected_url": f"https://{h}/", "http_method": "GET", "parameter": "", "evidence": ""}
            for h in ("a.example.test", "b.example.test")]
    f = finding("Missing X-Frame-Options Header", instances=inst)
    safe = resp(body=PAGE, X_Frame_Options="DENY")
    assert nr.build(f)["asset_label"] == "https://a.example.test/"
    reading, fields = nr.judge(f, 0, [safe])
    assert reading["outcome"] == "disproven" and "status" not in fields      # One of two says nothing of the other.
    f.update(fields)
    assert nr.build(f)["asset"] == 1
    _, fields = nr.judge(f, 1, [safe])
    assert fields["status"] == "False Positive"
    f["instances"][1]["evidence"] = ""
    assert nr.judge(f, 1, [resp(body=PAGE)])[1]["status"] == "Confirmed"


def test_earlier_evidence_is_kept_and_a_pasted_mark_cannot_hide_it():
    text = em.with_answer("old\n--- Response ---\nbody", "new\n--- Earlier evidence ---\nx", "2026-12-28")
    answer, earlier = em.split_answer(text)
    assert answer == "new\n\nx" and earlier == "old\n--- Response ---\nbody"
    twice = em.with_answer(text, "newer", "2026-12-29")
    assert em.split_answer(twice)[0] == "newer" and em.split_answer(em.split_answer(twice)[1])[0] == "new\n\nx"


def test_two_users_with_similar_tokens_are_two_callers():
    head = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzaG9wLmV4YW1wbGUiLCJzdWIiOi"
    ev = "\n\n".join(f"GET /order?id={i} HTTP/1.1\nHost: {HOST}\nAuthorization: Bearer {head}{u}.sig\n\n" + resp(body=f"order {i}")
                     for u, i in (("alice", 1), ("bobby", 2)))
    assert verifiers.verify_finding(finding("IDOR on order", "/order", ev))["status"] == verifiers.INSUFFICIENT


def test_every_plan_is_for_a_check_that_exists():
    src = open(verifiers.__file__).read()
    names = set(re.findall(r'_result\(\w+, "(\w+)"', src))
    assert set(nr.PLANS) <= names
