"""Sensors: deterministic leads, each pinned to the line it was seen on."""
import sensors

EVIDENCE = """GET /search?q=%3Cscript%3E HTTP/1.1
Host: portal.example.test
Origin: https://evil.example

HTTP/1.1 200 OK
Server: nginx/1.18.0
Content-Type: text/html
Access-Control-Allow-Origin: https://evil.example
Access-Control-Allow-Credentials: true
Set-Cookie: SESSIONID=abc123; Path=/

<html><body>Results for <b>"><script>alert(1)</script></b></body></html>

POST /api/login HTTP/1.1
Host: portal.example.test

{"user":"a"}

HTTP/1.1 500 Internal Server Error
Content-Type: text/html
X-Powered-By: PHP/7.4.3

You have an error in your SQL syntax; check the manual
internal host 10.0.3.14
"""


def kinds(leads):
    return {l["kind"] for l in leads}


def by_kind(leads, kind):
    return [l for l in leads if l["kind"] == kind]


def test_sweep_summary_counts_exchanges_and_lines():
    r = sensors.sweep(EVIDENCE)
    assert r["exchanges"] == 2
    assert r["requests"] == 2 and r["responses"] == 2
    assert r["lines"] == EVIDENCE.count("\n") + 1


def test_leads_found_and_located_on_their_lines():
    leads = sensors.sweep(EVIDENCE)["leads"]
    lines = EVIDENCE.splitlines()
    assert {"missing_header", "version_disclosure", "cors", "cookie_flags", "reflection",
            "sql_error", "internal_ip"} <= kinds(leads)
    for lead in leads:
        # Every lead quotes the line it names.
        assert lead["excerpt"] and lead["excerpt"] in lines[lead["line"] - 1]
    assert by_kind(leads, "cors")[0]["line"] == 8
    assert by_kind(leads, "cookie_flags")[0]["line"] == 10
    assert by_kind(leads, "sql_error")[0]["line"] == 23


def test_lead_ids_follow_line_order():
    leads = sensors.sweep(EVIDENCE)["leads"]
    assert [l["id"] for l in leads] == [f"L{i + 1}" for i in range(len(leads))]
    assert [l["line"] for l in leads] == sorted(l["line"] for l in leads)


def test_missing_header_is_one_lead_per_header_with_a_count():
    page = "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<html></html>\n\n"
    leads = sensors.sweep(page * 3)["leads"]
    csp = [l for l in leads if "Content-Security-Policy" in l["label"]]
    assert len(csp) == 1
    assert "2 more" in csp[0]["label"]


def test_frame_ancestors_satisfies_x_frame_options():
    page = ("HTTP/1.1 200 OK\nContent-Type: text/html\n"
            "Content-Security-Policy: frame-ancestors 'none'\n\n<html></html>\n")
    labels = [l["label"] for l in sensors.sweep(page)["leads"]]
    assert not any("X-Frame-Options" in x for x in labels)
    assert not any("Content-Security-Policy" in x for x in labels)


def test_json_responses_are_not_held_to_page_headers():
    api = "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{}\n"
    assert not by_kind(sensors.sweep(api)["leads"], "missing_header")


def test_cookie_with_all_flags_is_not_a_lead():
    ok = "HTTP/1.1 200 OK\nSet-Cookie: s=1; Secure; HttpOnly; SameSite=Lax\n\n"
    assert not by_kind(sensors.sweep(ok)["leads"], "cookie_flags")


def test_reflection_needs_markup_characters():
    plain = "GET /item?id=12345 HTTP/1.1\nHost: x\n\nHTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"id\":\"12345\"}\n"
    assert not by_kind(sensors.sweep(plain)["leads"], "reflection")


def test_jwt_alg_none():
    # {"alg":"none","typ":"JWT"} . {"sub":"1234567890"} .
    tok = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxMjM0NTY3ODkwIn0."
    leads = sensors.sweep(f"GET / HTTP/1.1\nAuthorization: Bearer {tok}\n")["leads"]
    assert by_kind(leads, "jwt_none")


def test_secrets_and_credentials_in_urls():
    text = "key=AKIAABCDEFGHIJKLMNOP\nGET /login?password=hunter22 HTTP/1.1\n"
    leads = sensors.sweep(text)["leads"]
    assert by_kind(leads, "secret")[0]["line"] == 1
    assert by_kind(leads, "credential_in_url")[0]["line"] == 2


def test_sweep_never_raises_on_junk():
    for junk in ("", None, "\x00\x01HTTP/1.1 999", "GET  HTTP/1.1\n\n\n" * 50):
        r = sensors.sweep(junk)
        assert isinstance(r["leads"], list)


def test_files_are_listed_from_attachment_headers():
    r = sensors.sweep("notes\n\n--- burp.xml ---\n<x/>\n\n--- app.log ---\nline\n")
    assert r["files"] == ["burp.xml", "app.log"]


def test_coverage_by_cwe_title_or_evidence():
    leads = sensors.sweep(EVIDENCE)["leads"]
    cookie = by_kind(leads, "cookie_flags")[0]
    assert sensors.covered(cookie, {"title": "Session cookie missing HttpOnly", "cwe": "CWE-1004"})
    assert sensors.covered(cookie, {"title": "Cookie Without Secure Flag"})
    assert sensors.covered(cookie, {"title": "Weak session", "evidence": cookie["excerpt"]})
    assert not sensors.covered(cookie, {"title": "SQL Injection in search", "cwe": "CWE-89"})


def test_uncovered_returns_only_unaccounted_leads():
    leads = sensors.sweep(EVIDENCE)["leads"]
    findings = [{"title": "SQL Injection", "cwe": "CWE-89"}]
    missed = sensors.uncovered(leads, findings)
    assert not by_kind(missed, "sql_error")
    assert by_kind(missed, "cors")


def test_hints_block_is_phrased_as_leads():
    leads = sensors.sweep(EVIDENCE)["leads"]
    block = sensors.hints_block(leads)
    assert "leads, not conclusions" in block
    assert f"line {leads[0]['line']}" in block
    assert sensors.hints_block([]) == ""


def test_locate_finds_quoted_lines():
    assert sensors.locate("Set-Cookie: SESSIONID=abc123; Path=/", EVIDENCE) == [10]
    assert sensors.locate("Server: nginx/1.18.0\nX-Powered-By: PHP/7.4.3", EVIDENCE) == [6, 21]
    assert sensors.locate("not in there at all", EVIDENCE) == []
    assert sensors.locate("", EVIDENCE) == []
