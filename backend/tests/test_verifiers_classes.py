"""The classes scanners raise most, checked in code: what each one confirms,
refutes, calls not applicable, and declines to decide.

NOT APPLICABLE is the important new answer. The scanner was right about the fact
(CSP is absent) and wrong that it matters (on a JSON body). Treating those as
confirmations filled reports with noise; treating them as refutations would have
called the scanner a liar. Neither is true."""
import verifiers as v


def ex(status="200 OK", headers=(), body="<html><body>x</body></html>", method="GET", path="/x", req_headers=(),
       req_body=""):
    req = f"{method} {path} HTTP/1.1\nHost: app.example.test\n" + "".join(h + "\n" for h in req_headers)
    if req_body:
        req += "\n" + req_body + "\n"
    resp = f"HTTP/1.1 {status}\n" + "".join(h + "\n" for h in headers)
    return req + "\n" + resp + "\n" + body


def check(title, evidence, **kw):
    f = {"title": title, "evidence": evidence, "affected_url": kw.pop("url", "https://app.example.test/x")}
    f.update(kw)
    return v.verify_finding(f)


HTML = "Content-Type: text/html"
JSON = "Content-Type: application/json"


class TestHeaderApplicability:
    def test_csp_missing_on_html_is_confirmed(self):
        assert check("Content Security Policy (CSP) Header Not Set", ex(headers=[HTML]))["status"] == v.CONFIRMED

    def test_csp_missing_on_json_is_not_applicable(self):
        r = check("Content Security Policy (CSP) Header Not Set", ex(headers=[JSON], body="{}"))
        assert r["status"] == v.NOT_APPLICABLE

    def test_header_missing_on_an_empty_redirect_is_not_applicable(self):
        r = check("Content Security Policy (CSP) Header Not Set",
                  ex(status="302 Found", headers=["Location: /y"], body=""))
        assert r["status"] == v.NOT_APPLICABLE

    def test_hsts_over_plain_http_is_not_applicable(self):
        r = check("Strict-Transport-Security Header Not Set", ex(headers=[HTML]), url="http://app.example.test/x")
        assert r["status"] == v.NOT_APPLICABLE

    def test_hsts_applies_to_any_https_response(self):
        r = check("Strict-Transport-Security Header Not Set", ex(headers=[JSON], body="{}"))
        assert r["status"] == v.CONFIRMED

    def test_frame_ancestors_covers_a_missing_x_frame_options(self):
        r = check("Missing Anti-clickjacking Header",
                  ex(headers=[HTML, "Content-Security-Policy: frame-ancestors 'self'"]))
        assert r["status"] == v.REFUTED

    def test_frameable_response_wording_is_a_missing_header_claim(self):
        assert check("Frameable response (potential Clickjacking)", ex(headers=[HTML]))["status"] == v.CONFIRMED

    def test_a_description_does_not_turn_another_class_into_a_header_claim(self):
        """Regression: the old check read the description, so a CSP-wildcard finding
        whose boilerplate said "no header" was refuted as a missing-CSP claim."""
        r = check("CSP: Wildcard Directive",
                  ex(headers=[HTML, "Content-Security-Policy: script-src *"]),
                  description="If no Content-Security-Policy header is set, browsers apply no policy.")
        assert r["status"] == v.CONFIRMED and r["checks"][0]["verifier"] == "csp_directive"


class TestCookies:
    def test_a_session_cookie_without_httponly_is_confirmed(self):
        r = check("Cookie No HttpOnly Flag", ex(headers=[HTML, "Set-Cookie: SESSIONID=a1; Path=/; Secure"]))
        assert r["status"] == v.CONFIRMED and "SESSIONID" in r["summary"]

    def test_a_preference_cookie_without_httponly_is_held(self):
        r = check("Cookie No HttpOnly Flag", ex(headers=[HTML, "Set-Cookie: lang=en; Path=/; Secure"]))
        assert r["status"] == v.INSUFFICIENT

    def test_the_named_cookie_is_the_one_judged(self):
        r = check("Cookie Without Secure Flag",
                  ex(headers=[HTML, "Set-Cookie: theme=dark; Path=/", "Set-Cookie: sid=9; Path=/; Secure"]),
                  parameter="sid")
        assert r["status"] == v.REFUTED

    def test_burp_wording(self):
        r = check("SSL cookie without secure flag set", ex(headers=[HTML, "Set-Cookie: SESSION=x; HttpOnly"]))
        assert r["status"] == v.CONFIRMED


class TestDisclosure:
    def test_a_versioned_server_header_is_confirmed(self):
        r = check('Server Leaks Version Information via "Server" HTTP Response Header Field',
                  ex(headers=[HTML, "Server: Apache/2.4.49 (Unix)"]))
        assert r["status"] == v.CONFIRMED

    def test_a_product_name_alone_is_not_a_version_leak(self):
        r = check('Server Leaks Version Information via "Server" HTTP Response Header Field',
                  ex(headers=[HTML, "Server: nginx"]))
        assert r["status"] == v.REFUTED

    def test_the_scanner_capture_is_used_when_there_is_no_exchange(self):
        r = v.verify_finding({"title": 'Server Leaks Version Information via "Server" HTTP Response Header Field',
                              "evidence": "Apache/2.4.49 (Unix)"})
        assert r["status"] == v.CONFIRMED and r["checks"][0]["basis"] == "scanner capture"

    def test_private_ip_must_be_in_the_response(self):
        yes = check("Private IP Disclosure", ex(headers=[JSON], body='{"up":"10.0.4.12:80"}'))
        no = check("Private IP Disclosure", ex(headers=[JSON], body='{"up":"ok"}'))
        assert yes["status"] == v.CONFIRMED and no["status"] == v.REFUTED

    def test_a_developer_note_is_not_a_disclosure(self):
        r = check("Information Disclosure - Suspicious Comments",
                  ex(headers=[HTML], body="<!-- TODO: tidy layout --><p>x</p>"))
        assert r["status"] == v.NOT_APPLICABLE

    def test_a_credential_in_a_comment_is(self):
        r = check("Information Disclosure - Suspicious Comments",
                  ex(headers=[HTML], body="<!-- db password: hunter2 --><p>x</p>"))
        assert r["status"] == v.CONFIRMED

    def test_a_unix_timestamp_is_not_applicable(self):
        r = v.verify_finding({"title": "Timestamp Disclosure - Unix", "evidence": "1700000000"})
        assert r["status"] == v.NOT_APPLICABLE

    def test_a_visible_library_version_is_confirmed(self):
        r = check("Vulnerable JS Library", ex(headers=["Content-Type: application/javascript"],
                                              body="/*! jQuery v1.8.1 */"),
                  url="https://app.example.test/js/jquery-1.8.1.min.js")
        assert r["status"] == v.CONFIRMED

    def test_a_server_version_claim_is_checked_against_the_server_header(self):
        """Regression: a library check claimed "nginx Version with Known
        Vulnerabilities" and held it for not naming a library version."""
        yes = check("nginx Version with Known Vulnerabilities", ex(headers=[HTML, "Server: nginx/1.18.0"]))
        bare = check("nginx Version with Known Vulnerabilities", ex(headers=[HTML, "Server: nginx"]))
        none = check("nginx Version with Known Vulnerabilities", ex(headers=[HTML]))
        assert yes["status"] == v.CONFIRMED and "nginx/1.18.0" in yes["summary"]
        assert bare["status"] == v.INSUFFICIENT and "no version" in bare["summary"]
        assert none is None

    def test_a_password_in_the_url(self):
        r = check("Password Sent in URL Query String",
                  ex(path="/login?user=a&password=Winter1", status="302 Found", headers=["Location: /"], body=""),
                  url="https://app.example.test/login")
        assert r["status"] == v.CONFIRMED


class TestInjectionClasses:
    def test_sql_error_to_a_quote_is_confirmed(self):
        r = check("SQL Injection", ex(path="/x?id=1%27", status="500 Internal Server Error", headers=[HTML],
                                     body="You have an error in your SQL syntax near '1''"))
        assert r["status"] == v.CONFIRMED

    def test_identical_true_and_false_responses_refute_boolean_injection(self):
        a = ex(path="/x?id=2", headers=[HTML], body="<p>mug</p>")
        b = ex(path="/x?id=2%20AND%201%3D2", headers=[HTML], body="<p>mug</p>")
        assert check("SQL Injection - Boolean Based", a + "\n\n" + b)["status"] == v.REFUTED

    def test_a_measured_delay_matching_the_sleep_is_confirmed(self):
        text = ("The payload '||pg_sleep(10)-- was submitted. The application took 10021 milliseconds to respond, "
                "compared with 412 milliseconds for the original request.\n\n" + ex(path="/x?id=7"))
        r = check("SQL injection", text)
        assert r["status"] == v.CONFIRMED and r["checks"][0]["basis"] == "scanner measurement"

    def test_no_delay_refutes_time_based(self):
        text = ("The payload '||pg_sleep(10)-- was submitted. The application took 520 milliseconds to respond, "
                "compared with 412 milliseconds for the original request.")
        assert v.verify_finding({"title": "SQL injection (time-based)", "evidence": text})["status"] == v.REFUTED

    def test_open_redirect_to_the_same_host_is_refuted(self):
        r = check("Open Redirect", ex(path="/go?next=https://app.example.test/home", status="302 Found",
                                      headers=["Location: https://app.example.test/home"], body=""),
                  url="https://app.example.test/go")
        assert r["status"] == v.REFUTED

    def test_open_redirect_off_site_is_confirmed(self):
        r = check("Open Redirect", ex(path="/go?next=https://evil.example.net/", status="302 Found",
                                      headers=["Location: https://evil.example.net/"], body=""),
                  url="https://app.example.test/go")
        assert r["status"] == v.CONFIRMED


class TestOtherClasses:
    def test_trace_echo_is_confirmed_even_when_the_echo_parses_as_a_request(self):
        r = check("HTTP TRACE Method Enabled",
                  ex(method="TRACE", path="/", headers=["Content-Type: message/http"],
                     body="TRACE / HTTP/1.1\nHost: app.example.test"), url="https://app.example.test/")
        assert r["status"] == v.CONFIRMED

    def test_trace_refused(self):
        r = check("HTTP TRACE Method Enabled", ex(method="TRACE", path="/", status="405 Method Not Allowed",
                                                  headers=[HTML], body="no"), url="https://app.example.test/")
        assert r["status"] == v.REFUTED

    def test_a_get_form_needs_no_csrf_token(self):
        r = check("Absence of Anti-CSRF Tokens",
                  ex(headers=[HTML], body='<form action="/search" method="get"><input name="q"></form>'))
        assert r["status"] == v.NOT_APPLICABLE

    def test_a_post_form_without_a_token_is_held(self):
        r = check("Absence of Anti-CSRF Tokens",
                  ex(headers=[HTML], body='<form action="/e" method="post"><input name="email"></form>'))
        assert r["status"] == v.INSUFFICIENT

    def test_a_wildcard_cors_policy_without_credentials_is_held(self):
        r = check("Cross-Domain Misconfiguration", ex(headers=[JSON, "Access-Control-Allow-Origin: *"], body="{}"))
        assert r["status"] == v.INSUFFICIENT

    def test_a_reflected_origin_with_credentials_is_confirmed(self):
        r = check("CORS misconfiguration",
                  ex(req_headers=["Origin: https://evil.example.net"],
                     headers=[JSON, "Access-Control-Allow-Origin: https://evil.example.net",
                              "Access-Control-Allow-Credentials: true"], body="{}"))
        assert r["status"] == v.CONFIRMED


class TestBindingByQuote:
    def test_a_unique_quote_picks_the_exchange_when_the_url_does_not(self):
        a = ex(path="/a", headers=[HTML, "Server: nginx/1.18.0"])
        b = ex(path="/b", headers=[HTML, "Server: nginx"])
        r = v.verify_finding({"title": "Server Version Disclosure", "evidence": "Server: nginx/1.18.0"},
                             a + "\n\n" + b)
        assert r["status"] == v.CONFIRMED

    def test_a_quote_found_in_several_exchanges_picks_none(self):
        a = ex(path="/a", headers=[HTML])
        b = ex(path="/b", headers=[HTML])
        r = v.verify_finding({"title": "Content Security Policy (CSP) Header Not Set",
                              "evidence": "Content-Type: text/html"}, a + "\n\n" + b)
        assert r["status"] == v.INSUFFICIENT


class TestCombining:
    def test_checks_that_disagree_hold(self):
        assert v._combine([{"status": v.CONFIRMED}, {"status": v.REFUTED}]) == v.INSUFFICIENT
        assert v._combine([{"status": v.CONFIRMED}, {"status": v.NOT_APPLICABLE}]) == v.INSUFFICIENT
        assert v._combine([{"status": v.INSUFFICIENT}, {"status": v.NOT_APPLICABLE}]) == v.NOT_APPLICABLE
