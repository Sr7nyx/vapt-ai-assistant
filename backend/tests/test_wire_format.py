"""Evidence as real tools write it: CRLF line endings, HTTP/2, base64, long bodies.

A Burp export keeps the message as it was on the wire. The request line then ended in
a carriage return the parser did not expect, every request in the file was dropped,
and a true CORS finding was read as disproven. The labelled corpus used plain line
endings throughout, so nothing noticed.
"""
import base64
import os
import sys
import xml.etree.ElementTree as ET

import pytest

import scan_import
import verifiers

ROOT = os.path.join(os.path.dirname(verifiers.__file__), "..")
CRLF, LF = chr(13) + chr(10), chr(10)


def _status(f, raw=""):
    r = verifiers.verify_finding(f, raw)
    return r and r["status"]


def test_every_labelled_case_reads_the_same_with_wire_line_endings():
    bench = os.path.join(ROOT, "eval", "bench")
    if not os.path.isdir(bench):
        pytest.skip("the corpus is not part of this deployment")
    sys.path.insert(0, bench)
    import corpus
    wire = lambda t: str(t or "").replace(LF, CRLF)
    different = []
    for c in corpus.CASES:
        f, raw = c["finding"], c.get("raw_input", "")
        if _status(f, raw) != _status({**f, "evidence": wire(f["evidence"])}, wire(raw)):
            different.append((f["title"], _status(f, raw), _status({**f, "evidence": wire(f["evidence"])}, wire(raw))))
    assert different == []


def _burp(name, request, response, path="/"):
    b = lambda t: base64.b64encode(t.replace(LF, CRLF).encode()).decode()
    return scan_import.parse_burp(ET.fromstring(
        f"<issues><issue><name>{name}</name><host>https://shop.example.test</host><path>{path}</path><severity>High</severity>"
        f"<requestresponse><request base64='true'>{b(request)}</request><response base64='true'>{b(response)}</response></requestresponse></issue></issues>"))[0]


REQ = "GET / HTTP/2" + LF + "Host: shop.example.test" + LF


def test_a_true_cors_finding_from_burp_is_confirmed():
    f = _burp("Cross-origin resource sharing: arbitrary origin trusted", REQ + "Origin: https://evil.example" + LF + LF,
              "HTTP/2 200 OK" + LF + "Access-Control-Allow-Origin: https://evil.example" + LF + "Access-Control-Allow-Credentials: true" + LF + LF + "{}")
    assert _status(f) == verifiers.CONFIRMED


def test_an_allowed_origin_without_the_request_is_not_disproven():
    f = {"title": "Cross-origin resource sharing: arbitrary origin trusted", "evidence":
         "HTTP/1.1 200 OK" + LF + "Access-Control-Allow-Origin: https://evil.example" + LF + "Access-Control-Allow-Credentials: true" + LF + LF + "{}"}
    assert _status(f) == verifiers.INSUFFICIENT


@pytest.mark.parametrize("stored_before", [False, True])
def test_what_lies_past_the_cut_is_not_absent(stored_before):
    body = "<html>" + "x" * 9000 + " 10.0.3.14 </html>"
    f = _burp("Private IP addresses disclosed", REQ + LF, "HTTP/1.1 200 OK" + LF + "Content-Type: text/html" + LF + LF + body)
    if stored_before:
        old = ("HTTP/1.1 200 OK" + CRLF + "Content-Type: text/html" + CRLF + CRLF + body)[:1500]
        f["evidence"] = "--- Request ---" + LF + REQ.replace(LF, CRLF) + LF + LF + "--- Response (head) ---" + LF + old
    assert _status(f) == verifiers.INSUFFICIENT


def test_a_long_head_is_kept_whole():
    f = _burp("Missing X-Frame-Options header", REQ + LF, "HTTP/1.1 200 OK" + LF + "Content-Type: text/html" + LF + "Content-Security-Policy-Report-Only: "
              + "a" * 2500 + LF + "X-Frame-Options: DENY" + LF + LF + "<html></html>")
    assert _status(f) == verifiers.REFUTED


@pytest.mark.parametrize("name,kind", [
    ("Open redirection (reflected)", "open_redirect"), ("Open redirection (DOM-based)", ""),
    ("Cross-site scripting (reflected)", "reflection"), ("Strict transport security not enforced", "missing_header"),
    ("Content security policy: not enforced", "missing_header"), ("Frameable response (potential Clickjacking)", "missing_header"),
    ("TLS cookie without secure flag set", "cookie_flags"), ("Private IP addresses disclosed", "private_ip"),
    ("HTTP TRACE method is enabled", "trace"), ("Cacheable HTTPS response", "cacheable")])
def test_burps_own_names_reach_the_right_check(name, kind):
    import next_request
    assert next_request._kind({"title": name, "affected_url": "https://shop.example.test/"}) == kind


def test_an_hsts_header_that_switches_itself_off():
    head = "HTTP/1.1 200 OK" + LF + "Content-Type: text/html" + LF + "Strict-Transport-Security: max-age="
    f = lambda age: _burp("Strict transport security not enforced", REQ + LF, head + age + LF + LF + "<html></html>")
    assert _status(f("0")) == verifiers.CONFIRMED and _status(f("31536000")) == verifiers.REFUTED


def test_the_sample_report_is_settled_in_code():
    path = os.path.join(ROOT, "samples", "burp-shop-with-evidence.xml")
    if not os.path.isfile(path):
        pytest.skip("samples are not part of this deployment")
    got = [_status(c) for c in scan_import.parse_burp(ET.parse(path).getroot())]
    c, r, n = verifiers.CONFIRMED, verifiers.REFUTED, verifiers.NOT_APPLICABLE
    assert got == [c, c, c, r, c, c, n, r, c]
