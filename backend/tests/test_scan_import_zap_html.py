"""ZAP HTML report import ("Traditional HTML Report", with requests/responses).

The fixture is synthetic but follows ZAP 2.17's template exactly: template
indentation, <br />-separated header lines, "Request Header - size:" labels with
no space before the dash, risk-N header classes, and CVEs split between Tags and
Other Info.
"""
import scan_import
import verifiers
import evidence_model as em

ROW = """
					<tr>
						<td width="20%"
							class="{cls}">{label}</td>
						<td width="80%">{value}</td>
					</tr>"""

HTTP_ROW = """
					<tr>
						<td width="20%" class="indent2">{label}
							- size: 120 bytes.
						</td>
						<td width="80%">
							<div id="x" style="display: none;">
								{lines}
							</div>
						</td>
					</tr>"""


def _lines(*ls):
    return "".join(f"\n\t\t\t\t\t\t\t\t\t{l}\n\t\t\t\t\t\t\t\t\t<br />" for l in ls)


def _instance(url, evidence="", resp_headers=(), body=""):
    out = ROW.format(cls="indent1", label="URL", value=f'<a href="{url}">{url}</a>')
    for label, value in (("Method", "GET"), ("Parameter", ""), ("Attack", ""), ("Evidence", evidence)):
        out += ROW.format(cls="indent2", label=label, value=value)
    out += HTTP_ROW.format(label="Request Header", lines=_lines(
        f"GET {url} HTTP/1.1", "Host: app.example.test", "Cookie: session=abc123"))
    out += HTTP_ROW.format(label="Request Body", lines="")
    out += HTTP_ROW.format(label="Response Header", lines=_lines("HTTP/1.1 200 OK", *resp_headers))
    out += HTTP_ROW.format(label="Response Body", lines=_lines(body) if body else "")
    return out


def _alert(risk, risk_label, title, instances, cwe="", tags=(), other=""):
    body = f"""
			<table class="results">
				<tr height="24">
					<th width="20%" class="risk-{risk}"><a id="plugin-1"></a>
						<div>{risk_label}</div></th>
					<th class="risk-{risk}">{title}</th>
				</tr>
				<tr><td width="20%">Description</td><td width="80%"><div>Desc of {title}.</div></td></tr>"""
    body += "".join(instances)
    if other:
        body += ROW.format(cls="indent2", label="Other Info", value=f"<div>{other}</div>")
    body += f"""
				<tr><td width="20%">Instances</td><td width="80%">{len(instances)}</td></tr>
				<tr><td width="20%">Solution</td><td width="80%"><div>Fix it.</div></td></tr>
				<tr><td width="20%">Reference</td><td width="80%"><a href="https://ref.example">https://ref.example</a></td></tr>
				<tr><td width="20%">Tags</td><td width="80%">{"".join(f'<a href="#">{t}</a><br />' for t in tags)}</td></tr>
				<tr><td width="20%">CWE Id</td><td width="80%"><a href="#">{cwe}</a></td></tr>
				<tr><td width="20%">WASC Id</td><td width="80%">15</td></tr>
				<tr><td width="20%">Plugin Id</td><td width="80%"><a href="#">10038</a></td></tr>
			</table>"""
    return body


def report(*alerts):
    return f"""<!DOCTYPE html>
<html><head><title>ZAP by Checkmarx Scanning Report</title></head>
<body><h1>ZAP by Checkmarx Scanning Report</h1>
<table class="alerts"><tr><th>Name</th><th>Risk Level</th></tr></table>
<h3>Alert Detail</h3>{"".join(alerts)}</body></html>"""


CSP = _alert(2, "Medium", "Content Security Policy (CSP) Header Not Set", [
    _instance("https://app.example.test/", resp_headers=("Content-Type: text/html",), body="<p>hi</p>"),
    _instance("https://app.example.test/login", resp_headers=("Content-Type: text/html",), body="<p>login</p>"),
], cwe="693")

JS = _alert(3, "High", "Vulnerable JS Library", [
    _instance("https://app.example.test/app.js", evidence="version:&quot;5.6.205&quot;",
              resp_headers=("Content-Type: application/javascript",), body="x" * 5000 + 'version:"5.6.205"' + "y" * 5000),
], cwe="1395", tags=("CVE-2026-11111", "OWASP_2021_A06"), other="pdf.js 5.6.205 is vulnerable. CVE-2026-22222")

INFO = _alert(0, "Informational", "Information Disclosure - Suspicious Comments", [
    _instance("https://app.example.test/main.js", evidence="TODO", body="// TODO remove"),
], cwe="615")


def parse(*alerts, name="2026-12-03-ZAP-Report-app.html"):
    return scan_import.detect_and_parse(name, report(*alerts).encode())


class TestDetection:
    def test_detected_by_extension(self):
        fmt, cands, warns = parse(CSP)
        assert fmt == "OWASP ZAP (HTML)" and len(cands) == 2 and not warns

    def test_detected_by_content_without_extension(self):
        fmt, cands, _ = parse(CSP, name="report")
        assert fmt == "OWASP ZAP (HTML)" and len(cands) == 2

    def test_other_html_is_not_mistaken_for_zap(self):
        fmt, cands, warns = scan_import.detect_and_parse("page.html", b"<html><body>hello</body></html>")
        assert fmt == "Unknown HTML" and cands == [] and warns

    def test_summary_tables_are_not_alerts(self):
        _, cands, _ = parse(CSP, JS, INFO)
        assert len({c["title"] for c in cands}) == 3


class TestFields:
    def test_one_candidate_per_instance_with_its_url(self):
        _, cands, _ = parse(CSP)
        assert [c["affected_url"] for c in cands] == ["https://app.example.test/", "https://app.example.test/login"]
        assert all(c["affected_host"] == "https://app.example.test" for c in cands)
        assert all(c["http_method"] == "GET" for c in cands)

    def test_severity_cwe_and_noise(self):
        _, cands, _ = parse(CSP, JS, INFO)
        by = {c["title"]: c for c in cands}
        assert by["Vulnerable JS Library"]["severity"] == "High"
        assert by["Vulnerable JS Library"]["cwe"] == "CWE-1395"
        assert by["Content Security Policy (CSP) Header Not Set"]["severity"] == "Medium"
        info = by["Information Disclosure - Suspicious Comments"]
        assert info["severity"] == "Informational" and info["noise"] is True

    def test_cves_from_tags_and_other_info_reach_references(self):
        _, cands, _ = parse(JS)
        refs = cands[0]["references_data"]
        assert "CVE-2026-11111" in refs and "CVE-2026-22222" in refs

    def test_remark_names_plugin_and_states_confidence_is_absent(self):
        _, cands, _ = parse(CSP)
        remark = cands[0]["additional_remarks"]
        assert "Plugin: 10038" in remark and "Confidence: not included" in remark


class TestEvidence:
    def test_request_and_response_are_real_http(self):
        _, cands, _ = parse(CSP)
        ev = cands[0]["evidence"]
        assert "GET https://app.example.test/ HTTP/1.1\nHost: app.example.test" in ev
        exchanges = em.parse_exchanges(ev)
        assert len(exchanges) == 1
        assert exchanges[0]["response"]["status"] == 200

    def test_long_body_is_excerpted_around_the_evidence(self):
        _, cands, _ = parse(JS)
        ev = cands[0]["evidence"]
        assert 'version:"5.6.205"' in ev.split("--- Response ---", 1)[1]
        assert "[excerpt:" in ev
        assert len(ev) < 4000

    def test_header_verifier_confirms_from_imported_evidence(self):
        _, cands, _ = parse(CSP)
        r = verifiers.verify_finding(cands[0])
        assert r["status"] == verifiers.CONFIRMED
