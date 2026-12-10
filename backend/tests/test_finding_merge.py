"""Merging one issue across hosts into a single finding with instances."""
import finding_merge as fm
import finding_identity
import verifiers


def resp(url, headers="Content-Type: text/html"):
    host = url.split("/")[2]
    return f"GET {url} HTTP/1.1\nHost: {host}\n\nHTTP/1.1 200 OK\n{headers}\n\n<p>x</p>"


def hsts(url, severity="Low", headers="Content-Type: text/html"):
    host = "/".join(url.split("/")[:3])
    return {"title": "Strict-Transport-Security Header Not Set", "cwe": "CWE-319", "severity": severity,
            "affected_host": host, "affected_url": url, "http_method": "GET", "parameter": "",
            "evidence": resp(url, headers), "description": "HSTS missing."}


A = hsts("https://a.example.test/")
B = hsts("https://b.example.test/login", severity="Medium")
C = hsts("https://a.example.test/account")


class TestGroup:
    def test_same_issue_across_hosts_becomes_one_finding(self):
        out = fm.group([A, B])
        assert len(out) == 1
        f = out[0]
        assert len(f["instances"]) == 2
        assert f["affected_host"].split("\n") == ["https://a.example.test", "https://b.example.test"]
        assert "[MERGED] 2 instance(s) across 2 host(s)." in f["additional_remarks"]

    def test_takes_the_highest_severity(self):
        assert fm.group([A, B])[0]["severity"] == "Medium"

    def test_different_issues_stay_separate(self):
        other = dict(A, title="X-Content-Type-Options Header Missing", cwe="CWE-693")
        assert len(fm.group([A, other])) == 2

    def test_same_title_different_cwe_stays_separate(self):
        assert len(fm.group([A, dict(B, cwe="CWE-200")])) == 2

    def test_single_finding_is_untouched(self):
        out = fm.group([A])
        assert out == [A]

    def test_duplicate_instances_are_not_repeated(self):
        assert len(fm.group([A, dict(A), B])[0]["instances"]) == 2

    def test_combined_evidence_names_each_instance(self):
        ev = fm.group([A, B])[0]["evidence"]
        assert "=== Instance 1 of 2: GET https://a.example.test/ ===" in ev
        assert "=== Instance 2 of 2: GET https://b.example.test/login ===" in ev


class TestSplitAndAbsorb:
    def test_split_restores_the_originals(self):
        parts = fm.split(fm.group([A, B])[0])
        assert [p["affected_url"] for p in parts] == [A["affected_url"], B["affected_url"]]
        assert all("[MERGED]" not in p.get("additional_remarks", "") for p in parts)

    def test_absorb_adds_only_new_instances(self):
        stored = fm.group([A, B])[0]
        fields, added = fm.absorb(stored, fm.group([B, C])[0])
        assert added == 1
        assert len(fields["instances"]) == 3
        assert "[MERGED] 3 instance(s) across 2 host(s)." in fields["additional_remarks"]

    def test_absorbing_the_same_scan_twice_changes_nothing(self):
        stored = fm.group([A, B])[0]
        assert fm.absorb(stored, fm.group([A, B])[0]) == ({}, 0)

    def test_absorb_into_an_unmerged_finding_converts_it(self):
        fields, added = fm.absorb(dict(A, id=1), B)
        assert added == 1 and len(fields["instances"]) == 2


class TestIdentity:
    def test_rescan_matches_a_merged_finding(self):
        stored = dict(fm.group([A, B])[0], id=7, status="Need Review")
        out, absent, summary = finding_identity.classify(fm.group([A, B, C]), [stored])
        assert out[0]["_delta"]["state"] == "unchanged" and out[0]["_delta"]["existing_id"] == 7
        assert absent == []

    def test_closed_merged_finding_reappearing_is_a_regression(self):
        stored = dict(fm.group([A, B])[0], id=7, status="Fixed")
        out, _, _ = finding_identity.classify([C], [stored])
        assert out[0]["_delta"]["state"] == "regressed"


class TestVerification:
    def test_each_instance_is_checked_on_its_own_evidence(self):
        r = verifiers.verify_finding(fm.group([A, B])[0])
        assert r["status"] == verifiers.CONFIRMED
        assert "confirmed on 2 of 2" in r["summary"]

    def test_confirmed_on_one_asset_stands_with_the_refutation_named(self):
        fixed = hsts("https://b.example.test/login", headers="Strict-Transport-Security: max-age=31536000")
        r = verifiers.verify_finding(fm.group([A, fixed])[0])
        assert r["status"] == verifiers.CONFIRMED
        assert "refuted on 1: https://b.example.test/login" in r["summary"]

    def test_refuted_everywhere_is_refuted(self):
        h = "Strict-Transport-Security: max-age=31536000"
        r = verifiers.verify_finding(fm.group([hsts("https://a.example.test/", headers=h),
                                              hsts("https://b.example.test/", headers=h)])[0])
        assert r["status"] == verifiers.REFUTED

    def test_cached_instance_verification_is_used(self):
        merged = fm.group([A, B])[0]
        for inst in merged["instances"]:
            inst["_verification"] = {"status": verifiers.INSUFFICIENT, "checks": [], "summary": "cached",
                                     "exchange_count": 1}
        assert verifiers.verify_finding(merged)["status"] == verifiers.INSUFFICIENT
