"""Import triage: plan, code checks and concurrent review, reported as events."""
import json
import threading
import time
import types

import pytest

import gemini_client

REVIEW = {"verdict": "Likely False Positive", "confidence": "Medium", "false_positive_risk": "High",
          "severity_opinion": "Low", "exploitability": "Theoretical", "reasoning": "static asset",
          "additional_evidence_needed": ""}


def _response(body):
    msg = types.SimpleNamespace(content=json.dumps(body))
    return types.SimpleNamespace(choices=[types.SimpleNamespace(message=msg, finish_reason="stop")],
                                 usage=types.SimpleNamespace(prompt_tokens=1, completion_tokens=1, total_tokens=2))


def cands():
    page = "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<html></html>"
    return [
        {"title": "X-Frame-Options Header Not Set", "severity": "Medium", "evidence": "GET / HTTP/1.1\nHost: x.test\n\n" + page,
         "affected_url": "https://x.test/"},
        {"title": "Timestamp Disclosure", "severity": "Informational", "noise": True, "evidence": "1700000000"},
        {"title": "Cookie Without Secure Flag", "severity": "Low", "evidence": ""},
        {"title": "SQL Injection", "severity": "High", "evidence": "GET /?id=1' HTTP/1.1\n\nHTTP/1.1 500\n\nSQL syntax"},
        {"title": "Old jQuery", "severity": "Medium", "evidence": "jquery-1.8.js",
         "_prior": {"state": "previously_dismissed", "note": "dismissed 3 times."}},
    ]


@pytest.fixture
def stub(monkeypatch):
    seen = {"n": 0, "max": 0, "lanes": []}
    lock = threading.Lock()
    live = {"n": 0}

    def fake(client, model, messages, json_mode, temperature):
        with lock:
            live["n"] += 1
            seen["n"] += 1
            seen["max"] = max(seen["max"], live["n"])
            seen["lanes"].append(getattr(gemini_client._lane_local, "config", None))
        time.sleep(0.05)
        with lock:
            live["n"] -= 1
        return _response(REVIEW)

    monkeypatch.setattr(gemini_client, "_chat_once", fake)
    return seen


def run(cs, **kw):
    events = []
    out = gemini_client.triage_findings("k", cs, usage_sink=[], event_cb=events.append, **kw)
    return out, events


def test_plan_names_queue_and_reasons(stub):
    _, events = run(cands())
    plan = next(e for e in events if e["kind"] == "plan")
    assert plan["queue"] == [3, 0]  # most severe first
    assert plan["skipped"] == {"1": "informational", "2": "no evidence", "4": "dismissed before"}


def test_every_candidate_with_evidence_is_checked_in_code(stub):
    out, events = run(cands())
    checked = {e["index"] for e in events if e["kind"] == "verify"}
    assert checked == {0, 1, 3, 4}
    assert out[0]["_verification"]["status"] == "CONFIRMED"
    assert next(e for e in events if e["kind"] == "verify" and e["index"] == 0)["status"] == "CONFIRMED"


def test_reviews_run_concurrently_with_the_lane_override(stub, monkeypatch):
    monkeypatch.setenv("VAPT_REVIEW_CONCURRENCY", "4")
    lanes = {"REVIEW": {"base_url": "https://r.example/v1", "api_key": "r", "models": ["m"]}}
    with gemini_client.lane_config(lanes):
        out, events = run(cands())
    assert stub["n"] == 2 and stub["max"] == 2
    assert all(cfg == lanes for cfg in stub["lanes"])
    reviews = {e["index"]: e["verdict"] for e in events if e["kind"] == "review"}
    assert reviews == {0: "Likely False Positive", 3: "Likely False Positive"}
    assert 'verdict: "Likely False Positive"' in out[3]["additional_remarks"]


def test_skipped_candidates_are_annotated_not_dropped(stub):
    out, _ = run(cands())
    assert len(out) == 5
    assert "informational" in out[1]["additional_remarks"]
    assert "no evidence" in out[2]["additional_remarks"]
    assert "dismissed 3 times." in out[4]["additional_remarks"]


def test_cap_is_reported_as_a_reason(stub, monkeypatch):
    monkeypatch.setenv("VAPT_TRIAGE_MAX_FINDINGS", "1")
    _, events = run(cands())
    plan = next(e for e in events if e["kind"] == "plan")
    assert plan["queue"] == [3] and plan["skipped"]["0"] == "over the cap"


def test_nothing_to_argue_still_verifies(stub):
    cs = [c for c in cands() if c.get("noise")]
    out, events = run(cs)
    assert stub["n"] == 0
    assert [e["kind"] for e in events if e["kind"] in ("plan", "verify")] == ["plan", "verify"]


def test_empty_input():
    assert gemini_client.triage_findings("k", []) == []
