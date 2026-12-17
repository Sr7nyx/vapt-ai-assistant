"""The analyze pipeline end to end, with the model calls stubbed.

Covers what the upgrade changed: chunked extraction, concurrent review, the
structured events a live interface reads, lane overrides reaching worker threads,
and the coverage check against the sensor sweep."""
import json
import threading
import time
import types

import pytest

import gemini_client

EVIDENCE = """GET /profile HTTP/1.1
Host: portal.example.test

HTTP/1.1 200 OK
Server: nginx/1.18.0
Content-Type: text/html
Set-Cookie: SESSIONID=abc123; Path=/

<html>profile</html>
"""

FINDINGS = [
    {"title": "Cookie Without HttpOnly Flag", "severity": "Low", "cwe": "CWE-1004",
     "affected_url": "/profile", "evidence": "Set-Cookie: SESSIONID=abc123; Path=/",
     "cvss": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"},
    {"title": "Server Version Disclosure", "severity": "Low", "cwe": "CWE-200",
     "affected_url": "/profile", "evidence": "Server: nginx/1.18.0",
     "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"},
]

# Classes no code check settles, so they reach the reviewer.
JUDGEMENT = [
    {"title": "Mass assignment of the role field", "severity": "High", "cwe": "CWE-915",
     "affected_url": "/profile", "evidence": "<html>profile</html>", "parameter": "role"},
    {"title": "Coupon reuse in checkout", "severity": "Medium", "cwe": "CWE-837",
     "affected_url": "/profile", "evidence": "<html>profile</html>", "parameter": "coupon"},
]

REVIEW = {"verdict": "Likely Valid", "confidence": "Medium", "false_positive_risk": "Low",
          "severity_opinion": "Low", "exploitability": "Theoretical", "reasoning": "ok",
          "additional_evidence_needed": ""}


def _response(body):
    msg = types.SimpleNamespace(content=json.dumps(body))
    return types.SimpleNamespace(
        choices=[types.SimpleNamespace(message=msg, finish_reason="stop")],
        usage=types.SimpleNamespace(prompt_tokens=10, completion_tokens=5, total_tokens=15),
    )


@pytest.fixture
def stub(monkeypatch):
    return _stub(monkeypatch, FINDINGS)


@pytest.fixture
def judgement(monkeypatch):
    # Known-answer checks are their own calls; off here so the count is reviews.
    monkeypatch.setenv("VAPT_CALIBRATION_CHECKS", "0")
    return _stub(monkeypatch, JUDGEMENT)


def _stub(monkeypatch, extracted):
    calls = {"extract": [], "review": 0, "review_threads": set(), "review_lanes": [], "max_parallel": 0}
    lock = threading.Lock()
    live = {"n": 0}

    def fake_chat(client, model, messages, json_mode, temperature):
        text = messages[-1]["content"]
        if "Return a JSON ARRAY" in text:
            with lock:
                calls["extract"].append(text)
            return _response(extracted)
        with lock:
            calls["review"] += 1
            calls["review_threads"].add(threading.get_ident())
            calls["review_lanes"].append(getattr(gemini_client._lane_local, "config", None))
            live["n"] += 1
            calls["max_parallel"] = max(calls["max_parallel"], live["n"])
        time.sleep(0.05)
        with lock:
            live["n"] -= 1
        return _response(REVIEW)

    monkeypatch.setattr(gemini_client, "_chat_once", fake_chat)
    monkeypatch.setattr(gemini_client, "_enrich_findings", lambda f: f)
    return calls


def run(raw=EVIDENCE, **kw):
    events, meta, log = [], {}, []
    out = gemini_client.analyze_vapt_data(
        "k", "OWASP Top 10 Analysis", raw, usage_sink=[], progress_cb=lambda f, m: log.append((f, m)),
        event_cb=events.append, meta_sink=meta, **kw,
    )
    return out, events, meta, log


def test_events_tell_the_run_in_order(stub):
    findings, events, meta, _ = run()
    kinds = [e["kind"] for e in events]
    assert kinds[0] == "stage" and events[0]["stage"] == "sweep"
    assert kinds.index("sweep") < kinds.index("chunks") < kinds.index("finding") < kinds.index("verify")
    assert kinds.index("verify") < kinds.index("plan")
    assert kinds[-1] == "coverage"


def test_what_code_can_prove_never_reaches_the_model(stub):
    """A session cookie without HttpOnly and a versioned Server header are facts
    in the response: settled in code, decided, and no review call spent."""
    findings, events, _, _ = run()
    assert stub["review"] == 0
    assert not [e for e in events if e["kind"] == "review"]
    assert all(f["status"] == "Confirmed" and f["_verdict"]["basis"] == "proven" for f in findings)
    plan = next(e for e in events if e["kind"] == "plan")
    assert plan["queue"] == [] and set(plan["skipped"].values()) == {"settled in code"}


def test_findings_carry_their_evidence_lines(stub):
    findings, events, _, _ = run()
    by_title = {f["title"]: f for f in findings}
    assert by_title["Cookie Without HttpOnly Flag"]["_evidence_lines"] == [7]
    assert by_title["Server Version Disclosure"]["_evidence_lines"] == [5]
    assert {tuple(e["lines"]) for e in events if e["kind"] == "finding"} == {(7,), (5,)}


def test_sweep_leads_reach_the_prompt_and_the_meta(stub):
    _, events, meta, _ = run()
    assert meta["leads"] and meta["sweep"]["exchanges"] == 1
    assert "Deterministic observations" in stub["extract"][0]
    sweep = next(e for e in events if e["kind"] == "sweep")
    assert sweep["leads"] == meta["leads"]


def test_coverage_reports_leads_no_finding_accounts_for(stub):
    _, events, meta, _ = run()
    uncovered = {l["kind"] for l in meta["uncovered"]}
    # The cookie and the version were reported; the missing page headers were not.
    assert "cookie_flags" not in uncovered and "version_disclosure" not in uncovered
    assert "missing_header" in uncovered
    assert next(e for e in events if e["kind"] == "coverage")["uncovered"] == [l["id"] for l in meta["uncovered"]]
    assert set(meta["timings"]) >= {"sweep", "extract", "triage", "total"}


def test_reviews_run_concurrently_and_keep_the_lane_override(judgement, monkeypatch):
    monkeypatch.setenv("VAPT_REVIEW_CONCURRENCY", "3")
    lanes = {"REVIEW": {"base_url": "https://review.example/v1", "api_key": "r", "models": ["m"]}}
    with gemini_client.lane_config(lanes):
        findings, _, _, _ = run()
    assert judgement["review"] == 2
    assert judgement["max_parallel"] == 2
    # Worker threads see the caller's per-request lanes, not the environment's.
    assert all(cfg == lanes for cfg in judgement["review_lanes"])
    assert all('verdict: "Likely Valid"' in f["additional_remarks"] for f in findings)
    # Uncalibrated and uncited: shown, but it decides nothing.
    assert all(f["status"] == "Need Review" for f in findings)


def test_review_concurrency_of_one_is_serial(judgement, monkeypatch):
    monkeypatch.setenv("VAPT_REVIEW_CONCURRENCY", "1")
    run()
    assert judgement["max_parallel"] == 1


def test_long_evidence_is_read_in_chunks_and_deduplicated(stub, monkeypatch):
    monkeypatch.setenv("VAPT_EXTRACT_CHUNK_CHARS", "4000")
    raw = "\n".join([EVIDENCE] * 30)
    findings, events, meta, _ = run(raw)
    chunks = next(e for e in events if e["kind"] == "chunks")["chunks"]
    assert len(chunks) > 1 and meta["chunks"] == len(chunks)
    assert len(stub["extract"]) == len(chunks)
    # Parts are read concurrently, so they may be recorded in any order.
    assert any("This is part 1 of" in p for p in stub["extract"])
    # Every part reported the same two issues; they are kept once.
    assert len(findings) == 2
    assert len([e for e in events if e["kind"] == "chunk_done"]) == len(chunks)


def test_one_failed_chunk_does_not_sink_the_run(monkeypatch):
    monkeypatch.setenv("VAPT_EXTRACT_CHUNK_CHARS", "4000")
    monkeypatch.setattr(gemini_client, "_enrich_findings", lambda f: f)
    monkeypatch.setenv("VAPT_SKEPTICAL_REVIEW", "0")
    n = {"i": 0}
    lock = threading.Lock()

    def flaky(client, model, messages, json_mode, temperature):
        with lock:
            n["i"] += 1
            first = n["i"] == 1
        if first:
            raise RuntimeError("boom")
        return _response(FINDINGS)

    monkeypatch.setattr(gemini_client, "_chat_once", flaky)
    monkeypatch.setattr(gemini_client, "MAX_ATTEMPTS_PER_MODEL", 1)
    findings, events, _, log = run("\n".join([EVIDENCE] * 30))
    assert findings
    assert any(e.get("error") for e in events if e["kind"] == "chunk_done")


def test_every_chunk_failing_raises(monkeypatch):
    monkeypatch.setattr(gemini_client, "_chat_once", lambda *a: (_ for _ in ()).throw(RuntimeError("down")))
    monkeypatch.setattr(gemini_client, "MAX_ATTEMPTS_PER_MODEL", 1)
    with pytest.raises(RuntimeError):
        run()


def test_no_findings_still_reports_the_sweep(monkeypatch):
    monkeypatch.setattr(gemini_client, "_chat_once", lambda *a: _response([]))
    findings, events, meta, _ = run()
    assert findings == []
    assert meta["uncovered"] == meta["leads"]


def test_callbacks_that_raise_cannot_break_the_run(stub):
    def boom(*a):
        raise ValueError("ui bug")
    out = gemini_client.analyze_vapt_data("k", "OWASP Top 10 Analysis", EVIDENCE, progress_cb=boom, event_cb=boom)
    assert len(out) == 2


# --- the chunker on its own ------------------------------------------------------

def test_short_evidence_is_one_chunk():
    assert gemini_client.split_evidence("abc", 4000) == [("abc", 1, 1)]


def test_chunks_respect_budget_and_cover_every_line():
    raw = "\n".join([EVIDENCE] * 40)
    chunks = gemini_client.split_evidence(raw, 4000)
    assert all(len(c) <= 4000 + 200 for c, _, _ in chunks)
    assert chunks[0][1] == 1 and chunks[-1][2] == raw.rstrip("\n").count("\n") + 1
    for (_, _, last), (_, first, _) in zip(chunks, chunks[1:]):
        assert first in (last, last + 1)


def test_chunks_cut_at_exchange_seams():
    raw = "\n".join([EVIDENCE] * 40)
    for c, _, _ in gemini_client.split_evidence(raw, 4000):
        assert c.lstrip().startswith("GET /profile")


def test_continued_file_is_labelled():
    raw = "--- big.log ---\n" + "\n".join(f"line {i} " + "x" * 60 for i in range(400))
    chunks = gemini_client.split_evidence(raw, 4000)
    assert len(chunks) > 1
    assert chunks[1][0].startswith("--- big.log (continued) ---")


def test_quotes_of_redacted_secrets_are_still_located(stub, monkeypatch):
    # The model reads a redacted copy, so it quotes the masked value. The finding
    # must still point at the line the secret is on.
    import redaction
    raw = EVIDENCE.replace("Set-Cookie: SESSIONID=abc123; Path=/",
                           "Set-Cookie: SESSIONID=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlc2lnbmF0dXJl; Path=/")
    safe, report = redaction.redact(raw)
    assert safe.count("\n") == raw.count("\n")
    masked = next(l for l in safe.splitlines() if l.startswith("Set-Cookie"))
    quoted = [dict(FINDINGS[0], evidence=masked)]
    monkeypatch.setattr(gemini_client, "_chat_once",
                        lambda c, m, msgs, j, t: _response(quoted if "Return a JSON ARRAY" in msgs[-1]["content"] else REVIEW))
    findings, _, _, _ = run(raw)
    assert findings[0]["_evidence_lines"] == [7]


def test_stage_durations_use_their_own_key(stub):
    _, events, _, _ = run()
    done = [e for e in events if e["kind"] == "stage_done"]
    assert done and all("took" in e and "ms" not in e for e in done)
