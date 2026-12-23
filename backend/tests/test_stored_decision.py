"""A stored finding's standing is the decision that was made, not a recheck.

The decision at intake had the whole evidence: the pasted input, every instance.
A later read has only what was stored, and a recheck of that excerpt can come out
"held" for a finding that was proven. Showing the recheck as the standing made a
confirmed finding read "Need Review" next to "Status: Confirmed"."""
import importlib
import os
import re

import pytest

os.environ.setdefault("VAPT_AUTH_DISABLED", "1")


@pytest.fixture(scope="module")
def helpers():
    src = open(os.path.join(os.path.dirname(__file__), "..", "main.py")).read()
    ns = {"re": re}
    exec(src[src.index("_INTAKE = re.compile"):src.index("def _engine_note")], ns)
    return ns


def decided():
    return {"status": "Confirmed", "additional_remarks": "- Deterministic check: CONFIRMED.",
            "_verdict": {"resolved_status": "Confirmed", "auto_set": True, "basis_label": "Proven in code",
                         "confidence": 0.95, "confidence_label": "High",
                         "rationale": "Proven in code: the token declares alg none."}}


HELD = {"resolved_status": "Need Review", "rationale": "Held: nothing settles it.", "signals": {}}


def test_the_intake_decision_is_written_into_the_remarks(helpers):
    out = helpers["_with_intake"](decided())
    line = out["additional_remarks"].splitlines()[-1]
    assert line.startswith("- Decision at intake: Confirmed | Proven in code | High 0.95 |")


def test_it_is_written_once(helpers):
    once = helpers["_with_intake"](decided())
    assert helpers["_with_intake"](once)["additional_remarks"] == once["additional_remarks"]


def test_a_held_or_unset_decision_writes_nothing(helpers):
    f = decided()
    f["_verdict"]["resolved_status"] = "Need Review"
    assert "Decision at intake" not in helpers["_with_intake"](f)["additional_remarks"]
    f = decided()
    f["_verdict"]["auto_set"] = False
    assert "Decision at intake" not in helpers["_with_intake"](f)["additional_remarks"]


def test_a_recheck_that_cannot_settle_it_shows_the_recorded_decision(helpers):
    stored = helpers["_with_intake"](decided())
    v = helpers["_stored_decision"](stored, HELD)
    assert v["resolved_status"] == "Confirmed" and v["basis_label"] == "Proven in code"
    assert v["confidence"] == 0.95 and v["rationale"].startswith("Decided at intake:")


def test_a_status_a_person_changed_is_shown_as_theirs(helpers):
    stored = helpers["_with_intake"](decided())
    stored["status"] = "False Positive"
    v = helpers["_stored_decision"](stored, HELD)
    assert v["resolved_status"] == "False Positive" and v["basis"] == "human"


def test_an_agreeing_recheck_is_shown_as_is(helpers):
    recheck = {"resolved_status": "Confirmed", "basis": "proven", "rationale": "live detail", "signals": {}}
    assert helpers["_stored_decision"](helpers["_with_intake"](decided()), recheck) is recheck


def test_a_finding_still_in_review_shows_the_recheck(helpers):
    f = {"status": "Need Review", "additional_remarks": ""}
    assert helpers["_stored_decision"](f, HELD) is HELD
