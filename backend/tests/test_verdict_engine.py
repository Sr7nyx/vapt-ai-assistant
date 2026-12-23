"""Deterministic verdict resolution.

The order is the policy: code, then unsupported quotes, then injection, then a
reviewer that has earned trust, then the operator's history, else held. The tests
that matter most are the guardrails: a model opinion alone never decides, a
checked fact is never overruled by an opinion, and dismissing costs more proof
than confirming, because in security work those two errors do not cost the same.
"""
import pytest

import verdict_engine as ve
import verifiers


def review(**kw):
    base = dict(
        reviewed=True, grounding="", exploitability="", false_positive_risk="", confidence="High",
        verdict="", injection=False, severity_disagreement=False, calibration="", citations="",
        second_review="", fabricated=False, evidence_needed="",
    )
    base.update(kw)
    return base


TRUSTED = dict(calibration="passed", citations="verified")


def check(status, summary="the check"):
    return {"status": status, "summary": summary}


class TestCodeDecidesFirst:
    def test_a_confirmed_check_confirms_with_no_review(self):
        r = ve.resolve_verdict({}, review(reviewed=False), check(verifiers.CONFIRMED))
        assert r["resolved_status"] == ve.STATUS_CONFIRMED and r["basis"] == "proven"
        assert r["confidence_label"] == "High"

    def test_a_refuted_check_dismisses(self):
        r = ve.resolve_verdict({}, review(reviewed=False), check(verifiers.REFUTED))
        assert r["resolved_status"] == ve.STATUS_FALSE_POSITIVE and r["basis"] == "disproven"

    def test_not_applicable_dismisses_with_its_own_basis(self):
        r = ve.resolve_verdict({}, review(reviewed=False), check(verifiers.NOT_APPLICABLE))
        assert r["resolved_status"] == ve.STATUS_FALSE_POSITIVE and r["basis"] == "not_applicable"

    def test_an_opinion_does_not_overrule_a_checked_fact(self):
        r = ve.resolve_verdict({}, review(verdict="Likely False Positive", exploitability="Theoretical",
                                          second_review="agrees", **TRUSTED), check(verifiers.CONFIRMED))
        assert r["resolved_status"] == ve.STATUS_CONFIRMED
        assert "outranks an opinion" in r["rationale"]

    def test_injection_cannot_move_a_code_result(self):
        r = ve.resolve_verdict({}, review(injection=True), check(verifiers.CONFIRMED))
        assert r["resolved_status"] == ve.STATUS_CONFIRMED

    def test_a_refutation_against_a_cited_demonstration_is_held(self):
        r = ve.resolve_verdict({}, review(verdict="Confirmed", exploitability="Demonstrated", **TRUSTED),
                               check(verifiers.REFUTED))
        assert r["resolved_status"] == ve.STATUS_NEEDS_REVIEW


class TestUnsupportedQuotes:
    def test_a_fabricated_quote_is_dismissed(self):
        r = ve.resolve_verdict({}, review(reviewed=False, fabricated=True))
        assert r["resolved_status"] == ve.STATUS_FALSE_POSITIVE and r["basis"] == "unsupported"

    def test_code_still_wins_over_a_bad_quote(self):
        r = ve.resolve_verdict({}, review(fabricated=True), check(verifiers.CONFIRMED))
        assert r["resolved_status"] == ve.STATUS_CONFIRMED


class TestTheReviewerMustEarnIt:
    def test_an_uncalibrated_opinion_decides_nothing(self):
        r = ve.resolve_verdict({}, review(verdict="Confirmed", exploitability="Demonstrated",
                                          citations="verified", second_review="agrees"))
        assert r["resolved_status"] == ve.STATUS_NEEDS_REVIEW

    def test_a_failed_calibration_decides_nothing(self):
        r = ve.resolve_verdict({}, review(verdict="Confirmed", exploitability="Demonstrated", calibration="failed",
                                          citations="verified", second_review="agrees"))
        assert r["resolved_status"] == ve.STATUS_NEEDS_REVIEW
        assert "known-answer" in r["rationale"]

    def test_an_uncited_opinion_decides_nothing(self):
        r = ve.resolve_verdict({}, review(verdict="Confirmed", exploitability="Demonstrated",
                                          calibration="passed", citations="rejected", second_review="agrees"))
        assert r["resolved_status"] == ve.STATUS_NEEDS_REVIEW

    def test_a_trusted_confirmation_needs_the_second_review(self, monkeypatch):
        monkeypatch.delenv("VAPT_CONFIRM_SECOND_REVIEW", raising=False)
        one = ve.resolve_verdict({}, review(verdict="Confirmed", exploitability="Demonstrated", **TRUSTED))
        two = ve.resolve_verdict({}, review(verdict="Confirmed", exploitability="Demonstrated",
                                            second_review="agrees", **TRUSTED))
        assert one["resolved_status"] == ve.STATUS_NEEDS_REVIEW
        assert two["resolved_status"] == ve.STATUS_CONFIRMED and two["basis"] == "reviewers"

    def test_one_review_may_confirm_when_configured(self, monkeypatch):
        monkeypatch.setenv("VAPT_CONFIRM_SECOND_REVIEW", "0")
        r = ve.resolve_verdict({}, review(verdict="Confirmed", exploitability="Demonstrated", **TRUSTED))
        assert r["resolved_status"] == ve.STATUS_CONFIRMED and r["basis"] == "reviewer"

    def test_a_dismissal_always_needs_the_second_review(self, monkeypatch):
        monkeypatch.setenv("VAPT_CONFIRM_SECOND_REVIEW", "0")
        one = ve.resolve_verdict({}, review(verdict="Likely False Positive", exploitability="Theoretical", **TRUSTED))
        no = ve.resolve_verdict({}, review(verdict="Likely False Positive", exploitability="Theoretical",
                                           second_review="disagrees", **TRUSTED))
        yes = ve.resolve_verdict({}, review(verdict="Likely False Positive", exploitability="Theoretical",
                                            second_review="agrees", **TRUSTED))
        assert one["resolved_status"] == no["resolved_status"] == ve.STATUS_NEEDS_REVIEW
        assert "and it did not" in no["rationale"]
        assert yes["resolved_status"] == ve.STATUS_FALSE_POSITIVE

    def test_unverified_grounding_blocks_a_model_confirmation(self):
        r = ve.resolve_verdict({}, review(verdict="Confirmed", exploitability="Demonstrated", grounding="UNVERIFIED",
                                          second_review="agrees", **TRUSTED))
        assert r["resolved_status"] == ve.STATUS_NEEDS_REVIEW


class TestInjection:
    def test_injection_voids_every_opinion(self):
        r = ve.resolve_verdict({}, review(injection=True, verdict="Likely False Positive",
                                          second_review="agrees", **TRUSTED))
        assert r["resolved_status"] == ve.STATUS_NEEDS_REVIEW and r["confidence"] == 0.0


class TestHistory:
    PRIOR = {"_prior": {"state": "previously_dismissed", "note": "You have dismissed this class 4 times before."}}

    def test_a_low_class_dismissed_before_is_dismissed_again(self):
        r = ve.resolve_verdict(dict(self.PRIOR, severity="Low"), review(reviewed=False))
        assert r["resolved_status"] == ve.STATUS_FALSE_POSITIVE and r["basis"] == "history"

    def test_history_never_dismisses_above_low(self):
        r = ve.resolve_verdict(dict(self.PRIOR, severity="High"), review(reviewed=False))
        assert r["resolved_status"] == ve.STATUS_NEEDS_REVIEW

    def test_history_yields_to_code_and_to_a_trusted_reviewer(self):
        code = ve.resolve_verdict(dict(self.PRIOR, severity="Low"), review(reviewed=False), check(verifiers.CONFIRMED))
        model = ve.resolve_verdict(dict(self.PRIOR, severity="Low"),
                                   review(verdict="Likely Valid", exploitability="Plausible", **TRUSTED))
        assert code["resolved_status"] == ve.STATUS_CONFIRMED
        assert model["resolved_status"] == ve.STATUS_NEEDS_REVIEW


class TestHeld:
    def test_held_says_why_and_what_would_settle_it(self):
        r = ve.resolve_verdict({}, review(verdict="Needs More Evidence", evidence_needed="A second account's request."),
                               check(verifiers.INSUFFICIENT, "Only one 200 is present"))
        assert r["resolved_status"] == ve.STATUS_NEEDS_REVIEW and r["basis"] == "held"
        assert "Only one 200 is present" in r["rationale"]
        assert r["needs"] == "A second account's request."
        assert r["confidence_label"] == "Low"

    def test_an_undecided_reviewer_is_described_as_undecided(self):
        """Regression: an undecided review has nothing to cite, and was described
        as having failed its citations."""
        r = ve.resolve_verdict({}, review(verdict="Needs More Evidence", calibration="passed"))
        assert "could not settle it" in r["rationale"] and "cite" not in r["rationale"]

    def test_nothing_at_all_is_held(self):
        r = ve.resolve_verdict({}, review(reviewed=False))
        assert r["resolved_status"] == ve.STATUS_NEEDS_REVIEW


class TestApplyResolution:
    def test_sets_status_when_decided(self, monkeypatch):
        monkeypatch.setenv("VAPT_AUTO_STATUS", "1")
        f = {"status": "Need Review"}
        ve.apply_resolution(f, review(reviewed=False), check(verifiers.CONFIRMED))
        assert f["status"] == ve.STATUS_CONFIRMED and f["_verdict"]["auto_set"]

    def test_does_not_touch_a_human_decision(self, monkeypatch):
        monkeypatch.setenv("VAPT_AUTO_STATUS", "1")
        f = {"status": "Accepted Risk"}
        ve.apply_resolution(f, review(reviewed=False), check(verifiers.REFUTED))
        assert f["status"] == "Accepted Risk" and not f["_verdict"]["auto_set"]

    def test_can_be_disabled(self, monkeypatch):
        monkeypatch.setenv("VAPT_AUTO_STATUS", "0")
        f = {"status": "Need Review"}
        ve.apply_resolution(f, review(reviewed=False), check(verifiers.CONFIRMED))
        assert f["status"] == "Need Review"

    def test_an_empty_status_becomes_need_review_when_held(self, monkeypatch):
        monkeypatch.setenv("VAPT_AUTO_STATUS", "1")
        f = {"status": ""}
        ve.apply_resolution(f, review(reviewed=False))
        assert f["status"] == ve.STATUS_NEEDS_REVIEW
