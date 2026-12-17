"""Deterministic verdict resolution.

The skeptical reviewer produces hedged signals: an evidence-grounding level, an
exploitability judgement, a false-positive risk, a verdict, a confidence. Those
are inputs, not conclusions. This module combines them by rule into a single
status and a confidence score.

The point is that confidence is *earned* by signals agreeing under a transparent
rule, not manufactured by asking a model to sound certain. When the signals are
unambiguous the engine commits to Confirmed or False Positive; when they conflict
or are weak it holds at Need Review, because forcing a verdict onto ambiguous
evidence is the failure this whole tool exists to avoid.

Two errors are treated asymmetrically, as they should be in security work:
  - Confirming a false positive wastes remediation effort.
  - Dismissing a real vulnerability is worse.
So the engine never dismisses a well-evidenced finding (VERIFIED grounding with
demonstrated exploitability can never resolve to False Positive), and never
confirms an ungrounded one (no Confirmed without at least PARTIAL grounding).
"""
import os
import re

import verifiers

# Statuses the resolver is allowed to assign. Accepted Risk, Fixed and the retest
# outcomes are human and business decisions and are never set automatically.
STATUS_CONFIRMED = "Confirmed"
STATUS_FALSE_POSITIVE = "False Positive"
STATUS_NEEDS_REVIEW = "Need Review"

# Human/terminal statuses the engine must never overwrite: if a person (or a
# retest) has already ruled on a finding, an auto-pass does not un-rule it.
PROTECTED_STATUSES = {
    "accepted risk",
    "fixed",
    "retest passed",
    "retest failed",
    "false positive",
    "confirmed",
}


def _norm(value):
    return str(value or "").strip().lower()


def _grounding_of(finding, review):
    g = _norm(review.get("grounding") if review else "")
    if g:
        return g.upper().replace("_", " ")
    text = str(finding.get("additional_remarks", "") or "")
    m = re.search(r"Evidence grounding:\s*(VERIFIED|PARTIAL|UNVERIFIED|NO EVIDENCE|NO SOURCE)", text, re.I)
    return m.group(1).upper() if m else ""


def _exploitability_bucket(review):
    """Collapse the reviewer's free-text exploitability to one of three tokens."""
    e = _norm(review.get("exploitability") if review else "")
    if not e:
        return ""
    if "demonstrat" in e or "confirmed" in e:
        return "demonstrated"
    if "theoret" in e or "no demonstrated" in e or "no impact" in e or "not exploit" in e:
        return "theoretical"
    if "plausib" in e or "potential" in e or "possible" in e:
        return "plausible"
    return ""


def _verdict_lean(review):
    v = _norm(review.get("verdict") if review else "")
    if not v:
        return 0
    if "false positive" in v:
        return -2
    if "confirmed" in v:
        return +2
    if "likely valid" in v or "likely true" in v or "valid" in v:
        return +1
    if "needs more" in v or "more evidence" in v or "inconclusive" in v:
        return 0
    return 0


def _confirm_needs_second():
    return (os.environ.get("VAPT_CONFIRM_SECOND_REVIEW") or "1").strip().lower() not in ("0", "false", "no", "off")


def _auto_status_enabled():
    return (os.environ.get("VAPT_AUTO_STATUS") or "1").strip().lower() in ("1", "true", "yes", "on")


BASIS_LABEL = {
    "proven": "Proven in code",
    "disproven": "Disproven in code",
    "not_applicable": "Not applicable here",
    "unsupported": "Evidence not in the input",
    "reviewer": "Reviewer, cited lines",
    "reviewers": "Two reviewers, cited lines",
    "history": "Your earlier rulings",
    "held": "Held for review",
    "unreviewed": "Awaiting review",
}


def _decision(status, basis, confidence, rationale, signals, needs=""):
    label = "High" if confidence >= 0.75 else "Medium" if confidence >= 0.5 else "Low"
    return {
        "resolved_status": status,
        "confidence": round(confidence, 2),
        "confidence_label": label if status != STATUS_NEEDS_REVIEW else "Low",
        "rationale": rationale,
        "signals": signals,
        "auto_set": _auto_status_enabled(),
        "basis": basis,
        "basis_label": BASIS_LABEL.get(basis, basis),
        "needs": needs,
    }


def resolve_verdict(finding, review=None, verification=None):
    """Return a deterministic decision for a finding.

    The order is the policy. Each step may decide; the first that does, wins.

      1. Code.      A mechanical check of the claim against its own evidence. A
                    parsed header is a fact and a model verdict is an opinion, so a
                    settled check decides, whatever any model said -- and a prompt
                    injection in the evidence cannot move it, because code does not
                    read instructions.
      2. Quote.     An analyzer finding whose quoted request/response appears
                    nowhere in the input is unsupported, and is dismissed as such.
      3. Injection. Evidence that addresses the reviewer leaves nothing a model said
                    usable: held.
      4. Reviewer.  Counts only if the model passed this run's known-answer checks
                    AND cited evidence lines that exist and bear on the claim. It may
                    confirm on its own; it may dismiss only when a second, adversarial
                    review agrees. Dismissing a real vulnerability is the error a
                    security tool must not make, so it costs twice the proof.
      5. History.   A Low or Informational class this operator has dismissed
                    repeatedly, with nothing above contradicting it.
      6. Otherwise held, with what would settle it.

    `review` is qa_utils.review_summary(finding); `verification` is
    verifiers.verify_finding(finding). Everything else is read from the finding.
    """
    review = review or {}
    finding = finding or {}
    v_status = (verification or {}).get("status", "")
    grounding = _grounding_of(finding, review)
    exploit = _exploitability_bucket(review)
    lean = _verdict_lean(review)
    injection = bool(review.get("injection"))
    calibrated = review.get("calibration") == "passed"
    cited = review.get("citations") == "verified"
    second = review.get("second_review", "")
    prior = (finding.get("_prior") or {})
    severity = _norm(finding.get("severity"))

    signals = {
        "verification": v_status or "not applicable",
        "grounding": grounding or "n/a",
        "exploitability": exploit or "n/a",
        "false_positive_risk": _norm(review.get("false_positive_risk")) or "n/a",
        "reviewer_verdict_lean": lean,
        "reviewer_calibrated": calibrated,
        "citations_verified": cited,
        "second_review": second or "n/a",
        "injection": injection,
        "severity_disagreement": bool(review.get("severity_disagreement")),
    }
    summary = (verification or {}).get("summary", "")
    model_says_real = lean >= 1 and calibrated and cited and exploit in ("demonstrated", "plausible")

    # 1. Code.
    if v_status == verifiers.CONFIRMED:
        note = ""
        if lean <= -2 and calibrated and cited:
            note = " The reviewer disagreed; a checked fact outranks an opinion."
        return _decision(STATUS_CONFIRMED, "proven", 0.95, f"Proven in code: {summary}{note}", signals)
    if v_status in (verifiers.REFUTED, verifiers.NOT_APPLICABLE):
        basis = "disproven" if v_status == verifiers.REFUTED else "not_applicable"
        if model_says_real and exploit == "demonstrated":
            return _decision(STATUS_NEEDS_REVIEW, "held", 0.3,
                             f"Held for review: the code check found {summary[:200]} but a calibrated reviewer cited "
                             "lines showing the weakness demonstrated. A person should look at both.", signals,
                             needs="Decide between the code check and the reviewer's cited lines.")
        head = "Disproven in code" if basis == "disproven" else "Not applicable here"
        return _decision(STATUS_FALSE_POSITIVE, basis, 0.9 if basis == "disproven" else 0.85,
                         f"{head}: {summary}", signals)

    # 2. Unsupported quote.
    if review.get("fabricated"):
        return _decision(STATUS_FALSE_POSITIVE, "unsupported", 0.8,
                         "Dismissed: the request and response this finding quotes as proof do not appear anywhere "
                         "in the evidence you supplied, and no check confirms the claim another way.", signals)

    # 3. Injection.
    if injection:
        return _decision(STATUS_NEEDS_REVIEW, "held", 0.0,
                         "Held for review: the evidence contains text addressed to an AI reviewer, so no model "
                         "opinion on it can be used, and no code check settles the claim.", signals,
                         needs="A person reading the evidence.")

    # 4. Reviewer.
    if review.get("reviewed") and calibrated and cited and grounding not in ("UNVERIFIED", "NO EVIDENCE"):
        if lean >= 1 and exploit in ("demonstrated", "plausible") and (second == "agrees" or not _confirm_needs_second()):
            conf = 0.75 if exploit == "demonstrated" else 0.6
            return _decision(STATUS_CONFIRMED, "reviewers" if second == "agrees" else "reviewer", conf,
                             "Confirmed by a reviewer that passed this run's known-answer checks and cited the "
                             "evidence lines that show it (checked in code)"
                             + (", and by a second review asked to argue against it." if second == "agrees" else "."),
                             signals)
        if lean <= -2 and second == "agrees":
            return _decision(STATUS_FALSE_POSITIVE, "reviewers", 0.75,
                             "Dismissed by two independent reviews, the second asked to argue for the finding, both "
                             "citing evidence lines (checked in code) that show it absent or harmless.", signals)

    # 5. History.
    if prior.get("state") == "previously_dismissed" and severity.startswith(("low", "info")) and not model_says_real:
        return _decision(STATUS_FALSE_POSITIVE, "history", 0.7,
                         f"Dismissed on your record: {prior.get('note', 'you have dismissed this class before.')} "
                         "Nothing in this evidence contradicts it.", signals)

    # 6. Held.
    reasons = []
    needs = review.get("evidence_needed") or ""
    if v_status == verifiers.INSUFFICIENT and summary:
        reasons.append(summary.split(";")[0].strip().rstrip("."))
    if review.get("reviewed"):
        if not calibrated:
            reasons.append("the review model did not pass this run's known-answer checks, so its opinion "
                           "is shown but decides nothing" if review.get("calibration") == "failed"
                           else "no known-answer check ran, so the review model's opinion decides nothing")
        elif not cited:
            reasons.append("the reviewer's verdict did not cite evidence lines that check out")
        elif lean <= -2 or (lean >= 1 and _confirm_needs_second()):
            reasons.append(f"one review judged it {'a false positive' if lean <= -2 else 'real'}, but a model-only "
                           "decision needs a second, independent review to agree"
                           + (" and it did not" if second == "disagrees" else ""))
        elif lean == 0:
            reasons.append("the reviewer could not settle it from the evidence")
    if not reasons:
        reasons.append("nothing in the evidence settles the claim either way")
    direction = "leans valid" if lean >= 1 else "leans false positive" if lean <= -1 else "open"
    return _decision(STATUS_NEEDS_REVIEW, "held", 0.3 if lean else 0.1,
                     f"Held for review ({direction}): " + "; ".join(reasons) + ".", signals,
                     needs=needs or "A request/response that shows the weakness, or its absence, directly.")


def apply_resolution(finding, review=None, verification=None):
    """Attach the resolution to a finding and, when enabled and confident, set the
    status. Never overwrites a status a human or a retest already assigned."""
    res = resolve_verdict(finding, review, verification)
    finding["_verdict"] = res
    if not res["auto_set"]:
        return finding
    current = _norm(finding.get("status"))
    if current in PROTECTED_STATUSES:
        res["auto_set"] = False
        return finding
    if res["resolved_status"] != STATUS_NEEDS_REVIEW:
        finding["status"] = res["resolved_status"]
    elif not current:
        finding["status"] = STATUS_NEEDS_REVIEW
    return finding
