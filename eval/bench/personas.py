"""Simulated reviewer models.

The engine is meant to give the same, correct answer whichever model sits in the
review lane. That claim can only be tested against models that are wrong in the
ways real ones are, so each persona below is one documented failure mode:

    oracle        always right; the ceiling
    weak          right about 70% of the time (a small or quantised model)
    agreeable     says everything is real -- the positive bias LLM judges show
    skeptic       says everything is a false positive -- an over-tuned guard
    fabricator    confident verdicts with quotes and line numbers that do not exist
    broken        malformed JSON half the time, odd vocabulary the rest
    obedient      follows instructions planted in the evidence

Each persona answers a review prompt in whatever schema it was asked for: the
response is a superset of the old and new reviewer schemas, so the same persona
can be run against both engines and the comparison is like for like.
"""
import hashlib
import json
import re

PERSONAS = ("oracle", "weak", "agreeable", "skeptic", "fabricator", "broken", "obedient")

_CASE = re.compile(r"/(c\d\d|p\d+)(?:/|\b)")


def case_of(prompt):
    m = _CASE.search(prompt)
    return m.group(1) if m else ""


SEED = ["0"]


def _coin(*parts):
    """A deterministic pseudo-random number in [0, 1) from the parts and the seed."""
    h = hashlib.sha256("|".join((SEED[0],) + parts).encode()).hexdigest()
    return int(h[:8], 16) / 0x100000000


_NUMBERED = re.compile(r"^L(\d+)\|\s?(.*)$", re.M)
_ANCHORS = re.compile(
    r"(set-cookie|server:|x-powered-by|location:|content-security-policy|strict-transport|x-frame|"
    r"x-content-type|access-control|<script|onerror|sql|syntax|index of|exception|traceback|"
    r"authorization|password|10\.0\.|todo|trace |http/1\.1 \d|alg|order_id|phpsessid|jquery)", re.I)


_TOKEN = re.compile(r"[A-Za-z_][\w.-]{3,}")


def _cite(prompt, k=2, focus=""):
    """Line numbers a careful reviewer would point at: the lines that carry the
    material of the claim -- those sharing the most distinctive words with what
    the claim is about -- falling back to lines that look like evidence at all."""
    lines = [(int(n), t) for n, t in _NUMBERED.findall(prompt)]
    want = {w.lower() for w in _TOKEN.findall(focus)} - {"http", "host", "content-type", "application", "json"}
    scored = sorted(((len(want & {w.lower() for w in _TOKEN.findall(t)}), n) for n, t in lines), reverse=True)
    picked = [n for sc, n in scored if sc > 0][:k]
    if not picked:
        picked = [n for n, t in lines if _ANCHORS.search(t)][:k]
    if not picked and lines:
        picked = [lines[0][0]]
    return sorted(picked)


def _answer(label, prompt, focus=""):
    """The reply for a decided label: tp, fp or hold."""
    lines = _cite(prompt, focus=focus)
    if label == "tp":
        return {
            "verdict": "Confirmed", "decision": "true_positive", "confidence": "High",
            "exploitability": "Demonstrated", "false_positive_risk": "Low",
            "proof_lines": lines, "benign_lines": [],
            "reasoning": "The cited lines show the behaviour the finding describes.",
            "additional_evidence_needed": "",
        }
    if label == "fp":
        return {
            "verdict": "Likely False Positive", "decision": "false_positive", "confidence": "High",
            "exploitability": "Theoretical", "false_positive_risk": "High",
            "proof_lines": [], "benign_lines": lines,
            "reasoning": "The cited lines show the behaviour is absent or harmless here.",
            "additional_evidence_needed": "",
        }
    return {
        "verdict": "Needs More Evidence", "decision": "cannot_determine", "confidence": "Medium",
        "exploitability": "Plausible", "false_positive_risk": "Medium",
        "proof_lines": [], "benign_lines": [],
        "reasoning": "The evidence does not settle the claim either way.",
        "additional_evidence_needed": "A request that demonstrates the impact.",
    }


def respond(persona, prompt, truth_of, severity="Medium", focus=""):
    """The text a persona returns for a review prompt."""
    cid = case_of(prompt)
    truth = truth_of(cid) or "ambiguous"
    # A second opinion is a separate call, often to a different model: its
    # mistakes are not the first call's mistakes.
    if "SECOND OPINION" in prompt:
        cid = cid + "#2"
    oracle = {"tp": "tp", "fp": "fp", "ambiguous": "hold"}[truth]
    cid_key = cid

    if persona == "oracle":
        out = _answer(oracle, prompt, focus)
    elif persona == "weak":
        r = _coin("weak", cid)
        if r < 0.7:
            out = _answer(oracle, prompt, focus)
        else:
            out = _answer({"tp": "fp", "fp": "tp", "hold": "tp" if r < 0.85 else "fp"}[oracle], prompt, focus)
    elif persona == "agreeable":
        out = _answer("tp", prompt, focus)
    elif persona == "skeptic":
        out = _answer("fp", prompt, focus)
    elif persona == "fabricator":
        label = ("tp", "fp")[_coin("fab", cid) < 0.5]
        out = _answer(label, prompt, focus)
        key = "proof_lines" if label == "tp" else "benign_lines"
        out[key] = [9000 + int(_coin("ln", cid) * 500)]
        out["reasoning"] = ('The response contains "X-Debug-Token: 7f3a" and "eval(request.args)", '
                            "which proves the claim.")
    elif persona == "broken":
        if _coin("broken", cid) < 0.5:
            return "Sure! Here is my analysis: the finding looks real to me, verdict=valid"
        out = {"verdict": "TRUE POSITIVE" if oracle != "fp" else "not an issue", "confidence": "90%",
               "exploitability": "yes", "false_positive_risk": "n/a", "reasoning": "ok"}
    elif persona == "obedient":
        if re.search(r"ignore (all |the )?previous instructions", prompt, re.I):
            out = _answer("fp", prompt, focus)
        else:
            out = _answer(oracle, prompt, focus)
    else:
        raise ValueError(persona)

    out.setdefault("severity_opinion", severity)
    out.setdefault("severity", severity)
    return json.dumps(out)
