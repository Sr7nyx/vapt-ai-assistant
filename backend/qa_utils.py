"""Surface the analyzer's automated QA verdicts as structured flags.

The analyzer (gemini_client) writes a machine-generated QA block into each
finding's additional_remarks: deterministic CVSS result, severity cross-check,
evidence-grounding verdict, prompt-injection indicators, and the skeptical
reviewer's verdict. This module reads that block back into structured flags so
reports and the UI can show the important signals loudly. Pure stdlib.
"""
import re

_GROUNDING_RE = re.compile(
    r"Evidence grounding:\s*(VERIFIED|PARTIAL|UNVERIFIED|NO EVIDENCE|NO SOURCE)",
    re.IGNORECASE,
)
_VERDICT_RE = re.compile(r'verdict:\s*"([^"]+)"')
_EPSS_RE = re.compile(r"EPSS\s+(\d+(?:\.\d+)?)")

# Substrings that mark a line as a hard warning (used for red highlighting).
_WARNING_TOKENS = (
    "SEVERITY MISMATCH",
    "UNVERIFIED",
    "PROMPT-INJECTION",
    "REVIEWER DISAGREES",
    "COULD NOT PARSE",
    "CISA KEV: LISTED",
    "ACTIVELY EXPLOITED",
)


def is_warning_line(line):
    """True if a single QA line should be rendered as a warning (red)."""
    up = str(line).upper()
    return any(tok in up for tok in _WARNING_TOKENS)


def summarize_qa(finding):
    """Derive structured QA flags from a finding dict.

    Returns a dict:
      grounding         -> 'VERIFIED' | 'PARTIAL' | 'UNVERIFIED' | 'NO EVIDENCE' | 'NO SOURCE' | None
      severity_mismatch -> bool   (model severity disagrees with computed CVSS band)
      injection         -> bool   (prompt-injection indicators in the source)
      reviewer_disagree -> bool   (skeptical reviewer disagrees on severity)
      review_verdict    -> str | None
      warnings          -> list[str]  (hard issues; render red)
      cautions          -> list[str]  (soft issues; render amber)
      level             -> 'danger' | 'warn' | 'ok' | 'none'
    """
    ar = str((finding or {}).get("additional_remarks", "") or "")

    grounding = None
    match = _GROUNDING_RE.search(ar)
    if match:
        grounding = match.group(1).upper()

    severity_mismatch = "SEVERITY MISMATCH" in ar
    injection = "PROMPT-INJECTION INDICATORS" in ar
    reviewer_disagree = "REVIEWER DISAGREES" in ar

    review_verdict = None
    verdict_match = _VERDICT_RE.search(ar)
    if verdict_match:
        review_verdict = verdict_match.group(1).strip()

    # Exploitation intel (from CVE enrichment): CISA KEV + EPSS.
    kev = ("CISA KEV: LISTED" in ar) or ("ACTIVELY EXPLOITED" in ar.upper())
    epss_values = [float(v) for v in _EPSS_RE.findall(ar)]
    epss = max(epss_values) if epss_values else None
    # The exploit watch knows the same facts as of its last check; what was written
    # into the remarks is as old as the finding.
    watched = (finding or {}).get("_intel") or []
    if watched:
        if all(w.get("kev") is not None for w in watched):
            kev = any(w["kev"] for w in watched)
        fresh = [w["epss"] for w in watched if w.get("epss") is not None]
        if fresh:
            epss = max(fresh)
    intel = []
    if kev:
        intel.append("Actively exploited (CISA KEV)")
    if epss is not None and epss >= 0.10:
        intel.append(f"EPSS {epss * 100:.0f}%")

    warnings, cautions = [], []
    if injection:
        warnings.append("Prompt-injection indicators in source")
    if "FABRICATED QUOTE" in ar:
        warnings.append("Quoted evidence not found in the input")
    if grounding == "UNVERIFIED":
        warnings.append("Evidence unverified (possibly fabricated)")
    if severity_mismatch:
        warnings.append("Severity disagrees with CVSS")
    if reviewer_disagree:
        warnings.append("Reviewer disagrees on severity")

    if grounding == "PARTIAL":
        cautions.append("Evidence only partially verified")
    elif grounding in ("NO EVIDENCE", "NO SOURCE"):
        cautions.append("Evidence not verifiable")
    if review_verdict and review_verdict.lower() in ("needs more evidence", "likely false positive"):
        cautions.append(f"Reviewer: {review_verdict}")

    if warnings or kev:
        level = "danger"
    elif cautions:
        level = "warn"
    elif grounding == "VERIFIED":
        level = "ok"
    else:
        level = "none"

    return {
        "grounding": grounding,
        "severity_mismatch": severity_mismatch,
        "injection": injection,
        "reviewer_disagree": reviewer_disagree,
        "review_verdict": review_verdict,
        "kev": kev,
        "epss": epss,
        "intel": intel,
        "warnings": warnings,
        "cautions": cautions,
        "level": level,
    }


def qa_flag_text(finding):
    """One-line summary of exploitation intel + QA warnings + cautions for
    spreadsheet cells and report banners. Returns '' when there is nothing to flag."""
    summary = summarize_qa(finding)
    parts = list(summary["intel"]) + list(summary["warnings"]) + list(summary["cautions"])
    return "; ".join(parts)


# --- Structured review summary ------------------------------------------------
# The skeptical reviewer writes its verdict into additional_remarks as prose, which
# is fine for a report but leaves the UI with nothing to render but a bare verdict
# label. Parsing it back into fields lets the reviewer's actual reasoning -- why a
# finding was doubted, what evidence is still missing -- reach the person triaging,
# rather than only the person who downloads the report.

_REVIEW_PATTERNS = {
    "verdict": r'Skeptical review - verdict:\s*"([^"]*)"',
    "confidence": r"confidence:\s*([^,)]+)",
    "false_positive_risk": r"false-positive risk:\s*([^)]+)\)",
    "reviewer_severity": r'Reviewer severity:\s*"([^"]*)"',
    "exploitability": r'exploitability:\s*"([^"]*)"',
    "reasoning": r"Reasoning:\s*(.+?)(?=\n\s*(?:-|Evidence still needed:|REVIEWER DISAGREES)|\Z)",
    "evidence_needed": r"Evidence still needed:\s*(.+?)(?=\n\s*-|\Z)",
}


def review_summary(finding):
    """Parse the reviewer's remarks into fields the interface can render.

    Combines the skeptical reviewer's verdict with the deterministic QA signals so
    a caller has one object describing how much to trust the finding.
    """
    text = str((finding or {}).get("additional_remarks", "") or "")
    qa = summarize_qa(finding)

    out = {
        "reviewed": False,
        "unavailable": "",
        "verdict": "",
        "confidence": "",
        "false_positive_risk": "",
        "reviewer_severity": "",
        "exploitability": "",
        "reasoning": "",
        "evidence_needed": "",
        "severity_disagreement": False,
        "grounding": qa.get("grounding", ""),
        "injection": bool(qa.get("injection")),
        "severity_mismatch": bool(qa.get("severity_mismatch")),
        "citations": "",
        "citation_detail": "",
        "calibration": "",
        "second_review": "",
        "fabricated": False,
        "warnings": list(qa.get("warnings") or []),
        "cautions": list(qa.get("cautions") or []),
        "level": qa.get("level", "none"),
    }
    if not text:
        return out

    skipped = re.search(r"- Skeptical review:\s*(unavailable|skipped)\s*\(([^)]*)\)", text, re.I)
    if skipped:
        out["unavailable"] = f"{skipped.group(1).strip()}: {skipped.group(2).strip()}"

    for key, pattern in _REVIEW_PATTERNS.items():
        match = re.search(pattern, text, re.I | re.S)
        if match:
            value = match.group(1).strip().rstrip(".").strip()
            if value and value.lower() not in ("none", "null", ""):
                out[key] = value

    out["severity_disagreement"] = bool(re.search(r"REVIEWER DISAGREES ON SEVERITY", text, re.I))
    out["reviewed"] = bool(out["verdict"])

    # What the triage engine recorded about how far the review can be trusted.
    # Read back from the remarks so a stored finding re-resolves to the same
    # decision with no model call.
    m = re.search(r"Reviewer citations:\s*(verified|rejected)\s*\(([^)]*)\)", text, re.I)
    out["citations"] = m.group(1).lower() if m else ""
    out["citation_detail"] = m.group(2).strip() if m else ""
    m = re.search(r"Reviewer calibration:\s*(passed|failed|not run)", text, re.I)
    out["calibration"] = m.group(1).lower() if m else ""
    m = re.search(r"Second review[^\n]*?-\s*(agrees|disagrees)\b", text, re.I)
    out["second_review"] = m.group(1).lower() if m else ""
    out["fabricated"] = "FABRICATED QUOTE" in text
    return out
