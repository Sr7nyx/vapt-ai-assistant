"""One finding per issue, with the assets it affects listed underneath.

A scanner reports "Strict-Transport-Security Header Not Set" once per URL it saw,
and a model analysing traffic from three hosts reports the same weakness three
times. A report reader wants one finding that names every affected host; a
programme wants one item to assign, track and retest.

So findings that describe the same issue are grouped, and each original is kept
as an *instance*: host, URL, method, parameter and its own evidence. Nothing is
thrown away, and a merged finding can be split back into its instances.

"Same issue" is the normalised title plus the CWE (when both have one). Severity
is deliberately not part of it -- the same weakness rated differently on two
hosts is still one weakness, and the merged finding takes the highest rating so a
merge can never understate risk.
"""
import re

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Informational"]

# Fields that describe WHERE an issue was observed. Everything else (title,
# description, remediation...) describes WHAT it is and is shared.
INSTANCE_FIELDS = ("affected_host", "affected_url", "http_method", "parameter", "evidence")

# Evidence budget for the combined text. Each instance keeps its full evidence in
# `instances`; this is only the readable summary on the finding itself.
_COMBINED_CAP = 15000
_PER_INSTANCE_MIN = 1200


def _norm_title(title):
    t = re.sub(r"\s+", " ", (title or "").strip().lower())
    return re.sub(r"[^a-z0-9 ]+", "", t)


def _cwe_digits(cwe):
    return re.sub(r"[^0-9]", "", str(cwe or ""))


def group_key(finding):
    f = finding or {}
    return f"{_norm_title(f.get('title'))}|{_cwe_digits(f.get('cwe'))}"


def _host_of(inst):
    host = (inst.get("affected_host") or "").strip()
    if host:
        return host
    m = re.match(r"^(https?://[^/]+)", (inst.get("affected_url") or "").strip())
    return m.group(1) if m else ""


def instances_of(finding):
    """The finding's instances; a finding that was never merged is one instance."""
    insts = (finding or {}).get("instances")
    if isinstance(insts, list) and insts:
        return [dict(i) for i in insts if isinstance(i, dict)]
    return [{k: (finding or {}).get(k, "") or "" for k in INSTANCE_FIELDS}]


def _inst_key(inst):
    return (
        (inst.get("affected_url") or "").strip().lower() or _host_of(inst).lower(),
        (inst.get("parameter") or "").strip().lower(),
        (inst.get("http_method") or "").strip().upper(),
    )


def _distinct(values):
    seen, out = set(), []
    for v in values:
        v = (v or "").strip()
        if v and v.lower() not in seen:
            seen.add(v.lower())
            out.append(v)
    return out


def _highest(severities):
    ranked = [s for s in severities if s in SEVERITY_ORDER]
    return min(ranked, key=SEVERITY_ORDER.index) if ranked else (severities[0] if severities else "")


def combined_evidence(instances):
    """One readable evidence block, each instance under its own header."""
    if len(instances) == 1:
        return instances[0].get("evidence", "") or ""
    per = max(_PER_INSTANCE_MIN, _COMBINED_CAP // max(1, len(instances)))
    parts = []
    for n, inst in enumerate(instances, 1):
        where = " ".join(x for x in (inst.get("http_method"), inst.get("affected_url") or _host_of(inst)) if x)
        ev = inst.get("evidence", "") or ""
        if len(ev) > per:
            ev = ev[:per] + f"\n[instance evidence truncated here; full text kept on instance {n}]"
        parts.append(f"=== Instance {n} of {len(instances)}: {where} ===\n{ev}".rstrip())
    text = "\n\n".join(parts)
    return text[:_COMBINED_CAP * 2]


def apply_instances(finding, instances):
    """Rewrite a finding's location fields from its instance list."""
    out = dict(finding)
    out["instances"] = instances if len(instances) > 1 else []
    if len(instances) == 1:
        for k in INSTANCE_FIELDS:
            out[k] = instances[0].get(k, "") or ""
        return out
    out["affected_host"] = "\n".join(_distinct(_host_of(i) for i in instances))
    out["affected_url"] = "\n".join(_distinct(i.get("affected_url") for i in instances))
    out["http_method"] = ", ".join(_distinct((i.get("http_method") or "").upper() for i in instances))
    out["parameter"] = ", ".join(_distinct(i.get("parameter") for i in instances))
    out["evidence"] = combined_evidence(instances)
    return out


def merge(findings):
    """Merge findings that share a group key into the first one."""
    findings = [f for f in findings if f]
    if not findings:
        return None
    base = dict(findings[0])
    instances, seen = [], set()
    for f in findings:
        for inst in instances_of(f):
            k = _inst_key(inst)
            if k in seen:
                continue
            seen.add(k)
            instances.append({k2: inst.get(k2, "") or "" for k2 in INSTANCE_FIELDS})
    base["severity"] = _highest([f.get("severity", "") for f in findings])
    # Keep the longest prose: different hosts produce near-identical text, and the
    # fullest version is the one a reader needs.
    for field in ("description", "impact", "remediation", "references_data", "steps", "scenario"):
        texts = [str(f.get(field) or "") for f in findings]
        base[field] = max(texts, key=len) if texts else ""
    merged = apply_instances(base, instances)
    if len(instances) > 1:
        hosts = len(_distinct(_host_of(i) for i in instances))
        note = f"[MERGED] {len(instances)} instance(s) across {hosts} host(s)."
        remarks = str(base.get("additional_remarks") or "")
        remarks = re.sub(r"\[MERGED\][^\n]*\n?", "", remarks).strip()
        merged["additional_remarks"] = (note + ("\n" + remarks if remarks else "")).strip()
    return merged


def group(findings):
    """Merge every set of findings that share a key. Order follows first sight."""
    buckets, order = {}, []
    for f in findings or []:
        k = group_key(f)
        if k not in buckets:
            buckets[k] = []
            order.append(k)
        buckets[k].append(f)
    return [merge(buckets[k]) if len(buckets[k]) > 1 else buckets[k][0] for k in order]


def split(finding):
    """A merged finding back into one finding per instance."""
    insts = instances_of(finding)
    if len(insts) <= 1:
        return [finding]
    out = []
    for inst in insts:
        f = {k: v for k, v in finding.items() if k != "instances"}
        f.update({k: inst.get(k, "") or "" for k in INSTANCE_FIELDS})
        f["additional_remarks"] = re.sub(r"\[MERGED\][^\n]*\n?", "", str(f.get("additional_remarks") or "")).strip()
        out.append(f)
    return out


def absorb(existing, incoming):
    """Instances of `incoming` that `existing` lacks, merged in.

    Returns (updated_fields, added_count). updated_fields is empty when there is
    nothing new, so committing the same scan twice changes nothing.
    """
    have = instances_of(existing)
    keys = {_inst_key(i) for i in have}
    added = [i for i in instances_of(incoming) if _inst_key(i) not in keys]
    if not added:
        return {}, 0
    merged = apply_instances(existing, have + [{k: i.get(k, "") or "" for k in INSTANCE_FIELDS} for i in added])
    fields = {k: merged[k] for k in INSTANCE_FIELDS + ("instances",)}
    n = len(have) + len(added)
    hosts = len(_distinct(_host_of(i) for i in have + added))
    remarks = re.sub(r"\[MERGED\][^\n]*\n?", "", str(existing.get("additional_remarks") or "")).strip()
    fields["additional_remarks"] = (f"[MERGED] {n} instance(s) across {hosts} host(s).\n" + remarks).strip()
    return fields, len(added)
