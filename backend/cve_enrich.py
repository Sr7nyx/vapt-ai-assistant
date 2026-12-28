"""CVE prioritization enrichment: EPSS, CISA KEV, and NVD.

When a finding references a CVE, this adds real-world prioritization intel that
CVSS alone cannot give:
  - EPSS  (FIRST.org): probability the CVE is exploited in the next 30 days.
  - CISA KEV: whether it is *known to be actively exploited in the wild*.
  - NVD: the canonical CVSS base score/severity (authoritative cross-check).

Pure stdlib (urllib) so it adds no dependencies. Every network call is wrapped
with a timeout and degrades gracefully: if an API is unreachable, the finding is
returned unchanged apart from a soft "check unavailable" note. Results are
cached per process to respect API rate limits (NVD especially).

Toggle with VAPT_CVE_ENRICH (default on). Optional NVD_API_KEY raises NVD's
rate limit.
"""
import os
import re
import json
import time
import urllib.request

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)

_HTTP_TIMEOUT = 8
_MAX_CVES_PER_FINDING = 6
_KEV_TTL_SECONDS = 6 * 3600
_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_EPSS_URL = "https://api.first.org/data/v1/epss?cve={cve}"
# CISA publishes the same file on GitHub; used when the first address refuses.
_KEV_MIRROR = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
_EPSS_TTL_SECONDS = 12 * 3600
_EPSS_BATCH = 80
_NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}"

_epss_cache = {}
_nvd_cache = {}
_kev_cache = {"ts": 0.0, "ids": None, "entries": {}, "version": ""}


def enrichment_enabled():
    value = (os.environ.get("VAPT_CVE_ENRICH") or "1").strip().lower()
    return value not in ("0", "false", "no", "off")


def _http_get_json(url, headers=None, timeout=_HTTP_TIMEOUT):
    request = urllib.request.Request(url, headers=headers or {"User-Agent": "vapt-assistant/1.0"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8", errors="replace"))


def extract_cves(finding, limit=_MAX_CVES_PER_FINDING):
    """Return unique CVE IDs referenced anywhere in the finding's text fields, the
    first `limit` of them (None for all)."""
    fields = (
        "title", "description", "evidence", "references", "references_data",
        "cwe", "impact", "remediation",
    )
    text = "\n".join(str((finding or {}).get(k, "") or "") for k in fields)
    seen, out = set(), []
    for match in CVE_RE.findall(text):
        cve = match.upper()
        if cve not in seen:
            seen.add(cve)
            out.append(cve)
            if limit and len(out) >= limit:
                break
    return out


def _epss_row(row):
    return {"epss": float(row.get("epss")), "percentile": float(row.get("percentile"))}


def fetch_epss_many(cves):
    """{cve: {'epss', 'percentile'} or None if unscored}, or None if EPSS could not
    be reached. Asked for in batches, so a scan full of CVEs is a request or two."""
    now, out, ask = time.time(), {}, []
    for cve in dict.fromkeys(str(c).upper() for c in cves):
        held = _epss_cache.get(cve)
        if held and now - held[0] < _EPSS_TTL_SECONDS:
            out[cve] = held[1]
        else:
            ask.append(cve)
    for i in range(0, len(ask), _EPSS_BATCH):
        chunk = ask[i:i + _EPSS_BATCH]
        try:
            data = _http_get_json(_EPSS_URL.format(cve=",".join(chunk)), timeout=15)
            rows = {str(r.get("cve", "")).upper(): _epss_row(r) for r in data.get("data") or []}
        except Exception:
            # Not remembered: a server that runs for weeks would otherwise never
            # ask again about a CVE that failed once.
            return None
        for cve in chunk:
            out[cve] = rows.get(cve)
            _epss_cache[cve] = (now, rows.get(cve))
    return out


def fetch_epss(cve):
    """Return {'epss': float, 'percentile': float} or None."""
    return (fetch_epss_many([cve]) or {}).get(str(cve).upper())


def _fetch_kev():
    for url in (_KEV_URL, _KEV_MIRROR):
        try:
            data = _http_get_json(url, timeout=15)
            if data.get("vulnerabilities"):
                return data
        except Exception:
            continue
    return None


def load_kev(force=False):
    """{cve: {'added', 'name', 'ransomware'}} from CISA's catalog, or None if
    it cannot be read. Kept for a few hours."""
    now = time.time()
    if not force and _kev_cache["ids"] is not None and (now - _kev_cache["ts"]) < _KEV_TTL_SECONDS:
        return _kev_cache["entries"]
    data = _fetch_kev()
    if data is None:
        return None
    entries = {}
    for v in data["vulnerabilities"]:
        cve = str(v.get("cveID", "")).upper()
        if cve:
            entries[cve] = {
                "added": str(v.get("dateAdded") or ""),
                "name": str(v.get("vulnerabilityName") or ""),
                "ransomware": str(v.get("knownRansomwareCampaignUse") or "").strip().lower() == "known",
            }
    _kev_cache.update(ts=now, ids=set(entries), entries=entries, version=str(data.get("catalogVersion") or ""))
    return entries


def load_kev_ids():
    """The CVE IDs in CISA's catalog, or None if it cannot be read."""
    entries = load_kev()
    return None if entries is None else _kev_cache["ids"]


def is_in_kev(cve):
    """True (listed) / False (not listed) / None (catalog unavailable)."""
    ids = load_kev_ids()
    if ids is None:
        return None
    return cve.upper() in ids


def fetch_nvd(cve):
    """Return {'base': float|None, 'severity': str, 'vector': str} or None."""
    if cve in _nvd_cache:
        return _nvd_cache[cve]
    headers = {"User-Agent": "vapt-assistant/1.0"}
    api_key = os.environ.get("NVD_API_KEY")
    if api_key:
        headers["apiKey"] = api_key
    result = None
    try:
        data = _http_get_json(_NVD_URL.format(cve=cve), headers=headers)
        vulns = data.get("vulnerabilities") or []
        if vulns:
            metrics = (vulns[0].get("cve") or {}).get("metrics") or {}
            for key in ("cvssMetricV31", "cvssMetricV30"):
                arr = metrics.get(key) or []
                if arr:
                    cvss = arr[0].get("cvssData") or {}
                    result = {
                        "base": cvss.get("baseScore"),
                        "severity": cvss.get("baseSeverity", ""),
                        "vector": cvss.get("vectorString", ""),
                    }
                    break
    except Exception:
        result = None
    _nvd_cache[cve] = result
    return result


def enrich_finding(finding):
    """Append an EXPLOITATION INTEL block to the finding's additional_remarks for
    any CVEs it references. Returns the finding unchanged if it references none
    or if enrichment is disabled. Never raises."""
    try:
        if not enrichment_enabled():
            return finding
        cves = extract_cves(finding)
        if not cves:
            return finding

        lines = ["[EXPLOITATION INTEL - machine-generated, verify before sign-off]"]
        kev_any = False
        for cve in cves:
            parts = []

            epss = fetch_epss(cve)
            if epss is not None:
                parts.append(f"EPSS {epss['epss']:.3f} ({epss['percentile'] * 100:.1f}th pct)")

            kev = is_in_kev(cve)
            if kev is True:
                parts.append("CISA KEV: LISTED (actively exploited)")
                kev_any = True
            elif kev is False:
                parts.append("CISA KEV: not listed")
            else:
                parts.append("CISA KEV: check unavailable")

            nvd = fetch_nvd(cve)
            if nvd and nvd.get("base") is not None:
                parts.append(f"NVD base {nvd['base']} {nvd.get('severity', '')}".strip())

            lines.append(f"- {cve}: " + " | ".join(parts))

        if kev_any:
            lines.append(
                "- ACTIVELY EXPLOITED IN THE WILD (CISA KEV): prioritize remediation regardless of CVSS."
            )

        block = "\n".join(lines)
        existing = str(finding.get("additional_remarks", "") or "").rstrip()
        finding["additional_remarks"] = (existing + "\n" + block).strip() if existing else block
        return finding
    except Exception as exc:
        finding["additional_remarks"] = (
            str(finding.get("additional_remarks", "") or "").rstrip()
            + f"\n- CVE enrichment: skipped due to an internal error ({exc})."
        ).strip()
        return finding
