/**
 * Condense parsed scanner candidates into text the analyzer can read.
 *
 * A ZAP HTML report is mostly markup, scripts and response bodies: 10 MB for 19
 * alerts is ordinary. Attached raw, the analyzer's per-file cap would keep the
 * first few thousand characters -- the stylesheet and chart script -- and none
 * of the findings. So the backend parses it (the same offline parser the Import
 * page uses, no model call, no quota) and this turns the result into one block
 * per alert: what it is, where, and the scanner's own evidence string.
 *
 * Request/response bodies are left out on purpose: they would not fit, and the
 * Import page keeps them per instance for the deterministic verifiers.
 */
type Candidate = {
  title?: string;
  severity?: string;
  cwe?: string;
  affected_url?: string;
  http_method?: string;
  parameter?: string;
  evidence?: string;
  description?: string;
  remediation?: string;
  references_data?: string;
};

const ORDER = ["Critical", "High", "Medium", "Low", "Informational"];
// Instances listed per alert. Low and informational alerts repeat the same
// observation across pages, so a few examples carry the point.
const maxInstances = (sev: string) => (sev === "Low" || sev === "Informational" ? 3 : 5);
const MAX_SCANNER_LINES = 6;

/** The scanner's own lines from an imported evidence block (before the HTTP). */
function scannerLines(evidence: string): string[] {
  const head = evidence.split("\n\n--- Request ---")[0].split("\n\n--- Response ---")[0];
  return head
    .split("\n")
    .slice(1) // the "GET url" line is shown separately
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith("Parameter:")) // already on the instance line
    .slice(0, MAX_SCANNER_LINES)
    .map((l) => (l.length > 220 ? l.slice(0, 220) + "..." : l));
}

export function digestCandidates(format: string, candidates: Candidate[], cap: number): string {
  const groups = new Map<string, Candidate[]>();
  for (const c of candidates) {
    const key = `${c.severity || "Informational"}\u0000${c.title || "Untitled"}`;
    const list = groups.get(key);
    if (list) list.push(c);
    else groups.set(key, [c]);
  }
  const sorted = Array.from(groups.entries()).sort(([a], [b]) => {
    const [sa, ta] = a.split("\u0000");
    const [sb, tb] = b.split("\u0000");
    return ORDER.indexOf(sa) - ORDER.indexOf(sb) || ta.localeCompare(tb);
  });

  const lines: string[] = [
    `${format}: ${groups.size} alert(s), ${candidates.length} instance(s). ` +
      `Parsed from the report; scanner output, not yet verified.`,
  ];
  for (const [key, items] of sorted) {
    const [sev, title] = key.split("\u0000");
    const first = items[0];
    lines.push("");
    lines.push(`[${sev}] ${title}${first.cwe ? ` | ${first.cwe}` : ""} | ${items.length} instance(s)`);
    const cves = (first.references_data || "").match(/CVEs: (.+)/);
    if (cves) {
      const list = cves[1].split(", ");
      lines.push(`  CVEs: ${list.slice(0, 12).join(", ")}${list.length > 12 ? ` (+${list.length - 12} more)` : ""}`);
    }
    // Informational descriptions are ZAP's rule documentation, not a finding.
    if (first.description && sev !== "Informational")
      lines.push(`  Description: ${first.description.replace(/\s+/g, " ").slice(0, 200)}`);
    const limit = maxInstances(sev);
    for (const c of items.slice(0, limit)) {
      const where = `${c.http_method || "GET"} ${c.affected_url || ""}`.trim();
      lines.push(`  - ${where}${c.parameter ? ` [param: ${c.parameter}]` : ""}`);
      for (const l of scannerLines(c.evidence || "")) lines.push(`      ${l}`);
    }
    if (items.length > limit) lines.push(`  ... and ${items.length - limit} more instance(s)`);
    if (first.remediation && sev !== "Informational")
      lines.push(`  Solution: ${first.remediation.replace(/\s+/g, " ").slice(0, 200)}`);
  }

  let out = lines.join("\n");
  if (out.length > cap) {
    // Ordered by severity, so a cut loses informational alerts first.
    out = out.slice(0, cap - 120) + "\n\n[digest truncated: lower-severity alerts omitted; import the report for all of them]";
  }
  return out;
}
