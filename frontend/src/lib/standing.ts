import { Finding } from "./types";

/** The finding's standing in one word.
 *
 *  For a stored finding the status IS the decision -- made at intake with the
 *  whole evidence, or by a person since. The engine's read-time resolution only
 *  sees the stored excerpt, so it is shown as detail, never as the standing. A
 *  recheck that refutes a finding still standing as real is surfaced, because
 *  that is a fact worth a second look. */
export function standingOf(f: Finding): string {
  const s = f.status || "Need Review";
  if (f._verification?.status === "REFUTED" && s !== "False Positive") return "Contradicted";
  return s;
}

/** Whether a finding has left review: it stands as something other than
 *  "Need Review". Used for the custody line's review progress. */
export function adjudicated(f: Finding): boolean {
  return standingOf(f) !== "Need Review";
}

export type CaseState = {
  total: number;
  critHigh: number;
  flagged: number;
  adjudicated: number;
};

export function caseState(findings: Finding[]): CaseState {
  let critHigh = 0;
  let flagged = 0;
  let done = 0;
  for (const f of findings) {
    if (f.severity === "Critical" || f.severity === "High") critHigh++;
    if (f._review?.warnings?.length) flagged++;
    if (adjudicated(f)) done++;
  }
  return { total: findings.length, critHigh, flagged, adjudicated: done };
}
