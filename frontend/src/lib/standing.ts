import { Finding } from "./types";

/** The finding's standing in one word: the engine's resolution, overridden by a
 *  deterministic contradiction, which is a fact rather than an opinion. */
export function standingOf(f: Finding): string {
  if (f._verification?.status === "REFUTED") return "Contradicted";
  return f._verdict?.resolved_status || f.status || "Need Review";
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
