/**
 * The chain of custody.
 *
 * A finding moves through the same stages every engagement: evidence comes in,
 * it is examined, a second look reviews it, and a report issues. The top bar is
 * drawn as that line, and this file is its single source of order -- the
 * navigation, the Alt+number shortcuts and the direction of the page transition
 * all read from it, so they can never disagree.
 *
 * Projects and Settings are off the line: they are about the lab, not the case.
 */
export type Stage = "Case" | "Intake" | "Examine" | "Review" | "Issue";

export type Station = {
  href: string;
  label: string;
  stage: Stage;
  /** Alt+key. Kept identical to the order the shortcuts have always used. */
  key: number;
};

export const STATIONS: Station[] = [
  { href: "/", label: "Overview", stage: "Case", key: 1 },
  { href: "/analyzer", label: "Analyzer", stage: "Intake", key: 3 },
  { href: "/import", label: "Import", stage: "Intake", key: 4 },
  { href: "/access", label: "Access", stage: "Examine", key: 9 },
  { href: "/findings", label: "Findings", stage: "Examine", key: 5 },
  { href: "/retest", label: "Retest", stage: "Review", key: 6 },
  { href: "/reports", label: "Reports", stage: "Issue", key: 7 },
];

export const OFF_LINE: Station[] = [
  { href: "/projects", label: "Projects", stage: "Case", key: 2 },
  { href: "/settings", label: "Settings", stage: "Case", key: 8 },
];

export const BY_KEY: Station[] = [...STATIONS, ...OFF_LINE].sort((a, b) => a.key - b.key);

/** Position on the line, or -1 for a page that is not on it. */
export function stationIndex(path: string): number {
  if (path === "/") return 0;
  return STATIONS.findIndex((s) => s.href !== "/" && path.startsWith(s.href));
}

/** Which way a move between two pages runs along the line. */
export function direction(from: string, to: string): "fwd" | "back" | "aside" {
  const a = stationIndex(from);
  const b = stationIndex(to);
  if (a < 0 || b < 0 || a === b) return "aside";
  return b > a ? "fwd" : "back";
}
