export function sevClass(s?: string): string {
  // One scale, used everywhere severity appears: red, orange, marker yellow,
  // steel, grey. Green is the interface's "confirmed / ok" colour and never
  // stands for a severity.
  const map: Record<string, string> = {
    Critical: "text-danger",
    High: "text-high",
    Medium: "text-warn",
    Low: "text-info",
    Informational: "text-muted",
  };
  return `text-xs font-semibold ${map[s || ""] || "text-muted"}`;
}

/** The same scale as a fill, for marks and bars. */
export const SEVERITY_HEX: Record<string, string> = {
  Critical: "#f2565c",
  High: "#f38a4c",
  Medium: "#ebbd4a",
  Low: "#7eaad0",
  Informational: "#59615b",
};

/** The severity as a short label for a fixed-width column. */
export function sevShort(s?: string): string {
  return s === "Informational" ? "Info" : String(s || "");
}

export function sevRank(s?: string): number {
  const i = ["Critical", "High", "Medium", "Low", "Informational"].indexOf(s || "");
  return i === -1 ? 9 : i;
}

export function verdictOf(remarks?: unknown): string {
  const m = String(remarks || "").match(/verdict:\s*"([^"]+)"/i);
  return m ? m[1] : "";
}
