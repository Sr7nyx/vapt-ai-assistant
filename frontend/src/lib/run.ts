import { Job, JobEvent, Lead } from "./types";

/**
 * An analyze run, reconstructed from the job's event stream.
 *
 * The backend reports what it does as structured events (gemini_client.py,
 * analyze_vapt_data): the sweep's leads, the parts it reads, each finding with
 * the evidence lines it quotes, each code check, each reviewer verdict, and the
 * leads nothing accounted for. Everything the analyzer shows while a run is live
 * is derived here from those events, so the display is the run -- not an
 * animation playing alongside it.
 */

export type StageKey = "sweep" | "extract" | "verify" | "review" | "coverage";
export type StageState = "pending" | "active" | "done" | "skipped" | "failed" | "warn";

export const STAGES: { key: StageKey; label: string; by: "code" | "model"; note: string }[] = [
  { key: "sweep", label: "Sweep", by: "code", note: "Marks what is observably in the evidence" },
  { key: "extract", label: "Extract", by: "model", note: "Reads the evidence and drafts findings" },
  { key: "verify", label: "Verify", by: "code", note: "Checks each claim against its exchange" },
  { key: "review", label: "Challenge", by: "model", note: "A second model argues each finding" },
  { key: "coverage", label: "Coverage", by: "code", note: "Leads no finding accounts for" },
];

export type Chunk = { index: number; from: number; to: number; state: "pending" | "reading" | "done" | "failed"; found?: number };

export type LiveFinding = {
  index: number;
  title: string;
  severity: string;
  cwe: string;
  lines: number[];
  verify?: string;
  reviewing?: boolean;
  /** Whether the model replied when asked; unset when it was never asked. */
  answered?: boolean;
  verdict?: string;
};

export type RunState = {
  stages: Record<StageKey, StageState>;
  ms: Partial<Record<StageKey, number>>;
  active: StageKey | null;
  leads: Lead[];
  sweep: { lines: number; exchanges: number; files: string[] } | null;
  chunks: Chunk[];
  findings: LiveFinding[];
  uncovered: string[] | null;
  elapsed: number;
};

/** A reviewer's verdict is an opinion, not the outcome: while a run is live it
 *  is shown as what the reviewer argued, and replaced by the engine's decision
 *  when that arrives. */
export function arguedLabel(v: string): string {
  if (/false positive/i.test(v)) return "argued false";
  if (/confirm|valid/i.test(v)) return "argued real";
  return v ? "undecided" : "";
}

export function decidedLabel(status: string): string {
  if (status === "Confirmed") return "Confirmed";
  if (status === "False Positive") return "False positive";
  return status ? "Held" : "";
}

export function runState(job: Job | null): RunState {
  const s: RunState = {
    stages: { sweep: "pending", extract: "pending", verify: "pending", review: "pending", coverage: "pending" },
    ms: {},
    active: null,
    leads: [],
    sweep: null,
    chunks: [],
    findings: [],
    uncovered: null,
    elapsed: 0,
  };
  if (!job) return s;
  const byIndex = new Map<number, LiveFinding>();

  for (const e of (job.events || []) as JobEvent[]) {
    s.elapsed = Math.max(s.elapsed, Number(e.ms) || 0);
    switch (e.kind) {
      case "stage": {
        const k = e.stage as StageKey;
        if (s.stages[k]) {
          s.stages[k] = "active";
          s.active = k;
        }
        break;
      }
      case "stage_done": {
        const k = e.stage as StageKey;
        if (s.stages[k]) {
          s.stages[k] = "done";
          s.ms[k] = Number(e.took) || 0;
        }
        break;
      }
      case "sweep":
        s.leads = (e.leads as Lead[]) || [];
        s.sweep = { lines: Number(e.lines) || 0, exchanges: Number(e.exchanges) || 0, files: (e.files as string[]) || [] };
        break;
      case "chunks":
        s.chunks = ((e.chunks as { index: number; from: number; to: number }[]) || []).map((c) => ({ ...c, state: "pending" }));
        break;
      case "chunk_start": {
        const c = s.chunks[Number(e.index)];
        if (c) c.state = "reading";
        break;
      }
      case "chunk_done": {
        const c = s.chunks[Number(e.index)];
        if (c) {
          c.state = e.error ? "failed" : "done";
          c.found = Number(e.found) || 0;
        }
        break;
      }
      case "finding": {
        const f: LiveFinding = {
          index: Number(e.index),
          title: String(e.title || ""),
          severity: String(e.severity || ""),
          cwe: String(e.cwe || ""),
          lines: (e.lines as number[]) || [],
        };
        byIndex.set(f.index, f);
        break;
      }
      case "verify": {
        const f = byIndex.get(Number(e.index));
        if (f) f.verify = String(e.status || "");
        break;
      }
      case "review_start": {
        const f = byIndex.get(Number(e.index));
        if (f) f.reviewing = true;
        break;
      }
      case "review": {
        const f = byIndex.get(Number(e.index));
        if (f) {
          f.reviewing = false;
          f.verdict = arguedLabel(String(e.verdict || ""));
          f.answered = !!e.verdict;
        }
        break;
      }
      case "decided": {
        const f = byIndex.get(Number(e.index));
        if (f) f.verdict = decidedLabel(String(e.status || ""));
        break;
      }
      case "coverage":
        s.uncovered = (e.uncovered as string[]) || [];
        s.stages.coverage = "done";
        break;
    }
  }
  s.findings = Array.from(byIndex.values()).sort((a, b) => a.index - b.index);

  if (job.done) {
    s.active = null;
    for (const k of Object.keys(s.stages) as StageKey[]) {
      if (s.stages[k] === "active") s.stages[k] = job.error ? "failed" : "done";
      else if (s.stages[k] === "pending") s.stages[k] = job.error ? "pending" : "skipped";
    }
  } else if (s.active === "review" || s.active === "verify") {
    // Verify has no events of its own beyond its results; once review starts,
    // verify is behind us.
    if (s.active === "review" && s.stages.verify === "active") s.stages.verify = "done";
  }
  return s;
}

/** The finding's evidence lines, from a result object. */
export function evidenceLines(f: Record<string, unknown>): number[] {
  const v = f._evidence_lines;
  return Array.isArray(v) ? (v.filter((n) => typeof n === "number") as number[]) : [];
}

/** "L7", "L7, L12", "L7-9": compact line references. */
export function lineLabel(lines: number[]): string {
  if (!lines.length) return "";
  const sorted = [...lines].sort((a, b) => a - b);
  const runs: string[] = [];
  let start = sorted[0];
  let prev = sorted[0];
  for (const n of [...sorted.slice(1), Infinity]) {
    if (n === prev + 1) {
      prev = n;
      continue;
    }
    runs.push(start === prev ? `L${start}` : `L${start}\u2013${prev}`);
    start = prev = n;
  }
  return runs.slice(0, 3).join(", ") + (runs.length > 3 ? ` +${runs.length - 3}` : "");
}

/** A sensor lead as a draft finding the user can choose to keep. */
export function leadToFinding(lead: Lead, defaults: Record<string, string>): Record<string, unknown> {
  const sev = lead.severity === "Info" ? "Informational" : lead.severity || "Low";
  return {
    title: lead.title,
    severity: sev,
    cwe: lead.cwe,
    description: lead.detail,
    evidence: lead.excerpt,
    ...defaults,
    _evidence_lines: [lead.line],
    additional_remarks:
      "- Added from a sensor lead: observed in the evidence by a deterministic check, not drafted or reviewed by a model. Review before reporting.",
  };
}

// --- Import triage ------------------------------------------------------------------

export type TriageItem = {
  queued?: boolean;
  skipped?: string;
  verify?: string;
  reviewing?: boolean;
  /** Whether the model replied when asked; unset when it was never asked. */
  answered?: boolean;
  verdict?: string;
};

export type TriageState = {
  stages: { verify: StageState; review: StageState };
  ms: { verify?: number; review?: number };
  active: "verify" | "review" | null;
  queue: number[] | null;
  skippedCount: number;
  items: Record<number, TriageItem>;
  elapsed: number;
};

/** An import triage run, from its events (gemini_client.triage_findings).
 *  Indexes refer to the candidate list as it was sent. */
export function triageState(job: Job | null): TriageState {
  const s: TriageState = {
    stages: { verify: "pending", review: "pending" },
    ms: {},
    active: null,
    queue: null,
    skippedCount: 0,
    items: {},
    elapsed: 0,
  };
  if (!job) return s;
  const item = (i: number) => (s.items[i] = s.items[i] || {});
  for (const e of (job.events || []) as JobEvent[]) {
    s.elapsed = Math.max(s.elapsed, Number(e.ms) || 0);
    const i = Number(e.index);
    switch (e.kind) {
      case "stage":
        if (e.stage === "verify" || e.stage === "review") {
          s.stages[e.stage] = "active";
          s.active = e.stage;
        }
        break;
      case "stage_done":
        if (e.stage === "verify" || e.stage === "review") {
          s.stages[e.stage] = e.error ? "failed" : "done";
          s.ms[e.stage] = Number(e.took) || 0;
        }
        break;
      case "plan":
        s.queue = (e.queue as number[]) || [];
        s.queue.forEach((q) => (item(q).queued = true));
        for (const [k, why] of Object.entries((e.skipped as Record<string, string>) || {})) item(Number(k)).skipped = why;
        s.skippedCount = Object.keys((e.skipped as Record<string, string>) || {}).length;
        break;
      case "verify":
        item(i).verify = String(e.status || "");
        break;
      case "review_start":
        item(i).reviewing = true;
        break;
      case "review":
        item(i).reviewing = false;
        item(i).verdict = arguedLabel(String(e.verdict || ""));
        item(i).answered = !!e.verdict;
        break;
      case "decided":
        item(i).verdict = decidedLabel(String(e.status || ""));
        if (item(i).skipped === "settled in code") item(i).skipped = undefined;
        break;
    }
  }
  if (job.done) {
    s.active = null;
    if (s.stages.verify === "active") s.stages.verify = job.error ? "failed" : "done";
    if (s.stages.review === "active") s.stages.review = job.error ? "failed" : "done";
    if (s.stages.review === "pending" && s.queue && !job.error) s.stages.review = "skipped";
  }
  return s;
}
