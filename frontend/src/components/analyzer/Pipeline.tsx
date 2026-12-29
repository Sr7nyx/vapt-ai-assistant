"use client";
import React, { useEffect, useLayoutEffect, useRef, useState } from "react";
import { gsap, INSTRUMENT } from "@/lib/gsap";
import { motionReduced } from "@/lib/motion";
import { RunState, STAGES, StageState, TriageState } from "@/lib/run";
import { LaneInfo, ScanDelta } from "@/lib/types";
import { sevClass } from "@/components/Severity";

/**
 * A run, as a chain of custody.
 *
 * The custody bar draws the case's stages left to right; this draws one run's
 * stages top to bottom in the same vocabulary -- diamond nodes on a line, the
 * evidence marker standing on the stage that has the evidence now. Each stage
 * says whether code or a model did it, what it produced, and how long it took,
 * because "the AI analysed it" is exactly the sentence this product exists not
 * to accept.
 *
 * Shared by the Analyzer and Import; each builds its own rows (analyzeRows,
 * triageRows below).
 */

export type PipeRow = {
  key: string;
  label: string;
  /** Who did it. Omitted for rows that are checks rather than work. */
  by?: "code" | "model";
  model?: string | null;
  state: StageState;
  detail: string;
  took?: number;
  /** Anything else the row should carry (a list, an action). */
  extra?: React.ReactNode;
};

export type LoggedItem = {
  n: number;
  severity: string;
  title: string;
  verify?: string;
  reviewing?: boolean;
  verdict?: string;
};

const VERIFY_LABEL: Record<string, { text: string; tone: string }> = {
  CONFIRMED: { text: "confirmed", tone: "text-accent" },
  REFUTED: { text: "refuted", tone: "text-danger" },
  "NOT APPLICABLE": { text: "not applicable", tone: "text-warn" },
};

export function fmtMs(ms?: number) {
  if (ms === undefined) return "";
  return ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`;
}

export function verdictTone(v?: string) {
  if (!v) return "text-muted";
  if (/^argued|undecided/i.test(v)) return "text-muted";
  if (/false positive/i.test(v)) return "text-danger";
  if (/confirm|valid/i.test(v)) return "text-accent";
  return "text-warn";
}

const modelName = (info?: LaneInfo | null) => (info?.model ? info.model.split("/").pop() : null);
const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

export default function Pipeline({
  rows,
  active,
  elapsed,
  logged = [],
  log,
  done,
  failed,
  onExhibit,
  title = "Examination",
  clock = true,
  aside,
}: {
  rows: PipeRow[];
  active: string | null;
  elapsed: number;
  logged?: LoggedItem[];
  log: string[];
  done: boolean;
  failed: boolean;
  onExhibit?: (n: number) => void;
  title?: string;
  /** Show elapsed time. Off for panels that are a checklist rather than a run. */
  clock?: boolean;
  /** Shown at the right of the title instead of the clock. */
  aside?: React.ReactNode;
}) {
  const nodes = useRef<Record<string, HTMLSpanElement | null>>({});
  const wrap = useRef<HTMLOListElement>(null);
  const marker = useRef<HTMLSpanElement>(null);
  const placed = useRef(false);
  const started = useRef<number>(Date.now());
  const [, setTick] = useState(0);

  // A live clock while the run is going; the server's own timings replace it.
  useEffect(() => {
    if (done) return;
    started.current = Date.now() - elapsed;
    const t = window.setInterval(() => setTick((n) => n + 1), 250);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [done]);

  // The marker stands on the active stage and is carried down to the next.
  useLayoutEffect(() => {
    const m = marker.current;
    const w = wrap.current;
    const node = active ? nodes.current[active] : null;
    if (!m || !w) return;
    if (!node) {
      gsap.to(m, { autoAlpha: 0, duration: 0.2, overwrite: true });
      return;
    }
    const y = node.getBoundingClientRect().top - w.getBoundingClientRect().top + node.offsetHeight / 2 - 9;
    if (!placed.current || motionReduced()) {
      gsap.set(m, { y, autoAlpha: 1, overwrite: true });
      placed.current = true;
    } else {
      gsap.to(m, { y, autoAlpha: 1, duration: 0.42, ease: INSTRUMENT, overwrite: true });
    }
  }, [active]);

  const shown = done ? elapsed : Math.max(elapsed, Date.now() - started.current);

  return (
    <div className="grid gap-5">
      <div className="flex items-baseline justify-between">
        <h2 className="text-[15px] font-semibold">{title}</h2>
        {aside ??
          (clock && (
            <span className={`text-[12px] tabular-nums ${failed ? "text-danger" : done ? "text-accent" : "text-muted"}`}>
              {failed ? "Failed" : done ? (shown ? `Done in ${fmtMs(shown)}` : "Done") : fmtMs(shown)}
            </span>
          ))}
      </div>

      <ol ref={wrap} className="pipe" aria-label={`${title} stages`}>
        {rows.map((r) => (
          <li key={r.key} className={`pipe-stage is-${r.state}`} aria-current={active === r.key ? "step" : undefined}>
            <span ref={(el) => { nodes.current[r.key] = el; }} className="pipe-node" aria-hidden="true" />
            <div className="min-w-0">
              <div className="flex items-baseline gap-2">
                <span className="pipe-name">{r.label}</span>
                {r.by && <span className={`pipe-by by-${r.by}`}>{r.by === "code" ? "code" : r.model || "model"}</span>}
                <span className="ml-auto text-[11.5px] text-muted tabular-nums">
                  {r.took !== undefined && r.state === "done" ? fmtMs(r.took) : r.state === "skipped" ? "skipped" : ""}
                </span>
              </div>
              <div className="pipe-detail">{r.detail}</div>
              {r.extra}
            </div>
          </li>
        ))}
        <span ref={marker} className="evidence-marker pipe-marker" aria-hidden="true" style={{ visibility: "hidden" }} />
      </ol>

      {logged.length > 0 && (
        <div className="grid gap-1.5">
          <div className="text-[11px] font-semibold uppercase tracking-[0.08em] text-muted/70">Logged</div>
          <ul className="grid">
            {logged.map((f) => {
              const v = f.verify ? VERIFY_LABEL[f.verify] : null;
              return (
                <li key={f.n}>
                  <button type="button" className="pipe-exhibit" onClick={() => onExhibit?.(f.n)}>
                    <span className="exhibit !h-[18px] !min-w-[28px] !text-[11px]">{String(f.n).padStart(2, "0")}</span>
                    <span className="min-w-0 flex-1 truncate text-left">
                      <span className={`${sevClass(f.severity)} text-[10.5px] uppercase tracking-[0.04em] mr-1.5`}>{f.severity}</span>
                      {f.title}
                    </span>
                    {v && <span className={`text-[11px] ${v.tone}`}>{v.text}</span>}
                    {f.reviewing && <span className="text-[11px] text-suspect">arguing…</span>}
                    {f.verdict && <span className={`text-[11px] ${verdictTone(f.verdict)}`}>{f.verdict}</span>}
                  </button>
                </li>
              );
            })}
          </ul>
        </div>
      )}

      {log.length > 0 && (
        <details className="pipe-log" open={!done}>
          <summary>Run log</summary>
          <pre className="pane-scroll">{log.slice(-60).join("\n")}</pre>
        </details>
      )}
    </div>
  );
}

// --- Rows for the analyzer -------------------------------------------------------

/** How many the model answered, and how many it was asked about in vain. What code
 *  settled was never asked, and a request that failed is not an argument. */
function askedOf(items: { answered?: boolean }[]) {
  return { answered: items.filter((x) => x.answered === true).length, silent: items.filter((x) => x.answered === false).length };
}

function arguedText({ answered, silent }: { answered: number; silent: number }, noun: string): string {
  if (!answered && silent) return `The model did not answer for ${plural(silent, noun)}, so nothing was argued`;
  return [answered && `${plural(answered, noun)} argued`, silent && `${silent} got no answer`].filter(Boolean).join(" \u00b7 ");
}

export function analyzeRows(run: RunState, lanes: Record<string, LaneInfo> | null): PipeRow[] {
  const detail = (k: string): string => {
    switch (k) {
      case "sweep":
        return run.sweep
          ? `${plural(run.leads.length, "lead")} \u00b7 ${plural(run.sweep.exchanges, "exchange")} \u00b7 ${run.sweep.lines} lines`
          : "";
      case "extract": {
        const parts = run.chunks.length;
        const read = run.chunks.filter((c) => c.state === "done" || c.state === "failed").length;
        const n = run.findings.length;
        if (run.stages.extract === "active")
          return parts > 1 ? `Reading part ${Math.min(parts, read + 1)} of ${parts}` : "Reading the evidence";
        return n || run.stages.extract === "done" ? `${plural(n, "finding")}${parts > 1 ? ` from ${parts} parts` : ""}` : "";
      }
      case "verify": {
        const checked = run.findings.filter((f) => f.verify !== undefined);
        if (!checked.length) return "";
        const c = checked.filter((f) => f.verify === "CONFIRMED").length;
        const r = checked.filter((f) => f.verify === "REFUTED").length;
        const none = checked.length - c - r;
        return `${c} confirmed \u00b7 ${r} refuted${none ? ` \u00b7 ${none} not checkable in code` : ""}`;
      }
      case "review": {
        const total = run.findings.length;
        const asked = askedOf(run.findings);
        const busy = run.findings.filter((f) => f.reviewing).length;
        if (run.stages.review === "active") return `${asked.answered + asked.silent} of ${total} argued${busy ? ` \u00b7 ${busy} in progress` : ""}`;
        return arguedText(asked, "finding");
      }
      case "coverage":
        return run.uncovered === null
          ? ""
          : run.uncovered.length
          ? `${plural(run.uncovered.length, "lead")} not reported`
          : "Every lead accounted for";
    }
    return "";
  };
  return STAGES.map((s) => ({
    key: s.key,
    label: s.label,
    by: s.by,
    model: s.key === "extract" ? modelName(lanes?.MAIN) : s.key === "review" ? modelName(lanes?.REVIEW) : null,
    state: run.stages[s.key],
    detail: detail(s.key) || s.note,
    took: run.ms[s.key],
  }));
}

export function analyzeLogged(run: RunState): LoggedItem[] {
  return run.findings.map((f) => ({ n: f.index + 1, severity: f.severity, title: f.title, verify: f.verify, reviewing: f.reviewing, verdict: f.verdict }));
}

// --- Rows for import ---------------------------------------------------------------

export function triageRows(opts: {
  parsed: { total: number; files: number; actionable: number; noise: number } | null;
  delta: ScanDelta | null;
  hasProject: boolean;
  tri: TriageState;
  started: boolean;
  done: boolean;
  lanes: Record<string, LaneInfo> | null;
}): PipeRow[] {
  const { parsed, delta, hasProject, tri, started, done, lanes } = opts;
  const verified = Object.values(tri.items).filter((x) => x.verify !== undefined);
  const c = verified.filter((x) => x.verify === "CONFIRMED").length;
  const r = verified.filter((x) => x.verify === "REFUTED").length;
  const asked = askedOf(Object.values(tri.items));
  const busy = Object.values(tri.items).filter((x) => x.reviewing).length;
  return [
    {
      key: "parse",
      label: "Parse",
      by: "code",
      state: parsed ? "done" : "pending",
      detail: parsed
        ? `${plural(parsed.total, "candidate")} from ${plural(parsed.files, "file")} \u00b7 ${parsed.noise} informational`
        : "Reads Burp, ZAP, Nessus, Nmap and CSV offline",
    },
    {
      key: "compare",
      label: "Compare",
      by: "code",
      state: !parsed ? "pending" : delta ? "done" : "skipped",
      detail: delta
        ? `${delta.new} new \u00b7 ${delta.regressed} regressed \u00b7 ${delta.unchanged} unchanged`
        : parsed && !hasProject
        ? "No project picked, so nothing to compare against"
        : "Against findings already in the project",
    },
    {
      key: "verify",
      label: "Verify",
      by: "code",
      state: tri.stages.verify,
      took: tri.ms.verify,
      detail: verified.length
        ? `${c} confirmed \u00b7 ${r} refuted \u00b7 ${verified.length - c - r} not checkable in code`
        : "Checks each claim against its own evidence",
    },
    {
      key: "review",
      label: "Challenge",
      by: "model",
      model: modelName(lanes?.REVIEW),
      state: tri.stages.review,
      took: tri.ms.review,
      detail: tri.queue
        ? tri.stages.review === "active"
          ? `${asked.answered + asked.silent} of ${tri.queue.length} argued${busy ? ` \u00b7 ${busy} in progress` : ""}`
          : !tri.queue.length
          ? "Not needed: nothing was left for a model to argue"
          : [arguedText(asked, "candidate"), tri.skippedCount && `${tri.skippedCount} set aside`].filter(Boolean).join(" \u00b7 ")
        : "A second model argues each actionable candidate",
    },
    {
      key: "resolve",
      label: "Resolve",
      by: "code",
      state: done && started ? "done" : "pending",
      detail: done && started ? "Signals combined into a standing by a fixed rule" : "Checks and arguments combined by a fixed rule",
    },
  ];
}
