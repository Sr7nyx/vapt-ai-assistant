"use client";
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { gsap, INSTRUMENT } from "@/lib/gsap";
import { motionReduced } from "@/lib/motion";
import { RunState, STAGES, StageKey } from "@/lib/run";
import { LaneInfo } from "@/lib/types";
import { sevClass } from "@/components/Severity";

/**
 * The run, as a chain of custody.
 *
 * The custody bar draws the case's stages left to right; this draws one
 * analysis's stages top to bottom in the same vocabulary -- diamond nodes on a
 * line, the evidence marker standing on the stage that has the evidence now.
 * Each stage says whether code or a model did it, what it produced, and how long
 * it took, because "the AI analysed it" is exactly the sentence this product
 * exists not to accept.
 */

const VERIFY_LABEL: Record<string, { text: string; tone: string }> = {
  CONFIRMED: { text: "confirmed", tone: "text-accent" },
  REFUTED: { text: "refuted", tone: "text-danger" },
};

function fmtMs(ms?: number) {
  if (ms === undefined) return "";
  return ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`;
}

export function verdictTone(v?: string) {
  if (!v) return "text-muted";
  if (/false positive/i.test(v)) return "text-danger";
  if (/confirm|valid/i.test(v)) return "text-accent";
  return "text-warn";
}

export default function Pipeline({
  run,
  lanes,
  log,
  done,
  failed,
  onExhibit,
}: {
  run: RunState;
  lanes: Record<string, LaneInfo> | null;
  log: string[];
  done: boolean;
  failed: boolean;
  onExhibit: (n: number) => void;
}) {
  const nodes = useRef<Partial<Record<StageKey, HTMLSpanElement | null>>>({});
  const wrap = useRef<HTMLOListElement>(null);
  const marker = useRef<HTMLSpanElement>(null);
  const placed = useRef(false);
  const [tick, setTick] = useState(0);

  // A live clock while the run is going; the server's own timings replace it.
  useEffect(() => {
    if (done) return;
    const t = window.setInterval(() => setTick((n) => n + 1), 250);
    return () => clearInterval(t);
  }, [done]);
  const started = useRef<number>(Date.now());
  useEffect(() => {
    if (!run.elapsed) started.current = Date.now();
  }, [run.elapsed]);

  // The marker stands on the active stage and is carried down to the next.
  useLayoutEffect(() => {
    const m = marker.current;
    const w = wrap.current;
    const node = run.active ? nodes.current[run.active] : null;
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
  }, [run.active]);

  const detail = (k: StageKey): string => {
    switch (k) {
      case "sweep":
        return run.sweep
          ? `${run.leads.length} lead${run.leads.length === 1 ? "" : "s"} \u00b7 ${run.sweep.exchanges} exchange${run.sweep.exchanges === 1 ? "" : "s"} \u00b7 ${run.sweep.lines} lines`
          : "";
      case "extract": {
        const parts = run.chunks.length;
        const read = run.chunks.filter((c) => c.state === "done" || c.state === "failed").length;
        const n = run.findings.length;
        if (run.stages.extract === "active")
          return parts > 1 ? `Reading part ${Math.min(parts, read + 1)} of ${parts}` : "Reading the evidence";
        return n || run.stages.extract === "done" ? `${n} finding${n === 1 ? "" : "s"}${parts > 1 ? ` from ${parts} parts` : ""}` : "";
      }
      case "verify": {
        const c = run.findings.filter((f) => f.verify === "CONFIRMED").length;
        const r = run.findings.filter((f) => f.verify === "REFUTED").length;
        const checked = run.findings.filter((f) => f.verify !== undefined);
        if (!checked.length) return "";
        const none = checked.filter((f) => f.verify !== "CONFIRMED" && f.verify !== "REFUTED").length;
        return `${c} confirmed \u00b7 ${r} refuted${none ? ` \u00b7 ${none} not checkable in code` : ""}`;
      }
      case "review": {
        const total = run.findings.length;
        const v = run.findings.filter((f) => f.verdict !== undefined).length;
        const busy = run.findings.filter((f) => f.reviewing).length;
        if (run.stages.review === "active") return `${v} of ${total} argued${busy ? ` \u00b7 ${busy} in progress` : ""}`;
        return v ? `${v} argued` : "";
      }
      case "coverage":
        return run.uncovered === null ? "" : run.uncovered.length ? `${run.uncovered.length} lead${run.uncovered.length === 1 ? "" : "s"} not reported` : "Every lead accounted for";
    }
  };

  const lane = (k: StageKey) => {
    const info = k === "extract" ? lanes?.MAIN : k === "review" ? lanes?.REVIEW : null;
    return info?.model ? info.model.split("/").pop() : null;
  };

  const elapsed = done ? run.elapsed : Math.max(run.elapsed, Date.now() - started.current);
  void tick;

  return (
    <div className="grid gap-5">
      <div className="flex items-baseline justify-between">
        <h2 className="text-[15px] font-semibold">Examination</h2>
        <span className={`text-[12px] tabular-nums ${failed ? "text-danger" : done ? "text-accent" : "text-muted"}`}>
          {failed ? "Failed" : done ? `Done in ${fmtMs(elapsed)}` : fmtMs(elapsed)}
        </span>
      </div>

      <ol ref={wrap} className="pipe" aria-label="Analysis stages">
        {STAGES.map((s) => {
          const st = run.stages[s.key];
          const ms = run.ms[s.key];
          const model = lane(s.key);
          return (
            <li key={s.key} className={`pipe-stage is-${st}`} aria-current={run.active === s.key ? "step" : undefined}>
              <span ref={(el) => { nodes.current[s.key] = el; }} className="pipe-node" aria-hidden="true" />
              <div className="min-w-0">
                <div className="flex items-baseline gap-2">
                  <span className="pipe-name">{s.label}</span>
                  <span className={`pipe-by by-${s.by}`}>{s.by === "code" ? "code" : model || "model"}</span>
                  <span className="ml-auto text-[11.5px] text-muted tabular-nums">{st === "done" ? fmtMs(ms) : st === "skipped" ? "skipped" : ""}</span>
                </div>
                <div className="pipe-detail">{detail(s.key) || s.note}</div>
              </div>
            </li>
          );
        })}
        <span ref={marker} className="evidence-marker pipe-marker" aria-hidden="true" style={{ visibility: "hidden" }} />
      </ol>

      {run.findings.length > 0 && (
        <div className="grid gap-1.5">
          <div className="text-[11px] font-semibold uppercase tracking-[0.08em] text-muted/70">Logged</div>
          <ul className="grid">
            {run.findings.map((f) => {
              const v = f.verify ? VERIFY_LABEL[f.verify] : null;
              return (
                <li key={f.index}>
                  <button type="button" className="pipe-exhibit" onClick={() => onExhibit(f.index + 1)}>
                    <span className="exhibit !h-[18px] !min-w-[28px] !text-[11px]">{String(f.index + 1).padStart(2, "0")}</span>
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
