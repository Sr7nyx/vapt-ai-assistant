"use client";
import { ReactNode, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useSession } from "next-auth/react";
import { api } from "@/lib/api";
import { invalidate } from "@/lib/cache";
import { useJob } from "@/hooks/useJob";
import { useProject } from "@/lib/ProjectContext";
import { getApiKey, getActiveJob, setActiveJob, buildLaneConfig } from "@/lib/prefs";
import { LaneInfo, Lead, ReviewSummary, Sweep, VerdictResolution, Verification } from "@/lib/types";
import { digestCandidates } from "@/lib/scanDigest";
import { splitAll, groupAll } from "@/lib/instances";
import { commitInChunks, commitMessage } from "@/lib/commit";
import { evidenceLines, leadToFinding, lineLabel, runState } from "@/lib/run";
import { AssetCell, InstanceList } from "@/components/Instances";
import { useToast } from "@/components/Toast";
import { Spinner } from "@/components/Loading";
import Notice from "@/components/Notice";
import { DemoQuotaBanner, DemoLimitModal, isDemoLimit } from "@/components/DemoQuota";
import { useSelection } from "@/hooks/useSelection";
import { MasterCheckbox, RowCheckbox, SelectionBar } from "@/components/SelectionBar";
import FindingEditor from "@/components/FindingEditor";
import { sevClass } from "@/components/Severity";
import ReviewPanel, { VerdictBadge, VerdictChip, ReviewFlag, VerifiedChip, BasisChip } from "@/components/ReviewPanel";
import EvidenceBench, { Exhibit, Mark } from "@/components/analyzer/EvidenceBench";
import Pipeline, { analyzeLogged, analyzeRows } from "@/components/analyzer/Pipeline";

/**
 * The analyzer: an evidence bench.
 *
 * Left, the specimen -- the evidence, line-numbered, with what the sweep found
 * marked on it as you paste. Right, the examination -- what to look for, then,
 * once started, the run itself as a chain of stages. Below, the exhibits it
 * logged, each pointing back at the lines it quotes, and the leads nothing
 * accounted for.
 */

const LENSES: { name: string; short: string; note: string }[] = [
  { name: "OWASP Top 10 Analysis", short: "OWASP Top 10", note: "Broad web review against the 2025 categories" },
  { name: "API Security Analysis", short: "API security", note: "Object and function level authorisation, mass assignment, rate limits" },
  { name: "Access Control Analysis", short: "Access control", note: "IDOR, privilege boundaries, horizontal and vertical escalation" },
  { name: "Security Headers Analysis", short: "Security headers", note: "CSP, framing, HSTS, cookies, CORS" },
  { name: "Sensitive Information Disclosure Analysis", short: "Disclosure", note: "Secrets, versions, traces, internal addresses" },
  { name: "False Positive Check", short: "False positive check", note: "Argue a scanner result against its own evidence" },
  { name: "Vulnerability Report Generation", short: "Report writing", note: "Turn confirmed evidence into a client-ready finding" },
  { name: "Remediation Advice", short: "Remediation", note: "Fixes a developer can apply, with verification steps" },
];
const CATEGORIES = ["Web Application/API Vulnerability", "Network Security", "Mobile Application Vulnerability", "Source Code Review"];
const ENVIRONMENTS = ["STG", "PROD", "DEV", "UAT", "LOCAL", "Unknown"];
const STATUSES = ["Need Review", "Draft", "Confirmed", "False Positive", "Accepted Risk", "Fixed", "Retest Passed", "Retest Failed"];
const TEXT_EXT = ["txt", "log", "json", "har", "csv", "xml", "yaml", "yml", "md"];
const REPORT_EXT = ["html", "htm"];
const PER_FILE_CAP = 15000;

type F = Record<string, unknown>;
type Attachment = { name: string; content: string; skipped: boolean; note?: string };

const sentKey = (id: string) => `vapt_job_input:${id}`;

function toneOf(f: F): Exhibit["tone"] {
  const v = (f._verification as Verification | undefined)?.status;
  const r = (f._verdict as VerdictResolution | undefined)?.resolved_status;
  if (v === "REFUTED" || v === "NOT APPLICABLE" || r === "False Positive") return "bad";
  if (r === "Confirmed" || v === "CONFIRMED") return "ok";
  return "bone";
}

export default function AnalyzerPage() {
  const { data: session } = useSession();
  const token = session?.id_token;
  const { projectId } = useProject();
  const { notify } = useToast();

  const [lens, setLens] = useState(LENSES[0].name);
  const [category, setCategory] = useState(CATEGORIES[0]);
  const [environment, setEnvironment] = useState(ENVIRONMENTS[0]);
  const [status, setStatus] = useState(STATUSES[0]);
  const [input, setInput] = useState("");
  const [attachments, setAttachments] = useState<Attachment[]>([]);
  const [attaching, setAttaching] = useState(false);
  const [jobId, setJobId] = useState<string | null>(null);
  const [sent, setSent] = useState("");
  const [mode, setMode] = useState<"edit" | "examine">("edit");
  const [results, setResults] = useState<F[]>([]);
  const [open, setOpen] = useState<number | null>(null);
  const [editingIdx, setEditingIdx] = useState<number | null>(null);
  const [mergeHosts, setMergeHosts] = useState(true);
  const [commitProgress, setCommitProgress] = useState("");
  const [committing, setCommitting] = useState(false);
  const [limitMsg, setLimitMsg] = useState<string | null>(null);
  const [quotaTick, setQuotaTick] = useState(0);
  const [guard, setGuard] = useState<{ ok: boolean; reason: string } | null>(null);
  const [preSweep, setPreSweep] = useState<Sweep | null>(null);
  const [lanes, setLanes] = useState<Record<string, LaneInfo> | null>(null);
  const [focus, setFocus] = useState<{ line: number; nonce: number } | null>(null);
  const [promoted, setPromoted] = useState<Set<string>>(new Set());
  const handled = useRef<string | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);

  // Polled faster than elsewhere: the bench draws the run from its events.
  const job = useJob(token, jobId, 700);
  const running = !!job && !job.done;
  const failed = !!job?.done && !!job.error;
  const run = useMemo(() => runState(job), [job]);

  useEffect(() => {
    if (!token) return;
    api.llmLanes(token, { lane_config: buildLaneConfig() }).then((r) => setLanes(r.lanes)).catch(() => {});
  }, [token]);

  // Reconnect to a still-running or just-finished analysis after navigating back.
  useEffect(() => {
    const id = getActiveJob("analyze");
    if (!id) return;
    setJobId(id);
    try {
      const raw = sessionStorage.getItem(sentKey(id));
      if (raw) {
        setSent(raw);
        setMode("examine");
      }
    } catch {}
  }, []);

  const applyDefaults = useCallback(
    (f: F): F => ({
      ...f,
      category: (f.category as string) || category,
      environment: (f.environment as string) || environment,
      status: (f.status as string) || status,
    }),
    [category, environment, status]
  );

  useEffect(() => {
    if (!job?.done || !jobId || handled.current === jobId) return;
    handled.current = jobId;
    if (job.status === "done") {
      const r = (Array.isArray(job.result) ? (job.result as F[]) : []).map(applyDefaults);
      setResults(r);
      setOpen(null);
      notify(`Analysis complete \u2014 ${r.length} finding${r.length === 1 ? "" : "s"}`, "success");
    } else {
      notify(`Analysis failed: ${job.error || "unknown error"}`, "error");
    }
    setQuotaTick((n) => n + 1);
    setActiveJob("analyze", "");
  }, [job, jobId, notify, applyDefaults]);

  // --- Evidence -----------------------------------------------------------------
  const addFiles = async (list: FileList | null) => {
    if (!list) return;
    const next: Attachment[] = [];
    setAttaching(true);
    for (const file of Array.from(list)) {
      const ext = (file.name.split(".").pop() || "").toLowerCase();
      if (TEXT_EXT.includes(ext)) {
        const text = await file.text();
        next.push({ name: file.name, content: text.slice(0, PER_FILE_CAP), skipped: false, note: text.length > PER_FILE_CAP ? "first 15,000 chars" : undefined });
      } else if (REPORT_EXT.includes(ext)) {
        // Same offline parser as the Import page: no model call, no demo run.
        try {
          const res = await api.scanParse(token, [file]);
          const fmt: string = res?.per_file?.[0]?.format || "Unknown";
          const cands = Array.isArray(res?.candidates) ? res.candidates : [];
          if (cands.length === 0) {
            next.push({ name: file.name, content: "", skipped: true, note: "not a recognised scanner report" });
          } else {
            const alerts = new Set(cands.map((c: { title?: string }) => c.title)).size;
            next.push({ name: file.name, content: digestCandidates(fmt, cands, PER_FILE_CAP), skipped: false, note: `${fmt}, ${alerts} alert(s)` });
          }
        } catch (e) {
          next.push({ name: file.name, content: "", skipped: true, note: `could not parse: ${(e as Error).message.slice(0, 80)}` });
        }
      } else {
        next.push({ name: file.name, content: "", skipped: true, note: "not text" });
      }
    }
    setAttaching(false);
    setAttachments((prev) => [...prev, ...next]);
  };

  const combined = useMemo(
    () => [input, ...attachments.filter((a) => !a.skipped).map((a) => `\n\n--- ${a.name} ---\n${a.content}`)].join("").trim(),
    [input, attachments]
  );
  // Lines trimmed off the top of the typed text, so a lead on combined line L is
  // on line L + offset of the editor.
  const offset = useMemo(() => (input.match(/^\s*/)?.[0].match(/\n/g) || []).length, [input]);
  const typedLines = useMemo(() => (input.match(/\n/g)?.length ?? 0) + 1, [input]);

  // The free pre-check: whether this will be accepted, and the sensor sweep, as
  // you paste. Debounced; pure pattern matching server-side, no quota.
  useEffect(() => {
    if (!token || combined.length === 0) {
      setGuard(null);
      setPreSweep(null);
      return;
    }
    let alive = true;
    const timer = setTimeout(() => {
      api
        .precheck(token, combined)
        .then((r) => {
          if (!alive) return;
          setGuard({ ok: r.ok, reason: r.reason });
          setPreSweep(r.sweep || null);
        })
        .catch(() => alive && setGuard(null));
    }, 600);
    return () => {
      alive = false;
      clearTimeout(timer);
    };
  }, [token, combined]);

  // Where each attachment sits in the combined text, for per-file lead counts.
  const bagRanges = useMemo(() => {
    const out: Record<string, [number, number]> = {};
    const lines = combined.split("\n");
    let current: string | null = null;
    lines.forEach((l, i) => {
      const m = l.match(/^--- (.+?) ---$/);
      if (m) {
        current = m[1];
        out[current] = [i + 1, lines.length];
        return;
      }
      if (current && out[current]) out[current][1] = i + 1;
    });
    return out;
  }, [combined]);

  const run_ = async () => {
    const raw = combined;
    if (!raw) {
      notify("Add some evidence or a text file first.", "error");
      return;
    }
    setResults([]);
    setPromoted(new Set());
    try {
      const { job_id } = await api.analyze(token, { analysis_type: lens, raw_input: raw, api_key: getApiKey() || undefined, lane_config: buildLaneConfig() });
      handled.current = null;
      try {
        sessionStorage.setItem(sentKey(job_id), raw);
      } catch {}
      setActiveJob("analyze", job_id);
      setSent(raw);
      setMode("examine");
      setJobId(job_id);
      // On a phone the button is below the evidence; bring the bench back into
      // view so the sweep is seen rather than played off-screen.
      const bench = document.getElementById("bench");
      if (bench && bench.getBoundingClientRect().top < 0) bench.scrollIntoView({ behavior: "smooth", block: "start" });
    } catch (e) {
      const err = e as { status?: number; detail?: { error?: string } };
      if (isDemoLimit(e)) setLimitMsg((e as Error).message);
      else if (err.status === 422 && err.detail?.error === "not_security_evidence") setGuard({ ok: false, reason: (e as Error).message });
      else notify((e as Error).message, "error");
    }
  };

  const reset = () => {
    setJobId(null);
    setResults([]);
    setMode("edit");
    setSent("");
    setPromoted(new Set());
  };

  // --- Marks and exhibits on the bench -----------------------------------------
  const leads: Lead[] = useMemo(() => {
    if (mode === "examine") return job?.meta?.leads || run.leads;
    return preSweep?.leads || [];
  }, [mode, job?.meta?.leads, run.leads, preSweep]);

  const marks: Mark[] = useMemo(() => {
    if (mode === "examine") return leads.map((lead) => ({ line: lead.line, lead }));
    return leads.filter((l) => l.line <= typedLines - offset).map((lead) => ({ line: lead.line + offset, lead }));
  }, [mode, leads, typedLines, offset]);

  const exhibits: Exhibit[] = useMemo(() => {
    if (mode !== "examine") return [];
    if (results.length) {
      return results
        .map((f, i) => ({ n: i + 1, line: evidenceLines(f)[0] || 0, title: String(f.title || ""), tone: toneOf(f) }))
        .filter((x) => x.line > 0);
    }
    return run.findings
      .filter((f) => f.lines.length)
      .map((f) => ({
        n: f.index + 1,
        line: f.lines[0],
        title: f.title,
        tone: f.reviewing ? "busy" : f.verify === "REFUTED" || f.verify === "NOT APPLICABLE" || /false positive/i.test(f.verdict || "") ? "bad" : f.verify === "CONFIRMED" ? "ok" : "bone",
      }));
  }, [mode, results, run.findings]);

  const goLine = (line: number) => {
    if (!line) return;
    setFocus({ line, nonce: Date.now() });
  };
  const goExhibit = (n: number) => {
    if (results.length) {
      setOpen(n - 1);
      document.getElementById(`ex-${n}`)?.scrollIntoView({ behavior: "smooth", block: "center" });
    } else {
      const f = run.findings.find((x) => x.index === n - 1);
      if (f?.lines[0]) goLine(f.lines[0]);
    }
  };
  const showLine = (line: number) => {
    if (sent) setMode("examine");
    goLine(line);
    document.getElementById("bench")?.scrollIntoView({ behavior: "smooth", block: "start" });
  };

  // --- Results ------------------------------------------------------------------
  const sel = useSelection(results.map((f, i) => ({ f, i })), (r) => r.i);

  const commit = async (subset?: F[]) => {
    if (!projectId) {
      notify("Select a project first.", "error");
      return;
    }
    const batch = (subset && subset.length ? subset : results).map(applyDefaults);
    setCommitting(true);
    try {
      const r = await commitInChunks(token, projectId, batch, {
        merge: mergeHosts,
        onProgress: (done, total) => setCommitProgress(total > 25 ? `${done}/${total}` : ""),
      });
      invalidate("overview");
      invalidate("findings:");
      invalidate("retest:");
      notify(commitMessage(r), "success");
      sel.clear();
    } catch (e) {
      notify((e as Error).message, "error");
    } finally {
      setCommitting(false);
      setCommitProgress("");
    }
  };

  const uncovered = (job?.meta?.uncovered || []).filter((l) => !promoted.has(l.id));
  const promote = (l: Lead) => {
    setResults((prev) => [...prev, applyDefaults(leadToFinding(l, {}))]);
    setPromoted((p) => new Set(p).add(l.id));
    notify(`Added \u201c${l.title}\u201d as a draft finding`, "success");
  };

  const stats = mode === "examine" ? job?.meta?.sweep || run.sweep : preSweep;
  const leadCount = leads.length;
  const lensInfo = LENSES.find((l) => l.name === lens) || LENSES[0];
  const skipped = attachments.filter((a) => a.skipped).length;
  const examined = !!sent;

  return (
    <div
      className="grid gap-8"
      onKeyDown={(e) => {
        if (e.key === "Enter" && (e.ctrlKey || e.metaKey) && !running && mode === "edit" && combined) {
          e.preventDefault();
          run_();
        }
      }}
    >
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div className="grid gap-1.5">
          <h1 className="text-[22px] font-semibold tracking-[-0.015em]">Analyzer</h1>
          <p className="text-[14px] text-muted max-w-[78ch]">
            Paste the evidence. Code marks what is observably in it; a model drafts findings from it; code checks each claim
            against its exchange; a second model argues every finding before you see it.
          </p>
        </div>
        {examined && !running && (
          <button className="btn-sm" onClick={reset}>New analysis</button>
        )}
      </header>

      <div className="grid xl:grid-cols-[minmax(0,1fr)_360px] gap-8 items-start">
        {/* The specimen. */}
        <section id="bench" className="min-w-0 grid gap-3" aria-label="Evidence">
          <EvidenceBench
            mode={mode}
            value={input}
            onChange={setInput}
            text={sent}
            marks={marks}
            exhibits={exhibits}
            chunks={run.chunks}
            reading={running && run.stages.extract === "active"}
            sweepKey={mode === "examine" && run.sweep && jobId ? jobId : null}
            focus={focus}
            onExhibit={goExhibit}
            placeholder={"Paste HTTP requests and responses, scanner output, logs or source code.\n\nCtrl+Enter runs the analysis."}
            toolbar={
              <>
                <div className="flex items-center gap-1" role="tablist" aria-label="Evidence view">
                  <button role="tab" aria-selected={mode === "edit"} className={`bench-tab ${mode === "edit" ? "is-on" : ""}`} onClick={() => setMode("edit")} disabled={running}>
                    Edit
                  </button>
                  <button role="tab" aria-selected={mode === "examine"} className={`bench-tab ${mode === "examine" ? "is-on" : ""}`} onClick={() => setMode("examine")} disabled={!examined}>
                    Examined
                  </button>
                </div>
                <div className="ml-auto flex items-center gap-3 text-[12px] text-muted tabular-nums min-w-0">
                  {stats && (
                    <span className="truncate">
                      {stats.lines.toLocaleString()} lines · {stats.exchanges} exchange{stats.exchanges === 1 ? "" : "s"}
                      {stats.files?.length ? ` · ${stats.files.length} file${stats.files.length === 1 ? "" : "s"}` : ""}
                    </span>
                  )}
                  {leadCount > 0 && (
                    <span className="flex items-center gap-1.5 text-accent shrink-0">
                      <span className="lead-dot" aria-hidden="true" />
                      {leadCount} lead{leadCount === 1 ? "" : "s"}
                    </span>
                  )}
                  {mode === "edit" && input && !running && (
                    <button className="hover:text-text shrink-0" onClick={() => setInput("")}>Clear</button>
                  )}
                </div>
              </>
            }
            footer={
              <div className="flex flex-wrap items-center gap-2">
                {attachments.map((a, i) => {
                  const r = bagRanges[a.name];
                  const n = r && preSweep ? preSweep.leads.filter((l) => l.line >= r[0] && l.line <= r[1]).length : 0;
                  return (
                    <span key={i} className={`bag ${a.skipped ? "is-skipped" : ""}`} title={a.note}>
                      <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden="true">
                        <path d="M6 3h9l4 4v14H6zM14 3v5h5" />
                      </svg>
                      <span className="truncate max-w-[16rem]">{a.name}</span>
                      {a.note && <span className="text-muted">{a.note}</span>}
                      {n > 0 && <span className="text-accent">{n} lead{n === 1 ? "" : "s"}</span>}
                      <button
                        className="text-muted hover:text-danger"
                        onClick={() => setAttachments((prev) => prev.filter((_, idx) => idx !== i))}
                        aria-label={`Remove ${a.name}`}
                        disabled={running}
                      >
                        &#215;
                      </button>
                    </span>
                  );
                })}
                <button className="bag bag-add" onClick={() => fileInput.current?.click()} disabled={running || attaching}>
                  {attaching ? <Spinner /> : <span aria-hidden="true">+</span>}
                  {attaching ? "Reading file…" : "Attach files"}
                </button>
                <input
                  ref={fileInput}
                  type="file"
                  multiple
                  accept=".txt,.log,.json,.har,.csv,.xml,.yaml,.yml,.md,.html,.htm"
                  className="hidden"
                  onChange={(e) => {
                    addFiles(e.target.files);
                    e.target.value = "";
                  }}
                />
                <span className="text-[12px] text-muted ml-auto hidden md:inline">
                  Text, logs, HAR, JSON, XML, CSV; ZAP HTML reports are condensed to one entry per alert.
                </span>
              </div>
            }
          />
          {skipped > 0 && (
            <p className="text-[12px] text-warn">
              {skipped} file{skipped === 1 ? "" : "s"} attached but not sent: the pipeline reads text and recognised scanner reports only.
            </p>
          )}
          {guard && !guard.ok && <Notice tone="warn">{guard.reason}</Notice>}
          {failed && <Notice tone="danger">{job?.error}</Notice>}
        </section>

        {/* The examination. */}
        <aside className="analyzer-side grid gap-6 min-w-0">
          {!jobId || (!running && !examined) ? (
            <>
              <div className="grid gap-2">
                <h2 className="text-[15px] font-semibold">Look for</h2>
                <div className="lens-grid" role="radiogroup" aria-label="Analysis">
                  {LENSES.map((l) => (
                    <button
                      key={l.name}
                      role="radio"
                      aria-checked={lens === l.name}
                      className={`lens ${lens === l.name ? "is-on" : ""}`}
                      onClick={() => setLens(l.name)}
                      title={l.note}
                    >
                      <span className="lens-dot" aria-hidden="true" />
                      <span className="truncate">{l.short}</span>
                    </button>
                  ))}
                </div>
                <p className="text-[12px] text-muted leading-snug">{lensInfo.note}</p>
              </div>

              <div className="grid gap-2">
                <h2 className="text-[15px] font-semibold">Log findings as</h2>
                <div className="grid grid-cols-2 gap-2">
                  <Select label="Environment" value={environment} onChange={setEnvironment} options={ENVIRONMENTS} />
                  <Select label="Status" value={status} onChange={setStatus} options={STATUSES} />
                  <div className="col-span-2">
                    <Select label="Category" value={category} onChange={setCategory} options={CATEGORIES} />
                  </div>
                </div>
              </div>

              <div className="grid gap-2">
                <button className="btn h-11 text-[15px]" onClick={run_} disabled={!combined || (guard ? !guard.ok : false)}>
                  Examine evidence
                </button>
                <p className="text-[12px] text-muted">
                  {lensInfo.short} · logged as {environment}, {status}
                  {lanes?.MAIN?.model ? ` · ${lanes.MAIN.model.split("/").pop()}` : ""}
                  <span className="hidden sm:inline"> · Ctrl+Enter</span>
                </p>
                <DemoQuotaBanner refreshKey={quotaTick} />
              </div>

              {preSweep && preSweep.leads.length > 0 && (
                <div className="grid gap-2">
                  <h2 className="text-[15px] font-semibold flex items-baseline gap-2">
                    Pre-scan <span className="text-[12px] font-normal text-muted">code only, free</span>
                  </h2>
                  <ul className="grid max-h-56 overflow-y-auto pane-scroll -mx-1">
                    {preSweep.leads.slice(0, 40).map((l) => (
                      <li key={l.id}>
                        <button
                          className="lead-row"
                          // Leads inside an attachment are not in the editor; they are
                          // shown on the examined view once the run starts.
                          onClick={() => l.line <= typedLines - offset && goLine(l.line + offset)}
                          title={l.detail}
                        >
                          <span className="lead-dot" aria-hidden="true" />
                          <span className="truncate flex-1 text-left">{l.label}</span>
                          <span className="text-muted tabular-nums">{l.line <= typedLines - offset ? `L${l.line + offset}` : "file"}</span>
                        </button>
                      </li>
                    ))}
                  </ul>
                </div>
              )}

            </>
          ) : (
            <>
              <Pipeline
                rows={analyzeRows(run, lanes)}
                active={run.active}
                elapsed={run.elapsed}
                logged={analyzeLogged(run)}
                log={job?.log || []}
                done={!running}
                failed={failed}
                onExhibit={goExhibit}
              />
              <p className="text-[12px] text-muted">
                {lensInfo.short} · logged as {environment}, {status}
              </p>
            </>
          )}
        </aside>
      </div>

      {/* The exhibits. */}
      {(results.length > 0 || uncovered.length > 0) && (
        <section className="grid gap-4" aria-label="Results">
          <div className="sec-head !mb-0">
            <h2 className="sec-title">{results.length} exhibit{results.length === 1 ? "" : "s"} logged</h2>
            <p className="sec-note hidden md:block flex-1">Nothing is saved until you commit it to the project.</p>
            <div className="ml-auto flex flex-wrap items-center gap-3">
              <label className="flex gap-2 items-center text-[13px] text-muted" title="One finding per issue, listing every affected host and URL">
                <input
                  type="checkbox"
                  checked={mergeHosts}
                  onChange={(e) => {
                    const on = e.target.checked;
                    setMergeHosts(on);
                    setResults((prev) => (on ? groupAll(prev) : splitAll(prev)));
                    setEditingIdx(null);
                    setOpen(null);
                    sel.clear();
                  }}
                />
                Merge same issue across hosts
              </label>
              <button className="btn" onClick={() => commit()} disabled={committing || !results.length}>
                {committing ? `Committing${commitProgress ? ` ${commitProgress}` : "\u2026"}` : "Commit all"}
              </button>
            </div>
          </div>

          {results.length > 0 && (
            <>
              <div className="flex items-center justify-between gap-3 py-2 border-b border-border text-[12px] text-muted">
                <MasterCheckbox allSelected={sel.allSelected} someSelected={sel.someSelected} onToggle={sel.toggleAll} label={`${results.length} logged`} />
                <span>Click a line reference to see the evidence</span>
              </div>
              <SelectionBar count={sel.count} noun="finding" onClear={sel.clear}>
                <button className="btn-sm" onClick={() => commit(sel.selectedItems.map((r) => r.f))} disabled={committing}>
                  {committing ? "Committing\u2026" : `Commit ${sel.count} selected`}
                </button>
              </SelectionBar>
              <ul className="divide-y divide-border/70" role="list">
                {results.map((f, i) => {
                  const lines = evidenceLines(f);
                  const isOpen = open === i;
                  return (
                    <li key={i} id={`ex-${i + 1}`} className={`py-3 pl-1 pr-2 ${isOpen ? "bg-raised/60" : ""}`}>
                      <div className="flex items-start gap-3">
                        <span className="pt-0.5">
                          <RowCheckbox checked={sel.isSelected(i)} onToggle={() => sel.toggle(i)} label={`Select ${String(f.title || "finding")}`} />
                        </span>
                        <button className="flex-1 min-w-0 text-left grid gap-1" onClick={() => setOpen(isOpen ? null : i)} aria-expanded={isOpen}>
                          <span className="flex items-start gap-2.5 min-w-0">
                            <span className={`exhibit ${toneOf(f) === "bad" ? "!bg-danger/85" : ""}`}>{String(i + 1).padStart(2, "0")}</span>
                            <span className="min-w-0">
                              <span className={`${sevClass(f.severity as string)} uppercase tracking-[0.04em] text-[11px] mr-2`}>{f.severity as string}</span>
                              <span className="text-[14px] font-medium leading-snug break-words">{f.title as string}</span>
                            </span>
                          </span>
                          <span className="flex flex-wrap items-center gap-1.5 pl-[54px]">
                            <VerdictBadge verdict={f._verdict as VerdictResolution | undefined} />
                            <VerifiedChip verification={f._verification as Verification | undefined} />
                            <BasisChip verdict={f._verdict as VerdictResolution | undefined} skipCode />
                            <VerdictChip review={f._review as ReviewSummary | undefined} verdict={f._verdict as VerdictResolution | undefined} />
                            <ReviewFlag review={f._review as ReviewSummary | undefined} />
                            {typeof f.cwe === "string" && f.cwe && <span className="font-mono text-[11.5px] text-muted">{f.cwe}</span>}
                            <span className="min-w-0 max-w-full overflow-hidden"><AssetCell f={f} /></span>
                          </span>
                        </button>
                        <div className="flex items-center gap-2 shrink-0">
                          {lines.length > 0 && (
                            <button className="line-ref" onClick={() => showLine(lines[0])} title="Show in the evidence">
                              {lineLabel(lines)}
                            </button>
                          )}
                          <button className="btn-sm" onClick={() => setEditingIdx(i)}>Edit</button>
                        </div>
                      </div>
                      {isOpen && (
                        <div className="grid gap-4 pl-[86px] pr-2 pt-4 animate-in">
                          {typeof f.description === "string" && f.description && <p className="text-[14px] text-text/90 max-w-[80ch]">{f.description}</p>}
                          {typeof f.evidence === "string" && f.evidence && (
                            <pre className="scale-frame font-mono text-[12px] whitespace-pre-wrap break-words text-text/85 max-h-64 overflow-auto pane-scroll">{f.evidence}</pre>
                          )}
                          <ReviewPanel review={f._review as ReviewSummary | undefined} verdict={f._verdict as VerdictResolution | undefined} verification={f._verification as Verification | undefined} />
                          <InstanceList f={f} />
                        </div>
                      )}
                    </li>
                  );
                })}
              </ul>
            </>
          )}

          {uncovered.length > 0 && (
            <div className="grid gap-2 pt-2">
              <h3 className="text-[14px] font-semibold flex items-baseline gap-2">
                Not reported
                <span className="text-[12px] font-normal text-muted">
                  Leads the sweep found in the evidence that no finding accounts for. Often harmless; sometimes the model missed it.
                </span>
              </h3>
              <ul className="grid divide-y divide-border/60 border-y border-border/60">
                {uncovered.map((l) => (
                  <li key={l.id} className="flex items-center gap-3 py-2 text-[13px]">
                    <span className="lead-dot" aria-hidden="true" />
                    <span className={`${sevClass(l.severity === "Info" ? "Informational" : l.severity)} text-[10.5px] uppercase tracking-[0.04em] w-14 shrink-0`}>{l.severity}</span>
                    <span className="min-w-0 flex-1 truncate" title={l.detail}>{l.label}</span>
                    <button className="line-ref" onClick={() => showLine(l.line)}>L{l.line}</button>
                    <button className="btn-sm" onClick={() => promote(l)}>Add as finding</button>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </section>
      )}

      {editingIdx !== null && (
        <FindingEditor
          finding={results[editingIdx]}
          onSave={(f) => {
            setResults((prev) => prev.map((x, i) => (i === editingIdx ? f : x)));
            setEditingIdx(null);
            notify("Finding updated", "success");
          }}
          onClose={() => setEditingIdx(null)}
        />
      )}
      {limitMsg && <DemoLimitModal message={limitMsg} onClose={() => setLimitMsg(null)} />}
    </div>
  );
}

function Select({ label, value, onChange, options }: { label: string; value: string; onChange: (v: string) => void; options: string[] }): ReactNode {
  return (
    <label className="field-inline">
      <span>{label}</span>
      <select className="input" value={value} onChange={(e) => onChange(e.target.value)}>
        {options.map((o) => (
          <option key={o}>{o}</option>
        ))}
      </select>
    </label>
  );
}
