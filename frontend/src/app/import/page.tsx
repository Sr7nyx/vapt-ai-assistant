"use client";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import Notice from "@/components/Notice";
import { useSession } from "next-auth/react";
import { splitAll } from "@/lib/instances";
import { commitInChunks, commitMessage } from "@/lib/commit";
import { AssetCell } from "@/components/Instances";
import { api } from "@/lib/api";
import { invalidate } from "@/lib/cache";
import { useJob } from "@/hooks/useJob";
import { useProject } from "@/lib/ProjectContext";
import { getApiKey, getActiveJob, setActiveJob, buildLaneConfig } from "@/lib/prefs";
import { useToast } from "@/components/Toast";
import { Spinner } from "@/components/Loading";
import { DemoQuotaBanner, DemoLimitModal, isDemoLimit } from "@/components/DemoQuota";
import { verdictOf, sevClass } from "@/components/Severity";
import { VerdictBadge, VerdictChip, ReviewFlag, BasisChip } from "@/components/ReviewPanel";
import { useSelection } from "@/hooks/useSelection";
import { MasterCheckbox, RowCheckbox, SelectionBar } from "@/components/SelectionBar";
import Pipeline, { triageRows, verdictTone } from "@/components/analyzer/Pipeline";
import { triageState, TriageItem } from "@/lib/run";
import { gsap } from "@/lib/gsap";
import { motionReduced } from "@/lib/motion";
import { LaneInfo, ReviewSummary, VerdictResolution, ScanDelta, AbsentFinding } from "@/lib/types";

/**
 * Import: the intake bench.
 *
 * Same arrangement as the Analyzer, because it is the same job from the other
 * end. Left, the specimen: here the manifest of what the scanners reported, one
 * exhibit per candidate. Right, the examination. Parsing and the comparison with
 * the project are code and run the moment files land; the model is only spent
 * when you ask for triage, and while it runs each candidate's row shows where it
 * stands -- queued, set aside and why, checked in code, being argued, verdict.
 */

const CATEGORIES = ["Web Application/API Vulnerability", "Network Security", "Mobile Application Vulnerability", "Source Code Review"];
const ENVIRONMENTS = ["STG", "PROD", "DEV", "UAT", "LOCAL", "Unknown"];
const STATUSES = ["Need Review", "Draft", "Confirmed", "False Positive", "Accepted Risk", "Fixed", "Retest Passed", "Retest Failed"];
const ACCEPT = ".xml,.nessus,.json,.csv,.html,.htm";
const ROW_CAP = 300;

type Candidate = Record<string, unknown> & {
  severity?: string;
  title?: string;
  source?: string;
  cwe?: string;
  noise?: boolean;
  affected_url?: string;
  affected_host?: string;
  _risk?: string;
  additional_remarks?: string;
  category?: string;
  environment?: string;
  status?: string;
  evidence?: string;
  description?: string;
  _review?: unknown;
  _verdict?: unknown;
  _delta?: unknown;
};

const kb = (n: number) => (n < 1024 * 1024 ? `${Math.max(1, Math.round(n / 1024))} KB` : `${(n / 1024 / 1024).toFixed(1)} MB`);

export default function ImportPage() {
  const { data: session } = useSession();
  const token = session?.id_token;
  const { projectId } = useProject();
  const { notify } = useToast();
  const [category, setCategory] = useState(CATEGORIES[0]);
  const [environment, setEnvironment] = useState(ENVIRONMENTS[0]);
  const [status, setStatus] = useState(STATUSES[0]);
  const [files, setFiles] = useState<File[]>([]);
  const [candidates, setCandidates] = useState<Candidate[]>([]);
  const [summary, setSummary] = useState<Record<string, number> | null>(null);
  const [delta, setDelta] = useState<ScanDelta | null>(null);
  const [absent, setAbsent] = useState<AbsentFinding[]>([]);
  const [warnings, setWarnings] = useState<string[]>([]);
  const [excludeNoise, setExcludeNoise] = useState(true);
  const [hideFp, setHideFp] = useState(false);
  const [mergeHosts, setMergeHosts] = useState(true);
  const [commitProgress, setCommitProgress] = useState("");
  const [jobId, setJobId] = useState<string | null>(null);
  const [parsing, setParsing] = useState(false);
  const [committing, setCommitting] = useState(false);
  const [limitMsg, setLimitMsg] = useState<string | null>(null);
  const [quotaTick, setQuotaTick] = useState(0);
  const [lanes, setLanes] = useState<Record<string, LaneInfo> | null>(null);
  const [dragging, setDragging] = useState(false);
  const handled = useRef<string | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLUListElement>(null);
  const beam = useRef<HTMLDivElement>(null);
  const scroller = useRef<HTMLDivElement>(null);
  const stamped = useRef(new Set<number>());

  const job = useJob(token, jobId, 800);
  const running = !!job && !job.done;
  const triaged = !!job?.done && job.status === "done";
  const failed = !!job?.done && !!job.error;
  const tri = useMemo(() => triageState(job), [job]);

  useEffect(() => {
    const id = getActiveJob("triage");
    if (id) setJobId(id);
  }, []);

  useEffect(() => {
    if (!token) return;
    api.llmLanes(token, { lane_config: buildLaneConfig() }).then((r) => setLanes(r.lanes)).catch(() => {});
  }, [token]);

  // A scanner candidate arrives with no category, environment or status. These
  // defaults fill only what is blank, so anything triage or the parser already
  // determined is preserved.
  const applyDefaults = useCallback(
    (c: Candidate): Candidate => ({
      ...c,
      category: (c.category as string) || category,
      environment: (c.environment as string) || environment,
      status: (c.status as string) || status,
    }),
    [category, environment, status]
  );

  useEffect(() => {
    if (!job?.done || !jobId || handled.current === jobId) return;
    handled.current = jobId;
    if (job.status === "done") {
      const r = Array.isArray(job.result) ? (job.result as Candidate[]) : [];
      const flagged = r.filter((c) => verdictOf(c.additional_remarks).toLowerCase() === "likely false positive").length;
      notify(`Triage complete \u2014 ${flagged} likely false positive${flagged === 1 ? "" : "s"} flagged`, "success");
    } else {
      notify(`Triage failed: ${job.error || "unknown error"}`, "error");
    }
    setQuotaTick((n) => n + 1);
    setActiveJob("triage", "");
  }, [job, jobId, notify]);

  // --- Intake -------------------------------------------------------------------
  // Parsing is code and costs nothing, so it runs the moment files land, and again
  // when the project changes (the comparison depends on it).
  const parse = useCallback(
    async (list: File[]) => {
      setJobId(null);
      handled.current = null;
      stamped.current.clear();
      if (!list.length) {
        setCandidates([]);
        setSummary(null);
        setDelta(null);
        setAbsent([]);
        return;
      }
      setParsing(true);
      try {
        const r = await api.scanParse(token, list, projectId);
        setCandidates(r.candidates || []);
        setSummary(r.summary || null);
        setDelta((r.delta as ScanDelta) || null);
        setAbsent((r.absent as AbsentFinding[]) || []);
        setWarnings(Array.isArray(r.warnings) ? r.warnings : []);
      } catch (e) {
        notify((e as Error).message, "error");
      } finally {
        setParsing(false);
      }
    },
    [token, projectId, notify]
  );

  const addFiles = (list: FileList | File[] | null) => {
    if (!list || !list.length) return;
    const incoming = Array.from(list);
    const names = new Set(incoming.map((f) => f.name));
    const next = [...files.filter((f) => !names.has(f.name)), ...incoming];
    setFiles(next);
    parse(next);
  };
  const removeFile = (name: string) => {
    const next = files.filter((f) => f.name !== name);
    setFiles(next);
    parse(next);
  };
  const lastProject = useRef(projectId);
  useEffect(() => {
    if (lastProject.current === projectId) return;
    lastProject.current = projectId;
    if (files.length && !running) parse(files);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [projectId]);

  const triage = async () => {
    if (candidates.length === 0) return;
    stamped.current.clear();
    try {
      const { job_id } = await api.scanTriage(token, { candidates, api_key: getApiKey() || undefined, lane_config: buildLaneConfig() });
      handled.current = null;
      setActiveJob("triage", job_id);
      setJobId(job_id);
    } catch (e) {
      if (isDemoLimit(e)) setLimitMsg((e as Error).message);
      else notify((e as Error).message, "error");
    }
  };

  // --- The manifest ---------------------------------------------------------------
  // While triage runs the rows ARE the candidates that were sent, so events land on
  // the right row; the merge toggle waits until it is done.
  const grouped: Candidate[] = triaged && Array.isArray(job?.result) ? (job!.result as Candidate[]) : candidates;
  const effective: Candidate[] = running || mergeHosts ? grouped : splitAll(grouped);
  const indexed = effective.map((c, i) => ({ c, i }));
  const shown = indexed.filter(
    ({ c }) => (!excludeNoise || !c.noise) && (!hideFp || verdictOf(c.additional_remarks).toLowerCase() !== "likely false positive")
  );
  const sel = useSelection(shown, (r) => r.i);
  const live = running;
  const itemOf = (i: number): TriageItem | undefined => (live ? tri.items[i] : undefined);

  // The light passes down the manifest once when it is first laid out.
  const parsedKey = useMemo(() => (candidates.length ? `${candidates.length}:${String(candidates[0]?.title)}` : ""), [candidates]);
  useLayoutEffect(() => {
    if (!parsedKey || !listRef.current || !beam.current || motionReduced()) return;
    const rows = Array.from(listRef.current.children).slice(0, 18);
    const h = listRef.current.scrollHeight;
    const tl = gsap.timeline();
    tl.fromTo(beam.current, { y: -140, autoAlpha: 1 }, { y: Math.min(h, 900), duration: 1.1, ease: "power1.inOut" }, 0)
      .to(beam.current, { autoAlpha: 0, duration: 0.2 }, 0.95)
      .from(rows, { autoAlpha: 0, y: 6, duration: 0.28, ease: "power2.out", stagger: { amount: 0.42 }, clearProps: "all" }, 0.05);
    return () => {
      tl.kill();
    };
  }, [parsedKey]);

  // Decisions land like stamps, once each. What the reviewer argued is shown
  // quietly first; the stamp is for the outcome.
  useLayoutEffect(() => {
    if (!listRef.current) return;
    for (const [k, it] of Object.entries(tri.items)) {
      const i = Number(k);
      if (!it.verdict || /^argued|undecided/.test(it.verdict) || stamped.current.has(i)) continue;
      stamped.current.add(i);
      const el = listRef.current.querySelector<HTMLElement>(`[data-verdict="${i}"]`);
      if (el && !motionReduced()) {
        gsap.fromTo(el, { scale: 1.5, rotate: -6, autoAlpha: 0 }, { scale: 1, rotate: 0, autoAlpha: 1, duration: 0.26, ease: "power4.in" });
      }
    }
  }, [tri]);

  const commit = async (subset?: Candidate[]) => {
    if (!projectId) {
      notify("Pick a project in the bar above first.", "error");
      return;
    }
    const batch = (subset && subset.length ? subset : shown.map((r) => r.c)).map(applyDefaults);
    if (batch.length === 0) {
      notify("Nothing to commit.", "error");
      return;
    }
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

  const actionable = candidates.filter((c) => !c.noise && (String(c.evidence || "").trim() || String(c.description || "").trim())).length;
  const reviewer = lanes?.REVIEW?.model?.split("/").pop();
  const parsedInfo = summary ? { total: summary.total ?? 0, files: files.length, actionable: summary.actionable ?? 0, noise: summary.noise ?? 0 } : null;
  const hasManifest = candidates.length > 0;
  const started = !!job;

  return (
    <div className="grid gap-8">
      <header className="grid gap-1.5">
        <h1 className="text-[22px] font-semibold tracking-[-0.015em]">Import</h1>
        <p className="text-[14px] text-muted max-w-[78ch]">
          Bring scanner output in. Code parses it and compares it with what the project already holds; each claim is checked
          against its own evidence; a model argues the rest only when you ask.
        </p>
      </header>

      <div className="grid xl:grid-cols-[minmax(0,1fr)_360px] gap-8 items-start">
        {/* The specimen: the scanners' manifest. */}
        <section
          className="min-w-0 grid gap-3"
          aria-label="Scanner candidates"
          onDragOver={(e) => {
            e.preventDefault();
            setDragging(true);
          }}
          onDragLeave={(e) => e.currentTarget === e.target && setDragging(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragging(false);
            if (!running) addFiles(e.dataTransfer.files);
          }}
        >
          <input
            ref={fileInput}
            type="file"
            multiple
            accept={ACCEPT}
            className="hidden"
            onChange={(e) => {
              addFiles(e.target.files);
              e.target.value = "";
            }}
          />
          {!hasManifest ? (
            <button
              type="button"
              className={`intake ${dragging ? "is-over" : ""}`}
              onClick={() => fileInput.current?.click()}
              disabled={parsing}
            >
              <span className="intake-mark" aria-hidden="true">
                {parsing ? <Spinner /> : (
                  <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round">
                    <path d="M12 3v12m0 0 4.5-4.5M12 15l-4.5-4.5M4 15v4.5h16V15" />
                  </svg>
                )}
              </span>
              <span className="text-[17px] font-semibold">{parsing ? "Parsing\u2026" : "Drop scanner reports here"}</span>
              <span className="text-[13px] text-muted max-w-[52ch]">
                Burp XML, ZAP (JSON, XML or HTML report), Nessus, Nmap XML, CSV. Parsed by code on the server; no model is
                called until you ask for triage.
              </span>
              {!parsing && <span className="btn-sm mt-2 pointer-events-none">Choose files</span>}
            </button>
          ) : (
            <div className={`bench ${dragging ? "ring-1 ring-accent/60" : ""}`}>
              <div className="bench-bar">
                <div className="flex items-center gap-1.5 flex-wrap">
                  <Toggle on={excludeNoise} onChange={setExcludeNoise}>Hide informational</Toggle>
                  <Toggle on={hideFp} onChange={setHideFp} disabled={!triaged}>Hide likely FPs</Toggle>
                  <Toggle
                    on={mergeHosts}
                    onChange={(v) => {
                      setMergeHosts(v);
                      sel.clear();
                    }}
                    disabled={running}
                    title="One finding per issue, listing every affected host and URL"
                  >
                    Merge across hosts
                  </Toggle>
                </div>
                <span className="ml-auto text-[12px] text-muted tabular-nums shrink-0">
                  {shown.length} of {effective.length} shown
                </span>
              </div>
              <div className="flex items-center justify-between gap-3 px-3 py-2 border-b border-border/70 text-[12px] text-muted">
                <MasterCheckbox allSelected={sel.allSelected} someSelected={sel.someSelected} onToggle={sel.toggleAll} label="Select all shown" />
                <span>Worst first, as reported</span>
              </div>
              <div ref={scroller} className="bench-scroll pane-scroll relative">
                <div ref={beam} className="bench-beam invisible" aria-hidden="true" />
                <ul ref={listRef} className="divide-y divide-border/60" role="list">
                  {shown.slice(0, ROW_CAP).map(({ c, i }) => {
                    const it = itemOf(i);
                    const d = (c._delta as { state?: string } | undefined)?.state;
                    return (
                      <li key={i} className={`manifest-row ${it?.reviewing ? "is-arguing" : ""} ${it?.skipped ? "is-aside" : ""} ${sel.isSelected(i) ? "is-selected" : ""}`}>
                        <span className="pt-0.5">
                          <RowCheckbox checked={sel.isSelected(i)} onToggle={() => sel.toggle(i)} label={`Select ${String(c.title || "candidate")}`} />
                        </span>
                        <span className={`exhibit !h-5 !min-w-[36px] !text-[11px] ${c.noise ? "exhibit-quiet" : ""}`}>{String(i + 1).padStart(2, "0")}</span>
                        <div className="min-w-0 flex-1 grid gap-0.5">
                          <div className="min-w-0">
                            <span className={`${sevClass(String(c.severity || ""))} uppercase tracking-[0.04em] text-[10.5px] mr-2`}>{String(c.severity || "")}</span>
                            <span className="text-[13.5px] font-medium break-words">{c.title}</span>
                            {d === "regressed" && <span className="ml-2 text-[11px] text-danger font-semibold">regressed</span>}
                            {d === "new" && <span className="ml-2 text-[11px] text-accent font-semibold">new</span>}
                          </div>
                          <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[12px] text-muted min-w-0">
                            {c.source && <span>{c.source}</span>}
                            {c.cwe && <span className="font-mono text-[11.5px]">{c.cwe}</span>}
                            {c._risk && <span>Risk {c._risk}</span>}
                            <span className="min-w-0 max-w-full overflow-hidden"><AssetCell f={c} /></span>
                          </div>
                        </div>
                        <div className="manifest-state">
                          {it ? (
                            <>
                              {it.verify === "CONFIRMED" && <span className="text-accent">confirmed in code</span>}
                              {it.verify === "REFUTED" && <span className="text-danger">refuted in code</span>}
                              {it.verify === "NOT APPLICABLE" && <span className="text-warn">not applicable</span>}
                              {it.skipped ? (
                                <span className="text-muted/80">{it.skipped}</span>
                              ) : it.reviewing ? (
                                <span className="text-suspect">arguing…</span>
                              ) : it.verdict ? (
                                <span data-verdict={i} className={`verdict-stamp ${verdictTone(it.verdict)}`}>{it.verdict}</span>
                              ) : it.queued ? (
                                <span className="text-muted/70">queued</span>
                              ) : null}
                            </>
                          ) : (
                            <span className="flex flex-wrap justify-end gap-1">
                              <VerdictBadge verdict={c._verdict as VerdictResolution | undefined} />
                              <BasisChip verdict={c._verdict as VerdictResolution | undefined} />
                              <VerdictChip review={c._review as ReviewSummary | undefined} verdict={c._verdict as VerdictResolution | undefined} />
                              <ReviewFlag review={c._review as ReviewSummary | undefined} />
                            </span>
                          )}
                        </div>
                      </li>
                    );
                  })}
                  {shown.length > ROW_CAP && (
                    <li className="px-3 py-3 text-[12px] text-muted">{shown.length - ROW_CAP} more not shown; they are included in Commit all.</li>
                  )}
                  {shown.length === 0 && <li className="px-3 py-6 text-[13px] text-muted">Every candidate is hidden by the filters above.</li>}
                </ul>
              </div>
              <div className="bench-foot flex flex-wrap items-center gap-2">
                {files.map((f) => (
                  <span key={f.name} className="bag">
                    <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden="true">
                      <path d="M6 3h9l4 4v14H6zM14 3v5h5" />
                    </svg>
                    <span className="truncate max-w-[16rem]">{f.name}</span>
                    <span className="text-muted">{kb(f.size)}</span>
                    <button className="text-muted hover:text-danger" onClick={() => removeFile(f.name)} aria-label={`Remove ${f.name}`} disabled={running}>
                      &#215;
                    </button>
                  </span>
                ))}
                <button className="bag bag-add" onClick={() => fileInput.current?.click()} disabled={running || parsing}>
                  {parsing ? <Spinner /> : <span aria-hidden="true">+</span>}
                  {parsing ? "Parsing\u2026" : "Add files"}
                </button>
              </div>
            </div>
          )}
          {warnings.length > 0 && <Notice tone="warn">{warnings.slice(0, 3).join(" ")}</Notice>}
          {failed && <Notice tone="danger">{job?.error}</Notice>}
        </section>

        {/* The examination. */}
        <aside className="analyzer-side grid gap-6 min-w-0">
          {hasManifest || started ? (
            <Pipeline
              title="Intake"
              rows={triageRows({ parsed: parsedInfo, delta, hasProject: !!projectId, tri, started, done: !running, lanes })}
              active={running ? tri.active : null}
              elapsed={tri.elapsed}
              log={job?.log || []}
              done={!running}
              failed={failed}
            />
          ) : (
            <div className="grid gap-2">
              <h2 className="text-[15px] font-semibold">How intake works</h2>
              <ol className="grid gap-2 text-[13px] text-muted">
                <li><span className="text-text">Parse</span> and <span className="text-text">compare</span> run the moment files land: code only, nothing spent.</li>
                <li><span className="text-text">Verify</span> checks each candidate&rsquo;s claim against its own evidence.</li>
                <li><span className="text-text">Challenge</span> is the one model step, and only when you ask: a reviewer argues each actionable candidate.</li>
              </ol>
            </div>
          )}

          {delta && delta.regressed > 0 && (
            <Notice tone="danger">
              {delta.regressed} finding{delta.regressed === 1 ? " was" : "s were"} previously closed and{" "}
              {delta.regressed === 1 ? "has" : "have"} come back. Regressions matter more than new findings: something that was
              fixed no longer is.
            </Notice>
          )}
          {absent.length > 0 && (
            <details className="pipe-log">
              <summary>{absent.length} open finding{absent.length === 1 ? "" : "s"} not in this scan</summary>
              <p className="text-[12px] text-muted mt-2">Not marked fixed: a scan that did not cover something is not evidence it is gone.</p>
              <ul className="grid gap-1 mt-2">
                {absent.slice(0, 12).map((a) => (
                  <li key={a.id} className="flex items-center gap-2 text-[12px]">
                    <span className={`${sevClass(a.severity)} uppercase text-[10.5px] w-14 shrink-0`}>{a.severity}</span>
                    <span className="truncate flex-1">{a.title}</span>
                    <span className="text-muted shrink-0">{a.status}</span>
                  </li>
                ))}
              </ul>
            </details>
          )}

          {hasManifest && (
            <>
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
                {!triaged && (
                  <button className="btn h-11 text-[15px]" onClick={triage} disabled={running || !actionable}>
                    {running ? (
                      <span className="flex items-center gap-2"><Spinner /> Triaging</span>
                    ) : (
                      `Triage ${actionable} candidate${actionable === 1 ? "" : "s"}`
                    )}
                  </button>
                )}
                {!triaged && !running && (
                  <p className="text-[12px] text-muted">
                    All are checked in code first; {reviewer ? `${reviewer} argues` : "the reviewer argues"} the actionable ones
                    (up to 20, most severe first). Uses one demo run.
                  </p>
                )}
                <button className={triaged ? "btn h-11 text-[15px]" : "btn-sm"} onClick={() => commit()} disabled={committing || running || !shown.length}>
                  {committing ? `Committing${commitProgress ? ` ${commitProgress}` : "\u2026"}` : `Commit ${shown.length} shown`}
                </button>
                {!projectId && <p className="text-[12px] text-warn">Pick a project in the bar above to commit.</p>}
                <SelectionBar count={sel.count} noun="candidate" onClear={sel.clear}>
                  <button className="btn-sm" onClick={() => commit(sel.selectedItems.map((r) => r.c))} disabled={committing}>
                    {committing ? "Committing\u2026" : `Commit ${sel.count} selected`}
                  </button>
                </SelectionBar>
                <DemoQuotaBanner refreshKey={quotaTick} />
              </div>
            </>
          )}
        </aside>
      </div>

      {limitMsg && <DemoLimitModal message={limitMsg} onClose={() => setLimitMsg(null)} />}
    </div>
  );
}

function Toggle({ on, onChange, disabled, title, children }: { on: boolean; onChange: (v: boolean) => void; disabled?: boolean; title?: string; children: React.ReactNode }) {
  return (
    <button type="button" role="switch" aria-checked={on} className={`toggle ${on ? "is-on" : ""}`} onClick={() => onChange(!on)} disabled={disabled} title={title}>
      <span className="toggle-dot" aria-hidden="true" />
      {children}
    </button>
  );
}

function Select({ label, value, onChange, options }: { label: string; value: string; onChange: (v: string) => void; options: string[] }) {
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
