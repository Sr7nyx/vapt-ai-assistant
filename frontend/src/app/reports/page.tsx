"use client";
import { useCallback, useEffect, useLayoutEffect, useMemo, useState } from "react";
import { useSession } from "next-auth/react";
import { api } from "@/lib/api";
import { swr, readCache, invalidate } from "@/lib/cache";
import { Finding } from "@/lib/types";
import { useProject } from "@/lib/ProjectContext";
import { useToast } from "@/components/Toast";
import MultiSelect from "@/components/MultiSelect";
import { useSelection } from "@/hooks/useSelection";
import { MasterCheckbox, RowCheckbox } from "@/components/SelectionBar";
import { sevClass, sevShort } from "@/components/Severity";
import { standingOf } from "@/lib/standing";
import { Skeleton } from "@/components/Loading";
import { Section, Figure } from "@/components/Terminal";
import PageHead from "@/components/PageHead";
import Pipeline, { PipeRow } from "@/components/analyzer/Pipeline";
import { exhibitMap, exhibitTag, sevIndex } from "@/lib/exhibits";

const STANDING_TEXT: Record<string, string> = {
  Confirmed: "text-accent",
  "Need Review": "text-warn",
  Contradicted: "text-danger",
  "False Positive": "text-danger",
  "Accepted Risk": "text-info",
};
const STANDING_WORD: Record<string, string> = { "Need Review": "Needs review", "False Positive": "False positive", "Accepted Risk": "Accepted risk" };

/**
 * Reports.
 *
 * The rest of the pipeline treats a finding as unproven until the evidence says
 * otherwise, and then the report page exported whatever was selected without ever
 * consulting that work. The deliverable is the one artefact a client actually
 * reads, so it is the last place the guardrails should be silent.
 *
 * This page therefore inspects what is about to ship: findings a mechanical check
 * contradicted, findings the reviewer flagged, findings nobody has adjudicated.
 * Nothing is blocked -- a tester may have perfectly good reasons to include any of
 * it -- but it is stated before the download, not discovered afterwards.
 */

const SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Informational"];

type Issue = {
  key: string;
  /** The check, stated as what passing means. */
  check: string;
  label: string;
  detail: string;
  findings: Finding[];
  tone: "danger" | "warn";
};

export default function ReportsPage() {
  const { data: session } = useSession();
  const token = session?.id_token;
  const { projectId } = useProject();
  const { notify } = useToast();

  const [exec, setExec] = useState("");
  const [method, setMethod] = useState("OWASP, PTES");
  const [busy, setBusy] = useState("");
  const [findings, setFindings] = useState<Finding[]>([]);
  const [loading, setLoading] = useState(false);
  const [sevF, setSevF] = useState<string[]>([]);
  const [statusF, setStatusF] = useState<string[]>([]);
  const [pick, setPick] = useState(false);
  const [acknowledged, setAcknowledged] = useState(false);

  // The SAME key the findings page uses. This page fetches the identical list, so
  // sharing the cache makes it instant once either page has been visited -- there
  // is no reason for two pages to pay separately for one request.
  const cacheKey = projectId ? `findings:${projectId}` : "";

  const load = useCallback(() => {
    if (!token || !projectId) return;
    invalidate(cacheKey);
    return swr<Finding[]>(cacheKey, () => api.listFindings(token, projectId), (value) => {
      setFindings(value);
      setLoading(false);
    });
  }, [token, projectId, cacheKey]);

  useLayoutEffect(() => {
    if (!token || !projectId) return;
    setLoading(!readCache<Finding[]>(cacheKey));
    return swr<Finding[]>(cacheKey, () => api.listFindings(token, projectId), (value) => {
      setFindings(value);
      setLoading(false);
    });
  }, [token, projectId, cacheKey]);

  const severities = useMemo(
    () => Array.from(new Set(findings.map((f) => String(f.severity || "")).filter(Boolean))),
    [findings]
  );
  const statuses = useMemo(
    () => Array.from(new Set(findings.map((f) => String(f.status || "")).filter(Boolean))),
    [findings]
  );

  const matching = useMemo(
    () =>
      findings.filter(
        (f) =>
          (sevF.length === 0 || sevF.includes(String(f.severity || ""))) &&
          (statusF.length === 0 || statusF.includes(String(f.status || "")))
      ),
    [findings, sevF, statusF]
  );

  const sel = useSelection(matching, (f) => f.id);
  const included = sel.count > 0 ? sel.selectedItems : matching;
  const wholeProject = sel.count === 0 && sevF.length === 0 && statusF.length === 0;

  // What is actually in the report, by severity. The composition of a deliverable
  // is the first thing a reviewer checks, and it was not shown anywhere.
  const composition = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const f of included) {
      const key = String(f.severity || "Unknown");
      counts[key] = (counts[key] || 0) + 1;
    }
    return SEVERITY_ORDER.filter((s) => counts[s]).map((s) => ({ label: s, count: counts[s] }));
  }, [included]);

  /** Everything about the selection worth knowing before it becomes a document.
   *  Every check is kept, passed or not: a checklist that only lists failures
   *  cannot show that the rest were looked at. */
  const checks = useMemo<Issue[]>(() => {
    const refuted = included.filter((f) => f._verification?.status === "REFUTED");
    const flagged = included.filter((f) => (f._review?.warnings?.length ?? 0) > 0);
    const unadjudicated = included.filter((f) =>
      ["Need Review", "Draft", ""].includes(String(f.status || ""))
    );
    const noCvss = included.filter((f) => !String(f.cvss || "").trim());
    const falsePositive = included.filter((f) => String(f.status || "") === "False Positive");

    // Annotated rather than inferred: inside a bare array literal TypeScript widens
    // `tone: "danger"` to `string`, and .filter() carries the widened type through,
    // so the result no longer satisfies Issue[].
    const all: Issue[] = [
      {
        key: "refuted",
        check: "Nothing the evidence contradicts",
        label: "contradicted by the evidence",
        detail:
          "A deterministic check found the evidence contradicts the claim. Shipping these is how a report loses a client's trust.",
        findings: refuted,
        tone: "danger",
      },
      {
        key: "false-positive",
        check: "No false positives",
        label: "marked false positive",
        detail: "Already adjudicated as not real. Usually excluded from a client deliverable.",
        findings: falsePositive,
        tone: "danger",
      },
      {
        key: "flagged",
        check: "No verification flags",
        label: "carry verification flags",
        detail:
          "Unverified or contradicted evidence, severity disagreement, or prompt-injection indicators in the source.",
        findings: flagged,
        tone: "warn",
      },
      {
        key: "unadjudicated",
        check: "Every finding adjudicated",
        label: "not yet reviewed",
        detail: "Still at Need Review or Draft. Nobody has confirmed these are real.",
        findings: unadjudicated,
        tone: "warn",
      },
      {
        key: "no-cvss",
        check: "Every finding scored",
        label: "have no CVSS vector",
        detail: "They will appear without a computed score, which reads as an omission in a report.",
        findings: noCvss,
        tone: "warn",
      },
    ];
    return all;
  }, [included]);
  const issues = useMemo(() => checks.filter((i) => i.findings.length > 0), [checks]);
  const exhibits = useMemo(() => exhibitMap(findings), [findings]);

  const blocking = issues.filter((i) => i.tone === "danger");
  const needsAck = blocking.length > 0;

  useEffect(() => setAcknowledged(false), [sevF, statusF, sel.count]);

  const head = (
    <PageHead title="Reports">
      The one artefact a client reads. Before anything downloads, the selection is checked against the work the rest of the
      console did: what the evidence contradicts, what nobody reviewed, what has no score.
    </PageHead>
  );

  if (!projectId) {
    return (
      <div className="grid gap-8">
        {head}
        <p className="text-[14px] text-muted">Pick a project in the bar above to build its report.</p>
      </div>
    );
  }

  const applyPreset = (preset: "confirmed" | "clean" | "all") => {
    sel.clear();
    if (preset === "confirmed") {
      setStatusF(["Confirmed", "Retest Failed"].filter((s) => statuses.includes(s)));
      setSevF([]);
    } else if (preset === "clean") {
      setStatusF(statuses.filter((s) => s !== "False Positive"));
      setSevF([]);
    } else {
      setStatusF([]);
      setSevF([]);
    }
  };

  const download = async (fmt: string) => {
    if (!wholeProject && included.length === 0) {
      notify("No findings match the current selection.", "error");
      return;
    }
    if (needsAck && !acknowledged) {
      notify("Confirm the flagged findings below before exporting.", "error");
      return;
    }
    setBusy(fmt);
    try {
      const { blob, filename } = await api.exportReport(token, projectId, {
        fmt,
        exec_summary: exec,
        methodology: method,
        ...(wholeProject ? {} : { finding_ids: included.map((f) => f.id) }),
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      a.click();
      URL.revokeObjectURL(url);
      notify(`${fmt.toUpperCase()} report downloaded`, "success");
    } catch (e) {
      notify((e as Error).message, "error");
    } finally {
      setBusy("");
    }
  };

  const preflight: PipeRow[] = checks.map((c) => ({
    key: c.key,
    label: c.check,
    state: c.findings.length === 0 ? "done" : c.tone === "danger" ? "failed" : "warn",
    detail:
      c.findings.length === 0
        ? "Passed"
        : `${c.findings.length} finding${c.findings.length === 1 ? "" : "s"} ${c.label}. ${c.detail}`,
    extra:
      c.findings.length > 0 ? (
        <span className="block mt-1 text-[12px] text-muted/80 truncate">
          {c.findings
            .slice(0, 3)
            .map((f) => `${exhibitTag(exhibits.get(f.id))} ${String(f.title)}`)
            .join(" \u00b7 ")}
          {c.findings.length > 3 ? ` \u00b7 +${c.findings.length - 3} more` : ""}
        </span>
      ) : undefined,
  }));

  return (
    <div className="grid gap-8">
      {head}
      <div className="page-grid">
      <section className="min-w-0 grid gap-8" aria-label="The document">
      <Section title="Narrative">
        <div className="grid gap-3">
          <label className="grid gap-1.5">
            <span className="text-xs text-muted">
              Executive summary &mdash; written for the reader who will not read the findings
            </span>
            <textarea
              className="input min-h-28"
              placeholder="What was assessed, what matters most, and what should happen next."
              value={exec}
              onChange={(e) => setExec(e.target.value)}
            />
          </label>
          <label className="grid gap-1.5">
            <span className="text-xs text-muted">Methodology</span>
            <input className="input" value={method} onChange={(e) => setMethod(e.target.value)} />
          </label>
        </div>
      </Section>

      <Section
        title="Scope"
        note="What the document will contain."
        actions={
          <div className="flex gap-1.5">
            {(
              [
                ["confirmed", "Confirmed only"],
                ["clean", "Exclude false positives"],
                ["all", "Everything"],
              ] as const
            ).map(([key, label]) => (
              <button key={key} onClick={() => applyPreset(key)} className="toggle">
                {label}
              </button>
            ))}
          </div>
        }
      >
        {loading ? (
          <Skeleton rows={2} />
        ) : (
          <div className="grid gap-4">
            <div className="flex flex-wrap gap-3">
              <MultiSelect placeholder="Severity" options={severities} selected={sevF} onChange={setSevF} />
              <MultiSelect placeholder="Status" options={statuses} selected={statusF} onChange={setStatusF} />
              <button className="btn-sm" onClick={() => setPick((v) => !v)}>
                {pick ? "Hide list" : "Choose individually"}
              </button>
            </div>

            <div className="flex flex-wrap gap-x-8 gap-y-2">
              <Figure
                label="Included"
                value={wholeProject ? findings.length : included.length}
                tone="accent"
              />
              {composition.map((c) => (
                <Figure key={c.label} label={c.label} value={c.count} />
              ))}
              <Figure label="Of" value={findings.length} />
            </div>

            {!pick && (wholeProject ? findings : included).length > 0 && (
              // The document's contents, in the order a reader meets them. Seeing
              // the list is the quickest check that the selection is the one meant.
              <div className="grid gap-2">
                <div className="flex items-baseline justify-between">
                  <span className="text-[12px] text-muted">Contents, worst first</span>
                  <span className="text-[12px] text-muted tabular-nums">{(wholeProject ? findings : included).length} findings</span>
                </div>
                <ol className="bench pane-scroll max-h-[420px] overflow-y-auto divide-y divide-border/50">
                  {[...(wholeProject ? findings : included)]
                    .sort((a, b) => sevIndex(String(a.severity || "")) - sevIndex(String(b.severity || "")) || a.id - b.id)
                    .map((f) => {
                      const st = standingOf(f);
                      return (
                        <li key={f.id} className="flex items-center gap-3 px-3 py-2 min-w-0">
                          <span className="exhibit">{exhibitTag(exhibits.get(f.id))}</span>
                          <span className={`${sevClass(String(f.severity || ""))} uppercase tracking-[0.04em] text-[11px] w-16 shrink-0 hidden sm:inline`}>
                            {sevShort(String(f.severity || ""))}
                          </span>
                          <span className="flex-1 min-w-0 truncate text-[13.5px]">{String(f.title)}</span>
                          <span className={`verdict-stamp shrink-0 ${STANDING_TEXT[st] || "text-muted"}`}>{STANDING_WORD[st] || st}</span>
                        </li>
                      );
                    })}
                </ol>
              </div>
            )}

            {pick && (
              <div className="bench pane-scroll max-h-80 overflow-y-auto">
                <div className="flex items-center gap-3 px-3 py-2 border-b border-border/60 sticky top-0 bg-[#0d100e] z-[1]">
                  <MasterCheckbox
                    allSelected={sel.allSelected}
                    someSelected={sel.someSelected}
                    onToggle={sel.toggleAll}
                    label="Select all"
                  />
                  <span className="text-xs text-muted">{matching.length} available</span>
                </div>
                {matching.length === 0 ? (
                  <p className="text-xs text-muted p-3">No findings match the filters.</p>
                ) : (
                  matching.map((f) => (
                    <label
                      key={f.id}
                      className="flex items-start gap-3 px-3 py-2 border-b border-border/40 last:border-0 hover:bg-white/5 cursor-pointer"
                    >
                      <RowCheckbox
                        checked={sel.isSelected(f.id)}
                        onToggle={() => sel.toggle(f.id)}
                        label={`Include ${String(f.title)}`}
                      />
                      <span className="exhibit mt-0.5">{exhibitTag(exhibits.get(f.id))}</span>
                      <span className="min-w-0 flex-1">
                        <span className="flex items-center gap-2 flex-wrap">
                          <span className={`${sevClass(String(f.severity || ""))} uppercase tracking-[0.04em] text-[11px]`}>
                            {String(f.severity || "")}
                          </span>
                          <span className="text-sm truncate">{String(f.title)}</span>
                          {f._verification?.status === "REFUTED" && (
                            <span className="chip border-danger/60 text-danger">contradicted</span>
                          )}
                          {(f._review?.warnings?.length ?? 0) > 0 && (
                            <span className="chip border-warn/60 text-warn">flagged</span>
                          )}
                        </span>
                        <span className="block text-xs text-muted truncate">
                          {String(f.status || "")}
                          {f.affected_url ? ` \u00b7 ${String(f.affected_url)}` : ""}
                        </span>
                      </span>
                    </label>
                  ))
                )}
              </div>
            )}
          </div>
        )}
      </Section>

      </section>

      <aside className="side-panel grid gap-5 min-w-0">
        <Pipeline
          title="Pre-flight"
          clock={false}
          rows={preflight}
          active={null}
          elapsed={0}
          log={[]}
          done
          failed={false}
          aside={<span className="text-[12px] text-muted">{issues.length ? `${issues.length} to look at` : "All clear"}</span>}
        />
        <p className="text-[12px] text-muted -mt-2">Checked against the selection, not the whole project.</p>

        {/* Nothing is blocked outright: a tester may have good reason to include
            any of this. But the serious cases require a deliberate act rather
            than a click that could be muscle memory. */}
        {needsAck && (
          <label className="flex items-start gap-2 text-[13px]">
            <input type="checkbox" className="mt-1" checked={acknowledged} onChange={(e) => setAcknowledged(e.target.checked)} />
            <span>
              I have reviewed these and intend to include them.
              <span className="block text-[12px] text-muted">
                Required because the selection contains findings the evidence contradicts or that are already marked false positive.
              </span>
            </span>
          </label>
        )}

        <div className="grid gap-2">
          <button className="btn h-11 text-[15px]" disabled={!!busy || (needsAck && !acknowledged)} onClick={() => download("html")}>
            {busy === "html" ? "Exporting\u2026" : "Export HTML"}
          </button>
          <div className="grid grid-cols-4 gap-1.5">
            {["docx", "pdf", "xlsx", "json"].map((fmt) => (
              <button key={fmt} className="btn-sm justify-center" disabled={!!busy || (needsAck && !acknowledged)} onClick={() => download(fmt)}>
                {busy === fmt ? "\u2026" : fmt.toUpperCase()}
              </button>
            ))}
          </div>
          <p className="text-[12px] text-muted">
            {wholeProject
              ? `Whole project, ${findings.length} finding${findings.length === 1 ? "" : "s"}. `
              : `${included.length} selected finding${included.length === 1 ? "" : "s"}. `}
            HTML opens anywhere, sends as one file, and keeps evidence readable.
          </p>
        </div>
      </aside>
      </div>
    </div>
  );
}
