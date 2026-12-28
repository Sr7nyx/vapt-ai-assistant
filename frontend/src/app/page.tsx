"use client";
import Link from "next/link";
import { useEffect, useLayoutEffect, useMemo, useState } from "react";
import { useSession } from "next-auth/react";
import { api } from "@/lib/api";
import { Finding, Overview, Project, UsageSummary } from "@/lib/types";
import { Skeleton } from "@/components/Loading";
import Notice from "@/components/Notice";
import { sevClass, sevShort, sevRank } from "@/components/Severity";
import { SeverityBar, BarList } from "@/components/Charts";
import { swr, readCache } from "@/lib/cache";
import { Section, Figure } from "@/components/Terminal";
import AttackStrip from "@/components/AttackStrip";
import LatentPrint, { PrintHold, PrintMark } from "@/components/LatentPrint";
import { useProject } from "@/lib/ProjectContext";
import { caseState, standingOf } from "@/lib/standing";
import { exhibitMap, exhibitTag } from "@/lib/exhibits";
import { caseNumber } from "@/lib/caseNumber";
import ExploitWatch from "@/components/ExploitWatch";

/**
 * Overview: the case board.
 *
 * Everything else in the console works against the case selected in the custody
 * bar, so this page is that case's board rather than an account-wide dashboard.
 * It answers, in order: which case this is, where it stands in one sentence, the
 * one thing to do next, and then where the risk sits.
 *
 * The case's print sits beside it. The same latent print as the sign-in page, but
 * drawn from this case: its three worst findings are the circled ridge endings,
 * its ridges carry this case's own evidence, and pointing at a finding below puts
 * the loupe on it.
 *
 * Each fact is still shown once: the custody bar carries the counts on every page,
 * so this page does not repeat them as metric cards.
 */

type Row = { label: string; count: number };

const STANDING_WORD: Record<string, string> = { "Need Review": "Needs review", "False Positive": "False positive", "Accepted Risk": "Accepted risk" };
const standingWord = (s: string) => STANDING_WORD[s] || s;
const STANDING_TEXT: Record<string, string> = {
  Confirmed: "text-accent",
  "Need Review": "text-warn",
  Contradicted: "text-danger",
  "False Positive": "text-danger",
  "Accepted Risk": "text-info",
};

const STANDING_ORDER = ["Confirmed", "Likely Valid", "Need Review", "Needs More Evidence", "Contradicted", "False Positive"];
const STANDING_TONE: Record<string, string> = {
  Confirmed: "bg-accent",
  "Likely Valid": "bg-accent/55",
  "Need Review": "bg-warn/80",
  "Needs More Evidence": "bg-warn/45",
  Contradicted: "bg-danger",
  "False Positive": "bg-danger/55",
  "Accepted Risk": "bg-info/70",
};

export default function CaseBoard() {
  const { data: session } = useSession();
  const token = session?.id_token;
  const { projectId } = useProject();
  const key = `overview:${projectId ?? "all"}`;
  const [data, setData] = useState<Overview | null>(() => readCache<Overview>(key) ?? null);
  const [findings, setFindings] = useState<Finding[] | null>(() => (projectId ? readCache<Finding[]>(`findings:${projectId}`) ?? null : null));
  const [projects, setProjects] = useState<Project[]>(() => readCache<Project[]>("projects") ?? []);
  const [usageWindow, setUsageWindow] = useState("all");
  const [usage, setUsage] = useState<UsageSummary | null>(null);
  const [hold, setHold] = useState<PrintHold>(null);

  useEffect(() => {
    if (!token) return;
    let alive = true;
    api.usage(token, usageWindow).then((r) => alive && setUsage(r)).catch(() => {});
    return () => {
      alive = false;
    };
  }, [token, usageWindow]);

  useLayoutEffect(() => {
    if (!token) return;
    setData(readCache<Overview>(key) ?? null);
    return swr<Overview>(key, () => api.overview(token, projectId), setData);
  }, [token, key, projectId]);

  useLayoutEffect(() => {
    if (!token) return;
    return swr<Project[]>("projects", () => api.listProjects(token), setProjects);
  }, [token]);

  useLayoutEffect(() => {
    if (!token || !projectId) {
      setFindings(null);
      return;
    }
    const k = `findings:${projectId}`;
    setFindings(readCache<Finding[]>(k) ?? null);
    return swr<Finding[]>(k, () => api.listFindings(token, projectId), setFindings);
  }, [token, projectId]);

  const project = projects.find((p) => p.id === projectId) || null;
  const list = useMemo(() => findings || [], [findings]);
  const state = useMemo(() => caseState(list), [list]);
  const exhibits = useMemo(() => exhibitMap(list), [list]);

  // Worst first: severity, then risk priority, then the order they were logged.
  const worst = useMemo(
    () =>
      [...list]
        .filter((f) => standingOf(f) !== "False Positive")
        .sort((a, b) => sevRank(a.severity) - sevRank(b.severity) || a.id - b.id)
        .slice(0, 6),
    [list]
  );

  // The print's marks: the three worst; a finding the evidence contradicts is struck.
  const marks: PrintMark[] | undefined = useMemo(() => {
    if (!worst.length) return undefined;
    return worst.slice(0, 3).map((f) => ({
      n: exhibitTag(exhibits.get(f.id)),
      title: String(f.title || "").slice(0, 30),
      out: standingOf(f) === "Contradicted",
    }));
  }, [worst, exhibits]);

  // The ridges carry this case's own evidence: the first lines of what was quoted.
  const evidence = useMemo(() => {
    const lines: string[] = [];
    for (const f of list) {
      for (const l of String(f.evidence || "").split("\n")) {
        const t = l.trim();
        if (t.length > 6) lines.push(t.slice(0, 90));
        if (lines.length > 60) break;
      }
      if (f.affected_url) lines.push(String(f.affected_url));
    }
    return Array.from(new Set(lines)).slice(0, 40);
  }, [list]);

  const standings = useMemo(() => {
    const c: Record<string, number> = {};
    for (const f of list) c[standingOf(f)] = (c[standingOf(f)] || 0) + 1;
    const known = STANDING_ORDER.filter((s) => c[s]).map((s) => ({ label: s, count: c[s] }));
    const other = Object.entries(c).filter(([s]) => !STANDING_ORDER.includes(s)).map(([label, count]) => ({ label, count }));
    return [...known, ...other];
  }, [list]);

  if (!data && (!projectId || !findings)) {
    return (
      <div className="animate-in grid gap-9">
        <Skeleton rows={6} />
      </div>
    );
  }

  const u = usage ?? data?.usage;
  const risk = data?.risk_priorities || {};
  const mapped = (data?.owasp_coverage || []).filter((r) => r.label !== "Unmapped (assign manually)");
  const unmapped = (data?.owasp_coverage || []).find((r) => r.label === "Unmapped (assign manually)");
  const waiting = state.total - state.adjudicated;

  // The next thing to do, in the order the custody line runs.
  const next: { href: string; label: string; primary?: boolean }[] = !projectId
    ? [
        { href: "/projects", label: "Open a project", primary: true },
        { href: "/analyzer", label: "Try the Analyzer" },
      ]
    : state.total === 0
    ? [
        { href: "/analyzer", label: "Examine evidence", primary: true },
        { href: "/import", label: "Import scanner output" },
      ]
    : waiting > 0
    ? [
        { href: "/findings", label: `Review ${waiting} waiting`, primary: true },
        { href: "/import", label: "Import more" },
      ]
    : [
        { href: "/reports", label: "Issue the report", primary: true },
        { href: "/retest", label: "Plan a retest" },
      ];

  const sentence = !projectId
    ? "No case is open. Pick one in the bar above, or open a new one; every page works against the case selected there."
    : state.total === 0
    ? "Nothing on the bench yet. Paste evidence into the Analyzer or bring in a scanner report to log the first exhibits."
    : `${state.total} finding${state.total === 1 ? "" : "s"} on the bench. ${
        state.adjudicated === state.total ? "All adjudicated" : `${state.adjudicated} adjudicated, ${waiting} waiting for review`
      }${state.critHigh ? `; ${state.critHigh} critical or high` : ""}${state.flagged ? `; ${state.flagged} carry verification flags` : ""}.`;

  return (
    <div className="animate-in grid gap-10">
      {/* The case, and its print. */}
      <section className="grid lg:grid-cols-[minmax(0,1fr)_320px] xl:grid-cols-[minmax(0,1fr)_380px] gap-x-14 gap-y-8 items-start">
        <div className="grid gap-5 min-w-0">
          <div className="flex items-center gap-3 flex-wrap">
            <span className="case-no !h-7 !text-[15px] !px-2.5">{caseNumber(projectId)}</span>
            {project?.client && <span className="text-[13px] text-muted">{project.client}</span>}
            {project?.scope && (
              <span className="font-mono text-[12px] text-muted truncate max-w-full" translate="no">
                {project.scope}
              </span>
            )}
          </div>
          <h1 className="text-[34px] sm:text-[44px] font-bold leading-[1.02] tracking-[-0.03em] max-w-[20ch] text-balance" style={{ fontStretch: "104%" }}>
            {(() => {
              // "Client - Scope" style names break with a dash at the start of a
              // line; set the part after the separator as the case's subtitle.
              const name = project?.name || "No case open";
              const m = name.match(/^(.+?)\s+[-\u2013\u2014|:]\s+(.+)$/);
              if (!m) return name;
              return (
                <>
                  {m[1]}
                  <span className="block text-text/45">{m[2]}</span>
                </>
              );
            })()}
          </h1>
          <p className="text-[16px] text-text/85 max-w-[60ch] leading-relaxed">{sentence}</p>
          <div className="flex flex-wrap gap-2.5">
            {next.map((n) => (
              <Link key={n.href} href={n.href} className={n.primary ? "btn h-10" : "btn-sm h-10 px-4"}>
                {n.label}
              </Link>
            ))}
          </div>
          {projectId && worst.length > 0 && (
            <div className="grid gap-1.5 mt-2">
              <div className="flex items-baseline gap-3">
                <h2 className="text-[15px] font-semibold">Worst first</h2>
                <span className="text-[12px] text-muted hidden sm:inline">Point at one to put the loupe on it.</span>
              </div>
              <ul className="bench divide-y divide-border/60" onMouseLeave={() => setHold(null)}>
                {worst.map((f, i) => (
                  <li key={f.id}>
                    <Link
                      href={`/findings?f=${f.id}`}
                      className={`flex items-center gap-3 py-2.5 px-3 transition-colors duration-150 min-w-0 ${hold === i ? "bg-raised" : "hover:bg-white/[0.025]"}`}
                      onMouseEnter={() => setHold(i < 3 ? i : null)}
                      onFocus={() => setHold(i < 3 ? i : null)}
                      onBlur={() => setHold(null)}
                    >
                      <span className="exhibit">{exhibitTag(exhibits.get(f.id))}</span>
                      <span className={`${sevClass(f.severity)} uppercase tracking-[0.04em] text-[11px] w-14 shrink-0`}>{sevShort(f.severity)}</span>
                      <span className="min-w-0 flex-1 truncate text-[14px]">{f.title}</span>
                      {i < 3 && <span className="lead-dot opacity-70" aria-label="Circled on the print" />}
                      <span className={`verdict-stamp shrink-0 hidden md:inline-flex w-28 justify-end ${STANDING_TEXT[standingOf(f)] || "text-muted"}`}>{standingWord(standingOf(f))}</span>
                    </Link>
                  </li>
                ))}
              </ul>
            </div>
          )}
          {(data?.qa_flags ?? 0) > 0 && (
            <Notice>
              {data!.qa_flags} finding{data!.qa_flags === 1 ? "" : "s"} carry verification flags &mdash; unverified
              evidence, severity disagreement, or prompt injection. Review before reporting.
            </Notice>
          )}
        </div>
        <div className="w-full max-w-[300px] sm:max-w-[380px] mx-auto lg:mx-0 lg:sticky lg:top-[calc(var(--custody-pin)+1.5rem)]">
          <LatentPrint
            hold={hold}
            marks={marks}
            evidence={evidence.length >= 4 ? evidence : undefined}
            label={
              marks
                ? `This case as a print: its three worst findings are circled (${marks.map((m) => m.title).join("; ")}); under the loupe its ridges are its own evidence.`
                : undefined
            }
          />
          <p className="mt-1 text-[12px] text-muted text-center lg:text-left">
            {marks ? "This case's print: its worst findings circled, its own evidence under the glass." : "A synthetic print until the case has findings."}
          </p>
        </div>
      </section>

      {projectId && state.total > 0 && (
        <ExploitWatch
          projectId={projectId}
          onChecked={() => {
            // Risk follows the watch, so the figures below are asked for again.
            swr<Overview>(key, () => api.overview(token, projectId), setData);
            swr<Finding[]>(`findings:${projectId}`, () => api.listFindings(token, projectId), setFindings);
          }}
        />
      )}

      {/* Where to start. */}
      <div className="grid gap-10">
        <Section title="Where the risk sits" note="Risk blends CVSS with exploit probability and environment. Severity is the raw rating.">
          <div className="grid lg:grid-cols-2 gap-x-14 gap-y-7 items-start">
            <div className="grid gap-6">
            <div className="flex flex-wrap gap-x-9 gap-y-3">
              <Figure label="Urgent" value={risk.Urgent ?? 0} tone="danger" />
              <Figure label="High" value={risk.High ?? 0} tone="high" />
              <Figure label="Moderate" value={risk.Moderate ?? 0} tone="warn" />
              <Figure label="Low" value={risk.Low ?? 0} />
            </div>
            <SeverityBar rows={data?.by_severity || []} />
            </div>
            {standings.length > 0 && (
              <div className="grid gap-2">
                <div className="text-[12px] text-muted">Standing</div>
                <div className="flex h-2 rounded-full overflow-hidden bg-white/5" role="img" aria-label={standings.map((s) => `${s.count} ${s.label}`).join(", ")}>
                  {standings.map((s) => (
                    <span key={s.label} className={`${STANDING_TONE[s.label] || "bg-muted/50"} grow-x`} style={{ width: `${(s.count / state.total) * 100}%` }} />
                  ))}
                </div>
                <div className="flex flex-wrap gap-x-4 gap-y-1 text-[12px] text-muted">
                  {standings.map((s) => (
                    <span key={s.label} className="flex items-center gap-1.5">
                      <span className={`w-2 h-2 rounded-sm ${STANDING_TONE[s.label] || "bg-muted/50"}`} aria-hidden="true" />
                      {standingWord(s.label)} <span className="text-text tabular-nums">{s.count}</span>
                    </span>
                  ))}
                </div>
              </div>
            )}
          </div>
        </Section>
      </div>

      {(data?.by_category || []).length > 1 && (
        <Section title="Categories" note={projectId ? "This case." : "Every case in the account."}>
          <div className="max-w-[640px]">
            <BarList rows={data?.by_category || []} />
          </div>
        </Section>
      )}

      <Section title="Framework coverage" note="Indicative mapping. Findings with no reliable signal stay unmapped rather than guessed.">
        <div className="grid xl:grid-cols-2 gap-x-14 gap-y-8 items-start">
          <div className="min-w-0">
            <div className="text-[12px] text-muted mb-3">OWASP Top 10:2025</div>
            <BarList rows={mapped} />
            {unmapped && (
              <p className="measure text-[12px] text-muted mt-3">
                <span className="text-text">{unmapped.count}</span> finding{unmapped.count === 1 ? "" : "s"} could not be mapped
                from the available signal and are left for manual assignment. A guessed category is worse than an absent one,
                because it looks authoritative in a report.
              </p>
            )}
          </div>
          <div className="min-w-0">
            <div className="text-[12px] text-muted mb-3">MITRE ATT&amp;CK, by tactic</div>
            <AttackStrip projectId={projectId} />
          </div>
        </div>
      </Section>

      {u && (
        <Section
          title="Model usage"
          note="The account's, across every case."
          actions={
            <div className="flex items-center gap-1.5">
              {([["1h", "1 h"], ["24h", "24 h"], ["7d", "7 d"], ["30d", "30 d"], ["all", "All"]] as const).map(([k, label]) => (
                <button key={k} onClick={() => setUsageWindow(k)} aria-pressed={usageWindow === k} className={`toggle ${usageWindow === k ? "is-on" : ""}`}>
                  {label}
                </button>
              ))}
            </div>
          }
        >
          <div className="flex flex-wrap gap-x-8 gap-y-2 mb-5">
            <Figure label="Calls" value={u.calls} />
            <Figure label="Total tokens" value={u.total_tokens} />
            <Figure label="Prompt" value={u.prompt_tokens} />
            <Figure label="Completion" value={u.completion_tokens} />
          </div>
          {u.by_model?.length > 0 && (
            <table className="w-full text-[13px] max-w-xl">
              <thead className="text-muted text-left border-b border-border">
                <tr>
                  <th className="font-normal text-[12px] pb-1.5">Model</th>
                  <th className="font-normal text-[12px] pb-1.5 text-right">Calls</th>
                  <th className="font-normal text-[12px] pb-1.5 text-right">Tokens</th>
                </tr>
              </thead>
              <tbody>
                {u.by_model.map((m) => (
                  <tr key={m.model} className="border-b border-border/40 last:border-0">
                    <td className="py-1.5 font-mono text-[12px]" translate="no">{m.model}</td>
                    <td className="py-1.5 text-right tabular-nums">{m.calls}</td>
                    <td className="py-1.5 text-right tabular-nums">{m.total_tokens.toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Section>
      )}
    </div>
  );
}

/** Rows and counts, ruled rather than boxed, with the share drawn in the row. */
