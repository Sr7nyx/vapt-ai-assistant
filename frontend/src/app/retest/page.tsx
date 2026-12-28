"use client";
import { useCallback, useEffect, useLayoutEffect, useMemo, useState } from "react";
import { useSession } from "next-auth/react";
import { api } from "@/lib/api";
import { swr, readCache, invalidate } from "@/lib/cache";
import { Finding, RetestCampaign, RetestCandidate } from "@/lib/types";
import { useProject } from "@/lib/ProjectContext";
import { useToast } from "@/components/Toast";
import PageHead from "@/components/PageHead";
import Pipeline, { PipeRow } from "@/components/analyzer/Pipeline";
import { exhibitMap, exhibitTag, sevIndex } from "@/lib/exhibits";
import { sevClass, sevShort } from "@/components/Severity";
import { Skeleton } from "@/components/Loading";
import RetestModal from "@/components/RetestModal";
import RetestNow from "@/components/RetestNow";

/**
 * Retest rounds.
 *
 * Retest data existed per finding, and there was no way to run a retest as a piece
 * of work: a tester opened findings one at a time and had to remember what they had
 * covered. This is the round as an activity -- what is left, what came back, and
 * what a client can be told.
 *
 * A round is derived from the findings rather than stored, so nothing here can drift
 * out of step with the findings it describes.
 */

const OUTCOME_TONE: Record<string, string> = {
  Fixed: "text-accent",
  "Partially Fixed": "text-warn",
  Open: "text-warn",
  Regressed: "text-danger",
  "Accepted Risk": "text-muted",
};


const STATUS_TONE: Record<string, string> = {
  Confirmed: "text-accent",
  "Need Review": "text-warn",
  "False Positive": "text-danger",
  "Accepted Risk": "text-info",
};
const STATUS_WORD: Record<string, string> = { "Need Review": "Needs review", "False Positive": "False positive", "Accepted Risk": "Accepted risk" };

export default function RetestPage() {
  const { data: session } = useSession();
  const token = session?.id_token;
  const { projectId } = useProject();
  const { notify } = useToast();

  const [data, setData] = useState<RetestCampaign | null>(null);
  const [loading, setLoading] = useState(false);
  const [round, setRound] = useState<number | undefined>(undefined);
  const [target, setTarget] = useState<RetestCandidate | null>(null);
  const [checking, setChecking] = useState<RetestCandidate | null>(null);
  const [findings, setFindings] = useState<Finding[]>(() => (projectId ? readCache<Finding[]>(`findings:${projectId}`) ?? [] : []));

  // Exhibit numbers come from the case's findings, the same rule as everywhere.
  useLayoutEffect(() => {
    if (!token || !projectId) return;
    const k = `findings:${projectId}`;
    return swr<Finding[]>(k, () => api.listFindings(token, projectId), setFindings);
  }, [token, projectId]);
  const exhibits = useMemo(() => exhibitMap(findings), [findings]);

  // Keyed by project AND round: switching rounds must not show the previous
  // round's outcomes from cache while the right ones arrive.
  const cacheKey = projectId ? `retest:${projectId}:${round ?? "latest"}` : "";

  const load = useCallback(() => {
    if (!token || !projectId) {
      setData(null);
      return;
    }
    // A recorded outcome changes the campaign AND the findings it derives from.
    invalidate("retest:");
    invalidate(`findings:${projectId}`);
    return swr<RetestCampaign>(cacheKey, () => api.retestCampaign(token, projectId, round), (value) => {
      setData(value);
      setLoading(false);
    });
  }, [token, projectId, round, cacheKey]);

  useLayoutEffect(() => {
    if (!token || !projectId) {
      setData(null);
      setLoading(false);
      return;
    }
    setLoading(!readCache<RetestCampaign>(cacheKey));
    return swr<RetestCampaign>(cacheKey, () => api.retestCampaign(token, projectId, round), (value) => {
      setData(value);
      setLoading(false);
    });
  }, [token, projectId, round, cacheKey]);

  const head = (
    <PageHead title="Retest">
      A round of retesting as one piece of work: what is still open, what came back, and what the client can be told.
      Derived from each finding&rsquo;s retest history, so it cannot drift out of step with the findings.
    </PageHead>
  );

  if (!projectId) {
    return (
      <div className="grid gap-8">
        {head}
        <p className="text-[14px] text-muted">Pick a project in the bar above to see its retest rounds.</p>
      </div>
    );
  }

  if (loading && !data) {
    return (
      <div className="grid gap-8">
        {head}
        <Skeleton rows={5} />
      </div>
    );
  }
  if (!data) return null;

  const d = data.delta;
  const nothingToDo = data.total === 0;

  const record = async (payload: {
    retest_status: string;
    retester: string;
    retest_date: string;
    retest_evidence: string;
    note: string;
  }) => {
    if (!target) return;
    try {
      await api.retestFinding(token, target.id, payload);
      notify(`Recorded: ${target.title} — ${payload.retest_status}`, "success");
      setTarget(null);
      load();
    } catch (e) {
      notify((e as Error).message, "error");
    }
  };

  const outstanding = [...data.outstanding].sort((x, y) => sevIndex(x.severity) - sevIndex(y.severity) || x.id - y.id);
  const tally = (k: string) => data.tested.filter((t) => t.outcome === k).length;
  const rows: PipeRow[] = [
    {
      key: "covered",
      label: "Retested",
      state: nothingToDo ? "skipped" : data.covered === data.total ? "done" : data.covered ? "active" : "pending",
      detail: nothingToDo ? "Nothing open to retest" : `${data.covered} of ${data.total} \u00b7 ${data.coverage_pct}% of the round`,
      extra: !nothingToDo && (
        <span className="block h-1 mt-2 rounded-full bg-white/5 overflow-hidden">
          <span className="grow-x block h-full rounded-full bg-accent/70" style={{ width: `${data.coverage_pct}%` }} />
        </span>
      ),
    },
    {
      key: "fixed",
      label: "Fixed",
      state: tally("Fixed") ? "done" : "pending",
      detail: `${tally("Fixed")} \u00b7 ${d.remediation_pct}% of what was retested`,
    },
    {
      key: "open",
      label: "Still open",
      state: tally("Open") + tally("Partially Fixed") ? "warn" : "pending",
      detail: `${tally("Open")} open \u00b7 ${tally("Partially Fixed")} partially fixed`,
    },
    {
      key: "regressed",
      label: "Regressed",
      state: d.regressed.length ? "failed" : "pending",
      detail: d.regressed.length ? `${d.regressed.length} closed before, and back` : "None came back",
    },
    {
      key: "accepted",
      label: "Accepted risk",
      state: tally("Accepted Risk") ? "done" : "pending",
      detail: `${tally("Accepted Risk")}`,
    },
  ];

  const tag = (id: number) => exhibitTag(exhibits.get(id));

  return (
    <div className="grid gap-8">
      {head}
      <div className="page-grid">
        <section className="min-w-0 grid gap-8" aria-label="Retest worklist">
          {d.regressed.length > 0 && (
            <div className="grid gap-2">
              <h2 className="text-[15px] font-semibold text-danger">Regressed</h2>
              <p className="text-[13px] text-muted">Previously closed, and back. This matters more than a finding that was never fixed.</p>
              <ul className="bench divide-y divide-border/60">
                {d.regressed.map((r) => (
                  <li key={r.id} className="flex items-center gap-3 px-3 py-2.5">
                    <span className="exhibit">{tag(r.id)}</span>
                    <span className={`${sevClass(r.severity)} uppercase tracking-[0.04em] text-[11px] w-16 shrink-0`}>{sevShort(r.severity)}</span>
                    <span className="flex-1 min-w-0 truncate text-[14px]">{r.title}</span>
                    <span className="text-[12px] text-muted shrink-0">{r.date}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}

          {nothingToDo ? (
            <p className="text-[14px] text-muted">Nothing to retest. Every finding in this project is closed, or none has been committed yet.</p>
          ) : outstanding.length > 0 ? (
            <div className="grid gap-2">
              <div className="flex items-baseline gap-3">
                <h2 className="text-[15px] font-semibold">Still to retest</h2>
                <span className="text-[13px] text-muted">{outstanding.length} open in this round, worst first.</span>
              </div>
              <ul className="bench divide-y divide-border/60">
                {outstanding.map((c) => (
                  <li key={c.id} className="row-act flex items-center gap-3 px-3 py-2.5 min-w-0">
                    <span className="exhibit">{tag(c.id)}</span>
                    <span className={`${sevClass(c.severity)} uppercase tracking-[0.04em] text-[11px] w-16 shrink-0 hidden sm:inline`}>{sevShort(c.severity)}</span>
                    <span className="flex-1 min-w-0">
                      <span className="block truncate text-[14px]">{c.title}</span>
                      {c.affected_url && (
                        <span className="block truncate font-mono text-[11px] text-muted" translate="no">{c.affected_url}</span>
                      )}
                    </span>
                    <span className={`verdict-stamp shrink-0 hidden md:inline-flex ${STATUS_TONE[c.status || ""] || "text-muted"}`}>{STATUS_WORD[c.status || ""] || c.status}</span>
                    <button className="btn-sm row-act-btn shrink-0" onClick={() => setChecking(c)} aria-label={`Retest ${c.title} now`}>
                      Retest now
                    </button>
                    <button className="btn-sm row-act-btn shrink-0" onClick={() => setTarget(c)} aria-label={`Record outcome for ${c.title}`}>
                      <span className="hidden sm:inline">Record outcome</span>
                      <span className="sm:hidden">Record</span>
                    </button>
                  </li>
                ))}
              </ul>
            </div>
          ) : (
            <p className="text-[14px] text-accent">Every finding in this round has an outcome recorded.</p>
          )}

          {data.tested.length > 0 && (
            <div className="grid gap-2">
              <h2 className="text-[15px] font-semibold">Recorded this round</h2>
              <ul className="bench divide-y divide-border/60">
                {data.tested.map((t) => (
                  <li key={t.id} className="flex items-center gap-3 px-3 py-2.5 min-w-0">
                    <span className="exhibit">{tag(t.id)}</span>
                    <span className="flex-1 min-w-0 truncate text-[14px]">{t.title}</span>
                    <span className="text-[12px] text-muted shrink-0 hidden md:inline">
                      {t.date}
                      {t.retester ? ` \u00b7 ${t.retester}` : ""}
                    </span>
                    <span className={`verdict-stamp ${OUTCOME_TONE[t.outcome] || "text-muted"}`}>{t.outcome}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </section>

        <aside className="side-panel grid gap-6 min-w-0">
          <Pipeline
            title={`Round ${data.round}`}
            clock={false}
            rows={rows}
            active={null}
            elapsed={0}
            log={[]}
            done
            failed={false}
            aside={
              data.known_rounds.length > 1 ? (
                <div className="flex items-center gap-1">
                  {data.known_rounds.map((r) => (
                    <button key={r.round} onClick={() => setRound(r.round)} aria-pressed={r.round === data.round} className={`toggle ${r.round === data.round ? "is-on" : ""}`}>
                      R{r.round}
                    </button>
                  ))}
                </div>
              ) : undefined
            }
          />
          <p className="text-[12px] text-muted">
            Remediation is measured against what was retested in this round, not against every finding, so an incomplete
            round is not reported as a poor remediation rate.
          </p>
        </aside>
      </div>

      {checking && <RetestNow findingId={checking.id} projectId={projectId} title={checking.title} onRecorded={load} onClose={() => setChecking(null)} />}
      {target && <RetestModal title={target.title} onSubmit={record} onClose={() => setTarget(null)} />}
    </div>
  );
}
