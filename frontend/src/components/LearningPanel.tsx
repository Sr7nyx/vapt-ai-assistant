"use client";
import { useEffect, useState } from "react";
import { useSession } from "next-auth/react";
import { api } from "@/lib/api";
import { LearningSummary } from "@/lib/types";

/**
 * What the system has learned from being corrected.
 *
 * Deliberately not called "AI learning". No model is trained here: this reads
 * decisions the operator already made and reports two things -- whether the
 * verdict engine's confidence means what it claims, and which finding classes have
 * been dismissed often enough that re-reviewing them is waste.
 *
 * Saying that plainly is more defensible than implying the model improves, and it
 * happens to be the more interesting claim.
 */
export default function LearningPanel() {
  const { data: session } = useSession();
  const token = session?.id_token;
  const [data, setData] = useState<LearningSummary | null>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    if (!token) return;
    let alive = true;
    api
      .learningSummary(token)
      .then((r) => alive && setData(r))
      .catch(() => alive && setFailed(true));
    return () => {
      alive = false;
    };
  }, [token]);

  if (failed) return <p className="text-sm text-muted">Could not load.</p>;
  if (!data) return <p className="text-sm text-muted">Loading…</p>;

  const cal = data.calibration;
  const reliable = cal.buckets.filter((b) => b.reliable);

  const reviewers = data.reviewers || [];

  return (
    <div className="grid gap-6">
      <div>
        <div className="text-[12px] font-medium text-muted mb-2">Review models on known-answer checks</div>
        {reviewers.length === 0 ? (
          <p className="measure text-sm text-muted">
            No review has run yet. Before a review model&apos;s opinion may decide anything, it answers questions whose
            answers are already known; its record builds here.
          </p>
        ) : (
          <>
            <div className="grid max-w-xl">
              {reviewers.map((r) => (
                <div key={r.model} className="ledger-row grid grid-cols-[minmax(0,1fr)_7rem_auto] gap-4 items-center">
                  <span className="font-mono text-[12.5px] truncate" translate="no" title={r.model}>{r.model}</span>
                  <span className="text-[13px] tabular-nums text-right">
                    {r.passed} of {r.total}
                    <span className="text-muted"> · {Math.round(r.rate * 100)}%</span>
                  </span>
                  <span
                    className={`verdict-stamp justify-end w-24 ${r.standing === "trusted" ? "text-accent" : r.standing === "not trusted" ? "text-danger" : "text-warn"}`}
                  >
                    {r.standing === "trusted" ? "Trusted" : r.standing === "not trusted" ? "Not trusted" : "Warming up"}
                  </span>
                </div>
              ))}
            </div>
            <p className="measure text-[12px] text-muted mt-3">
              A model&apos;s opinions decide a finding only when it passes every known-answer check in the run and, past{" "}
              {reviewers[0].min_checks} checks, its record stays at or above {Math.round(reviewers[0].bar * 100)}%. A model
              below that is still asked, and its reasoning is shown, but it decides nothing.
            </p>
          </>
        )}
      </div>

      <div>
        <div className="text-[12px] font-medium text-muted mb-2">Confidence calibration</div>
        <p className="measure text-sm mb-3">{cal.verdict}</p>

        {reliable.length > 0 && (
          <table className="w-full max-w-lg text-sm">
            <thead>
              <tr className="text-left text-muted border-b border-border">
                <th className="font-normal text-[12px] pb-1.5">Claimed</th>
                <th className="font-normal text-[12px] pb-1.5">Upheld</th>
                <th className="font-normal text-[12px] pb-1.5 text-right">Cases</th>
              </tr>
            </thead>
            <tbody>
              {reliable.map((b) => (
                <tr key={b.claimed} className="border-b border-border/40 last:border-0">
                  <td className="py-1.5 tabular-nums">{b.claimed.toFixed(1)}</td>
                  <td className="py-1.5 tabular-nums">
                    <span className={Math.abs(b.gap) > 0.15 ? "text-warn" : "text-accent"}>
                      {(b.observed * 100).toFixed(0)}%
                    </span>
                  </td>
                  <td className="py-1.5 text-right tabular-nums text-muted">{b.n}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}

        <p className="measure text-xs text-muted mt-3">
          Measured against {cal.corrections} correction{cal.corrections === 1 ? "" : "s"} you have
          made across {data.findings_considered} findings. A bucket with fewer than eight cases is
          left out rather than shown as a rate &mdash; a confidence figure derived from three
          findings is worse than none.
        </p>
      </div>

      <div>
        <div className="text-[12px] font-medium text-muted mb-2">
          Precedents shown to the reviewer
        </div>
        <p className="measure text-sm mb-2">
          {data.precedents.useful
            ? `${data.precedents.adjudicated} adjudicated findings across ${data.precedents.classes} classes are available as context.`
            : `Only ${data.precedents.adjudicated} findings have been adjudicated so far.`}
        </p>
        <p className="measure text-xs text-muted">
          When a finding is reviewed, the most similar findings you have already ruled on are put
          in the prompt with what you decided and why. No model is retrained &mdash; the reviewer
          simply sees your past judgments, and gets better at them as the history grows. Only
          adjudicated findings are used: showing the model its own earlier guess is how it talks
          itself into the same mistake twice.
        </p>
      </div>

      <div>
        <div className="text-[12px] font-medium text-muted mb-2">
          Verifier coverage
        </div>
        <p className="measure text-sm mb-3">{data.gaps.recommendation}</p>
        {data.gaps.gaps.length > 0 && (
          <table className="w-full max-w-2xl text-sm table-fixed">
            <thead>
              <tr className="text-left text-muted border-b border-border">
                <th className="font-normal text-[12px] pb-1.5">Class</th>
                <th className="font-normal text-[12px] pb-1.5 text-right w-28">
                  Uncovered
                </th>
              </tr>
            </thead>
            <tbody>
              {data.gaps.gaps.map((g) => (
                <tr key={g.class} className="border-b border-border/40 last:border-0">
                  <td className="py-1.5 pr-3 truncate">{g.title}</td>
                  <td className="py-1.5 text-right tabular-nums text-warn">{g.unclaimed}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <p className="measure text-xs text-muted mt-3">
          Classes no deterministic check claims, ranked by how many findings a new verifier would
          reach. A class a verifier claimed but could not settle is left out &mdash; that is thin
          evidence, not missing code. Overall {(data.gaps.coverage * 100).toFixed(0)}% of findings
          are settled mechanically.
        </p>
      </div>

      <div>
        <div className="text-[12px] font-medium text-muted mb-2">Learned priors</div>
        {data.priors.length === 0 ? (
          <p className="measure text-sm text-muted">
            No class has been dismissed often enough yet. After a class is marked a false positive
            three times, imports flag it and skip the review call rather than paying to be told
            again.
          </p>
        ) : (
          <>
            <ul className="grid gap-1.5 max-w-2xl">
              {data.priors.map((p) => (
                <li key={p.title} className="flex items-baseline gap-3 text-sm">
                  <span className="flex-1 min-w-0 truncate">{p.title}</span>
                  <span className="text-xs text-danger shrink-0 tabular-nums">
                    {p.dismissed} dismissed
                  </span>
                  {p.upheld > 0 && (
                    <span className="text-xs text-muted shrink-0 tabular-nums">
                      {p.upheld} upheld
                    </span>
                  )}
                </li>
              ))}
            </ul>
            <p className="measure text-xs text-muted mt-3">
              Imports flag these and skip the review call. Nothing is hidden &mdash; the finding
              still appears and still commits, it just no longer costs a reasoning call to be told
              what you have already decided three times.
            </p>
          </>
        )}
      </div>
    </div>
  );
}
