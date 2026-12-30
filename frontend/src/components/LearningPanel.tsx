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
        <div className="text-[12px] font-medium text-muted mb-2">Reviewer accuracy</div>
        {reviewers.length === 0 ? (
          <p className="measure text-sm text-muted">
            No reviews yet.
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
            <p className="text-[12px] text-muted mt-3">Trusted at {Math.round(reviewers[0].bar * 100)}% and above.</p>
          </>
        )}
      </div>

      <div>
        <div className="text-[12px] font-medium text-muted mb-2">Confidence against your rulings</div>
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
      </div>

      <div>
        <div className="text-[12px] font-medium text-muted mb-2">
          Past rulings given to the reviewer
        </div>
        <p className="measure text-sm mb-2">
          {data.precedents.adjudicated}
        </p>
      </div>

      <div>
        <div className="text-[12px] font-medium text-muted mb-2">
          Checked by code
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
      </div>

      <div>
        <div className="text-[12px] font-medium text-muted mb-2">Skipped after three false positives</div>
        {data.priors.length === 0 ? (
          <p className="measure text-sm text-muted">
            None yet.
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
          </>
        )}
      </div>
    </div>
  );
}
