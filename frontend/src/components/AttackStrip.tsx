"use client";
import { useEffect, useState } from "react";
import { useSession } from "next-auth/react";
import { api } from "@/lib/api";
import { AttackCoverage } from "@/lib/types";

/**
 * ATT&CK coverage, by tactic.
 *
 * Ordered by attack phase rather than by finding count. Sorting by frequency would
 * put Discovery above Initial Access almost always, since information-disclosure
 * findings outnumber everything -- and a kill chain out of order tells a reader
 * nothing.
 *
 * The caveat is printed rather than left implicit. Web weaknesses map imperfectly
 * onto a framework built for post-compromise endpoint behaviour, and a mapping
 * shown without that reads as more precise than it is.
 */
export default function AttackStrip({ projectId }: { projectId: number | null }) {
  const { data: session } = useSession();
  const token = session?.id_token;
  const [data, setData] = useState<AttackCoverage | null>(null);

  useEffect(() => {
    if (!token || !projectId) {
      setData(null);
      return;
    }
    let alive = true;
    api
      .attackCoverage(token, projectId)
      .then((r) => alive && setData(r))
      .catch(() => alive && setData(null));
    return () => {
      alive = false;
    };
  }, [token, projectId]);

  if (!projectId) {
    return (
      <p className="text-sm text-muted">
        Pick a project above.
      </p>
    );
  }
  if (!data) return <p className="text-sm text-muted">Loading coverage…</p>;
  if (data.tactics.length === 0) {
    return (
      <p className="measure text-sm text-muted">
        None mapped yet.
      </p>
    );
  }

  const max = Math.max(...data.tactics.map((t) => t.count), 1);

  return (
    <div className="grid gap-4">
      <div className="grid">
        {data.tactics.map((t) => (
          <div key={t.tactic} className="ledger-row grid sm:grid-cols-[11rem_minmax(0,1fr)] gap-x-5 gap-y-1.5 items-start">
            <div className="grid gap-1.5 min-w-0 pt-[3px]">
              <span className="flex items-baseline justify-between gap-2 min-w-0">
                <span className="text-[13px] truncate">{t.tactic_name}</span>
                <span className="text-[13px] tabular-nums shrink-0">{t.count}</span>
              </span>
              <span className="block h-[3px] bg-white/[0.06] overflow-hidden">
                <span className="grow-x block h-full bg-bone/60" style={{ width: `${Math.max(3, (t.count / max) * 100)}%` }} />
              </span>
            </div>
            <span className="flex flex-wrap gap-1.5">
              {t.techniques.map((e) => (
                <span key={e.id} className="chip" title={e.name}>
                  {e.id}
                  {e.count > 1 && <span className="text-muted"> &times;{e.count}</span>}
                </span>
              ))}
            </span>
          </div>
        ))}
      </div>

      {data.unmapped > 0 && <p className="text-[12px] text-muted"><span className="text-text">{data.unmapped}</span> not mapped</p>}
    </div>
  );
}
