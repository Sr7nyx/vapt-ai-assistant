"use client";
import { useCallback, useEffect, useState } from "react";
import { useSession } from "next-auth/react";
import { api } from "@/lib/api";
import { invalidate } from "@/lib/cache";
import { RetestPreview, RetestRun } from "@/lib/types";
import Modal from "./Modal";
import { Spinner } from "./Loading";
import { useToast } from "./Toast";

/**
 * Retest now.
 *
 * Three moments, in order: what will be sent, what came back, and whether it goes
 * on record. Nothing leaves the server before the second, and nothing changes on
 * the finding before the third.
 */

const RESULT: Record<string, { word: string; tone: string }> = {
  fixed: { word: "Fixed", tone: "text-accent" },
  open: { word: "Still there", tone: "text-danger" },
  partial: { word: "Partly fixed", tone: "text-warn" },
  unknown: { word: "Can\u2019t tell", tone: "text-warn" },
  unreachable: { word: "Can\u2019t reach it", tone: "text-muted" },
};

function ScopeAsk({ host, projectId, onAdded }: { host: string; projectId: number; onAdded: () => void }) {
  const { data: session } = useSession();
  const { notify } = useToast();
  const [sure, setSure] = useState(false);
  const [busy, setBusy] = useState(false);
  const add = async () => {
    setBusy(true);
    try {
      await api.addToScope(session?.id_token, projectId, host, sure);
      invalidate("projects");
      onAdded();
    } catch (e) {
      notify((e as Error).message, "error");
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="rounded border border-warn/35 bg-warn/[0.05] p-3 grid gap-2.5">
      <p className="text-[14px]">
        <span className="font-mono text-[13px] break-all" translate="no">{host}</span> is not in this project&rsquo;s scope, so nothing is sent to it.
      </p>
      <label className="flex items-start gap-2.5 text-[13px] cursor-pointer">
        <input type="checkbox" className="mt-[3px] accent-[rgb(var(--phosphor))]" checked={sure} onChange={(e) => setSure(e.target.checked)} />
        I have written permission to test this host.
      </label>
      <button className="btn-sm justify-self-start" disabled={!sure || busy} onClick={add}>{busy ? "Adding\u2026" : "Add to scope"}</button>
    </div>
  );
}

export default function RetestNow({ findingId, projectId, title, onRecorded, onClose }: {
  findingId: number; projectId: number; title: string; onRecorded: () => void; onClose: () => void;
}) {
  const { data: session } = useSession();
  const token = session?.id_token;
  const { notify } = useToast();
  const [plan, setPlan] = useState<RetestPreview | null>(null);
  const [run, setRun] = useState<RetestRun | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState<"" | "send" | "record">("");

  const load = useCallback(() => {
    if (!token) return;
    api.retestPreview(token, findingId).then(setPlan).catch((e) => setError((e as Error).message));
  }, [token, findingId]);
  useEffect(load, [load]);

  const ready = plan?.requests.filter((r) => r.in_scope) || [];

  const send = async () => {
    setBusy("send");
    setError("");
    try {
      setRun(await api.retestRun(token, findingId));
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy("");
    }
  };
  const record = async () => {
    if (!run) return;
    setBusy("record");
    try {
      const r = await api.retestRecord(token, findingId, run.run);
      invalidate("overview");
      invalidate("retest:");
      invalidate("findings:");
      notify(`Retest recorded (${r.retest_status})`, "success");
      onRecorded();
      onClose();
    } catch (e) {
      setError((e as Error).message);
      setBusy("");
    }
  };

  const verdict = run && RESULT[run.outcome];
  return (
    <Modal
      title="Retest now"
      onClose={onClose}
      footer={
        run ? (
          <>
            <button className="btn-sm" onClick={send} disabled={!!busy}>{busy === "send" ? "Sending\u2026" : "Send again"}</button>
            {run.records_as ? (
              <button className="btn" onClick={record} disabled={!!busy}>{busy === "record" ? "Recording\u2026" : `Record as ${run.records_as}`}</button>
            ) : (
              <button className="btn" onClick={onClose}>Close</button>
            )}
          </>
        ) : plan?.available ? (
          <>
            <button className="btn-sm" onClick={onClose}>Cancel</button>
            <button className="btn" onClick={send} disabled={!!busy || !ready.length}>
              {busy === "send" ? <span className="flex items-center gap-2"><Spinner /> Sending</span> : ready.length > 1 ? `Send ${ready.length} requests` : "Send request"}
            </button>
          </>
        ) : (
          <button className="btn-sm" onClick={onClose}>Close</button>
        )
      }
    >
      <div className="grid grid-cols-[minmax(0,1fr)] gap-4">
        <p className="text-[14px] text-muted">{title}</p>
        {error && <p role="alert" className="text-[14px] text-danger">{error}</p>}
        {!plan && !error && <p className="flex items-center gap-2 text-[14px] text-muted"><Spinner /> Working out what to send</p>}

        {plan && !plan.available && <p className="text-[14px] leading-relaxed">{plan.reason}</p>}

        {plan?.available && !run && (
          <>
            {plan.out_of_scope.map((h) => <ScopeAsk key={h} host={h} projectId={projectId} onAdded={load} />)}
            <div className="grid gap-2">
              <h3 className="text-[13px] font-semibold">What will be sent</h3>
              <ul className="bench divide-y divide-border/60">
                {plan.requests.map((r) => (
                  <li key={r.asset} className={`px-3 py-2.5 grid gap-1 ${r.in_scope ? "" : "opacity-50"}`}>
                    <p className="font-mono text-[12px] break-all" translate="no"><span className="text-accent">{r.method}</span> {r.url}</p>
                    {r.headers.map((h) => <p key={h} className="font-mono text-[12px] text-muted break-all" translate="no">{h}</p>)}
                    {r.note && <p className="text-[12.5px] text-warn">{r.note}</p>}
                  </li>
                ))}
              </ul>
            </div>
            {plan.skipped.length > 0 && (
              <div className="grid gap-1 text-[13px]">
                <h3 className="font-semibold">Not checked</h3>
                {plan.skipped.map((s) => <p key={s.where} className="text-muted"><span className="font-mono text-[12px] break-all" translate="no">{s.where}</span>: {s.reason}</p>)}
              </div>
            )}
            <p className="text-[13px] text-muted leading-relaxed">
              Sent from the vapt.console server without any login, and logged on this finding. If it looks fixed, it is sent a second time to be sure.
              The site sees the caller as <span className="font-mono text-[12px]" translate="no">vapt.console-retest</span>.
            </p>
          </>
        )}

        {run && verdict && (
          <div className="grid gap-4" role="status">
            <div className="grid gap-1">
              <p className={`text-[24px] font-semibold tracking-[-0.02em] ${verdict.tone}`}>{verdict.word}</p>
              <p className="text-[14px] leading-relaxed">{run.summary}</p>
              {run.outcome === "unreachable" && (
                <p className="text-[13px] text-muted leading-relaxed">
                  Test it from your own machine with the commands in the retest guide, then use Record retest.
                </p>
              )}
            </div>
            <ul className="grid gap-2">
              {run.results.map((r, i) => (
                <li key={i} className="bench">
                  <div className="bench-bar">
                    <span className={`text-[13px] font-semibold ${RESULT[r.outcome].tone}`}>{RESULT[r.outcome].word}</span>
                    <span className="font-mono text-[12px] text-muted min-w-0 break-all flex-1" translate="no">{r.url}</span>
                    {r.status > 0 && <span className="text-[12px] text-muted tabular-nums">{r.status} in {r.ms} ms</span>}
                  </div>
                  {run.results.length > 1 && <p className="px-3 pt-2.5 text-[13px]">{r.summary}</p>}
                  {r.tls_note && <p className="px-3 pt-2.5 text-[12.5px] text-warn">{r.tls_note} Read anyway, since nothing secret is sent.</p>}
                  {r.evidence && (
                    <details className="px-3 py-2.5">
                      <summary className="text-[13px] text-muted cursor-pointer hover:text-text">Request and response</summary>
                      <pre className="mt-2 font-mono text-[11.5px] leading-relaxed whitespace-pre-wrap break-all max-h-72 overflow-auto pane-scroll" translate="no">{r.evidence}</pre>
                    </details>
                  )}
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>
    </Modal>
  );
}
