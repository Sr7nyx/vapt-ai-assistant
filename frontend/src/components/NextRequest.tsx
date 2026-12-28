"use client";
import { useEffect, useState } from "react";
import { useSession } from "next-auth/react";
import { api } from "@/lib/api";
import { AnswerReading, NextPlan } from "@/lib/types";
import CopyButton from "./CopyButton";
import { useToast } from "./Toast";

/**
 * The request that would settle a finding held for review, and a place for the
 * answer.
 *
 * The answer is read first and recorded only when the person says so: the check
 * decides what the evidence shows, the person decides that it goes on file.
 */

const OUTCOME: Record<AnswerReading["outcome"], { word: string; tone: string }> = {
  proven: { word: "This proves it", tone: "text-accent" },
  disproven: { word: "This disproves it", tone: "text-danger" },
  open: { word: "This does not settle it", tone: "text-warn" },
};

const SESSION = "<SESSION>";

const STATUS_WORD: Record<string, string> = { "False Positive": "False positive", "Need Review": "Needs review" };

function Expect({ label, tone, children }: { label: string; tone: string; children?: string }) {
  if (!children) return null;
  return (
    <div className="grid sm:grid-cols-[104px_1fr] gap-x-3 text-[13px] leading-relaxed">
      <dt className={`font-semibold ${tone}`}>{label}</dt>
      <dd className="text-text/90">{children}</dd>
    </div>
  );
}

export default function NextRequest({ findingId, onRecorded }: { findingId: number; onRecorded: () => void }) {
  const { data: session } = useSession();
  const token = session?.id_token;
  const { notify } = useToast();
  const [plan, setPlan] = useState<NextPlan | null>(null);
  const [failed, setFailed] = useState("");
  const [blanks, setBlanks] = useState<Record<string, string>>({});
  const [answers, setAnswers] = useState<string[]>([]);
  const [reading, setReading] = useState<AnswerReading | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState<"" | "read" | "record">("");
  const [round, setRound] = useState(0);

  useEffect(() => {
    if (!token) return;
    let live = true;
    api
      .nextRequest(token, findingId)
      .then((p) => {
        if (!live) return;
        setPlan(p);
        setAnswers(p.available ? p.steps.map(() => "") : []);
        setReading(null);
        setError("");
      })
      .catch((e) => live && setFailed((e as Error).message));
    return () => {
      live = false;
    };
  }, [token, findingId, round]);

  if (failed) return <p className="text-[13px] text-muted">The next request could not be loaded: {failed}</p>;
  if (!plan) return <div className="h-24 rounded-md bg-white/[0.03] animate-pulse" aria-label="Working out the next request" />;
  if (!plan.available) return <p className="text-[14px] leading-relaxed measure">{plan.reason}</p>;

  // Filled in as it is typed, so what is copied is what gets sent.
  const fill = (text: string) =>
    Object.entries(blanks).reduce((t, [k, v]) => (v.trim() ? t.split(k).join(v.trim()) : t), text);
  const open = plan.blanks.filter((b) => !blanks[b.name]?.trim());
  const many = plan.steps.length > 1;

  const send = async (record: boolean) => {
    setBusy(record ? "record" : "read");
    setError("");
    try {
      // The session itself stays on this page: the evidence only says that one was used.
      const told = blanks[SESSION]?.trim() ? { ...blanks, [SESSION]: "filled in" } : blanks;
      const r = await api.answerNext(token, findingId, { asset: plan.asset, answers, blanks: told, record });
      if (!record) {
        setReading(r);
        return;
      }
      notify(r.decides ? `Recorded. Now ${STATUS_WORD[r.status] || r.status}` : "Kept as evidence", "success");
      setRound((n) => n + 1);
      onRecorded();
    } catch (e) {
      setReading(null);
      setError((e as Error).message);
    } finally {
      setBusy("");
    }
  };

  const change = (i: number, value: string) => {
    setAnswers(answers.map((a, n) => (n === i ? value : a)));
    // A reading belongs to the text it read.
    setReading(null);
    setError("");
  };

  return (
    <div className="grid gap-5">
      <div className="grid gap-1">
        <p className="text-[14px] leading-relaxed measure">{plan.why}</p>
        {plan.assets > 1 && (
          <p className="text-[13px] text-muted">
            Asset {plan.asset + 1} of {plan.assets}: <span className="font-mono text-[12px] break-all" translate="no">{plan.asset_label}</span>
          </p>
        )}
        {plan.caution && <p className="text-[13px] text-warn">{plan.caution}</p>}
      </div>

      {plan.blanks.length > 0 && (
        <div className="grid sm:grid-cols-2 gap-3">
          {plan.blanks.map((b) => (
            <label key={b.name} className="grid gap-1 content-between">
              <span className="text-[13px] text-muted leading-snug">
                {b.means}{b.name === SESSION && ". It stays on this page and is not saved"}
              </span>
              <input
                className="input font-mono text-[13px]"
                value={blanks[b.name] || ""}
                placeholder={b.name}
                autoComplete="off"
                spellCheck={false}
                onChange={(e) => {
                  setBlanks({ ...blanks, [b.name]: e.target.value });
                  setReading(null);
                }}
              />
            </label>
          ))}
        </div>
      )}

      <ol className="grid gap-4">
        {plan.steps.map((s, i) => {
          const request = fill(s.request);
          return (
            <li key={i} className="bench">
              <div className="bench-bar justify-between">
                <span className="text-[13px] font-medium">
                  {many && <span className="exhibit mr-2.5">{i + 1}</span>}
                  {s.label}
                </span>
                {/* Burp reads CRLF; a request pasted with bare newlines is sent that way. */}
                <CopyButton text={request.replace(/\r?\n/g, "\r\n")} label="Copy request" />
              </div>
              <pre className="px-3 py-2.5 font-mono text-[12px] leading-relaxed whitespace-pre-wrap break-all max-h-64 overflow-auto pane-scroll" translate="no">{request.trimEnd()}</pre>
              {s.note && <p className="px-3 pb-2.5 text-[12.5px] text-muted leading-relaxed">{s.note}</p>}
              <div className="bench-foot">
                <label className="grid gap-1.5">
                  <span className="text-[12px] text-muted">Response</span>
                  <textarea
                    className="input font-mono text-[12px] min-h-[92px]"
                    value={answers[i] || ""}
                    onChange={(e) => change(i, e.target.value)}
                    placeholder={"Paste the server's full response, starting with HTTP/1.1 200 OK"}
                    spellCheck={false}
                  />
                </label>
              </div>
            </li>
          );
        })}
      </ol>
      <p className="text-[12.5px] text-muted -mt-2">
        Paste the request into Burp Repeater, for <span className="font-mono" translate="no">{plan.scheme}://{plan.host}</span>. Nothing is sent from this page.
      </p>

      <dl className="grid gap-2">
        <Expect label="Proves it" tone="text-accent">{plan.proves}</Expect>
        <Expect label="Disproves it" tone="text-danger">{plan.disproves}</Expect>
        <Expect label="Stays open" tone="text-warn">{plan.undecided}</Expect>
      </dl>

      {error && <p role="alert" className="text-[13px] text-danger">{error}</p>}

      {reading ? (
        <div className="grid gap-3 border-t border-border pt-4" role="status">
          <div className="grid gap-1">
            <p className={`text-[18px] font-semibold tracking-[-0.01em] ${OUTCOME[reading.outcome].tone}`}>{OUTCOME[reading.outcome].word}</p>
            <p className="text-[14px] leading-relaxed measure">{reading.summary}</p>
            {reading.outcome === "disproven" && !reading.decides && reading.assets > 1 && (
              <p className="text-[13px] text-muted">This asset is clear. The finding stays open until the others are checked too.</p>
            )}
          </div>
          <div className="flex flex-wrap gap-2">
            <button className={reading.outcome === "open" ? "btn-sm" : "btn"} disabled={!!busy} onClick={() => send(true)}>
              {busy === "record" ? "Recording\u2026" : reading.decides ? `Record as ${STATUS_WORD[reading.status] || reading.status}` : "Keep as evidence"}
            </button>
            <button className="btn-sm" disabled={!!busy} onClick={() => setReading(null)}>Change the response</button>
          </div>
        </div>
      ) : (
        <div className="flex flex-wrap items-center gap-3">
          <button className="btn" disabled={!!busy || answers.some((a) => !a.trim())} onClick={() => send(false)}>
            {busy === "read" ? "Reading\u2026" : many ? "Read the responses" : "Read the response"}
          </button>
          {open.length > 0 && <span className="text-[13px] text-muted">Fill in {open.map((b) => b.name).join(" and ")} before you copy.</span>}
        </div>
      )}
    </div>
  );
}
