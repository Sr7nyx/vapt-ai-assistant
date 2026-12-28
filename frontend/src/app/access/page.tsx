"use client";
import Link from "next/link";
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { useSession } from "next-auth/react";
import { api } from "@/lib/api";
import { invalidate, readCache, swr } from "@/lib/cache";
import { AccessCell, AccessFlag, AccessMatrix, AccessRole, AccessRow, AccessTexts } from "@/lib/types";
import { useProject } from "@/lib/ProjectContext";
import { useToast } from "@/components/Toast";
import { useSelection } from "@/hooks/useSelection";
import { MasterCheckbox, RowCheckbox, SelectionBar } from "@/components/SelectionBar";
import { Skeleton } from "@/components/Loading";
import PageHead from "@/components/PageHead";
import CopyButton from "@/components/CopyButton";
import { motionReduced } from "@/lib/motion";
import AccessCapture from "@/components/AccessCapture";

/**
 * The access matrix.
 *
 * One column per account, one row per request. The eye should land on the cells
 * where an account got in and should not have, so everything that went as expected
 * is quiet: colour is spent only on a break (red) and on something to decide (amber).
 */

const FILTERS: { key: string; label: string; flags: AccessFlag[] | null }[] = [
  { key: "all", label: "All", flags: null },
  { key: "broken", label: "Broken", flags: ["broken", "check"] },
  { key: "look", label: "Worth a look", flags: ["look"] },
  { key: "open", label: "Not settled", flags: ["open"] },
  { key: "fine", label: "Nothing wrong", flags: ["refused", "shared", "holds"] },
];

const WORD: Record<AccessCell["state"], string> = {
  in: "Got in", refused: "Refused", missing: "Not found", redirect: "Redirected", error: "Error", shell: "Frame only", none: "Not tried",
};

function cellTone(c: AccessCell, row: AccessRow): string {
  if (c.breaks === "proven") return "text-danger";
  if (c.breaks === "check") return "text-warn";
  if (row.flag === "look" && (c.match === "same" || c.match === "similar")) return "text-warn";
  if (c.state === "in") return "text-text";
  return "text-muted/70";
}

/** Shape says what happened, so the matrix reads without colour: filled got in,
 *  barred was refused, a ring is neither, a dot was not tried. */
function Mark({ state }: { state: AccessCell["state"] }) {
  return (
    <svg width="14" height="14" viewBox="0 0 14 14" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true" className="shrink-0">
      {state === "in" ? <rect x="1.5" y="1.5" width="11" height="11" fill="currentColor" />
        : state === "refused" ? <><rect x="1.5" y="1.5" width="11" height="11" /><path d="M2 12 12 2" /></>
        : state === "none" ? <circle cx="7" cy="7" r="1.2" fill="currentColor" stroke="none" />
        : state === "shell" ? <rect x="1.5" y="1.5" width="11" height="11" strokeDasharray="2.5 2" />
        : <circle cx="7" cy="7" r="4.7" />}
    </svg>
  );
}

function policyOptions(roles: AccessRole[]): { value: string; label: string }[] {
  const admins = roles.filter((r) => r.level === "admin").map((r) => r.name);
  const users = roles.filter((r) => r.level === "user");
  return [
    ...(admins.length ? [{ value: "admin", label: `Only ${admins.join(" and ")}` }] : []),
    // Whose record it is matters once there are two ordinary accounts to tell apart.
    ...(users.length > 1 ? users.map((u) => ({ value: `only:${u.id}`, label: `Only ${u.name}${admins.length ? ` and ${admins.join(" and ")}` : ""}` })) : []),
    { value: "user", label: "Anyone signed in" },
    { value: "guest", label: "Everyone" },
  ];
}

const address = (r: AccessRow) => r.path + (r.query ? `?${r.query}` : "");

function RowDetail({ row, roles, projectId, token, busy, onPolicy }: {
  row: AccessRow; roles: AccessRole[]; projectId: number; token?: string; busy: boolean; onPolicy: (policy: string) => Promise<void>;
}) {
  // The answer shows at once; the matrix follows when the server has worked it out.
  const [picked, setPicked] = useState<string | null>(null);
  const policy = picked ?? row.policy;
  const pick = (p: string) => {
    setPicked(p);
    onPolicy(p).finally(() => setPicked(null));
  };
  const [texts, setTexts] = useState<AccessTexts | null>(null);
  useEffect(() => {
    let live = true;
    setTexts(null);
    api.accessRow(token, projectId, row.row).then((t) => live && setTexts(t)).catch(() => live && setTexts({}));
    return () => {
      live = false;
    };
  }, [token, projectId, row.row]);

  const tone = row.flag === "broken" ? "text-danger" : row.flag === "check" || row.flag === "look" ? "text-warn" : "text-text";
  const source = texts && (texts[row.reference] || Object.values(texts)[0]);
  return (
    <div className="grid grid-cols-[minmax(0,1fr)] gap-6">
      <div className="grid gap-2">
        <p className="font-mono text-[13px] break-all leading-relaxed" translate="no"><span className="text-accent">{row.method}</span> {address(row)}</p>
        <p className="font-mono text-[12px] text-muted break-all" translate="no">{row.host}</p>
        <p className={`text-[15px] font-semibold leading-snug ${tone}`}>{row.note}</p>
      </div>

      <fieldset className="grid gap-1.5" disabled={busy}>
        <legend className="text-[14px] font-semibold mb-2">Who is this meant for?</legend>
        {policyOptions(roles).map((o) => (
          <label key={o.value} className={`flex items-center gap-2.5 rounded border px-3 py-2 text-[14px] cursor-pointer transition-colors duration-150 has-[:focus-visible]:ring-2 has-[:focus-visible]:ring-accent/60 ${policy === o.value ? "border-accent/70 bg-accent/[0.05]" : "border-border hover:border-[#3a423c]"}`}>
            <input type="radio" name={`policy-${row.row}`} className="accent-[rgb(var(--phosphor))]" checked={policy === o.value} onChange={() => pick(o.value)} />
            {o.label}
          </label>
        ))}
        {policy && <button type="button" className="text-[13px] text-muted hover:text-text justify-self-start mt-1" onClick={() => pick("")}>Clear this answer</button>}
      </fieldset>

      <div className="grid gap-2">
        <h3 className="text-[14px] font-semibold">What each account got</h3>
        <ul className="bench divide-y divide-border/60">
          {roles.map((r) => {
            const c = row.cells[String(r.id)];
            const t = texts?.[String(r.id)];
            return (
              <li key={r.id} className="px-3 py-2.5 grid gap-1">
                <div className="flex items-center gap-2.5">
                  <span className={cellTone(c, row)}><Mark state={c.state} /></span>
                  <span className="text-[14px] font-medium">{r.name}</span>
                  {c.status > 0 && <span className="ml-auto text-[12px] text-muted tabular-nums">{c.status}</span>}
                </div>
                <p className="text-[13px] text-muted leading-relaxed">{c.why}.</p>
                {t && (
                  <details>
                    <summary className="text-[13px] text-muted cursor-pointer hover:text-text">Request and response</summary>
                    <pre className="mt-2 font-mono text-[11.5px] leading-relaxed whitespace-pre-wrap break-all max-h-72 overflow-auto pane-scroll" translate="no">{`${t.request}\n${t.response}`}</pre>
                  </details>
                )}
                {c.state === "none" && source && (
                  <div className="pt-1"><CopyButton text={source.request.replace(/\[session of [^\]]*\]/g, `<session of ${r.name}>`).replace(/\r?\n/g, "\r\n")} label="Copy request to send" /></div>
                )}
              </li>
            );
          })}
        </ul>
      </div>
    </div>
  );
}

const EMPTY: AccessMatrix = { roles: [], rows: [], counts: {} };

export default function AccessPage() {
  const { data: session } = useSession();
  const token = session?.id_token;
  const { projectId } = useProject();
  const { notify } = useToast();
  const cacheKey = `access:${projectId}`;
  const [data, setData] = useState<AccessMatrix | null>(() => readCache<AccessMatrix>(cacheKey) ?? null);
  const [adding, setAdding] = useState(false);
  const [filter, setFilter] = useState("all");
  const [openRow, setOpenRow] = useState("");
  const [busy, setBusy] = useState(false);

  useLayoutEffect(() => {
    if (!token || !projectId) return;
    setData(readCache<AccessMatrix>(cacheKey) ?? null);
    setOpenRow("");
    return swr<AccessMatrix>(cacheKey, () => api.access(token, projectId), setData);
  }, [token, projectId, cacheKey]);

  const { roles, rows, counts } = data || EMPTY;
  const shown = useMemo(() => {
    const flags = FILTERS.find((f) => f.key === filter)?.flags;
    return flags ? rows.filter((r) => flags.includes(r.flag)) : rows;
  }, [rows, filter]);
  const sel = useSelection(shown, (r) => r.row);
  const current = rows.find((r) => r.row === openRow) || shown[0];
  const broken = counts.broken || 0;

  // On a narrow screen the details are under the list, out of sight: go to them.
  const side = useRef<HTMLElement>(null);
  const openDetail = (key: string) => {
    setOpenRow(key);
    if (window.matchMedia("(max-width: 1279px)").matches) {
      requestAnimationFrame(() => side.current?.scrollIntoView({ behavior: motionReduced() ? "auto" : "smooth", block: "start" }));
    }
  };

  const take = (m: AccessMatrix) => {
    invalidate(cacheKey);
    setData(m);
  };

  const mark = async (keys: string[], policy: string) => {
    if (!projectId || !keys.length) return;
    setBusy(true);
    try {
      const m = await api.accessPolicy(token, projectId, keys, policy);
      // The row being looked at stays open even though marking it moves it in the list.
      if (current) setOpenRow(current.row);
      take(m);
      if (keys.length > 1) sel.clear();
    } catch (e) {
      notify((e as Error).message, "error");
    } finally {
      setBusy(false);
    }
  };

  const file = async () => {
    if (!projectId) return;
    setBusy(true);
    try {
      const r = await api.accessFindings(token, projectId);
      invalidate("overview");
      invalidate("findings:");
      invalidate("retest:");
      const made = [r.committed && `${r.committed} finding${r.committed === 1 ? "" : "s"} added`, r.updated && `${r.updated} extended`].filter(Boolean).join(", ");
      notify(made ? `${made}. See Findings` : "Already on file", "success");
    } catch (e) {
      notify((e as Error).message, "error");
    } finally {
      setBusy(false);
    }
  };

  const remove = async (r: AccessRole) => {
    if (!projectId || !confirm(`Remove ${r.name} and everything it received from this matrix? Findings already on file stay.`)) return;
    try {
      take(await api.accessRemove(token, projectId, r.id));
    } catch (e) {
      notify((e as Error).message, "error");
    }
  };

  const head = (
    <PageHead
      title="Access"
      actions={roles.length > 0 && <>
        {broken > 0 && <button className="btn" onClick={file} disabled={busy}>Put {broken} proven on file</button>}
        <button className="btn-sm h-10 px-4" onClick={() => setAdding(true)}>Add account</button>
      </>}
    >
      The same requests from different accounts, side by side. You say who a page is meant for; code proves who got in anyway.
    </PageHead>
  );
  const capture = adding && projectId && (
    <AccessCapture
      projectId={projectId}
      taken={roles}
      onClose={() => setAdding(false)}
      onDone={(m, name) => {
        setAdding(false);
        take({ roles: m.roles, rows: m.rows, counts: m.counts });
        notify(`${name}: ${m.added} request${m.added === 1 ? "" : "s"} read${m.skipped ? `, ${m.skipped} images, scripts and repeats left out` : ""}`, "success");
      }}
    />
  );

  if (!projectId) return <div className="grid gap-8">{head}<p className="text-[14px] text-muted">Pick a project in the bar above to compare its accounts.</p></div>;
  if (!data) return <div className="grid gap-8">{head}<Skeleton rows={6} /></div>;

  if (!roles.length) {
    return (
      <div className="grid gap-8">
        {head}
        <div className="grid lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)] gap-x-14 gap-y-8 items-start max-w-[1100px]">
          <ol className="grid gap-5">
            {[
              ["Browse as an administrator", "Open the pages and actions that matter. In Burp, select them in Proxy history and choose Save items. In a browser, record them in the Network tab and export a HAR."],
              ["Send the same requests as someone else", "Repeat them with the session of an ordinary account, then with no session. Two ordinary accounts also show whether one can read the other\u2019s records."],
              ["Add one file per account", "The requests are lined up, and the answers compared by their content, not only by their status code."],
            ].map(([t, d], i) => (
              <li key={t} className="flex gap-4">
                <span className="exhibit shrink-0">{i + 1}</span>
                <span className="grid gap-1">
                  <span className="text-[15px] font-semibold">{t}</span>
                  <span className="text-[14px] text-muted leading-relaxed">{d}</span>
                </span>
              </li>
            ))}
          </ol>
          <div className="bench p-6 grid gap-4 justify-items-start">
            <p className="text-[17px] font-semibold leading-snug text-balance">Scanners miss this, because nothing in a single answer looks wrong.</p>
            <p className="text-[14px] text-muted leading-relaxed">A page is only a problem because of who received it. This is how IDOR and missing role checks are found.</p>
            <button className="btn h-11" onClick={() => setAdding(true)}>Add the first account</button>
          </div>
        </div>
        {capture}
      </div>
    );
  }

  const cols = `minmax(230px,1fr) repeat(${roles.length}, minmax(104px,128px))`;
  const missing = rows.filter((r) => roles.some((x) => r.cells[String(x.id)].state === "none") && r.method === "GET").map((r) => `${r.scheme}://${r.host}${address(r)}`);

  return (
    <div className="grid gap-6">
      {head}
      {roles.length === 1 && (
        <p className="text-[14px]">
          {roles[0].name} is in. Now send the same requests from another account and add that.{" "}
          {missing.length > 0 && <span className="inline-block align-middle ml-1"><CopyButton text={missing.join("\n")} label={`Copy ${missing.length} addresses`} /></span>}
        </p>
      )}
      <div className="grid xl:grid-cols-[minmax(0,1fr)_380px] gap-8 items-start">
        <section className="min-w-0 grid gap-3" aria-label="Access matrix">
          <SelectionBar count={sel.count} noun="request" onClear={sel.clear}>
            <label className="flex items-center gap-2 text-[13px]">
              Meant for
              <select className="input !py-1 !w-auto text-[13px]" value="" disabled={busy} onChange={(e) => mark(sel.selectedItems.map((r) => r.row), e.target.value === "clear" ? "" : e.target.value)}>
                <option value="" disabled>Choose</option>
                {policyOptions(roles).map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
                <option value="clear">Clear the answer</option>
              </select>
            </label>
          </SelectionBar>
          <div className="bench">
            <div className="bench-bar">
              {FILTERS.map((f) => {
                const n = f.flags ? f.flags.reduce((a, k) => a + (counts[k] || 0), 0) : rows.length;
                return (
                  <button key={f.key} className={`bench-tab ${filter === f.key ? "is-on" : ""}`} aria-pressed={filter === f.key} onClick={() => setFilter(f.key)} disabled={!n && f.key !== filter}>
                    {f.label} <span className="tabular-nums text-muted">{n}</span>
                  </button>
                );
              })}
            </div>
            <div className="overflow-x-auto pane-scroll">
              <div role="table" aria-label="Requests by account" className="min-w-max">
                <div role="row" className="grid items-end border-b border-border/80 text-[13px]" style={{ gridTemplateColumns: cols }}>
                  <div role="columnheader" className="px-3 py-2.5 sticky left-0 bg-[#090b0a] z-[1]">
                    <MasterCheckbox allSelected={sel.allSelected} someSelected={sel.someSelected} onToggle={sel.toggleAll} label={`${shown.length} request${shown.length === 1 ? "" : "s"}`} />
                  </div>
                  {roles.map((r) => (
                    <div role="columnheader" key={r.id} className="px-2 py-2.5 group min-w-0">
                      <div className="flex items-center gap-1 min-w-0">
                        <span className="font-semibold truncate" title={r.name}>{r.name}</span>
                        <button onClick={() => remove(r)} aria-label={`Remove ${r.name}`} className="shrink-0 w-6 h-6 -my-1 grid place-items-center text-muted opacity-0 group-hover:opacity-100 focus-visible:opacity-100 hover:text-danger">&#215;</button>
                      </div>
                      <div className="text-[11.5px] text-muted">{r.level === "admin" ? "Administrator" : r.level === "user" ? "Signed in" : "Not signed in"}</div>
                    </div>
                  ))}
                </div>
                {shown.length === 0 && <p className="px-3 py-6 text-[14px] text-muted">Nothing here.</p>}
                {shown.map((row) => {
                  const on = current?.row === row.row;
                  return (
                    <div role="row" key={row.row} className={`grid items-stretch border-b border-border/50 last:border-b-0 cursor-pointer transition-colors duration-150 ${on ? "bg-raised" : "hover:bg-white/[0.02]"}`} style={{ gridTemplateColumns: cols }} onClick={() => openDetail(row.row)}>
                      <div role="cell" className={`flex items-start gap-3 px-3 py-2.5 min-w-0 max-w-[62vw] sm:max-w-none sticky left-0 z-[1] ${on ? "bg-raised" : "bg-[#090b0a]"}`}>
                        <RowCheckbox checked={sel.isSelected(row.row)} onToggle={() => sel.toggle(row.row)} label={`Select ${row.method} ${row.path}`} />
                        <button className="min-w-0 text-left grid gap-0.5" aria-current={on ? "true" : undefined}>
                          <span className="font-mono text-[12.5px] break-all leading-snug" translate="no">
                            <span className={row.method === "GET" ? "text-muted" : "text-accent"}>{row.method}</span> {address(row)}
                          </span>
                          {row.policy && <span className="text-[12px] text-muted">{policyOptions(roles).find((o) => o.value === row.policy)?.label}</span>}
                        </button>
                      </div>
                      {roles.map((r) => {
                        const c = row.cells[String(r.id)];
                        return (
                          <div role="cell" key={r.id} title={c.why} className={`flex items-center gap-2 px-2 py-2.5 text-[12.5px] ${cellTone(c, row)} ${c.breaks === "proven" ? "bg-danger/[0.09] font-semibold" : ""}`}>
                            <Mark state={c.state} />
                            <span className="leading-tight">{WORD[c.state]}</span>
                          </div>
                        );
                      })}
                    </div>
                  );
                })}
              </div>
            </div>
          </div>
          {broken > 0 && <p className="text-[13px] text-muted">Proven rows go on file as findings, with both answers as evidence. They then appear in <Link href="/findings" className="text-text underline underline-offset-2 hover:text-accent">Findings</Link>.</p>}
        </section>
        <aside ref={side} className="min-w-0 scroll-mt-20 xl:sticky xl:top-[calc(var(--custody-pin)+1rem)] xl:max-h-[calc(100vh-var(--custody-pin)-2rem)] xl:overflow-y-auto pane-scroll" aria-label="Selected request">
          {current && <RowDetail key={current.row} row={current} roles={roles} projectId={projectId} token={token} busy={busy} onPolicy={(p) => mark([current.row], p)} />}
        </aside>
      </div>
      {capture}
    </div>
  );
}
