"use client";
import { ReactNode, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { useSession } from "next-auth/react";
import { api } from "@/lib/api";
import { invalidate, swr, readCache } from "@/lib/cache";
import { useProject } from "@/lib/ProjectContext";
import { Finding } from "@/lib/types";
import { sevClass, sevRank } from "@/components/Severity";
import { useToast } from "@/components/Toast";
import { Skeleton } from "@/components/Loading";
import FindingEditor from "@/components/FindingEditor";
import RetestModal from "@/components/RetestModal";
import MultiSelect from "@/components/MultiSelect";
import ReviewPanel from "@/components/ReviewPanel";
import AuditTrail from "@/components/AuditTrail";
import RetestGuide from "@/components/RetestGuide";
import VerdictStamp from "@/components/VerdictStamp";
import { useSelection } from "@/hooks/useSelection";
import { MasterCheckbox, RowCheckbox, SelectionBar } from "@/components/SelectionBar";
import { AssetCell, InstanceList } from "@/components/Instances";
import { isMerged } from "@/lib/instances";
import { standingOf } from "@/lib/standing";
import { OPEN_FINDING } from "@/lib/watch";
import { IntelLines } from "@/components/ExploitWatch";
import RetestNow from "@/components/RetestNow";
import NextRequest from "@/components/NextRequest";
import { captureLift, liftPending, playLift, STAMP_AFTER_LIFT } from "@/lib/lift";

const SEV_ORDER = ["Critical", "High", "Medium", "Low", "Informational"];
const RISK_ORDER = ["Urgent", "High", "Moderate", "Low"];

/** Not decided yet, so there may be a request that would decide it. */
const HELD = new Set(["Need Review", "Draft", "Needs More Evidence", "Likely Valid"]);

const STANDING_TONE: Record<string, string> = {
  Confirmed: "text-accent",
  "False Positive": "text-danger",
  Contradicted: "text-danger",
};

/** One line instead of five chips: where the finding stands, whether a check
 *  backed it, and how many verification flags it carries. */
function Standing({ f }: { f: Finding }) {
  const s = standingOf(f);
  const checked = f._verification?.status === "CONFIRMED";
  const flags = f._review?.warnings?.length || 0;
  const conf = f._verdict && s === f._verdict.resolved_status && s !== "Need Review" && f._verdict.confidence > 0
    ? ` ${Math.round(f._verdict.confidence * 100)}%` : "";
  return (
    <span className="flex items-center gap-2 text-[12px] whitespace-nowrap">
      <span className={`font-semibold ${STANDING_TONE[s] || "text-muted"}`} title={f._verdict?.rationale}>
        {s === "Contradicted" ? "Contradicted" : s}
        <span className="font-normal opacity-75 tabular-nums">{conf}</span>
      </span>
      {checked && (
        <span className="flex items-center gap-1 text-accent/90" title={f._verification?.summary}>
          <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
            <path d="M5 12.5 10 17 19 7" />
          </svg>
          checked
        </span>
      )}
      {f._intel?.some((i) => i.kev) && <span className="text-danger">exploited</span>}
      {flags > 0 && (
        <span className="text-warn" title={f._review?.warnings.join("; ")}>
          {flags} flag{flags > 1 ? "s" : ""}
        </span>
      )}
    </span>
  );
}

function useWide(query = "(min-width: 1280px)") {
  const [wide, setWide] = useState(false);
  useEffect(() => {
    const m = window.matchMedia(query);
    const on = () => setWide(m.matches);
    on();
    m.addEventListener("change", on);
    return () => m.removeEventListener("change", on);
  }, [query]);
  return wide;
}

export default function FindingsPage() {
  const { data: session } = useSession();
  const token = session?.id_token;
  const { projectId } = useProject();
  const { notify } = useToast();
  const wide = useWide();

  const [findings, setFindings] = useState<Finding[]>([]);
  const [loading, setLoading] = useState(false);
  // The open finding is in the URL (?f=), so it can be linked, bookmarked and
  // survives a reload. history.replaceState keeps it out of the back stack.
  const [openId, setOpenId] = useState<number | null>(null);
  const [historyFor, setHistoryFor] = useState<number | null>(null);
  const [guideFor, setGuideFor] = useState<number | null>(null);
  const [bulkBusy, setBulkBusy] = useState(false);
  const [editing, setEditing] = useState<Record<string, unknown> | null>(null);
  const [retesting, setRetesting] = useState<Finding | null>(null);
  const [checking, setChecking] = useState<Finding | null>(null);
  const [sevF, setSevF] = useState<string[]>([]);
  const [statusF, setStatusF] = useState<string[]>([]);
  const [catF, setCatF] = useState<string[]>([]);

  useEffect(() => {
    const f = Number(new URLSearchParams(window.location.search).get("f"));
    if (f) setOpenId(f);
  }, []);
  const open = useCallback((id: number | null) => {
    if (id) captureLift(id);
    setOpenId(id);
    const url = new URL(window.location.href);
    if (id) url.searchParams.set("f", String(id));
    else url.searchParams.delete("f");
    window.history.replaceState(null, "", url.pathname + url.search);
  }, []);

  // A link to a finding followed while this page is already open.
  useEffect(() => {
    const go = (e: Event) => open((e as CustomEvent<number>).detail);
    window.addEventListener(OPEN_FINDING, go);
    return () => window.removeEventListener(OPEN_FINDING, go);
  }, [open]);

  const cacheKey = projectId ? `findings:${projectId}` : "";

  const load = useCallback(() => {
    if (!token || !projectId) {
      setFindings([]);
      return;
    }
    invalidate(cacheKey);
    return swr<Finding[]>(cacheKey, () => api.listFindings(token, projectId), (value) => {
      setFindings(value);
      setLoading(false);
    });
  }, [token, projectId, cacheKey]);

  useLayoutEffect(() => {
    if (!token || !projectId) {
      setFindings([]);
      setLoading(false);
      return;
    }
    setLoading(!readCache<Finding[]>(cacheKey));
    return swr<Finding[]>(cacheKey, () => api.listFindings(token, projectId), (value) => {
      setFindings(value);
      setLoading(false);
    });
  }, [token, projectId, cacheKey]);

  // Exhibit numbers follow the order findings were logged, so a number keeps
  // meaning the same finding while the list is filtered or re-sorted.
  const exhibit = useMemo(() => {
    const m = new Map<number, number>();
    [...findings].sort((a, b) => a.id - b.id).forEach((f, i) => m.set(f.id, i + 1));
    return m;
  }, [findings]);

  // Worst first. The list used to arrive in database order, which put
  // informational noise at the top and the criticals at the bottom.
  const sorted = useMemo(
    () =>
      [...findings].sort(
        (a, b) =>
          sevRank(a.severity) - sevRank(b.severity) ||
          (RISK_ORDER.indexOf(a._assessment?.risk?.priority || "") + 9) % 9 -
            (RISK_ORDER.indexOf(b._assessment?.risk?.priority || "") + 9) % 9 ||
          String(a.title).localeCompare(String(b.title))
      ),
    [findings]
  );

  const save = async (f: Record<string, unknown>) => {
    try {
      if (f.id) {
        await api.updateFinding(token, f.id as number, f);
        notify("Finding updated", "success");
      } else if (projectId) {
        await api.createFinding(token, projectId, f);
        notify("Finding added", "success");
      }
      invalidate("overview");
      invalidate("retest:");
      setEditing(null);
      load();
    } catch (e) {
      notify((e as Error).message, "error");
    }
  };

  const del = async (id: number) => {
    if (!confirm("Delete this finding? This cannot be undone.")) return;
    try {
      await api.deleteFinding(token, id);
      invalidate("overview");
      invalidate("retest:");
      notify("Finding deleted", "success");
      if (openId === id) open(null);
      load();
    } catch (e) {
      notify((e as Error).message, "error");
    }
  };

  const sevOptions = SEV_ORDER.filter((s) => findings.some((f) => f.severity === s));
  const statusOptions = Array.from(new Set(findings.map((f) => f.status).filter(Boolean))) as string[];
  const catOptions = Array.from(new Set(findings.map((f) => f.category as string).filter(Boolean)));

  const shown = sorted.filter(
    (f) =>
      (sevF.length === 0 || sevF.includes(f.severity)) &&
      (statusF.length === 0 || statusF.includes(f.status || "")) &&
      (catF.length === 0 || catF.includes((f.category as string) || ""))
  );

  const sel = useSelection(shown, (f) => f.id);

  // On a wide screen the detail pane is always occupied: with nothing chosen,
  // the worst finding is shown, which is where an examiner would start anyway.
  const current = shown.find((f) => f.id === openId) || (wide ? shown[0] : undefined);

  const deleteSelected = async () => {
    const ids = sel.selectedItems.map((f) => f.id);
    if (ids.length === 0) return;
    if (!confirm(`Delete ${ids.length} finding(s)? This cannot be undone.`)) return;
    setBulkBusy(true);
    try {
      const r = await api.bulkDeleteFindings(token, ids);
      invalidate("overview");
      invalidate("retest:");
      notify(`Deleted ${r.deleted} finding(s)`, "success");
      sel.clear();
      load();
    } catch (e) {
      notify((e as Error).message, "error");
    } finally {
      setBulkBusy(false);
    }
  };

  const mergeSelected = async () => {
    const items = sel.selectedItems;
    if (items.length < 2) return;
    const titles = new Set(items.map((f) => String(f.title || "").trim().toLowerCase()));
    const note = titles.size > 1 ? " They have different titles; the first one\u2019s title and text are kept." : "";
    if (!confirm(`Merge ${items.length} findings into one, keeping \u201c${items[0].title}\u201d?${note} The others are deleted; their hosts, URLs and evidence move to the kept finding.`)) return;
    setBulkBusy(true);
    try {
      const r = await api.mergeFindings(token, items.map((f) => f.id));
      invalidate("overview");
      invalidate("findings:");
      invalidate("retest:");
      notify(`Merged ${r.merged + 1} findings into one with ${r.instances} instance(s)`, "success");
      sel.clear();
      load();
    } catch (e) {
      notify((e as Error).message, "error");
    } finally {
      setBulkBusy(false);
    }
  };

  const tag = (f: Finding) => String(exhibit.get(f.id) || 0).padStart(2, "0");

  const list = (
    <div className="min-w-0">
      <div className="flex flex-wrap items-center gap-2 mb-3">
        <MultiSelect placeholder="Severity" options={sevOptions} selected={sevF} onChange={setSevF} />
        <MultiSelect placeholder="Status" options={statusOptions} selected={statusF} onChange={setStatusF} />
        <MultiSelect placeholder="Category" options={catOptions} selected={catF} onChange={setCatF} />
      </div>

      <div className="flex items-center justify-between gap-3 py-2 border-b border-border text-[12px] text-muted">
        <MasterCheckbox
          allSelected={sel.allSelected}
          someSelected={sel.someSelected}
          onToggle={sel.toggleAll}
          label={`${shown.length} of ${findings.length}`}
        />
        <span>Worst first</span>
      </div>

      <SelectionBar count={sel.count} noun="finding" onClear={sel.clear}>
        {sel.count > 1 && (
          <button className="btn-sm" onClick={mergeSelected} disabled={bulkBusy}>
            Merge selected
          </button>
        )}
        <button className="btn-sm-danger" onClick={deleteSelected} disabled={bulkBusy}>
          {bulkBusy ? "Deleting\u2026" : "Delete selected"}
        </button>
      </SelectionBar>

      {loading ? (
        <div className="pt-3"><Skeleton rows={6} /></div>
      ) : shown.length === 0 ? (
        <p className="py-6 text-sm text-muted">
          {findings.length === 0
            ? "No findings in this project yet. Run the Analyzer or import a scanner report to log the first exhibits."
            : "No findings match these filters. Clear a filter to see more."}
        </p>
      ) : (
        <ul className="divide-y divide-border/70" role="list">
          {shown.map((f) => {
            const on = current?.id === f.id;
            return (
              <li key={f.id} className={`relative flex items-start gap-3 py-3 pl-1 pr-2 transition-colors duration-150 ${on ? "bg-raised" : "hover:bg-white/[0.025]"}`}>
                <span className="pt-0.5">
                  <RowCheckbox checked={sel.isSelected(f.id)} onToggle={() => sel.toggle(f.id)} label={`Select ${f.title}`} />
                </span>
                <button
                  className="flex-1 min-w-0 text-left grid gap-1 focus-visible:outline-offset-4"
                  onClick={() => open(f.id)}
                  aria-current={on ? "true" : undefined}
                >
                  <span className="flex items-start gap-2.5 min-w-0">
                    <span className="exhibit" data-lift={`tag-${f.id}`} aria-label={`Exhibit ${exhibit.get(f.id)}`}>{tag(f)}</span>
                    <span className="min-w-0">
                      <span className={`${sevClass(f.severity)} uppercase tracking-[0.04em] text-[11px] mr-2`}>{f.severity}</span>
                      <span data-lift={`title-${f.id}`} className={`text-[14px] leading-snug ${on ? "text-text font-semibold" : "text-text/95 font-medium"} break-words`}>{f.title}</span>
                    </span>
                  </span>
                  <span className="flex flex-wrap items-center gap-x-3 gap-y-1 pl-[54px] min-w-0">
                    <Standing f={f} />
                    <span className="min-w-0 max-w-full overflow-hidden">
                      <AssetCell f={f as unknown as Record<string, unknown>} />
                    </span>
                  </span>
                </button>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );

  const detail = current && (
    <FindingDetail
      key={current.id}
      f={current}
      ex={tag(current)}
      guideOpen={guideFor === current.id}
      onGuide={() => setGuideFor(guideFor === current.id ? null : current.id)}
      historyOpen={historyFor === current.id}
      onHistory={() => setHistoryFor(historyFor === current.id ? null : current.id)}
      onEdit={() => setEditing(current)}
      onRetest={() => setRetesting(current)}
      onRetestNow={() => setChecking(current)}
      onDelete={() => del(current.id)}
      onSettled={() => {
        invalidate("overview");
        invalidate("retest:");
        load();
      }}
      onBack={wide ? undefined : () => open(null)}
    />
  );

  return (
    <div className="grid gap-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-[22px] font-semibold tracking-[-0.015em]">Findings</h1>
          <p className="text-[13px] text-muted mt-0.5">
            Each finding is an exhibit: numbered in the order it was logged, measured against its evidence, and stamped once reviewed.
          </p>
        </div>
        {projectId && (
          <button
            className="btn-sm"
            onClick={() => setEditing({ title: "", severity: "Medium", status: "Need Review", category: "Web Application/API Vulnerability" })}
          >
            Add finding
          </button>
        )}
      </div>

      {!projectId ? (
        <p className="measure text-sm text-muted">
          Choose a project in the rail to see its findings. Everything in the console works against that project.
        </p>
      ) : wide ? (
        <div className="grid grid-cols-[minmax(360px,5fr)_7fr] border-t border-border">
          <div className="pr-6 border-r border-border pt-4">{list}</div>
          <div className="min-w-0 pl-8 pt-4">
            <div className="sticky top-[calc(var(--custody-pin)+1rem)] max-h-[calc(100vh-var(--custody-pin)-2rem)] overflow-y-auto pane-scroll pr-1">
              {detail || <p className="text-sm text-muted">Select a finding to examine it.</p>}
            </div>
          </div>
        </div>
      ) : current ? (
        detail
      ) : (
        list
      )}

      {editing && <FindingEditor finding={editing} onSave={save} onClose={() => setEditing(null)} />}
      {checking && projectId && (
        <RetestNow findingId={checking.id} projectId={projectId} title={checking.title} onRecorded={load} onClose={() => setChecking(null)} />
      )}
      {retesting && (
        <RetestModal
          title={retesting.title}
          onClose={() => setRetesting(null)}
          onSubmit={async (payload) => {
            await api.retestFinding(token, retesting.id, payload);
            invalidate("overview");
            invalidate("retest:");
            notify(`Retest recorded (${payload.retest_status})`, "success");
            setRetesting(null);
            load();
          }}
        />
      )}
    </div>
  );
}

function FindingDetail({
  f, ex, guideOpen, onGuide, historyOpen, onHistory, onEdit, onRetest, onRetestNow, onDelete, onSettled, onBack,
}: {
  f: Finding;
  ex: string;
  guideOpen: boolean;
  onGuide: () => void;
  historyOpen: boolean;
  onHistory: () => void;
  onEdit: () => void;
  onRetest: () => void;
  onRetestNow: () => void;
  onDelete: () => void;
  onSettled: () => void;
  onBack?: () => void;
}) {
  const fw = (f._assessment?.frameworks || {}) as Record<string, string>;
  const asset = (f.affected_url as string) || (f.affected_host as string) || "";
  const rec = f as unknown as Record<string, unknown>;

  // Opened from a row: lift the exhibit in from it. Read once -- the component
  // is keyed by finding, so it mounts fresh for each one opened.
  const [lifting] = useState(() => liftPending(f.id));
  const articleRef = useRef<HTMLElement>(null);
  const tagRef = useRef<HTMLSpanElement>(null);
  const titleRef = useRef<HTMLHeadingElement>(null);
  useLayoutEffect(() => {
    if (!lifting) return;
    const art = articleRef.current;
    const rest = art ? Array.from(art.querySelectorAll<HTMLElement>(":scope > *:not(header), :scope > header > *:not(:first-child):not(h2)")) : [];
    playLift(f.id, tagRef.current, titleRef.current, rest.slice(0, 8));
  }, [lifting, f.id]);

  return (
    <article ref={articleRef} className={`grid gap-6 pb-10 ${lifting ? "" : "animate-in"}`} aria-labelledby={`f-${f.id}`}>
      {onBack && (
        <button onClick={onBack} className="justify-self-start text-[13px] text-muted hover:text-text flex items-center gap-1.5">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true"><path d="m15 18-6-6 6-6" /></svg>
          All findings
        </button>
      )}

      <header className="grid gap-3">
        <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:gap-6">
          <div className="grid gap-3 min-w-0 flex-1">
            <div className="flex items-center gap-3 flex-wrap">
              <span ref={tagRef} className="exhibit text-[13px] h-6 min-w-[52px]" aria-label={`Exhibit ${Number(ex)}`}>EX {ex}</span>
              <span className={`${sevClass(f.severity)} uppercase tracking-[0.05em] text-[12px]`}>{f.severity}</span>
              {f.cvss && <span className="font-mono text-[12px] text-muted" translate="no">CVSS {String(f.cvss)}</span>}
              {f.cwe && <span className="font-mono text-[12px] text-muted" translate="no">{f.cwe}</span>}
            </div>
            <h2 ref={titleRef} id={`f-${f.id}`} className="text-[22px] leading-tight font-semibold tracking-[-0.015em] max-w-[40ch] text-balance">{f.title}</h2>
          </div>
          <div className="shrink-0 sm:pt-0.5">
            <VerdictStamp status={standingOf(f)} verdict={f._verdict} playKey={f.id} delay={lifting ? STAMP_AFTER_LIFT : 0} />
          </div>
        </div>
        {asset && !isMerged(rec) && (
          asset.startsWith("http") ? (
            <a href={asset} target="_blank" rel="noreferrer" className="font-mono text-[12px] text-accent hover:underline break-all" translate="no">{asset}</a>
          ) : (
            <span className="font-mono text-[12px] text-muted break-all" translate="no">{asset}</span>
          )
        )}
        <div className="flex flex-wrap gap-1.5">
          {f._assessment?.risk?.priority && <span className="chip">Risk {f._assessment.risk.priority}</span>}
          {fw.owasp && <span className="chip">{fw.owasp}</span>}
          {fw.pci && <span className="chip">{/^pci/i.test(fw.pci) ? fw.pci : `PCI ${fw.pci}`}</span>}
          {fw.attack && <span className="chip">ATT&amp;CK {fw.attack}</span>}
        </div>
        <IntelLines intel={f._intel} />
        <div className="flex flex-wrap gap-2 pt-1">
          <button className="btn-sm" onClick={onEdit}>Edit</button>
          {f.status !== "False Positive" && <button className="btn-sm" onClick={onRetestNow}>Retest now</button>}
          <button className="btn-sm" onClick={onRetest}>Record retest</button>
          <button className="btn-sm-danger" onClick={onDelete}>Delete</button>
        </div>
      </header>

      <InstanceList f={rec} />
      <ReviewPanel review={f._review} verdict={f._verdict} verification={f._verification} headless />
      {HELD.has(f.status || "Need Review") && (
        <section className="grid gap-3">
          <h3 className="text-[15px] font-semibold">Next request to send</h3>
          <NextRequest findingId={f.id} onRecorded={onSettled} />
        </section>
      )}
      {typeof f.description === "string" && f.description && <Detail label="Description">{f.description}</Detail>}
      {typeof f.evidence === "string" && f.evidence && <Detail label="Evidence" evidence>{f.evidence}</Detail>}
      {typeof f.remediation === "string" && f.remediation && <Detail label="Remediation">{f.remediation}</Detail>}
      {typeof f.references_data === "string" && f.references_data && <Detail label="References">{f.references_data}</Detail>}

      <Disclosure title="Retest guide" note="Commands to reproduce and verify the fix" open={guideOpen} onToggle={onGuide}>
        <RetestGuide findingId={f.id} />
      </Disclosure>
      <Disclosure title="Chain of custody" note="Who changed what, and why" open={historyOpen} onToggle={onHistory}>
        <AuditTrail findingId={f.id} />
      </Disclosure>
    </article>
  );
}

function Disclosure({ title, note, open, onToggle, children }: { title: string; note: string; open: boolean; onToggle: () => void; children: ReactNode }) {
  return (
    <div className="border-t border-border">
      <button className="w-full flex items-center gap-2 py-3 text-left group" onClick={onToggle} aria-expanded={open}>
        <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round"
          className={`text-muted transition-transform duration-200 ${open ? "rotate-90" : ""}`} aria-hidden="true">
          <path d="m9 18 6-6-6-6" />
        </svg>
        <span className="text-[14px] font-semibold group-hover:text-accent transition-colors">{title}</span>
        <span className="text-[12px] text-muted ml-auto">{note}</span>
      </button>
      {open && <div className="pb-4">{children}</div>}
    </div>
  );
}

function Detail({ label, children, evidence }: { label: string; children: ReactNode; evidence?: boolean }) {
  return (
    <section>
      <h3 className="text-[13px] font-semibold text-muted mb-2">{label}</h3>
      {evidence ? (
        // Evidence sits on the photographic scale: the measured record, in the
        // record's own type.
        <div className="scale-frame rounded-sm">
          <pre className="font-mono text-[12px] leading-relaxed whitespace-pre-wrap break-words max-h-80 overflow-auto pane-scroll text-text/90">{children}</pre>
        </div>
      ) : (
        <div className="text-[14px] leading-relaxed whitespace-pre-wrap break-words measure">{children}</div>
      )}
    </section>
  );
}
