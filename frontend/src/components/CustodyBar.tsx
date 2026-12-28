"use client";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { Fragment, useEffect, useLayoutEffect, useRef, useState } from "react";
import { useSession } from "next-auth/react";
import { api } from "@/lib/api";
import { Finding, Project } from "@/lib/types";
import { useProject } from "@/lib/ProjectContext";
import { swr, readCache } from "@/lib/cache";
import { warmOthers } from "@/lib/warm";
import { navigate } from "@/lib/transition";
import { BY_KEY, OFF_LINE, STATIONS, stationIndex } from "@/lib/stations";
import { caseState, CaseState } from "@/lib/standing";
import { gsap, INSTRUMENT, TRAVEL_S } from "@/lib/gsap";
import { motionReduced } from "@/lib/motion";
import { caseNumber } from "@/lib/caseNumber";
import { openCommandPalette } from "./CommandPalette";
import { WatchAlerts } from "./ExploitWatch";

/**
 * The custody bar.
 *
 * Navigation drawn as the case's chain of custody. Every engagement runs the
 * same line -- evidence comes in, is examined, is reviewed, and a report issues
 * -- so the pages sit on that line in that order, and the line carries the
 * case's live state: how many findings are on the bench, how many are serious,
 * and how far review has got (the Examine-to-Review stretch fills as findings are
 * adjudicated).
 *
 * Where you are is an evidence marker -- the numbered tent a scene examiner sets
 * down beside an item -- and moving between pages carries it along the line in
 * the same beat as the light sweep that swaps the page.
 *
 * Two tiers. The upper one holds identity and the lab's own controls and scrolls
 * away; the custody line stays pinned, so position and state are always in view
 * without spending height on them.
 */

const SCOPE_CHEVRON =
  "url(\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 10 6' fill='none' stroke='%23939b94' stroke-width='1.5'%3E%3Cpath d='M1 1l4 4 4-4'/%3E%3C/svg%3E\")";

export default function CustodyBar({ onSignOut }: { onSignOut: () => void }) {
  const path = usePathname();
  const router = useRouter();
  const { data: session } = useSession();
  const token = session?.id_token;
  const { projectId, setProjectId } = useProject();
  const [projects, setProjects] = useState<Project[]>([]);
  const [state, setState] = useState<CaseState | null>(null);
  // The case whose findings have arrived: `state` outlives a switch by a request.
  const [readyFor, setReadyFor] = useState<number | null>(null);
  const [sheet, setSheet] = useState(false);

  const lineRef = useRef<HTMLDivElement>(null);
  const markerRef = useRef<HTMLSpanElement>(null);
  const fillRef = useRef<HTMLSpanElement>(null);
  const caseRef = useRef<HTMLSpanElement>(null);
  const nodes = useRef<(HTMLSpanElement | null)[]>([]);
  const placed = useRef(false);

  const idx = stationIndex(path);

  useLayoutEffect(() => {
    if (!token) return;
    return swr<Project[]>("projects", () => api.listProjects(token), setProjects);
  }, [token, projectId]);

  // The selected case's findings, through the same cache key the findings and
  // reports pages use: no extra request when they are open. Refetched on route
  // change so a commit or a review elsewhere moves the line.
  useLayoutEffect(() => {
    if (!token || !projectId) {
      setState(null);
      return;
    }
    const key = `findings:${projectId}`;
    const cached = readCache<Finding[]>(key);
    if (cached) setState(caseState(cached));
    return swr<Finding[]>(key, () => api.listFindings(token, projectId), (v) => {
      setState(caseState(v));
      setReadyFor(projectId);
    });
  }, [token, projectId, path]);

  // Once this case is on the page, fetch the others behind it.
  useEffect(() => {
    if (!token || !projectId || readyFor !== projectId || projects.length < 2) return;
    return warmOthers(token, projects, projectId);
  }, [token, projectId, readyFor, projects]);

  // Alt+1..9, in the order they have always had.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (!e.altKey || e.ctrlKey || e.metaKey) return;
      const item = BY_KEY[Number(e.key) - 1];
      if (!item) return;
      e.preventDefault();
      navigate(router, item.href);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [router]);

  useEffect(() => setSheet(false), [path]);
  useEffect(() => {
    if (!sheet) return;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && setSheet(false);
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [sheet]);

  // --- The marker -------------------------------------------------------------
  // Measured from the node it should stand on, so the layout (and the stretch of
  // the connectors) decides where stations are; the marker only follows.
  useLayoutEffect(() => {
    const line = lineRef.current;
    const marker = markerRef.current;
    if (!line || !marker) return;

    const place = (animate: boolean) => {
      const node = idx >= 0 ? nodes.current[idx] : null;
      if (!node) {
        gsap.to(marker, { autoAlpha: 0, duration: 0.15, overwrite: true });
        return;
      }
      // The marker's origin, read off the marker itself: where it is now minus
      // how far it has been moved. Measuring from the line instead left it 10px
      // right of its node and against the label, because the line is not the box
      // the marker is laid out in.
      const origin = marker.getBoundingClientRect().left - (Number(gsap.getProperty(marker, "x")) || 0);
      const n = node.getBoundingClientRect();
      const x = n.left + n.width / 2 - marker.offsetWidth / 2 - origin;
      if (!animate || motionReduced()) {
        gsap.set(marker, { x, y: 0, autoAlpha: 1, overwrite: true });
        return;
      }
      // A short lift at the start and set-down at the end: the marker is carried,
      // not slid. Travel and lift share the instrument's easing family.
      gsap.timeline({ overwrite: true })
        .to(marker, { autoAlpha: 1, duration: 0.1 }, 0)
        .to(marker, { x, duration: TRAVEL_S, ease: INSTRUMENT }, 0)
        .to(marker, { y: -5, duration: TRAVEL_S / 2, ease: "power2.out" }, 0)
        .to(marker, { y: 0, duration: TRAVEL_S / 2, ease: "power2.in" }, TRAVEL_S / 2);
    };

    place(placed.current);
    placed.current = true;

    // ResizeObserver reports once as soon as it starts observing; that first
    // report is not a resize and must not cut the move short.
    let first = true;
    const ro = new ResizeObserver(() => {
      if (first) {
        first = false;
        return;
      }
      place(false);
    });
    ro.observe(line);
    // Web fonts swap in after first placement and widen the labels to the left,
    // moving every station while the line keeps its width -- so the observer
    // never fires and the marker is left behind its node.
    let alive = true;
    const refit = () => alive && place(false);
    document.fonts?.ready.then(refit).catch(() => {});
    document.fonts?.addEventListener?.("loadingdone", refit);
    return () => {
      alive = false;
      ro.disconnect();
      document.fonts?.removeEventListener?.("loadingdone", refit);
    };
  }, [idx]);

  // --- Review progress ----------------------------------------------------------
  const ratio = state && state.total ? state.adjudicated / state.total : 0;
  useLayoutEffect(() => {
    const fill = fillRef.current;
    if (!fill) return;
    if (motionReduced()) gsap.set(fill, { scaleX: ratio });
    else gsap.to(fill, { scaleX: ratio, duration: 0.7, ease: "power2.out", overwrite: true });
  }, [ratio]);

  // --- The case number ------------------------------------------------------------
  // Changing case re-reads the number off the file, briefly illegible as it
  // resolves. Purely decorative, so it is skipped under reduced motion.
  const caseNo = caseNumber(projectId);
  const firstCase = useRef(true);
  useEffect(() => {
    const el = caseRef.current;
    if (!el) return;
    if (firstCase.current || motionReduced()) {
      firstCase.current = false;
      el.textContent = caseNo;
      return;
    }
    gsap.to(el, {
      duration: 0.5,
      scrambleText: { text: caseNo, chars: "0123456789", speed: 0.6, revealDelay: 0.1 },
      ease: "none",
    });
  }, [caseNo]);

  const project = projects.find((p) => p.id === projectId);
  const offActive = (href: string) => path.startsWith(href);
  const email = session?.user?.email || "";

  const projectSelect = (cls: string) => (
    <label className={cls}>
      <span className="sr-only">Project</span>
      <select
        className="w-full bg-transparent font-semibold text-text truncate appearance-none cursor-pointer pr-5 focus:outline-none"
        style={{ backgroundImage: SCOPE_CHEVRON, backgroundRepeat: "no-repeat", backgroundPosition: "right 2px center", backgroundSize: "10px 6px" }}
        value={projectId ?? ""}
        onChange={(e) => setProjectId(e.target.value ? Number(e.target.value) : null)}
      >
        <option value="">No project selected</option>
        {projects.map((p) => (
          <option key={p.id} value={p.id}>{p.name}</option>
        ))}
      </select>
    </label>
  );

  return (
    <header className="custody" style={{ viewTransitionName: "custody" }}>
      {/* Upper tier: who, which case, and the lab's own controls. */}
      <div className="custody-tier app-col">
        <Link href="/" className="text-[15px] font-bold tracking-[-0.01em] shrink-0" translate="no">
          vapt<span className="text-accent">.</span>console
        </Link>

        <div className="case-plate min-w-0">
          <span ref={caseRef} className="case-no" translate="no" aria-label={`Case ${caseNo}`}>{caseNo}</span>
          {projectSelect("hidden sm:block min-w-0 max-w-[16rem] text-[14px]")}
          <span className="sm:hidden truncate text-[14px] font-semibold">{project?.name || "No project"}</span>
          {project?.scope && (
            <span className="hidden xl:block font-mono text-[11px] text-muted truncate max-w-[22rem]" translate="no" title={project.scope}>
              {project.scope}
            </span>
          )}
        </div>

        <div className="ml-auto"><WatchAlerts /></div>

        <div className="hidden lg:flex items-center gap-1 text-[13px]">
          {OFF_LINE.map((s) => (
            <Link
              key={s.href}
              href={s.href}
              aria-current={offActive(s.href) ? "page" : undefined}
              title={`${s.label} (Alt+${s.key})`}
              className={`px-2.5 py-1 rounded transition-colors duration-150 ${
                offActive(s.href) ? "text-text bg-raised" : "text-muted hover:text-text"
              }`}
            >
              {s.label}
            </Link>
          ))}
          <button onClick={openCommandPalette} className="search-btn ml-2">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" aria-hidden="true">
              <circle cx="11" cy="11" r="7" /><path d="m20 20-3.5-3.5" />
            </svg>
            Search
            <kbd>Ctrl K</kbd>
          </button>
          <span className="mx-2 h-4 w-px bg-border" aria-hidden="true" />
          <span className="hidden xl:block truncate max-w-[13rem] text-muted" title={email}>{email}</span>
          <button onClick={onSignOut} title={email} className="whitespace-nowrap px-2 py-1 text-muted hover:text-danger transition-colors duration-150">
            Sign out
          </button>
        </div>
      </div>

      {/* The custody line. */}
      <div className="custody-rule">
        <div className="app-col flex items-stretch">
          <nav aria-label="Case stages" ref={lineRef} className="custody-line">
            {STATIONS.map((s, i) => {
              const on = i === idx;
              const next = STATIONS[i + 1];
              const opensStage = next && next.stage !== s.stage;
              const isReview = s.href === "/findings";
              return (
                <Fragment key={s.href}>
                  <div className="station-wrap">
                    <Link
                      href={s.href}
                      aria-current={on ? "page" : undefined}
                      aria-label={s.href === "/findings" && state ? `${s.label}, ${state.total}` : s.label}
                      title={`${s.label} (Alt+${s.key})`}
                      className={`station ${on ? "is-on" : ""}`}
                    >
                      <span className="node-slot" aria-hidden="true">
                        <span ref={(el) => { nodes.current[i] = el; }} className="node" />
                      </span>
                      <span className="lbl">{s.label}</span>
                      {s.href === "/findings" && state && <span className="count">{state.total}</span>}
                    </Link>
                    {s.href === "/findings" && state && (state.critHigh > 0 || state.flagged > 0) && (
                      <span className="station-note">
                        {state.critHigh > 0 && <span className="text-danger">{state.critHigh} critical/high</span>}
                        {state.critHigh > 0 && state.flagged > 0 && " · "}
                        {state.flagged > 0 && <span className="text-warn">{state.flagged} flagged</span>}
                      </span>
                    )}
                  </div>
                  {next && (
                    <span className={`connector ${isReview ? "connector-review" : ""}`} aria-hidden="true">
                      <span className="seg">
                        {isReview && <span ref={fillRef} className="connector-fill" style={{ transform: "scaleX(0)" }} />}
                        {isReview && state && state.total > 0 && (
                          <span className="connector-note">{state.adjudicated} of {state.total} adjudicated</span>
                        )}
                      </span>
                      {opensStage && <span className="stage-label">{next.stage}</span>}
                    </span>
                  )}
                </Fragment>
              );
            })}
            <span ref={markerRef} className="evidence-marker" aria-hidden="true" style={{ visibility: "hidden" }}>
              {idx >= 0 ? idx + 1 : ""}
            </span>
          </nav>

          {/* Narrow screens: the lab's controls behind one button. */}
          <button
            onClick={() => setSheet(true)}
            aria-label="Menu"
            aria-expanded={sheet}
            className="lg:hidden ml-2 -mr-1 px-2 text-muted hover:text-text"
          >
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" aria-hidden="true">
              <path d="M4 7h16M4 12h16M4 17h10" />
            </svg>
          </button>
        </div>
      </div>

      {sheet && (
        <div className="lg:hidden fixed inset-0 z-50" role="dialog" aria-modal="true" aria-label="Menu">
          <div className="absolute inset-0 glass-scrim" onClick={() => setSheet(false)} />
          <div className="absolute inset-x-0 top-0 bg-surface border-b border-border p-4 grid gap-3 animate-in" style={{ overscrollBehavior: "contain" }}>
            <div className="flex items-center gap-2 text-[12px] text-muted">
              <span className="case-no">{caseNo}</span>
              {project?.scope && <span className="font-mono text-[11px] truncate" translate="no">{project.scope}</span>}
            </div>
            {projectSelect("block input text-[14px]")}
            <div className="grid grid-cols-2 gap-2">
              {OFF_LINE.map((s) => (
                <Link key={s.href} href={s.href} className="btn-sm justify-center h-10">{s.label}</Link>
              ))}
            </div>
            <button onClick={() => { setSheet(false); openCommandPalette(); }} className="search-btn h-10 justify-start">
              Search &amp; commands
            </button>
            <div className="flex items-center gap-2 text-[13px] text-muted min-w-0 pt-1 border-t border-border/70">
              <span className="truncate pt-2">{email}</span>
              <button onClick={onSignOut} className="ml-auto pt-2 hover:text-danger">Sign out</button>
            </div>
          </div>
        </div>
      )}
    </header>
  );
}
