"use client";
import { useLayoutEffect, useState } from "react";
import { usePathname, useRouter } from "next/navigation";
import { api } from "./api";
import { invalidate, readCache, swr } from "./cache";
import { useProject } from "./ProjectContext";
import { navigate } from "./transition";
import { ExploitAlert, Intel, Watch } from "./types";

/** Under "overview" so that everything which already invalidates the overview after a
 *  change to findings refreshes the watch too. */
const KEY = "overview:watch";

/** The account's exploit watch, shared by the bar and the Overview. */
export function useWatch(token: string | undefined, refreshOn?: unknown) {
  const [watch, setWatch] = useState<Watch | null>(() => readCache<Watch>(KEY) ?? null);
  useLayoutEffect(() => {
    if (!token) return;
    return swr<Watch>(KEY, () => api.watch(token), setWatch);
  }, [token, refreshOn]);
  const reload = () => {
    invalidate("overview");
    invalidate("findings:");
    swr<Watch>(KEY, () => api.watch(token), setWatch);
  };
  return { watch, reload };
}

export const OPEN_FINDING = "vapt:open-finding";

/** Go to a finding from anywhere, including from another case or the Findings page itself. */
export function useOpenFinding() {
  const router = useRouter();
  const path = usePathname();
  const { projectId, setProjectId } = useProject();
  return (project: number, finding: number) => {
    if (project !== projectId) setProjectId(project);
    if (path.startsWith("/findings")) window.dispatchEvent(new CustomEvent(OPEN_FINDING, { detail: finding }));
    else navigate(router, `/findings?f=${finding}`);
  };
}

const pct = (v: number | null | undefined) => (v == null ? "" : v > 0.99 ? "over 99%" : `${Math.round(v * 100)}%`);

/** 2025-01-23 -> 23 Jan 2025. Built from the parts, so no time zone can move the day. */
export function day(iso: string): string {
  const [y, m, d] = iso.split("-").map(Number);
  if (!y || !m || !d) return iso;
  return `${d} ${["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][m - 1]} ${y}`;
}

export function kevSentence(i: Intel): string {
  return `On CISA's list of exploited vulnerabilities${i.kev_added ? ` since ${day(i.kev_added)}` : ""}${i.ransomware ? ", and used in ransomware attacks" : ""}.`;
}

export function alertText(a: ExploitAlert): { head: string; detail: string } {
  return a.kind === "kev"
    ? { head: "is being exploited", detail: kevSentence(a) }
    : { head: "is now likely to be exploited", detail: `Chance within 30 days rose from ${pct(a.old_epss)} to ${pct(a.epss ?? a.new_epss)} (EPSS).` };
}

export { pct };
