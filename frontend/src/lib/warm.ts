import { api } from "./api";
import { prefetch } from "./cache";
import { Finding, Overview, Project } from "./types";

/** How many other projects are fetched ahead. Newest first, which is the order the
 *  list arrives in and the ones most likely to be opened next. */
const AHEAD = 5;

/** What every page of a project opens with. */
export function warmProject(token: string, id: number): Promise<unknown> {
  return Promise.all([
    prefetch<Finding[]>(`findings:${id}`, () => api.listFindings(token, id)),
    prefetch<Overview>(`overview:${id}`, () => api.overview(token, id)),
  ]);
}

/**
 * Fetch the projects the user is not looking at, so switching to one has nothing
 * to wait for. One at a time, only once the page in front of them has its data and
 * the browser is idle, and not at all for someone who asked to save data.
 */
export function warmOthers(token: string, projects: Project[], current: number): () => void {
  const saver = (navigator as Navigator & { connection?: { saveData?: boolean } }).connection?.saveData;
  if (saver) return () => {};
  let live = true;
  const queue = projects.filter((p) => p.id !== current).slice(0, AHEAD);
  const next = async () => {
    const p = queue.shift();
    if (!live || !p) return;
    await warmProject(token, p.id);
    next();
  };
  // Safari has no requestIdleCallback.
  const idle = typeof window.requestIdleCallback === "function";
  const id = idle ? window.requestIdleCallback(next, { timeout: 2500 }) : window.setTimeout(next, 800);
  return () => {
    live = false;
    if (idle) window.cancelIdleCallback(id);
    else clearTimeout(id);
  };
}
