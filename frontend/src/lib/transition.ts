"use client";

import { direction } from "./stations";

/**
 * Route changes as a forensic light sweep.
 *
 * The View Transitions API snapshots the page before and after a DOM update and
 * animates between the two. The app router updates the DOM asynchronously after
 * router.push, so the transition's update callback returns a promise that the
 * shell resolves once the new pathname has rendered (settleTransition, called
 * from a layout effect keyed on the pathname). A timeout releases it if a
 * navigation is cancelled or redirected, so a transition can never hang the page.
 *
 * The sweep runs the way the move runs along the custody line: forward reveals
 * the new page from the left, back from the right, and a move off the line
 * (Projects, Settings) is a plain cross-fade. The direction, and the light band
 * that leads the reveal, are switched on inside the update callback -- that is,
 * in the NEW state only -- so the band exists in the incoming snapshot and not
 * the outgoing one, and the browser animates it in rather than morphing it.
 *
 * Browsers without the API navigate normally. The CSS lives in globals.css under
 * "Route change".
 */
type Router = { push: (href: string) => void };
type VT = { finished: Promise<void> };
type DocWithVT = Document & { startViewTransition?: (cb: () => Promise<void> | void) => VT };

let pending: (() => void) | null = null;

export function supportsViewTransitions(): boolean {
  return typeof document !== "undefined" && typeof (document as DocWithVT).startViewTransition === "function";
}

export function settleTransition(): void {
  const done = pending;
  pending = null;
  done?.();
}

export function navigate(router: Router, href: string): void {
  const doc = document as DocWithVT;
  if (!supportsViewTransitions() || pending) {
    router.push(href);
    return;
  }
  const root = document.documentElement;
  const dir = direction(window.location.pathname, new URL(href, window.location.href).pathname);
  const vt = doc.startViewTransition!(
    () =>
      new Promise<void>((resolve) => {
        pending = resolve;
        root.dataset.sweep = dir;
        router.push(href);
        window.setTimeout(() => {
          if (pending === resolve) settleTransition();
        }, 800);
      })
  );
  const clear = () => {
    if (root.dataset.sweep === dir) delete root.dataset.sweep;
  };
  vt.finished.then(clear, clear);
}

/**
 * Send ordinary in-app link clicks through navigate().
 *
 * Registered once by the shell in the capture phase, so it runs before Next's own
 * <Link> handler; preventDefault makes Link stand down. Anything that is not a
 * plain left-click on a same-origin page link is left entirely alone, so
 * Cmd/Ctrl-click, middle-click, new-tab targets and downloads behave natively.
 */
export function interceptLinks(router: Router): () => void {
  const onClick = (e: MouseEvent) => {
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    const a = (e.target as Element | null)?.closest?.("a[href]") as HTMLAnchorElement | null;
    if (!a || a.target && a.target !== "_self" || a.hasAttribute("download")) return;
    const url = new URL(a.href, window.location.href);
    if (url.origin !== window.location.origin) return;
    if (url.pathname === window.location.pathname) return; // same page, or a hash link
    e.preventDefault();
    navigate(router, url.pathname + url.search + url.hash);
  };
  document.addEventListener("click", onClick, true);
  return () => document.removeEventListener("click", onClick, true);
}
