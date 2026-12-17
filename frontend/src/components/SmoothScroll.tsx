"use client";
import { useEffect } from "react";
import { usePathname } from "next/navigation";
import Lenis from "lenis";
import { gsap } from "@/lib/gsap";
import { motionReduced, onMotionChange } from "@/lib/motion";

let lenis: Lenis | null = null;

/** The page's smooth scroller, if one is running. */
export function getLenis(): Lenis | null {
  return lenis;
}

/**
 * Page scrolling with weight.
 *
 * Lenis smooths wheel input on the page itself and nothing else: evidence panes,
 * dialogs and any other scrollable box keep native scrolling (allowNestedScroll),
 * because a request body has to stop exactly where the hand stops. Touch input is
 * never smoothed -- phones already scroll well.
 *
 * Driven from GSAP's ticker rather than its own requestAnimationFrame loop, so
 * scroll and every GSAP animation advance on the same frame.
 *
 * Off when motion is reduced, and switched live when the setting changes.
 */
export default function SmoothScroll() {
  const path = usePathname();

  useEffect(() => {
    const tick = (time: number) => lenis?.raf(time * 1000);

    const start = () => {
      if (lenis || motionReduced()) return;
      lenis = new Lenis({
        lerp: 0.14,
        wheelMultiplier: 0.95,
        allowNestedScroll: true,
        stopInertiaOnNavigate: true,
        prevent: (node) => node.closest?.("[data-lenis-prevent],[role=dialog]") !== null,
      });
      gsap.ticker.add(tick);
    };
    const stop = () => {
      gsap.ticker.remove(tick);
      lenis?.destroy();
      lenis = null;
    };
    const sync = () => (motionReduced() ? stop() : start());

    sync();
    const off = onMotionChange(sync);
    return () => {
      off();
      stop();
    };
  }, []);

  // On a page change the router decides the scroll position (top for a new page,
  // restored for Back). Lenis is re-synced to wherever that left the page, with no
  // inertia carried over from the previous one.
  useEffect(() => {
    const id = requestAnimationFrame(() => {
      lenis?.resize();
      lenis?.scrollTo(window.scrollY, { immediate: true, force: true });
    });
    return () => cancelAnimationFrame(id);
  }, [path]);

  return null;
}
