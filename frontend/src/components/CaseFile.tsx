"use client";
import { MouseEvent, ReactNode, useEffect, useRef } from "react";
import { motionReduced } from "@/lib/motion";

/**
 * One sign-in screen, and a file that is drawn across it.
 *
 * The screen stays where it is. Scrolling pulls the file up over it, and scrolling
 * past the end of the file lifts it away again, so what is found at the bottom is
 * the same screen, still running, and not a second one.
 *
 * The page is then put back to its start. The last stretch is exactly as tall as
 * the screen, so any position in it looks the same as that position at the top, and
 * the move cannot be seen: the page has no end, and the file can be pulled up again.
 *
 * While the file covers the screen, the screen is moved out of view so its
 * animations stop (they watch for being on screen; being covered is not the same).
 */
const MARGIN = 300;
/** Quiet for this long means the scroll has finished, inertia included. */
const IDLE_MS = 160;

export default function CaseFile({ screen, children }: { screen: ReactNode; children: ReactNode }) {
  const pin = useRef<HTMLDivElement>(null);
  const stage = useRef<HTMLDivElement>(null);
  const lip = useRef<HTMLAnchorElement>(null);
  const tail = useRef<HTMLDivElement>(null);
  const covered = useRef(false);

  useEffect(() => {
    const p = pin.current!, s = stage.current!, l = lip.current!, t = tail.current!;
    let height = 0, end = 0, view = 0, last = window.scrollY, down = true, ours = false;
    let timer: ReturnType<typeof setTimeout> | undefined;

    const place = () => {
      const y = window.scrollY;
      const past = y > height + MARGIN / 3;
      // Taller than the window (a phone): going in, its end is what the file covers;
      // coming out, its start is what is uncovered. Swapped while nothing shows.
      p.style.top = `${past ? 0 : Math.min(0, view - height)}px`;
      covered.current = past && y < end - view - MARGIN;
      s.style.transform = covered.current ? "translateX(-200vw)" : "";
    };
    const measure = () => {
      view = window.innerHeight;
      height = s.getBoundingClientRect().height;
      t.style.height = `${height}px`;
      // Scrolling lands on whole pixels, so the last stretch has to start on one or
      // the way back to the top would move everything by a fraction.
      t.style.marginTop = "0px";
      const from = t.getBoundingClientRect().top + window.scrollY;
      end = Math.ceil(from - 0.01);
      t.style.marginTop = `${end - from}px`;
      place();
    };
    const settle = () => {
      const y = window.scrollY;
      if (y >= end - 1) {
        ours = false;
        window.scrollTo({ top: Math.max(0, y - end), behavior: "instant" as ScrollBehavior });
        // The file is put back in its place at the foot of the screen.
        if (!motionReduced()) l.animate([{ transform: "translateY(100%)" }, { transform: "none" }], { duration: 520, easing: "cubic-bezier(0.16, 1, 0.3, 1)" });
        return;
      }
      // Mostly lifted away already: finish it.
      if (!ours && down && y > end - view * 0.6) {
        ours = true;
        window.scrollTo({ top: end, behavior: motionReduced() ? ("instant" as ScrollBehavior) : "smooth" });
      }
    };
    const onScroll = () => {
      const y = window.scrollY;
      if (y !== last) down = y > last;
      last = y;
      place();
      clearTimeout(timer);
      timer = setTimeout(settle, IDLE_MS);
    };
    const release = () => (ours = false);

    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(s);
    ro.observe(l.parentElement!);
    window.addEventListener("resize", measure);
    window.addEventListener("scroll", onScroll, { passive: true });
    window.addEventListener("wheel", release, { passive: true });
    window.addEventListener("touchstart", release, { passive: true });
    return () => {
      clearTimeout(timer);
      ro.disconnect();
      window.removeEventListener("resize", measure);
      window.removeEventListener("scroll", onScroll);
      window.removeEventListener("wheel", release);
      window.removeEventListener("touchstart", release);
    };
  }, []);

  const open = (e: MouseEvent) => {
    e.preventDefault();
    document.getElementById("real")?.scrollIntoView({ behavior: motionReduced() ? "instant" as ScrollBehavior : "smooth" });
  };

  return (
    <div className="relative">
      {/* Tabbing back to something the file covers brings the screen back. */}
      <div ref={pin} className="sticky top-0 overflow-hidden" onFocusCapture={() => covered.current && window.scrollTo({ top: 0, behavior: "instant" as ScrollBehavior })}>
        <div ref={stage}>{screen}</div>
      </div>
      {/* The file's edge. It waits at the foot of the window, whatever the window's
          height, and rides up with the file. */}
      <a ref={lip} href="#real" onClick={open} className="file-lip group">
        <span className="w-full max-w-[1440px] mx-auto px-6 lg:px-10 flex items-center justify-between gap-6">
          <span className="font-semibold tracking-[-0.01em]">
            <span className="hidden sm:inline">Four questions every finding has to answer</span>
            <span className="sm:hidden">See it work on four questions</span>
          </span>
          <span className="flex items-center gap-2.5 font-medium shrink-0">
            <span className="hidden sm:inline">Try them</span>
            <svg className="file-arrow" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" aria-hidden="true">
              <path d="M12 4v15M6 13l6 6 6-6" />
            </svg>
          </span>
        </span>
      </a>
      <div className="file-body">{children}</div>
      <div ref={tail} className="relative pointer-events-none h-screen" aria-hidden="true" />
    </div>
  );
}
