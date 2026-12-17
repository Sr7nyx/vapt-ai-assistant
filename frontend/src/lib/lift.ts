"use client";
import { gsap, INSTRUMENT } from "./gsap";
import { motionReduced } from "./motion";

/**
 * The exhibit lift.
 *
 * Opening a finding takes the exhibit off the shelf and onto the bench: its tag
 * and title travel from the row you clicked to the head of the detail, the rest
 * of the record settles in behind them, and the review stamp lands last. Three
 * layers, one direction of travel, under half a second -- the motion says where
 * the thing you are now reading came from.
 *
 * Done with flying copies rather than by transforming the detail's own elements:
 * the detail pane scrolls, and anything transformed outside it would be clipped.
 * At the click the row's tag and title are measured and copied (capture); once
 * the detail has laid out, the copies fly from the row to their places, sized
 * and set as they will be there, while the real elements wait hidden and take
 * over on arrival (play). Positions are viewport-relative at both ends, so a
 * scroll in between still starts the move where the eye was.
 */
type Snap = { id: number; tag: DOMRect; title: DOMRect; tagCopy: HTMLElement; titleCopy: HTMLElement };
let snap: Snap | null = null;

function copyOf(el: HTMLElement, r: DOMRect): HTMLElement {
  const c = el.cloneNode(true) as HTMLElement;
  const cs = getComputedStyle(el);
  c.removeAttribute("data-lift");
  c.setAttribute("aria-hidden", "true");
  Object.assign(c.style, {
    position: "fixed",
    left: `${r.left}px`,
    top: `${r.top}px`,
    width: `${r.width}px`,
    height: `${r.height}px`,
    margin: "0",
    zIndex: "60",
    pointerEvents: "none",
    fontSize: cs.fontSize,
    lineHeight: cs.lineHeight,
    fontWeight: cs.fontWeight,
    color: cs.color,
    display: cs.display === "inline" ? "block" : cs.display,
    whiteSpace: "normal",
  });
  return c;
}

export function captureLift(id: number): void {
  snap = null;
  if (motionReduced()) return;
  const tag = document.querySelector<HTMLElement>(`[data-lift="tag-${id}"]`);
  const title = document.querySelector<HTMLElement>(`[data-lift="title-${id}"]`);
  if (!tag || !title) return;
  const t = tag.getBoundingClientRect();
  const h = title.getBoundingClientRect();
  snap = { id, tag: t, title: h, tagCopy: copyOf(tag, t), titleCopy: copyOf(title, h) };
}

/** Whether the detail for `id` is about to be lifted in (read on mount). */
export function liftPending(id: number): boolean {
  return snap?.id === id;
}

/** The delay, in seconds, the stamp should wait so it lands after the lift. */
export const STAMP_AFTER_LIFT = 0.42;

export function playLift(id: number, tag: HTMLElement | null, title: HTMLElement | null, rest: HTMLElement[]): void {
  const s = snap;
  snap = null;
  if (!s || s.id !== id || !tag || !title || motionReduced()) return;

  const to = tag.getBoundingClientRect();
  const tt = title.getBoundingClientRect();
  // A move longer than most of the screen reads as a jump cut, not a carry; and
  // a target that is off screen has nowhere visible to land.
  if (Math.abs(s.tag.top - to.top) > window.innerHeight * 0.85 || to.bottom < 0 || to.top > window.innerHeight) return;

  const { tagCopy, titleCopy } = s;
  // The tag reads as it will on the bench for the whole flight.
  tagCopy.textContent = tag.textContent;
  document.body.append(tagCopy, titleCopy);
  gsap.set([tag, title], { visibility: "hidden" });

  const ts = getComputedStyle(title);
  let landed = false;
  const land = () => {
    if (landed) return;
    landed = true;
    tagCopy.remove();
    titleCopy.remove();
    gsap.set([tag, title], { clearProps: "visibility" });
  };

  const tl = gsap.timeline({ onComplete: land, onInterrupt: land });
  // The real elements take over the moment the copies arrive.
  tl.call(land, [], 0.49);
  tl.to(tagCopy, { left: to.left, top: to.top, width: to.width, height: to.height, fontSize: getComputedStyle(tag).fontSize, duration: 0.46, ease: INSTRUMENT }, 0);
  tl.to(
    titleCopy,
    {
      left: tt.left,
      top: tt.top,
      width: tt.width,
      height: tt.height,
      fontSize: ts.fontSize,
      lineHeight: ts.lineHeight,
      color: ts.color,
      duration: 0.46,
      ease: INSTRUMENT,
    },
    0.02
  );
  // Secondary layer: the record behind the exhibit, in reading order, starting
  // once the primary move is under way.
  if (rest.length) {
    tl.from(rest, { autoAlpha: 0, y: 10, duration: 0.3, ease: "power2.out", stagger: Math.min(0.035, 0.2 / Math.max(1, rest.length - 1)), clearProps: "opacity,visibility,transform" }, 0.16);
  }
}
