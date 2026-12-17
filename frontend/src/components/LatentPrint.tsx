"use client";
import { useEffect, useMemo, useRef } from "react";
import { gsap } from "@/lib/gsap";
import { motionReduced } from "@/lib/motion";

/**
 * The latent print.
 *
 * The sign-in page's one image: a single fingerprint in bone ink, and a forensic
 * loupe that the pointer carries over it. Under the glass the ridges give way to
 * what they are made of -- every ridge is a line of HTTP evidence, set along its
 * curve. Three ridge endings are circled the way an examiner circles minutiae;
 * those are the findings, and the loupe tags each one as it passes. One of them
 * does not survive review, and is struck.
 *
 * It is the product's premise as a single gesture: a finding is only an
 * impression until you look closely enough to see the evidence it stands on.
 *
 * Motion, in order of how often it is seen:
 *  - entrance, once: the ridges ink in from the core outward, then the loupe opens;
 *  - idle: the loupe drifts slowly over the print on its own, so the reveal is
 *    seen without a mouse and on touch screens; it rests while offscreen;
 *  - pointer: over the print the loupe follows the pointer with a little lag, the
 *    weight of glass;
 *  - focus (a capability hovered below): Verify and Challenge carry the loupe to
 *    their finding and hold it; Report opens it over the whole print.
 * Reduced motion: no entrance and no drift; the loupe rests on the first finding
 * and moves only where the pointer puts it.
 *
 * Synthetic: the print is generated, the evidence invented.
 */

export type PrintFocus = "verify" | "challenge" | "report" | null;
/** A circled ridge ending: one finding. */
export type PrintMark = { n: string; title: string; out?: boolean };
/** Where the loupe is held: a mark by index, or the whole print. */
export type PrintHold = number | "all" | null;

const W = 400;
const H = 480;
const CX = 200;
const CY = 236;
const RIDGES = 27;
const LENS_R = 64;
const MAG = 1.75;

const EVIDENCE = [
  "GET /api/account HTTP/1.1",
  "Host: portal.example.test",
  "Cookie: sid=9f2c41e7",
  "HTTP/1.1 200 OK",
  "Server: nginx/1.18.0",
  "Content-Type: application/json",
  "Set-Cookie: sid=9f2c41e7; Path=/",
  "Cache-Control: no-store",
  '{"id":4182,"role":"member","org":7}',
  "GET /api/orders?page=2 HTTP/1.1",
  "Authorization: Bearer eyJhbGciOi…",
  "X-Request-Id: 5b1e-90a2",
  "Vary: Origin",
];

// Where the (up to three) findings sit; each snaps to the nearest real ridge
// ending. The default marks are the sign-in page's synthetic ones.
const SPOTS: [number, number][] = [
  [150, 272],
  [262, 186],
  [236, 336],
];
const DEFAULT_MARKS: PrintMark[] = [
  { n: "01", title: "Server version disclosed" },
  { n: "02", title: "Cookie lacks HttpOnly" },
  { n: "03", title: "CSP missing", out: true },
];
const FOCUS_TO: Record<Exclude<PrintFocus, null>, number | "all"> = { verify: 0, challenge: 2, report: "all" };

// --- Geometry ------------------------------------------------------------------
// A loop pattern: nested, drifting ellipses read as ridges. Each ridge is broken
// once where it would sweep towards the delta, at a slightly different angle per
// ridge, and some are broken again elsewhere -- so the ridge endings (minutiae)
// are scattered as in a real print rather than lined up in a wedge.
// Deterministic, so server and client draw the same print.

type Ridge = { d: string; len: number; start: [number, number]; end: [number, number]; k: number };

const hash = (n: number) => {
  const x = Math.sin(n * 127.1 + 311.7) * 43758.5453;
  return x - Math.floor(x);
};

function segment(k: number, t0: number, t1: number): Ridge {
  const a = 6 + k * 6.9;
  const b = a * 1.22;
  const cx = CX + k * 0.55;
  const cy = CY - k * 1.0 + Math.max(0, k - 17) * 1.4;
  const steps = Math.max(8, Math.round(((t1 - t0) / (Math.PI * 2)) * (60 + k * 7)));
  let d = "";
  let len = 0;
  let px = 0;
  let py = 0;
  let first: [number, number] = [0, 0];
  for (let i = 0; i <= steps; i++) {
    const t = t0 + ((t1 - t0) * i) / steps;
    const wob =
      1 +
      0.05 * Math.sin(2 * t + k * 0.35) +
      0.024 * Math.sin(5 * t + k * 1.3) +
      0.012 * Math.sin(9 * t + k) -
      0.035 * Math.max(0, -Math.sin(t)) * (k / RIDGES); // flatter towards the tip
    const x = cx + a * wob * Math.cos(t);
    const y = cy + b * wob * Math.sin(t);
    if (i === 0) {
      d = `M${x.toFixed(1)} ${y.toFixed(1)}`;
      first = [x, y];
    } else {
      d += `L${x.toFixed(1)} ${y.toFixed(1)}`;
      len += Math.hypot(x - px, y - py);
    }
    px = x;
    py = y;
  }
  return { d, len, start: first, end: [px, py], k };
}

function ridges(): Ridge[] {
  const out: Ridge[] = [];
  for (let k = 1; k <= RIDGES; k++) {
    const gapMid = Math.PI / 2 + 0.35 + (hash(k) - 0.5) * 1.5;
    const gap = 0.09 + k * 0.006;
    const t0 = gapMid + gap;
    const t1 = gapMid + Math.PI * 2 - gap;
    // A second break on some ridges, somewhere along the upper half.
    if (k > 3 && hash(k + 40) > 0.45) {
      const tb = t0 + (t1 - t0) * (0.25 + hash(k + 80) * 0.5);
      const g = 0.06 + hash(k + 9) * 0.05;
      out.push(segment(k, t0, tb - g), segment(k, tb + g, t1));
    } else {
      out.push(segment(k, t0, t1));
    }
  }
  return out;
}

function evidenceFor(k: number, len: number, EVIDENCE: string[]): string {
  // Each ridge carries the evidence from a different line onward, repeated to its
  // length, so neighbouring ridges never read the same.
  const chars = Math.ceil(len / 2.6) + 20;
  let s = "";
  let i = k % EVIDENCE.length;
  while (s.length < chars) {
    s += EVIDENCE[i] + "   ";
    i = (i + 1) % EVIDENCE.length;
  }
  return s;
}

export default function LatentPrint({
  focus = null,
  hold,
  marks = DEFAULT_MARKS,
  evidence = EVIDENCE,
  label,
}: {
  focus?: PrintFocus;
  /** Overrides focus: hold the loupe on mark i, or open it over the whole print. */
  hold?: PrintHold;
  marks?: PrintMark[];
  /** Lines set along the ridges. */
  evidence?: string[];
  label?: string;
}) {
  const geo = useMemo(ridges, []);
  const svg = useRef<SVGSVGElement>(null);
  const clip = useRef<SVGCircleElement>(null);
  const mag = useRef<SVGGElement>(null);
  const ring = useRef<SVGGElement>(null);
  const holdRef = useRef<PrintHold>(null);
  holdRef.current = hold !== undefined ? hold : focus ? FOCUS_TO[focus] : null;
  const marksKey = marks.map((m) => `${m.n}|${m.title}|${m.out ? 1 : 0}`).join(";");

  const points = useMemo(() => {
    const ends = geo.flatMap((r) => [r.start, r.end]).filter(([x, y]) => ((x - CX) / 168) ** 2 + ((y - CY - 8) / 212) ** 2 < 1);
    const used = new Set<number>();
    return marks.slice(0, SPOTS.length).map((m, idx) => {
      const at = SPOTS[idx];
      let best = 0;
      let bd = Infinity;
      ends.forEach(([x, y], i) => {
        const d = Math.hypot(x - at[0], y - at[1]);
        if (d < bd && !used.has(i)) {
          bd = d;
          best = i;
        }
      });
      used.add(best);
      return { ...m, x: ends[best][0], y: ends[best][1] };
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [geo, marksKey]);

  useEffect(() => {
    const el = svg.current;
    if (!el || !clip.current || !mag.current || !ring.current) return;
    const reduced = motionReduced();
    const lens = { x: points[0]?.x ?? CX, y: points[0]?.y ?? CY, r: reduced ? LENS_R : 0 };
    const pointer = { x: 0, y: 0, on: false };
    const found = new Set<number>();
    let visible = true;
    let clock = 0;

    const draw = () => {
      clip.current!.setAttribute("cx", lens.x.toFixed(2));
      clip.current!.setAttribute("cy", lens.y.toFixed(2));
      clip.current!.setAttribute("r", Math.max(0, lens.r).toFixed(2));
      const m = lens.r > 150 ? 1 : MAG; // opened over the whole print: no magnification
      mag.current!.setAttribute("transform", `translate(${lens.x} ${lens.y}) scale(${m}) translate(${-lens.x} ${-lens.y})`);
      ring.current!.setAttribute("transform", `translate(${lens.x} ${lens.y}) scale(${Math.max(0.001, lens.r / LENS_R)})`);
      ring.current!.classList.toggle("is-open", m === 1);
      el.classList.toggle("is-open", m === 1);
      // A finding is marked when the glass passes over it, and stays marked.
      points.forEach((p, i) => {
        if (found.has(i) || lens.r < 20) return;
        if (Math.hypot(p.x - lens.x, p.y - lens.y) < lens.r * 0.7) {
          found.add(i);
          const mark = el.querySelector<SVGGElement>(`[data-mark="${i}"]`);
          if (mark) {
            mark.classList.add("is-found");
            if (!reduced) gsap.fromTo(mark, { scale: 1.8, transformOrigin: `${p.x}px ${p.y}px` }, { scale: 1, duration: 0.35, ease: "power3.out" });
          }
        }
      });
    };

    const toSvg = (e: PointerEvent) => {
      const ctm = el.getScreenCTM();
      if (!ctm) return null;
      const pt = new DOMPoint(e.clientX, e.clientY).matrixTransform(ctm.inverse());
      return { x: pt.x, y: pt.y };
    };
    const onMove = (e: PointerEvent) => {
      if (e.pointerType === "touch") return; // on touch the loupe keeps its own course
      const p = toSvg(e);
      if (!p) return;
      const inside = p.x > -20 && p.x < W + 20 && p.y > -20 && p.y < H + 20;
      pointer.on = inside;
      if (inside) {
        pointer.x = p.x;
        pointer.y = p.y;
      }
    };
    const onLeave = () => (pointer.on = false);

    const tick = (_t: number, dt: number) => {
      if (!visible) return;
      clock += dt / 1000;
      const f = holdRef.current;
      let tx: number;
      let ty: number;
      let tr = LENS_R;
      let k = 0.045;
      if (f !== null && (f === "all" || points[f])) {
        const to = f;
        if (to === "all") {
          tx = CX;
          ty = CY + 6;
          tr = 260;
        } else {
          tx = points[to].x;
          ty = points[to].y;
        }
        k = 0.08;
      } else if (pointer.on) {
        tx = pointer.x;
        ty = pointer.y;
        k = 0.16;
      } else if (reduced || !points.length) {
        tx = lens.x;
        ty = lens.y;
      } else {
        // The idle course: a slow figure over the print, about fourteen seconds
        // round, passing every marked ending.
        const s = clock * 0.45;
        tx = CX + 112 * Math.sin(s * 0.9) + 18 * Math.sin(s * 2.3);
        ty = CY + 128 * Math.sin(s * 0.62 + 1.1);
        k = 0.035;
      }
      const a = reduced ? 1 : 1 - Math.pow(1 - k, (dt / 1000) * 60);
      const nx = lens.x + (tx - lens.x) * a;
      const ny = lens.y + (ty - lens.y) * a;
      const nr = lens.r > 0 || tr > LENS_R ? lens.r + (tr - lens.r) * (reduced ? 1 : Math.min(1, a * 1.6)) : lens.r;
      // At rest (held on a finding, or the pointer still), nothing is redrawn.
      if (Math.abs(nx - lens.x) < 0.02 && Math.abs(ny - lens.y) < 0.02 && Math.abs(nr - lens.r) < 0.02 && !intro.isActive()) return;
      lens.x = nx;
      lens.y = ny;
      lens.r = nr;
      draw();
    };

    // Entrance: the ridges ink in from the core, then the glass opens.
    const paths = Array.from(el.querySelectorAll<SVGPathElement>(".lp-ridge"));
    const intro = gsap.timeline();
    if (!reduced) {
      intro
        .fromTo(paths, { strokeDashoffset: 1 }, { strokeDashoffset: 0, duration: 1.1, ease: "power2.out", stagger: { amount: 0.9 } }, 0.1)
        .fromTo(el.querySelectorAll(".lp-mark"), { autoAlpha: 0 }, { autoAlpha: 1, duration: 0.3, stagger: 0.12 }, 1.1)
        .to(lens, { r: LENS_R, duration: 0.7, ease: "back.out(1.6)" }, 1.35);
    } else {
      gsap.set(paths, { strokeDashoffset: 0 });
    }

    draw();
    gsap.ticker.add(tick);
    window.addEventListener("pointermove", onMove, { passive: true });
    document.addEventListener("pointerleave", onLeave);
    const io = new IntersectionObserver(([e]) => (visible = e.isIntersecting));
    io.observe(el);
    return () => {
      gsap.ticker.remove(tick);
      intro.kill();
      window.removeEventListener("pointermove", onMove);
      document.removeEventListener("pointerleave", onLeave);
      io.disconnect();
    };
  }, [points]);

  return (
    <svg
      ref={svg}
      viewBox={`0 0 ${W} ${H}`}
      className="latent-print"
      role="img"
      aria-label={
        label ||
        "A fingerprint under a forensic loupe. Under the glass its ridges are lines of HTTP evidence; three ridge endings are circled as findings, and one of them is struck out after review."
      }
    >
      <defs>
        <clipPath id="lp-tip">
          <ellipse cx={CX} cy={CY + 8} rx={176} ry={222} />
        </clipPath>
        <clipPath id="lp-lens">
          <circle ref={clip} cx={CX} cy={CY} r={0} />
        </clipPath>
        <radialGradient id="lp-glass" cx="50%" cy="38%" r="70%">
          <stop offset="0%" stopColor="#0d120e" />
          <stop offset="100%" stopColor="#060807" />
        </radialGradient>
        {geo.map((r, i) => (
          <path key={i} id={`lp-r${i + 1}`} d={r.d} />
        ))}
      </defs>

      {/* The print, as it looks at a glance. */}
      <g clipPath="url(#lp-tip)">
        {geo.map((r, i) => (
          <path key={i} className="lp-ridge" d={r.d} pathLength={1} strokeDasharray="1 1" style={{ strokeOpacity: 0.78 - r.k * 0.014 }} />
        ))}
      </g>

      {/* Minutiae, circled as an examiner circles them. */}
      {points.map((p, i) => (
        <g key={p.n} className={`lp-mark ${p.out ? "is-out" : ""}`} data-mark={i}>
          <circle cx={p.x} cy={p.y} r={7.5} />
          <text x={p.x + 11} y={p.y + 4}>{p.n}</text>
        </g>
      ))}

      {/* Under the glass: magnified, and made of evidence. */}
      <g clipPath="url(#lp-lens)">
        {/* The glass's dark backing: the full frame for the loupe, the fingertip's
            own outline when it is opened over the whole print. */}
        <rect width={W} height={H} fill="url(#lp-glass)" className="lp-backing" />
        <ellipse cx={CX} cy={CY + 8} rx={184} ry={230} fill="url(#lp-glass)" className="lp-backing-open" />
        <g ref={mag}>
          <g clipPath="url(#lp-tip)">
            {geo.map((r, i) => (
              <path key={i} className="lp-ridge-under" d={r.d} />
            ))}
            {geo.map((r, i) => (
              <text key={i} className="lp-text" dy="2.1">
                <textPath href={`#lp-r${i + 1}`}>{evidenceFor(i, r.len, evidence.length ? evidence : EVIDENCE)}</textPath>
              </text>
            ))}
          </g>
          {points.map((p) => (
            <g key={p.n} className={`lp-tag ${p.out ? "is-out" : ""}`}>
              <circle cx={p.x} cy={p.y} r={5.5} />
              <line x1={p.x - 4} y1={p.y - 4} x2={p.x - 9} y2={p.y - 9} />
              <rect x={p.x - 24} y={p.y - 18} width={15} height={9} rx={1} />
              <text className="lp-tag-n" x={p.x - 16.5} y={p.y - 11.4}>{p.n}</text>
              <text className="lp-tag-t" x={p.x} y={p.y + 14}>{p.title}</text>
              {p.out && <line className="lp-strike" x1={p.x - p.title.length * 1.35} y1={p.y + 12.4} x2={p.x + p.title.length * 1.35} y2={p.y + 12.4} />}
            </g>
          ))}
        </g>
      </g>

      {/* The loupe itself: a rim with a measuring scale. */}
      <g ref={ring} className="lp-ring" transform={`translate(${CX} ${CY}) scale(0.001)`} aria-hidden="true">
        <circle r={LENS_R} />
        <circle r={LENS_R + 3.5} className="lp-rim" />
        {Array.from({ length: 48 }, (_, i) => {
          const t = (i / 48) * Math.PI * 2;
          const long = i % 6 === 0;
          const r0 = LENS_R + 3.5;
          const r1 = r0 + (long ? 6 : 3);
          return <line key={i} x1={r0 * Math.cos(t)} y1={r0 * Math.sin(t)} x2={r1 * Math.cos(t)} y2={r1 * Math.sin(t)} />;
        })}
        <text x={LENS_R * 0.72} y={-LENS_R * 0.78} className="lp-mag">×{MAG}</text>
      </g>
    </svg>
  );
}
