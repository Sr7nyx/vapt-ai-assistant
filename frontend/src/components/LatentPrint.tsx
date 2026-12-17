"use client";
import { useEffect, useId, useMemo, useRef } from "react";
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
 *
 * Performance. The evidence under the glass is about thirty lines of text set
 * along curves, which is expensive to lay out and paint. So it is never repainted
 * while the loupe moves: it is drawn once, magnified, into its own layer, and the
 * loupe is a round window over that layer. Moving the loupe slides the window
 * one way and the layer the other, both as transforms -- work the compositor does
 * on the GPU without touching layout or paint. The print itself is a static
 * layer underneath. Opening over the whole print cross-fades to a third,
 * unmagnified layer rather than growing the window.
 */

export type PrintFocus = "verify" | "challenge" | "report" | null;
/** A circled ridge ending: one finding. */
// The glass shows about 25 characters of a label at that depth; a longer
// finding title is cut at a word so it reads whole inside the rim.
const TAG_CHARS = 24;
function fit(t: string) {
  if (t.length <= TAG_CHARS) return t;
  const cut = t.slice(0, TAG_CHARS - 1);
  const sp = cut.lastIndexOf(" ");
  return (sp > 12 ? cut.slice(0, sp) : cut).replace(/[\s,;:–-]+$/, "") + "…";
}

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
  const uid = useId().replace(/[^a-zA-Z0-9]/g, "");
  const root = useRef<HTMLDivElement>(null);
  const base = useRef<SVGSVGElement>(null);
  const lensEl = useRef<HTMLDivElement>(null);
  const innerEl = useRef<HTMLDivElement>(null);
  const ringEl = useRef<HTMLDivElement>(null);
  const holdRef = useRef<PrintHold>(null);
  holdRef.current = hold !== undefined ? hold : focus ? FOCUS_TO[focus] : null;
  const marksKey = marks.map((m) => `${m.n}|${m.title}|${m.out ? 1 : 0}`).join(";");
  const lines = evidence.length ? evidence : EVIDENCE;
  const linesKey = lines.join("\n");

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

  // The text along each ridge, built once per evidence set.
  const texts = useMemo(() => geo.map((r, i) => evidenceFor(i, r.len, lines)), [geo, linesKey]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    const el = root.current;
    const svg = base.current;
    const lens = lensEl.current;
    const inner = innerEl.current;
    const ring = ringEl.current;
    if (!el || !svg || !lens || !inner || !ring) return;
    const reduced = motionReduced();
    const st = { x: points[0]?.x ?? CX, y: points[0]?.y ?? CY, s: reduced ? 1 : 0, open: false };
    const pointer = { x: 0, y: 0, on: false };
    const found = new Set<number>();
    let k = el.clientWidth / W; // CSS px per print unit
    let visible = true;
    let clock = 0;
    let dirty = true;

    // Sizes depend only on the box, so they are set on resize, never per frame.
    const size = () => {
      k = el.clientWidth / W || k;
      const d = 2 * LENS_R * k;
      lens.style.width = lens.style.height = `${d}px`;
      inner.style.width = `${W * MAG * k}px`;
      inner.style.height = `${H * MAG * k}px`;
      const rd = 2 * (LENS_R + 12) * k;
      ring.style.width = ring.style.height = `${rd}px`;
      dirty = true;
    };

    const place = () => {
      const { x, y, s } = st;
      lens.style.transform = `translate3d(${(x - LENS_R) * k}px, ${(y - LENS_R) * k}px, 0) scale(${s})`;
      inner.style.transform = `translate3d(${-(x * MAG - LENS_R) * k}px, ${-(y * MAG - LENS_R) * k}px, 0)`;
      ring.style.transform = `translate3d(${(x - LENS_R - 12) * k}px, ${(y - LENS_R - 12) * k}px, 0) scale(${s})`;
      // A finding is marked when the glass passes over it, and stays marked.
      if (st.s < 0.5 || st.open) return;
      points.forEach((p, i) => {
        if (found.has(i) || Math.hypot(p.x - x, p.y - y) > LENS_R * 0.7) return;
        found.add(i);
        const mark = svg.querySelector<SVGGElement>(`[data-mark="${i}"]`);
        if (mark) {
          mark.classList.add("is-found");
          if (!reduced) gsap.fromTo(mark, { scale: 1.8, transformOrigin: `${p.x}px ${p.y}px` }, { scale: 1, duration: 0.35, ease: "power3.out" });
        }
      });
    };

    const onMove = (e: PointerEvent) => {
      if (e.pointerType === "touch") return; // on touch the loupe keeps its own course
      const r = el.getBoundingClientRect();
      const x = (e.clientX - r.left) / k;
      const y = (e.clientY - r.top) / k;
      pointer.on = x > -20 && x < W + 20 && y > -20 && y < H + 20;
      if (pointer.on) {
        pointer.x = x;
        pointer.y = y;
      }
    };
    const onLeave = () => (pointer.on = false);

    const tick = (_t: number, dt: number) => {
      if (!visible || document.hidden) return;
      clock += dt / 1000;
      const f = holdRef.current;
      const open = f === "all";
      if (open !== st.open) {
        st.open = open;
        el.classList.toggle("is-open", open);
      }
      let tx: number;
      let ty: number;
      let kk = 0.045;
      if (f !== null && f !== "all" && points[f]) {
        tx = points[f].x;
        ty = points[f].y;
        kk = 0.08;
      } else if (open) {
        tx = CX;
        ty = CY;
        kk = 0.08;
      } else if (pointer.on) {
        tx = pointer.x;
        ty = pointer.y;
        kk = 0.16;
      } else if (reduced || !points.length) {
        tx = st.x;
        ty = st.y;
      } else {
        // The idle course: a slow figure over the print, about fourteen seconds
        // round, passing every marked ending.
        const sc = clock * 0.45;
        tx = CX + 112 * Math.sin(sc * 0.9) + 18 * Math.sin(sc * 2.3);
        ty = CY + 128 * Math.sin(sc * 0.62 + 1.1);
        kk = 0.035;
      }
      const a = reduced ? 1 : 1 - Math.pow(1 - kk, (dt / 1000) * 60);
      const nx = st.x + (tx - st.x) * a;
      const ny = st.y + (ty - st.y) * a;
      // At rest (held on a finding, or the pointer still), nothing is written.
      if (!dirty && Math.abs(nx - st.x) < 0.02 && Math.abs(ny - st.y) < 0.02 && !intro.isActive()) return;
      st.x = nx;
      st.y = ny;
      dirty = false;
      place();
    };

    // Entrance: the ridges ink in from the core, then the glass opens.
    const paths = Array.from(svg.querySelectorAll<SVGPathElement>(".lp-ridge"));
    const intro = gsap.timeline();
    if (!reduced) {
      intro
        .fromTo(paths, { strokeDashoffset: 1 }, { strokeDashoffset: 0, duration: 1.1, ease: "power2.out", stagger: { amount: 0.9 } }, 0.1)
        .fromTo(svg.querySelectorAll(".lp-mark"), { autoAlpha: 0 }, { autoAlpha: 1, duration: 0.3, stagger: 0.12 }, 1.1)
        .to(st, { s: 1, duration: 0.6, ease: "back.out(1.7)", onUpdate: () => (dirty = true) }, 1.35);
    } else {
      gsap.set(paths, { strokeDashoffset: 0 });
    }

    size();
    place();
    gsap.ticker.add(tick);
    window.addEventListener("pointermove", onMove, { passive: true });
    document.addEventListener("pointerleave", onLeave);
    const ro = new ResizeObserver(size);
    ro.observe(el);
    const io = new IntersectionObserver(([e]) => (visible = e.isIntersecting));
    io.observe(el);
    return () => {
      gsap.ticker.remove(tick);
      intro.kill();
      window.removeEventListener("pointermove", onMove);
      document.removeEventListener("pointerleave", onLeave);
      ro.disconnect();
      io.disconnect();
    };
  }, [points]);

  const tip = `${uid}-tip`;

  /** The evidence, as it is under the glass: ridges of text and the tagged
   *  findings. Drawn twice -- magnified for the loupe, plain for the open view. */
  const evidenceLayer = (prefix: string, backing: "rect" | "tip") => (
    <>
      <defs>
        <clipPath id={`${prefix}-clip`}>
          <ellipse cx={CX} cy={CY + 8} rx={176} ry={222} />
        </clipPath>
        <radialGradient id={`${prefix}-glass`} cx="50%" cy="38%" r="70%">
          <stop offset="0%" stopColor="#0d120e" />
          <stop offset="100%" stopColor="#060807" />
        </radialGradient>
        {geo.map((r, i) => (
          <path key={i} id={`${prefix}-r${i}`} d={r.d} />
        ))}
      </defs>
      {backing === "rect" ? (
        <rect width={W} height={H} fill={`url(#${prefix}-glass)`} />
      ) : (
        <ellipse cx={CX} cy={CY + 8} rx={184} ry={230} fill={`url(#${prefix}-glass)`} />
      )}
      <g clipPath={`url(#${prefix}-clip)`}>
        {geo.map((r, i) => (
          <path key={i} className="lp-ridge-under" d={r.d} />
        ))}
        {geo.map((r, i) => (
          <text key={i} className="lp-text" dy="2.1">
            <textPath href={`#${prefix}-r${i}`}>{texts[i]}</textPath>
          </text>
        ))}
      </g>
      {points.map((p) => (
        <g key={p.n} className={`lp-tag ${p.out ? "is-out" : ""}`}>
          <circle cx={p.x} cy={p.y} r={5.5} />
          <line x1={p.x - 4} y1={p.y - 4} x2={p.x - 9} y2={p.y - 9} />
          <rect x={p.x - 24} y={p.y - 18} width={15} height={9} rx={1} />
          <text className="lp-tag-n" x={p.x - 16.5} y={p.y - 11.4}>{p.n}</text>
          <text className="lp-tag-t" x={p.x} y={p.y + 14}>{fit(p.title)}</text>
          {p.out && <line className="lp-strike" x1={p.x - fit(p.title).length * 1.35} y1={p.y + 12.4} x2={p.x + fit(p.title).length * 1.35} y2={p.y + 12.4} />}
        </g>
      ))}
    </>
  );

  return (
    <div
      ref={root}
      className="latent-print"
      role="img"
      aria-label={
        label ||
        "A fingerprint under a forensic loupe. Under the glass its ridges are lines of HTTP evidence; three ridge endings are circled as findings, and one of them is struck out after review."
      }
    >
      {/* The print, as it looks at a glance. Static once inked. */}
      <svg ref={base} viewBox={`0 0 ${W} ${H}`} className="lp-layer" aria-hidden="true">
        <defs>
          <clipPath id={tip}>
            <ellipse cx={CX} cy={CY + 8} rx={176} ry={222} />
          </clipPath>
        </defs>
        <g clipPath={`url(#${tip})`}>
          {geo.map((r, i) => (
            <path key={i} className="lp-ridge" d={r.d} pathLength={1} strokeDasharray="1 1" style={{ strokeOpacity: 0.78 - r.k * 0.014 }} />
          ))}
        </g>
        {points.map((p, i) => (
          <g key={p.n} className={`lp-mark ${p.out ? "is-out" : ""}`} data-mark={i}>
            <circle cx={p.x} cy={p.y} r={7.5} />
            <text x={p.x + 11} y={p.y + 4}>{p.n}</text>
          </g>
        ))}
      </svg>

      {/* Opened over the whole print: the evidence unmagnified. */}
      <svg viewBox={`0 0 ${W} ${H}`} className="lp-layer lp-open" aria-hidden="true">
        {evidenceLayer(`${uid}-o`, "tip")}
      </svg>

      {/* The loupe: a round window, and behind it the magnified evidence, drawn
          once. Both move by transform only. */}
      <div ref={lensEl} className="lp-lens" aria-hidden="true">
        <div ref={innerEl} className="lp-lens-inner">
          <svg viewBox={`0 0 ${W} ${H}`} width="100%" height="100%">
            {evidenceLayer(`${uid}-l`, "rect")}
          </svg>
        </div>
      </div>
      <div ref={ringEl} className="lp-ring" aria-hidden="true">
        <svg viewBox={`${-(LENS_R + 12)} ${-(LENS_R + 12)} ${2 * (LENS_R + 12)} ${2 * (LENS_R + 12)}`} width="100%" height="100%">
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
        </svg>
      </div>
    </div>
  );
}
