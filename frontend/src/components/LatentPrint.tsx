"use client";
import { CSSProperties, useEffect, useId, useMemo, useRef } from "react";
import { gsap } from "@/lib/gsap";
import { motionReduced } from "@/lib/motion";
import GEOMETRY from "@/lib/print-ridges.json";

/**
 * The latent print.
 *
 * The sign-in page's one image: a single fingerprint lifted in bone powder, and a
 * forensic loupe that the pointer carries over it. Under the glass the ridges give way to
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
 *  - hold: choosing a finding carries the loupe to it; "all" opens the glass over
 *    the whole print.
 * Reduced motion: no entrance and no drift; the loupe rests on the first finding
 * and moves only where the pointer puts it.
 *
 * With `chart` it is presented the way an examiner charts a print for court: the
 * findings numbered at the ridge they sit on, leader lines out to the margin, and
 * a photographic scale along two edges.
 *
 * Synthetic: the print is grown by an algorithm (design/latent-print), not taken
 * from a finger, and the evidence is invented. The picture and the ridge paths
 * come from the same run, so the text under the glass lies on the ridges seen
 * outside it.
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

export type PrintStanding = "Confirmed" | "Needs review" | "False positive";
export type PrintMark = { n: string; title: string; out?: boolean; standing?: PrintStanding };
/** Where the loupe is held: a mark by index, or the whole print. */
export type PrintHold = number | "all" | null;

const W = 400;
const H = 480;
const CX = 204;
const CY = 236;
const LENS_R = 68;
// Ridges on a real finger sit about half a millimetre apart; at that scale a
// millimetre is this many print units, which is what the rulers are cut to.
const MM = 14.8;
const MAG = 1.75;

const EVIDENCE = [
  "GET /api/account HTTP/1.1",
  "Host: portal.example.test",
  "Cookie: sid=9f2c41e7",
  "HTTP/1.1 200 OK",
  "Server: nginx/1.18.0",
  "Content-Type: application/json",
  "Set-Cookie: lang=en; Path=/",
  "Content-Security-Policy: default-src 'self'",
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
  [255, 166],
  [288, 246],
  [238, 339],
];
const DEFAULT_MARKS: PrintMark[] = [
  { n: "01", title: "Server version disclosed", standing: "Confirmed" },
  { n: "02", title: "Cookie lacks HttpOnly", standing: "Needs review" },
  { n: "03", title: "CSP missing", out: true, standing: "False positive" },
];

type Ridge = { d: string; len: number };
const RIDGES: Ridge[] = GEOMETRY.d.map((d, i) => ({ d, len: GEOMETRY.len[i] }));
const ENDS = GEOMETRY.ends as [number, number][];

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

const STANDING_TONE: Record<string, string> = {
  Confirmed: "text-accent",
  "Needs review": "text-warn",
  "False positive": "text-danger",
};

/** From the ring's edge out to the margin, level with its label. */
const leader = (x: number, y: number) => `M${(x + 8.5).toFixed(1)} ${y.toFixed(1)}L${W + 14} ${y.toFixed(1)}`;

/** The L-shaped photographic scale a print is photographed against, in true
 *  proportion to the ridges: millimetres along the foot and the left edge. */
function Scale() {
  const tick = (i: number) => (i % 10 === 0 ? 9 : i % 5 === 0 ? 6.5 : 4);
  const x0 = 14;
  const y0 = H - 4;
  const nx = 25;
  const ny = 30;
  return (
    <svg viewBox={`0 0 ${W} ${H}`} className="lp-layer lp-scale" aria-hidden="true">
      <path d={`M${x0} ${y0 - ny * MM}V${y0}H${x0 + nx * MM}`} />
      {Array.from({ length: nx }, (_, k) => k + 1).map((i) => (
        <line key={`x${i}`} x1={x0 + i * MM} x2={x0 + i * MM} y1={y0} y2={y0 - tick(i)} />
      ))}
      {Array.from({ length: ny }, (_, k) => k + 1).map((i) => (
        <line key={`y${i}`} y1={y0 - i * MM} y2={y0 - i * MM} x1={x0} x2={x0 + tick(i)} />
      ))}
      {[10, 20].map((i) => (
        <g key={i}>
          <text x={x0 + i * MM} y={y0 + 11} textAnchor="middle">{i}</text>
          <text x={x0 - 5} y={y0 - i * MM + 3} textAnchor="end">{i}</text>
        </g>
      ))}
      <text x={x0 + nx * MM} y={y0 + 11} textAnchor="end">mm</text>
    </svg>
  );
}

export default function LatentPrint({
  hold = null,
  marks = DEFAULT_MARKS,
  evidence = EVIDENCE,
  label,
  chart = false,
  selected,
  onSelect,
}: {
  /** Hold the loupe on mark i, or open it over the whole print. */
  hold?: PrintHold;
  marks?: PrintMark[];
  /** Lines set along the ridges. */
  evidence?: string[];
  label?: string;
  /** Chart the findings: leader lines, margin labels and a photographic scale. */
  chart?: boolean;
  /** Charted only: the finding being followed, and choosing another. */
  selected?: number;
  onSelect?: (i: number) => void;
}) {
  const geo = RIDGES;
  const uid = useId().replace(/[^a-zA-Z0-9]/g, "");
  const root = useRef<HTMLDivElement>(null);
  const base = useRef<SVGSVGElement>(null);
  const inkEl = useRef<HTMLDivElement>(null);
  const ownHold = useRef<number | null>(null); // a margin label under the pointer
  const lensEl = useRef<HTMLDivElement>(null);
  const innerEl = useRef<HTMLDivElement>(null);
  const ringEl = useRef<HTMLDivElement>(null);
  const holdRef = useRef<PrintHold>(null);
  holdRef.current = hold;
  const marksKey = marks.map((m) => `${m.n}|${m.title}|${m.out ? 1 : 0}`).join(";");
  const lines = evidence.length ? evidence : EVIDENCE;
  const linesKey = lines.join("\n");

  const points = useMemo(() => {
    const used = new Set<number>();
    return marks.slice(0, SPOTS.length).map((m, idx) => {
      const at = SPOTS[idx];
      let best = 0;
      let bd = Infinity;
      ENDS.forEach(([x, y], i) => {
        const d = Math.hypot(x - at[0], y - at[1]);
        if (d < bd && !used.has(i)) {
          bd = d;
          best = i;
        }
      });
      used.add(best);
      return { ...m, x: ENDS[best][0], y: ENDS[best][1] };
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [marksKey]);

  // The text along each ridge, built once per evidence set.
  const texts = useMemo(() => geo.map((r, i) => evidenceFor(i, r.len, lines)), [geo, linesKey]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    const el = root.current;
    const svg = base.current;
    const lens = lensEl.current;
    const inner = innerEl.current;
    const ring = ringEl.current;
    const ink = inkEl.current;
    if (!el || !svg || !ink || !lens || !inner || !ring) return;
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
        el.querySelectorAll(`[data-callout="${i}"]`).forEach((c) => c.classList.add("is-found"));
        const mark = svg.querySelector<SVGGElement>(`[data-mark="${i}"]`);
        if (mark) {
          mark.classList.add("is-found");
          if (!reduced) gsap.fromTo(mark, { scale: 1.8, svgOrigin: `${p.x} ${p.y}` }, { scale: 1, svgOrigin: `${p.x} ${p.y}`, duration: 0.35, ease: "power3.out" });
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
      const f = holdRef.current ?? ownHold.current;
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
        tx = CX + 104 * Math.sin(sc * 0.9) + 18 * Math.sin(sc * 2.3);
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

    // Entrance: the powder takes from the core outward, the chart is drawn, then
    // the glass opens. The print is a picture, so this is one mask growing over
    // it, dropped as soon as it is done.
    const intro = gsap.timeline();
    if (!reduced) {
      const m = { r: 0 };
      const mask = () => {
        const g = `radial-gradient(circle at 51% 46%, #000 ${m.r}%, transparent ${m.r + 26}%)`;
        ink.style.maskImage = g;
        ink.style.setProperty("-webkit-mask-image", g);
      };
      mask();
      intro
        .to(m, {
          r: 100,
          duration: 1.5,
          ease: "power2.inOut",
          onUpdate: mask,
          onComplete: () => {
            ink.style.maskImage = "";
            ink.style.removeProperty("-webkit-mask-image");
          },
        }, 0.1)
        .fromTo(svg.querySelectorAll(".lp-mark"), { autoAlpha: 0 }, { autoAlpha: 1, duration: 0.3, stagger: 0.12 }, 1.05)
        .fromTo(el.querySelectorAll(".lp-lead-bg"), { autoAlpha: 0 }, { autoAlpha: 1, duration: 0.3, stagger: 0.12 }, 1.2)
        .fromTo(el.querySelectorAll(".lp-lead"), { strokeDashoffset: 1 }, { strokeDashoffset: 0, duration: 0.5, ease: "power3.out", stagger: 0.12 }, 1.15)
        .fromTo(el.querySelectorAll(".lp-callout"), { autoAlpha: 0, x: -6 }, { autoAlpha: 1, x: 0, duration: 0.4, ease: "power3.out", stagger: 0.12, clearProps: "transform" }, 1.4)
        .to(st, { s: 1, duration: 0.6, ease: "back.out(1.5)", onUpdate: () => (dirty = true) }, 1.3);
    }

    // GSAP slows its clock when frames arrive late, so on a machine that cannot
    // keep up the print would sit half revealed. Past this it is simply shown.
    const cap = setTimeout(() => intro.progress(1), 4000);

    if (reduced) {
      // The loupe does not travel, so nothing would ever pass over the others.
      el.querySelectorAll("[data-mark], [data-callout]").forEach((m) => m.classList.add("is-found"));
      points.forEach((_, i) => found.add(i));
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
      clearTimeout(cap);
      intro.kill();
      ink.style.maskImage = "";
      ink.style.removeProperty("-webkit-mask-image");
      window.removeEventListener("pointermove", onMove);
      document.removeEventListener("pointerleave", onLeave);
      ro.disconnect();
      io.disconnect();
    };
  }, [points]);

  /** The evidence, as it is under the glass: ridges of text and the tagged
   *  findings. Used twice -- magnified for the loupe, plain for the open view. */
  const evidenceLayer = (
    <>
      <g>
        {geo.map((_, i) => (
          <use key={i} href={`#${uid}-r${i}`} className="lp-ridge-under" />
        ))}
        {geo.map((_, i) => (
          <text key={i} className="lp-text" dy="1.7">
            <textPath href={`#${uid}-r${i}`}>{texts[i]}</textPath>
          </text>
        ))}
      </g>
      {points.map((p) => (
        <g key={p.n} className={`lp-tag ${p.out ? "is-out" : ""} ${p.standing === "Needs review" ? "is-held" : ""}`}>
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
      className={`latent-print ${chart ? "is-charted" : ""}`}
      role="img"
      aria-label={
        label ||
        "A fingerprint under a forensic loupe. Under the glass its ridges are lines of HTTP evidence; three ridge endings are circled as findings, and one of them is struck out after review."
      }
    >
      {/* The ridge paths, once; both evidence layers refer to them. */}
      <svg width="0" height="0" className="absolute" aria-hidden="true">
        <defs>
          {geo.map((r, i) => (
            <path key={i} id={`${uid}-r${i}`} d={r.d} />
          ))}
        </defs>
      </svg>

      {chart && <Scale />}

      {/* The print, as it looks at a glance. */}
      <div ref={inkEl} className="lp-layer lp-ink" aria-hidden="true">
        {/* eslint-disable-next-line @next/next/no-img-element */}
        <img src="/latent-print.webp" alt="" width={1100} height={1320} decoding="async" fetchPriority="high" draggable={false} />
      </div>
      <svg ref={base} viewBox={`0 0 ${W} ${H}`} className="lp-layer" aria-hidden="true">
        {chart &&
          points.map((p, i) => (
            <g key={p.n} className={`lp-leader hidden xl:block ${STANDING_TONE[p.standing || ""] || ""}`} data-callout={i}>
              <path className="lp-lead-bg" d={leader(p.x, p.y)} />
              <path className="lp-lead" d={leader(p.x, p.y)} pathLength={1} strokeDasharray="1 1" />
            </g>
          ))}
        {points.map((p, i) => (
          <g key={p.n} className={`lp-mark ${p.out ? "is-out" : ""} ${p.standing === "Needs review" ? "is-held" : ""}`} data-mark={i}>
            <circle cx={p.x} cy={p.y} r={8.5} />
            <text className={chart ? "xl:hidden" : undefined} x={p.x + 12} y={p.y + 3.5}>{p.n}</text>
          </g>
        ))}
      </svg>

      {/* Opened over the whole print: the evidence unmagnified. */}
      <svg viewBox={`0 0 ${W} ${H}`} className="lp-layer lp-open" aria-hidden="true">
        {evidenceLayer}
      </svg>

      {/* The loupe: a round window, and behind it the magnified evidence, drawn
          once. Both move by transform only. */}
      <div ref={lensEl} className="lp-lens" aria-hidden="true">
        <div ref={innerEl} className="lp-lens-inner">
          <svg viewBox={`0 0 ${W} ${H}`} width="100%" height="100%">
            {evidenceLayer}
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
        </svg>
      </div>

      {chart && (
        <ul className="lp-callouts">
          {points.map((p, i) => (
            <li key={p.n} className="lp-callout" data-callout={i} style={{ "--y": `${(p.y / H) * 100}%` } as CSSProperties}>
              <button
                type="button"
                className={`lp-callout-btn ${STANDING_TONE[p.standing || ""] || "text-muted"} ${selected === i ? "is-on" : ""}`}
                aria-pressed={selected === i}
                onClick={() => onSelect?.(i)}
                onMouseEnter={() => (ownHold.current = i)}
                onMouseLeave={() => (ownHold.current = null)}
              >
                <span className="exhibit">{p.n}</span>
                <span className="grid gap-1.5 min-w-0">
                  <span className={`text-[13.5px] leading-tight font-medium text-text ${p.out ? "line-through decoration-danger/70" : ""}`}>{p.title}</span>
                  <span className="verdict-stamp">{p.standing}</span>
                </span>
              </button>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
