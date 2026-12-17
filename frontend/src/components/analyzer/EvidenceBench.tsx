"use client";
import { ReactNode, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { gsap } from "@/lib/gsap";
import { motionReduced } from "@/lib/motion";
import { Chunk } from "@/lib/run";
import { Lead } from "@/lib/types";

/**
 * The evidence bench.
 *
 * The evidence is the specimen, so it gets the room. One pane, two states:
 *
 *  - Edit: the operator's own text, with line numbers. Leads from the free
 *    pre-scan are marked in the gutter as you paste, before anything is spent.
 *  - Examine: everything that was sent (typed text and attachments), read-only,
 *    as the pipeline sees it. During a run the forensic light passes down it
 *    once and the sweep's leads fluoresce as it reaches them; then the parts the
 *    model is reading are lit; findings are tagged on the lines they quote as
 *    they are logged, and their checks and verdicts are marked on the tags.
 *
 * Everything drawn is positioned by line, from one fixed line height, so the
 * layers (highlights, markers, tags, light) are a handful of absolutely placed
 * elements over a single text node -- cheap at thousands of lines.
 */

export const LH = 20; // px per line
const PAD = 12; // px above the first line
const CHAR_W = 7.22; // JetBrains Mono at 12px
const MAX_SWEEP_S = 2.4;

export type Exhibit = { n: number; line: number; title: string; tone: "bone" | "ok" | "bad" | "warn" | "busy" };
export type Mark = { line: number; lead: Lead };

const top = (line: number) => PAD + (line - 1) * LH;

export default function EvidenceBench({
  mode,
  value,
  onChange,
  text,
  marks,
  exhibits = [],
  chunks = [],
  reading = false,
  sweepKey,
  focus,
  onExhibit,
  placeholder,
  toolbar,
  footer,
}: {
  mode: "edit" | "examine";
  /** Edit mode: the typed evidence. */
  value: string;
  onChange: (v: string) => void;
  /** Examine mode: everything that was sent. */
  text: string;
  marks: Mark[];
  exhibits?: Exhibit[];
  chunks?: Chunk[];
  /** True while the model is reading (lights the parts being read). */
  reading?: boolean;
  /** Changes once per run, when the sweep's leads are known: plays the pass. */
  sweepKey?: string | null;
  /** Scroll to and flash a line. The nonce makes repeat clicks replay. */
  focus?: { line: number; nonce: number } | null;
  onExhibit?: (n: number) => void;
  placeholder?: string;
  toolbar?: ReactNode;
  footer?: ReactNode;
}) {
  const scroller = useRef<HTMLDivElement>(null);
  const band = useRef<HTMLDivElement>(null);
  const markRefs = useRef(new Map<string, HTMLElement>());
  const tagRefs = useRef(new Map<number, HTMLElement>());
  const seenTags = useRef(new Set<number>());
  const userScrolled = useRef(false);
  const [sweeping, setSweeping] = useState(false);
  const [flash, setFlash] = useState<{ line: number; nonce: number } | null>(null);

  const body = mode === "edit" ? value : text;
  const lineCount = useMemo(() => (body.match(/\n/g)?.length ?? 0) + 1, [body]);
  const longest = useMemo(() => body.split("\n").reduce((m, l) => Math.max(m, l.length), 0), [body]);
  const height = PAD * 2 + lineCount * LH;
  const numbers = useMemo(() => Array.from({ length: lineCount }, (_, i) => i + 1).join("\n"), [lineCount]);
  const gutterW = Math.max(3, String(lineCount).length) * 7.4 + 64;

  // Lines with a lead, once each (several leads can share a line).
  const leadLines = useMemo(() => {
    const m = new Map<number, Lead[]>();
    for (const { line, lead } of marks) {
      if (line < 1 || line > lineCount) continue;
      m.set(line, [...(m.get(line) || []), lead]);
    }
    return m;
  }, [marks, lineCount]);

  const tagsByLine = useMemo(() => {
    const m = new Map<number, Exhibit[]>();
    for (const x of exhibits) {
      if (x.line < 1 || x.line > lineCount) continue;
      m.set(x.line, [...(m.get(x.line) || []), x].sort((a, b) => a.n - b.n));
    }
    return m;
  }, [exhibits, lineCount]);

  // The operator scrolling takes the view back from the sweep's follow.
  useEffect(() => {
    const el = scroller.current;
    if (!el) return;
    const take = () => (userScrolled.current = true);
    el.addEventListener("wheel", take, { passive: true });
    el.addEventListener("touchstart", take, { passive: true });
    el.addEventListener("keydown", take);
    return () => {
      el.removeEventListener("wheel", take);
      el.removeEventListener("touchstart", take);
      el.removeEventListener("keydown", take);
    };
  }, []);

  // --- The pass -----------------------------------------------------------------
  // Plays once per run, the moment the sweep's results are in: the light travels
  // down the evidence and each lead lights as the beam reaches its line. The data
  // is real; only its pacing is staged, at a speed a reader can follow.
  useLayoutEffect(() => {
    if (!sweepKey || mode !== "examine") return;
    const el = scroller.current;
    const beam = band.current;
    const nodes = Array.from(markRefs.current.entries());
    if (!el || !beam) return;
    if (motionReduced()) {
      nodes.forEach(([, n]) => gsap.set(n, { autoAlpha: 1, scale: 1 }));
      return;
    }
    userScrolled.current = false;
    setSweeping(true);
    const dur = Math.min(MAX_SWEEP_S, Math.max(0.9, lineCount * 0.012));
    const tl = gsap.timeline({ onComplete: () => setSweeping(false) });
    nodes.forEach(([, n]) => gsap.set(n, { autoAlpha: 0, scale: 0.4 }));
    tl.fromTo(
      beam,
      { y: -140, autoAlpha: 1 },
      {
        y: height,
        duration: dur,
        ease: "power1.inOut",
        onUpdate() {
          if (userScrolled.current) return;
          const y = Number(gsap.getProperty(beam, "y"));
          el.scrollTop = Math.max(0, y - el.clientHeight * 0.55);
        },
      },
      0
    );
    tl.to(beam, { autoAlpha: 0, duration: 0.25 }, dur - 0.1);
    nodes.forEach(([, n]) => {
      const line = Number(n.dataset.line) || 1;
      const at = (Math.min(1, (top(line) + 140) / (height + 140))) * dur;
      tl.to(n, { autoAlpha: 1, scale: 1, duration: 0.22, ease: "back.out(2.4)" }, at);
    });
    // Back to the first lead once the pass is done, so the view ends on
    // something rather than the bottom of the file.
    tl.call(() => {
      if (userScrolled.current) return;
      const first = nodes.map(([, n]) => Number(n.dataset.line)).sort((a, b) => a - b)[0];
      el.scrollTo({ top: first ? Math.max(0, top(first) - 60) : 0, behavior: "smooth" });
    }, [], dur + 0.15);
    return () => {
      tl.kill();
      setSweeping(false);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sweepKey, mode]);

  // --- Tags arriving ------------------------------------------------------------
  // A finding is logged by setting its tag down on the line it quotes.
  useLayoutEffect(() => {
    for (const [n, el] of Array.from(tagRefs.current.entries())) {
      if (seenTags.current.has(n)) continue;
      seenTags.current.add(n);
      if (motionReduced() || mode !== "examine") continue;
      gsap.fromTo(el, { autoAlpha: 0, y: -8, scale: 1.35 }, { autoAlpha: 1, y: 0, scale: 1, duration: 0.32, ease: "power4.in" });
    }
  }, [exhibits, mode]);
  useEffect(() => {
    if (!exhibits.length) seenTags.current.clear();
  }, [exhibits.length]);

  // --- Focus --------------------------------------------------------------------
  useEffect(() => {
    if (!focus || !scroller.current) return;
    userScrolled.current = true; // a deliberate jump; the sweep must not pull it back
    scroller.current.scrollTo({ top: Math.max(0, top(focus.line) - scroller.current.clientHeight * 0.35), behavior: motionReduced() ? "auto" : "smooth" });
    setFlash(focus);
    const t = window.setTimeout(() => setFlash(null), 1600);
    return () => clearTimeout(t);
  }, [focus]);

  const contentW = Math.max(longest * CHAR_W + 32, 0);

  return (
    <div className="bench">
      {toolbar && <div className="bench-bar">{toolbar}</div>}
      <div ref={scroller} className="bench-scroll pane-scroll" tabIndex={mode === "examine" ? 0 : -1} aria-label="Evidence">
        <div className="relative flex" style={{ height, minWidth: "100%", width: `calc(${gutterW}px + ${contentW}px)` }}>
          {/* Gutter: line numbers, lead markers, exhibit tags. Sticky, so it stays
              put when long lines scroll sideways. */}
          <div className="bench-gutter" style={{ width: gutterW, height }}>
            {chunks.length > 1 &&
              chunks.map((c) => (
                <span
                  key={c.index}
                  className={`chunk-bracket is-${c.state}`}
                  style={{ top: top(c.from), height: (c.to - c.from + 1) * LH }}
                  title={`Part ${c.index + 1}: lines ${c.from}\u2013${c.to}${c.found !== undefined ? ` \u00b7 ${c.found} finding(s)` : ""}`}
                />
              ))}
            <pre className="bench-numbers" aria-hidden="true" style={{ paddingTop: PAD }}>{numbers}</pre>
            {Array.from(leadLines.entries()).map(([line, leads]) => (
              <span
                key={`m${line}`}
                ref={(el) => {
                  const id = leads[0].id;
                  if (el) markRefs.current.set(id, el);
                  else markRefs.current.delete(id);
                }}
                data-line={line}
                className="lead-mark"
                style={{ top: top(line) + LH / 2 - 4 }}
                title={leads.map((l) => `${l.id} \u00b7 ${l.label}`).join("\n")}
              />
            ))}
            {Array.from(tagsByLine.entries()).map(([line, xs]) => (
              <button
                key={`t${line}`}
                ref={(el) => {
                  if (el) tagRefs.current.set(xs[0].n, el);
                  else tagRefs.current.delete(xs[0].n);
                }}
                type="button"
                className={`line-tag tone-${xs[0].tone}`}
                style={{ top: top(line) + 3 }}
                onClick={() => onExhibit?.(xs[0].n)}
                title={xs.map((x) => `Exhibit ${String(x.n).padStart(2, "0")}: ${x.title}`).join("\n")}
                aria-label={`Exhibit ${xs[0].n}${xs.length > 1 ? ` and ${xs.length - 1} more` : ""}, line ${line}`}
              >
                {String(xs[0].n).padStart(2, "0")}
                {xs.length > 1 && <sup>+{xs.length - 1}</sup>}
              </button>
            ))}
          </div>

          {/* The specimen. */}
          <div className="relative flex-1 min-w-0" style={{ height }}>
            {/* Highlights, under the text. */}
            {Array.from(leadLines.keys()).map((line) => (
              <span key={`hl${line}`} className="row-wash wash-lead" style={{ top: top(line) }} />
            ))}
            {Array.from(tagsByLine.keys()).map((line) => (
              <span key={`hx${line}`} className="row-wash wash-exhibit" style={{ top: top(line) }} />
            ))}
            {flash && <span key={flash.nonce} className="row-wash wash-focus" style={{ top: top(flash.line) }} />}

            {/* The parts being read. */}
            {mode === "examine" && reading &&
              (chunks.length ? chunks : [{ index: 0, from: 1, to: lineCount, state: "reading" as const }])
                .filter((c) => c.state === "reading")
                .map((c) => (
                  <span
                    key={`r${c.index}`}
                    className="reading-zone"
                    style={{
                      top: top(c.from),
                      height: (c.to - c.from + 1) * LH,
                      ["--read-dur" as string]: `${Math.min(6, Math.max(1.8, (c.to - c.from + 1) * 0.03))}s`,
                    }}
                  />
                ))}

            {mode === "edit" ? (
              <textarea
                className="bench-text bench-input"
                style={{ height, paddingTop: PAD }}
                value={value}
                onChange={(e) => onChange(e.target.value)}
                placeholder={placeholder}
                spellCheck={false}
                autoCapitalize="off"
                autoComplete="off"
                autoCorrect="off"
                wrap="off"
                aria-label="Evidence"
              />
            ) : (
              <pre className="bench-text" style={{ paddingTop: PAD }} translate="no">{text}</pre>
            )}

            {/* The light. */}
            <div ref={band} className={`bench-beam ${sweeping ? "" : "invisible"}`} aria-hidden="true" />
          </div>
        </div>
      </div>
      {footer && <div className="bench-foot">{footer}</div>}
    </div>
  );
}
