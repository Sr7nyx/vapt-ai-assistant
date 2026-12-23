"use client";
import { useRef } from "react";
import { gsap, useGSAP, INSTRUMENT } from "@/lib/gsap";
import { motionReduced } from "@/lib/motion";
import type { VerdictResolution } from "@/lib/types";

/**
 * The determination.
 *
 * A lab report does not stamp its result; it states it, in a field of its own,
 * with the method and the confidence beside it. This is that field: a rule in
 * the standing's colour, the word, and underneath what decided it and how sure
 * the decision is, read off a ten-mark photographic scale -- the same scale the
 * evidence is laid against.
 *
 * Motion is an instrument settling, not a strike: the rule draws, the scale
 * fills, the word resolves. It plays once per finding opened and not at all when
 * motion is reduced.
 */
export type Standing = "Confirmed" | "False Positive" | "Contradicted" | "Need Review" | string;

const TONE: Record<string, string> = {
  Confirmed: "text-accent",
  "False Positive": "text-danger",
  Contradicted: "text-danger",
  "Need Review": "text-warn",
  "Accepted Risk": "text-info",
};

const WORDS: Record<string, string> = {
  "False Positive": "False positive",
  Contradicted: "Contradicted",
  "Need Review": "Needs review",
  "Accepted Risk": "Accepted risk",
};

const MARKS = 10;

export default function VerdictStamp({
  status,
  verdict,
  playKey,
  delay = 0,
}: {
  status: Standing;
  verdict?: VerdictResolution;
  playKey?: string | number;
  delay?: number;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const held = status === "Need Review";
  const word = WORDS[status] || status;
  const conf = typeof verdict?.confidence === "number" ? verdict.confidence : held ? 0.1 : 0.9;
  const filled = Math.max(1, Math.round(conf * MARKS));
  const basis =
    status === "Contradicted"
      ? "A recheck refutes it"
      : held
        ? "Not yet settled"
        : verdict?.basis_label || "Recorded";

  useGSAP(
    () => {
      const el = ref.current;
      if (!el || motionReduced()) return;
      const q = gsap.utils.selector(el);
      gsap
        // Out-eased throughout: an instrument that settles, legible within half a
        // second. An in-out curve spends its first third barely moving, which
        // reads as a lag on something that should already be known.
        .timeline({ delay, defaults: { ease: "power3.out" } })
        .fromTo(q(".det-rule"), { scaleY: 0 }, { scaleY: 1, duration: 0.26, ease: INSTRUMENT })
        .fromTo(q(".det-word"), { clipPath: "inset(0 100% 0 0)", x: -4 }, { clipPath: "inset(0 0% 0 0)", x: 0, duration: 0.34, clearProps: "clipPath" }, 0.06)
        .fromTo(q(".det-mark.is-on"), { scaleY: 0.2, opacity: 0 }, { scaleY: 1, opacity: 1, duration: 0.16, stagger: 0.02 }, 0.14)
        .fromTo(q(".det-meta .det-basis"), { opacity: 0 }, { opacity: 1, duration: 0.24, clearProps: "opacity" }, 0.2);
    },
    { dependencies: [playKey, status, delay], revertOnUpdate: true }
  );

  return (
    <div
      ref={ref}
      className={`determination ${TONE[status] || "text-muted"}`}
      role="status"
      aria-label={`Determination: ${word}. ${basis}${held ? "" : `, ${Math.round(conf * 100)}% confidence`}.`}
    >
      <span className="det-rule" aria-hidden="true" />
      <span className="det-label">Determination</span>
      <span className="det-word">{word}</span>
      <span className="det-meta">
        <span className="det-scale" aria-hidden="true">
          {Array.from({ length: MARKS }, (_, i) => (
            <span key={i} className={`det-mark ${i < filled ? "is-on" : ""}`} />
          ))}
        </span>
        <span className="det-basis">
          {basis}
          {!held && status !== "Contradicted" && <span className="tabular-nums"> · {Math.round(conf * 100)}%</span>}
        </span>
      </span>
    </div>
  );
}
