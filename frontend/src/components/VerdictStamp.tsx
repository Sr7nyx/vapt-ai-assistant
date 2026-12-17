"use client";
import { useRef } from "react";
import { gsap, useGSAP } from "@/lib/gsap";
import { motionReduced } from "@/lib/motion";

/**
 * The review stamp.
 *
 * In a forensic lab nothing is issued until a second examiner has reviewed it,
 * and the result is stamped on the file. This is the console's one authored
 * motion moment: when a finding is opened, its standing lands like a stamp --
 * struck from slightly above and askew, a fraction of blur, then settled. It
 * plays once per finding opened, never on scroll, and not at all when motion is
 * reduced; the stamp is simply there.
 */
export type Standing = "Confirmed" | "False Positive" | "Contradicted" | "Need Review" | string;

const TONE: Record<string, string> = {
  Confirmed: "text-accent",
  "False Positive": "text-danger",
  Contradicted: "text-danger",
  "Need Review": "text-warn",
};

const WORDS: Record<string, string> = {
  Contradicted: "Contradicted by evidence",
};

export default function VerdictStamp({ status, playKey, delay = 0 }: { status: Standing; playKey?: string | number; delay?: number }) {
  const ref = useRef<HTMLSpanElement>(null);

  useGSAP(
    () => {
      const el = ref.current;
      if (!el || motionReduced()) return;
      gsap
        .timeline({ delay })
        .fromTo(
          el,
          { scale: 1.55, rotate: -9, opacity: 0, filter: "blur(3px)" },
          { scale: 1, rotate: -2.5, opacity: 1, filter: "blur(0px)", duration: 0.22, ease: "power4.in" }
        )
        .to(el, { scale: 0.975, duration: 0.06, ease: "power1.out" })
        .to(el, { scale: 1, duration: 0.16, ease: "power2.out", clearProps: "filter" });
    },
    { dependencies: [playKey, status, delay], revertOnUpdate: true }
  );

  return (
    <span
      ref={ref}
      className={`stamp ${TONE[status] || "text-muted"}`}
      role="status"
      aria-label={`Standing: ${WORDS[status] || status}`}
    >
      {WORDS[status] || status}
    </span>
  );
}
