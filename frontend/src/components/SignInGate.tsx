"use client";
import { useEffect, useState } from "react";
import { motionReduced } from "@/lib/motion";
import { signIn } from "next-auth/react";
import LatentField from "./LatentField";
import ReactiveOrb, { OrbFocus } from "./ReactiveOrb";
import { GithubButton, SourceFooter } from "./SourceLinks";
import { markSignInStarted } from "@/lib/handoff";

/**
 * Sign-in.
 *
 * The orb is the argument, not the ornament: the outer belts carry the
 * vulnerability classes being analysed, the inner belt carries the four stages
 * that analyse them. Hovering a capability below lights the matching stage, so
 * the copy and the visual are the same statement rather than two decorations.
 */

const PIPELINE = ["INGEST", "PARSE", "VERIFY", "CHALLENGE", "VERDICT", "REPORT"];

/** Which pipeline steps a hovered capability covers. REPORT covers two, because
 *  the verdict is what the report is built from. */
const FOCUS_STEPS: Record<string, string[]> = {
  verify: ["PARSE", "VERIFY"],
  challenge: ["CHALLENGE"],
  report: ["VERDICT", "REPORT"],
};

/** Short enough to read in the time a visitor actually gives a landing page. */
const CAPABILITIES: { key: Exclude<OrbFocus, null>; label: string; title: string; body: string }[] = [
  {
    key: "verify",
    label: "Verify",
    title: "Claims are checked in code",
    body:
      "Evidence is parsed into HTTP exchanges and each finding is bound to the one it concerns. Twelve deterministic checks settle it from that exchange.",
  },
  {
    key: "challenge",
    label: "Challenge",
    title: "A second model argues back",
    body:
      "A reviewer makes the false-positive case for every finding. A fixed rule combines the signals, so ambiguous findings are held rather than forced.",
  },
  {
    key: "report",
    label: "Report",
    title: "Nothing ships unexamined",
    body:
      "Exports run a pre-flight naming what should not reach a client: contradicted claims, unadjudicated findings, missing scores.",
  },
];

/** Reports the assembly, then becomes the instruction. Timed to match the orb's
 *  own boot rather than driven by it: a prop threaded through for a caption would
 *  re-render the orb's parent on every frame. */
function BootCaption() {
  const STAGES = ["PARTICLES", "SPHERE", "RINGS", "LABELS", "READY"];
  const [stage, setStage] = useState(0);
  const [done, setDone] = useState(false);

  useEffect(() => {
    if (motionReduced()) {
      setDone(true);
      return;
    }
    const marks = [0, 780, 1300, 1870, 2450];
    const timers = marks.map((ms, i) => window.setTimeout(() => setStage(i), ms));
    const finish = window.setTimeout(() => setDone(true), 3300);
    return () => {
      timers.forEach(clearTimeout);
      clearTimeout(finish);
    };
  }, []);

  return (
    <p className="text-center text-[10px] tracking-[0.25em] mt-2 h-4">
      {done ? (
        <span className="text-muted/60">CLICK TO PROBE</span>
      ) : (
        <span className="text-accent/70">
          {STAGES[stage]}
          <span className="text-muted/40">
            {" "}
            {"·".repeat(stage + 1)}
          </span>
        </span>
      )}
    </p>
  );
}

export default function SignInGate() {
  const [focus, setFocus] = useState<OrbFocus>(null);

  return (
    <div className="relative min-h-screen w-full overflow-hidden">
      <LatentField />
      <div
        className="pointer-events-none absolute inset-0"
        style={{ background: "radial-gradient(1500px 900px at 64% 24%, transparent, rgba(11,13,12,0.95))" }}
      />

      <div className="relative z-10 min-h-screen flex flex-col px-6 lg:px-10">
        <header className="flex items-center justify-between gap-6 h-16 shrink-0 border-b border-border/50">
          {/* The old eyebrow's words now say what the product is, beside its name. */}
          <div className="flex items-baseline gap-3 min-w-0">
            <span className="text-[16px] font-bold tracking-[-0.01em]" translate="no">
              vapt<span className="text-accent">.</span>console
            </span>
            <span className="hidden sm:inline text-[13px] text-muted truncate">AI-assisted vulnerability analysis</span>
          </div>
          <SourceFooter className="hidden sm:flex" />
        </header>

        <div className="flex-1 flex items-center py-8">
          <div className="w-full max-w-6xl mx-auto grid lg:grid-cols-[minmax(0,1fr)_auto] gap-x-12 gap-y-10 items-center">
            <div className="min-w-0">
              <h1
                className="float-in text-[40px] sm:text-[56px] xl:text-[64px] leading-[1.0] font-bold tracking-[-0.035em] mb-6 max-w-[15ch]"
                style={{ animationDelay: "40ms", fontStretch: "108%" }}
              >
                The model is assumed{" "}
                <span className="text-accent">wrong until the evidence says otherwise.</span>
              </h1>

              <p
                className="float-in text-[17px] text-muted leading-relaxed mb-6 max-w-[52ch]"
                style={{ animationDelay: "100ms" }}
              >
                An engagement workspace that takes raw evidence and scanner output through triage to
                a client-ready report. The models draft; deterministic checks decide.
              </p>

              {/* The pipeline in one line, directly under the claim: it says what the
                  product does faster than a paragraph can. */}
              <div
                className="float-in flex flex-wrap items-center gap-x-2 gap-y-2 mb-8"
                style={{ animationDelay: "160ms" }}
              >
                {PIPELINE.map((step, i) => (
                  <span key={step} className="flex items-center gap-2">
                    <span
                      className={`text-[12px] font-semibold uppercase tracking-[0.08em] transition-colors duration-200 ${
                        focus && FOCUS_STEPS[focus]?.includes(step)
                          ? "text-highlight"
                          : focus
                          ? "text-muted/40"
                          : "text-muted"
                      }`}
                    >
                      {step}
                    </span>
                    {i < PIPELINE.length - 1 && <span className="text-muted/40" aria-hidden="true">&rarr;</span>}
                  </span>
                ))}
              </div>

              <div
                className="float-in flex flex-col sm:flex-row gap-2.5 max-w-lg"
                style={{ animationDelay: "200ms" }}
              >
                <button
                  className="btn flex-1 h-11 text-[15px]"
                  onClick={() => {
                    // Recorded before the redirect: the page is about to be
                    // destroyed, so nothing in memory survives to say this
                    // happened.
                    markSignInStarted();
                    signIn("google");
                  }}
                >
                  <svg width="17" height="17" viewBox="0 0 24 24">
                    <path
                      fill="currentColor"
                      d="M21.35 11.1h-9.17v2.98h5.27c-.23 1.4-1.6 4.1-5.27 4.1-3.17 0-5.76-2.62-5.76-5.85s2.59-5.85 5.76-5.85c1.8 0 3.01.77 3.7 1.43l2.52-2.43C16.9 3.6 14.76 2.7 12.18 2.7 6.98 2.7 2.7 6.98 2.7 12.18s4.28 9.48 9.48 9.48c5.47 0 9.1-3.85 9.1-9.27 0-.62-.07-1.1-.17-1.29z"
                    />
                  </svg>
                  Sign in with Google
                </button>
                {/* flex: the link stretches to the button's height. */}
                <div className="sm:w-56 flex h-11">
                  <GithubButton full label="View evaluation" />
                </div>
              </div>

              <p
                className="float-in flex flex-wrap items-center gap-x-2 gap-y-1 text-[13px] text-muted mt-5"
                style={{ animationDelay: "160ms" }}
              >
                <span className="h-1.5 w-1.5 rounded-full bg-accent" aria-hidden="true" />
                <span>Demo environment</span>
                <span className="text-muted/40" aria-hidden="true">&middot;</span>
                <span>Synthetic data only</span>
                <span className="text-muted/40" aria-hidden="true">&middot;</span>
                <span>MIT licensed</span>
              </p>
              {/* On a phone the header has room for the name only. */}
              <SourceFooter className="sm:hidden mt-4" />
            </div>

            <div className="float-in w-full lg:w-[420px]" style={{ animationDelay: "110ms" }}>
              <ReactiveOrb focus={focus} />
              {/* The caption doubles as the boot readout: the orb reports what it is
                  assembling, then settles into the instruction. */}
              <BootCaption />
            </div>
          </div>
        </div>

        {/* Hovering a capability lights the matching stage on the inner belt, so
            the words below and the visual above are one statement. */}
        <div className="shrink-0 border-t border-border/50 py-7">
          <div className="w-full max-w-6xl mx-auto grid md:grid-cols-3 gap-x-12 gap-y-7">
            {CAPABILITIES.map((c, i) => (
              <div
                key={c.key}
                className="float-in cursor-default"
                style={{ animationDelay: `${300 + i * 70}ms` }}
                onMouseEnter={() => setFocus(c.key)}
                onMouseLeave={() => setFocus(null)}
              >
                {/* The stage name leads the heading itself rather than sitting above
                    it as a kicker: one line, read in one pass. */}
                <h2 className="text-[15px] font-semibold mb-1.5">
                  <span className={`transition-colors duration-200 ${focus === c.key ? "text-highlight" : "text-accent"}`}>
                    {c.label}.
                  </span>{" "}
                  {c.title}
                </h2>
                <p className="text-[13px] text-muted leading-relaxed max-w-[46ch]">{c.body}</p>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
