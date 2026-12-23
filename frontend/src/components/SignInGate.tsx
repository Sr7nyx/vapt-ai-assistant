"use client";
import { useState } from "react";
import { signIn } from "next-auth/react";
import LatentField from "./LatentField";
import LatentPrint, { PrintFocus } from "./LatentPrint";
import { EVAL_URL, GithubButton, SourceFooter } from "./SourceLinks";
import { markSignInStarted } from "@/lib/handoff";

/**
 * Sign-in.
 *
 * One signature: the latent print (LatentPrint.tsx) -- a fingerprint whose
 * ridges, under a forensic loupe, turn out to be lines of evidence. The latent
 * ridge field behind it is the room, not a second visual. Hovering or focusing a
 * capability below carries the loupe to the finding it concerns, so the copy and
 * the visual are one statement.
 */

const PIPELINE = ["Ingest", "Parse", "Verify", "Challenge", "Verdict", "Report"];

/** Which pipeline steps a hovered capability covers. Report covers two, because
 *  the verdict is what the report is built from. */
const FOCUS_STEPS: Record<string, string[]> = {
  verify: ["Parse", "Verify"],
  challenge: ["Challenge"],
  report: ["Verdict", "Report"],
};

/** Short enough to read in the time a visitor actually gives a landing page. */
const CAPABILITIES: { key: Exclude<PrintFocus, null>; label: string; title: string; body: string }[] = [
  {
    key: "verify",
    label: "Verify",
    title: "Claims are checked in code",
    body:
      "Evidence is parsed into HTTP exchanges and each finding is bound to the one it concerns. Twenty-two deterministic checks settle it from that exchange.",
  },
  {
    key: "challenge",
    label: "Challenge",
    title: "A reviewer has to earn its say",
    body:
      "A model judges only what code cannot settle, after passing known-answer checks, and must cite the evidence lines it relies on. Ambiguous findings are held rather than forced.",
  },
  {
    key: "report",
    label: "Report",
    title: "Nothing ships unexamined",
    body:
      "Exports run a pre-flight naming what should not reach a client: contradicted claims, unadjudicated findings, missing scores.",
  },
];

export default function SignInGate() {
  const [focus, setFocus] = useState<PrintFocus>(null);

  return (
    <div className="relative min-h-screen w-full overflow-hidden">
      {/* The room stays behind the print: faint, and dark where the print and the
          words are, so there is one set of ridges to look at. */}
      <div className="absolute inset-0 opacity-60">
        <LatentField />
      </div>
      <div
        className="pointer-events-none absolute inset-0"
        style={{
          background:
            "radial-gradient(620px 560px at 66% 44%, #0b0d0c 35%, transparent), linear-gradient(90deg, rgba(11,13,12,0.9), rgba(11,13,12,0.35) 55%, rgba(11,13,12,0.55))",
        }}
      />

      <div className="relative z-10 min-h-screen flex flex-col w-full max-w-[1440px] mx-auto px-6 lg:px-10">
        <header className="flex items-center justify-between gap-6 h-16 shrink-0">
          {/* The old eyebrow's words now say what the product is, beside its name. */}
          <div className="flex items-baseline gap-3 min-w-0">
            <span className="text-[16px] font-bold tracking-[-0.01em]" translate="no">
              vapt<span className="text-accent">.</span>console
            </span>
            <span className="hidden sm:inline text-[13px] text-muted truncate">AI-assisted vulnerability analysis</span>
          </div>
          <SourceFooter className="hidden sm:flex" />
        </header>

        <div className="flex-1 flex items-center py-8 lg:py-6">
          <div className="w-full grid lg:grid-cols-[minmax(0,1fr)_auto] gap-x-12 gap-y-14 items-center">
            <div className="min-w-0">
              {/* The assumption recedes, the condition stands. The accent is kept for
                  what is live: the way in, and what the loupe finds. */}
              <h1
                className="float-in text-[40px] sm:text-[56px] xl:text-[68px] leading-[0.98] font-bold tracking-[-0.038em] mb-7 max-w-[13ch] text-balance"
                style={{ animationDelay: "40ms", fontStretch: "108%" }}
              >
                <span className="text-text/45">The model is assumed wrong</span> until the evidence says otherwise.
              </h1>

              <p
                className="float-in text-[17px] text-muted leading-relaxed mb-8 max-w-[48ch]"
                style={{ animationDelay: "100ms" }}
              >
                An engagement workspace that takes raw evidence and scanner output through triage to
                a client-ready report. The models draft; deterministic checks decide.
              </p>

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
                  <GithubButton full label="View evaluation" href={EVAL_URL} />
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

            {/* Sized by the window's height as well as its width, so the whole print
                is on screen beside the claim. */}
            <div className="mx-auto lg:mx-0 w-full max-w-[400px] lg:w-[min(500px,38vw,calc((100vh-345px)*0.84))] lg:max-w-none lg:min-w-[340px] xl:mr-[212px]">
              <LatentPrint focus={focus} chart />
              {/* Below the wide layout the chart's labels sit under the print. */}
              <div className="h-[186px] xl:hidden" aria-hidden="true" />
              <p className="mt-6 text-[12.5px] text-muted lg:pl-[3.5%]">
                Every ridge is a line of evidence. <span className="hidden md:inline">Move the loupe over the print.</span>
                <span className="text-muted/60"> Synthetic.</span>
              </p>
            </div>
          </div>
        </div>

        {/* The chain a finding passes through, on the rule that divides the page:
            the same diamonds and line as the bar inside the app. Hovering or
            focusing a capability lights its steps and carries the loupe to the
            finding it concerns, so words, chain and print are one statement. */}
        <div className="shrink-0 pb-9">
          <ol className="grid grid-cols-3 md:grid-cols-6 gap-y-3 mb-6" aria-label="What a finding passes through">
            {PIPELINE.map((step, i) => {
              const on = !!focus && FOCUS_STEPS[focus]?.includes(step);
              return (
                <li key={step} className="flex items-center gap-2.5 min-w-0">
                  <span
                    className={`h-[7px] w-[7px] shrink-0 rotate-45 border transition-colors duration-200 ${
                      on ? "bg-accent border-accent" : "border-muted/70"
                    }`}
                    aria-hidden="true"
                  />
                  <span className={`text-[13px] font-medium transition-colors duration-200 ${on ? "text-text" : "text-muted"}`}>{step}</span>
                  <span
                    className={`h-px flex-1 mr-2.5 transition-colors duration-200 ${on ? "bg-accent/60" : "bg-border"} ${i === PIPELINE.length - 1 ? "md:mr-0" : ""}`}
                    aria-hidden="true"
                  />
                </li>
              );
            })}
          </ol>
          <div className="grid md:grid-cols-3 gap-y-7">
            {CAPABILITIES.map((c, i) => (
              <div
                key={c.key}
                className="float-in cursor-default rounded focus-visible:outline-offset-4 md:pr-10"
                style={{ animationDelay: `${300 + i * 70}ms` }}
                tabIndex={0}
                onMouseEnter={() => setFocus(c.key)}
                onMouseLeave={() => setFocus(null)}
                onFocus={() => setFocus(c.key)}
                onBlur={() => setFocus(null)}
              >
                {/* The stage name leads the heading itself rather than sitting above
                    it as a kicker: one line, read in one pass. */}
                <h2 className="text-[15px] font-semibold mb-1.5">
                  <span className={`transition-colors duration-200 ${focus === c.key ? "text-accent" : "text-muted"}`}>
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
