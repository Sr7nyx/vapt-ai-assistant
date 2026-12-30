"use client";
import { CSSProperties, useEffect, useRef, useState } from "react";
import CaseFile from "./CaseFile";
import LatentField from "./LatentField";
import LatentPrint, { PrintHold } from "./LatentPrint";
import SignInActions from "./SignInActions";
import SignInClose from "./SignInClose";
import SignInProof from "./SignInProof";
import { SourceFooter } from "./SourceLinks";
import { CASES, STEPS, SignInCase } from "@/lib/signinCases";

/**
 * Sign-in.
 *
 * One signature: the latent print (LatentPrint.tsx) -- a fingerprint whose
 * ridges, under a forensic loupe, turn out to be lines of evidence. The latent
 * ridge field behind it is the room, not a second visual.
 *
 * Below it the page shows the product rather than describing it: one finding,
 * followed through the six steps it would pass in the app. The visitor picks which
 * of the three to follow, on the print or under it; the default is the one the
 * scanner got wrong, because that is the headline happening.
 *
 * There is one sign-in screen. The questions (SignInProof) are a file drawn up over
 * it and lifted away again, which is CaseFile's job.
 */

const TONE: Record<SignInCase["standing"], { text: string; node: string }> = {
  Confirmed: { text: "text-accent", node: "bg-accent border-accent" },
  "Needs review": { text: "text-warn", node: "bg-warn border-warn" },
  "False positive": { text: "text-danger", node: "bg-danger border-danger" },
};
const MARKS = CASES.map(({ n, title, standing, out }) => ({ n, title, standing, out }));
/** How long a chosen finding keeps the loupe before it is the visitor's again. */
const HOLD_MS = 5000;

export default function SignInGate() {
  const [at, setAt] = useState(2);
  const [hold, setHold] = useState<PrintHold>(null);
  const timer = useRef<ReturnType<typeof setTimeout>>();
  const current = CASES[at];
  const tone = TONE[current.standing];

  const holdFor = (h: PrintHold, ms?: number) => {
    clearTimeout(timer.current);
    setHold(h);
    if (ms) timer.current = setTimeout(() => setHold(null), ms);
  };
  useEffect(() => () => clearTimeout(timer.current), []);
  const follow = (i: number) => {
    setAt(i);
    holdFor(i, HOLD_MS);
  };

  return (
    <CaseFile
      screen={
    <div className="relative w-full overflow-hidden bg-bg">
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

      <div className="relative z-10 min-h-[100svh] flex flex-col w-full pb-[52px] max-w-[1440px] mx-auto px-6 lg:px-10">
        <header className="flex items-center justify-between gap-6 h-16 [@media(min-width:1024px)_and_(max-height:740px)]:h-12 shrink-0">
          {/* The old eyebrow's words now say what the product is, beside its name. */}
          <div className="flex items-baseline gap-3 min-w-0">
            <span className="text-[16px] font-bold tracking-[-0.01em]" translate="no">
              vapt<span className="text-accent">.</span>console
            </span>
            <span className="hidden sm:inline text-[13px] text-muted truncate">AI-assisted vulnerability analysis</span>
          </div>
          <SourceFooter className="hidden sm:flex" />
        </header>

        <div className="flex-1 flex items-center py-8 lg:py-6 [@media(min-width:1024px)_and_(max-height:740px)]:py-2">
          <div className="w-full grid lg:grid-cols-[minmax(0,1fr)_auto] gap-x-12 gap-y-14 items-center">
            <div className="min-w-0">
              {/* The assumption recedes, the condition stands. The accent is kept for
                  what is live: the way in, and what the loupe finds. */}
              <h1
                className="float-in text-[40px] sm:text-[56px] xl:text-[68px] [@media(min-width:1024px)_and_(max-height:800px)]:text-[54px] [@media(min-width:1024px)_and_(max-height:740px)]:text-[46px] leading-[0.98] font-bold tracking-[-0.038em] mb-7 [@media(min-width:1024px)_and_(max-height:800px)]:mb-5 max-w-[13ch] text-balance"
                style={{ animationDelay: "40ms", fontStretch: "108%" }}
              >
                <span className="text-text/45">The model is assumed wrong</span> until the evidence says otherwise.
              </h1>

              <p
                className="float-in text-[17px] text-muted leading-relaxed mb-8 [@media(min-width:1024px)_and_(max-height:800px)]:mb-5 max-w-[50ch]"
                style={{ animationDelay: "100ms" }}
              >
                Bring in a scan or raw HTTP evidence. AI drafts the findings, and code checks each one
                against the request and response it came from. What can&rsquo;t be settled waits for you.
              </p>

              <SignInActions />

              <p
                className="float-in flex flex-wrap items-center gap-x-2 gap-y-1 text-[13px] text-muted mt-5"
                style={{ animationDelay: "160ms" }}
              >
                <span className="h-1.5 w-1.5 rounded-full bg-accent" aria-hidden="true" />
                <span>Demo: please don&rsquo;t upload client data</span>
                <span className="text-muted/40" aria-hidden="true">&middot;</span>
                <span>Open source</span>
              </p>
              {/* On a phone the header has room for the name only. */}
              <SourceFooter className="sm:hidden mt-4" />
            </div>

            {/* Sized by the window's height as well as its width, so the whole print
                is on screen beside the claim. */}
            <div className="mx-auto lg:mx-0 w-full max-w-[400px] lg:w-[min(500px,38vw,calc((100vh-392px)*0.84))] lg:max-w-none lg:min-w-[280px] xl:mr-[212px]">
              {/* A click or tap turns the whole print into its evidence and back: on a
                  touch screen it is the only way to see it. */}
              <div onClick={(e) => !(e.target as HTMLElement).closest("button") && holdFor(hold === "all" ? null : "all")}>
                <LatentPrint
                  hold={hold}
                  chart
                  marks={MARKS}
                  selected={at}
                  onSelect={follow}
                />
              </div>
              {/* Below the wide layout the chart's labels sit under the print. */}
              <div className="h-[186px] xl:hidden" aria-hidden="true" />
              <p className="lg:whitespace-nowrap mt-6 text-[12.5px] text-muted lg:pl-[3.5%]">
                Every ridge is a line of evidence. {hold === "all" ? "Click again to close." : "Click to see them all."}
              </p>
            </div>
          </div>
        </div>

        {/* One finding, followed. The six steps are the page's dividing rule, in the
            diamonds and line of the bar inside the app, and what is written under
            each is what happened to this finding there. */}
        <section className="shrink-0 pb-8 [@media(min-width:1024px)_and_(max-height:800px)]:pb-5 [@media(min-width:1024px)_and_(max-height:740px)]:pb-3" aria-label="Follow a finding from scan to report">
          <div className="flex flex-wrap items-center gap-x-5 gap-y-3 mb-5 [@media(min-width:1024px)_and_(max-height:740px)]:mb-3">
            <div className="flex gap-1.5" role="group" aria-label="Choose a finding">
              {CASES.map((c, i) => (
                <button
                  key={c.n}
                  type="button"
                  aria-pressed={i === at}
                  aria-label={`Follow finding ${c.n}: ${c.title}`}
                  onClick={() => follow(i)}
                  className={`exhibit transition-colors duration-150 ${i === at ? "" : "exhibit-quiet hover:text-text hover:border-muted"}`}
                >
                  {c.n}
                </button>
              ))}
            </div>
            <h2 key={at} className="case-body text-[17px] font-semibold tracking-[-0.01em]" style={{ "--i": 0 } as CSSProperties} aria-live="polite">
              {current.line}
            </h2>
            <code
              key={`${at}-proof`}
              className="case-body max-w-full truncate font-mono text-[12.5px] text-muted border-l-2 border-border pl-3 xl:ml-auto"
              style={{ "--i": 2 } as CSSProperties}
              translate="no"
            >
              {current.proof}
            </code>
          </div>
          <ol className="md:grid md:grid-cols-6">
            {STEPS.map((step, i) => {
              const skip = current.skipped?.includes(step);
              const verdict = step === "Verdict";
              return (
                <li
                  key={step}
                  className="case-step"
                  style={{ "--from": `${step.length * 7.4 + 30}px` } as CSSProperties}
                  onMouseEnter={step === "Report" ? () => holdFor("all") : undefined}
                  onMouseLeave={step === "Report" ? () => holdFor(null) : undefined}
                >
                  <div className="flex items-center gap-2.5 h-[19px]">
                    <span
                      className={`case-node transition-colors duration-300 ${skip ? "border-muted/60 bg-bg" : verdict ? tone.node : "border-bone bg-bone"}`}
                      aria-hidden="true"
                    />
                    <span className={`text-[13px] font-medium ${skip ? "text-muted" : "text-text"}`}>{step}</span>
                  </div>
                  <p key={at} className="case-body mt-2 text-[13px] leading-[1.5] text-muted" style={{ "--i": i + 1 } as CSSProperties}>
                    {verdict && <span className={`font-medium ${tone.text}`}>{current.standing}. </span>}
                    {current.steps[step]}
                  </p>
                </li>
              );
            })}
          </ol>
        </section>
      </div>
    </div>
      }
    >
      <SignInProof />
      <SignInClose />
    </CaseFile>
  );
}
