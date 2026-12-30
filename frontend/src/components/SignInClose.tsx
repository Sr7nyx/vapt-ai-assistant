import SignInActions from "./SignInActions";
import { EVAL_URL, SourceFooter } from "./SourceLinks";

/** The end of the page: the measurement, with its limits, then the way in. */
export default function SignInClose() {
  return (
    <section aria-labelledby="close-title" className="relative overflow-hidden border-t border-border/70">
      {/* The print again, close enough to read its ridges. A still picture. */}
      <div className="close-print" aria-hidden="true" />
      <div className="relative w-full max-w-[1440px] mx-auto px-6 lg:px-10 pt-20 lg:pt-32 pb-8">
        <h2
          id="close-title"
          className="text-[40px] sm:text-[56px] xl:text-[68px] leading-[0.98] font-bold tracking-[-0.038em] max-w-[14ch]"
          style={{ fontStretch: "108%" }}
        >
          <span className="text-text/45">Bring the whole scan.</span> Report what holds up.
        </h2>
        <p className="mt-7 mb-8 text-[17px] text-muted leading-relaxed max-w-[52ch]">
          Burp Suite, OWASP ZAP, Nessus, Nmap, CSV, or raw HTTP pasted in.
        </p>
        <SignInActions again />
        <p className="mt-6 text-[13.5px] text-muted leading-relaxed max-w-[58ch]">
          Tested on 82 made-up cases with seven simulated AI reviewers, most of them built to be wrong. In the standard run, none got a wrong
          verdict through.{" "}
          <a href={EVAL_URL} target="_blank" rel="noopener noreferrer" className="text-text underline decoration-border hover:decoration-accent">
            See the cases and the limits
          </a>
        </p>
        <footer className="mt-20 lg:mt-28 pt-5 border-t border-border/70 flex flex-wrap items-center justify-between gap-x-6 gap-y-3">
          <span className="text-[14px] font-bold tracking-[-0.01em]" translate="no">
            vapt<span className="text-accent">.</span>console
          </span>
          <SourceFooter />
        </footer>
      </div>
    </section>
  );
}
