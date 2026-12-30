import { EVAL_URL } from "./SourceLinks";

/** The foot of the file: what it reads, and the measurement with its limits. */
export default function SignInClose() {
  // On a tall window it sits at the foot of the last question instead of after it.
  return (
    <div className="relative border-t border-border/70 [@media(min-width:1024px)_and_(min-height:820px)]:-mt-[118px]">
      <div className="w-full max-w-[1440px] mx-auto px-6 lg:px-10 py-9 grid gap-x-16 gap-y-6 lg:grid-cols-[minmax(0,5fr)_minmax(0,7fr)] text-[14px] text-muted leading-relaxed">
        <p className="max-w-[44ch]">
          Reads <span className="text-text">Burp Suite, OWASP ZAP, Nessus, Nmap and CSV</span>, or raw HTTP pasted in.
        </p>
        <p className="max-w-[72ch]">
          Tested on 82 made-up cases with seven simulated AI reviewers, most of them built to be wrong. In the standard
          run, none got a wrong verdict through.{" "}
          <a href={EVAL_URL} target="_blank" rel="noopener noreferrer" className="text-text underline decoration-border hover:decoration-accent">
            See the cases and the limits
          </a>
        </p>
      </div>
    </div>
  );
}
