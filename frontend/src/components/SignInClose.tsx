import { EVAL_URL } from "./SourceLinks";

export default function SignInClose() {
  // On a tall window it sits at the foot of the last question instead of after it.
  return (
    <div className="relative border-t border-border/70 [@media(min-width:1024px)_and_(min-height:820px)]:-mt-[70px]">
      <div className="w-full max-w-[1440px] mx-auto px-6 lg:px-10 py-6 flex flex-wrap items-center justify-between gap-x-10 gap-y-3 text-[14px]">
        <ul className="flex flex-wrap gap-x-6 gap-y-1 text-muted" aria-label="Supported formats">
          {["Burp Suite", "OWASP ZAP", "Nessus", "Nmap", "CSV"].map((f) => <li key={f}>{f}</li>)}
        </ul>
        <a href={EVAL_URL} target="_blank" rel="noopener noreferrer" className="underline decoration-border underline-offset-4 hover:decoration-accent">
          0 wrong verdicts in 82 synthetic tests
        </a>
      </div>
    </div>
  );
}
