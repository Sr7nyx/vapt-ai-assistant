/**
 * The three findings a visitor can follow on the sign-in page.
 *
 * All three come from one invented exchange, and each outcome is what the engine
 * returns for it: backend/tests/test_signin_examples.py runs the same exchange
 * through the verifiers and fails if this page would claim anything else. Change
 * them together.
 */
export type StepName = "Ingest" | "Parse" | "Verify" | "Challenge" | "Verdict" | "Report";
export const STEPS: StepName[] = ["Ingest", "Parse", "Verify", "Challenge", "Verdict", "Report"];

export type SignInCase = {
  n: string;
  title: string;
  standing: "Confirmed" | "Needs review" | "False positive";
  out?: boolean;
  /** What happened, in one sentence. */
  line: string;
  /** The line of the response that bears on it. */
  proof: string;
  steps: Record<StepName, string>;
  /** Steps the finding never needed. */
  skipped?: StepName[];
};

export const CASES: SignInCase[] = [
  {
    n: "01",
    title: "Server version disclosed",
    standing: "Confirmed",
    line: "The scanner was right, and the response proves it.",
    proof: "Server: nginx/1.18.0",
    steps: {
      Ingest: "The scanner says the server gives away its version.",
      Parse: "The claim is matched to the response it came from.",
      Verify: "The exact version is there to read.",
      Challenge: "Not needed. Code already settled it.",
      Verdict: "Proven in code.",
      Report: "Goes in, with the line that proves it.",
    },
    skipped: ["Challenge"],
  },
  {
    n: "02",
    title: "Cookie lacks HttpOnly",
    standing: "Needs review",
    line: "True, but it may not matter. So it waits for you.",
    proof: "Set-Cookie: lang=en; Path=/",
    steps: {
      Ingest: "The scanner says a cookie is missing a protection.",
      Parse: "The claim is matched to the cookie that was set.",
      Verify: "It is missing, but this cookie only looks like a language choice.",
      Challenge: "The AI reviewer can’t cite proof, so its opinion doesn’t count.",
      Verdict: "Held. No guess is made.",
      Report: "Flagged before export until a person decides.",
    },
  },
  {
    n: "03",
    title: "CSP missing",
    standing: "False positive",
    out: true,
    line: "The scanner said the header was missing. It was there all along.",
    proof: "Content-Security-Policy: default-src 'self'",
    steps: {
      Ingest: "The scanner says a security header is missing.",
      Parse: "The claim is matched to the response it came from.",
      Verify: "The header is right there in the response.",
      Challenge: "Not needed. Code already settled it.",
      Verdict: "Disproven in code.",
      Report: "Flagged before export, and normally left out.",
    },
    skipped: ["Challenge"],
  },
];
