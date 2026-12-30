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
  
  /** Steps the finding never needed. */
  skipped?: StepName[];
};

export const CASES: SignInCase[] = [
  {
    n: "01",
    title: "Server version disclosed",
    standing: "Confirmed",
    line: "Reported, and it’s there.",
    proof: "Server: nginx/1.18.0",
    skipped: ["Challenge"],
  },
  {
    n: "02",
    title: "Cookie lacks HttpOnly",
    standing: "Needs review",
    line: "Missing, but it only holds a language.",
    proof: "Set-Cookie: lang=en; Path=/",
  },
  {
    n: "03",
    title: "CSP missing",
    standing: "False positive",
    out: true,
    line: "Reported missing. It was there.",
    proof: "Content-Security-Policy: default-src 'self'",
    skipped: ["Challenge"],
  },
];
