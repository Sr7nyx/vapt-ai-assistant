export interface Project {
  id: number;
  name: string;
  client?: string;
  scope?: string;
  tester?: string;
  start_date?: string;
  end_date?: string;
  created_at?: string;
}

export interface Finding {
  id: number;
  /** Merged findings: one entry per affected asset. Empty or absent otherwise. */
  instances?: import("./instances").Instance[];
  title: string;
  severity: string;
  cwe?: string;
  cvss?: string;
  status?: string;
  affected_host?: string;
  affected_url?: string;
  description?: string;
  additional_remarks?: string;
  _assessment?: { risk?: { priority?: string; score?: number }; frameworks?: Record<string, string> };
  _review?: ReviewSummary;
  _verdict?: VerdictResolution;
  _verification?: Verification;
  /** What the exploit watch knows about the CVEs this finding names, worst first. */
  _intel?: Intel[];
  [k: string]: unknown;
}

/** The latest public facts about one CVE. */
export interface Intel {
  cve: string;
  /** On CISA's list of known exploited vulnerabilities; null while unchecked. */
  kev: boolean | null;
  kev_added: string;
  kev_name: string;
  ransomware: boolean;
  /** Chance of exploitation within 30 days, 0 to 1. */
  epss: number | null;
  percentile: number | null;
}

export interface ExploitAlert extends Intel {
  id: number;
  kind: "kev" | "epss";
  project_id: number;
  project_name: string;
  seen: boolean;
  created_at: string;
  old_epss: number | null;
  new_epss: number | null;
  findings: { id: number; title: string; severity: string; status: string }[];
}

export interface Watch {
  enabled: boolean;
  last_checked: string | null;
  error: string;
  /** CVEs under watch, by project id. */
  watching: Record<string, number>;
  alerts: ExploitAlert[];
}

export type NextPlan =
  | { available: false; reason: string }
  | {
      available: true;
      kind: string;
      why: string;
      steps: { label: string; note: string; request: string }[];
      scheme: string;
      host: string;
      blanks: { name: string; means: string }[];
      proves: string;
      disproves: string;
      undecided: string;
      caution: string;
      /** Which asset of a merged finding this is for. */
      asset: number;
      assets: number;
      asset_label: string;
    };

export type AccessLevel = "admin" | "user" | "guest";
export type AccessFlag = "broken" | "check" | "look" | "open" | "refused" | "shared" | "holds";

export interface AccessRole {
  id: number;
  name: string;
  level: AccessLevel;
}

export interface AccessCell {
  state: "in" | "refused" | "missing" | "redirect" | "error" | "shell" | "none";
  why: string;
  status: number;
  /** Against the most privileged account that got in and may. */
  match?: "same" | "similar" | "different" | "empty";
  /** Got in against the tester's mark: with the same content, or with other content. */
  breaks?: "proven" | "check";
}

export interface AccessRow {
  row: string;
  method: string;
  scheme: string;
  host: string;
  path: string;
  query: string;
  /** "" | "admin" | "user" | "guest" | "only:<role id>" */
  policy: string;
  cells: Record<string, AccessCell>;
  flag: AccessFlag;
  note: string;
  reference: string;
}

export interface AccessMatrix {
  roles: AccessRole[];
  rows: AccessRow[];
  counts: Partial<Record<AccessFlag, number>>;
}

export type AccessTexts = Record<string, { request: string; response: string }>;

export type RetestResult = "fixed" | "open" | "partial" | "unknown" | "unreachable";

/** What Retest now would send, before it sends anything. */
export interface RetestPreview {
  available: boolean;
  reason: string;
  requests: { asset: number; method: string; url: string; host: string; in_scope: boolean; note: string; headers: string[] }[];
  skipped: { where: string; reason: string }[];
  out_of_scope: string[];
}

export interface RetestRun {
  /** Handle for recording it; held by the server for an hour. */
  run: string;
  outcome: RetestResult;
  summary: string;
  results: { url: string; status: number; outcome: RetestResult; summary: string; evidence: string; tls_note: string; ms: number }[];
  /** The retest outcome it would be recorded as; empty when it decides nothing. */
  records_as: string;
}

export interface AnswerReading {
  outcome: "proven" | "disproven" | "open";
  summary: string;
  status: string;
  /** Whether recording it changes the finding's status. */
  decides: boolean;
  why: string;
  assets: number;
  recorded: boolean;
}

export interface Job {
  id: string;
  status: string;
  progress: number;
  stage: string;
  /** Every stage message in order. Accumulated server-side, because stages can
   *  pass faster than the client polls. */
  log?: string[];
  result?: unknown;
  error?: string;
  done: boolean;
  /** Structured events from the analyze pipeline (see lib/run.ts). */
  events?: JobEvent[];
  /** The analyze run's summary: sweep, leads, uncovered leads, timings. */
  meta?: AnalyzeMeta;
}

/** A deterministic observation from the sensor sweep, pinned to a line. */
export interface Lead {
  id: string;
  kind: string;
  label: string;
  line: number;
  excerpt: string;
  cwe: string;
  severity: string;
  title: string;
  detail: string;
  exchange?: string | null;
}

export interface Sweep {
  lines: number;
  chars: number;
  exchanges: number;
  requests: number;
  responses: number;
  files: string[];
  leads: Lead[];
}

export type JobEvent = { kind: string; seq?: number; ms?: number; [k: string]: unknown };

export interface AnalyzeMeta {
  sweep?: Omit<Sweep, "leads">;
  leads?: Lead[];
  uncovered?: Lead[];
  timings?: Record<string, number>;
  chunks?: number;
}

export interface Overview {
  projects: number;
  findings: number;
  critical: number;
  high: number;
  by_severity: { label: string; count: number }[];
  by_status: { label: string; count: number }[];
  by_category: { label: string; count: number }[];
  risk_priorities: Record<string, number>;
  owasp_coverage: { label: string; count: number }[];
  qa_flags: number;
  usage: {
    calls: number;
    prompt_tokens: number;
    completion_tokens: number;
    total_tokens: number;
    by_model: { model: string; calls: number; total_tokens: number }[];
  };
}

export interface LaneInfo {
  provider: string;
  base_url: string;
  models: string[];
  model: string;
  fallbacks: string[];
  key_configured: boolean;
  key_source: string;
  overridden: boolean;
}

export interface ReviewSummary {
  reviewed: boolean;
  unavailable: string;
  verdict: string;
  confidence: string;
  false_positive_risk: string;
  reviewer_severity: string;
  exploitability: string;
  reasoning: string;
  evidence_needed: string;
  severity_disagreement: boolean;
  grounding: string;
  injection: boolean;
  severity_mismatch: boolean;
  /** How far the reviewer can be trusted, as the triage engine recorded it. */
  calibration?: string;          // "passed" | "failed" | "not run" | ""
  citations?: string;            // "verified" | "rejected" | ""
  citation_detail?: string;
  second_review?: string;        // "agrees" | "disagrees" | ""
  fabricated?: boolean;
  warnings: string[];
  cautions: string[];
  level: string;
}

export interface VerdictResolution {
  resolved_status: string;
  confidence: number;
  confidence_label: string;
  rationale: string;
  signals: Record<string, unknown>;
  auto_set: boolean;
  /** What decided it: proven | disproven | not_applicable | unsupported |
   *  reviewer | reviewers | history | held. */
  basis?: string;
  basis_label?: string;
  /** For a held finding: what would settle it. */
  needs?: string;
}

export interface FindingEvent {
  id: number;
  actor: string;
  action: string;
  field: string;
  old_value: string;
  new_value: string;
  rationale: string;
  created_at: string;
}

export interface UsageSummary {
  calls: number;
  prompt_tokens: number;
  completion_tokens: number;
  total_tokens: number;
  by_model: { model: string; calls: number; total_tokens: number }[];
  window?: string;
}

export interface VerificationCheck {
  status: string;
  verifier: string;
  detail: string;
  evidence: string;
  /** Which HTTP exchange this check ran against. */
  exchange_id?: string;
}

export interface Verification {
  status: string;
  checks: VerificationCheck[];
  summary: string;
  /** The exchange the finding was bound to, and how many were in the evidence.
   *  Empty when the finding could not be tied to one. */
  exchange_id?: string;
  exchange_count?: number;
  /** Merged findings: one result per affected asset. */
  instances?: { where: string; status: string }[];
}

export interface ScanDelta {
  new: number;
  regressed: number;
  unchanged: number;
  reappraised: number;
  absent: number;
}

export interface AbsentFinding {
  id: number;
  title: string;
  severity: string;
  status: string;
  affected_url?: string;
}

export interface JobHistoryRow {
  id: string;
  project_id?: number | null;
  kind: string;
  status: string;
  progress: number;
  stage: string;
  error?: string;
  finding_count: number;
  total_tokens: number;
  created_at: string;
  finished_at?: string | null;
}

export interface JobHistoryRow {
  id: string;
  project_id?: number | null;
  kind: string;
  status: string;
  progress: number;
  stage: string;
  error?: string;
  finding_count: number;
  total_tokens: number;
  created_at: string;
  finished_at?: string | null;
}

export interface RetestOutcome {
  id: number;
  title: string;
  severity: string;
  outcome: string;
  date: string;
  retester: string;
  note: string;
}

export interface RetestCandidate {
  id: number;
  title: string;
  severity: string;
  status: string;
  affected_url?: string;
}

export interface RetestDelta {
  round: number;
  coverage_pct: number;
  fixed: RetestOutcome[];
  still_open: RetestOutcome[];
  regressed: RetestOutcome[];
  accepted: RetestOutcome[];
  outstanding: RetestCandidate[];
  remediation_pct: number;
  tested_count: number;
}

export interface RetestCampaign {
  round: number;
  known_rounds: { round: number; count: number; first_date: string; last_date: string; testers: string[] }[];
  tested: RetestOutcome[];
  outstanding: RetestCandidate[];
  tally: Record<string, number>;
  total: number;
  covered: number;
  coverage_pct: number;
  delta: RetestDelta;
  candidates: RetestCandidate[];
  outcomes: Record<string, string>;
}

export interface RetestGuideCommand {
  label: string;
  command: string;
  note?: string;
}

export interface RetestGuidePlaceholder {
  placeholder: string;
  means: string;
}

export interface RetestGuide {
  generated: "deterministic" | "ai-enriched";
  kind: "web" | "network";
  class: string;
  class_basis: string;
  target: {
    host: string;
    port: string;
    url: string;
    method: string;
    parameter: string;
  };
  objective: string;
  prerequisites: string[];
  commands: RetestGuideCommand[];
  expected_vulnerable: string[];
  expected_remediated: string[];
  pass_fail: string;
  evidence_to_capture: string[];
  placeholders: RetestGuidePlaceholder[];
  copy_all: string;
}

export interface AttackTactic {
  tactic: string;
  tactic_name: string;
  techniques: { id: string; name: string; count: number }[];
  count: number;
}

export interface AttackCoverage {
  tactics: AttackTactic[];
  unmapped: number;
}

export interface CalibrationBucket {
  claimed: number;
  observed: number;
  n: number;
  overturned: number;
  reliable: boolean;
  gap: number;
}

export interface VerifierGap {
  class: string;
  title: string;
  total: number;
  covered: number;
  inconclusive: number;
  unclaimed: number;
  coverage: number;
}

export interface LearningSummary {
  calibration: {
    buckets: CalibrationBucket[];
    samples: number;
    corrections: number;
    calibration_error: number | null;
    verdict: string;
  };
  priors: {
    title: string;
    dismissed: number;
    upheld: number;
    rate: number;
    last_seen: string;
  }[];
  gaps: {
    gaps: VerifierGap[];
    classes: number;
    findings: number;
    coverage: number;
    recommendation: string;
  };
  precedents: {
    adjudicated: number;
    classes: number;
    by_status: Record<string, number>;
    useful: boolean;
  };
  /** Each review model's record on known-answer checks. */
  reviewers?: {
    model: string;
    passed: number;
    total: number;
    rate: number;
    standing: "trusted" | "not trusted" | "warming up";
    bar: number;
    min_checks: number;
    updated_at?: string;
  }[];
  findings_considered: number;
}
