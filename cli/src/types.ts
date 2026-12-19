export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type FailOn = Severity | "never";
export type ReviewStatus = "queued" | "running" | "completed" | "failed" | "cancelled";
export type ReviewMode = "review" | "security" | "qa";
export type BugReportCategory = "missed-bug" | "false-positive" | "product-bug" | "other";
export type FindingOutcome = "accepted" | "fixed" | "rejected" | "false_positive" | "ignored";
export type AuditEcosystem = "auto" | "wordpress" | "php" | "go" | "typescript" | "javascript" | "python" | "rust" | "generic";
export type ProveLanguage = "auto" | "python" | "node" | "php";
export type AdvisoryEcosystem = "npm" | "PyPI" | "Go" | "crates.io" | "Maven" | "Packagist" | "NuGet" | "RubyGems" | "WordPress";

export const AUDIT_ECOSYSTEMS: readonly AuditEcosystem[] = [
  "auto",
  "wordpress",
  "php",
  "go",
  "typescript",
  "javascript",
  "python",
  "rust",
  "generic",
];

export const PROVE_LANGUAGES: readonly ProveLanguage[] = [
  "auto",
  "python",
  "node",
  "php",
];

export const ADVISORY_ECOSYSTEMS: readonly AdvisoryEcosystem[] = [
  "npm",
  "PyPI",
  "Go",
  "crates.io",
  "Maven",
  "Packagist",
  "NuGet",
  "RubyGems",
  "WordPress",
];

export interface AuditFileInput {
  path: string;
  content: string;
}

export interface AuditEntryPoint {
  kind: string;
  ecosystem: string;
  file: string;
  line: number;
  symbol: string;
  handler?: string;
  exposure: string;
  capability_checks?: string[];
  nonce_checks?: string[];
  auth_guards?: string[];
  missing_guards?: string[];
  evidence_snippet: string;
}

export interface AuditSurfaceMap {
  ecosystems_detected: string[];
  files_scanned: number;
  entry_points: AuditEntryPoint[];
  access_control: {
    capability_checks: Array<{ kind: string; file: string; line: number; expression: string }>;
    nonce_checks: Array<{ kind: string; file: string; line: number; expression: string }>;
    auth_guards: Array<{ kind: string; file: string; line: number; expression: string }>;
  };
  summary: {
    total_entry_points: number;
    unauthenticated_count: number;
    authenticated_count: number;
    admin_count: number;
    unknown_exposure_count: number;
    unguarded_entry_points: number;
    capability_check_count: number;
    nonce_check_count: number;
    auth_guard_count: number;
  };
}

export interface AuditFinding {
  finding_id: string;
  rank: number;
  risk_score: number;
  severity: string;
  exposure: string;
  file: string;
  line: number;
  category: string;
  title: string;
  evidence: string;
  evidence_ref: string;
  pattern_hint_ids: string[];
  surface_entry?: string;
  source: string;
  validated: boolean;
  citation_verified: boolean;
}

export interface AuditResult {
  job_id?: string;
  status?: ReviewStatus;
  repository?: string;
  ref?: string;
  mode?: string;
  surface_map?: AuditSurfaceMap;
  findings?: AuditFinding[];
  truncation?: OpenReviewTruncation;
  warnings?: string[];
  model_status?: "reviewed" | "skipped" | "failed";
  citations_verified?: number;
  citations_dropped?: number;
  bank_context?: {
    bug_bank_available: boolean;
    bug_bank_total: number;
    bug_bank_security_total: number;
    security_bank_available: boolean;
    security_bank_total: number;
    injected_hint_ids: string[];
  };
  rate_limit?: OpenRateLimit;
  created_at?: string;
  [key: string]: unknown;
}

export interface ProveResult {
  proof_id?: string;
  job_id?: string;
  finding_id?: string;
  verdict?: "proven" | "unproven" | "inconclusive" | string;
  verdict_reason?: string;
  sandbox?: {
    runtime: string;
    language: string;
    entrypoint: string;
    internet_access: boolean;
    exit_code: number | null;
    timed_out: boolean;
    truncated: boolean;
    duration_ms: number;
  };
  evidence?: {
    stdout: string;
    stderr: string;
    marker_matched: boolean;
    evidence_hash: string;
  };
  poc?: {
    generator: string;
    execution_mode: string;
    entrypoint: string;
    script: string;
    script_hash: string;
  };
  rate_limit?: OpenRateLimit;
  created_at?: string;
  [key: string]: unknown;
}

export interface AdvisoryDedupeMatch {
  id: string;
  aliases: string[];
  summary: string;
  advisory_url: string;
  cwe_ids?: string[];
  matched_signals: string[];
  score: number;
}

export interface AdvisoryDedupeResult {
  read_only?: boolean;
  source?: string;
  ecosystem?: string;
  package?: string;
  version?: string;
  advisories_checked?: number;
  likely_duplicate?: boolean;
  confidence?: "high" | "medium" | "low" | "none" | string;
  matches?: AdvisoryDedupeMatch[];
  note?: string;
  rate_limit?: OpenRateLimit;
  checked_at?: string;
  [key: string]: unknown;
}

export const BUG_REPORT_CATEGORIES: readonly BugReportCategory[] = [
  "missed-bug",
  "false-positive",
  "product-bug",
  "other",
];

export const FINDING_OUTCOMES: readonly FindingOutcome[] = [
  "accepted",
  "fixed",
  "rejected",
  "false_positive",
  "ignored",
];

export interface OutcomeRecordResult {
  id?: string;
  updated?: boolean;
  finding_fingerprint?: string;
  outcome?: FindingOutcome | string;
  pattern_ids?: string[];
  category?: string;
  language?: string;
  source?: string;
  timestamp?: string;
  rate_limit?: OpenRateLimit;
  [key: string]: unknown;
}

export interface BugReportResult {
  id?: string;
  status?: string;
  title?: string;
  description?: string;
  category?: BugReportCategory | string;
  review_id?: string;
  repo?: string;
  url?: string;
  created_at?: string;
  rate_limit?: OpenRateLimit;
  [key: string]: unknown;
}

export interface ReviewFinding {
  severity: string;
  file?: string;
  line?: number;
  title: string;
  evidence?: string;
  validated?: boolean;
  citation_verified?: boolean;
}

export interface OpenReviewCoverage {
  chunks_total: number;
  chunks_reviewed: number;
  chunks_failed: number;
  files_total: number;
  files_reviewed: number;
  complete: boolean;
  failed_chunks: number[];
  citations_verified?: number;
  citations_dropped?: number;
}

export interface OpenReviewTruncation {
  truncated: boolean;
  partial: boolean;
  reasons: string[];
  limits: { max_files: number; max_characters: number; max_chunks: number };
  files_received: number;
  files_reviewed: number;
  files_dropped: number;
  dropped_files: string[];
  dropped_files_omitted: number;
  partial_files: string[];
  partial_files_omitted: number;
  characters_received: number;
  characters_reviewed: number;
  characters_dropped: number;
  chunks_received: number;
  chunks_reviewed: number;
  chunks_dropped: number;
  received_counts_are_lower_bounds: boolean;
  summary: string;
}

export interface OpenRateLimit {
  limit: number;
  remaining: number;
  reset_at: string;
  unlimited?: boolean;
}

/**
 * Shape of GET/POST /v1/open/reviews responses per contracts/open-review-result.schema.json.
 * The schema's `coverage` field is not yet in the SDK type, so the CLI declares its own
 * result type. Extra server fields are preserved via the index signature.
 */
export interface OpenReviewResult {
  job_id?: string;
  status?: ReviewStatus;
  findings?: ReviewFinding[];
  model_status?: "reviewed" | "skipped" | "failed";
  model?: string;
  repository?: string;
  pull_request?: number;
  pull_request_url?: string;
  commit_sha?: string;
  mode?: string;
  files_reviewed?: number;
  truncated?: boolean;
  truncation?: OpenReviewTruncation;
  warnings?: string[];
  coverage?: OpenReviewCoverage;
  rate_limit?: OpenRateLimit;
  [key: string]: unknown;
}

/** CLI-defined summary appended in --json mode; server fields are never rewritten. */
export interface CliSummary {
  severity_counts: Record<string, number>;
  fail_on: FailOn;
  findings_at_or_above_fail_on: number;
  exit_code: number;
}

export interface CliIo {
  stdout?: (text: string) => void;
  stderr?: (text: string) => void;
  cwd?: string;
  env?: NodeJS.ProcessEnv;
  fetchImpl?: typeof fetch;
  /** Poll interval for GET /v1/open/reviews/{job_id}; injectable so tests stay fast. */
  pollIntervalMs?: number;
  /** Overall budget for submit + poll; injectable so tests exercise the timeout path. */
  overallTimeoutMs?: number;
}

export const SEVERITY_ORDER: readonly Severity[] = ["critical", "high", "medium", "low", "info"];

/**
 * Unknown severities rank above critical so a server-emitted severity this CLI
 * does not recognize fails every --fail-on threshold (fail-safe, never silent).
 */
export function severityRank(severity: string): number {
  const index = SEVERITY_ORDER.indexOf(severity as Severity);
  return index === -1 ? SEVERITY_ORDER.length : SEVERITY_ORDER.length - 1 - index;
}
