const DEFAULT_BASE_URL = "https://mergevet.com";
const MAX_SERVER_WAIT_SECONDS = 900;
const SUBMISSION_TIMEOUT_MARGIN_MS = 120_000;
const MAX_NATIVE_FETCH_WAIT_SECONDS = 180;
const POLL_INTERVAL_MS = 3_000;
const pullRequestUrlPattern = /^https:\/\/github\.com\/[^/]+\/[^/]+\/pull\/[1-9][0-9]*\/?$/;
const openJobPattern = /^open-[0-9a-f]{24}$/;
const auditJobPattern = /^audit-[0-9a-f]{24}$/;
const auditFindingIdPattern = /^audf-[0-9a-f]{16}$/;
const auditRepoPattern = /^[A-Za-z0-9._/@:-]+$/;
const auditRefPattern = /^[A-Za-z0-9._/@:+-]+$/;
const auditEncodedTraversalPattern = /%(?:2e|2f|5c|00)/i;
const advisoryPackagePattern = /^[A-Za-z0-9._/@:+-]{1,200}$/;
const advisoryVersionPattern = /^[A-Za-z0-9._+:~-]{1,64}$/;
const cwePattern = /^CWE-[0-9]{1,5}$/;
const bugReportIdPattern = /^bug-[0-9a-f]{24}$/;
const BUG_REPORT_REQUEST_TIMEOUT_MS = 30_000;
const PROVE_REQUEST_TIMEOUT_MS = 120_000;
const PATCH_PROVE_REQUEST_TIMEOUT_MS = 300_000;
const MAX_PATCH_ITERATIONS = 8;
const MAX_AUDIT_FILES = 500;
const MAX_AUDIT_BODY_BYTES = 8 * 1024 * 1024;
const MAX_AUDIT_PATH_CHARS = 512;
const MAX_PROVE_FILES = 50;
const MAX_PROVE_FILE_CHARS = 100_000;
const MAX_BUG_REPORT_TITLE_CHARS = 200;
const MAX_BUG_REPORT_DESCRIPTION_CHARS = 10_000;
const BUG_REPORT_CATEGORIES: readonly BugReportCategory[] = ["missed-bug", "false-positive", "product-bug", "other"];
const FINDING_OUTCOMES: readonly FindingOutcome[] = ["accepted", "fixed", "rejected", "false_positive", "ignored"];
const OUTCOME_SOURCES: readonly OutcomeSource[] = ["api", "cli", "mcp", "dashboard", "external"];
const AUDIT_ECOSYSTEMS: readonly AuditEcosystem[] = ["auto", "wordpress", "php", "go", "typescript", "javascript", "python", "rust", "generic"];
const PROVE_LANGUAGES: readonly ProveLanguage[] = ["auto", "python", "node", "php"];
const ADVISORY_ECOSYSTEMS: readonly AdvisoryEcosystem[] = ["npm", "PyPI", "Go", "crates.io", "Maven", "Packagist", "NuGet", "RubyGems", "WordPress"];
const sha256HexPattern = /^[0-9a-f]{64}$/;
const patternIdPattern = /^(?:pb|sb)-[a-z0-9][a-z0-9-]{1,124}$/;

export type ReviewMode = "review" | "security" | "qa";
export type ReviewStatus = "queued" | "running" | "completed" | "failed" | "cancelled";
export type ReviewSeverity = "critical" | "high" | "medium" | "low" | "info";
export type BugReportCategory = "missed-bug" | "false-positive" | "product-bug" | "other";
export type FindingOutcome = "accepted" | "fixed" | "rejected" | "false_positive" | "ignored";
export type OutcomeSource = "api" | "cli" | "mcp" | "dashboard" | "external";
export type AuditEcosystem = "auto" | "wordpress" | "php" | "go" | "typescript" | "javascript" | "python" | "rust" | "generic";
export type AuditExposure = "unauthenticated" | "authenticated" | "admin" | "unknown";
export type ProveLanguage = "auto" | "python" | "node" | "php";
export type ProveVerdict = "proven" | "unproven" | "inconclusive";
export type AdvisoryEcosystem = "npm" | "PyPI" | "Go" | "crates.io" | "Maven" | "Packagist" | "NuGet" | "RubyGems" | "WordPress";
export type AdvisoryConfidence = "high" | "medium" | "low" | "none";

export interface AuditFileInput {
  path: string;
  content: string;
}

export interface SubmitAuditInput {
  repository: string;
  ref?: string;
  ecosystem?: AuditEcosystem;
  files: AuditFileInput[];
  wait?: boolean;
  waitSeconds?: number;
}

export interface AuditEntryPoint {
  kind: string;
  ecosystem: string;
  file: string;
  line: number;
  symbol: string;
  handler?: string;
  exposure: AuditExposure;
  capability_checks?: string[];
  nonce_checks?: string[];
  auth_guards?: string[];
  missing_guards?: string[];
  evidence_snippet: string;
}

export interface AuditAccessControlHit {
  kind: string;
  file: string;
  line: number;
  expression: string;
}

export interface AuditSurfaceMap {
  ecosystems_detected: string[];
  files_scanned: number;
  entry_points: AuditEntryPoint[];
  access_control: {
    capability_checks: AuditAccessControlHit[];
    nonce_checks: AuditAccessControlHit[];
    auth_guards: AuditAccessControlHit[];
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
  severity: ReviewSeverity;
  exposure: AuditExposure;
  file: string;
  line: number;
  category: string;
  title: string;
  evidence: string;
  evidence_ref: string;
  pattern_hint_ids: string[];
  surface_entry?: string;
  source: "review_pipeline" | "deterministic";
  validated: boolean;
  citation_verified: boolean;
}

export interface AuditBankContext {
  bug_bank_available: boolean;
  bug_bank_total: number;
  bug_bank_security_total: number;
  security_bank_available: boolean;
  security_bank_total: number;
  injected_hint_ids: string[];
}

export interface AuditResult {
  job_id: string;
  status: ReviewStatus;
  repository: string;
  ref: string;
  mode: "audit";
  surface_map: AuditSurfaceMap;
  findings: AuditFinding[];
  truncation: OpenReviewTruncation;
  warnings?: string[];
  model_status?: "reviewed" | "skipped" | "failed";
  citations_verified?: number;
  citations_dropped?: number;
  bank_context: AuditBankContext;
  rate_limit: OpenRateLimit;
  created_at: string;
}

export interface ProveFindingInput {
  jobId: string;
  findingId?: string;
  findingIndex?: number;
  language?: ProveLanguage;
  files?: AuditFileInput[];
}

export interface ProveFindingResult {
  proof_id: string;
  job_id: string;
  finding_id: string;
  verdict: ProveVerdict;
  verdict_reason: string;
  sandbox: {
    runtime: "e2b";
    language: "python" | "node" | string;
    entrypoint: string;
    internet_access: false;
    exit_code: number | null;
    timed_out: boolean;
    truncated: boolean;
    duration_ms: number;
  };
  evidence: {
    stdout: string;
    stderr: string;
    marker_matched: boolean;
    evidence_hash: string;
  };
  poc: {
    generator: "deterministic_harness";
    execution_mode: "python_e2b_harness" | "node_e2b_harness" | "php_wp_e2b_harness" | "generic_e2b_harness" | string;
    entrypoint: string;
    script: string;
    script_hash: string;
  };
  rate_limit: OpenRateLimit;
  created_at: string;
}

export interface PatchProveInput {
  jobId: string;
  findingId?: string;
  findingIndex?: number;
  language?: ProveLanguage;
  files?: AuditFileInput[];
  maxIterations?: number;
  patchIterations: Array<{ files: AuditFileInput[] }>;
}

export interface PatchProveRunSummary {
  verdict: ProveVerdict;
  verdict_reason: string;
  marker_matched: boolean;
  evidence_hash: string;
  language: string;
  execution_mode: string;
  exit_code: number | null;
  timed_out: boolean;
  duration_ms: number;
}

export interface PatchProveResult {
  proof_id: string;
  job_id: string;
  finding_id: string;
  verdict: ProveVerdict;
  verdict_reason: string;
  iterations_used: number;
  max_iterations: number;
  before: PatchProveRunSummary;
  attempts: Array<PatchProveRunSummary & { iteration: number }>;
  sandbox_runtime: "e2b";
  rate_limit: OpenRateLimit;
  created_at: string;
}

export interface AdvisoryDedupeInput {
  ecosystem: AdvisoryEcosystem;
  package: string;
  version?: string;
  findingTitle: string;
  findingCategory?: string;
  cwe?: string;
  keywords?: string[];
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
  read_only: true;
  source: "osv.dev";
  ecosystem: string;
  package: string;
  version?: string;
  advisories_checked: number;
  likely_duplicate: boolean;
  confidence: AdvisoryConfidence;
  matches: AdvisoryDedupeMatch[];
  note: string;
  rate_limit: OpenRateLimit;
  checked_at: string;
}

export interface MergeVetClientOptions {
  baseUrl?: string;
  apiKey?: string;
  fetch?: typeof fetch;
}

export interface RecordOutcomeInput {
  outcome: FindingOutcome;
  findingFingerprint?: string;
  jobId?: string;
  findingIndex?: number;
  patternIds?: string[];
  category?: string;
  language?: string;
  repo?: string;
  source?: OutcomeSource;
}

export interface RecordOutcomeResult {
  id: string;
  updated: boolean;
  finding_fingerprint: string;
  outcome: FindingOutcome;
  pattern_ids?: string[];
  category: string;
  language: string;
  source: string;
  timestamp: string;
  rate_limit: OpenRateLimit;
}

export interface OutcomeBankStats {
  bank: string;
  available: boolean;
  total: number;
  decided_total: number;
  acceptance_rate: number;
  by_outcome: Record<string, number>;
  by_category: Record<string, number>;
  by_language: Record<string, number>;
  by_source: Record<string, number>;
  weighted_patterns: number;
  weights_enabled: boolean;
  retention_policy?: {
    raw_retention_days: number;
    aggregate_retention_months: number;
  };
  updated_at?: string;
  generated_at: string;
  note?: string;
}

export interface ReviewFinding {
  severity: ReviewSeverity;
  file?: string;
  line?: number;
  title: string;
  evidence?: string;
  validated: boolean;
  /** True when the platform machine-verified the quoted evidence against the reviewed code. */
  citation_verified?: boolean;
}

export interface OpenRateLimit {
  limit: number;
  remaining: number;
  reset_at: string;
  unlimited?: boolean;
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

export interface OpenReviewResult {
  job_id: string;
  status: ReviewStatus;
  findings: ReviewFinding[];
  model_status?: "reviewed" | "skipped" | "failed";
  model?: string;
  repository: string;
  pull_request?: number;
  pull_request_url?: string;
  commit_sha: string;
  mode: ReviewMode;
  files_reviewed: number;
  truncated: boolean;
  /** Explicit partial-review metadata; always present on open review responses. */
  truncation: OpenReviewTruncation;
  warnings?: string[];
  coverage?: OpenReviewCoverage;
  rate_limit: OpenRateLimit;
}

export interface SubmitReviewOptions {
  mode?: ReviewMode;
  wait?: boolean;
  waitSeconds?: number;
}

export interface BugReportInput {
  title: string;
  description: string;
  category?: BugReportCategory;
  reviewId?: string;
  repo?: string;
  url?: string;
  contact?: string;
}

export interface BugReportResult {
  id: string;
  status: "received";
  title: string;
  description: string;
  category: BugReportCategory;
  review_id?: string;
  repo?: string;
  url?: string;
  created_at: string;
  rate_limit: OpenRateLimit;
}

export interface MergeVetApiErrorBody {
  error?: {
    code?: string;
    message?: string;
  };
}

export class MergeVetApiError extends Error {
  readonly status: number;
  readonly code?: string;
  readonly body: unknown;

  constructor(status: number, message: string, body: unknown, code?: string) {
    super(message);
    this.name = "MergeVetApiError";
    this.status = status;
    this.code = code;
    this.body = body;
  }
}

export class MergeVetClient {
  private readonly baseUrl: string;
  private readonly apiKey?: string;
  private readonly fetchImpl: typeof fetch;

  constructor(options: MergeVetClientOptions = {}) {
    const environmentBaseUrl =
      typeof process === "undefined"
        ? undefined
        : process.env.MERGEVET_BASE_URL?.trim() || process.env.VERIFORGE_BASE_URL?.trim();
    const environmentApiKey =
      typeof process === "undefined"
        ? undefined
        : process.env.MERGEVET_API_KEY?.trim() || process.env.VERIFORGE_API_KEY?.trim();
    const rawBaseUrl = options.baseUrl ?? (environmentBaseUrl || DEFAULT_BASE_URL);
    if (rawBaseUrl.includes("?") || rawBaseUrl.includes("#")) {
      throw new TypeError("baseUrl must not include a query or fragment");
    }
    const parsedBaseUrl = new URL(rawBaseUrl);
    if (parsedBaseUrl.protocol !== "http:" && parsedBaseUrl.protocol !== "https:") {
      throw new TypeError("baseUrl must use http or https");
    }
    if (parsedBaseUrl.username || parsedBaseUrl.password) {
      throw new TypeError("baseUrl must not include credentials");
    }
    if (parsedBaseUrl.protocol === "http:" && !isLoopbackHostname(parsedBaseUrl.hostname)) {
      throw new TypeError("remote baseUrl must use https");
    }
    this.baseUrl = parsedBaseUrl.toString().replace(/\/+$/, "");
    const resolvedKey = (options.apiKey ?? environmentApiKey)?.trim();
    this.apiKey = resolvedKey || undefined;
    const customFetch = options.fetch;
    this.fetchImpl = customFetch
      ? (input, init) => customFetch(input, init)
      : (input, init) => fetch(input, init);
  }

  async submitPullRequestReview(pullRequestUrl: string, options: SubmitReviewOptions = {}): Promise<OpenReviewResult> {
    if (!pullRequestUrlPattern.test(pullRequestUrl)) {
      throw new TypeError("pullRequestUrl must be a public github.com pull request URL without a query or fragment");
    }
    return this.submitReview({ pull_request_url: pullRequestUrl, ...requestOptions(options) }, options);
  }

  async submitDiffReview(diff: string, options: SubmitReviewOptions = {}): Promise<OpenReviewResult> {
    if (!diff) {
      throw new TypeError("diff must not be empty");
    }
    return this.submitReview({ diff, ...requestOptions(options) }, options);
  }

  async getOpenReview(jobId: string): Promise<OpenReviewResult> {
    if (!openJobPattern.test(jobId)) {
      throw new TypeError("jobId must be an open review job id");
    }
    return this.request<OpenReviewResult>(`/v1/open/reviews/${encodeURIComponent(jobId)}`);
  }

  async reportBug(input: BugReportInput): Promise<BugReportResult> {
    const title = typeof input?.title === "string" ? input.title.trim() : "";
    if (!title) {
      throw new TypeError("title must not be empty");
    }
    if (title.length > MAX_BUG_REPORT_TITLE_CHARS) {
      throw new TypeError(`title must be at most ${MAX_BUG_REPORT_TITLE_CHARS} characters`);
    }
    const description = typeof input?.description === "string" ? input.description.trim() : "";
    if (!description) {
      throw new TypeError("description must not be empty");
    }
    if (description.length > MAX_BUG_REPORT_DESCRIPTION_CHARS) {
      throw new TypeError(`description must be at most ${MAX_BUG_REPORT_DESCRIPTION_CHARS} characters`);
    }
    const body: Record<string, unknown> = { title, description };
    if (input.category !== undefined) {
      if (!BUG_REPORT_CATEGORIES.includes(input.category)) {
        throw new TypeError("category must be missed-bug, false-positive, product-bug, or other");
      }
      body.category = input.category;
    }
    if (input.reviewId !== undefined && input.reviewId.trim() !== "") {
      body.review_id = input.reviewId.trim();
    }
    if (input.repo !== undefined && input.repo.trim() !== "") {
      body.repo = input.repo.trim();
    }
    if (input.url !== undefined && input.url.trim() !== "") {
      body.url = input.url.trim();
    }
    if (input.contact !== undefined && input.contact.trim() !== "") {
      body.contact = input.contact.trim();
    }
    return this.request<BugReportResult>("/v1/open/bug-reports", {
      method: "POST",
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(BUG_REPORT_REQUEST_TIMEOUT_MS),
    });
  }

  async getBugReport(id: string): Promise<BugReportResult> {
    if (!bugReportIdPattern.test(id)) {
      throw new TypeError("id must be a bug report id");
    }
    return this.request<BugReportResult>(`/v1/open/bug-reports/${encodeURIComponent(id)}`, {
      signal: AbortSignal.timeout(BUG_REPORT_REQUEST_TIMEOUT_MS),
    });
  }

  async recordOutcome(input: RecordOutcomeInput): Promise<RecordOutcomeResult> {
    if (!this.apiKey) {
      throw new TypeError("apiKey (or MERGEVET_API_KEY) is required to record finding outcomes");
    }
    if (!input || !FINDING_OUTCOMES.includes(input.outcome)) {
      throw new TypeError("outcome must be accepted, fixed, rejected, false_positive, or ignored");
    }
    const body: Record<string, unknown> = { outcome: input.outcome };
    const fp = input.findingFingerprint?.trim().toLowerCase();
    const jobId = input.jobId?.trim();
    if (input.findingIndex !== undefined) {
      if (!Number.isInteger(input.findingIndex) || input.findingIndex < 0 || input.findingIndex > 1000) {
        throw new TypeError("findingIndex must be an integer between 0 and 1000");
      }
    }
    if (fp) {
      if (!sha256HexPattern.test(fp)) {
        throw new TypeError("findingFingerprint must be a 64-character lowercase SHA-256 hex digest");
      }
      body.finding_fingerprint = fp;
      if (jobId) {
        body.job_id = jobId;
      }
      if (input.findingIndex !== undefined) {
        body.finding_index = input.findingIndex;
      }
    } else if (jobId && input.findingIndex !== undefined) {
      body.job_id = jobId;
      body.finding_index = input.findingIndex;
    } else {
      throw new TypeError("provide findingFingerprint or both jobId and findingIndex");
    }
    if (input.patternIds !== undefined && input.patternIds.length > 0) {
      if (input.patternIds.length > 10) {
        throw new TypeError("patternIds must contain at most 10 entries");
      }
      const normalized = input.patternIds.map((p) => p.trim().toLowerCase());
      for (const pid of normalized) {
        if (!patternIdPattern.test(pid)) {
          throw new TypeError(`invalid patternId "${pid}"`);
        }
      }
      body.pattern_ids = normalized;
    }
    if (input.category?.trim()) {
      body.category = input.category.trim();
    }
    if (input.language?.trim()) {
      body.language = input.language.trim();
    }
    if (input.repo?.trim()) {
      body.repo = input.repo.trim();
    }
    if (input.source !== undefined) {
      if (!OUTCOME_SOURCES.includes(input.source)) {
        throw new TypeError("source must be api, cli, mcp, dashboard, or external");
      }
      body.source = input.source;
    }
    return this.request<RecordOutcomeResult>("/v1/outcomes", {
      method: "POST",
      headers: { authorization: `Bearer ${this.apiKey}` },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(BUG_REPORT_REQUEST_TIMEOUT_MS),
    });
  }

  async getOutcomeStats(): Promise<OutcomeBankStats> {
    return this.request<OutcomeBankStats>("/v1/open/outcome-stats", {
      signal: AbortSignal.timeout(BUG_REPORT_REQUEST_TIMEOUT_MS),
    });
  }

  async submitAudit(input: SubmitAuditInput): Promise<AuditResult> {
    if (!this.apiKey) {
      throw new TypeError("apiKey (or MERGEVET_API_KEY) is required to submit a codebase audit");
    }
    const repository = typeof input?.repository === "string" ? input.repository.trim() : "";
    if (!repository || repository.length > 200 || !auditRepoPattern.test(repository)) {
      throw new TypeError("repository must be a valid non-empty identifier (max 200 chars)");
    }
    if (!Array.isArray(input.files) || input.files.length === 0 || input.files.length > MAX_AUDIT_FILES) {
      throw new TypeError(`files must contain between 1 and ${MAX_AUDIT_FILES} entries`);
    }
    const validatedFiles = validateAuditFilesInput(input.files, MAX_AUDIT_FILES);
    const body: Record<string, unknown> = {
      repository,
      files: validatedFiles,
    };
    if (input.ref !== undefined && input.ref.trim() !== "") {
      const ref = input.ref.trim();
      if (ref.length > 128 || !auditRefPattern.test(ref)) {
        throw new TypeError("ref must be a valid branch, tag, or commit identifier (max 128 chars)");
      }
      body.ref = ref;
    }
    if (input.ecosystem !== undefined) {
      if (!AUDIT_ECOSYSTEMS.includes(input.ecosystem)) {
        throw new TypeError(`ecosystem must be one of ${AUDIT_ECOSYSTEMS.join(", ")}`);
      }
      body.ecosystem = input.ecosystem;
    }
    const shouldWait = input.wait === true;
    body.wait = shouldWait;
    const waitSeconds = input.waitSeconds ?? MAX_SERVER_WAIT_SECONDS;
    if (input.waitSeconds !== undefined) {
      if (!Number.isInteger(input.waitSeconds) || input.waitSeconds < 1 || input.waitSeconds > MAX_SERVER_WAIT_SECONDS) {
        throw new TypeError("waitSeconds must be an integer from 1 through 900");
      }
    }
    const serverWaitSeconds = Math.min(waitSeconds, MAX_NATIVE_FETCH_WAIT_SECONDS);
    if (shouldWait) {
      body.wait_seconds = serverWaitSeconds;
    }
    const payload = JSON.stringify(body);
    if (new TextEncoder().encode(payload).byteLength > MAX_AUDIT_BODY_BYTES) {
      throw new TypeError(`audit request body exceeds the ${MAX_AUDIT_BODY_BYTES}-byte limit`);
    }
    const waitMs = shouldWait ? serverWaitSeconds * 1000 : 0;
    const deadline = Date.now() + waitSeconds * 1000;
    let result = await this.request<AuditResult>("/v1/audits", {
      method: "POST",
      headers: { authorization: `Bearer ${this.apiKey}` },
      body: payload,
      signal: AbortSignal.timeout(waitMs + SUBMISSION_TIMEOUT_MARGIN_MS),
    });
    if (!shouldWait || isTerminalStatus(result.status)) {
      return result;
    }
    while (!isTerminalStatus(result.status) && Date.now() < deadline) {
      await sleep(Math.min(POLL_INTERVAL_MS, Math.max(0, deadline - Date.now())));
      try {
        result = await this.getAudit(result.job_id);
      } catch {
        return result;
      }
    }
    return result;
  }

  async getAudit(jobId: string): Promise<AuditResult> {
    if (!this.apiKey) {
      throw new TypeError("apiKey (or MERGEVET_API_KEY) is required to fetch an audit result");
    }
    if (!auditJobPattern.test(jobId)) {
      throw new TypeError("jobId must be an audit job id (audit-<24-hex>)");
    }
    return this.request<AuditResult>(`/v1/audits/${encodeURIComponent(jobId)}`, {
      headers: { authorization: `Bearer ${this.apiKey}` },
      signal: AbortSignal.timeout(BUG_REPORT_REQUEST_TIMEOUT_MS),
    });
  }

  async proveFinding(input: ProveFindingInput): Promise<ProveFindingResult> {
    if (!this.apiKey) {
      throw new TypeError("apiKey (or MERGEVET_API_KEY) is required to prove an audit finding");
    }
    if (!input || !auditJobPattern.test(input.jobId)) {
      throw new TypeError("jobId must be an audit job id (audit-<24-hex>)");
    }
    const hasFindingId = input.findingId !== undefined && input.findingId.trim() !== "";
    const hasFindingIndex = input.findingIndex !== undefined;
    if (hasFindingId === hasFindingIndex) {
      throw new TypeError("provide exactly one of findingId or findingIndex");
    }
    const body: Record<string, unknown> = {};
    if (hasFindingId) {
      const fid = input.findingId!.trim();
      if (!auditFindingIdPattern.test(fid)) {
        throw new TypeError("findingId must match audf-<16-hex>");
      }
      body.finding_id = fid;
    } else {
      if (!Number.isInteger(input.findingIndex) || input.findingIndex! < 0 || input.findingIndex! > 199) {
        throw new TypeError("findingIndex must be an integer between 0 and 199");
      }
      body.finding_index = input.findingIndex;
    }
    if (input.language !== undefined) {
      if (!PROVE_LANGUAGES.includes(input.language)) {
        throw new TypeError(`language must be one of ${PROVE_LANGUAGES.join(", ")}`);
      }
      body.language = input.language;
    }
    if (input.files !== undefined) {
      if (!Array.isArray(input.files) || input.files.length > MAX_PROVE_FILES) {
        throw new TypeError(`files must contain at most ${MAX_PROVE_FILES} items`);
      }
      body.files = validateAuditFilesInput(input.files, MAX_PROVE_FILES, MAX_PROVE_FILE_CHARS);
    }
    return this.request<ProveFindingResult>(`/v1/audits/${encodeURIComponent(input.jobId)}/prove`, {
      method: "POST",
      headers: { authorization: `Bearer ${this.apiKey}` },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(PROVE_REQUEST_TIMEOUT_MS),
    });
  }

  /**
   * Fail-before / pass-after patch verification: the exploit must
   * reproduce with a real per-run canary on the original code, then a
   * candidate patch must make the canary absent on a sandbox copy.
   * Iterations default to 5 with a hard cap of 8; execution is E2B-only
   * and fails closed (503, verdict unproven) when unavailable.
   */
  async provePatchLoop(input: PatchProveInput): Promise<PatchProveResult> {
    if (!this.apiKey) {
      throw new TypeError("apiKey (or MERGEVET_API_KEY) is required to patch-verify an audit finding");
    }
    if (!input || !auditJobPattern.test(input.jobId)) {
      throw new TypeError("jobId must be an audit job id (audit-<24-hex>)");
    }
    const hasFindingId = input.findingId !== undefined && input.findingId.trim() !== "";
    const hasFindingIndex = input.findingIndex !== undefined;
    if (hasFindingId === hasFindingIndex) {
      throw new TypeError("provide exactly one of findingId or findingIndex");
    }
    const body: Record<string, unknown> = {};
    if (hasFindingId) {
      const fid = input.findingId!.trim();
      if (!auditFindingIdPattern.test(fid)) {
        throw new TypeError("findingId must match audf-<16-hex>");
      }
      body.finding_id = fid;
    } else {
      if (!Number.isInteger(input.findingIndex) || input.findingIndex! < 0 || input.findingIndex! > 199) {
        throw new TypeError("findingIndex must be an integer between 0 and 199");
      }
      body.finding_index = input.findingIndex;
    }
    if (input.language !== undefined) {
      if (!PROVE_LANGUAGES.includes(input.language)) {
        throw new TypeError(`language must be one of ${PROVE_LANGUAGES.join(", ")}`);
      }
      body.language = input.language;
    }
    if (input.files !== undefined) {
      if (!Array.isArray(input.files) || input.files.length > MAX_PROVE_FILES) {
        throw new TypeError(`files must contain at most ${MAX_PROVE_FILES} items`);
      }
      body.files = validateAuditFilesInput(input.files, MAX_PROVE_FILES, MAX_PROVE_FILE_CHARS);
    }
    if (input.maxIterations !== undefined) {
      if (!Number.isInteger(input.maxIterations) || input.maxIterations < 1 || input.maxIterations > MAX_PATCH_ITERATIONS) {
        throw new TypeError(`maxIterations must be an integer between 1 and ${MAX_PATCH_ITERATIONS}`);
      }
      body.max_iterations = input.maxIterations;
    }
    if (!Array.isArray(input.patchIterations) || input.patchIterations.length < 1 || input.patchIterations.length > MAX_PATCH_ITERATIONS) {
      throw new TypeError(`patchIterations must contain between 1 and ${MAX_PATCH_ITERATIONS} candidate patches`);
    }
    body.patch_iterations = input.patchIterations.map((iteration, index) => {
      if (!iteration || !Array.isArray(iteration.files) || iteration.files.length < 1 || iteration.files.length > MAX_PROVE_FILES) {
        throw new TypeError(`patchIterations[${index}].files must contain between 1 and ${MAX_PROVE_FILES} items`);
      }
      return { files: validateAuditFilesInput(iteration.files, MAX_PROVE_FILES, MAX_PROVE_FILE_CHARS) };
    });
    return this.request<PatchProveResult>(`/v1/audits/${encodeURIComponent(input.jobId)}/patch-prove`, {
      method: "POST",
      headers: { authorization: `Bearer ${this.apiKey}` },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(PATCH_PROVE_REQUEST_TIMEOUT_MS),
    });
  }

  async dedupeAdvisory(input: AdvisoryDedupeInput): Promise<AdvisoryDedupeResult> {
    if (!this.apiKey) {
      throw new TypeError("apiKey (or MERGEVET_API_KEY) is required to run advisory dedupe");
    }
    if (!input || !ADVISORY_ECOSYSTEMS.includes(input.ecosystem)) {
      throw new TypeError(`ecosystem must be one of ${ADVISORY_ECOSYSTEMS.join(", ")}`);
    }
    const pkg = typeof input.package === "string" ? input.package.trim() : "";
    if (!pkg || !advisoryPackagePattern.test(pkg)) {
      throw new TypeError("package must be a valid non-empty package name (max 200 chars)");
    }
    const findingTitle = typeof input.findingTitle === "string" ? input.findingTitle.trim() : "";
    if (!findingTitle || findingTitle.length > 300) {
      throw new TypeError("findingTitle must be between 1 and 300 characters");
    }
    const body: Record<string, unknown> = {
      ecosystem: input.ecosystem,
      package: pkg,
      finding_title: findingTitle,
    };
    if (input.version !== undefined && input.version.trim() !== "") {
      const ver = input.version.trim();
      if (!advisoryVersionPattern.test(ver)) {
        throw new TypeError("version must be a valid version string (max 64 chars)");
      }
      body.version = ver;
    }
    if (input.findingCategory !== undefined && input.findingCategory.trim() !== "") {
      const cat = input.findingCategory.trim();
      if (cat.length > 64) {
        throw new TypeError("findingCategory must be at most 64 characters");
      }
      body.finding_category = cat;
    }
    if (input.cwe !== undefined && input.cwe.trim() !== "") {
      const cwe = input.cwe.trim().toUpperCase();
      if (!cwePattern.test(cwe)) {
        throw new TypeError("cwe must match CWE-<digits>");
      }
      body.cwe = cwe;
    }
    if (input.keywords !== undefined && input.keywords.length > 0) {
      if (input.keywords.length > 20) {
        throw new TypeError("keywords must contain at most 20 items");
      }
      const cleaned: string[] = [];
      for (const kw of input.keywords) {
        const trimmed = typeof kw === "string" ? kw.trim() : "";
        if (!trimmed || trimmed.length > 64) {
          throw new TypeError("each keyword must be between 1 and 64 characters");
        }
        cleaned.push(trimmed);
      }
      body.keywords = cleaned;
    }
    return this.request<AdvisoryDedupeResult>("/v1/audits/dedupe", {
      method: "POST",
      headers: { authorization: `Bearer ${this.apiKey}` },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(BUG_REPORT_REQUEST_TIMEOUT_MS),
    });
  }

  private async submitReview(body: Record<string, unknown>, options: SubmitReviewOptions): Promise<OpenReviewResult> {
    const waitSeconds = options.waitSeconds ?? MAX_SERVER_WAIT_SECONDS;
    const serverWaitSeconds = Math.min(waitSeconds, MAX_NATIVE_FETCH_WAIT_SECONDS);
    const submissionBody = { ...body };
    if (options.wait !== false) {
      submissionBody.wait = options.wait ?? true;
      submissionBody.wait_seconds = serverWaitSeconds;
    }
    const waitMs = options.wait === false ? 0 : serverWaitSeconds * 1000;
    const deadline = Date.now() + waitSeconds * 1000;
    let result = await this.request<OpenReviewResult>("/v1/open/reviews", {
      method: "POST",
      body: JSON.stringify(submissionBody),
      signal: AbortSignal.timeout(waitMs + SUBMISSION_TIMEOUT_MARGIN_MS),
    });
    if (options.wait === false || isTerminalStatus(result.status)) {
      return result;
    }
    while (!isTerminalStatus(result.status) && Date.now() < deadline) {
      await sleep(Math.min(POLL_INTERVAL_MS, Math.max(0, deadline - Date.now())));
      try {
        result = await this.request<OpenReviewResult>(`/v1/open/reviews/${encodeURIComponent(result.job_id)}`, {
          signal: AbortSignal.timeout(30_000),
        });
      } catch {
        return result;
      }
    }
    return result;
  }

  private async request<T>(path: string, init: RequestInit = {}): Promise<T> {
    const headers = new Headers(init.headers);
    headers.set("accept", "application/json");
    if (init.body && !headers.has("content-type")) {
      headers.set("content-type", "application/json");
    }
    const response = await this.fetchImpl(new URL(path.replace(/^\/+/, ""), `${this.baseUrl}/`), {
      ...init,
      headers,
      redirect: "error",
    });
    const text = await response.text();
    const body = parseJson(text);
    if (!response.ok) {
      throw apiError(response.status, body, text);
    }
    return body as T;
  }
}

function isTerminalStatus(status: ReviewStatus): boolean {
  return status === "completed" || status === "failed" || status === "cancelled";
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function isLoopbackHostname(hostname: string): boolean {
  const normalized = hostname.toLowerCase();
  if (normalized === "localhost" || normalized === "[::1]") {
    return true;
  }
  const octets = normalized.split(".");
  return octets.length === 4 && octets[0] === "127" && octets.every((octet) => {
    if (!/^[0-9]{1,3}$/.test(octet)) {
      return false;
    }
    const value = Number(octet);
    return value >= 0 && value <= 255;
  });
}

function requestOptions(options: SubmitReviewOptions): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (options.mode !== undefined) {
    if (options.mode !== "review" && options.mode !== "security" && options.mode !== "qa") {
      throw new TypeError("mode must be review, security, or qa");
    }
    out.mode = options.mode;
  }
  if (options.wait !== undefined) {
    out.wait = options.wait;
  }
  if (options.waitSeconds !== undefined) {
    if (!Number.isInteger(options.waitSeconds) || options.waitSeconds < 1 || options.waitSeconds > 900) {
      throw new TypeError("waitSeconds must be an integer from 1 through 900");
    }
    out.wait_seconds = options.waitSeconds;
  }
  return out;
}

function parseJson(text: string): unknown {
  if (!text) {
    return undefined;
  }
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return text;
  }
}

function apiError(status: number, body: unknown, text: string): MergeVetApiError {
  if (typeof body === "object" && body !== null) {
    const errorBody = (body as MergeVetApiErrorBody).error;
    if (errorBody) {
      const detail = errorBody.message ?? errorBody.code;
      const message = detail ? `MergeVet API error ${status}: ${detail}` : `MergeVet API error ${status}`;
      return new MergeVetApiError(status, message, body, errorBody.code);
    }
  }
  const detail = text || undefined;
  return new MergeVetApiError(status, `MergeVet API error ${status}${detail ? `: ${detail}` : ""}`, body);
}

function validateAuditFilesInput(
  files: AuditFileInput[],
  maxFiles: number,
  maxContentChars?: number,
): AuditFileInput[] {
  if (files.length > maxFiles) {
    throw new TypeError(`files must contain at most ${maxFiles} items`);
  }
  const seen = new Set<string>();
  const parentDirs = new Set<string>();
  const out: AuditFileInput[] = [];
  for (const item of files) {
    if (!item || typeof item.path !== "string" || typeof item.content !== "string") {
      throw new TypeError("each file must include string path and content");
    }
    const p = item.path;
    if (p.length === 0 || [...p].length > MAX_AUDIT_PATH_CHARS) {
      throw new TypeError(`file path must be between 1 and ${MAX_AUDIT_PATH_CHARS} characters`);
    }
    if (p.includes("\\") || p.startsWith("/") || p.endsWith("/") || p.startsWith("./")) {
      throw new TypeError(`invalid file path "${p}": must be a clean forward-slash relative path`);
    }
    if (auditEncodedTraversalPattern.test(p)) {
      throw new TypeError(`invalid file path "${p}": percent-encoded traversal is not allowed`);
    }
    for (let i = 0; i < p.length; i += 1) {
      const code = p.charCodeAt(i);
      if (code < 0x20 || code === 0x7f || code === 0x2028 || code === 0x2029) {
        throw new TypeError(`invalid file path "${p}": control characters are not allowed`);
      }
    }
    const segments = p.split("/");
    for (const seg of segments) {
      if (seg === "" || seg === "." || seg === "..") {
        throw new TypeError(`invalid file path "${p}": empty, '.', or '..' segments are not allowed`);
      }
    }
    if (seen.has(p)) {
      throw new TypeError(`duplicate file path "${p}"`);
    }
    seen.add(p);
    for (let i = 1; i < segments.length; i += 1) {
      parentDirs.add(segments.slice(0, i).join("/"));
    }
    if (item.content.includes("\x00")) {
      throw new TypeError(`file "${p}" must not contain NUL bytes`);
    }
    if (maxContentChars !== undefined && [...item.content].length > maxContentChars) {
      throw new TypeError(`file "${p}" exceeds ${maxContentChars} characters`);
    }
    out.push({ path: p, content: item.content });
  }
  for (const p of seen) {
    if (parentDirs.has(p)) {
      throw new TypeError(`file path "${p}" collides with a directory prefix`);
    }
  }
  return out;
}
