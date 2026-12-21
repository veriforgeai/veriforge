import type { RepoContextFile } from "./git.js";
import type {
  AdvisoryDedupeResult,
  AdvisoryEcosystem,
  AuditEcosystem,
  AuditFileInput,
  AuditResult,
  BugReportCategory,
  BugReportResult,
  FindingOutcome,
  OpenReviewResult,
  OutcomeRecordResult,
  ProveLanguage,
  ProveResult,
} from "./types.js";

export const DEFAULT_BASE_URL = "https://mergevet.com";
export const DEFAULT_POLL_INTERVAL_MS = 3_000;
export const DEFAULT_OVERALL_TIMEOUT_MS = 900_000;
/** The server holds a waiting POST at most this long; the CLI then polls. */
const SERVER_WAIT_SECONDS = 180;
const REQUEST_TIMEOUT_MARGIN_MS = 60_000;
const POLL_REQUEST_TIMEOUT_MS = 30_000;
const MAX_RESPONSE_BYTES = 32 * 1024 * 1024;

export type TerminalStatus = "completed" | "failed" | "cancelled";

export function isTerminalStatus(status: string | undefined): status is TerminalStatus {
  return status === "completed" || status === "failed" || status === "cancelled";
}

/**
 * A URL description that is safe to echo in error messages: scheme and host
 * only, from a successful parse. Credentials, query strings, fragments, and
 * unparseable input are never echoed because they may carry secrets.
 */
export function safeBaseUrlDescription(rawBaseUrl: string): string {
  try {
    const parsed = new URL(rawBaseUrl);
    if ((parsed.protocol === "http:" || parsed.protocol === "https:") && parsed.host.length > 0) {
      return `${parsed.protocol}//${parsed.host}`;
    }
  } catch {
    // fall through to the generic description
  }
  return "the provided URL";
}

export function validateBaseUrl(rawBaseUrl: string): string {
  if (rawBaseUrl.includes("?") || rawBaseUrl.includes("#")) {
    throw new Error(`invalid base URL (${safeBaseUrlDescription(rawBaseUrl)}): must not include a query or fragment`);
  }
  let parsed: URL;
  try {
    parsed = new URL(rawBaseUrl);
  } catch {
    // Not echoed: the raw value may contain credentials or secrets.
    throw new Error("invalid base URL: not a valid URL");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`invalid base URL (${safeBaseUrlDescription(rawBaseUrl)}): must use http or https`);
  }
  if (parsed.username || parsed.password) {
    // Do not echo the URL here: it contains credentials.
    throw new Error("invalid base URL: must not include credentials");
  }
  if (parsed.protocol === "http:" && !isLoopbackHostname(parsed.hostname)) {
    throw new Error(`invalid base URL (${safeBaseUrlDescription(rawBaseUrl)}): remote base URLs must use https`);
  }
  return parsed.toString().replace(/\/+$/, "");
}

export function resolveBaseUrl(flagValue: string | undefined, env: NodeJS.ProcessEnv): string {
  const raw =
    flagValue?.trim() || env.MERGEVET_BASE_URL?.trim() || env.VERIFORGE_BASE_URL?.trim() || DEFAULT_BASE_URL;
  return validateBaseUrl(raw);
}

export function isLoopbackHostname(hostname: string): boolean {
  const normalized = hostname.toLowerCase();
  if (normalized === "localhost" || normalized === "[::1]") {
    return true;
  }
  const octets = normalized.split(".");
  return (
    octets.length === 4 &&
    octets[0] === "127" &&
    octets.every((octet) => {
      if (!/^[0-9]{1,3}$/.test(octet)) {
        return false;
      }
      const value = Number(octet);
      return value >= 0 && value <= 255;
    })
  );
}

export class MergeVetRequestError extends Error {
  readonly status?: number;
  readonly code?: string;

  constructor(message: string, status?: number, code?: string) {
    super(message);
    this.name = "MergeVetRequestError";
    this.status = status;
    this.code = code;
  }
}

export interface SubmitAndPollOptions {
  baseUrl: string;
  diff: string;
  fullFiles?: RepoContextFile[];
  contextFiles?: RepoContextFile[];
  mode?: string;
  fetchImpl: typeof fetch;
  pollIntervalMs: number;
  overallTimeoutMs: number;
  now?: () => number;
}

/**
 * Submits the diff to POST /v1/open/reviews and polls GET /v1/open/reviews/{job_id}
 * until a terminal status or the overall timeout. Handles both synchronous (200)
 * and non-waiting (202) responses. Throws MergeVetRequestError on HTTP errors,
 * network errors, malformed responses, and timeouts.
 */
export async function submitAndPoll(options: SubmitAndPollOptions): Promise<OpenReviewResult> {
  const now = options.now ?? (() => Date.now());
  const deadline = now() + options.overallTimeoutMs;
  const serverWaitSeconds = Math.max(1, Math.min(SERVER_WAIT_SECONDS, Math.floor(options.overallTimeoutMs / 1000)));

  const body: Record<string, unknown> = {
    diff: options.diff,
    wait: true,
    wait_seconds: serverWaitSeconds,
  };
  if (options.mode !== undefined) {
    body.mode = options.mode;
  }
  if (options.fullFiles && options.fullFiles.length > 0) {
    body.full_files = options.fullFiles;
  }
  if (options.contextFiles && options.contextFiles.length > 0) {
    body.context_files = options.contextFiles;
  }

  let result = await request(options, "/v1/open/reviews", {
    method: "POST",
    body: JSON.stringify(body),
    headers: { "content-type": "application/json" },
    signal: AbortSignal.timeout(
      Math.min(serverWaitSeconds * 1000 + REQUEST_TIMEOUT_MARGIN_MS, options.overallTimeoutMs),
    ),
  });

  while (!isTerminalStatus(result.status)) {
    if (result.status !== "queued" && result.status !== "running") {
      throw new MergeVetRequestError(
        `malformed response: unknown status "${String(result.status)}" (job ${result.job_id ?? "unknown"})`,
      );
    }
    if (now() >= deadline) {
      const job = result.job_id ?? "unknown";
      throw new MergeVetRequestError(
        `review did not reach a terminal status within the ${Math.round(options.overallTimeoutMs / 1000)}s budget (job ${job} is still ${result.status ?? "unknown"}); check the dashboard for its outcome`,
      );
    }
    await sleep(Math.min(options.pollIntervalMs, Math.max(1, deadline - now())));
    const jobId = requireJobId(result);
    result = await request(
      options,
      `/v1/open/reviews/${encodeURIComponent(jobId)}`,
      { signal: AbortSignal.timeout(Math.min(POLL_REQUEST_TIMEOUT_MS, Math.max(1, deadline - now()))) },
    );
  }
  return result;
}

function requireJobId(result: OpenReviewResult): string {
  if (typeof result.job_id !== "string" || result.job_id.length === 0) {
    throw new MergeVetRequestError("malformed response: missing job_id");
  }
  return result.job_id;
}

async function readBodyCapped(response: Response, cap: number): Promise<string> {
  const declared = response.headers.get("content-length");
  if (declared !== null && Number(declared) > cap) {
    await response.body?.cancel();
    throw new MergeVetRequestError(`malformed response: body exceeds ${cap} bytes`, response.status);
  }
  const reader = response.body?.getReader();
  if (!reader) {
    return "";
  }
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      total += value.byteLength;
      if (total > cap) {
        await reader.cancel();
        throw new MergeVetRequestError(`malformed response: body exceeds ${cap} bytes`, response.status);
      }
      chunks.push(value);
    }
  } catch (error) {
    if (error instanceof MergeVetRequestError) {
      throw error;
    }
    const detail = error instanceof Error ? error.message : String(error);
    throw new MergeVetRequestError(`network error while reading the response body: ${detail}`);
  }
  return Buffer.concat(chunks).toString("utf8");
}

export interface SubmitBugReportOptions {
  baseUrl: string;
  title: string;
  description: string;
  category?: BugReportCategory;
  reviewId?: string;
  repo?: string;
  url?: string;
  contact?: string;
  fetchImpl: typeof fetch;
}

const BUG_REPORT_TIMEOUT_MS = 30_000;

/**
 * Submits a bug report to POST /v1/open/bug-reports without credentials.
 */
export async function submitBugReport(options: SubmitBugReportOptions): Promise<BugReportResult> {
  const body: Record<string, unknown> = {
    title: options.title,
    description: options.description,
  };
  if (options.category !== undefined) {
    body.category = options.category;
  }
  if (options.reviewId !== undefined && options.reviewId.trim().length > 0) {
    body.review_id = options.reviewId.trim();
  }
  if (options.repo !== undefined && options.repo.trim().length > 0) {
    body.repo = options.repo.trim();
  }
  if (options.url !== undefined && options.url.trim().length > 0) {
    body.url = options.url.trim();
  }
  if (options.contact !== undefined && options.contact.trim().length > 0) {
    body.contact = options.contact.trim();
  }
  return requestJson<BugReportResult>(options, "/v1/open/bug-reports", {
    method: "POST",
    body: JSON.stringify(body),
    headers: { "content-type": "application/json" },
    signal: AbortSignal.timeout(BUG_REPORT_TIMEOUT_MS),
  });
}

export interface SubmitOutcomeOptions {
  baseUrl: string;
  apiKey: string;
  outcome: FindingOutcome;
  findingFingerprint?: string;
  jobId?: string;
  findingIndex?: number;
  category?: string;
  language?: string;
  patternIds?: string[];
  repo?: string;
  fetchImpl: typeof fetch;
}

export async function submitOutcomeFeedback(options: SubmitOutcomeOptions): Promise<OutcomeRecordResult> {
  const body: Record<string, unknown> = {
    outcome: options.outcome,
    source: "cli",
  };
  if (options.findingFingerprint) {
    body.finding_fingerprint = options.findingFingerprint;
  }
  if (options.jobId) {
    body.job_id = options.jobId;
  }
  if (options.findingIndex !== undefined) {
    body.finding_index = options.findingIndex;
  }
  if (options.category) {
    body.category = options.category;
  }
  if (options.language) {
    body.language = options.language;
  }
  if (options.patternIds && options.patternIds.length > 0) {
    body.pattern_ids = options.patternIds;
  }
  if (options.repo) {
    body.repo = options.repo;
  }
  return requestJson<OutcomeRecordResult>(options, "/v1/outcomes", {
    method: "POST",
    body: JSON.stringify(body),
    headers: {
      "content-type": "application/json",
      authorization: `Bearer ${options.apiKey}`,
    },
    signal: AbortSignal.timeout(BUG_REPORT_TIMEOUT_MS),
  });
}

const PROVE_TIMEOUT_MS = 120_000;

export interface SubmitAuditOptions {
  baseUrl: string;
  apiKey: string;
  repository: string;
  ref?: string;
  ecosystem?: AuditEcosystem;
  files: AuditFileInput[];
  wait?: boolean;
  waitSeconds?: number;
  fetchImpl: typeof fetch;
  pollIntervalMs: number;
  overallTimeoutMs: number;
  now?: () => number;
}

export async function submitAudit(options: SubmitAuditOptions): Promise<AuditResult> {
  const now = options.now ?? (() => Date.now());
  const deadline = now() + options.overallTimeoutMs;
  const shouldWait = options.wait === true;
  const requestedWaitSeconds = options.waitSeconds ?? Math.max(1, Math.min(SERVER_WAIT_SECONDS, Math.floor(options.overallTimeoutMs / 1000)));
  const serverWaitSeconds = Math.max(1, Math.min(SERVER_WAIT_SECONDS, requestedWaitSeconds));

  const body: Record<string, unknown> = {
    repository: options.repository,
    files: options.files,
    wait: shouldWait,
  };
  if (options.ref) {
    body.ref = options.ref;
  }
  if (options.ecosystem) {
    body.ecosystem = options.ecosystem;
  }
  if (shouldWait || options.waitSeconds !== undefined) {
    body.wait_seconds = serverWaitSeconds;
  }

  const timeoutMs = shouldWait
    ? Math.min(serverWaitSeconds * 1000 + REQUEST_TIMEOUT_MARGIN_MS, options.overallTimeoutMs)
    : Math.min(POLL_REQUEST_TIMEOUT_MS, options.overallTimeoutMs);

  let result = await requestJson<AuditResult>(options, "/v1/audits", {
    method: "POST",
    body: JSON.stringify(body),
    headers: {
      "content-type": "application/json",
      authorization: `Bearer ${options.apiKey}`,
    },
    signal: AbortSignal.timeout(Math.max(1, timeoutMs)),
  });

  if (!shouldWait) {
    return result;
  }

  return pollAuditUntilTerminal({
    initial: result,
    baseUrl: options.baseUrl,
    apiKey: options.apiKey,
    fetchImpl: options.fetchImpl,
    pollIntervalMs: options.pollIntervalMs,
    overallTimeoutMs: options.overallTimeoutMs,
    deadline,
    now,
  });
}

export interface GetAuditOptions {
  baseUrl: string;
  apiKey: string;
  jobId: string;
  wait?: boolean;
  fetchImpl: typeof fetch;
  pollIntervalMs: number;
  overallTimeoutMs: number;
  now?: () => number;
}

export async function getAudit(options: GetAuditOptions): Promise<AuditResult> {
  const now = options.now ?? (() => Date.now());
  const deadline = now() + options.overallTimeoutMs;
  const initial = await requestJson<AuditResult>(
    options,
    `/v1/audits/${encodeURIComponent(options.jobId)}`,
    {
      headers: {
        authorization: `Bearer ${options.apiKey}`,
      },
      signal: AbortSignal.timeout(Math.min(POLL_REQUEST_TIMEOUT_MS, Math.max(1, options.overallTimeoutMs))),
    },
  );
  if (!options.wait) {
    return initial;
  }
  return pollAuditUntilTerminal({
    initial,
    baseUrl: options.baseUrl,
    apiKey: options.apiKey,
    fetchImpl: options.fetchImpl,
    pollIntervalMs: options.pollIntervalMs,
    overallTimeoutMs: options.overallTimeoutMs,
    deadline,
    now,
  });
}

async function pollAuditUntilTerminal(options: {
  initial: AuditResult;
  baseUrl: string;
  apiKey: string;
  fetchImpl: typeof fetch;
  pollIntervalMs: number;
  overallTimeoutMs: number;
  deadline: number;
  now: () => number;
}): Promise<AuditResult> {
  let result = options.initial;
  while (!isTerminalStatus(result.status)) {
    if (result.status !== "queued" && result.status !== "running") {
      throw new MergeVetRequestError(
        `malformed response: unknown audit status "${String(result.status)}" (job ${result.job_id ?? "unknown"})`,
      );
    }
    if (options.now() >= options.deadline) {
      throw new MergeVetRequestError(
        `audit did not reach a terminal status within the ${Math.round(options.overallTimeoutMs / 1000)}s budget (job ${result.job_id ?? "unknown"} is still ${result.status ?? "unknown"})`,
      );
    }
    await sleep(Math.min(options.pollIntervalMs, Math.max(1, options.deadline - options.now())));
    if (typeof result.job_id !== "string" || result.job_id.length === 0) {
      throw new MergeVetRequestError("malformed response: missing job_id");
    }
    result = await requestJson<AuditResult>(
      options,
      `/v1/audits/${encodeURIComponent(result.job_id)}`,
      {
        headers: {
          authorization: `Bearer ${options.apiKey}`,
        },
        signal: AbortSignal.timeout(Math.min(POLL_REQUEST_TIMEOUT_MS, Math.max(1, options.deadline - options.now()))),
      },
    );
  }
  return result;
}

export interface ProveFindingOptions {
  baseUrl: string;
  apiKey: string;
  jobId: string;
  findingId?: string;
  findingIndex?: number;
  language?: ProveLanguage;
  fetchImpl: typeof fetch;
}

export async function proveAuditFinding(options: ProveFindingOptions): Promise<ProveResult> {
  const body: Record<string, unknown> = {};
  if (options.findingId !== undefined) {
    body.finding_id = options.findingId;
  } else if (options.findingIndex !== undefined) {
    body.finding_index = options.findingIndex;
  }
  if (options.language !== undefined) {
    body.language = options.language;
  }
  return requestJson<ProveResult>(
    options,
    `/v1/audits/${encodeURIComponent(options.jobId)}/prove`,
    {
      method: "POST",
      body: JSON.stringify(body),
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${options.apiKey}`,
      },
      signal: AbortSignal.timeout(PROVE_TIMEOUT_MS),
    },
  );
}

export interface DedupeAdvisoryOptions {
  baseUrl: string;
  apiKey: string;
  ecosystem: AdvisoryEcosystem;
  packageName: string;
  version?: string;
  findingTitle: string;
  findingCategory?: string;
  cwe?: string;
  keywords?: string[];
  fetchImpl: typeof fetch;
}

export async function dedupeAdvisory(options: DedupeAdvisoryOptions): Promise<AdvisoryDedupeResult> {
  const body: Record<string, unknown> = {
    ecosystem: options.ecosystem,
    package: options.packageName,
    finding_title: options.findingTitle,
  };
  if (options.version) {
    body.version = options.version;
  }
  if (options.findingCategory) {
    body.finding_category = options.findingCategory;
  }
  if (options.cwe) {
    body.cwe = options.cwe;
  }
  if (options.keywords && options.keywords.length > 0) {
    body.keywords = options.keywords;
  }
  return requestJson<AdvisoryDedupeResult>(options, "/v1/audits/dedupe", {
    method: "POST",
    body: JSON.stringify(body),
    headers: {
      "content-type": "application/json",
      authorization: `Bearer ${options.apiKey}`,
    },
    signal: AbortSignal.timeout(BUG_REPORT_TIMEOUT_MS),
  });
}

async function request(
  options: Pick<SubmitAndPollOptions, "baseUrl" | "fetchImpl">,
  path: string,
  init: RequestInit,
): Promise<OpenReviewResult> {
  return requestJson<OpenReviewResult>(options, path, init);
}

async function requestJson<T>(
  options: Pick<SubmitAndPollOptions, "baseUrl" | "fetchImpl">,
  path: string,
  init: RequestInit,
): Promise<T> {
  const url = new URL(path.replace(/^\/+/, ""), `${options.baseUrl}/`);
  const headers = new Headers(init.headers);
  headers.set("accept", "application/json");
  let response: Response;
  try {
    response = await options.fetchImpl(url, { ...init, headers, redirect: "error" });
  } catch (error) {
    if (error instanceof Error && error.name === "TimeoutError") {
      throw new MergeVetRequestError(`request to ${options.baseUrl}${path} timed out`);
    }
    const cause = error instanceof Error ? error.message : String(error);
    const causeDetail =
      error instanceof Error && error.cause instanceof Error && error.cause.message
        ? ` (${error.cause.message})`
        : "";
    throw new MergeVetRequestError(
      `network error while calling ${options.baseUrl}${path}: ${cause}${causeDetail}`,
    );
  }
  const text = await readBodyCapped(response, MAX_RESPONSE_BYTES);
  let parsed: unknown;
  try {
    parsed = text ? JSON.parse(text.replace(/^\uFEFF/, "")) : undefined;
  } catch {
    if (!response.ok) {
      throw new MergeVetRequestError(
        `MergeVet API error ${response.status}: ${text.slice(0, 200) || "unparseable response"}`,
        response.status,
      );
    }
    throw new MergeVetRequestError(`malformed response from ${path}: body is not valid JSON`, response.status);
  }
  if (!response.ok) {
    throw apiError(response.status, parsed, text);
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new MergeVetRequestError(`malformed response from ${path}: expected a JSON object`, response.status);
  }
  return parsed as T;
}

function apiError(status: number, parsed: unknown, text: string): MergeVetRequestError {
  const errorBody =
    typeof parsed === "object" && parsed !== null
      ? (parsed as { error?: { code?: string; message?: string } }).error
      : undefined;
  if (errorBody) {
    const detail = errorBody.message ?? errorBody.code;
    const message = detail
      ? `MergeVet API error ${status}: ${detail}`
      : `MergeVet API error ${status}`;
    return new MergeVetRequestError(message, status, errorBody.code);
  }
  const detail = text ? `: ${text.slice(0, 200)}` : "";
  return new MergeVetRequestError(`MergeVet API error ${status}${detail}`, status);
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
