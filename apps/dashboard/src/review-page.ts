// Dedicated public /review report page: one free PR scan, no dashboard chrome.
//
// Flow: POST /v1/open/reviews (bugs found) -> POST
// /v1/open/reviews/{job}/audit (codebase audit derived from the admitted pull
// request contents) -> POST /v1/audits/{audit_job}/prove (sandbox PoC
// verdicts, never faked). Sections render progressively as each engine
// finishes.

import { getCachedAuthUser, subscribeAuthState } from './auth-client'
import { createBrandMark } from './brand-mark'
import { deviceFingerprintHeader } from './device-fingerprint'
import {
  AnonTrialUsedError,
  SAMPLE_PR_URL,
  SAMPLE_UNIFIED_DIFF,
  buildOpenReviewMarkdown,
  emptyFindingsMessage,
  formatSeverityLabel,
  getOpenReview,
  isPartialReview,
  isTerminalOpenStatus,
  mergePolledOpenReview,
  modelSummary,
  normalizeGitHubPullRequestUrl,
  normalizeOpenReviewMode,
  openReviewCoverageSummary,
  postOpenReview,
  truncationBannerLines,
  validateUnifiedDiffInput,
  type OpenReviewFinding,
  type OpenReviewMode,
  type OpenReviewResult,
} from './open-review'
import {
  AuditApiError,
  auditCleanState,
  auditPollDelayMs,
  describeDroppedFiles,
  isProvableFinding,
  isTerminalAuditStatus,
  parseAuditResult,
  parseProveResult,
  parseRetryAfterSeconds,
  type AuditFinding,
  type AuditResult,
  type ProveResult,
  type ProveVerdict,
} from './audit-page'

export const REVIEW_POLL_INTERVAL_MS = 2_500
export const REVIEW_MAX_POLL_ATTEMPTS = 200
export const REVIEW_MAX_PROOFS = 3
export const FREE_SCAN_USED_REDIRECT = '/signup?next=%2Freview&notice=free-scan-used'
export const FREE_SCAN_COPY = 'One free PR scan — no account needed'
export const REGISTER_NOTICE_TEXT =
  'That was your one free PR scan. Register free to keep scanning pull requests — 50 reviews/month, no credit card.'

const SEVERITY_RANK: Readonly<Record<string, number>> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 }

export type ReviewPagePhase = 'idle' | 'submitting' | 'reviewing' | 'auditing' | 'proving' | 'done' | 'error'
export type ProgressStepState = 'pending' | 'active' | 'done' | 'error' | 'skipped'

export type ReviewProofEntry =
  | Readonly<{ state: 'running' }>
  | Readonly<{ state: 'done'; proof: ProveResult; sandboxUnavailable: boolean }>
  | Readonly<{ state: 'error'; message: string }>

export type ReviewScanState = Readonly<{
  phase: ReviewPagePhase
  openResult: OpenReviewResult | null
  auditResult: AuditResult | null
  auditError: string | null
  provable: readonly AuditFinding[]
  proofs: Readonly<Record<string, ReviewProofEntry>>
}>

export type ReviewProgressStep = Readonly<{
  key: 'submit' | 'review' | 'audit' | 'proof'
  label: string
  state: ProgressStepState
  detail: string
}>

export type ProofVerdictDisplay = Readonly<{
  verdict: ProveVerdict
  label: string
  tone: 'proven' | 'unproven' | 'inconclusive' | 'unavailable'
  detail: string
}>

export class ReviewServiceError extends Error {
  readonly status: number
  readonly code: string
  readonly retryAfterSeconds: number | null

  constructor(message: string, status: number, code: string, retryAfterSeconds: number | null) {
    super(message)
    this.name = 'ReviewServiceError'
    this.status = status
    this.code = code
    this.retryAfterSeconds = retryAfterSeconds
  }
}

export function reviewPrFromSearch(search: string): string | null {
  const value = new URLSearchParams(search).get('pr')
  return value && value.trim() ? value.trim() : null
}

export function validatePrUrlInput(raw: string): { ok: true; url: string } | { ok: false; message: string } {
  try {
    return { ok: true, url: normalizeGitHubPullRequestUrl(raw) }
  } catch (error) {
    return {
      ok: false,
      message: error instanceof Error ? error.message : 'Paste a public GitHub pull request URL.',
    }
  }
}

export type ReviewInputKind = 'pr' | 'diff'

export const REVIEW_FOCUS_MODES: ReadonlyArray<{ value: OpenReviewMode; label: string }> = [
  { value: 'review', label: 'Code Review' },
  { value: 'security', label: 'Security' },
  { value: 'qa', label: 'QA' },
]

export function reviewModeFromSearch(search: string): OpenReviewMode {
  return normalizeOpenReviewMode(new URLSearchParams(search).get('mode') ?? undefined)
}

export function validateDiffInput(raw: string): { ok: true; diff: string } | { ok: false; message: string } {
  try {
    return { ok: true, diff: validateUnifiedDiffInput(raw) }
  } catch (error) {
    return {
      ok: false,
      message: error instanceof Error && error.message ? error.message : 'Paste a unified diff (for example, output from git diff).',
    }
  }
}

export function sortFindingsBySeverity(findings: readonly OpenReviewFinding[]): OpenReviewFinding[] {
  return findings
    .map((finding, index) => ({ finding, index }))
    .sort((a, b) => {
      const diff = (SEVERITY_RANK[a.finding.severity] ?? 9) - (SEVERITY_RANK[b.finding.severity] ?? 9)
      return diff === 0 ? a.index - b.index : diff
    })
    .map(({ finding }) => finding)
}

export function selectProvableFindings(audit: AuditResult, limit = REVIEW_MAX_PROOFS): AuditFinding[] {
  return audit.findings
    .filter((finding) => isProvableFinding(finding) && finding.file.trim().length > 0)
    .slice()
    .sort((a, b) => a.rank - b.rank || b.risk_score - a.risk_score || a.finding_id.localeCompare(b.finding_id))
    .slice(0, Math.max(0, limit))
}

export function unprovableAuditFindings(audit: AuditResult): AuditFinding[] {
  return audit.findings.filter((finding) => !isProvableFinding(finding) || !finding.file.trim())
}

export function poCNonProvableReason(finding: AuditFinding): string {
  if (!isProvableFinding(finding)) {
    return 'Architecture finding — checked deterministically from the bundle; there is no runtime code path to execute in the sandbox.'
  }
  return 'The finding has no file location to build a runnable proof from.'
}

export function describeReviewTarget(result: Pick<OpenReviewResult, 'repository' | 'pull_request'>): string {
  const repo = result.repository?.trim() || 'pull request'
  return typeof result.pull_request === 'number' && result.pull_request > 0 ? `${repo} · PR #${result.pull_request}` : repo
}

function describeReviewProgress(result: OpenReviewResult | null): string {
  if (!result) return 'Waiting for the pull request.'
  if (result.status === 'queued') return 'Queued — waiting for a review worker.'
  if (result.status === 'running') {
    const bits = ['Reviewing changed files…']
    if (result.coverage) bits.push(`${result.coverage.chunks_reviewed}/${result.coverage.chunks_total} chunks`)
    else if (result.files_reviewed > 0) bits.push(`${result.files_reviewed} files`)
    return bits.join(' · ')
  }
  if (result.status === 'completed') {
    const count = result.findings.length
    const base = `${count} ${count === 1 ? 'finding' : 'findings'} returned`
    return result.coverage ? `${base} · ${result.coverage.files_reviewed}/${result.coverage.files_total} files reviewed` : base
  }
  if (result.status === 'failed') return 'The review failed before findings were returned.'
  if (result.status === 'cancelled') return 'The review was cancelled.'
  return result.status
}

function describeAuditProgress(audit: AuditResult): string {
  const files = audit.surface.files_scanned
  const findings = audit.findings.length
  const base = `Audited ${files} ${files === 1 ? 'file' : 'files'} · ${findings} ${findings === 1 ? 'finding' : 'findings'}`
  return audit.truncation.partial || audit.truncation.truncated ? `${base} · partial` : base
}

export function buildProgressSteps(state: ReviewScanState): readonly ReviewProgressStep[] {
  const { phase, openResult, auditResult, auditError, provable, proofs } = state
  const openStatus = openResult?.status ?? null

  const submitState: ProgressStepState = openResult
    ? 'done'
    : phase === 'submitting'
      ? 'active'
      : phase === 'error'
        ? 'error'
        : 'pending'
  const submit: ReviewProgressStep = {
    key: 'submit',
    label: 'Pull request received',
    state: submitState,
    detail: openResult
      ? describeReviewTarget(openResult)
      : phase === 'error'
        ? 'No pull request was accepted.'
        : 'Waiting for a public pull request URL.',
  }

  let reviewState: ProgressStepState = 'pending'
  if (openStatus === 'completed') reviewState = 'done'
  else if (openStatus === 'failed' || openStatus === 'cancelled') reviewState = 'error'
  else if (openStatus === 'queued' || openStatus === 'running' || phase === 'submitting' || phase === 'reviewing') reviewState = 'active'
  const review: ReviewProgressStep = {
    key: 'review',
    label: 'Reviewing changed files',
    state: reviewState,
    detail: describeReviewProgress(openResult),
  }

  let auditState: ProgressStepState = 'pending'
  let auditDetail = 'Starts after the review returns its findings.'
  if (openStatus === 'completed') {
    if (auditError) {
      auditState = 'error'
      auditDetail = auditError
    } else if (!auditResult) {
      auditState = phase === 'auditing' ? 'active' : 'pending'
      auditDetail = phase === 'auditing' ? 'Building the audit bundle from the pull request contents…' : 'Queued.'
    } else if (auditResult.status === 'completed') {
      auditState = 'done'
      auditDetail = describeAuditProgress(auditResult)
    } else if (auditResult.status === 'failed' || auditResult.status === 'cancelled') {
      auditState = 'error'
      auditDetail = 'The codebase audit did not finish.'
    } else {
      auditState = 'active'
      auditDetail = `Audit ${auditResult.status}…`
    }
  } else if (openStatus === 'failed' || openStatus === 'cancelled') {
    auditState = 'skipped'
    auditDetail = 'Not run — the review failed before findings were returned.'
  }
  const audit: ReviewProgressStep = { key: 'audit', label: 'Codebase audit', state: auditState, detail: auditDetail }

  const proofDone = provable.filter((finding) => {
    const entry = proofs[finding.finding_id]
    return entry !== undefined && entry.state !== 'running'
  }).length
  let proofState: ProgressStepState = 'pending'
  let proofDetail = 'Runs after the codebase audit ranks its findings.'
  if (openStatus === 'failed' || openStatus === 'cancelled' || auditError) {
    proofState = 'skipped'
    proofDetail = 'Not run — no audit findings to prove.'
  } else if (auditResult && isTerminalAuditStatus(auditResult.status) && auditResult.status !== 'completed') {
    proofState = 'skipped'
    proofDetail = 'Not run — the codebase audit did not complete.'
  } else if (auditResult?.status === 'completed') {
    if (provable.length === 0) {
      proofState = 'skipped'
      proofDetail = 'No sandbox-provable findings in this pull request.'
    } else if (proofDone >= provable.length) {
      proofState = 'done'
      proofDetail = `${proofDone}/${provable.length} sandbox proofs finished.`
    } else {
      proofState = 'active'
      proofDetail = `Running sandbox PoC ${Math.min(proofDone + 1, provable.length)} of ${provable.length}…`
    }
  }
  const proof: ReviewProgressStep = { key: 'proof', label: 'PoC verification', state: proofState, detail: proofDetail }

  return [submit, review, audit, proof]
}

export function describeProofResult(proof: ProveResult, sandboxUnavailable: boolean): ProofVerdictDisplay {
  if (sandboxUnavailable) {
    return {
      verdict: 'unproven',
      label: 'PoC unavailable',
      tone: 'unavailable',
      detail:
        proof.verdict_reason?.trim() ||
        'The isolated PoC sandbox is unavailable, so no proof is claimed. The finding stays unproven.',
    }
  }
  if (proof.verdict === 'proven') {
    return {
      verdict: 'proven',
      label: 'Proven',
      tone: 'proven',
      detail: proof.verdict_reason?.trim() || 'The isolated sandbox reproduced this finding.',
    }
  }
  if (proof.verdict === 'unproven') {
    return {
      verdict: 'unproven',
      label: 'Unproven',
      tone: 'unproven',
      detail: proof.verdict_reason?.trim() || 'The sandbox did not reproduce this finding; it stays unproven.',
    }
  }
  return {
    verdict: 'inconclusive',
    label: 'Inconclusive',
    tone: 'inconclusive',
    detail: proof.verdict_reason?.trim() || 'The sandbox could not decide; no proof is claimed.',
  }
}

export function shouldShowRegisterNotice(openResult: OpenReviewResult | null, authenticated: boolean): boolean {
  return Boolean(openResult && openResult.status === 'completed' && !authenticated)
}

function withRetryHint(message: string, retryAfterSeconds: number | null): string {
  if (retryAfterSeconds && retryAfterSeconds > 0) {
    return `${message} Try again in about ${Math.ceil(retryAfterSeconds)} seconds.`
  }
  return message
}

export function reviewAuditErrorMessage(
  status: number,
  code: string,
  serverMessage: string,
  retryAfterSeconds: number | null,
): string {
  if (status === 503) {
    return 'The codebase audit is temporarily unavailable. The bugs found above are still valid; the audit and PoC proof did not run.'
  }
  if (code === 'audit_source_invalid') {
    return 'The codebase audit only runs on pull request scans with valid file contents.'
  }
  if (code === 'unauthorized' || status === 401) {
    return 'The codebase audit could not be authorized for this scan. The bugs found above are still valid.'
  }
  const base = serverMessage ? `${serverMessage} (HTTP ${status})` : `The codebase audit request failed (HTTP ${status}).`
  return withRetryHint(base, retryAfterSeconds)
}

export function reviewProveErrorMessage(
  status: number,
  code: string,
  serverMessage: string,
  retryAfterSeconds: number | null,
): string {
  if (status === 503) {
    return 'The isolated PoC sandbox is unavailable, so no proof is claimed. The finding stays unproven.'
  }
  if (code === 'finding_not_provable' || status === 422) {
    return serverMessage || 'The prover cannot run this finding in the sandbox.'
  }
  const base = serverMessage ? `${serverMessage} (HTTP ${status})` : `The proof request failed (HTTP ${status}).`
  return withRetryHint(base, retryAfterSeconds)
}

function serverErrorFields(payload: unknown): { code: string; message: string } {
  const record = payload && typeof payload === 'object' ? (payload as Record<string, unknown>) : null
  const error = record && record.error && typeof record.error === 'object' ? (record.error as Record<string, unknown>) : null
  return {
    code: typeof error?.code === 'string' ? error.code : '',
    message: typeof error?.message === 'string' ? error.message : '',
  }
}

async function readJsonSafe(response: Response): Promise<unknown> {
  try {
    return await response.json()
  } catch {
    return undefined
  }
}

async function fetchJson(
  fetchFn: typeof fetch,
  input: string,
  init: RequestInit,
): Promise<{ status: number; ok: boolean; payload: unknown; retryAfterSeconds: number | null }> {
  let response: Response
  try {
    response = await fetchFn(input, init)
  } catch (error) {
    if (init.signal?.aborted) throw error
    throw new ReviewServiceError('Could not reach the MergeVet service. Check your connection and try again.', 0, 'network_error', null)
  }
  return {
    status: response.status,
    ok: response.ok,
    payload: await readJsonSafe(response),
    retryAfterSeconds: parseRetryAfterSeconds(response.headers.get('Retry-After')),
  }
}

export async function requestReviewAudit(
  openJobId: string,
  signal: AbortSignal,
  fetchFn: typeof fetch = fetch,
): Promise<AuditResult> {
  const result = await fetchJson(fetchFn, `/v1/open/reviews/${encodeURIComponent(openJobId)}/audit`, {
    method: 'POST',
    credentials: 'same-origin',
    headers: { Accept: 'application/json', ...(await deviceFingerprintHeader()) },
    body: '{}',
    signal,
  })
  if (!result.ok) {
    const err = serverErrorFields(result.payload)
    throw new ReviewServiceError(
      reviewAuditErrorMessage(result.status, err.code, err.message, result.retryAfterSeconds),
      result.status,
      err.code || 'audit_request_failed',
      result.retryAfterSeconds,
    )
  }
  const parsed = parseAuditResult(result.payload)
  if (!parsed) {
    throw new ReviewServiceError('The codebase audit returned an unexpected response.', result.status, 'invalid_audit_response', null)
  }
  return parsed
}

export async function pollReviewAudit(
  auditJobId: string,
  signal: AbortSignal,
  fetchFn: typeof fetch = fetch,
): Promise<AuditResult> {
  const result = await fetchJson(fetchFn, `/v1/audits/${encodeURIComponent(auditJobId)}`, {
    credentials: 'same-origin',
    headers: { Accept: 'application/json' },
    signal,
  })
  if (!result.ok) {
    const err = serverErrorFields(result.payload)
    throw new ReviewServiceError(
      reviewAuditErrorMessage(result.status, err.code, err.message, result.retryAfterSeconds),
      result.status,
      err.code || 'audit_poll_failed',
      result.retryAfterSeconds,
    )
  }
  const parsed = parseAuditResult(result.payload)
  if (!parsed) {
    throw new ReviewServiceError('The codebase audit returned an unexpected response.', result.status, 'invalid_audit_response', null)
  }
  return parsed
}

export type ReviewProveOutcome = Readonly<{ proof: ProveResult; sandboxUnavailable: boolean }>

export async function proveReviewFinding(
  auditJobId: string,
  findingId: string,
  signal: AbortSignal,
  fetchFn: typeof fetch = fetch,
): Promise<ReviewProveOutcome> {
  const result = await fetchJson(fetchFn, `/v1/audits/${encodeURIComponent(auditJobId)}/prove`, {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ finding_id: findingId }),
    signal,
  })
  const parsed = parseProveResult(result.payload)
  // The prover fails closed: a 503 carries an "unproven" verdict and an error
  // body. Surface it as PoC unavailable, never as a proof.
  if (result.status === 503 && parsed) {
    return { proof: parsed, sandboxUnavailable: true }
  }
  if (!result.ok) {
    const err = serverErrorFields(result.payload)
    throw new ReviewServiceError(
      reviewProveErrorMessage(result.status, err.code, err.message, result.retryAfterSeconds),
      result.status,
      err.code || 'prove_failed',
      result.retryAfterSeconds,
    )
  }
  if (!parsed) {
    throw new ReviewServiceError('The prover returned an unexpected response.', result.status, 'invalid_prove_response', null)
  }
  return { proof: parsed, sandboxUnavailable: false }
}

function el<K extends keyof HTMLElementTagNameMap>(tag: K, text?: string, className?: string): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag)
  if (text !== undefined) node.textContent = text
  if (className) node.className = className
  return node
}

function isAbortError(error: unknown): boolean {
  return error instanceof Error && error.name === 'AbortError'
}

function errorMessage(error: unknown): string {
  if (error instanceof AuditApiError) return error.message
  if (error instanceof Error && error.message) return error.message
  return 'Something went wrong. Try again.'
}

function wait(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal.aborted) {
      const error = new Error('Aborted')
      error.name = 'AbortError'
      reject(error)
      return
    }
    const onAbort = (): void => {
      window.clearTimeout(timer)
      const error = new Error('Aborted')
      error.name = 'AbortError'
      reject(error)
    }
    const timer = window.setTimeout(() => {
      signal.removeEventListener('abort', onAbort)
      resolve()
    }, ms)
    signal.addEventListener('abort', onAbort, { once: true })
  })
}

const STEP_MARKERS: Readonly<Record<ProgressStepState, string>> = {
  pending: '○',
  active: '◐',
  done: '✓',
  error: '!',
  skipped: '–',
}

const STEP_STATE_LABELS: Readonly<Record<ProgressStepState, string>> = {
  pending: 'Pending',
  active: 'In progress',
  done: 'Done',
  error: 'Failed',
  skipped: 'Not run',
}

function excerptLines(text: string, maxLines = 8): string {
  const lines = text.replace(/\r\n/g, '\n').split('\n')
  const shown = lines.slice(0, maxLines).join('\n').trimEnd()
  return lines.length > maxLines ? `${shown}\n…` : shown
}

export type MountReviewPageOptions = Readonly<{
  search?: string
  onNavigate?: (path: string, options?: { replace?: boolean }) => void
  fetchFn?: typeof fetch
  pollIntervalMs?: number
}>

export function mountReviewPage(root: HTMLElement, options: MountReviewPageOptions = {}): () => void {
  const mountController = new AbortController()
  const mountSignal = mountController.signal
  const fetchFn = options.fetchFn ?? fetch
  const pollIntervalMs = options.pollIntervalMs ?? REVIEW_POLL_INTERVAL_MS

  let authenticated = Boolean(getCachedAuthUser())
  let scanController: AbortController | null = null
  let scanError: string | null = null
  let state: ReviewScanState = {
    phase: 'idle',
    openResult: null,
    auditResult: null,
    auditError: null,
    provable: [],
    proofs: {},
  }

  // ---- static page skeleton -------------------------------------------------
  root.replaceChildren()
  const page = el('div', undefined, 'vf-landing-root vf-review-root')

  const header = el('header', undefined, 'vf-landing-header vf-review-header')
  const headerBar = el('div', undefined, 'vf-landing-container vf-review-header-bar')
  const brand = el('a', undefined, 'vf-landing-brand vf-review-brand')
  brand.href = '/'
  const brandMark = createBrandMark(26)
  brandMark.classList.add('vf-review-brand-mark')
  brand.append(brandMark, el('span', 'MergeVet', 'vf-review-brand-word'))
  let headerAction = el('a', 'Start Free', 'vf-landing-nav-cta vf-review-start-free')
  headerBar.append(brand, headerAction)
  header.append(headerBar)

  const main = el('main', undefined, 'vf-review-main')
  main.id = 'main'
  const container = el('div', undefined, 'vf-landing-container vf-review-container')

  const hero = el('section', undefined, 'vf-review-hero')
  hero.setAttribute('aria-labelledby', 'vf-review-title')
  const eyebrow = el('p', FREE_SCAN_COPY, 'vf-review-eyebrow')
  const title = el('h1', 'Scan a pull request for real bugs.', 'vf-review-title')
  title.id = 'vf-review-title'
  const lead = el(
    'p',
    'Paste a public GitHub pull request URL or a unified diff. MergeVet reviews the change, ranks the bugs by severity, audits the code it touched, and tries to prove each finding in an isolated sandbox. One free scan per visitor — no account needed.',
    'vf-review-lead',
  )

  let activeInputKind: ReviewInputKind = 'pr'
  let activeMode: OpenReviewMode = reviewModeFromSearch(options.search ?? window.location.search)

  const controls = el('div', undefined, 'vf-review-controls')
  const inputSwitch = el('div', undefined, 'vf-review-switch')
  inputSwitch.setAttribute('role', 'group')
  inputSwitch.setAttribute('aria-label', 'Scan input')
  const modeSwitch = el('div', undefined, 'vf-review-switch')
  modeSwitch.setAttribute('role', 'group')
  modeSwitch.setAttribute('aria-label', 'Focus mode')
  controls.append(inputSwitch, modeSwitch)

  const form = el('form', undefined, 'vf-hero-plg-form vf-review-form')
  form.setAttribute('role', 'search')
  form.noValidate = true
  const inputLabel = el('label', 'Public GitHub pull request URL', 'vf-review-visually-hidden')
  inputLabel.htmlFor = 'vf-review-pr-url'
  const input = el('input', undefined, 'vf-hero-plg-input vf-review-input') as HTMLInputElement
  input.id = 'vf-review-pr-url'
  input.type = 'url'
  input.inputMode = 'url'
  input.autocomplete = 'off'
  input.spellcheck = false
  input.placeholder = 'https://github.com/owner/repo/pull/123'
  input.setAttribute('aria-describedby', 'vf-review-hint')
  const diffLabel = el('label', 'Unified diff', 'vf-review-visually-hidden')
  diffLabel.htmlFor = 'vf-review-diff'
  const diffInput = el('textarea', undefined, 'vf-review-diff-input') as HTMLTextAreaElement
  diffInput.id = 'vf-review-diff'
  diffInput.rows = 7
  diffInput.autocomplete = 'off'
  diffInput.spellcheck = false
  diffInput.placeholder = 'diff --git a/src/app.ts b/src/app.ts\n--- a/src/app.ts\n+++ b/src/app.ts\n@@ -12,6 +12,9 @@'
  diffInput.setAttribute('aria-describedby', 'vf-review-hint')
  diffInput.hidden = true
  diffLabel.hidden = true
  const submitButton = el('button', 'Scan PR', 'vf-hero-plg-submit vf-review-submit') as HTMLButtonElement
  submitButton.type = 'submit'
  form.append(inputLabel, input, diffLabel, diffInput, submitButton)

  const hint = el('p', undefined, 'vf-review-hint')
  hint.id = 'vf-review-hint'
  hint.setAttribute('role', 'alert')
  hint.hidden = true

  const heroMeta = el('p', undefined, 'vf-review-hero-meta')
  const sampleButton = el('button', 'Try a sample PR', 'vf-review-link-button') as HTMLButtonElement
  sampleButton.type = 'button'
  const metaDot = el('span', '·', 'vf-review-meta-dot')
  const signInLink = el('a', 'Sign in', 'vf-review-inline-link')
  signInLink.href = '/login?next=%2Freview'
  heroMeta.append(sampleButton, metaDot, signInLink)

  hero.append(eyebrow, title, lead, controls, form, hint, heroMeta)

  const liveRegion = el('p', undefined, 'vf-review-visually-hidden')
  liveRegion.setAttribute('aria-live', 'polite')

  const progressSection = el('section', undefined, 'vf-review-progress')
  progressSection.setAttribute('aria-labelledby', 'vf-review-progress-title')
  progressSection.hidden = true
  const progressTitle = el('h2', 'Scan progress', 'vf-review-section-title')
  progressTitle.id = 'vf-review-progress-title'
  const progressSummary = el('p', undefined, 'vf-review-progress-summary')
  const progressList = el('ol', undefined, 'vf-review-steps')
  progressSection.append(progressTitle, progressSummary, progressList)

  const reportSection = el('div', undefined, 'vf-review-report')
  reportSection.hidden = true

  const errorBox = el('div', undefined, 'vf-review-error')
  errorBox.setAttribute('role', 'alert')
  errorBox.hidden = true

  container.append(hero, liveRegion, errorBox, progressSection, reportSection)
  main.append(container)
  page.append(header, main)
  root.append(page)

  // ---- dynamic elements -----------------------------------------------------
  const bugsSection = el('section', undefined, 'vf-review-section')
  bugsSection.id = 'bugs'
  bugsSection.setAttribute('aria-labelledby', 'vf-review-bugs-title')
  const proofSection = el('section', undefined, 'vf-review-section')
  proofSection.id = 'proof'
  proofSection.setAttribute('aria-labelledby', 'vf-review-proof-title')
  const auditSection = el('section', undefined, 'vf-review-section')
  auditSection.id = 'audit'
  auditSection.setAttribute('aria-labelledby', 'vf-review-audit-title')
  const registerSlot = el('div', undefined, 'vf-review-register-slot')
  reportSection.append(bugsSection, proofSection, auditSection, registerSlot)

  function announce(message: string): void {
    liveRegion.textContent = ''
    window.setTimeout(() => {
      liveRegion.textContent = message
    }, 50)
  }

  function renderHeaderAction(): void {
    const next = authenticated
      ? Object.assign(el('a', 'Dashboard', 'vf-landing-nav-cta vf-review-start-free'), { href: '/dashboard' })
      : Object.assign(el('a', 'Start Free', 'vf-landing-nav-cta vf-review-start-free'), { href: '/signup?next=%2Freview' })
    headerAction.replaceWith(next)
    headerAction = next
    heroMeta.hidden = authenticated
  }

  function makeSwitchButton(label: string, group: 'input' | 'mode', value: string): HTMLButtonElement {
    const button = el('button', label, 'vf-review-switch-button') as HTMLButtonElement
    button.type = 'button'
    button.dataset.inputGroup = group
    button.dataset.inputValue = value
    button.setAttribute('aria-pressed', 'false')
    button.addEventListener('click', () => {
      if (group === 'input') setInputKind(value as ReviewInputKind)
      else setFocusMode(value as OpenReviewMode)
    })
    return button
  }

  const inputSwitchButtons: Record<ReviewInputKind, HTMLButtonElement> = {
    pr: makeSwitchButton('Pull request URL', 'input', 'pr'),
    diff: makeSwitchButton('Unified diff', 'input', 'diff'),
  }
  inputSwitch.append(inputSwitchButtons.pr, inputSwitchButtons.diff)

  const modeSwitchButtons = {} as Record<OpenReviewMode, HTMLButtonElement>
  for (const { value, label } of REVIEW_FOCUS_MODES) {
    modeSwitchButtons[value] = makeSwitchButton(label, 'mode', value)
    modeSwitch.append(modeSwitchButtons[value])
  }

  function syncControls(): void {
    for (const kind of Object.keys(inputSwitchButtons) as ReviewInputKind[]) {
      inputSwitchButtons[kind].setAttribute('aria-pressed', kind === activeInputKind ? 'true' : 'false')
    }
    for (const mode of Object.keys(modeSwitchButtons) as OpenReviewMode[]) {
      modeSwitchButtons[mode].setAttribute('aria-pressed', mode === activeMode ? 'true' : 'false')
    }
    const diff = activeInputKind === 'diff'
    input.hidden = diff
    inputLabel.hidden = diff
    diffInput.hidden = !diff
    diffLabel.hidden = !diff
    submitButton.textContent = diff ? 'Scan diff' : 'Scan PR'
    sampleButton.textContent = diff ? 'Try a sample diff' : 'Try a sample PR'
  }

  function setInputKind(kind: ReviewInputKind): void {
    if (scanController || activeInputKind === kind) return
    activeInputKind = kind
    showHint('')
    syncControls()
    if (kind === 'diff') diffInput.focus()
    else input.focus()
  }

  function setFocusMode(mode: OpenReviewMode): void {
    if (scanController || activeMode === mode) return
    activeMode = mode
    syncControls()
  }

  function setFormBusy(busy: boolean): void {
    input.disabled = busy
    diffInput.disabled = busy
    submitButton.disabled = busy
    submitButton.setAttribute('aria-busy', busy ? 'true' : 'false')
    submitButton.textContent = busy ? 'Scanning…' : activeInputKind === 'diff' ? 'Scan diff' : 'Scan PR'
    sampleButton.disabled = busy
    for (const button of [...Object.values(inputSwitchButtons), ...Object.values(modeSwitchButtons)]) {
      button.disabled = busy
    }
    form.classList.toggle('is-busy', busy)
  }

  function currentInputValue(): string {
    return activeInputKind === 'diff' ? diffInput.value : input.value
  }

  function showHint(message: string): void {
    hint.textContent = message
    hint.hidden = !message
  }

  function clearPrParamFromLocation(): void {
    if (typeof window === 'undefined' || !window.history?.replaceState) return
    if (window.location.pathname !== '/review' && window.location.pathname !== '/review/') return
    if (!new URLSearchParams(window.location.search).has('pr')) return
    window.history.replaceState(window.history.state, '', '/review')
  }

  function redirectToRegister(): void {
    window.location.assign(FREE_SCAN_USED_REDIRECT)
  }

  // ---- progress rendering ---------------------------------------------------
  function renderProgress(): void {
    const active = state.phase !== 'idle' || state.openResult !== null
    progressSection.hidden = !active
    if (!active) return
    const steps = buildProgressSteps(state)
    const finished = steps.filter((step) => step.state === 'done').length
    progressSummary.textContent =
      state.phase === 'done'
        ? 'Scan finished.'
        : state.phase === 'error'
          ? 'Scan stopped.'
          : `${finished}/${steps.length} stages complete`
    progressList.replaceChildren(
      ...steps.map((step) => {
        const item = el('li', undefined, `vf-review-step is-${step.state}`)
        item.dataset.step = step.key
        const marker = el('span', STEP_MARKERS[step.state], 'vf-review-step-marker')
        marker.setAttribute('aria-hidden', 'true')
        const body = el('div', undefined, 'vf-review-step-body')
        const labelRow = el('div', undefined, 'vf-review-step-label-row')
        labelRow.append(
          el('span', step.label, 'vf-review-step-label'),
          el('span', STEP_STATE_LABELS[step.state], 'vf-review-step-state'),
        )
        body.append(labelRow, el('span', step.detail, 'vf-review-step-detail'))
        item.append(marker, body)
        return item
      }),
    )
  }

  // ---- bugs section ---------------------------------------------------------
  function renderBugsSection(): void {
    bugsSection.replaceChildren()
    const head = el('div', undefined, 'vf-review-section-head')
    const eyebrowEl = el('p', '01 · Bugs found', 'vf-review-section-eyebrow')
    const heading = el('h2', undefined, 'vf-review-section-title')
    heading.id = 'vf-review-bugs-title'
    head.append(eyebrowEl, heading)
    bugsSection.append(head)

    const result = state.openResult
    if (!result) {
      heading.textContent = 'Bugs found'
      bugsSection.append(el('p', 'Waiting for the pull request review.', 'vf-review-muted'))
      return
    }

    if (result.status === 'failed' || result.status === 'cancelled') {
      heading.textContent = result.status === 'failed' ? 'Review failed' : 'Review cancelled'
      bugsSection.append(
        el(
          'p',
          result.status === 'failed'
            ? 'The review failed before findings were returned. No findings are reported for this pull request.'
            : 'The review was cancelled before findings were returned.',
          'vf-review-error-text',
        ),
      )
      return
    }

    if (result.status !== 'completed') {
      heading.textContent = `Bugs found — review ${result.status}`
      bugsSection.append(el('p', describeReviewProgress(result), 'vf-review-muted'))
      return
    }

    const sorted = sortFindingsBySeverity(result.findings)
    heading.textContent = `Bugs found (${sorted.length})`

    const meta = el('p', undefined, 'vf-review-meta')
    const modeLabel = result.mode?.trim() ? `${result.mode} review` : 'review'
    meta.textContent = `${describeReviewTarget(result)} · ${modeLabel} · ${result.files_reviewed} ${result.files_reviewed === 1 ? 'file' : 'files'} · model: ${modelSummary(result.model_status, undefined)}`
    bugsSection.append(meta)

    if (isPartialReview(result)) {
      const banner = el('div', undefined, 'vf-review-partial-banner')
      banner.setAttribute('role', 'status')
      for (const line of truncationBannerLines(result)) {
        banner.append(el('p', line))
      }
      bugsSection.append(banner)
    }
    if (result.coverage) {
      bugsSection.append(el('p', openReviewCoverageSummary(result.coverage), 'vf-review-coverage'))
    }
    if (result.warnings?.length) {
      const warningList = el('ul', undefined, 'vf-review-warnings')
      for (const warning of result.warnings) warningList.append(el('li', warning))
      bugsSection.append(warningList)
    }

    if (sorted.length === 0) {
      bugsSection.append(el('p', emptyFindingsMessage(result.model_status, isPartialReview(result)), 'vf-review-empty'))
    } else {
      const list = el('ol', undefined, 'vf-review-finding-list')
      sorted.forEach((finding, index) => list.append(renderBugFinding(finding, index)))
      bugsSection.append(list)
    }

    // Pre-existing findings sit on lines this PR did not change. They are
    // labelled audit and kept out of the PR finding count above.
    const auditFindings = sortFindingsBySeverity(result.audit_findings ?? [])
    if (auditFindings.length) {
      const auditHead = el('h3', `Pre-existing (audit) — not introduced by this pull request (${auditFindings.length})`, 'vf-review-audit-findings-title')
      bugsSection.append(auditHead)
      bugsSection.append(
        el('p', 'These issues are on lines the pull request did not change, so they are not counted as PR review findings.', 'vf-review-muted'),
      )
      const auditList = el('ol', undefined, 'vf-review-finding-list vf-review-finding-list-audit')
      auditFindings.forEach((finding, index) => auditList.append(renderBugFinding(finding, index)))
      bugsSection.append(auditList)
    }

    if (sorted.length || auditFindings.length) {
      const actions = el('div', undefined, 'vf-review-actions')
      const exportButton = el('button', 'Export Markdown', 'vf-review-secondary-button') as HTMLButtonElement
      exportButton.type = 'button'
      exportButton.addEventListener('click', () => {
        const markdown = buildOpenReviewMarkdown(result)
        if (navigator.clipboard?.writeText) {
          void navigator.clipboard.writeText(markdown).then(
            () => announce('Markdown copied to clipboard.'),
            () => announce('Could not copy Markdown.'),
          )
        }
      })
      actions.append(exportButton)
      bugsSection.append(actions)
    }
  }

  function renderBugFinding(finding: OpenReviewFinding, index: number): HTMLLIElement {
    const item = el('li', undefined, 'vf-review-finding')
    item.dataset.severity = finding.severity
    const top = el('div', undefined, 'vf-review-finding-top')
    top.append(el('span', `${index + 1}`, 'vf-review-finding-index'))
    const severity = el('span', formatSeverityLabel(finding.severity), 'vf-review-badge vf-review-badge-severity')
    severity.dataset.severity = finding.severity
    top.append(severity)
    if (finding.citation_verified) {
      top.append(el('span', 'citation verified', 'vf-review-badge vf-review-badge-verified'))
    }
    top.append(el('h3', finding.title, 'vf-review-finding-title'))
    item.append(top)
    if (finding.file) {
      const loc = el('code', finding.line ? `${finding.file}:${finding.line}` : finding.file, 'vf-review-location')
      item.append(loc)
    }
    if (finding.evidence?.trim()) {
      const evidence = el('pre', finding.evidence.trim(), 'vf-review-evidence')
      evidence.tabIndex = 0
      item.append(evidence)
    }
    return item
  }

  // ---- proof section --------------------------------------------------------
  function renderProofSection(): void {
    proofSection.replaceChildren()
    const head = el('div', undefined, 'vf-review-section-head')
    const eyebrowEl = el('p', '02 · PoC proof', 'vf-review-section-eyebrow')
    const heading = el('h2', 'Proof of concept', 'vf-review-section-title')
    heading.id = 'vf-review-proof-title'
    head.append(eyebrowEl, heading)
    proofSection.append(
      head,
      el(
        'p',
        'Findings are not proof. MergeVet marks a finding proven only when the isolated sandbox reproduces it. Unproven or inconclusive means no proof is claimed.',
        'vf-review-section-lead',
      ),
    )

    const result = state.openResult
    if (!result) {
      proofSection.append(el('p', 'Waiting for the review.', 'vf-review-muted'))
      return
    }
    if (result.status === 'failed' || result.status === 'cancelled') {
      proofSection.append(el('p', 'Not run — the review failed before findings were returned.', 'vf-review-muted'))
      return
    }
    if (result.status !== 'completed') {
      proofSection.append(el('p', 'Queued after the review returns its findings.', 'vf-review-muted'))
      return
    }
    if (state.auditError) {
      proofSection.append(el('p', `Not run — ${state.auditError}`, 'vf-review-muted'))
      return
    }
    const audit = state.auditResult
    if (!audit) {
      proofSection.append(el('p', 'Queued after the codebase audit finishes.', 'vf-review-muted'))
      return
    }
    if (audit.status !== 'completed') {
      if (isTerminalAuditStatus(audit.status)) {
        proofSection.append(el('p', 'Not run — the codebase audit did not complete.', 'vf-review-muted'))
        return
      }
      const loading = el('p', `Codebase audit ${audit.status}… PoC proofs run once the audit ranks its findings.`, 'vf-review-loading')
      proofSection.append(loading)
      return
    }

    const provable = state.provable
    if (provable.length === 0) {
      proofSection.append(
        el(
          'p',
          'No sandbox-provable findings in this pull request. Architecture and structure findings are checked deterministically and are not executed in the sandbox.',
          'vf-review-empty',
        ),
      )
    } else {
      const list = el('ol', undefined, 'vf-review-proof-list')
      for (const finding of provable) list.append(renderProofCard(finding))
      proofSection.append(list)
    }

    const unprovable = unprovableAuditFindings(audit)
    if (unprovable.length > 0) {
      const details = el('details', undefined, 'vf-review-not-provable')
      const summary = el(
        'summary',
        `${unprovable.length} ${unprovable.length === 1 ? 'finding is' : 'findings are'} not sandbox-provable — why`,
      )
      const list = el('ul', undefined, 'vf-review-not-provable-list')
      for (const finding of unprovable) {
        const item = el('li')
        item.append(el('strong', finding.title), el('span', ` — ${poCNonProvableReason(finding)}`, 'vf-review-muted'))
        list.append(item)
      }
      details.append(summary, list)
      proofSection.append(details)
    }
  }

  function renderProofCard(finding: AuditFinding): HTMLLIElement {
    const card = el('li', undefined, 'vf-review-proof-card')
    card.dataset.findingId = finding.finding_id
    const top = el('div', undefined, 'vf-review-proof-top')
    top.append(el('span', `#${finding.rank}`, 'vf-review-finding-index'))
    const severity = el('span', finding.severity, 'vf-review-badge vf-review-badge-severity')
    severity.dataset.severity = finding.severity
    top.append(severity, el('h3', finding.title, 'vf-review-finding-title'))
    card.append(top)
    if (finding.file) {
      card.append(el('code', finding.line ? `${finding.file}:${finding.line}` : finding.file, 'vf-review-location'))
    }
    card.append(el('p', `Risk ${finding.risk_score} · ${finding.category} · ${finding.source}`, 'vf-review-meta'))

    const entry = state.proofs[finding.finding_id]
    const proofBox = el('div', undefined, 'vf-review-proof-result')
    if (!entry) {
      proofBox.classList.add('is-pending')
      proofBox.append(el('p', 'Queued for sandbox verification.', 'vf-review-muted'))
    } else if (entry.state === 'running') {
      proofBox.classList.add('is-running')
      proofBox.append(el('p', 'Running the proof of concept in an isolated sandbox…', 'vf-review-loading'))
    } else if (entry.state === 'error') {
      proofBox.classList.add('is-error')
      proofBox.append(el('p', `Proof could not run: ${entry.message}`, 'vf-review-error-text'))
    } else {
      const display = describeProofResult(entry.proof, entry.sandboxUnavailable)
      proofBox.classList.add(`is-${display.tone}`)
      const verdictRow = el('div', undefined, 'vf-review-verdict-row')
      verdictRow.append(el('span', display.label, `vf-review-verdict vf-review-verdict-${display.tone}`))
      if (entry.proof.duration_ms > 0) verdictRow.append(el('span', `${entry.proof.duration_ms} ms`, 'vf-review-meta'))
      if (entry.proof.execution_mode) verdictRow.append(el('span', entry.proof.execution_mode, 'vf-review-meta'))
      proofBox.append(verdictRow, el('p', display.detail, 'vf-review-verdict-reason'))
      if (display.tone === 'proven') {
        const output = [entry.proof.stdout, entry.proof.stderr].map((part) => part.trim()).filter(Boolean).join('\n')
        if (output) {
          const pre = el('pre', excerptLines(output), 'vf-review-evidence')
          pre.tabIndex = 0
          proofBox.append(pre)
        }
        if (entry.proof.evidence_hash) {
          proofBox.append(el('p', `Evidence hash: ${entry.proof.evidence_hash.slice(0, 16)}…`, 'vf-review-meta'))
        }
      }
    }
    card.append(proofBox)
    return card
  }

  // ---- audit section --------------------------------------------------------
  function renderAuditSection(): void {
    auditSection.replaceChildren()
    const head = el('div', undefined, 'vf-review-section-head')
    const eyebrowEl = el('p', '03 · Codebase audit', 'vf-review-section-eyebrow')
    const heading = el('h2', 'Codebase audit', 'vf-review-section-title')
    heading.id = 'vf-review-audit-title'
    head.append(eyebrowEl, heading)
    auditSection.append(
      head,
      el(
        'p',
        'Security, architecture and supply-chain checks run on the pull request code this scan admitted — not the whole repository.',
        'vf-review-section-lead',
      ),
    )

    const result = state.openResult
    if (!result) {
      auditSection.append(el('p', 'Waiting for the review.', 'vf-review-muted'))
      return
    }
    if (result.status === 'failed' || result.status === 'cancelled') {
      auditSection.append(el('p', 'Not run — the review failed before findings were returned.', 'vf-review-muted'))
      return
    }
    if (result.status !== 'completed') {
      auditSection.append(el('p', 'Queued after the review returns its findings.', 'vf-review-muted'))
      return
    }
    if (state.auditError) {
      auditSection.append(el('p', state.auditError, 'vf-review-error-text'))
      return
    }
    const audit = state.auditResult
    if (!audit) {
      auditSection.append(el('p', 'Starting the codebase audit…', 'vf-review-loading'))
      return
    }
    if (audit.status !== 'completed') {
      if (isTerminalAuditStatus(audit.status)) {
        auditSection.append(el('p', 'The codebase audit did not finish. No audit verdict is claimed.', 'vf-review-error-text'))
        return
      }
      auditSection.append(el('p', `Codebase audit ${audit.status}…`, 'vf-review-loading'))
      return
    }

    const stats = el('dl', undefined, 'vf-review-stats')
    const addStat = (label: string, value: string): void => {
      const group = el('div', undefined, 'vf-review-stat')
      group.append(el('dt', label), el('dd', value))
      stats.append(group)
    }
    addStat('Files scanned', String(audit.surface.files_scanned))
    addStat('Entry points', String(audit.surface.total_entry_points))
    addStat('Unguarded entry points', String(audit.surface.unguarded_entry_points))
    addStat('Audit findings', String(audit.findings.length))
    auditSection.append(stats)

    const ecosystems = audit.surface.ecosystems_detected.length
      ? audit.surface.ecosystems_detected.join(', ')
      : 'none detected'
    auditSection.append(el('p', `Ecosystems: ${ecosystems}`, 'vf-review-meta'))

    const partial = audit.truncation.partial || audit.truncation.truncated || audit.truncation.files_dropped > 0
    if (partial) {
      const banner = el('div', undefined, 'vf-review-partial-banner')
      banner.setAttribute('role', 'status')
      banner.append(el('p', 'Partial audit — the audit bundle was trimmed.'))
      if (audit.truncation.summary) banner.append(el('p', audit.truncation.summary))
      banner.append(
        el(
          'p',
          `${audit.truncation.files_reviewed}/${audit.truncation.files_received} files reviewed · ${describeDroppedFiles(audit.truncation)}. Findings cover only the reviewed files; a clean result there is not a clean verdict for the whole pull request.`,
        ),
      )
      auditSection.append(banner)
    }

    if (audit.warnings.length) {
      const warningList = el('ul', undefined, 'vf-review-warnings')
      for (const warning of audit.warnings) warningList.append(el('li', warning))
      auditSection.append(warningList)
    }

    const cleanState = auditCleanState(audit)
    if (cleanState === 'clean') {
      auditSection.append(el('p', 'No audit findings. This audit was complete and returned zero findings.', 'vf-review-empty'))
      return
    }
    if (cleanState === 'partial-clean') {
      auditSection.append(
        el(
          'p',
          'No audit findings in the reviewed files, but the audit was partial — this is not a clean verdict for the whole pull request.',
          'vf-review-empty',
        ),
      )
      return
    }

    const list = el('ol', undefined, 'vf-review-finding-list')
    const ranked = audit.findings.slice().sort((a, b) => a.rank - b.rank || b.risk_score - a.risk_score)
    for (const finding of ranked) list.append(renderAuditFinding(finding))
    auditSection.append(list)
  }

  function renderAuditFinding(finding: AuditFinding): HTMLLIElement {
    const item = el('li', undefined, 'vf-review-finding')
    item.dataset.severity = finding.severity
    item.dataset.category = finding.category
    const top = el('div', undefined, 'vf-review-finding-top')
    top.append(el('span', `#${finding.rank}`, 'vf-review-finding-index'))
    const severity = el('span', finding.severity, 'vf-review-badge vf-review-badge-severity')
    severity.dataset.severity = finding.severity
    top.append(severity, el('span', `risk ${finding.risk_score}`, 'vf-review-badge'))
    top.append(el('span', isProvableFinding(finding) ? 'sandbox-provable' : 'deterministic · not sandbox-provable', 'vf-review-badge'))
    top.append(el('h3', finding.title, 'vf-review-finding-title'))
    item.append(top)
    if (finding.file) {
      item.append(el('code', finding.line ? `${finding.file}:${finding.line}` : finding.file, 'vf-review-location'))
    }
    const sub = el('p', undefined, 'vf-review-meta')
    sub.textContent = `${finding.category} · ${finding.exposure} exposure · ${finding.source}`
    item.append(sub)
    if (finding.evidence?.trim()) {
      const evidence = el('pre', finding.evidence.trim(), 'vf-review-evidence')
      evidence.tabIndex = 0
      item.append(evidence)
    }
    return item
  }

  // ---- register notice ------------------------------------------------------
  function renderRegisterNotice(): void {
    registerSlot.replaceChildren()
    if (!shouldShowRegisterNotice(state.openResult, authenticated)) return
    const notice = el('aside', undefined, 'vf-review-register-notice')
    notice.setAttribute('aria-label', 'Register for more scans')
    const text = el('p', REGISTER_NOTICE_TEXT, 'vf-review-register-text')
    const link = el('a', 'Register free →', 'vf-landing-btn vf-landing-btn-pill vf-landing-btn-primary vf-review-register-link')
    link.href = '/signup?next=%2Freview'
    notice.append(text, link)
    registerSlot.append(notice)
  }

  function renderErrorBox(): void {
    errorBox.replaceChildren()
    const visible = state.phase === 'error' && Boolean(scanError)
    errorBox.hidden = !visible
    if (!visible || !scanError) return
    errorBox.append(el('h2', 'The scan could not start', 'vf-review-error-title'))
    errorBox.append(el('p', scanError, 'vf-review-error-text'))
    const actions = el('div', undefined, 'vf-review-actions')
    const retry = el('button', 'Try again', 'vf-review-secondary-button') as HTMLButtonElement
    retry.type = 'button'
    retry.addEventListener('click', () => {
      const accepted = state.openResult
      if (accepted) {
        void startScan(currentInputValue(), accepted)
        return
      }
      const value = currentInputValue().trim()
      if (value) void startScan(value)
      else (activeInputKind === 'diff' ? diffInput : input).focus()
    })
    const register = el('a', 'Start Free', 'vf-landing-btn vf-landing-btn-pill vf-landing-btn-primary vf-review-register-link')
    register.href = '/signup?next=%2Freview'
    actions.append(retry, register)
    errorBox.append(actions)
  }

  function renderReport(): void {
    const visible = state.openResult !== null || state.phase === 'submitting' || state.phase === 'reviewing' || state.phase === 'auditing' || state.phase === 'proving'
    reportSection.hidden = !visible
    if (!visible) {
      registerSlot.replaceChildren()
      return
    }
    renderBugsSection()
    renderProofSection()
    renderAuditSection()
    renderRegisterNotice()
  }

  function render(): void {
    renderProgress()
    renderReport()
    renderErrorBox()
  }

  // ---- scanning pipeline ----------------------------------------------------
  async function pollOpenReviewUntilTerminal(initial: OpenReviewResult, runSignal: AbortSignal): Promise<OpenReviewResult> {
    let current = initial
    let attempts = 0
    while (!isTerminalOpenStatus(current.status)) {
      if (attempts >= REVIEW_MAX_POLL_ATTEMPTS) {
        throw new ReviewServiceError(
          'The review did not finish in time. Register free to keep tracking it from your dashboard.',
          408,
          'review_timeout',
          null,
        )
      }
      await wait(pollIntervalMs, runSignal)
      attempts += 1
      const polled = await getOpenReview(current.job_id, runSignal)
      current = mergePolledOpenReview(initial, polled)
      state = { ...state, openResult: current }
      render()
    }
    return current
  }

  async function pollAuditUntilTerminal(initial: AuditResult, runSignal: AbortSignal): Promise<AuditResult> {
    let current = initial
    let attempts = 0
    while (!isTerminalAuditStatus(current.status)) {
      if (attempts >= REVIEW_MAX_POLL_ATTEMPTS) {
        throw new ReviewServiceError(
          'The codebase audit did not finish in time. The bugs found above are still valid.',
          408,
          'audit_timeout',
          null,
        )
      }
      await wait(pollIntervalMs, runSignal)
      attempts += 1
      try {
        current = await pollReviewAudit(current.job_id, runSignal, fetchFn)
      } catch (error) {
        if (error instanceof ReviewServiceError && error.status === 429 && error.retryAfterSeconds) {
          await wait(auditPollDelayMs(pollIntervalMs, error.retryAfterSeconds) - pollIntervalMs, runSignal)
          continue
        }
        throw error
      }
      state = { ...state, auditResult: current }
      render()
    }
    return current
  }

  async function runAuditAndProof(reviewed: OpenReviewResult, runSignal: AbortSignal): Promise<void> {
    state = { ...state, phase: 'auditing', auditError: null, auditResult: null, provable: [], proofs: {} }
    render()
    announce('Review finished. Starting the codebase audit.')
    let audit: AuditResult
    try {
      const queued = await requestReviewAudit(reviewed.job_id, runSignal, fetchFn)
      state = { ...state, auditResult: queued, provable: selectProvableFindings(queued) }
      render()
      audit = await pollAuditUntilTerminal(queued, runSignal)
    } catch (error) {
      if (isAbortError(error) || runSignal.aborted) throw error
      state = { ...state, auditError: errorMessage(error), phase: 'done' }
      render()
      return
    }
    if (audit.status !== 'completed') {
      state = { ...state, phase: 'done' }
      render()
      return
    }
    const provable = selectProvableFindings(audit)
    state = { ...state, phase: provable.length > 0 ? 'proving' : 'done', provable }
    render()
    for (const finding of provable) {
      if (runSignal.aborted) return
      state = { ...state, proofs: { ...state.proofs, [finding.finding_id]: { state: 'running' } } }
      render()
      try {
        const outcome = await proveReviewFinding(audit.job_id, finding.finding_id, runSignal, fetchFn)
        state = {
          ...state,
          proofs: {
            ...state.proofs,
            [finding.finding_id]: { state: 'done', proof: outcome.proof, sandboxUnavailable: outcome.sandboxUnavailable },
          },
        }
      } catch (error) {
        if (isAbortError(error) || runSignal.aborted) throw error
        state = {
          ...state,
          proofs: { ...state.proofs, [finding.finding_id]: { state: 'error', message: errorMessage(error) } },
        }
      }
      render()
    }
    state = { ...state, phase: 'done' }
    render()
    announce('Scan finished.')
  }

  async function startScan(rawValue: string, resumeFrom: OpenReviewResult | null = null): Promise<void> {
    if (scanController) return
    let prUrl = ''
    let diff = ''
    if (!resumeFrom) {
      if (activeInputKind === 'diff') {
        const validated = validateDiffInput(rawValue)
        if (!validated.ok) {
          showHint(validated.message)
          diffInput.focus()
          return
        }
        diff = validated.diff
      } else {
        const validated = validatePrUrlInput(rawValue)
        if (!validated.ok) {
          showHint(validated.message)
          input.focus()
          return
        }
        prUrl = validated.url
      }
    }
    const kind = activeInputKind
    const mode = activeMode
    const controller = new AbortController()
    scanController = controller
    const runSignal = controller.signal
    const onMountAbort = (): void => controller.abort()
    mountSignal.addEventListener('abort', onMountAbort, { once: true })

    scanError = null
    showHint('')
    state = resumeFrom
      ? { phase: 'reviewing', openResult: resumeFrom, auditResult: null, auditError: null, provable: [], proofs: {} }
      : { phase: 'submitting', openResult: null, auditResult: null, auditError: null, provable: [], proofs: {} }
    setFormBusy(true)
    render()
    announce(
      resumeFrom
        ? 'Resuming your scan.'
        : kind === 'diff'
          ? 'Submitting your unified diff for one free scan.'
          : 'Submitting your pull request for one free PR scan.',
    )

    try {
      let accepted = resumeFrom
      if (!accepted) {
        const submitted = await postOpenReview(
          kind === 'diff'
            ? { diff, mode, wait: false }
            : { pull_request_url: prUrl, mode, wait: false },
          runSignal,
        )
        clearPrParamFromLocation()
        accepted = submitted
        state = { ...state, phase: 'reviewing', openResult: submitted }
        render()
      }
      const reviewed = await pollOpenReviewUntilTerminal(accepted, runSignal)
      if (reviewed.status !== 'completed') {
        state = { ...state, phase: 'done' }
        render()
        return
      }
      await runAuditAndProof(reviewed, runSignal)
    } catch (error) {
      if (isAbortError(error) || runSignal.aborted) return
      if (error instanceof AnonTrialUsedError) {
        redirectToRegister()
        return
      }
      scanError = errorMessage(error)
      state = { ...state, phase: 'error' }
      announce('The scan could not start.')
      render()
    } finally {
      mountSignal.removeEventListener('abort', onMountAbort)
      if (scanController === controller) {
        scanController = null
        setFormBusy(false)
      }
      render()
    }
  }

  // ---- events ---------------------------------------------------------------
  form.addEventListener(
    'submit',
    (event) => {
      event.preventDefault()
      void startScan(currentInputValue())
    },
    { signal: mountSignal },
  )

  const clearHintOnInput = (): void => {
    if (hint.textContent) showHint('')
  }
  input.addEventListener('input', clearHintOnInput, { signal: mountSignal })
  diffInput.addEventListener('input', clearHintOnInput, { signal: mountSignal })

  sampleButton.addEventListener(
    'click',
    () => {
      if (scanController) return
      if (activeInputKind === 'diff') {
        diffInput.value = SAMPLE_UNIFIED_DIFF
        void startScan(SAMPLE_UNIFIED_DIFF)
      } else {
        input.value = SAMPLE_PR_URL
        void startScan(SAMPLE_PR_URL)
      }
    },
    { signal: mountSignal },
  )

  const unsubscribeAuth = subscribeAuthState(() => {
    const next = Boolean(getCachedAuthUser())
    if (next === authenticated) return
    authenticated = next
    renderHeaderAction()
    renderRegisterNotice()
  })
  mountSignal.addEventListener('abort', unsubscribeAuth, { once: true })

  renderHeaderAction()
  syncControls()
  render()

  const initialPr = reviewPrFromSearch(options.search ?? window.location.search)
  if (initialPr) {
    input.value = initialPr
    void startScan(initialPr)
  } else {
    input.focus()
  }

  return () => {
    mountController.abort()
    scanController?.abort()
    root.replaceChildren()
  }
}
