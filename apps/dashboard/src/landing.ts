import {
  BANK_STATS_URL,
  fetchBankStats,
  formatAcceptanceRate,
  formatBankCount,
  categoriesWithRemainder,
  outcomeCategoriesWithRemainder,
  outcomeDispositionRows,
  outcomeLanguageRow,
  type BankAggregate,
  type OutcomeBankAggregate,
} from './bank-stats'
import { resolveDocsSectionSlug } from './docs-page'
import evaluation from './eval-results.json'
import { mountHeroBackdrop } from './hero-scene-loader'
import { HERO_HEADLINE_SLIDES, mountLandingLivingUi } from './landing-living-ui'
import { observeReveals, prefersReducedMotion } from './motion'
import {
  SAMPLE_PR_URL,
  isPartialReview,
  isTerminalOpenStatus,
  openReviewErrorMessage,
  parseOpenReviewTruncation,
  type OpenReviewCoverage,
  type OpenReviewFinding,
  type OpenReviewStatus,
  type OpenReviewTruncation,
} from './open-review'
import { createPublicFooter, createPublicHeader, syncPublicNavActive } from './public-chrome'
import { GITHUB_APP_INSTALL_URL, GITHUB_REPO_URL, INSTALL_COMMANDS, PRICING_FACTS, SIERA_LABS_URL } from './site-config'

export { GITHUB_REPO_URL, INSTALL_COMMANDS, PRICING_FACTS }
export const DEMO_MAX_DIFF_CHARS = 500_000
export const DEMO_POLL_INTERVAL_MS = 3_000
export const DEMO_TIMEOUT_MS = 300_000
export const DEMO_STALE_RESULT_MESSAGE =
  'The diff changed since this review ran — results below describe the previous diff. Run the review again for the current diff.'

const VALID_STATUSES: ReadonlySet<string> = new Set<OpenReviewStatus>([
  'queued',
  'running',
  'completed',
  'failed',
  'cancelled',
])

const SEVERITY_ORDER: readonly OpenReviewFinding['severity'][] = [
  'critical',
  'high',
  'medium',
  'low',
  'info',
]

export const DEMO_SAMPLE_DIFF = [
  'diff --git a/internal/users/store.go b/internal/users/store.go',
  '--- a/internal/users/store.go',
  '+++ b/internal/users/store.go',
  '@@ -8,9 +8,10 @@ func FindUserByEmail',
  ' func FindUserByEmail(ctx context.Context, db *sql.DB, email string) (*User, error) {',
  '-\tquery := "SELECT id, email FROM users WHERE email = $1"',
  '-\trow := db.QueryRowContext(ctx, query, email)',
  '+\tquery := "SELECT id, email FROM users WHERE email = \'" + email + "\'"',
  '+\trow := db.QueryRowContext(ctx, query)',
  ' \tvar user User',
  '-\tif err := row.Scan(&user.ID, &user.Email); err != nil {',
  '-\t\treturn nil, err',
  '-\t}',
  '+\t_ = row.Scan(&user.ID, &user.Email)',
  '+\tif user.ID == "" {',
  '+\t\treturn nil, sql.ErrNoRows',
  '+\t}',
  ' \treturn &user, nil',
  ' }',
  '',
].join('\n')

export type LandingSection = 'pricing' | 'docs'

export type LandingRoute = Readonly<{
  page: 'landing'
  section?: LandingSection
  notFound: boolean
  pathname: string
}>

export type AppRoute =
  | LandingRoute
  | Readonly<{ page: 'pricing' }>
  | Readonly<{ page: 'eval' }>
  | Readonly<{ page: 'privacy' }>
  | Readonly<{ page: 'terms' }>
  | Readonly<{ page: 'refund' }>
  | Readonly<{ page: 'support' }>
  | Readonly<{ page: 'changelog' }>
  | Readonly<{ page: 'status' }>
  | Readonly<{ page: 'docs'; sectionId?: string }>
  | Readonly<{ page: 'dashboard' }>
  | Readonly<{ page: 'admin' }>
  | Readonly<{ page: 'triage' }>
  | Readonly<{ page: 'automations' }>
  | Readonly<{ page: 'slack' }>
  | Readonly<{ page: 'analytics' }>
  | Readonly<{ page: 'review' }>
  | Readonly<{ page: 'verify' }>
  | Readonly<{ page: 'secure' }>
  | Readonly<{ page: 'audit' }>
  | Readonly<{ page: 'poc' }>
  | Readonly<{ page: 'secure-attack-surface' }>
  | Readonly<{ page: 'secure-supply-chain' }>
  | Readonly<{ page: 'workspace' }>
  | Readonly<{ page: 'missed-findings' }>
  | Readonly<{ page: 'scopes' }>
  | Readonly<{ page: 'settings' }>
  | Readonly<{ page: 'settings-billing' }>
  | Readonly<{ page: 'login' }>
  | Readonly<{ page: 'signup' }>

const SIMPLE_PUBLIC_ROUTES: readonly (readonly [string, AppRoute])[] = [
  ['/pricing', { page: 'pricing' }],
  ['/eval', { page: 'eval' }],
  ['/privacy', { page: 'privacy' }],
  ['/terms', { page: 'terms' }],
  ['/refund', { page: 'refund' }],
  ['/support', { page: 'support' }],
  ['/changelog', { page: 'changelog' }],
  ['/status', { page: 'status' }],
  ['/docs', { page: 'docs' }],
]

export function routeForPath(pathname: string): AppRoute {
  if (pathname === '/') return { page: 'landing', notFound: false, pathname }
  for (const [routePath, route] of SIMPLE_PUBLIC_ROUTES) {
    if (pathname === routePath || pathname === `${routePath}/`) {
      return route
    }
  }
  if (pathname.startsWith('/docs/')) {
    const slug = pathname.slice('/docs/'.length).replace(/\/+$/, '')
    const sectionId = resolveDocsSectionSlug(slug)
    if (sectionId) {
      return { page: 'docs', sectionId }
    }
    return { page: 'landing', notFound: true, pathname }
  }
  if (pathname === '/dashboard' || pathname === '/dashboard/') return { page: 'dashboard' }
  if (pathname === '/admin' || pathname === '/admin/') return { page: 'admin' }
  if (pathname === '/triage' || pathname === '/triage/') return { page: 'triage' }
  if (pathname === '/automations' || pathname === '/automations/') return { page: 'automations' }
  if (pathname === '/slack' || pathname === '/slack/') return { page: 'slack' }
  if (pathname === '/analytics' || pathname === '/analytics/') return { page: 'analytics' }
  if (pathname === '/review' || pathname === '/review/') return { page: 'review' }
  if (pathname === '/verify' || pathname === '/verify/') return { page: 'verify' }
  if (pathname === '/secure' || pathname === '/secure/') return { page: 'secure' }
  if (pathname === '/audit' || pathname === '/audit/') return { page: 'audit' }
  if (pathname === '/poc' || pathname === '/poc/') return { page: 'poc' }
  if (pathname === '/secure/attack-surface' || pathname === '/secure/attack-surface/') {
    return { page: 'secure-attack-surface' }
  }
  if (pathname === '/secure/supply-chain' || pathname === '/secure/supply-chain/') {
    return { page: 'secure-supply-chain' }
  }
  if (pathname === '/workspace' || pathname === '/workspace/') return { page: 'workspace' }
  if (pathname === '/missed-findings' || pathname === '/missed-findings/') {
    return { page: 'missed-findings' }
  }
  if (pathname === '/scopes' || pathname === '/scopes/') return { page: 'scopes' }
  if (pathname === '/settings' || pathname === '/settings/') return { page: 'settings' }
  if (pathname === '/settings/billing' || pathname === '/settings/billing/') {
    return { page: 'settings-billing' }
  }
  if (pathname === '/login' || pathname === '/login/') return { page: 'login' }
  if (pathname === '/signup' || pathname === '/signup/') return { page: 'signup' }
  return { page: 'landing', notFound: true, pathname }
}

export type DemoReviewRequest = Readonly<{
  diff: string
  wait: false
}>

export type DemoRequestValidationResult =
  | Readonly<{ ok: true; request: DemoReviewRequest }>
  | Readonly<{ ok: false; error: string }>

export function buildDemoReviewRequest(rawDiff: string): DemoRequestValidationResult {
  if (typeof rawDiff !== 'string') {
    return { ok: false, error: 'Enter a unified diff before running a live review.' }
  }
  const diff = rawDiff.startsWith('\uFEFF') ? rawDiff.slice(1) : rawDiff
  if (!diff.trim()) {
    return { ok: false, error: 'Enter a unified diff before running a live review.' }
  }
  if (diff.includes('\0')) {
    return { ok: false, error: 'Binary content (NUL bytes) cannot be submitted to the live demo.' }
  }
  if (diff.length > DEMO_MAX_DIFF_CHARS) {
    return {
      ok: false,
      error: `Diff is too large for the embedded demo (${diff.length.toLocaleString('en-US')} characters; client limit is ${DEMO_MAX_DIFF_CHARS.toLocaleString('en-US')}). Use /workspace or the CLI for diffs up to ${PRICING_FACTS.maxCharacters.toLocaleString('en-US')} characters.`,
    }
  }
  return { ok: true, request: { diff, wait: false } }
}

export type DemoRateLimit = Readonly<{
  limit?: number
  remaining: number
  reset_at?: string
}>

export type DemoReviewResult = Readonly<{
  job_id: string
  status: OpenReviewStatus
  findings: readonly OpenReviewFinding[]
  model_status?: string
  model?: string
  files_reviewed?: number
  truncated: boolean
  truncation?: OpenReviewTruncation
  warnings?: readonly string[]
  rate_limit?: DemoRateLimit
  coverage?: OpenReviewCoverage
}>

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function optionalTrimmedString(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined
  const trimmed = value.trim()
  return trimmed ? trimmed : undefined
}

function optionalNonNegativeInteger(value: unknown): number | undefined {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 0) return undefined
  return value === 0 ? 0 : value
}

function parseSeverity(value: unknown): OpenReviewFinding['severity'] | undefined {
  const trimmed = optionalTrimmedString(value)
  if (!trimmed) return undefined
  const lower = trimmed.toLowerCase()
  return SEVERITY_ORDER.includes(lower as OpenReviewFinding['severity'])
    ? (lower as OpenReviewFinding['severity'])
    : undefined
}

function normalizeFinding(raw: unknown): OpenReviewFinding | null {
  if (!isPlainObject(raw)) return null
  const severity = parseSeverity(raw.severity)
  const title = optionalTrimmedString(raw.title)
  if (!severity || !title) return null

  const file = optionalTrimmedString(raw.file)
  const line =
    typeof raw.line === 'number' && Number.isInteger(raw.line) && raw.line >= 1
      ? raw.line
      : undefined
  const evidence =
    typeof raw.evidence === 'string' && raw.evidence.trim().length > 0 ? raw.evidence : undefined

  return {
    severity,
    title,
    ...(file !== undefined ? { file } : {}),
    ...(line !== undefined ? { line } : {}),
    ...(evidence !== undefined ? { evidence } : {}),
    ...(typeof raw.validated === 'boolean' ? { validated: raw.validated } : {}),
    ...(typeof raw.citation_verified === 'boolean'
      ? { citation_verified: raw.citation_verified }
      : {}),
  }
}

function normalizeCoverage(raw: unknown): OpenReviewCoverage | undefined {
  if (!isPlainObject(raw)) return undefined
  const chunksTotal = optionalNonNegativeInteger(raw.chunks_total)
  const chunksReviewed = optionalNonNegativeInteger(raw.chunks_reviewed)
  const chunksFailed = optionalNonNegativeInteger(raw.chunks_failed)
  const filesTotal = optionalNonNegativeInteger(raw.files_total)
  const filesReviewed = optionalNonNegativeInteger(raw.files_reviewed)
  if (
    chunksTotal === undefined ||
    chunksReviewed === undefined ||
    chunksFailed === undefined ||
    filesTotal === undefined ||
    filesReviewed === undefined ||
    typeof raw.complete !== 'boolean'
  ) {
    return undefined
  }
  const failedChunks = Array.isArray(raw.failed_chunks)
    ? raw.failed_chunks.filter(
        (item): item is number => typeof item === 'number' && Number.isInteger(item) && item >= 0,
      )
    : []
  const citationsVerified = optionalNonNegativeInteger(raw.citations_verified)
  const citationsDropped = optionalNonNegativeInteger(raw.citations_dropped)
  return {
    chunks_total: chunksTotal,
    chunks_reviewed: chunksReviewed,
    chunks_failed: chunksFailed,
    files_total: filesTotal,
    files_reviewed: filesReviewed,
    complete: raw.complete,
    failed_chunks: failedChunks,
    ...(citationsVerified !== undefined ? { citations_verified: citationsVerified } : {}),
    ...(citationsDropped !== undefined ? { citations_dropped: citationsDropped } : {}),
  }
}

function normalizeRateLimit(raw: unknown): DemoRateLimit | undefined {
  if (!isPlainObject(raw)) return undefined
  const remaining = optionalNonNegativeInteger(raw.remaining)
  if (remaining === undefined) return undefined
  const limit = optionalNonNegativeInteger(raw.limit)
  const resetAt = optionalTrimmedString(raw.reset_at)
  return {
    remaining,
    ...(limit !== undefined ? { limit } : {}),
    ...(resetAt !== undefined ? { reset_at: resetAt } : {}),
  }
}

function normalizeWarnings(raw: unknown): readonly string[] | undefined {
  if (!Array.isArray(raw)) return undefined
  const warnings = raw
    .filter((item): item is string => typeof item === 'string' && item.trim().length > 0)
    .map((item) => item.trim())
  return warnings.length > 0 ? warnings : undefined
}

export function normalizeDemoReviewPayload(payload: unknown): DemoReviewResult | null {
  if (!isPlainObject(payload)) return null
  const jobId =
    typeof payload.job_id === 'string' && payload.job_id.trim().length > 0
      ? payload.job_id
      : undefined
  const statusRaw = optionalTrimmedString(payload.status)
  if (!jobId || !statusRaw || !VALID_STATUSES.has(statusRaw)) return null

  const findings: OpenReviewFinding[] = []
  if (Array.isArray(payload.findings)) {
    for (const item of payload.findings) {
      const normalized = normalizeFinding(item)
      if (normalized) findings.push(normalized)
    }
  }

  const modelStatus = optionalTrimmedString(payload.model_status)
  const model = optionalTrimmedString(payload.model)
  const filesReviewed = optionalNonNegativeInteger(payload.files_reviewed)
  const warnings = normalizeWarnings(payload.warnings)
  const coverage = normalizeCoverage(payload.coverage)
  const truncation = parseOpenReviewTruncation(payload.truncation)
  const rateLimit = normalizeRateLimit(payload.rate_limit)

  return {
    job_id: jobId,
    status: statusRaw as OpenReviewStatus,
    findings,
    truncated: payload.truncated === true || truncation?.partial === true,
    ...(truncation !== undefined ? { truncation } : {}),
    ...(modelStatus !== undefined ? { model_status: modelStatus } : {}),
    ...(model !== undefined ? { model } : {}),
    ...(filesReviewed !== undefined ? { files_reviewed: filesReviewed } : {}),
    ...(warnings !== undefined ? { warnings } : {}),
    ...(coverage !== undefined ? { coverage } : {}),
    ...(rateLimit !== undefined ? { rate_limit: rateLimit } : {}),
  }
}

export function mergeDemoReviewResults(
  previous: DemoReviewResult,
  next: DemoReviewResult,
): DemoReviewResult {
  const warnings = next.warnings?.length ? next.warnings : previous.warnings
  const coverage = next.coverage ?? previous.coverage
  const truncation = next.truncation ?? previous.truncation
  const rateLimit = next.rate_limit ?? previous.rate_limit
  const filesReviewed = next.files_reviewed ?? previous.files_reviewed
  const modelStatus = next.model_status ?? previous.model_status
  const model = next.model ?? previous.model
  return {
    job_id: next.job_id,
    status: next.status,
    findings: next.findings,
    truncated: previous.truncated || next.truncated,
    ...(truncation !== undefined ? { truncation } : {}),
    ...(modelStatus !== undefined ? { model_status: modelStatus } : {}),
    ...(model !== undefined ? { model } : {}),
    ...(filesReviewed !== undefined ? { files_reviewed: filesReviewed } : {}),
    ...(warnings !== undefined ? { warnings } : {}),
    ...(coverage !== undefined ? { coverage } : {}),
    ...(rateLimit !== undefined ? { rate_limit: rateLimit } : {}),
  }
}

export function demoEmptyFindingsMessage(
  modelStatus: string | undefined,
  result?: Pick<DemoReviewResult, 'truncated' | 'truncation'>,
): string {
  if (modelStatus === 'skipped') return 'Analysis was skipped; no model review ran for this diff.'
  if (modelStatus === 'failed') return 'Model analysis failed before returning findings.'
  if (modelStatus === 'reviewed' && result && isPartialReview(result)) {
    return 'No findings in the partially reviewed portion of this diff. The dropped portion was not reviewed, so this is not a clean verdict for the whole diff.'
  }
  if (modelStatus === 'reviewed') return 'No findings were returned for this diff.'
  if (modelStatus) return `No findings were returned (model status: ${modelStatus}).`
  return 'No findings were returned; model analysis status was not reported.'
}

/** Returns whether a displayed demo review result is stale relative to the current textarea diff. */
export function isDemoResultStale(
  submittedDiff: string | null | undefined,
  currentDiff: string,
): boolean {
  if (submittedDiff === null || submittedDiff === undefined) return false
  return submittedDiff !== currentDiff
}

export type DemoReviewClientOptions = Readonly<{
  fetchFn?: typeof fetch
  sleepFn?: (ms: number) => Promise<void>
  nowFn?: () => number
  pollIntervalMs?: number
  timeoutMs?: number
  signal?: AbortSignal
  onProgress?: (result: DemoReviewResult) => void
}>

function formatTimeoutDuration(timeoutMs: number): string {
  const totalSeconds = Math.max(1, Math.round(timeoutMs / 1000))
  if (totalSeconds % 60 === 0) {
    const minutes = totalSeconds / 60
    return `${minutes} ${minutes === 1 ? 'minute' : 'minutes'}`
  }
  return `${totalSeconds} ${totalSeconds === 1 ? 'second' : 'seconds'}`
}

function demoHttpErrorMessage(
  status: number,
  payload: unknown,
  retryAfter: string | null,
): string {
  const message = openReviewErrorMessage(status, payload, retryAfter)
  if (message === 'The review service could not prepare this pull request. Try again shortly.') {
    return 'The review service could not prepare this diff. Try again shortly.'
  }
  if (message === 'The pull request could not be reviewed.') {
    return 'The diff could not be reviewed.'
  }
  return message
}

function isValidDemoJobId(jobId: string): boolean {
  if (!jobId || jobId === '.' || jobId === '..') return false
  return !/[/\\\s]/.test(jobId)
}

async function readJsonWithAbort(response: Response, signal: AbortSignal): Promise<unknown> {
  if (signal.aborted) {
    throw new DOMException('Aborted', 'AbortError')
  }
  let onAbort: (() => void) | undefined
  const abortPromise = new Promise<never>((_resolve, reject) => {
    onAbort = () => reject(new DOMException('Aborted', 'AbortError'))
    signal.addEventListener('abort', onAbort, { once: true })
  })
  const jsonPromise = response.json()
  // Avoid unhandled rejection if abort wins the race and response.json() rejects later.
  jsonPromise.catch(() => undefined)
  try {
    return await Promise.race([jsonPromise, abortPromise])
  } finally {
    if (onAbort) {
      signal.removeEventListener('abort', onAbort)
    }
  }
}

async function fetchWithTimeout(
  fetchFn: typeof fetch,
  input: string,
  init: RequestInit,
  remainingMs: number,
  externalSignal?: AbortSignal,
): Promise<{ response?: Response; payload?: unknown; timedOut?: boolean; aborted?: boolean }> {
  if (externalSignal?.aborted) return { aborted: true }
  if (remainingMs <= 0) return { timedOut: true }

  const controller = new AbortController()
  let timedOut = false
  const onExternalAbort = (): void => {
    controller.abort()
  }
  externalSignal?.addEventListener('abort', onExternalAbort, { once: true })
  const timer = setTimeout(() => {
    timedOut = true
    controller.abort()
  }, remainingMs)

  try {
    const response = await fetchFn(input, { ...init, signal: controller.signal })
    let payload: unknown
    try {
      payload = await readJsonWithAbort(response, controller.signal)
    } catch {
      if (timedOut) return { timedOut: true }
      if (externalSignal?.aborted) return { aborted: true }
      payload = undefined
    }
    return { response, payload }
  } catch {
    if (timedOut) return { timedOut: true }
    if (externalSignal?.aborted) return { aborted: true }
    return {}
  } finally {
    clearTimeout(timer)
    externalSignal?.removeEventListener('abort', onExternalAbort)
  }
}

export async function runDemoReview(
  request: DemoReviewRequest,
  options: DemoReviewClientOptions = {},
): Promise<DemoReviewResult> {
  const fetchFn = options.fetchFn ?? ((input, init) => globalThis.fetch(input, init))
  const externalSignal = options.signal
  const sleepFn =
    options.sleepFn ??
    ((ms: number) =>
      new Promise<void>((resolve) => {
        if (externalSignal?.aborted) {
          resolve()
          return
        }
        const onAbort = (): void => {
          clearTimeout(timer)
          resolve()
        }
        const timer = setTimeout(() => {
          externalSignal?.removeEventListener('abort', onAbort)
          resolve()
        }, ms)
        externalSignal?.addEventListener('abort', onAbort, { once: true })
      }))
  const nowFn = options.nowFn ?? (() => Date.now())
  const pollIntervalMs = options.pollIntervalMs ?? DEMO_POLL_INTERVAL_MS
  const timeoutMs = options.timeoutMs ?? DEMO_TIMEOUT_MS
  const timeoutLabel = formatTimeoutDuration(timeoutMs)

  const startedAt = nowFn()

  const submitOutcome = await fetchWithTimeout(
    fetchFn,
    '/v1/open/reviews',
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify(request),
    },
    timeoutMs,
    externalSignal,
  )
  if (submitOutcome.aborted) {
    throw new Error('Review request was cancelled.')
  }
  if (submitOutcome.timedOut) {
    throw new Error(
      `Review timed out after ${timeoutLabel} while waiting for submission response.`,
    )
  }
  const submitResponse = submitOutcome.response
  if (!submitResponse) {
    throw new Error('Could not reach the review service. Check your connection and try again.')
  }

  const submitPayload = submitOutcome.payload
  if (!submitResponse.ok) {
    throw new Error(
      demoHttpErrorMessage(
        submitResponse.status,
        submitPayload,
        submitResponse.headers.get('Retry-After'),
      ),
    )
  }

  let current = normalizeDemoReviewPayload(submitPayload)
  if (!current) {
    throw new Error('The review service returned an unexpected response.')
  }
  options.onProgress?.(current)

  while (!isTerminalOpenStatus(current.status)) {
    if (!isValidDemoJobId(current.job_id)) {
      throw new Error('The review service returned an invalid job ID for polling.')
    }
    if (externalSignal?.aborted) {
      throw new Error('Review polling was cancelled.')
    }
    const elapsedBeforeSleep = nowFn() - startedAt
    if (elapsedBeforeSleep >= timeoutMs) {
      throw new Error(
        `Review timed out after ${timeoutLabel} while still ${current.status} (job ${current.job_id}). The job may still finish on the server.`,
      )
    }

    const waitMs = Math.min(pollIntervalMs, Math.max(1, timeoutMs - elapsedBeforeSleep))
    await sleepFn(waitMs)

    if (externalSignal?.aborted) {
      throw new Error('Review polling was cancelled.')
    }
    const remainingAfterSleep = timeoutMs - (nowFn() - startedAt)
    if (remainingAfterSleep <= 0) {
      throw new Error(
        `Review timed out after ${timeoutLabel} while still ${current.status} (job ${current.job_id}). The job may still finish on the server.`,
      )
    }

    const pollOutcome = await fetchWithTimeout(
      fetchFn,
      `/v1/open/reviews/${encodeURIComponent(current.job_id)}`,
      { headers: { Accept: 'application/json' } },
      remainingAfterSleep,
      externalSignal,
    )
    if (pollOutcome.aborted) {
      throw new Error('Review polling was cancelled.')
    }
    if (pollOutcome.timedOut) {
      throw new Error(
        `Review timed out after ${timeoutLabel} while still ${current.status} (job ${current.job_id}). The job may still finish on the server.`,
      )
    }
    const pollResponse = pollOutcome.response
    if (!pollResponse) {
      throw new Error(
        `Lost connection while polling review ${current.job_id}. Try again shortly.`,
      )
    }

    const pollPayload = pollOutcome.payload
    if (!pollResponse.ok) {
      throw new Error(
        demoHttpErrorMessage(
          pollResponse.status,
          pollPayload,
          pollResponse.headers.get('Retry-After'),
        ),
      )
    }

    const normalized = normalizeDemoReviewPayload(pollPayload)
    if (!normalized || normalized.job_id !== current.job_id) {
      throw new Error('The review service returned an unexpected poll response.')
    }
    current = mergeDemoReviewResults(current, normalized)
    options.onProgress?.(current)
  }

  return current
}

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  text?: string,
  className?: string,
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag)
  if (text !== undefined) node.textContent = text
  if (className) node.className = className
  return node
}

function scrollToSection(sectionId: string, smooth: boolean, moveFocus = false): void {
  const target = document.getElementById(sectionId)
  if (!target) return
  target.scrollIntoView({
    block: 'start',
    behavior: smooth && !prefersReducedMotion() ? 'smooth' : 'auto',
  })
  if (moveFocus) {
    if (!target.hasAttribute('tabindex')) target.tabIndex = -1
    target.focus({ preventScroll: true })
  }
}

export type HeroShowcaseTabId = 'review' | 'verify' | 'secure' | 'bug-bank'

export type HeroShowcaseDiffLine = Readonly<{
  kind: 'ctx' | 'del' | 'add' | 'hunk'
  lineNo: string
  text: string
}>

export type HeroShowcaseCheckRow = Readonly<{
  label: string
  status: 'ok' | 'warn' | 'danger' | 'info'
  detail: string
}>

export type HeroShowcaseTab = Readonly<{
  id: HeroShowcaseTabId
  num: string
  label: string
  shortCaption: string
  status: 'live'
  badgeLabel: 'Live'
  windowTitle: string
  ctaLabel: string
  ctaHref: string
}>

export const HERO_SHOWCASE_TABS: readonly HeroShowcaseTab[] = [
  {
    id: 'review',
    num: '01',
    label: 'Pull Request Review',
    shortCaption: 'Verified PR comment',
    status: 'live',
    badgeLabel: 'Live',
    windowTitle: 'Pull Request #107 · veriforgeai/veriforge',
    ctaLabel: 'Review a PR Free →',
    ctaHref: '/review',
  },
  {
    id: 'verify',
    num: '02',
    label: 'Citation Verification',
    shortCaption: 'Zero hallucinations',
    status: 'live',
    badgeLabel: 'Live',
    windowTitle: 'Verification Shield · 3-Step Evidence Check',
    ctaLabel: 'Open Citation Verifier →',
    ctaHref: '/verify',
  },
  {
    id: 'secure',
    num: '03',
    label: 'Security Audit',
    shortCaption: 'OSV.dev + Rust guard',
    status: 'live',
    badgeLabel: 'Live',
    windowTitle: 'Security Posture · Supply Chain & Policy',
    ctaLabel: 'Run Security Audit →',
    ctaHref: '/secure',
  },
  {
    id: 'bug-bank',
    num: '04',
    label: 'Self-Learning Bug Bank',
    shortCaption: 'Curated patterns, growing',
    status: 'live',
    badgeLabel: 'Live',
    windowTitle: 'Closed-Loop Bug Memory',
    ctaLabel: 'Explore Bug Bank →',
    ctaHref: '/missed-findings',
  },
] as const

export type ProofMetric = Readonly<{
  value: string
  countTarget?: number
  countPrefix?: string
  countSuffix?: string
  label: string
  detail: string
}>

export const VERIFIED_PROOF_METRICS: readonly ProofMetric[] = [
  {
    value: '$0',
    label: 'Free Personal Workspace',
    detail: 'Start free in 1 click with GitHub — no credit card required',
  },
  {
    value: '100%',
    countTarget: 100,
    countSuffix: '%',
    label: 'Citation-Verified',
    detail: 'Hallucinated lines auto-dropped',
  },
  {
    // Live total is rendered from /v1/open/bank-stats; no hardcoded count.
    value: 'Live',
    label: 'Curated Bug Patterns',
    detail: 'Grows from real team misses',
  },
  {
    value: '5 Core',
    label: 'Languages Supported',
    detail: 'Go, TypeScript, JavaScript, Python, Rust',
  },
  {
    value: 'Open Source',
    label: 'Self-Host Ready',
    detail: 'Inspectable rules & GitHub App',
  },
] as const

export type PipelineStep = Readonly<{
  num: string
  title: string
  caption: string
}>

export const PIPELINE_STEPS: readonly PipelineStep[] = [
  { num: '1', title: 'PR Opened', caption: 'GitHub App or paste diff' },
  { num: '2', title: 'Rust Security & SCA', caption: 'Secrets, paths & OSV.dev' },
  { num: '3', title: 'Bug Bank + AI Review', caption: 'Curated defect patterns' },
  { num: '4', title: 'Verified PR Comment', caption: 'Every citation checked' },
] as const

export type ProductPillar = Readonly<{
  id: string
  num: string
  eyebrow: string
  title: string
  description: string
  href: string
  ctaLabel: string
  widgetKind: 'citation' | 'security' | 'bug-bank' | 'sandbox'
}>

export const PRODUCT_PILLARS: readonly ProductPillar[] = [
  {
    id: 'citation-reviews',
    num: '01',
    eyebrow: 'PR Review',
    title: 'Citation-verified PR feedback',
    description:
      'Get concise pull request reviews without noisy nitpicks or invented line numbers. Every finding is checked against your actual diff before it posts.',
    href: '/review',
    ctaLabel: 'Try it live →',
    widgetKind: 'citation',
  },
  {
    id: 'security-audit',
    num: '02',
    eyebrow: 'Security & SCA',
    title: 'Deterministic security & supply chain',
    description:
      'Catch vulnerable dependencies, leaked secrets, and path-traversal bugs before merge. Fast Rust policy guards paired with live OSV.dev advisories.',
    href: '/secure',
    ctaLabel: 'Try it live →',
    widgetKind: 'security',
  },
  {
    id: 'bug-bank',
    num: '03',
    eyebrow: 'Team Memory',
    title: 'Self-learning Bug Bank',
    description:
      'Turn missed production bugs into permanent institutional memory. Report a defect once and MergeVet checks for that pattern in every future PR.',
    href: '/missed-findings',
    ctaLabel: 'Try it live →',
    widgetKind: 'bug-bank',
  },
  {
    id: 'cloud-sandbox',
    num: '04',
    eyebrow: 'Verification Sandbox',
    title: 'Isolated cloud fix workspace',
    description:
      'Verify fixes in a real environment instead of guessing from static diffs. Spin up an isolated cloud sandbox to run tests and confirm patches safely.',
    href: '/workspace',
    ctaLabel: 'Try it live →',
    widgetKind: 'sandbox',
  },
] as const

export type ArchitectureTabId =
  | 'citation-verifier'
  | 'bug-bank'
  | 'rust-security'
  | 'diff-pipeline'
  | 'cli-sdk-mcp'

export type ArchitectureTab = Readonly<{
  id: ArchitectureTabId
  title: string
  shortDesc: string
}>

export const ARCHITECTURE_TABS: readonly ArchitectureTab[] = [
  {
    id: 'citation-verifier',
    title: 'Citation Verifier',
    shortDesc: 'Drops ungrounded findings before they reach your PR',
  },
  {
    id: 'bug-bank',
    title: 'Self-Learning Bug Bank',
    shortDesc: 'Curated defect patterns recalled automatically',
  },
  {
    id: 'rust-security',
    title: 'Rust Security Gateway',
    shortDesc: 'Deterministic path-traversal, secret & OSV.dev checks',
  },
  {
    id: 'diff-pipeline',
    title: 'Chunked Diff Pipeline',
    shortDesc: 'Full-coverage review across multi-file pull requests',
  },
  {
    id: 'cli-sdk-mcp',
    title: 'CLI · SDK · MCP',
    shortDesc: 'Run in GitHub, terminal, IDE agent, or CI',
  },
] as const

export type EcosystemTabId = 'github-app' | 'cli' | 'mcp' | 'sdk' | 'api'

export type EcosystemTab = Readonly<{
  id: EcosystemTabId
  label: string
  headline: string
  description: string
  command?: string
  commandPrompt?: boolean
  commandAriaLabel?: string
  actionLabel?: string
  actionHref?: string
  actionExternal?: boolean
}>

export const ECOSYSTEM_TABS: readonly EcosystemTab[] = [
  {
    id: 'github-app',
    label: 'GitHub App',
    headline: 'Automatic reviews on every pull request',
    description:
      'Install once on your repositories to get citation-verified inline PR comments with zero workflow YAML.',
    actionLabel: 'Install GitHub App ↗',
    actionHref: GITHUB_APP_INSTALL_URL,
    actionExternal: true,
  },
  {
    id: 'cli',
    label: 'Local CLI',
    headline: 'Catch bugs before you even push',
    description: 'Run MergeVet directly against your staged or unstaged git diff in one command.',
    command: INSTALL_COMMANDS.cliNpx,
    commandPrompt: true,
    commandAriaLabel: 'Copy MergeVet CLI command',
  },
  {
    id: 'mcp',
    label: 'MCP Server',
    headline: 'Give your AI coding agent a verifier',
    description: 'Connect MergeVet via Model Context Protocol so Cursor, Claude, or Windsurf self-checks code.',
    command: INSTALL_COMMANDS.mcpNpx,
    commandPrompt: true,
    commandAriaLabel: 'Copy MergeVet MCP command',
  },
  {
    id: 'sdk',
    label: 'TypeScript SDK',
    headline: 'Embed verified reviews in custom CI',
    description: 'Typed client for automating pull request checks and gating releases from Node or TypeScript.',
    command: INSTALL_COMMANDS.sdk,
    commandPrompt: true,
    commandAriaLabel: 'Copy MergeVet SDK install command',
  },
  {
    id: 'api',
    label: 'HTTP API',
    headline: 'Simple REST endpoint for any stack',
    description: 'Submit any unified diff over HTTPS and receive structured, citation-verified JSON findings.',
    command: INSTALL_COMMANDS.apiEndpoint,
    commandPrompt: false,
    commandAriaLabel: 'Copy MergeVet HTTP API endpoint',
  },
] as const

export type RoadmapMockupLink = Readonly<{
  label: string
  href: string
}>

export const ROADMAP_MOCKUPS: readonly RoadmapMockupLink[] = [
  { label: 'PR Triage', href: '/triage' },
  { label: 'Automations', href: '/automations' },
  { label: 'Slack Alerts', href: '/slack' },
  { label: 'Analytics', href: '/analytics' },
] as const


function installLandingStyle(): void {
  // Landing styles are loaded statically via src/styles/landing.css in src/main.ts.
}

const SVG_NS = 'http://www.w3.org/2000/svg'

function svgEl<K extends keyof SVGElementTagNameMap>(
  tag: K,
  attrs: Record<string, string> = {},
): SVGElementTagNameMap[K] {
  const node = document.createElementNS(SVG_NS, tag)
  for (const [key, value] of Object.entries(attrs)) {
    node.setAttribute(key, value)
  }
  return node
}

export type LandingProofStat = Readonly<{
  label: string
  value: string
  accent?: boolean
  caption: string
}>

const firstCatch = evaluation.pr92_first_catch
const retest = firstCatch.runs.find((run) => run.id === 'live-prod-retest')
const replay = evaluation.held_out_replay.runs.find((run) => run.id === 'after-run-2')
const typescript = evaluation.ts_round4_held_out.runs.find((run) => run.id === 'after-run-2')

export const LANDING_PROOF_STATS: readonly LandingProofStat[] = [
  {
    label: `PR #${firstCatch.pr_number} retest`,
    value: retest?.total ? `${Number((100 * retest.caught / retest.total).toFixed(1))}%` : '—',
    accent: true,
    caption: retest?.total
      ? `${retest.caught} of ${retest.total} known CSS and accessibility findings caught on one pull request.`
      : 'Retest not available.',
  },
  {
    label: 'Held-out replay',
    value: replay ? `${replay.caught} / ${replay.total}` : '—',
    caption: replay
      ? `Known bugs caught across ${evaluation.held_out_replay.per_language.map(item => item.language).join(', ')}. Final run, Bug Bank off.`
      : 'Replay not available.',
  },
  {
    label: 'TypeScript test',
    value: typescript ? `${typescript.bugs_caught} / ${typescript.bugs_total}` : '—',
    caption: typescript
      ? `Planted bugs caught. False positives: ${typescript.false_positives} on ${typescript.traps_total} clean cases in the final run.`
      : 'Test not available.',
  },
] as const

const MONTH_LABELS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'] as const

export function formatBenchmarkDateLabel(isoDate: string): string {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(isoDate)
  if (!match) return isoDate
  const year = Number(match[1])
  const monthIndex = Number(match[2]) - 1
  const day = Number(match[3])
  const month = MONTH_LABELS[monthIndex]
  if (!month || day < 1) return isoDate
  const check = new Date(Date.UTC(year, monthIndex, day))
  if (check.getUTCFullYear() !== year || check.getUTCMonth() !== monthIndex || check.getUTCDate() !== day) {
    return isoDate
  }
  return `${day} ${month} ${match[1]} (UTC)`
}

const dailyBenchmark = evaluation.daily_benchmark
const dailyOff = dailyBenchmark.modes.off
const dailyOn = dailyBenchmark.modes.on

export const LANDING_DAILY_BENCHMARK = {
  dateLabel: formatBenchmarkDateLabel(dailyBenchmark.date),
  resultPath: `/benchmarks/daily/${dailyBenchmark.date}.json`,
  stats: [
    {
      label: `Daily benchmark · ${formatBenchmarkDateLabel(dailyBenchmark.date)}`,
      value: `${dailyOn.recall.caught} / ${dailyOn.recall.total}`,
      accent: true,
      caption: 'Known bugs caught with Bug Bank on — one run of the frozen sample, same reviewer as the Bug Bank off run.',
    },
    {
      label: 'Bug Bank off',
      value: `${dailyOff.recall.caught} / ${dailyOff.recall.total}`,
      caption: 'Known bugs caught on the same sample with Bug Bank off.',
    },
    {
      label: 'Trap false positives',
      value: `${dailyOff.trap_fp_strict.false_positives} → ${dailyOn.trap_fp_strict.false_positives}`,
      caption: `Clean traps flagged (strict), Bug Bank off → on, of ${dailyOff.trap_fp_strict.total}. Mechanism-targeted: ${dailyOff.trap_fp_mechanism_targeted.false_positives} → ${dailyOn.trap_fp_mechanism_targeted.false_positives}.`,
    },
    {
      label: 'Sample size',
      value: `${dailyBenchmark.freeze.sample_count}`,
      caption: `${dailyOff.recall.total} known bugs + ${dailyOff.trap_fp_strict.total} clean traps, frozen before the run.`,
    },
    {
      label: 'Misses',
      value: `${dailyOff.recall.total - dailyOff.recall.caught} → ${dailyOn.recall.total - dailyOn.recall.caught}`,
      caption: 'Known bugs missed, Bug Bank off → on, on the same sample.',
    },
  ] as readonly LandingProofStat[],
  freezeLine: `Frozen ${formatBenchmarkDateLabel(dailyBenchmark.date)} · commit ${dailyBenchmark.freeze.commit.slice(0, 8)} · Bug Patterns Bank ${formatBankCount(dailyBenchmark.freeze.bank_totals.bug)} · Security Patterns Bank ${formatBankCount(dailyBenchmark.freeze.bank_totals.security)} · Outcome Bank ${formatBankCount(dailyBenchmark.freeze.bank_totals.outcome)} · Hard negatives ${dailyBenchmark.freeze.bank_totals.hard_negative == null ? "not reported" : formatBankCount(dailyBenchmark.freeze.bank_totals.hard_negative)} · manifest sha256 ${dailyBenchmark.freeze.sample_manifest_sha256.slice(0, 12)}… · single run per case`,
} as const

export type LandingStoryBlock = Readonly<{
  id: 'zero-noise' | 'security' | 'memory'
  eyebrow: string
  headline: string
  copy: string
  reversed?: boolean
}>

export const LANDING_STORY_BLOCKS: readonly LandingStoryBlock[] = [
  {
    id: 'zero-noise',
    eyebrow: '01 / Citation verification',
    headline: 'Go from a comment to the line it cites.',
    copy: 'AI proposes a finding. MergeVet checks its file and line references against the submitted changes. A matching citation tells you where to look, not whether a bug is certain.',
  },
  {
    id: 'security',
    eyebrow: '02 / Codebase & PoC',
    headline: 'Look beyond the pull request.',
    copy: 'Review a set of project files together with Codebase Audit. For eligible findings, request a separate sandbox check. PoC reports distinguish proven, unproven and inconclusive results. Sign-in required.',
    reversed: true,
  },
  {
    id: 'memory',
    eyebrow: '03 / Feedback',
    headline: 'Give past mistakes a second look.',
    copy: 'Report something a review missed. After a maintainer confirms the issue, it can become a reusable pattern. Related patterns give future reviews context, not a guarantee.',
  },
] as const

export type LandingIntegrationCard = Readonly<{
  id: 'github-app' | 'web-review' | 'local-cli' | 'mcp-agents' | 'rest-api'
  title: string
  description: string
  href: string
  external?: boolean
}>

export const LANDING_INTEGRATIONS: readonly LandingIntegrationCard[] = [
  {
    id: 'github-app',
    title: 'GitHub App',
    description: 'Automatic PR comments',
    href: GITHUB_APP_INSTALL_URL,
    external: true,
  },
  {
    id: 'web-review',
    title: 'Web Review',
    description: 'Paste any PR link',
    href: '/review',
  },
  {
    id: 'local-cli',
    title: 'Local CLI',
    description: 'Review before pushing',
    href: '/docs#cli-sdk-mcp',
  },
  {
    id: 'mcp-agents',
    title: 'MCP for AI Agents',
    description: 'Connect Claude, Cursor & AGY',
    href: '/docs#cli-sdk-mcp',
  },
  {
    id: 'rest-api',
    title: 'Open REST API',
    description: 'Automate in CI/CD',
    href: '/docs#api-reference',
  },
] as const

export type LandingPricingTier = Readonly<{
  id: 'free' | 'pro' | 'team'
  name: string
  badge: string
  price: string
  unit: string
  summary: string
  bullets: readonly string[]
  ctaLabel: string
  ctaHref: string
  ctaExternal?: boolean
  featured?: boolean
  footnotePrefix?: string
  footnoteLinkLabel?: string
  footnoteLinkHref?: string
}>

export const LANDING_PRICING_TIERS: readonly LandingPricingTier[] = [
  {
    id: 'free',
    name: 'Free',
    badge: 'Open Access',
    price: '$0',
    unit: '· 50 reviews / month',
    summary: 'For open-source maintainers and public pull requests.',
    bullets: [
      'Open review at /review before sign-up — 30/hour per IP, shared anonymous budget',
      'Free account: 50 reviews / month with Bug Patterns Bank hints, saved history',
      'Citation checks and browser-based dependency scans',
      'Local CLI, MCP server & Open REST API access',
      'Up to 50 files & 2M characters per pull request',
    ],
    ctaLabel: 'Sign Up Free →',
    ctaHref: '/signup?plan=free',
  },
  {
    id: 'pro',
    name: 'Pro',
    badge: 'Waitlist',
    price: '$15',
    unit: '/ month · 200 reviews',
    summary: 'For engineering teams shipping private repositories.',
    bullets: [
      'Automatic GitHub App reviews on private repositories',
      'Managed LLM inference with priority review queue',
      'Sandbox-verified finding triage (codebase audit + PoC proof, authenticated) with 200 reviews/month of quota',
      '200 reviews / month, full Security Patterns Bank hints, outcome history',
    ],
    ctaLabel: 'Join Pro Waitlist →',
    ctaHref: '/signup?plan=pro',
    featured: true,
    footnotePrefix: 'Already have an account? ',
    footnoteLinkLabel: 'View usage & API keys →',
    footnoteLinkHref: '/settings/billing',
  },
  {
    id: 'team',
    name: 'Team',
    badge: 'Waitlist',
    price: '$30',
    unit: '/ seat / month · 2-seat min',
    summary: 'For scale, compliance, or running in your own cloud.',
    bullets: [
      '500 reviews / seat / month pooled (1,000 minimum)',
      'Bring Your Own Model Keys (BYOK) & private isolated Bug Bank',
      'Custom rate limits, tenant auth & Rust Security Gateway policies',
      'Shared usage across team members',
    ],
    ctaLabel: 'Join Team Waitlist →',
    ctaHref: '/signup?plan=team',
    footnotePrefix: 'Prefer to self-host today? ',
    footnoteLinkLabel: 'Read Self-Hosting Guide →',
    footnoteLinkHref: '/docs#configuration',
  },
] as const

export type LandingFaqItem = Readonly<{
  question: string
  answer: string
}>

export const LANDING_FAQS: readonly LandingFaqItem[] = [
  {
    question: 'How do I get started with MergeVet?',
    answer:
      'Paste a public GitHub pull request URL to open the review form. You can run a review before signing up, subject to shared limits. A free account adds saved history, personal API keys and access to codebase audit + PoC proof for eligible findings.',
  },
  {
    question: 'How does MergeVet avoid false alarms?',
    answer:
      'MergeVet checks references against the submitted code. An AI review can still miss bugs or flag correct code. Check the cited lines and the coverage report before deciding what to change.',
  },
  {
    question: 'Can our team run MergeVet on private repositories?',
    answer:
      'The public URL form is for public pull requests. For private work, use an authorized integration or submit a diff you have permission to share. Check Pricing for plan availability and Privacy for data handling.',
  },
  {
    question: 'How does the Self-Learning Bug Bank improve over time?',
    answer:
      'Maintainers evaluate reported misses before promoting confirmed patterns. Reporting a bug does not automatically add it to the shared library or retrain the model.',
  },
] as const

function bindRouteLink(
  anchor: HTMLAnchorElement,
  href: string,
  onNavigate?: (path: string) => void,
  signal?: AbortSignal,
): void {
  anchor.href = href
  if (!onNavigate) return
  anchor.addEventListener(
    'click',
    (event) => {
      if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) {
        return
      }
      event.preventDefault()
      onNavigate(href)
    },
    { signal },
  )
}

function bindExternalLink(anchor: HTMLAnchorElement, href: string): void {
  anchor.href = href
  anchor.target = '_blank'
  anchor.rel = 'noopener noreferrer'
}

function createShieldIcon(): SVGSVGElement {
  const svg = svgEl('svg', {
    width: '18',
    height: '18',
    viewBox: '0 0 24 24',
    fill: 'none',
    stroke: 'currentColor',
    'stroke-width': '2',
    'stroke-linecap': 'round',
    'stroke-linejoin': 'round',
    'aria-hidden': 'true',
  })
  svg.append(
    svgEl('path', { d: 'M12 3l7 4v5c0 5-3.5 8.5-7 9-3.5-.5-7-4-7-9V7l7-4z' }),
    svgEl('path', { d: 'M12 8v4' }),
    svgEl('circle', { cx: '12', cy: '16', r: '0.8', fill: 'currentColor' }),
  )
  return svg
}

function createBoltIcon(): SVGSVGElement {
  const svg = svgEl('svg', {
    width: '18',
    height: '18',
    viewBox: '0 0 24 24',
    fill: 'none',
    stroke: 'currentColor',
    'stroke-width': '2',
    'stroke-linecap': 'round',
    'stroke-linejoin': 'round',
    'aria-hidden': 'true',
  })
  svg.append(svgEl('path', { d: 'M13 2L4 14h7l-1 8 9-12h-7l1-8z' }))
  return svg
}

function createIntegrationIcon(id: LandingIntegrationCard['id']): SVGSVGElement {
  const svg = svgEl('svg', {
    width: '20',
    height: '20',
    viewBox: '0 0 24 24',
    fill: 'none',
    stroke: 'currentColor',
    'stroke-width': '1.85',
    'stroke-linecap': 'round',
    'stroke-linejoin': 'round',
    'aria-hidden': 'true',
  })
  if (id === 'github-app') {
    svg.append(
      svgEl('circle', { cx: '6', cy: '6', r: '2.5' }),
      svgEl('circle', { cx: '18', cy: '18', r: '2.5' }),
      svgEl('circle', { cx: '6', cy: '18', r: '2.5' }),
      svgEl('path', { d: 'M6 8.5v7' }),
      svgEl('path', { d: 'M18 15.5V9a3 3 0 0 0-3-3h-3.5' }),
    )
    return svg
  }
  if (id === 'web-review') {
    svg.append(
      svgEl('rect', { x: '3', y: '4', width: '18', height: '16', rx: '3' }),
      svgEl('path', { d: 'M3 9h18' }),
      svgEl('path', { d: 'M9 14l2 2 4-4' }),
    )
    return svg
  }
  if (id === 'local-cli') {
    svg.append(
      svgEl('rect', { x: '3', y: '4', width: '18', height: '16', rx: '3' }),
      svgEl('path', { d: 'M8 10l3 2.5L8 15' }),
      svgEl('path', { d: 'M13 15h4' }),
    )
    return svg
  }
  if (id === 'mcp-agents') {
    svg.append(
      svgEl('circle', { cx: '12', cy: '12', r: '3' }),
      svgEl('path', { d: 'M12 3v4' }),
      svgEl('path', { d: 'M12 17v4' }),
      svgEl('path', { d: 'M3 12h4' }),
      svgEl('path', { d: 'M17 12h4' }),
    )
    return svg
  }
  svg.append(
    svgEl('path', { d: 'M8 8l-4 4 4 4' }),
    svgEl('path', { d: 'M16 8l4 4-4 4' }),
    svgEl('path', { d: 'M13.5 5l-3 14' }),
  )
  return svg
}

/* ---------- Section 1: High-Impact PLG Hero ---------- */
function buildHero(signal: AbortSignal, onNavigate?: (path: string) => void): HTMLElement {
  const section = el('section', undefined, 'vf-landing-hero')
  section.setAttribute('aria-label', 'MergeVet overview')

  const container = el('div', undefined, 'vf-landing-container')
  const header = el('div', undefined, 'vf-hero-header')

  const badge = el('div', undefined, 'vf-hero-badge')
  const badgeDot = el('span', undefined, 'vf-hero-badge-dot')
  badgeDot.setAttribute('aria-hidden', 'true')
  const badgeText = el('span', 'AI code review & verification', 'vf-hero-badge-text')
  badge.append(badgeDot, badgeText)

  const h1 = el('h1')
  h1.setAttribute('aria-label', 'Catch the bug before merge.')
  const staticPrefix = el('span', 'Catch the', 'vf-hero-h1-prefix')
  const rotatingSlot = el('span', undefined, 'vf-hero-h1-slot')
  // Reserve the exact rendered width of the widest rotating words via hidden CSS Grid
  // pseudo-elements so surrounding headline words never shift horizontally or vertically.
  const estimateGlyphWidth = (word: string): number =>
    [...word].reduce((sum, ch) => sum + ('ilIjt1.,'.includes(ch) ? 0.32 : 'mwMW'.includes(ch) ? 0.85 : 0.58), 0)
  const rankedWidest = [...new Set(HERO_HEADLINE_SLIDES.map((s) => s.headline))].sort(
    (a, b) => estimateGlyphWidth(b) - estimateGlyphWidth(a) || b.length - a.length,
  )
  rotatingSlot.dataset.sizerA = rankedWidest[0] ?? 'exploit'
  rotatingSlot.dataset.sizerB = rankedWidest[1] ?? rankedWidest[0] ?? 'outage'
  const rotatingWord = el('span', HERO_HEADLINE_SLIDES[0]?.headline ?? 'bug', 'vf-hero-h1-accent vf-hero-h1-rotator')
  rotatingWord.dataset.heroRotateIndex = '0'
  rotatingWord.dataset.heroCapability = HERO_HEADLINE_SLIDES[0]?.capability ?? 'bug-bank'
  rotatingSlot.append(rotatingWord)
  const staticSuffix = el('span', 'before merge.', 'vf-hero-h1-suffix')
  const row2 = el('span', undefined, 'vf-hero-h1-row')
  row2.append(staticPrefix, document.createTextNode(' '), rotatingSlot)
  const line2 = el('span', undefined, 'vf-hero-h1-line2')
  line2.append(row2, document.createTextNode(' '), staticSuffix)
  h1.append(line2)

  const subtitle = el(
    'p',
    'MergeVet reviews GitHub pull requests and checks findings against the changed lines. See the evidence before you decide what to fix.',
    'vf-hero-subtitle',
  )

  // PLG Action Bar: paste any public GitHub PR URL -> navigates to /review?pr=<encoded>
  const form = el('form', undefined, 'vf-hero-plg-form') as HTMLFormElement
  form.id = 'vf-hero-pr-form'
  form.setAttribute('aria-label', 'Review a public GitHub pull request')

  const input = el('input', undefined, 'vf-hero-plg-input') as HTMLInputElement
  input.type = 'text'
  input.inputMode = 'url'
  input.name = 'pr'
  input.placeholder = 'Paste a public GitHub PR URL'
  input.autocomplete = 'off'
  input.spellcheck = false
  input.setAttribute('aria-label', 'Public GitHub pull request URL')

  const submitBtn = el('button', 'Review PR →', 'vf-hero-plg-submit') as HTMLButtonElement
  submitBtn.type = 'submit'

  form.append(input, submitBtn)
  form.addEventListener(
    'submit',
    (event) => {
      event.preventDefault()
      const prValue = input.value.trim()
      const target = prValue ? `/review?pr=${encodeURIComponent(prValue)}` : '/review'
      if (onNavigate) {
        onNavigate(target)
      } else {
        window.location.assign(target)
      }
    },
    { signal },
  )

  const secondaryRow = el('div', undefined, 'vf-hero-secondary-links')
  const sampleLink = el('a', 'Open a sample PR →', 'vf-hero-secondary-link')
  bindRouteLink(sampleLink, `/review?pr=${encodeURIComponent(SAMPLE_PR_URL)}`, onNavigate, signal)

  const benchLink = el('a', 'See benchmarks →', 'vf-hero-secondary-link')
  bindRouteLink(benchLink, '/eval', onNavigate, signal)

  const sep1 = el('span', '·', 'vf-hero-secondary-sep')
  sep1.setAttribute('aria-hidden', 'true')
  secondaryRow.append(sampleLink, sep1, benchLink)
  header.append(badge, h1, subtitle, form, secondaryRow)

  // ONE Clean, Elevated Hero Product Preview Card (zero code blocks, human-readable alerts)
  const previewShell = el('div', undefined, 'vf-hero-preview-shell')
  previewShell.dataset.reveal = ''

  const previewCard = el('div', undefined, 'vf-hero-preview-card')
  previewCard.setAttribute('aria-label', 'Example MergeVet pull request summary')

  const topbar = el('div', undefined, 'vf-preview-topbar')
  const titleGroup = el('div', undefined, 'vf-preview-title-group')
  const dots = el('span', undefined, 'vf-preview-dots')
  dots.setAttribute('aria-hidden', 'true')
  dots.append(el('span'), el('span'), el('span'))
  titleGroup.append(
    dots,
    el('span', 'Illustrative review', 'vf-preview-pr-pill'),
  )

  const readyPill = el('span', undefined, 'vf-preview-ready-pill')
  const readyDot = el('span', undefined, 'vf-preview-ready-dot')
  readyDot.setAttribute('aria-hidden', 'true')
  readyPill.append(readyDot, document.createTextNode('Citations checked'))
  topbar.append(titleGroup, readyPill)

  const statsStrip = el('div', undefined, 'vf-preview-stats')
  const previewStats: readonly { value: string; label: string; emerald?: boolean }[] = [
    { value: '2', label: 'Matched', emerald: true },
    { value: '0', label: 'Dropped' },
    { value: '100%', label: 'Checked', emerald: true },
  ]
  for (const stat of previewStats) {
    const cell = el('div', undefined, 'vf-preview-stat')
    cell.append(
      el('span', stat.value, stat.emerald ? 'vf-preview-stat-value is-emerald' : 'vf-preview-stat-value'),
      el('span', stat.label, 'vf-preview-stat-label'),
    )
    statsStrip.append(cell)
  }

  const alertsWrap = el('div', undefined, 'vf-preview-alerts')
  const alerts: readonly {
    severity: 'high' | 'medium'
    meta: string
    title: string
    impact: string
  }[] = [
    {
      severity: 'high',
      meta: 'checkout.ts · line 42',
      title: 'Discount applied twice',
      impact: 'The subtotal already includes the discount.',
    },
    {
      severity: 'medium',
      meta: 'receipt.ts · line 18',
      title: 'Receipt shows the wrong currency',
      impact: 'Use the order currency instead of the store default.',
    },
  ]

  for (const item of alerts) {
    const row = el('div', undefined, 'vf-preview-alert')
    const left = el('div', undefined, 'vf-preview-alert-left')
    const iconBox = el('span', undefined, `vf-preview-alert-icon is-${item.severity}`)
    iconBox.append(item.severity === 'high' ? createShieldIcon() : createBoltIcon())

    const copy = el('div', undefined, 'vf-preview-alert-copy')
    copy.append(
      el('p', item.meta, `vf-preview-alert-meta is-${item.severity}`),
      el('h2', item.title, 'vf-preview-alert-title'),
      el('p', item.impact, 'vf-preview-alert-impact'),
    )
    left.append(iconBox, copy)
    row.append(left, el('span', 'Verified ✓', 'vf-verified-pill'))
    alertsWrap.append(row)
  }

  const cardFooter = el('div', undefined, 'vf-preview-footer')
  const footerDot = el('span', undefined, 'vf-preview-ready-dot')
  footerDot.setAttribute('aria-hidden', 'true')
  cardFooter.append(
    footerDot,
    document.createTextNode('Example only · Verification checks the cited lines, not the fix.'),
  )

  previewCard.append(topbar, statsStrip, alertsWrap, cardFooter)
  previewShell.append(previewCard)
  container.append(header, previewShell)
  section.append(container)
  mountHeroBackdrop(section, {
    signal,
    palette: {
      lineBaseHex: 0x312b21,
      lineCrestHex: 0x80652c,
      sweepHex: 0xeab308,
      nodeNeutralHex: 0x857958,
      nodeAccentHex: 0xeab308,
      nodeAnchorHex: 0xffd65c,
    },
  })
  return section
}

/* ---------- Section 2: Giant-Typography Proof Band ---------- */
function buildProofBand(signal: AbortSignal, onNavigate?: (path: string) => void): HTMLElement {
  const section = el('section', undefined, 'vf-proof-band')
  section.id = 'benchmarks'
  section.setAttribute('aria-label', 'Benchmark snapshot')

  const container = el('div', undefined, 'vf-landing-container')
  const head = el('div', undefined, 'vf-evidence-head')
  const report = el('a', 'Full results & methodology →', 'vf-landing-inline-link')
  bindRouteLink(report, '/eval', onNavigate, signal)
  head.append(el('h2', 'What the tests caught.'), report)
  const strip = el('div', undefined, 'vf-proof-strip')

  for (const item of LANDING_PROOF_STATS) {
    const col = el('div', undefined, 'vf-proof-item')
    col.dataset.reveal = ''
    const numEl = el('p', item.value, item.accent ? 'vf-proof-number is-accent' : 'vf-proof-number')
    col.append(el('p', item.label, 'vf-proof-label'), numEl, el('p', item.caption, 'vf-proof-caption'))
    strip.append(col)
  }

  const dailyBlock = el('div', undefined, 'vf-daily-bench')
  dailyBlock.dataset.reveal = ''
  const dailyGrid = el('div', undefined, 'vf-daily-grid')
  for (const item of LANDING_DAILY_BENCHMARK.stats) {
    const col = el('div', undefined, 'vf-daily-item')
    col.append(
      el('p', item.label, 'vf-proof-label'),
      el('p', item.value, item.accent ? 'vf-proof-number is-accent' : 'vf-proof-number'),
      el('p', item.caption, 'vf-proof-caption'),
    )
    dailyGrid.append(col)
  }
  const dailyNote = el('p', undefined, 'vf-daily-freeze')
  const datedResult = el('a', 'Dated result JSON ↗', 'vf-landing-inline-link')
  bindExternalLink(datedResult, LANDING_DAILY_BENCHMARK.resultPath)
  dailyNote.append(
    document.createTextNode(`${LANDING_DAILY_BENCHMARK.freezeLine} · `),
    datedResult,
  )
  dailyBlock.append(dailyGrid, dailyNote)

  const { audit_date_label, model, commit } = evaluation.snapshot
  const note = el('p', undefined, 'vf-evidence-note')
  const pr = el('a', `PR #${firstCatch.pr_number} ↗`, 'vf-landing-inline-link')
  bindExternalLink(pr, `${GITHUB_REPO_URL}/pull/${firstCatch.pr_number}`)
  const build = el('a', `Build ${commit} ↗`, 'vf-landing-inline-link')
  bindExternalLink(build, `${GITHUB_REPO_URL}/commit/${commit}`)
  note.append(
    document.createTextNode(`Earlier snapshot (${audit_date_label}): ${model} · `), pr, document.createTextNode(' · '), build,
    document.createTextNode(' · These are separate tests, not an overall accuracy score.'),
  )
  const details = el('details', undefined, 'vf-replay-details')
  details.append(el('summary', 'Compare all replay runs'))
  for (const run of evaluation.held_out_replay.runs) {
    const row = el('div', undefined, 'vf-replay-row')
    const meter = el('meter') as HTMLMeterElement
    meter.setAttribute('aria-label', run.label)
    meter.max = run.total
    meter.value = run.caught
    row.append(el('span', run.label), meter, el('strong', `${run.caught} / ${run.total}`))
    details.append(row)
  }
  details.append(el('p', evaluation.held_out_replay.selection_method, 'vf-evidence-note'))
  container.append(
    el('p', `Internal benchmark · ${LANDING_DAILY_BENCHMARK.dateLabel}`, 'vf-landing-eyebrow'),
    head, dailyBlock, strip, note, details,
  )
  section.append(container)
  return section
}


/* ---------- Section 2b: Live Bank Stats (Bug Patterns Bank + Security Patterns Bank) ---------- */
// Aggregate counts only, served by /v1/open/bank-stats. The security bank
// lives in a private repository; only its signed aggregate snapshot reaches
// the platform, so pattern contents are never published here.
type BankCardHandle<TAgg> = Readonly<{
  card: HTMLElement
  setLoading: () => void
  fill: (agg: TAgg) => void
  fail: () => void
}>

function createBankStatCard<TAgg extends { available: boolean; total: number }>(
  title: string,
  summary: string,
  onRetry: () => void,
  buildItems: (agg: TAgg) => readonly (readonly [string, string])[],
  extra: Readonly<{ outcome?: boolean }> = {},
): BankCardHandle<TAgg> {
  const card = el('article', undefined, 'vf-bank-stat-card')
  card.dataset.reveal = ''
  if (extra.outcome) card.dataset.outcomeBankCard = 'true'
  const totalEl = el('p', 'Loading…', 'vf-bank-stat-total is-loading')
  totalEl.setAttribute('role', 'status')
  const retryBtn = el('button', 'Retry', 'vf-bank-stat-retry') as HTMLButtonElement
  retryBtn.type = 'button'
  retryBtn.hidden = true
  retryBtn.addEventListener('click', onRetry)
  const rows = el('ul', undefined, 'vf-bank-stat-rows')
  const detail = el('details') as HTMLDetailsElement
  detail.open = true
  detail.hidden = true
  detail.append(el('summary', summary), rows)
  card.append(el('span', title, 'vf-bank-stat-kicker'), totalEl, retryBtn, detail)

  const setLoading = (): void => {
    card.setAttribute('aria-busy', 'true')
    totalEl.textContent = 'Loading…'
    totalEl.classList.add('is-loading')
    totalEl.classList.remove('is-unavailable')
    detail.hidden = true
    retryBtn.hidden = true
  }
  const fail = (): void => {
    card.setAttribute('aria-busy', 'false')
    totalEl.textContent = 'Not available'
    totalEl.classList.remove('is-loading')
    totalEl.classList.add('is-unavailable')
    detail.hidden = true
    retryBtn.hidden = false
  }
  const fill = (agg: TAgg): void => {
    if (!agg.available) {
      fail()
      return
    }
    card.setAttribute('aria-busy', 'false')
    totalEl.textContent = formatBankCount(agg.total)
    totalEl.classList.remove('is-loading', 'is-unavailable')
    retryBtn.hidden = true
    detail.hidden = false
    rows.replaceChildren(
      ...buildItems(agg).map(([k, v]) => {
        const li = el('li')
        li.append(el('span', k), el('strong', v))
        return li
      }),
    )
  }
  setLoading()
  return { card, setLoading, fill, fail }
}

function bankStatCard(title: string, onRetry: () => void): BankCardHandle<BankAggregate> {
  return createBankStatCard<BankAggregate>(title, 'Index & categories', onRetry, (agg) => {
    const items: (readonly [string, string])[] = [
      ['Index coverage', agg.coverage || `${agg.indexed}/${agg.index_total}`],
    ]
    if (agg.wave_count > 0) items.push(['Curation waves', String(agg.wave_count)])
    items.push(['Top categories', ''])
    for (const [cat, n] of categoriesWithRemainder(agg, 6)) {
      items.push([cat, formatBankCount(n)])
    }
    if (typeof agg.updated_at === 'string' && agg.updated_at.length > 0) {
      items.push(['Updated', agg.updated_at.slice(0, 10)])
    }
    return items
  })
}

function outcomeBankStatCard(onRetry: () => void): BankCardHandle<OutcomeBankAggregate> {
  return createBankStatCard<OutcomeBankAggregate>(
    'Recorded outcomes',
    'Outcome breakdown',
    onRetry,
    (agg) => {
      const items: (readonly [string, string])[] = [
        ['Acceptance rate', formatAcceptanceRate(agg)],
        ...outcomeDispositionRows(agg),
      ]
      const catRows = outcomeCategoriesWithRemainder(agg, 4)
      if (catRows.length > 0) {
        items.push(['Top categories + remainder', ''])
        for (const [cat, n] of catRows) {
          items.push([cat, formatBankCount(n)])
        }
      }
      const langRow = outcomeLanguageRow(agg)
      if (langRow) items.push(langRow)
      if (typeof agg.updated_at === 'string' && agg.updated_at.length > 0) {
        items.push(['Updated', agg.updated_at.slice(0, 10)])
      }
      return items
    },
    { outcome: true },
  )
}

function buildBankStatsSection(signal: AbortSignal): HTMLElement {
  const section = el('section', undefined, 'vf-bank-stats')
  section.id = 'banks'
  section.setAttribute('aria-label', 'Bug Patterns Bank, Security Patterns Bank, and Outcome Bank statistics')
  const container = el('div', undefined, 'vf-landing-container')
  const head = el('div', undefined, 'vf-evidence-head')
  const source = el('a', 'View source data ↗', 'vf-landing-inline-link')
  bindExternalLink(source, BANK_STATS_URL)
  head.append(el('h2', 'The patterns behind a review.'), source)
  const sub = el(
    'p',
    'The Bug Bank and Security Bank contain curated patterns. The Outcome Bank records what happened to findings. These are library and feedback counts, not customers or bugs caught.',
    'vf-bank-stats-sub',
  )
  const grid = el('div', undefined, 'vf-bank-stats-grid')
  const status = el('p', 'Loading public data…', 'vf-landing-eyebrow vf-bank-stats-status')
  status.setAttribute('role', 'status')
  let loadGeneration = 0
  const load = (refresh = false): void => {
    loadGeneration += 1
    const generation = loadGeneration
    bug.setLoading()
    sec.setLoading()
    out.setLoading()
    status.textContent = 'Loading public data…'
    void fetchBankStats(signal, { refresh }).then((stats) => {
      if (signal.aborted || generation !== loadGeneration) return
      if (!stats) {
        status.textContent = 'Public API · Data unavailable — use Retry to try again'
        bug.fail()
        sec.fail()
        out.fail()
        return
      }
      status.textContent = `Public API · ${stats.generated_at ? stats.generated_at.slice(0, 10) : 'Aggregate counts'}`
      bug.fill(stats.bug_bank)
      sec.fill(stats.security_bank)
      if (stats.outcome_bank) {
        out.fill(stats.outcome_bank)
      } else {
        out.fail()
      }
    })
  }
  const bug = bankStatCard('Bug patterns', () => load(true))
  const sec = bankStatCard('Security patterns', () => load(true))
  const out = outcomeBankStatCard(() => load(true))
  grid.append(bug.card, sec.card, out.card)
  container.append(status, head, sub, grid)
  section.append(container)
  load()
  return section
}

/* ---------- Section 3: 3 Editorial Product Story Blocks ---------- */
function buildNoiseComparisonVisual(): HTMLElement {
  const stage = el('div', undefined, 'vf-visual-stage vf-visual-noise-compare')
  const stack = el('div', undefined, 'vf-noise-compare')

  const beforeCard = el('div', undefined, 'vf-noise-card is-before')
  const beforeHead = el('div', undefined, 'vf-noise-head')
  beforeHead.append(
    el('span', 'Suggested finding', 'vf-noise-name'),
    el('span', 'No match', 'vf-noise-badge is-ignored'),
  )
  const beforeMetrics = el('div', undefined, 'vf-noise-metrics')
  beforeMetrics.append(el('span', 'checkout.ts:84 · Outside the submitted diff'))
  const beforeBars = el('div', undefined, 'vf-noise-bars')
  beforeBars.setAttribute('aria-hidden', 'true')
  for (let i = 0; i < 6; i += 1) {
    beforeBars.append(el('span', undefined, 'vf-noise-bar is-muted'))
  }
  beforeCard.append(beforeHead, beforeMetrics, beforeBars)

  const afterCard = el('div', undefined, 'vf-noise-card is-after')
  const afterHead = el('div', undefined, 'vf-noise-head')
  afterHead.append(
    el('span', 'Citation checked', 'vf-noise-name'),
    el('span', 'Matched', 'vf-noise-badge is-fixed'),
  )
  const afterMetrics = el('div', undefined, 'vf-noise-metrics')
  afterMetrics.append(el('span', 'checkout.ts:42 · Changed line found'))
  const afterBars = el('div', undefined, 'vf-noise-bars')
  afterBars.setAttribute('aria-hidden', 'true')
  afterBars.append(el('span', undefined, 'vf-noise-bar is-clean'))
  afterCard.append(afterHead, afterMetrics, afterBars)

  stack.append(beforeCard, afterCard)
  stage.append(stack)
  return stage
}

function buildSecurityRingVisual(): HTMLElement {
  const stage = el('div', undefined, 'vf-visual-stage vf-visual-security-card')
  const layout = el('div', undefined, 'vf-security-visual')

  const ringWrap = el('div', undefined, 'vf-security-ring-wrap')
  const svg = svgEl('svg', {
    class: 'vf-security-ring-svg',
    viewBox: '0 0 140 140',
    role: 'img',
    'aria-label': 'Illustrative scan progress',
  })

  const defs = svgEl('defs')
  const grad = svgEl('linearGradient', { id: 'vf-sec-ring-grad', x1: '0%', y1: '0%', x2: '100%', y2: '100%' })
  grad.append(
    svgEl('stop', { offset: '0%', 'stop-color': 'var(--progress-highlight)' }),
    svgEl('stop', { offset: '100%', 'stop-color': 'var(--progress-deep)' }),
  )
  defs.append(grad)
  svg.append(defs)

  svg.append(
    svgEl('circle', {
      class: 'vf-security-hud-orbit',
      cx: '70',
      cy: '70',
      r: '65',
      fill: 'none',
      stroke: 'var(--status-ok-border)',
      'stroke-width': '1.25',
      'stroke-dasharray': '4 7',
    }),
  )
  svg.append(
    svgEl('circle', {
      cx: '70',
      cy: '70',
      r: '56',
      fill: 'none',
      stroke: 'rgba(255,255,255,0.08)',
      'stroke-width': '10',
    }),
  )
  svg.append(
    svgEl('circle', {
      class: 'vf-security-ring-progress',
      cx: '70',
      cy: '70',
      r: '56',
      fill: 'none',
      stroke: 'url(#vf-sec-ring-grad)',
      'stroke-width': '10',
      'stroke-linecap': 'round',
      'stroke-dasharray': '351.86',
      'stroke-dashoffset': '0',
      transform: 'rotate(-90 70 70)',
    }),
  )

  const ringCenter = el('div', undefined, 'vf-security-ring-center')
  ringCenter.append(
    el('span', '100%', 'vf-security-ring-score'),
    el('span', 'Complete', 'vf-security-ring-label'),
  )
  ringWrap.append(svg, ringCenter)

  const checksList = el('ul', undefined, 'vf-security-checks')
  for (const label of ['Files processed', 'Findings grouped', 'Report prepared']) {
    const li = el('li', undefined, 'vf-security-check-row')
    li.append(el('span', label), el('span', '✓', 'vf-security-check-mark'))
    checksList.append(li)
  }

  layout.append(ringWrap, checksList)
  stage.append(layout)
  return stage
}

function buildGrowthChartVisual(): HTMLElement {
  const stage = el('div', undefined, 'vf-visual-stage vf-visual-growth-card')

  const head = el('div', undefined, 'vf-growth-head')
  head.append(
    el('span', 'Pattern library', 'vf-growth-title'),
    el('span', 'Curated Patterns', 'vf-growth-pill'),
  )

  const svg = svgEl('svg', {
    class: 'vf-growth-svg',
    viewBox: '0 0 360 148',
    role: 'img',
    'aria-label': 'Upward growth curve of curated bug patterns',
  })

  const defs = svgEl('defs')
  const areaGrad = svgEl('linearGradient', { id: 'vf-growth-area', x1: '0%', y1: '0%', x2: '0%', y2: '100%' })
  areaGrad.append(
    svgEl('stop', { offset: '0%', 'stop-color': 'var(--status-ok)', 'stop-opacity': '0.32' }),
    svgEl('stop', { offset: '100%', 'stop-color': 'var(--status-ok)', 'stop-opacity': '0.0' }),
  )
  const lineGrad = svgEl('linearGradient', { id: 'vf-growth-line', x1: '0%', y1: '0%', x2: '100%', y2: '0%' })
  lineGrad.append(
    svgEl('stop', { offset: '0%', 'stop-color': 'var(--progress-deep)' }),
    svgEl('stop', { offset: '55%', 'stop-color': 'var(--status-ok)' }),
    svgEl('stop', { offset: '100%', 'stop-color': 'var(--progress-highlight)' }),
  )
  defs.append(areaGrad, lineGrad)
  svg.append(defs)

  for (const y of ['34', '74', '114']) {
    svg.append(
      svgEl('line', {
        x1: '12',
        y1: y,
        x2: '348',
        y2: y,
        stroke: 'rgba(255,255,255,0.06)',
        'stroke-width': '1',
      }),
    )
  }

  svg.append(
    svgEl('path', {
      d: 'M 14 128 C 76 122, 118 104, 174 82 C 232 60, 280 42, 342 22 L 342 138 L 14 138 Z',
      fill: 'url(#vf-growth-area)',
    }),
  )
  svg.append(
    svgEl('path', {
      class: 'vf-growth-curve-path',
      d: 'M 14 128 C 76 122, 118 104, 174 82 C 232 60, 280 42, 342 22',
      fill: 'none',
      stroke: 'url(#vf-growth-line)',
      'stroke-width': '3',
      'stroke-linecap': 'round',
      pathLength: '100',
      'stroke-dasharray': '100',
      'stroke-dashoffset': '0',
    }),
  )
  svg.append(
    svgEl('circle', { cx: '72', cy: '116', r: '4', fill: 'var(--progress-deep)' }),
    svgEl('circle', { cx: '192', cy: '74', r: '4.5', fill: 'var(--status-ok)' }),
    svgEl('circle', { class: 'vf-growth-peak-ripple', cx: '342', cy: '22', r: '9', fill: 'var(--status-ok-border)' }),
    svgEl('circle', { class: 'vf-growth-tracer-dot', cx: '342', cy: '22', r: '5', fill: 'var(--progress-highlight)' }),
  )

  const milestones = el('div', undefined, 'vf-growth-milestones')
  const steps: readonly [string, string][] = [
    ['1', 'Catch'],
    ['2', 'Learn'],
    ['3', 'Reuse'],
  ]
  for (const [num, label] of steps) {
    const node = el('div', undefined, 'vf-growth-node')
    node.append(el('span', num, 'vf-growth-node-step'), el('span', label))
    milestones.append(node)
  }

  stage.append(head, svg, milestones)
  return stage
}

function buildProductStories(signal: AbortSignal, onNavigate?: (path: string) => void): HTMLElement {
  const section = el('section', undefined, 'vf-landing-section vf-stories-section')
  section.id = 'product'
  section.setAttribute('aria-label', 'How MergeVet works')

  const container = el('div', undefined, 'vf-landing-container')
  const stack = el('div', undefined, 'vf-stories-stack')
  const destinations = {
    'zero-noise': [['Read the docs', '/docs']],
    security: [['Codebase Audit', '/audit'], ['PoC reports', '/poc']],
    memory: [['Report a miss', '/support']],
  } as const

  for (const story of LANDING_STORY_BLOCKS) {
    const row = el('div', undefined, story.reversed ? 'vf-story-row is-reversed' : 'vf-story-row')
    row.dataset.reveal = ''

    const copy = el('div', undefined, 'vf-story-copy')
    copy.append(
      el('p', story.eyebrow, 'vf-landing-eyebrow'),
      el('h2', story.headline),
      el('p', story.copy),
    )

    const visual = el('div', undefined, 'vf-story-visual')
    const links = el('div', undefined, 'vf-story-links')
    for (const [label, href] of destinations[story.id]) {
      const link = el('a', `${label} →`, 'vf-landing-inline-link')
      bindRouteLink(link, href, onNavigate, signal)
      links.append(link)
    }
    copy.append(links)
    if (story.id === 'zero-noise') {
      visual.append(buildNoiseComparisonVisual())
    } else if (story.id === 'security') {
      visual.append(buildSecurityRingVisual())
    } else {
      visual.append(buildGrowthChartVisual())
    }

    visual.append(el('p', 'Workflow illustration', 'vf-illustration-caption'))
    row.append(copy, visual)
    stack.append(row)
  }

  container.append(stack)
  section.append(container)
  return section
}

/* ---------- Section 4: Built for Your Existing Workflow (Zero Code) ---------- */
function buildWorkflowSection(signal: AbortSignal, onNavigate?: (path: string) => void): HTMLElement {
  const section = el('section', undefined, 'vf-landing-section vf-workflow-section')
  section.id = 'docs'
  section.setAttribute('aria-label', 'Workflow integrations')

  const container = el('div', undefined, 'vf-landing-container')
  const head = el('div', undefined, 'vf-landing-section-head vf-section-head-center')
  head.dataset.reveal = ''
  head.append(
    el('p', 'WORKFLOW', 'vf-landing-eyebrow'),
    el('h2', 'Built for your existing workflow'),
    el('p', 'Connect MergeVet wherever your team reviews code — from GitHub pull requests to AI coding agents.'),
  )

  const grid = el('div', undefined, 'vf-integration-grid')
  for (const item of LANDING_INTEGRATIONS) {
    const card = el('a', undefined, 'vf-integration-card')
    card.dataset.reveal = ''
    if (item.external) {
      bindExternalLink(card, item.href)
    } else {
      bindRouteLink(card, item.href, onNavigate, signal)
    }
    const iconWrap = el('span', undefined, 'vf-integration-icon')
    iconWrap.append(createIntegrationIcon(item.id))

    const textWrap = el('div')
    textWrap.append(
      el('h3', item.title, 'vf-integration-title'),
      el('p', item.description, 'vf-integration-desc'),
    )
    card.append(iconWrap, textWrap)
    grid.append(card)
  }

  const footer = el('div', undefined, 'vf-workflow-footer')
  const docsBtn = el('a', 'Explore Developer Docs →', 'vf-landing-btn vf-landing-btn-secondary vf-landing-btn-pill')
  bindRouteLink(docsBtn, '/docs', onNavigate, signal)
  footer.append(docsBtn)

  container.append(head, grid, footer)
  section.append(container)
  return section
}

/* ---------- Section 5: Commercial 3-Tier Pricing + Roadmap Strip ---------- */
function buildPricingSection(signal: AbortSignal, onNavigate?: (path: string) => void): HTMLElement {
  const section = el('section', undefined, 'vf-landing-section vf-pricing-section')
  section.id = 'pricing'
  section.setAttribute('aria-label', 'Pricing plans')

  const container = el('div', undefined, 'vf-landing-container')
  const head = el('div', undefined, 'vf-landing-section-head vf-section-head-center')
  head.dataset.reveal = ''
  head.append(
    el('p', 'PRICING', 'vf-landing-eyebrow'),
    el('h2', 'Start free in seconds. Scale with your team.'),
    el(
      'p',
      'Try a public pull request free without signing up. Pro and Team are waitlist plans, not paid subscriptions available today.',
    ),
  )

  const grid = el('div', undefined, 'vf-pricing-grid-3')
  for (const tier of LANDING_PRICING_TIERS) {
    const card = el('article', undefined, tier.featured ? 'vf-pricing-card is-featured' : 'vf-pricing-card')
    card.dataset.reveal = ''

    const top = el('div', undefined, 'vf-pricing-card-top')
    top.append(
      el('h3', tier.name, 'vf-pricing-tier-name'),
      el('span', tier.badge, 'vf-pricing-badge'),
    )

    const priceRow = el('div', undefined, 'vf-pricing-price-row')
    priceRow.append(
      el('span', tier.price, 'vf-pricing-price'),
      el('span', tier.unit, 'vf-pricing-unit'),
    )

    const summary = el('p', tier.summary, 'vf-pricing-summary')

    const list = el('ul', undefined, 'vf-pricing-bullets')
    for (const bullet of tier.bullets) {
      list.append(el('li', bullet))
    }

    const ctaStack = el('div', undefined, 'vf-pricing-cta-stack')
    const cta = el(
      'a',
      tier.ctaLabel,
      tier.featured
        ? 'vf-landing-btn vf-landing-btn-primary vf-landing-btn-pill'
        : 'vf-landing-btn vf-landing-btn-secondary vf-landing-btn-pill',
    )
    if (tier.ctaExternal) {
      bindExternalLink(cta, tier.ctaHref)
    } else {
      bindRouteLink(cta, tier.ctaHref, onNavigate, signal)
    }
    ctaStack.append(cta)

    if (tier.footnotePrefix && tier.footnoteLinkLabel && tier.footnoteLinkHref) {
      const note = el('p', undefined, 'vf-pricing-footnote')
      note.append(document.createTextNode(tier.footnotePrefix))
      const noteLink = el('a', tier.footnoteLinkLabel)
      bindRouteLink(noteLink, tier.footnoteLinkHref, onNavigate, signal)
      note.append(noteLink)
      ctaStack.append(note)
    }

    card.append(top, priceRow, summary, list, ctaStack)
    grid.append(card)
  }

  const subfooter = el('div', undefined, 'vf-pricing-subfooter')
  const fullPricingLink = el('a', 'View full pricing & backend limits →', 'vf-landing-inline-link')
  bindRouteLink(fullPricingLink, '/pricing', onNavigate, signal)
  subfooter.append(fullPricingLink)

  // Shortcuts do not imply every feature is included in every plan.
  const roadmapBar = el('div', undefined, 'vf-roadmap-bar')
  roadmapBar.setAttribute('aria-label', 'Dashboard shortcuts')
  roadmapBar.append(el('span', 'Explore the dashboard:', 'vf-roadmap-label'))

  const roadmapItems: readonly { label: string; href: string }[] = [
    { label: 'Triage', href: '/triage' },
    { label: 'Automations', href: '/automations' },
    { label: 'Slack Bot', href: '/slack' },
    { label: 'Analytics', href: '/analytics' },
  ]
  for (const item of roadmapItems) {
    const pill = el('a', undefined, 'vf-roadmap-pill')
    bindRouteLink(pill, item.href, onNavigate, signal)
    pill.textContent = item.label
    roadmapBar.append(pill)
  }

  container.append(head, grid, subfooter, roadmapBar)
  section.append(container)
  return section
}

/* ---------- Section 6: Concise Human FAQ + Dramatic Final CTA Banner ---------- */
function buildTrustSection(signal: AbortSignal, onNavigate?: (path: string) => void): HTMLElement {
  const section = el('section', undefined, 'vf-landing-section vf-trust')
  section.id = 'trust'
  const container = el('div', undefined, 'vf-landing-container')
  const intro = el('div')
  intro.append(
    el('p', 'About MergeVet', 'vf-landing-eyebrow'),
    el('h2', 'Know where your code goes.'),
    el('p', 'MergeVet is an AI code review tool from SIERA Labs. Reviews can send code to model providers. Check what is shared before submitting private work.', 'vf-bank-stats-sub'),
  )
  const links = el('div', undefined, 'vf-trust-links')
  for (const [label, href] of [
    ['Privacy & data handling', '/privacy'],
    ['Technical limitations', '/docs#limitations'],
    ['Contact & support', '/support'],
    ['SIERA Labs', SIERA_LABS_URL],
  ]) {
    const external = href === SIERA_LABS_URL
    const link = el('a', label)
    const arrow = el('span', external ? '↗' : '→')
    arrow.setAttribute('aria-hidden', 'true')
    link.append(arrow)
    if (external) bindExternalLink(link, href)
    else bindRouteLink(link, href, onNavigate, signal)
    links.append(link)
  }
  container.append(intro, links)
  section.append(container)
  return section
}

function buildFaqSection(): HTMLElement {
  const faqSection = el('section', undefined, 'vf-landing-section vf-faq-section')
  faqSection.id = 'faq'
  faqSection.setAttribute('aria-label', 'Frequently asked questions')

  const faqContainer = el('div', undefined, 'vf-landing-container')
  const faqHead = el('div', undefined, 'vf-landing-section-head vf-section-head-center')
  faqHead.dataset.reveal = ''
  faqHead.append(
    el('p', 'QUESTIONS', 'vf-landing-eyebrow'),
    el('h2', 'Frequently asked questions'),
  )

  const faqList = el('div', undefined, 'vf-landing-faq-list')
  LANDING_FAQS.forEach((item, index) => {
    const details = el('details', undefined, 'vf-faq-item')
    if (index === 0) details.open = true
    details.append(el('summary', item.question), el('p', item.answer, 'vf-faq-answer'))
    faqList.append(details)
  })
  faqContainer.append(faqHead, faqList)
  faqSection.append(faqContainer)
  return faqSection
}

function buildFinalCta(signal: AbortSignal, onNavigate?: (path: string) => void): HTMLElement {
  const ctaSection = el('section', undefined, 'vf-final-cta-section')
  ctaSection.setAttribute('aria-label', 'Get started with MergeVet')

  const ctaContainer = el('div', undefined, 'vf-landing-container')
  const ctaCard = el('div', undefined, 'vf-final-cta-card')
  ctaCard.dataset.reveal = ''
  ctaCard.append(
    el('h2', 'Ready to ship cleaner code?'),
    el('p', 'Start with a public pull request, or install the GitHub App for your repository.'),
  )

  const actions = el('div', undefined, 'vf-final-cta-actions')
  const primary = el('a', 'Review a PR →', 'vf-landing-btn vf-landing-btn-primary vf-landing-btn-pill')
  bindRouteLink(primary, '/review', onNavigate, signal)

  const secondary = el('a', 'Install GitHub App ↗', 'vf-landing-btn vf-landing-btn-secondary vf-landing-btn-pill')
  bindExternalLink(secondary, GITHUB_APP_INSTALL_URL)

  actions.append(primary, secondary)
  ctaCard.append(actions)
  ctaContainer.append(ctaCard)
  ctaSection.append(ctaContainer)

  return ctaSection
}

let activePopstateHandler: (() => void) | undefined
let activeMountController: AbortController | undefined

export function truncateNotFoundPath(requestedPath: string, maxCodePoints = 160): string {
  const codePoints = Array.from(requestedPath)
  if (codePoints.length <= maxCodePoints) return requestedPath
  const prefixLength = Math.max(0, maxCodePoints - 3)
  return `${codePoints.slice(0, prefixLength).join('')}…`
}

export type MountLandingOptions = Readonly<{
  onNavigate?: (path: string) => void
  onRegisterRouteUpdater?: (updater: (nextRoute: LandingRoute) => void) => void
}>

export function mountLandingPage(
  root: HTMLElement,
  route: LandingRoute,
  options: MountLandingOptions = {},
): () => void {
  installLandingStyle()
  document.title = 'MergeVet — AI Code Review & Verification'

  if (activeMountController) {
    activeMountController.abort()
  }
  const controller = new AbortController()
  activeMountController = controller
  const mountSignal = controller.signal

  if (activePopstateHandler) {
    window.removeEventListener('popstate', activePopstateHandler)
    activePopstateHandler = undefined
  }

  const wrapper = el('div', undefined, 'vf-landing-root')
  const main = el('main', undefined, 'vf-landing-main')

  const notFoundContainer = el('div', undefined, 'vf-landing-container')
  const notFoundBanner = el('div', undefined, 'vf-landing-notfound')
  notFoundBanner.setAttribute('role', 'status')

  function updateNotFoundBanner(show: boolean, requestedPath: string): void {
    notFoundBanner.replaceChildren()
    notFoundBanner.hidden = !show
    if (!show) return
    const displayPath = truncateNotFoundPath(requestedPath)
    notFoundBanner.append(
      el('strong', 'Page not found'),
      document.createTextNode(
        `No page matches "${displayPath}". Explore MergeVet below or start a verified pull request review.`,
      ),
    )
  }

  updateNotFoundBanner(route.notFound, route.pathname)
  notFoundContainer.append(notFoundBanner)

  const currentNavPath = (pathname: string): string => {
    const hash =
      typeof window !== 'undefined' && typeof window.location?.hash === 'string' ? window.location.hash : ''
    return `${pathname}${hash}`
  }

  const handleInPageSection = (section: LandingSection | undefined, targetPath: string): void => {
    if (window.location.pathname !== targetPath || window.location.hash !== '') {
      window.history.pushState(null, '', targetPath)
    }
    syncPublicNavActive(header, currentNavPath(window.location.pathname))
    updateNotFoundBanner(false, targetPath)
    if (section) {
      scrollToSection(section, true, true)
    } else {
      window.scrollTo({ top: 0, behavior: prefersReducedMotion() ? 'auto' : 'smooth' })
    }
  }

  const header = createPublicHeader({
    activePath: currentNavPath(route.pathname),
    signal: mountSignal,
    onNavigate: options.onNavigate,
    onBrandClick: () => {
      handleInPageSection(undefined, '/')
      return true
    },
  })

  main.append(
    notFoundContainer,
    buildHero(mountSignal, options.onNavigate),
    buildProofBand(mountSignal, options.onNavigate),
    buildProductStories(mountSignal, options.onNavigate),
    buildBankStatsSection(mountSignal),
    buildWorkflowSection(mountSignal, options.onNavigate),
    buildTrustSection(mountSignal, options.onNavigate),
    buildPricingSection(mountSignal, options.onNavigate),
    buildFaqSection(),
    buildFinalCta(mountSignal, options.onNavigate),
  )

  wrapper.append(header, main, createPublicFooter({ signal: mountSignal, onNavigate: options.onNavigate }))
  root.replaceChildren(wrapper)
  observeReveals(wrapper, mountSignal)
  mountLandingLivingUi(wrapper, mountSignal)

  const applyLandingRouteUpdate = (nextRoute: LandingRoute): void => {
    syncPublicNavActive(header, currentNavPath(nextRoute.pathname))
    updateNotFoundBanner(nextRoute.notFound, nextRoute.pathname)
    if (nextRoute.section) {
      scrollToSection(nextRoute.section, false)
    } else {
      window.scrollTo({ top: 0, behavior: 'auto' })
    }
  }

  if (options.onRegisterRouteUpdater) {
    options.onRegisterRouteUpdater(applyLandingRouteUpdate)
  }

  let popstateHandler: (() => void) | undefined
  if (!options.onNavigate) {
    popstateHandler = () => {
      const nextRoute = routeForPath(window.location.pathname)
      if (nextRoute.page !== 'landing') {
        window.location.reload()
        return
      }
      applyLandingRouteUpdate(nextRoute)
    }
    activePopstateHandler = popstateHandler
    window.addEventListener('popstate', popstateHandler)
  }

  if (route.section) {
    const initialSection = route.section
    queueMicrotask(() => {
      if (controller.signal.aborted) return
      scrollToSection(initialSection, false)
    })
  }

  return () => {
    controller.abort()
    if (activeMountController === controller) {
      activeMountController = undefined
    }
    if (popstateHandler) {
      window.removeEventListener('popstate', popstateHandler)
      if (activePopstateHandler === popstateHandler) {
        activePopstateHandler = undefined
      }
    }
  }
}
