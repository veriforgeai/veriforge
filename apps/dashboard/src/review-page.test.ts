import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import type { AuditFinding, AuditResult, ProveResult } from './audit-page'
import type { OpenReviewFinding, OpenReviewResult } from './open-review'
import { SAMPLE_UNIFIED_DIFF } from './open-review'
import {
  FREE_SCAN_COPY,
  REGISTER_NOTICE_TEXT,
  REVIEW_MAX_PROOFS,
  ReviewServiceError,
  buildProgressSteps,
  describeProofResult,
  describeReviewTarget,
  mountReviewPage,
  poCNonProvableReason,
  pollReviewAudit,
  proveReviewFinding,
  requestReviewAudit,
  reviewAuditErrorMessage,
  reviewModeFromSearch,
  reviewPrFromSearch,
  reviewProveErrorMessage,
  selectProvableFindings,
  shouldShowRegisterNotice,
  sortFindingsBySeverity,
  unprovableAuditFindings,
  validateDiffInput,
  validatePrUrlInput,
  type ReviewScanState,
} from './review-page'

function openResult(overrides: Partial<OpenReviewResult> = {}): OpenReviewResult {
  return {
    job_id: 'open-0123456789abcdef01234567',
    status: 'completed',
    findings: [],
    model_status: 'ok',
    model: 'test-model',
    repository: 'veriforgeai/veriforge',
    pull_request: 107,
    commit_sha: 'abc123',
    mode: 'review',
    files_reviewed: 3,
    truncated: false,
    rate_limit: { limit: 30, remaining: 29, reset_at: '2026-12-21T00:00:00Z' },
    ...overrides,
  }
}

function auditFinding(overrides: Partial<AuditFinding> = {}): AuditFinding {
  return {
    finding_id: 'audit-finding-1',
    rank: 1,
    risk_score: 80,
    severity: 'high',
    exposure: 'unauthenticated',
    file: 'app/main.go',
    line: 42,
    category: 'security',
    title: 'Missing guard on request handler',
    evidence: 'handler reads req body before auth check',
    pattern_hint_ids: [],
    source: 'model',
    ...overrides,
  }
}

function auditResult(overrides: Partial<AuditResult> = {}): AuditResult {
  return {
    job_id: 'audit-0123456789abcdef01234567',
    status: 'completed',
    repository: 'veriforgeai/veriforge',
    ref: 'abc123',
    findings: [],
    warnings: [],
    surface: {
      ecosystems_detected: ['go'],
      files_scanned: 3,
      entry_points: [],
      total_entry_points: 0,
      unauthenticated_count: 0,
      authenticated_count: 0,
      admin_count: 0,
      unknown_exposure_count: 0,
      unguarded_entry_points: 0,
    },
    truncation: {
      partial: false,
      truncated: false,
      summary: '',
      files_received: 3,
      files_reviewed: 3,
      files_dropped: 0,
      dropped_files: [],
    },
    bank: { bug_bank_total: 0, security_bank_total: 0 },
    ...overrides,
  }
}

function proveResult(overrides: Partial<ProveResult> = {}): ProveResult {
  return {
    proof_id: 'poc-1',
    finding_id: 'audit-finding-1',
    verdict: 'proven',
    verdict_reason: 'Sandbox reproduced the unauthenticated write.',
    execution_mode: 'e2b-go-test',
    evidence_hash: 'abcdef0123456789abcdef0123456789',
    stdout: 'FAIL TestUnauthenticatedWrite',
    stderr: '',
    duration_ms: 1234,
    ...overrides,
  }
}

function scanState(overrides: Partial<ReviewScanState> = {}): ReviewScanState {
  return {
    phase: 'idle',
    openResult: null,
    auditResult: null,
    auditError: null,
    provable: [],
    proofs: {},
    ...overrides,
  }
}

function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  })
}

describe('review page input and query handling', () => {
  it('reads ?pr= from the query string and ignores blanks', () => {
    expect(reviewPrFromSearch('?pr=https%3A%2F%2Fgithub.com%2Fa%2Fb%2Fpull%2F1')).toBe(
      'https://github.com/a/b/pull/1',
    )
    expect(reviewPrFromSearch('?pr=')).toBeNull()
    expect(reviewPrFromSearch('')).toBeNull()
  })

  it('validates and normalizes public GitHub pull request URLs', () => {
    const ok = validatePrUrlInput('github.com/VeriforgeAI/Veriforge/pull/107')
    expect(ok).toEqual({ ok: true, url: 'https://github.com/VeriforgeAI/Veriforge/pull/107' })
    const bad = validatePrUrlInput('https://example.com/not-a-pr')
    expect(bad.ok).toBe(false)
    if (!bad.ok) expect(bad.message.length).toBeGreaterThan(0)
  })
})

describe('review page report models', () => {
  it('sorts bug findings by severity, keeping input order within a severity', () => {
    const findings: OpenReviewFinding[] = [
      { severity: 'low', title: 'low-1' },
      { severity: 'critical', title: 'critical-1' },
      { severity: 'medium', title: 'medium-1' },
      { severity: 'critical', title: 'critical-2' },
    ]
    expect(sortFindingsBySeverity(findings).map((finding) => finding.title)).toEqual([
      'critical-1',
      'critical-2',
      'medium-1',
      'low-1',
    ])
  })

  it('selects only sandbox-provable audit findings by risk rank, capped for the free scan', () => {
    const findings = [
      auditFinding({ finding_id: 'arch-1', category: 'architecture', rank: 1, file: 'docs/README.md' }),
      auditFinding({ finding_id: 'no-file', category: 'security', rank: 2, file: '' }),
      auditFinding({ finding_id: 'low-rank', category: 'security', rank: 9 }),
      auditFinding({ finding_id: 'top-rank', category: 'security', rank: 1 }),
      auditFinding({ finding_id: 'mid-rank', category: 'supply_chain', rank: 4 }),
      auditFinding({ finding_id: 'fourth', category: 'security', rank: 5 }),
    ]
    const audit = auditResult({ findings })
    expect(selectProvableFindings(audit).map((finding) => finding.finding_id)).toEqual([
      'top-rank',
      'mid-rank',
      'fourth',
    ])
    expect(selectProvableFindings(audit)).toHaveLength(REVIEW_MAX_PROOFS)
    expect(unprovableAuditFindings(audit).map((finding) => finding.finding_id)).toEqual(['arch-1', 'no-file'])
    expect(poCNonProvableReason(findings[0]!)).toContain('Architecture finding')
    expect(poCNonProvableReason(findings[1]!)).toContain('no file location')
  })

  it('describes the review target from repository and pull request number', () => {
    expect(describeReviewTarget(openResult({ repository: 'a/b', pull_request: 12 }))).toBe('a/b · PR #12')
    expect(describeReviewTarget(openResult({ repository: '', pull_request: undefined }))).toBe('pull request')
  })

  it('builds real progress steps from backend state, not timers', () => {
    const idle = buildProgressSteps(scanState())
    expect(idle.map((step) => [step.key, step.state])).toEqual([
      ['submit', 'pending'],
      ['review', 'pending'],
      ['audit', 'pending'],
      ['proof', 'pending'],
    ])

    const runningOpen = buildProgressSteps(scanState({ phase: 'reviewing', openResult: openResult({ status: 'running' }) }))
    expect(runningOpen.find((step) => step.key === 'submit')?.state).toBe('done')
    expect(runningOpen.find((step) => step.key === 'review')?.state).toBe('active')
    expect(runningOpen.find((step) => step.key === 'audit')?.state).toBe('pending')

    const runningAudit = buildProgressSteps(
      scanState({ phase: 'auditing', openResult: openResult(), auditResult: auditResult({ status: 'running' }) }),
    )
    expect(runningAudit.find((step) => step.key === 'review')?.state).toBe('done')
    expect(runningAudit.find((step) => step.key === 'audit')?.state).toBe('active')
    expect(runningAudit.find((step) => step.key === 'proof')?.state).toBe('pending')

    const provable = [auditFinding({ finding_id: 'f1' }), auditFinding({ finding_id: 'f2', rank: 2 })]
    const proving = buildProgressSteps(
      scanState({
        phase: 'proving',
        openResult: openResult(),
        auditResult: auditResult({ findings: provable }),
        provable,
        proofs: { f1: { state: 'done', proof: proveResult(), sandboxUnavailable: false } },
      }),
    )
    const proofStep = proving.find((step) => step.key === 'proof')
    expect(proofStep?.state).toBe('active')
    expect(proofStep?.detail).toContain('2 of 2')

    const proved = buildProgressSteps(
      scanState({
        phase: 'done',
        openResult: openResult(),
        auditResult: auditResult({ findings: provable }),
        provable,
        proofs: {
          f1: { state: 'done', proof: proveResult(), sandboxUnavailable: false },
          f2: { state: 'done', proof: proveResult({ verdict: 'unproven' }), sandboxUnavailable: false },
        },
      }),
    )
    expect(proved.find((step) => step.key === 'proof')?.state).toBe('done')
    expect(proved.find((step) => step.key === 'proof')?.detail).toBe('2/2 sandbox proofs finished.')

    const noProvable = buildProgressSteps(
      scanState({ phase: 'done', openResult: openResult(), auditResult: auditResult(), provable: [] }),
    )
    expect(noProvable.find((step) => step.key === 'proof')?.state).toBe('skipped')
  })

  it('marks failed reviews and failed audits honestly instead of progressing', () => {
    const failedReview = buildProgressSteps(
      scanState({ phase: 'done', openResult: openResult({ status: 'failed' }) }),
    )
    expect(failedReview.find((step) => step.key === 'review')?.state).toBe('error')
    expect(failedReview.find((step) => step.key === 'audit')?.state).toBe('skipped')
    expect(failedReview.find((step) => step.key === 'proof')?.state).toBe('skipped')

    const auditError = buildProgressSteps(
      scanState({ phase: 'done', openResult: openResult(), auditError: 'The codebase audit is temporarily unavailable.' }),
    )
    expect(auditError.find((step) => step.key === 'audit')?.state).toBe('error')
    expect(auditError.find((step) => step.key === 'proof')?.state).toBe('skipped')
  })

  it('never reports proven when the sandbox is unavailable', () => {
    expect(describeProofResult(proveResult(), false)).toMatchObject({ verdict: 'proven', tone: 'proven', label: 'Proven' })
    expect(describeProofResult(proveResult({ verdict: 'unproven' }), false)).toMatchObject({
      verdict: 'unproven',
      tone: 'unproven',
      label: 'Unproven',
    })
    expect(describeProofResult(proveResult({ verdict: 'inconclusive' }), false)).toMatchObject({
      verdict: 'inconclusive',
      tone: 'inconclusive',
      label: 'Inconclusive',
    })
    const unavailable = describeProofResult(
      proveResult({ verdict: 'unproven', verdict_reason: 'E2B sandbox is not configured; verdict stays unproven.' }),
      true,
    )
    expect(unavailable).toMatchObject({ verdict: 'unproven', tone: 'unavailable', label: 'PoC unavailable' })
    expect(unavailable.detail).toContain('unproven')
    // Even a contradictory payload cannot display as proven when unavailable.
    const neverProven = describeProofResult(proveResult({ verdict: 'proven' }), true)
    expect(neverProven.tone).toBe('unavailable')
    expect(neverProven.label).not.toBe('Proven')
  })

  it('shows the register notice only after an anonymous scan completes', () => {
    expect(shouldShowRegisterNotice(openResult(), false)).toBe(true)
    expect(shouldShowRegisterNotice(openResult(), true)).toBe(false)
    expect(shouldShowRegisterNotice(openResult({ status: 'running' }), false)).toBe(false)
    expect(shouldShowRegisterNotice(null, false)).toBe(false)
    expect(REGISTER_NOTICE_TEXT).toContain('one free PR scan')
    expect(FREE_SCAN_COPY).toContain('One free PR scan')
    expect(REGISTER_NOTICE_TEXT).toContain('50 reviews/month')
  })
})

describe('review page audit and proof client', () => {
  it('requests the codebase audit from the open review job and parses the audit result', async () => {
    const calls: Array<{ url: string; init: RequestInit }> = []
    const payload = {
      job_id: 'audit-0123456789abcdef01234567',
      status: 'queued',
      repository: 'veriforgeai/veriforge',
      ref: 'abc123',
      findings: [],
      warnings: [],
      truncation: { partial: false, truncated: false, summary: '', files_received: 2, files_reviewed: 2, files_dropped: 0, dropped_files: [] },
      surface_map: {
        ecosystems_detected: ['go'],
        files_scanned: 2,
        summary: { total_entry_points: 1, unguarded_entry_points: 0 },
      },
    }
    const fetchFn: typeof fetch = async (input, init) => {
      calls.push({ url: String(input), init: init ?? {} })
      return jsonResponse(payload, 202)
    }
    const audit = await requestReviewAudit('open-0123456789abcdef01234567', new AbortController().signal, fetchFn)
    expect(audit.job_id).toBe('audit-0123456789abcdef01234567')
    expect(audit.status).toBe('queued')
    expect(audit.surface.files_scanned).toBe(2)
    expect(calls).toHaveLength(1)
    expect(calls[0]!.url).toBe('/v1/open/reviews/open-0123456789abcdef01234567/audit')
    expect(calls[0]!.init.method).toBe('POST')
    expect(calls[0]!.init.credentials).toBe('same-origin')
  })

  it('polls the derived audit job with the session cookie and surfaces rate limits', async () => {
    const seen: string[] = []
    const fetchFn: typeof fetch = async (input) => {
      seen.push(String(input))
      return jsonResponse(
        {
          job_id: 'audit-0123456789abcdef01234567',
          status: 'completed',
          repository: 'a/b',
          ref: 'abc123',
          findings: [],
          warnings: [],
          truncation: { partial: false, truncated: false, summary: '', files_received: 1, files_reviewed: 1, files_dropped: 0, dropped_files: [] },
          surface_map: { ecosystems_detected: [], files_scanned: 1, summary: {} },
        },
        200,
      )
    }
    const audit = await pollReviewAudit('audit-0123456789abcdef01234567', new AbortController().signal, fetchFn)
    expect(audit.status).toBe('completed')
    expect(seen).toEqual(['/v1/audits/audit-0123456789abcdef01234567'])

    const limited: typeof fetch = async () =>
      jsonResponse({ error: { code: 'rate_limit_exceeded', message: 'slow down' } }, 429, { 'Retry-After': '12' })
    await expect(
      pollReviewAudit('audit-0123456789abcdef01234567', new AbortController().signal, limited),
    ).rejects.toMatchObject({ status: 429, retryAfterSeconds: 12 })
  })

  it('posts prove requests and treats a 503 sandbox response as unavailable, never proven', async () => {
    const calls: Array<{ url: string; init: RequestInit }> = []
    const provenFetch: typeof fetch = async (input, init) => {
      calls.push({ url: String(input), init: init ?? {} })
      return jsonResponse(
        {
          proof_id: 'poc-1',
          finding_id: 'audit-finding-1',
          verdict: 'proven',
          verdict_reason: 'reproduced',
          poc: { execution_mode: 'e2b-go-test' },
          evidence: { evidence_hash: 'abc', stdout: 'FAIL', stderr: '' },
          sandbox: { duration_ms: 900 },
        },
        200,
      )
    }
    const proven = await proveReviewFinding(
      'audit-0123456789abcdef01234567',
      'audit-finding-1',
      new AbortController().signal,
      provenFetch,
    )
    expect(proven.sandboxUnavailable).toBe(false)
    expect(proven.proof.verdict).toBe('proven')
    expect(calls[0]!.url).toBe('/v1/audits/audit-0123456789abcdef01234567/prove')
    expect(JSON.parse(String(calls[0]!.init.body))).toEqual({ finding_id: 'audit-finding-1' })

    const unavailableFetch: typeof fetch = async () =>
      jsonResponse(
        {
          verdict: 'unproven',
          verdict_reason: 'E2B sandbox execution is not configured; verdict stays unproven.',
          error: { code: 'sandbox_unavailable', message: 'sandbox unavailable' },
        },
        503,
      )
    const unavailable = await proveReviewFinding(
      'audit-0123456789abcdef01234567',
      'audit-finding-1',
      new AbortController().signal,
      unavailableFetch,
    )
    expect(unavailable.sandboxUnavailable).toBe(true)
    expect(unavailable.proof.verdict).toBe('unproven')
    expect(describeProofResult(unavailable.proof, unavailable.sandboxUnavailable).tone).toBe('unavailable')

    const notProvableFetch: typeof fetch = async () =>
      jsonResponse({ error: { code: 'finding_not_provable', message: 'architecture findings are not sandbox-provable' } }, 422)
    await expect(
      proveReviewFinding('audit-0123456789abcdef01234567', 'arch-1', new AbortController().signal, notProvableFetch),
    ).rejects.toMatchObject({ status: 422, code: 'finding_not_provable' })
  })

  it('rejects unexpected audit and prove payloads instead of rendering garbage', async () => {
    const bogus: typeof fetch = async () => jsonResponse({ ok: true }, 200)
    await expect(
      requestReviewAudit('open-0123456789abcdef01234567', new AbortController().signal, bogus),
    ).rejects.toBeInstanceOf(ReviewServiceError)
    await expect(
      proveReviewFinding('audit-0123456789abcdef01234567', 'f1', new AbortController().signal, bogus),
    ).rejects.toBeInstanceOf(ReviewServiceError)
  })

  it('explains audit and prove failures in plain language', () => {
    expect(reviewAuditErrorMessage(503, 'audit_unavailable', '', null)).toContain('bugs found above are still valid')
    expect(reviewAuditErrorMessage(429, 'rate_limit_exceeded', '', 30)).toContain('about 30 seconds')
    expect(reviewAuditErrorMessage(422, 'audit_source_invalid', 'bad source', null)).toContain('pull request scans')
    expect(reviewAuditErrorMessage(500, 'boom', 'server exploded', null)).toBe('server exploded (HTTP 500)')
    expect(reviewProveErrorMessage(503, 'sandbox_unavailable', 'sandbox unavailable', null)).toContain('no proof is claimed')
    expect(reviewProveErrorMessage(422, 'finding_not_provable', 'architecture finding', null)).toBe('architecture finding')
    expect(reviewProveErrorMessage(500, 'boom', '', null)).toBe('The proof request failed (HTTP 500).')
  })
})

describe('dedicated /review wiring and styling', () => {
  const pageSource = readFileSync(new URL('./review-page.ts', import.meta.url), 'utf8')
  const cssSource = readFileSync(new URL('./styles/review-page.css', import.meta.url), 'utf8')
  const mainSource = readFileSync(new URL('./main.ts', import.meta.url), 'utf8')
  const routeGateSource = readFileSync(new URL('./route-gate.ts', import.meta.url), 'utf8')

  it('mounts the dedicated page from main.ts before the dashboard shell gate', () => {
    expect(typeof mountReviewPage).toBe('function')
    const reviewIndex = mainSource.indexOf("route.page === 'review'")
    const protectedCall = mainSource.indexOf('mountProtectedShellRoute(')
    expect(reviewIndex).toBeGreaterThan(-1)
    expect(protectedCall).toBeGreaterThan(-1)
    expect(reviewIndex).toBeLessThan(protectedCall)
    expect(mainSource).toContain("import('./styles/review-page.css')")
    expect(mainSource).toContain("import('./review-page')")
    expect(mainSource).toContain('fullPage: true')
    expect(mainSource).not.toContain("import('./open-review')")
    expect(routeGateSource).not.toContain("new Set<ShellRoute['page']>(['review'])")
    expect(routeGateSource).not.toContain('isPublicShellRoute')
  })

  it('renders the three report sections and never mounts dashboard chrome', () => {
    expect(pageSource).toContain('01 · Bugs found')
    expect(pageSource).toContain('02 · PoC proof')
    expect(pageSource).toContain('03 · Codebase audit')
    expect(pageSource).toContain('One free PR scan')
    expect(pageSource).toContain('Start Free')
    expect(pageSource).toContain('requestReviewAudit')
    expect(pageSource).toContain('proveReviewFinding')
    expect(pageSource).not.toContain('mountAppShell')
    expect(pageSource).not.toContain('vf-shell')
    expect(pageSource).not.toContain('innerHTML')
    // honest PoC + partial audit copy
    expect(pageSource).toContain('Findings are not proof')
    expect(pageSource).toContain('not sandbox-provable')
    expect(pageSource).toContain('Partial audit')
  })

  it('ships mobile, reduced-motion, focus-visible and hidden-state styles', () => {
    expect(cssSource).toContain('@media (max-width: 640px)')
    expect(cssSource).toContain('@media (prefers-reduced-motion: reduce)')
    expect(cssSource).toContain(':focus-visible')
    expect(cssSource).toContain('[hidden]')
    expect(cssSource).toContain('var(--bg-canvas)')
    expect(cssSource).toContain('var(--brand-gold)')
  })

  it('offers unified-diff input and the Security and QA focus modes on /review', () => {
    expect(reviewModeFromSearch('?mode=security')).toBe('security')
    expect(reviewModeFromSearch('?mode=qa')).toBe('qa')
    expect(reviewModeFromSearch('?mode=unknown')).toBe('review')
    expect(reviewModeFromSearch('')).toBe('review')
    const validDiff = validateDiffInput(SAMPLE_UNIFIED_DIFF)
    expect(validDiff.ok).toBe(true)
    const invalidDiff = validateDiffInput('not a diff at all')
    expect(invalidDiff.ok).toBe(false)
    expect(pageSource).toContain('Unified diff')
    expect(pageSource).toContain('label: \'Security\'')
    expect(pageSource).toContain('label: \'QA\'')
    expect(pageSource).toContain('{ diff, mode, wait: false }')
    expect(pageSource).toContain('{ pull_request_url: prUrl, mode, wait: false }')
    expect(pageSource).toContain('reviewModeFromSearch(options.search ?? window.location.search)')
  })

  it('guards sample/retry against replacing an active or accepted scan', () => {
    // an in-flight scan blocks new submissions instead of aborting them
    expect(pageSource).toContain('if (scanController) return')
    // the sample button is disabled together with the rest of the form
    expect(pageSource).toContain('sampleButton.disabled = busy')
    // retry resumes the accepted job instead of posting a second review
    expect(pageSource).toContain('resumeFrom: OpenReviewResult | null = null')
    expect(pageSource).toContain('const accepted = state.openResult')
    expect(pageSource).toContain('void startScan(currentInputValue(), accepted)')
  })

  it('keeps the register notice text from shrinking on narrow screens', () => {
    const mobile = cssSource.slice(cssSource.indexOf('@media (max-width: 640px)'))
    expect(mobile).toMatch(/\.vf-review-register-text\s*\{\s*flex:\s*none;/)
  })
})
