/// <reference types="node" />
import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import {
  auditCleanState,
  auditErrorMessage,
  auditPollDelayMs,
  parseRetryAfterSeconds,
  describeDroppedFiles,
  buildAuditRequest,
  isProvableFinding,
  isTerminalAuditStatus,
  parseAuditResult,
  parseProveResult,
  validateAuditBundle,
  validateAuditPath,
} from './audit-page'
import { PUBLIC_FOOTER_COLUMNS, PUBLIC_NAV_ITEMS } from './public-chrome'
import { routeForPath } from './landing'
import { resolveAppRoute } from './app-shell'
import { isProtectedPathname } from './route-gate'

const auditSource = readFileSync(new URL('./audit-page.ts', import.meta.url), 'utf-8')

function auditResult(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    job_id: 'audit-0123456789abcdef01234567',
    status: 'completed',
    repository: 'owner/repo',
    ref: 'main',
    mode: 'audit',
    surface_map: {
      ecosystems_detected: ['wordpress'],
      files_scanned: 1,
      entry_points: [
        {
          kind: 'wp_ajax_nopriv',
          ecosystem: 'wordpress',
          file: 'plugin.php',
          line: 3,
          symbol: 'wp_ajax_nopriv_export',
          exposure: 'unauthenticated',
          evidence_snippet: '',
          missing_guards: ['capability'],
        },
      ],
      access_control: { capability_checks: [], nonce_checks: [], auth_guards: [] },
      summary: {
        total_entry_points: 1,
        unauthenticated_count: 1,
        authenticated_count: 0,
        admin_count: 0,
        unknown_exposure_count: 0,
        unguarded_entry_points: 1,
        capability_check_count: 0,
        nonce_check_count: 0,
        auth_guard_count: 0,
      },
    },
    findings: [
      {
        finding_id: 'audf-0123456789abcdef',
        rank: 1,
        risk_score: 15,
        severity: 'critical',
        exposure: 'unauthenticated',
        file: 'plugin.php',
        line: 5,
        category: 'sql-injection',
        title: 'Unauthenticated SQL injection',
        evidence: '$wpdb->query($_GET[q])',
        evidence_ref: 'plugin.php:5',
        pattern_hint_ids: ['pb-example'],
        source: 'review_pipeline',
        validated: true,
        citation_verified: true,
      },
      {
        finding_id: 'audf-0123456789abcde0',
        rank: 2,
        risk_score: 3,
        severity: 'medium',
        exposure: 'unknown',
        file: 'README.md',
        line: 1,
        category: 'architecture',
        title: 'Documented endpoint missing',
        evidence: 'GET /v1/example',
        evidence_ref: 'README.md:1',
        pattern_hint_ids: [],
        source: 'deterministic',
        validated: true,
        citation_verified: true,
      },
    ],
    truncation: {
      truncated: false,
      partial: false,
      reasons: [],
      limits: { max_files: 50, max_characters: 2000000, max_chunks: 20 },
      files_received: 1,
      files_reviewed: 1,
      files_dropped: 0,
      dropped_files: [],
      dropped_files_omitted: 0,
      partial_files: [],
      partial_files_omitted: 0,
      characters_received: 10,
      characters_reviewed: 10,
      characters_dropped: 0,
      chunks_received: 1,
      chunks_reviewed: 1,
      chunks_dropped: 0,
      received_counts_are_lower_bounds: false,
      summary: '',
    },
    warnings: [],
    bank_context: {
      bug_bank_available: true,
      bug_bank_total: 8943,
      bug_bank_security_total: 100,
      security_bank_available: true,
      security_bank_total: 6175,
      injected_hint_ids: [],
    },
    rate_limit: { limit: 60, remaining: 59, reset_at: '', unlimited: false },
    created_at: '2026-12-20T00:00:00Z',
    ...overrides,
  }
}

describe('audit bundle validation', () => {
  it('rejects traversal, absolute, backslash and encoded paths', () => {
    expect(validateAuditPath('../etc/passwd')).toBeTruthy()
    expect(validateAuditPath('/etc/passwd')).toBeTruthy()
    expect(validateAuditPath('a\\b.php')).toBeTruthy()
    expect(validateAuditPath('%2e%2e/x')).toBeTruthy()
    expect(validateAuditPath('./x.php')).toBeTruthy()
    expect(validateAuditPath('src/plugin.php')).toBeNull()
  })

  it('enforces file-count cap and warns past pipeline admission', () => {
    const many = Array.from({ length: 501 }, (_, i) => ({ path: `f${i}.php`, content: '<?php' }))
    expect(validateAuditBundle(many).ok).toBe(false)
    const sixty = Array.from({ length: 60 }, (_, i) => ({ path: `f${i}.php`, content: '<?php' }))
    const validation = validateAuditBundle(sixty)
    expect(validation.ok).toBe(true)
    expect(validation.warnings.join(' ')).toContain('truncation')
    expect(validateAuditBundle([]).ok).toBe(false)
    expect(
      validateAuditBundle([
        { path: 'a.php', content: 'x' },
        { path: 'a.php', content: 'y' },
      ]).ok,
    ).toBe(false)
  })

  it('builds a request with external links opt-in defaulting off in the body', () => {
    const built = buildAuditRequest({
      repository: 'owner/repo',
      ref: '',
      ecosystem: 'wordpress',
      files: [{ path: 'plugin.php', content: '<?php' }],
      checkExternalLinks: false,
    })
    expect(built.ok).toBe(true)
    if (built.ok) {
      expect(built.body.check_external_links).toBe(false)
      expect(built.body.wait).toBe(false)
      expect(built.body).not.toHaveProperty('ref')
    }
    expect(
      buildAuditRequest({
        repository: 'bad repo!',
        ref: '',
        ecosystem: 'auto',
        files: [{ path: 'a.php', content: 'x' }],
        checkExternalLinks: true,
      }).ok,
    ).toBe(false)
  })
})

describe('audit result parsing and honest states', () => {
  it('parses surface map, findings, truncation and bank totals', () => {
    const result = parseAuditResult(auditResult())
    expect(result?.surface.unauthenticated_count).toBe(1)
    expect(result?.surface.entry_points[0]?.missing_guards).toEqual(['capability'])
    expect(result?.findings).toHaveLength(2)
    expect(result?.bank.bug_bank_total).toBe(8943)
    expect(auditCleanState(result!)).toBe('findings')
  })

  it('never calls a partial zero-finding audit clean', () => {
    const partial = parseAuditResult(
      auditResult({
        findings: [],
        truncation: {
          ...(auditResult().truncation as Record<string, unknown>),
          partial: true,
          truncated: true,
          files_dropped: 3,
        },
      }),
    )
    expect(auditCleanState(partial!)).toBe('partial-clean')
    const clean = parseAuditResult(auditResult({ findings: [] }))
    expect(auditCleanState(clean!)).toBe('clean')
    const running = parseAuditResult(auditResult({ status: 'running', findings: [] }))
    expect(auditCleanState(running!)).toBe('pending')
    expect(isTerminalAuditStatus('completed')).toBe(true)
    expect(isTerminalAuditStatus('running')).toBe(false)
    expect(parseAuditResult({ nope: true })).toBeNull()
  })

  it('marks architecture findings not provable and others provable', () => {
    expect(isProvableFinding({ category: 'architecture' })).toBe(false)
    expect(isProvableFinding({ category: 'sql-injection' })).toBe(true)
    expect(auditSource).toContain('Not provable: architecture findings')
    expect(auditSource).toContain('/prove')
    expect(auditSource).toContain("credentials: 'same-origin'")
  })
})

describe('prove verdict handling', () => {
  const proof = {
    proof_id: 'poc-0123456789abcdef01234567',
    job_id: 'audit-0123456789abcdef01234567',
    finding_id: 'audf-0123456789abcdef',
    verdict: 'proven',
    verdict_reason: 'Canary matched.',
    sandbox: {
      runtime: 'e2b',
      language: 'php',
      entrypoint: 'poc.php',
      internet_access: false,
      exit_code: 0,
      timed_out: false,
      truncated: false,
      duration_ms: 1200,
    },
    evidence: { stdout: 'ok', stderr: '', marker_matched: true, evidence_hash: 'a'.repeat(64) },
    poc: {
      generator: 'deterministic_harness',
      execution_mode: 'php_e2b_direct_harness',
      entrypoint: 'poc.php',
      script: '',
      script_hash: 'b'.repeat(64),
    },
    rate_limit: { limit: 30, remaining: 29, reset_at: '', unlimited: false },
    created_at: '2026-12-20T00:00:00Z',
  }

  it('parses proven/unproven/inconclusive and rejects unknown verdicts', () => {
    expect(parseProveResult(proof)?.verdict).toBe('proven')
    expect(parseProveResult({ ...proof, verdict: 'unproven' })?.verdict).toBe('unproven')
    expect(parseProveResult({ ...proof, verdict: 'inconclusive' })?.execution_mode).toBe(
      'php_e2b_direct_harness',
    )
    expect(parseProveResult({ ...proof, verdict: 'maybe' })).toBeNull()
    expect(parseProveResult(null)).toBeNull()
  })

  it('gives honest 401/429/503 messages', () => {
    expect(auditErrorMessage(401)).toContain('API key')
    expect(auditErrorMessage(401)).toContain('never stored')
    expect(auditErrorMessage(429)).toContain('Rate limited')
    expect(auditErrorMessage(503)).toContain('fails closed')
  })
})

describe('audit routing and chrome links', () => {
  it('routes /audit as a protected shell page in both routers', () => {
    expect(routeForPath('/audit')).toEqual({ page: 'audit' })
    expect(routeForPath('/audit/')).toEqual({ page: 'audit' })
    expect(resolveAppRoute('/audit')).toEqual({ page: 'audit' })
    expect(isProtectedPathname('/audit')).toBe(true)
  })

  it('routes PoC reports through the same signed-in gate in both routers', () => {
    for (const path of ['/poc', '/poc/']) {
      expect(routeForPath(path)).toEqual({ page: 'poc' })
      expect(resolveAppRoute(path)).toEqual({ page: 'poc' })
      expect(isProtectedPathname(path)).toBe(true)
    }
  })

  it('points footer links at separate Codebase and PoC views', () => {
    const product = PUBLIC_FOOTER_COLUMNS.find((col) => col.heading === 'Product')
    expect(product?.links.find((l) => l.label === 'Codebase Audit')?.href).toBe('/audit')
    expect(product?.links.find((l) => l.label === 'PoC Proof')?.href).toBe('/poc')
    expect(PUBLIC_NAV_ITEMS.find((l) => l.label === 'Audit')?.href).toBe('/audit')
    const resources = PUBLIC_FOOTER_COLUMNS.find((col) => col.heading === 'Resources')
    expect(resources?.links.find((l) => l.label === 'Documentation')?.href).toBe('/docs')
  })
})

describe('tandem review regressions', () => {
  it('classifies failed/cancelled as failed, not pending', () => {
    expect(auditCleanState(parseAuditResult(auditResult({ status: 'failed', findings: [] }))!)).toBe('failed')
    expect(auditCleanState(parseAuditResult(auditResult({ status: 'cancelled', findings: [] }))!)).toBe('failed')
  })

  it('treats truncated flag alone as partial-clean', () => {
    const result = parseAuditResult(
      auditResult({
        findings: [],
        truncation: {
          ...(auditResult().truncation as Record<string, unknown>),
          partial: false,
          truncated: true,
        },
      }),
    )
    expect(auditCleanState(result!)).toBe('partial-clean')
  })

  it('rejects bundles whose JSON-escaped size exceeds the 8 MiB body cap', () => {
    const built = buildAuditRequest({
      repository: 'owner/repo',
      ref: '',
      ecosystem: 'generic',
      files: [{ path: 'a.txt', content: '"'.repeat(4_300_000) }],
      checkExternalLinks: false,
    })
    expect(built.ok).toBe(false)
    if (!built.ok) expect(built.error).toContain('JSON escaping')
  })
})

describe('audit 429 Retry-After and truncation honesty', () => {
  it('shows Retry-After seconds on 429 when the backend sends them', () => {
    expect(auditErrorMessage(429, undefined, 45)).toContain('about 45 seconds')
    expect(auditErrorMessage(429, undefined, 45)).toContain('Rate limited (429)')
    expect(auditErrorMessage(429)).toContain('Rate limited (429)')
    expect(auditErrorMessage(429)).not.toContain('seconds')
  })

  it('caps the dropped-file list but always states the full dropped count', () => {
    const dropped = Array.from({ length: 14 }, (_, i) => `src/file${i}.php`)
    const line = describeDroppedFiles({ files_dropped: 14, dropped_files: dropped })
    expect(line).toContain('14 dropped:')
    expect(line).toContain('src/file0.php')
    expect(line).toContain('src/file9.php')
    expect(line).not.toContain('src/file10.php')
    expect(line).toContain('and 4 more not listed')

    const complete = describeDroppedFiles({ files_dropped: 2, dropped_files: ['a.php', 'b.php'] })
    expect(complete).toBe('2 dropped: a.php, b.php')
    expect(complete).not.toContain('more not listed')

    expect(describeDroppedFiles({ files_dropped: 3, dropped_files: [] })).toBe('3 dropped')
  })
})


describe('Retry-After parsing and poll delay', () => {
  it('parses delta-seconds and HTTP-date forms, rejects garbage', () => {
    expect(parseRetryAfterSeconds('42')).toBe(42)
    const now = Date.parse('Sun, 20 Dec 2026 05:00:00 GMT')
    expect(parseRetryAfterSeconds('Sun, 20 Dec 2026 05:01:30 GMT', now)).toBe(90)
    expect(parseRetryAfterSeconds('Sun, 20 Dec 2026 04:59:00 GMT', now)).toBe(0)
    expect(parseRetryAfterSeconds('soon')).toBeNull()
    expect(parseRetryAfterSeconds(null)).toBeNull()
  })
  it('caps poll delay so a huge Retry-After cannot overflow setTimeout', () => {
    expect(auditPollDelayMs(3000, null)).toBe(3000)
    expect(auditPollDelayMs(3000, 10)).toBe(10000)
    expect(auditPollDelayMs(3000, 999999999)).toBe(5 * 60 * 1000)
    expect(auditPollDelayMs(600000, 60)).toBe(600000)
  })
})
