import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { LANDING_FAQS, LANDING_PRICING_TIERS } from './landing'
import { PRICING_FAQS, PRICING_TIERS } from './pricing-page'

// Access claims must match platform behavior:
// - one free PR scan per IP/device at /review, then an account is required;
//   the scan covers the PR review, a codebase audit derived from that pull
//   request, and sandbox PoC proof scoped to the scan (rate-limited,
//   fail-closed); per-IP 30/hour, 50 files / 2M chars caps;
// - free account quota 50/month, Pro 200, Team 500/seat pooled;
// - full codebase audit, dedupe, and outcome recording are authenticated on
//   every plan (401 without credentials).
describe('access claims match backend behavior', () => {
  it('landing separates the one free PR scan from the free-account quota', () => {
    const free = LANDING_PRICING_TIERS.find((tier) => tier.id === 'free')!
    const freeCopy = JSON.stringify(free)
    expect(freeCopy).toContain('One free PR scan at /review')
    expect(freeCopy).toContain('no account')
    expect(freeCopy).toContain('Free account: 50 reviews / month')

    const pro = LANDING_PRICING_TIERS.find((tier) => tier.id === 'pro')!
    expect(JSON.stringify(pro)).toContain('authenticated')

    const faq = LANDING_FAQS.find((item) => item.question.includes('get started'))!
    expect(faq.answer).toContain('one free PR scan needs no account')
    expect(faq.answer).toContain('codebase audit')
    expect(faq.answer).toContain('sandbox PoC proof')
  })

  it('pricing states the one free PR scan and authenticated audit honestly', () => {
    const free = PRICING_TIERS.find((tier) => tier.id === 'free')!
    const freeCopy = JSON.stringify(free)
    expect(freeCopy).toContain('One free PR scan without an account')
    expect(freeCopy).toContain('Free account: 50 reviews / month')
    expect(freeCopy).toContain('authenticated codebase audit + PoC proof')

    const accountsFaq = PRICING_FAQS.find((item) => item.question.includes('accounts'))!
    expect(accountsFaq.answer).toContain('one free PR scan per visitor')
    expect(accountsFaq.answer).toContain('scoped to that scan')
    expect(accountsFaq.answer).toContain('authenticated API operations on every plan')
    expect(accountsFaq.answer).not.toContain('/review, /verify, /secure, /workspace, /settings) require')
  })

  it('docs and shell copy never promise audits without credentials', () => {
    const docsSource = readFileSync(new URL('./docs-page.ts', import.meta.url), 'utf8')
    expect(docsSource).not.toContain('Sign in free at /review')
    expect(docsSource).toContain('one free PR scan without an account')

    const shellSource = readFileSync(new URL('./app-shell.ts', import.meta.url), 'utf8')
    expect(shellSource).not.toContain('security audits, and isolated sandbox execution with no API key')
    expect(shellSource).toContain('Codebase audit and sandbox PoC proof use the same account or an API key')
  })
})
