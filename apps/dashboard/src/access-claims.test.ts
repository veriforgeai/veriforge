import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { LANDING_FAQS, LANDING_PRICING_TIERS } from './landing'
import { PRICING_FAQS, PRICING_TIERS } from './pricing-page'

// Access claims must match platform behavior:
// - anonymous open review: per-IP 30/hour, shared budget 60/hour + 300/day,
//   50 files / 2M chars caps, no account or API key;
// - free account quota 50/month, Pro 200, Team 500/seat pooled;
// - codebase audit, PoC proof, dedupe, and outcome recording are
//   authenticated on every plan (401 without credentials).
describe('access claims match backend behavior', () => {
  it('landing separates anonymous open review from the free-account quota', () => {
    const free = LANDING_PRICING_TIERS.find((tier) => tier.id === 'free')!
    const freeCopy = JSON.stringify(free)
    expect(freeCopy).toContain('before sign-up')
    expect(freeCopy).toContain('30/hour per IP')
    expect(freeCopy).toContain('shared anonymous budget')
    expect(freeCopy).toContain('Free account: 50 reviews / month')

    const pro = LANDING_PRICING_TIERS.find((tier) => tier.id === 'pro')!
    expect(JSON.stringify(pro)).toContain('authenticated')

    const faq = LANDING_FAQS.find((item) => item.question.includes('get started'))!
    expect(faq.answer).toContain('before signing up')
    expect(faq.answer).toContain('codebase audit + PoC proof')
  })

  it('pricing states the anonymous budget and authenticated audit honestly', () => {
    const free = PRICING_TIERS.find((tier) => tier.id === 'free')!
    const freeCopy = JSON.stringify(free)
    expect(freeCopy).toContain('No account needed for open review')
    expect(freeCopy).toContain('60/hour, 300/day')
    expect(freeCopy).toContain('Free account: 50 reviews / month')
    expect(freeCopy).toContain('authenticated codebase audit + PoC proof')

    const accountsFaq = PRICING_FAQS.find((item) => item.question.includes('accounts'))!
    expect(accountsFaq.answer).toContain('/review, /verify, /secure, /workspace) work with no account')
    expect(accountsFaq.answer).toContain('authenticated API operations on every plan')
    expect(accountsFaq.answer).not.toContain('/review, /verify, /secure, /workspace, /settings) require')
  })

  it('docs and shell copy never promise audits without credentials', () => {
    const docsSource = readFileSync(new URL('./docs-page.ts', import.meta.url), 'utf8')
    expect(docsSource).not.toContain('Sign in free at /review')
    expect(docsSource).toContain('no account or API key needed')

    const shellSource = readFileSync(new URL('./app-shell.ts', import.meta.url), 'utf8')
    expect(shellSource).not.toContain('security audits, and isolated sandbox execution with no API key')
    expect(shellSource).toContain('Codebase audit and sandbox PoC proof need a free account or API key')
  })
})
