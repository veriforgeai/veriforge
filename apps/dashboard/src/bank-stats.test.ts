import { describe, expect, it } from 'vitest'
import {
  categoriesWithRemainder,
  fetchBankStats,
  formatAcceptanceRate,
  formatBankCount,
  isValidOutcomeBankAggregate,
  outcomeCategoriesWithRemainder,
  outcomeDispositionRows,
  outcomeLanguageRow,
  provenanceLabel,
  sourceLabel,
  topBreakdownEntries,
  topCategories,
  type BankAggregate,
  type OutcomeBankAggregate,
} from './bank-stats'

const sec: BankAggregate = {
  bank: 'security',
  total: 620,
  by_category: { injection: 76, auth: 81, xss: 32 },
  by_author_kind: { human: 620 },
  by_source_type: { ghsa: 616, 'review-comment': 4 },
  indexed: 620,
  index_total: 620,
  coverage: '620/620',
  wave_count: 13,
  available: true,
}

describe('bank stats helpers', () => {
  it('comma-formats counts', () => {
    expect(formatBankCount(6194)).toBe('6,194')
    expect(formatBankCount(620)).toBe('620')
  })

  it('sorts categories by count desc', () => {
    expect(topCategories(sec, 2)).toEqual([
      ['auth', 81],
      ['injection', 76],
    ])
  })

  it('labels provenance', () => {
    expect(provenanceLabel(sec)).toBe('620 human')
    expect(
      provenanceLabel({ ...sec, by_author_kind: { human: 100, bot: 23 } }),
    ).toBe('100 human · 23 bot')
    expect(
      provenanceLabel({ ...sec, by_author_kind: { unknown: 6194 } }),
    ).toBe('6,194 author not recorded')
  })

  it('category rows reconcile to total with remainder', () => {
    const rows = categoriesWithRemainder(sec, 2)
    expect(rows).toEqual([
      ['auth', 81],
      ['injection', 76],
      ['other categories', 463],
    ])
    expect(rows.reduce((s, [, n]) => s + n, 0)).toBe(sec.total)
  })

  it('labels sources', () => {
    expect(sourceLabel(sec)).toBe('616 GHSA advisories · 4 review comments')
    expect(
      sourceLabel({
        ...sec,
        by_source_type: {
          'public-github-pr-review-comment': 6133,
          'veriforge-bug-report': 59,
          'adjudicated-missed-finding-review': 2,
        },
      }),
    ).toBe('6,133 GitHub PR reviews · 59 bug reports · 2 missed-finding reviews')
  })

  it('formats Outcome Bank acceptance rate and top breakdowns', () => {
    const out: OutcomeBankAggregate = {
      bank: 'outcome',
      available: true,
      total: 45,
      decided_total: 45,
      acceptance_rate: 0.8444,
      by_outcome: { accepted: 0, fixed: 38, rejected: 0, false_positive: 7, ignored: 0 },
      by_category: { security: 13, 'api-contract': 12, 'data-integrity': 9, 'error-handling': 8 },
      by_language: { TypeScript: 23, Go: 18, Python: 4 },
      by_source: { seed_dogfood: 45 },
      weighted_patterns: 0,
      weights_enabled: false,
    }
    expect(formatAcceptanceRate(out)).toBe('84.4%')
    expect(formatAcceptanceRate({ ...out, decided_total: 0, acceptance_rate: 0 })).toBe('—')
    expect(formatAcceptanceRate({ ...out, acceptance_rate: Number.NaN })).toBe('—')
    expect(isValidOutcomeBankAggregate(out)).toBe(true)
    expect(isValidOutcomeBankAggregate({ total: 5 })).toBe(false)
    expect(isValidOutcomeBankAggregate({ ...out, by_outcome: null })).toBe(false)
    // Zero dispositions are hidden; nonzero ones appear in fixed order.
    expect(outcomeDispositionRows(out)).toEqual([
      ['Fixed', '38'],
      ['False positive', '7'],
    ])
    expect(
      outcomeDispositionRows({
        ...out,
        by_outcome: { accepted: 2, fixed: 38, rejected: 1, false_positive: 7, ignored: 3 },
      }),
    ).toEqual([
      ['Fixed', '38'],
      ['Accepted', '2'],
      ['False positive', '7'],
      ['Rejected', '1'],
      ['Ignored', '3'],
    ])
    // Language row is a count only, so it stays one line at 30 languages.
    expect(outcomeLanguageRow(out)).toEqual(['Languages', '3 languages'])
    expect(outcomeLanguageRow({ ...out, by_language: { Go: 5 } })).toEqual([
      'Languages',
      '1 language',
    ])
    expect(outcomeLanguageRow({ ...out, by_language: {} })).toBeNull()
    expect(topBreakdownEntries(out.by_language, 2)).toEqual([
      ['TypeScript', 23],
      ['Go', 18],
    ])
  })
})

describe('outcomeCategoriesWithRemainder', () => {
  const base = {
    bank: 'outcome',
    available: true,
    total: 47,
    decided_total: 47,
    acceptance_rate: 0.5,
    by_outcome: {},
    by_language: {},
    by_source: {},
    weighted_patterns: 0,
    weights_enabled: false,
  } as const

  it('reconciles top categories with the total through other categories', () => {
    const agg = {
      ...base,
      by_category: {
        'error-handling': 20,
        security: 12,
        performance: 8,
        'api-design': 6,
        testing: 1,
      },
    }
    const rows = outcomeCategoriesWithRemainder(agg, 4)
    expect(rows).toEqual([
      ['error-handling', 20],
      ['security', 12],
      ['performance', 8],
      ['api-design', 6],
      ['other categories', 1],
    ])
    expect(rows.reduce((sum, [, n]) => sum + n, 0)).toBe(agg.total)
  })

  it('shows an uncategorized remainder when by_category does not account for the total', () => {
    const agg = {
      ...base,
      by_category: { 'error-handling': 20, security: 12, performance: 8, 'api-design': 6 },
    }
    const rows = outcomeCategoriesWithRemainder(agg, 4)
    expect(rows.at(-1)).toEqual(['uncategorized', 1])
    expect(rows.reduce((sum, [, n]) => sum + n, 0)).toBe(agg.total)
  })

  it('folds dropped categories and unaccounted records so rows always sum to the total', () => {
    const agg = {
      ...base,
      total: 50,
      by_category: { a: 20, b: 10, c: 8, d: 6, e: 3 },
    }
    const rows = outcomeCategoriesWithRemainder(agg, 4)
    expect(rows).toEqual([
      ['a', 20],
      ['b', 10],
      ['c', 8],
      ['d', 6],
      ['other categories', 3],
      ['uncategorized', 3],
    ])
    expect(rows.reduce((sum, [, n]) => sum + n, 0)).toBe(agg.total)
  })
})

describe('fetchBankStats cache refresh', () => {
  it('reuses the cached response and refetches when refresh is set', async () => {
    const origFetch = globalThis.fetch
    let calls = 0
    globalThis.fetch = (async () => {
      calls += 1
      return new Response(
        JSON.stringify({
          bug_bank: { ...sec, bank: 'bug' },
          security_bank: sec,
          generated_at: `t${calls}`,
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      )
    }) as typeof fetch
    try {
      const first = await fetchBankStats()
      const second = await fetchBankStats()
      expect(calls).toBe(1)
      expect(first?.generated_at).toBe('t1')
      expect(second?.generated_at).toBe('t1')
      const refreshed = await fetchBankStats(undefined, { refresh: true })
      expect(calls).toBe(2)
      expect(refreshed?.generated_at).toBe('t2')
    } finally {
      globalThis.fetch = origFetch
    }
  })

  it('aborts a hung shared request after timeout and allows later loads to refetch', async () => {
    const origFetch = globalThis.fetch
    let calls = 0
    let hungSignal: AbortSignal | undefined
    globalThis.fetch = ((_input: RequestInfo | URL, init?: RequestInit) => {
      calls += 1
      if (calls === 1) {
        hungSignal = init?.signal ?? undefined
        return new Promise<Response>(() => {})
      }
      return Promise.resolve(
        new Response(
          JSON.stringify({
            bug_bank: { ...sec, bank: 'bug' },
            security_bank: sec,
            generated_at: `t${calls}`,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
      )
    }) as typeof fetch
    try {
      const timedOut = await fetchBankStats(undefined, { refresh: true, timeoutMs: 20 })
      expect(timedOut).toBeNull()
      expect(calls).toBe(1)
      expect(hungSignal?.aborted).toBe(true)
      const recovered = await fetchBankStats()
      expect(calls).toBe(2)
      expect(recovered?.generated_at).toBe('t2')
    } finally {
      globalThis.fetch = origFetch
    }
  })
})
