import { expect, it } from 'vitest'
import type { SessionReviewEntry } from './session-reviews'
import { recentChecks } from './verify-page'

it('counts a synced review once, keeps the latest status, and retains browser-only checks', () => {
  const job: SessionReviewEntry = {
    job_id: 'one', kind: 'pr', repository: 'sample/project', mode: 'qa',
    status: 'running', findings_count: 0, high_critical_count: 0, recorded_at: '2026-05-10T10:00:00Z',
  }
  const complete = { ...job, status: 'completed', recorded_at: '2026-05-10T10:01:00Z' } as const
  const manual = { ...job, job_id: 'two', kind: 'diff', recorded_at: '2026-05-10T10:02:00Z' } as const
  expect(recentChecks([job], [complete, manual])).toEqual([manual, complete])
  expect(recentChecks([complete], [manual, job])).toEqual([manual, complete])
  expect(recentChecks([{ ...job, recorded_at: complete.recorded_at }], [complete])).toEqual([complete])
})
