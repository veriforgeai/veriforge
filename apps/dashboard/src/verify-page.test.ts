import { afterEach, expect, it, vi } from 'vitest'
import type { SessionReviewEntry } from './session-reviews'
import { recentChecks, refreshActiveChecks } from './verify-page'

afterEach(() => {
  vi.unstubAllGlobals()
  vi.useRealTimers()
})

it('keeps the last recorded status if a request stalls and distinguishes navigation from timeout', async () => {
  vi.useFakeTimers()
  vi.stubGlobal('fetch', (_url: string, { signal }: RequestInit) =>
    new Promise<Response>((_, reject) => signal!.addEventListener('abort', () => reject(signal!.reason))))
  const jobs: SessionReviewEntry[] = Array.from({ length: 5 }, (_, i) => ({
    job_id: String(i), kind: 'diff', repository: 'Local diff', mode: 'review',
    status: 'queued', findings_count: 0, high_critical_count: 0, recorded_at: '2026-05-10T10:00:00Z',
  }))
  const controller = new AbortController()
  const slow = refreshActiveChecks(jobs, controller.signal)
  await vi.advanceTimersByTimeAsync(10_000)
  expect(await slow).toEqual({ updated: jobs, unavailable: jobs.length })
  const cancelled = refreshActiveChecks(jobs, controller.signal)
  controller.abort()
  expect(await cancelled).toEqual({ updated: jobs, unavailable: 0 })
})

it('refreshes only active jobs, retaining PR metadata and the last snapshot when a status is unavailable', async () => {
  const running: SessionReviewEntry = {
    job_id: 'active', kind: 'pr', repository: 'sample/project', pull_request: 42, mode: 'qa',
    status: 'running', findings_count: 0, high_critical_count: 0, recorded_at: '2026-05-10T10:00:00Z',
  }
  const queued = { ...running, job_id: 'stale', status: 'queued' } as const
  const done = { ...running, job_id: 'done', status: 'completed' } as const
  const fetcher = vi.fn(async (url: string) => Response.json({
    job_id: url.endsWith('/active') ? 'active' : 'other', status: 'completed', findings: [],
  }))
  vi.stubGlobal('fetch', fetcher)
  const { updated, unavailable } = await refreshActiveChecks([running, queued, done], new AbortController().signal)
  expect(fetcher).toHaveBeenCalledTimes(2)
  expect(updated[0]).toMatchObject({ ...running, status: 'completed' })
  expect(updated.slice(1)).toEqual([queued, done])
  expect(unavailable).toBe(1)
})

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
