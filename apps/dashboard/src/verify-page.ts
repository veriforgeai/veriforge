import './styles/verify.css'
import { createIcon, isPlainPrimaryClick } from './app-shell'
import {
  buildAuthHref,
  fetchMyDashboard,
  getCachedAuthUser,
  isAuthBootstrapped,
  subscribeAuthState,
  type UserDashboardPayload,
  type UserRepository,
} from './auth-client'
import { getOpenReview } from './open-review'
import { onboardingPath } from './organization-picker'
import { loadSessionReviews, sessionReviewFromOpenResult, upsertSessionReview, type SessionReviewEntry } from './session-reviews'

function el<K extends keyof HTMLElementTagNameMap>(tag: K, text = '', cls = ''): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag)
  node.textContent = text
  node.className = cls
  return node
}

function findingCount(job: SessionReviewEntry): string {
  return `${job.findings_count} ${job.findings_count === 1 ? 'finding' : 'findings'}`
}

function statusLabel(status: string, tone = status) {
  const label = el('span', status.charAt(0).toUpperCase() + status.slice(1), 'vf-checks-status')
  label.dataset.tone = tone
  return label
}

// The same job can be in both browser history and the account response.
function inProgress(job: SessionReviewEntry) {
  return job.status === 'queued' || job.status === 'running'
}

export function recentChecks(account: readonly SessionReviewEntry[], local: readonly SessionReviewEntry[]) {
  const timestamp = (job: SessionReviewEntry) => Date.parse(job.recorded_at) || 0
  const jobs = new Map<string, SessionReviewEntry>()
  for (const job of [...account, ...local]) {
    const previous = jobs.get(job.job_id)
    if (!previous || (inProgress(previous) !== inProgress(job)
      ? !inProgress(job)
      : timestamp(job) > timestamp(previous))) {
      jobs.set(job.job_id, job)
    }
  }
  return [...jobs.values()].sort((a, b) => timestamp(b) - timestamp(a))
}

export async function refreshActiveChecks(checks: readonly SessionReviewEntry[], signal: AbortSignal) {
  const updated = [...checks]
  const pending = checks.map((job, index) => ({ job, index })).filter(({ job }) => inProgress(job))
  if (!pending.length || signal.aborted) return { updated, unavailable: 0 }
  const batch = new AbortController()
  const stop = () => batch.abort()
  const timeout = setTimeout(stop, 10_000)
  signal.addEventListener('abort', stop, { once: true })
  let unavailable = 0
  // Limit simultaneous status requests when both browser and account history are populated.
  async function worker() {
    while (!batch.signal.aborted) {
      const next = pending.shift()
      if (!next) return
      const { job, index } = next
      try {
        const result = await getOpenReview(job.job_id, batch.signal)
        if (batch.signal.aborted) {
          if (!signal.aborted) unavailable++
          return
        }
        const snapshot = sessionReviewFromOpenResult(result, job.kind, job.recorded_at)
        // Poll responses can omit PR metadata and default to "external/diff".
        updated[index] = {
          ...job,
          status: snapshot.status,
          findings_count: snapshot.findings_count,
          high_critical_count: snapshot.high_critical_count,
          citations_verified: snapshot.citations_verified,
          model_status: snapshot.model_status ?? job.model_status,
        }
      } catch {
        if (!signal.aborted) unavailable++
      }
    }
  }
  try {
    await Promise.all(Array.from({ length: Math.min(4, pending.length) }, worker))
    return { updated, unavailable: signal.aborted ? 0 : unavailable + pending.length }
  } finally {
    clearTimeout(timeout)
    signal.removeEventListener('abort', stop)
  }
}

function activityPanel(checks: SessionReviewEntry[]) {
  const panel = el('section', '', 'vf-checks-panel')
  const active = checks.filter(inProgress)
  panel.append(el('h3', 'Review lifecycle overview'), el('h4', 'Work in progress'))
  if (!active.length) {
    const empty = el('div', '', 'vf-checks-empty')
    empty.append(el('strong', 'No active reviews'), el('p', 'No queued or running reviews in this history.'))
    panel.append(empty)
  }
  for (const job of active) {
    const line = el('div', '', 'vf-checks-row')
    line.append(el('span', job.repository), statusLabel(job.status))
    panel.append(line)
  }

  const done = checks.filter((job) => job.status === 'completed')
  const findings = done.filter((job) => job.findings_count > 0).length
  const total = checks.length - active.length
  const groups = [
    ['With findings', findings, 'var(--status-danger)'],
    ['No findings', done.length - findings, 'var(--status-ok)'],
    ['Failed', checks.filter((job) => job.status === 'failed').length, 'var(--status-warn)'],
    ['Cancelled', checks.filter((job) => job.status === 'cancelled').length, 'var(--text-tertiary)'],
  ] as const
  panel.append(el('h4', 'Review outcomes'))
  const chart = el('div', '', 'vf-checks-chart')
  const ring = el('div', '', 'vf-checks-ring')
  const center = el('div')
  center.append(el('strong', String(total)), el('span', total === 1 ? 'outcome' : 'outcomes'))
  ring.append(center)
  const legend = el('div')
  const stops: string[] = []
  let offset = 0
  for (const [name, count, color] of groups) {
    const pct = total ? (count * 100) / total : 0
    if (count) stops.push(`${color} ${offset}% ${offset + pct}%`)
    offset += pct
    const line = el('div', '', 'vf-checks-key')
    line.style.setProperty('--key-color', color)
    line.append(el('span', name), el('span', String(count)), el('span', total ? `${Math.round(pct)}%` : '—'))
    legend.append(line)
  }
  if (total) ring.style.background = `conic-gradient(${stops.join(',')})`
  chart.append(ring, legend)
  panel.append(chart, el('p', 'Based on recent review records, not automated PR test results.'))
  return panel
}

function reviewList(checks: SessionReviewEntry[]) {
  const list = el('section', '', 'vf-checks-list')
  list.append(el('h2', 'Recent activity'))
  if (!checks.length) list.append(el('p', 'No reviews recorded in this period.'))
  for (const job of checks) {
    const row = el('div', '', 'vf-checks-row')
    const name = job.pull_request ? `${job.repository} #${job.pull_request}` : job.repository
    const label = el('div')
    const date = new Date(job.recorded_at)
    label.append(el('strong', name), el('p', `${job.mode} · ${Number.isNaN(date.getTime()) ? '—' : date.toLocaleString()}`))
    row.append(label, job.status === 'completed' ? el('span', findingCount(job)) : statusLabel(job.status))
    list.append(row)
  }
  return list
}

function repositoryTable(repos: readonly UserRepository[], checks: SessionReviewEntry[]) {
  const table = el('table')
  const head = table.createTHead().insertRow()
  for (const col of ['Repository', 'Auto-review', 'Latest PR review']) head.append(el('th', col))
  const body = table.createTBody()
  for (const repo of repos) {
    const row = body.insertRow()
    const repoName = el('span', '', 'vf-checks-name')
    repoName.append(createIcon('github'), repo.full_name)
    row.insertCell().append(repoName)
    row.insertCell().append(repo.auto_review ? statusLabel('Enabled', 'enabled') : statusLabel('Disabled'), el('p', repo.default_branch))
    const latest = checks.find((job) => job.kind === 'pr' && job.repository.toLowerCase() === repo.full_name.toLowerCase())
    const result = row.insertCell()
    if (!latest) result.textContent = 'No recent PR reviews'
    else {
      result.append(statusLabel(latest.status), latest.pull_request ? ` · PR #${latest.pull_request}` : '')
      if (latest.status === 'completed') result.append(el('p', findingCount(latest)))
    }
  }
  return table
}

export function mountVerifyPage(
  container: HTMLElement,
  view: 'verify' | 'repositories',
  navigate: (path: string) => void,
) {
  const root = el('div', '', 'vf-checks')
  const banner = el('div', '', 'vf-checks-banner')
  banner.append('Have a file or diff?', link('Verify manually', '/verify?tab=manual'))
  const content = el('div')
  const notice = el('p', '', 'vf-checks-notice')
  notice.setAttribute('role', 'status')
  root.append(banner, notice, content)
  container.replaceChildren(root)
  const repositories = view === 'repositories'
  let request: AbortController | undefined
  let userId: string | undefined
  let waitingForAuth = true
  let period = 'all'
  let search = ''

  function link(label: string, href: string) {
    const anchor = el('a', label, 'vf-checks-action')
    anchor.href = href
    anchor.addEventListener('click', (event) => {
      if (!isPlainPrimaryClick(event)) return
      event.preventDefault()
      navigate(href)
    })
    return anchor
  }

  function render(data?: UserDashboardPayload, checks = recentChecks(data?.reviews ?? [], loadSessionReviews())) {
    const bar = el('div', '', 'vf-checks-bar')
    const results = el('div')
    if (repositories) {
      content.replaceChildren(el('h1', 'Repositories'), el('p', 'Connected repositories and their latest recorded pull request reviews.'), bar, results)
      if (!data) {
        if (!userId) bar.append(link('Sign in to view repositories', buildAuthHref('login', { next: '/verify?tab=repositories' })))
        return
      }
      const filter = el('input')
      filter.type = 'search'
      filter.placeholder = 'Search repositories'
      filter.setAttribute('aria-label', filter.placeholder)
      filter.value = search
      bar.append(filter, link('+ Add repository', onboardingPath))
      const update = () => {
        search = filter.value
        const matches = data.repositories.filter((repo) => repo.full_name.toLowerCase().includes(search.trim().toLowerCase()))
        results.className = 'vf-checks-table'
        results.replaceChildren(matches.length ? repositoryTable(matches, checks)
          : el('p', data.repositories.length ? 'No matching repositories.' : 'No repositories connected.'))
      }
      filter.addEventListener('input', update)
      update()
      return
    }

    const intro = el('div', '', 'vf-checks-bar')
    const copy = el('div')
    copy.append(el('h1', 'Catch bugs before they ship'), el('p', 'Check a pull request for bugs and regressions with a QA review.'))
    intro.append(copy, link('Review a PR', '/review?mode=qa'))
    const range = el('label', '', 'vf-checks-range')
    const select = el('select')
    select.setAttribute('aria-label', 'Activity period')
    select.append(new Option('Recent', 'all'), new Option('Today', '1'), new Option('Last 7 days', '7'), new Option('Last 30 days', '30'))
    select.value = period
    range.append(createIcon('calendar'), select)
    const refresh = el('button')
    refresh.type = 'button'
    refresh.title = 'Refresh activity'
    refresh.setAttribute('aria-label', refresh.title)
    refresh.append(createIcon('refresh'))
    refresh.addEventListener('click', () => void load(true))
    bar.append(el('h2', data ? 'Activity across all repositories' : 'Browser session activity'), range, refresh)
    content.replaceChildren(intro, bar, results)
    const update = () => {
      period = select.value
      const start = new Date()
      start.setHours(0, 0, 0, 0)
      const now = Date.now()
      const since = start.setDate(start.getDate() - Number(period) + 1)
      const filtered = period === 'all' ? checks : checks.filter((job) => {
        const time = Date.parse(job.recorded_at)
        return time >= since && time <= now
      })
      results.replaceChildren(activityPanel(filtered), reviewList(filtered))
    }
    select.addEventListener('change', update)
    update()
  }

  async function load(refresh = false) {
    request?.abort()
    request = new AbortController()
    const { signal } = request
    userId = getCachedAuthUser()?.id
    notice.textContent = 'Loading activity…'
    if (!refresh) content.replaceChildren()
    waitingForAuth = !isAuthBootstrapped()
    if (waitingForAuth) return
    try {
      const data = userId ? await fetchMyDashboard({ signal }) : undefined
      if (signal.aborted) return
      const checks = recentChecks(data?.reviews ?? [], loadSessionReviews())
      if (!refresh && checks.some(inProgress)) {
        render(data, checks)
        notice.textContent = 'Refreshing active jobs…'
      }
      const { updated, unavailable } = await refreshActiveChecks(checks, signal)
      if (signal.aborted) return
      // Only update existing local history; never import account-only jobs or restore cleared entries.
      const activeLocalIds = new Set(loadSessionReviews().filter(inProgress).map(job => job.job_id))
      for (const job of updated) {
        if (!inProgress(job) && activeLocalIds.has(job.job_id)) upsertSessionReview(job)
      }
      notice.textContent = unavailable ? 'Some jobs could not be refreshed. Showing their last recorded status.' : ''
      const controls = 'button, select, input, a[href]'
      const focused = Array.from(content.querySelectorAll(controls)).findIndex(node => node === document.activeElement)
      render(data, updated)
      if (focused >= 0) content.querySelectorAll<HTMLElement>(controls)[focused]?.focus({ preventScroll: true })
    } catch {
      if (signal.aborted) return
      notice.textContent = 'Could not load account activity. '
      const retry = el('button', 'Retry')
      retry.addEventListener('click', () => void load())
      notice.append(retry)
      if (!repositories) render()
    }
  }
  const unsubscribe = subscribeAuthState((user) => {
    if (user?.id !== userId || waitingForAuth) void load()
  })
  void load()
  return () => {
    unsubscribe()
    request?.abort()
  }
}
