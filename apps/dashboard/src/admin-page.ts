// Admin overview styles are loaded with this module via src/styles/admin.css.

export type AdminBankSummary = Readonly<{
  available: boolean
  total: number
  updated_at?: string
  wave_count?: number
}>

export type AdminOverview = Readonly<{
  generated_at: string
  service_health: Readonly<{
    available: boolean
    status: string
    service: string
    checked_at: string
    storage: Readonly<{
      durable: boolean
      jobs: number
      max_jobs: number
      active_jobs: number
      terminal_jobs: number
      retained_content_bytes: number
      max_content_bytes: number
      used_ratio: number
      retention: string
      warning: boolean
    }>
  }>
  banks: Readonly<Record<'bug' | 'security' | 'outcome' | 'hard_negative', AdminBankSummary>>
  wave_status: Readonly<{
    label?: string
    available: boolean
    reason?: string
    note?: string
    security_waves?: number
    waves?: ReadonlyArray<Readonly<{ wave: number; curated: number; total_after: number }>>
    bug_total?: number
    bug_updated_at?: string
    bank_updated_at?: string
  }>
  review_jobs: Readonly<{
    available: boolean
    scope: string
    reason?: string
    total: number
    queued: number
    running: number
    completed: number
    failed: number
    cancelled: number
  }>
  quota_usage: Readonly<{
    available: boolean
    month: string
    reason?: string
    accounts: number
    used_this_month: number
    monthly_limit: number
  }>
  anonymous_budget: Readonly<{
    available: boolean
    reason?: string
    hourly_limit: number
    hourly_used: number
    daily_limit: number
    daily_used: number
  }>
  metering: Readonly<{
    available: boolean
    reason?: string
    records: number
    input_chars: number
    by_plan?: Readonly<Record<string, number>>
    tokens_cost_available: boolean
    tokens_cost_reason?: string
    usage_records?: number
    prompt_tokens?: number
    completion_tokens?: number
    total_tokens?: number
    cached_tokens?: number
    cost_usd?: number
    incomplete?: boolean
    note: string
  }>
  github_app_installations: Readonly<{
    available: boolean
    reason: string
    total?: number
    suspended?: number
    checked_at?: string
  }>
}>

export class AdminOverviewApiError extends Error {
  readonly status: number

  constructor(message: string, status: number) {
    super(message)
    this.name = 'AdminOverviewApiError'
    this.status = status
  }
}

export const ADMIN_OVERVIEW_URL = '/v1/admin/overview'

function messageFromBody(body: unknown, fallback: string): string {
  if (!body || typeof body !== 'object') return fallback
  const record = body as Record<string, unknown>
  const nested = record.error
  if (nested && typeof nested === 'object') {
    const message = (nested as Record<string, unknown>).message
    if (typeof message === 'string' && message.trim()) return message
  }
  if (typeof record.error === 'string' && record.error.trim()) return record.error
  if (typeof record.message === 'string' && record.message.trim()) return record.message
  return fallback
}

export async function fetchAdminOverview(
  fetchImpl: typeof fetch = fetch,
  signal?: AbortSignal,
): Promise<AdminOverview> {
  let response: Response
  try {
    response = await fetchImpl(ADMIN_OVERVIEW_URL, {
      method: 'GET',
      credentials: 'same-origin',
      headers: { Accept: 'application/json' },
      signal,
    })
  } catch (error) {
    if (error instanceof DOMException && error.name === 'AbortError') throw error
    throw new AdminOverviewApiError('The admin endpoint could not be reached. Check your connection and retry.', 0)
  }
  let body: unknown = null
  try {
    body = await response.json()
  } catch {
    body = null
  }
  if (!response.ok) {
    const fallback = response.status === 401
      ? 'Sign in required to view the admin overview.'
      : response.status === 403
        ? 'This account is not authorized for admin access.'
        : `Admin endpoint returned HTTP ${response.status}.`
    throw new AdminOverviewApiError(messageFromBody(body, fallback), response.status)
  }
  if (!isAdminOverviewPayload(body)) {
    throw new AdminOverviewApiError('The admin endpoint returned an unexpected response.', response.status)
  }
  return body
}

const ADMIN_OVERVIEW_SECTIONS = [
  'service_health',
  'banks',
  'wave_status',
  'review_jobs',
  'quota_usage',
  'anonymous_budget',
  'metering',
  'github_app_installations',
] as const

function isAdminOverviewPayload(body: unknown): body is AdminOverview {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return false
  const record = body as Record<string, unknown>
  return ADMIN_OVERVIEW_SECTIONS.every((section) => {
    const value = record[section]
    return Boolean(value) && typeof value === 'object' && !Array.isArray(value)
  })
}

const BANK_LABELS: Readonly<Record<keyof AdminOverview['banks'], Readonly<{ label: string; detail: string }>>> = {
  bug: { label: 'Bug bank', detail: 'Curated patterns in the public Bug Patterns Bank' },
  security: { label: 'Security bank', detail: 'Counts-only aggregate from the private bank' },
  outcome: { label: 'Outcome bank', detail: 'Recorded review outcomes' },
  hard_negative: { label: 'Hard negatives', detail: 'Negative examples used in evaluation' },
}

function escapeHtml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;')
}

function formatNumber(value: number): string {
  return new Intl.NumberFormat('en-US').format(Number.isFinite(value) ? value : 0)
}

function formatUsd(value: number | undefined): string {
  const amount = typeof value === 'number' && Number.isFinite(value) && value > 0 ? value : 0
  return new Intl.NumberFormat('en-US', {
    style: 'currency',
    currency: 'USD',
    minimumFractionDigits: 2,
    maximumFractionDigits: 6,
  }).format(amount)
}

function formatTimestamp(value: string | undefined): string {
  if (!value) return 'Not reported'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  return new Intl.DateTimeFormat('en-US', {
    dateStyle: 'medium',
    timeStyle: 'short',
    timeZone: 'UTC',
  }).format(date) + ' UTC'
}

function progressPercent(used: number, limit: number): number {
  if (!Number.isFinite(used) || !Number.isFinite(limit) || limit <= 0) return 0
  return Math.max(0, Math.min(100, Math.round((used / limit) * 100)))
}

function progressBar(label: string, used: number, limit: number): string {
  const percent = progressPercent(used, limit)
  return `
    <div class="admin-progress">
      <div class="admin-progress__head">
        <span>${escapeHtml(label)}</span>
        <span class="admin-num">${formatNumber(used)} / ${formatNumber(limit)}</span>
      </div>
      <div class="admin-progress__track" role="progressbar" aria-label="${escapeHtml(label)}" aria-valuemin="0" aria-valuemax="${limit}" aria-valuenow="${used}">
        <span class="admin-progress__fill" style="width: ${percent}%"></span>
      </div>
    </div>`
}

function unavailableBlock(reason: string): string {
  return `
    <div class="admin-unavailable" role="status">
      <span class="admin-unavailable__dot" aria-hidden="true"></span>
      <div>
        <strong>Not available</strong>
        <p>${escapeHtml(reason)}</p>
      </div>
    </div>`
}

function renderBankCard(key: keyof AdminOverview['banks'], bank: AdminBankSummary): string {
  const meta = BANK_LABELS[key]
  if (!bank.available) {
    return `
      <article class="admin-bank-card is-unavailable">
        <p class="admin-bank-card__label">${escapeHtml(meta.label)}</p>
        <p class="admin-bank-card__value">Not available</p>
        <p class="admin-bank-card__detail">${escapeHtml(meta.detail)}. No aggregate source is currently available.</p>
      </article>`
  }
  const wave = key === 'security' && typeof bank.wave_count === 'number'
    ? `<span class="admin-chip">${formatNumber(bank.wave_count)} waves</span>`
    : ''
  return `
    <article class="admin-bank-card">
      <div class="admin-bank-card__top">
        <p class="admin-bank-card__label">${escapeHtml(meta.label)}</p>
        ${wave}
      </div>
      <p class="admin-bank-card__value admin-num">${formatNumber(bank.total)}</p>
      <p class="admin-bank-card__detail">${escapeHtml(meta.detail)}</p>
      <p class="admin-bank-card__time">Updated ${escapeHtml(formatTimestamp(bank.updated_at))}</p>
    </article>`
}

function renderOverview(data: AdminOverview): string {
  const health = data.service_health
  const storage = health.storage
  const healthOk = health.available && health.status === 'ok'
  const banks = (Object.keys(BANK_LABELS) as Array<keyof AdminOverview['banks']>)
    .map((key) => renderBankCard(key, data.banks[key]))
    .join('')

  const jobs = data.review_jobs
  const jobsBody = jobs.available
    ? `
      <div class="admin-stat-row">
        <div class="admin-stat">
          <span class="admin-stat__label">Total</span>
          <strong class="admin-stat__value admin-num">${formatNumber(jobs.total)}</strong>
        </div>
        <div class="admin-stat">
          <span class="admin-stat__label">Completed</span>
          <strong class="admin-stat__value admin-num">${formatNumber(jobs.completed)}</strong>
        </div>
        <div class="admin-stat">
          <span class="admin-stat__label">Failed</span>
          <strong class="admin-stat__value admin-num">${formatNumber(jobs.failed)}</strong>
        </div>
      </div>
      <div class="admin-split-list">
        <span><span class="admin-muted">Queued</span><span class="admin-num">${formatNumber(jobs.queued)}</span></span>
        <span><span class="admin-muted">Running</span><span class="admin-num">${formatNumber(jobs.running)}</span></span>
        <span><span class="admin-muted">Cancelled</span><span class="admin-num">${formatNumber(jobs.cancelled)}</span></span>
      </div>
      <p class="admin-note">Scope: ${escapeHtml(jobs.scope)}. Counts reset when the platform process restarts.</p>`
    : unavailableBlock(jobs.reason ?? 'Review job statistics are unavailable.')

  const quota = data.quota_usage
  const quotaBody = quota.available
    ? `
      ${progressBar(`Reviews used in ${quota.month}`, quota.used_this_month, quota.monthly_limit)}
      <div class="admin-split-list">
        <span><span class="admin-muted">Registered accounts</span><span class="admin-num">${formatNumber(quota.accounts)}</span></span>
        <span><span class="admin-muted">Monthly limit (sum)</span><span class="admin-num">${formatNumber(quota.monthly_limit)}</span></span>
      </div>
      <p class="admin-note">Aggregated across registered accounts for the current UTC month.</p>`
    : unavailableBlock(quota.reason ?? 'Quota usage is unavailable.')

  const budget = data.anonymous_budget
  const budgetBody = budget.available
    ? `
      ${progressBar('Hourly anonymous reviews', budget.hourly_used, budget.hourly_limit)}
      ${progressBar('Daily anonymous reviews', budget.daily_used, budget.daily_limit)}
      <p class="admin-note">Shared global budget for unauthenticated open reviews.</p>`
    : unavailableBlock(budget.reason ?? 'Anonymous budget state is unavailable.')

  const metering = data.metering
  const planEntries = metering.by_plan
    ? Object.entries(metering.by_plan).sort((a, b) => b[1] - a[1])
    : []
  const reviewMeteringBody = metering.available
    ? `
      <div class="admin-stat-row">
        <div class="admin-stat">
          <span class="admin-stat__label">Metered reviews</span>
          <strong class="admin-stat__value admin-num">${formatNumber(metering.records)}</strong>
        </div>
        <div class="admin-stat">
          <span class="admin-stat__label">Input characters</span>
          <strong class="admin-stat__value admin-num">${formatNumber(metering.input_chars)}</strong>
        </div>
      </div>
      ${planEntries.length > 0
        ? `<div class="admin-chips">${planEntries.map(([plan, count]) =>
            `<span class="admin-chip">${escapeHtml(plan)} <span class="admin-num">${formatNumber(count)}</span></span>`).join('')}</div>`
        : '<p class="admin-note">No plan-tagged metering records yet.</p>'}`
    : unavailableBlock(metering.reason ?? 'Metering data is unavailable.')
  const tokensBody = metering.tokens_cost_available
    ? `
      <div class="admin-stat-row">
        <div class="admin-stat">
          <span class="admin-stat__label">Total tokens</span>
          <strong class="admin-stat__value admin-num">${formatNumber(metering.total_tokens ?? 0)}</strong>
        </div>
        <div class="admin-stat">
          <span class="admin-stat__label">Cost (USD)</span>
          <strong class="admin-stat__value admin-num">${escapeHtml(formatUsd(metering.cost_usd))}</strong>
        </div>
      </div>
      <div class="admin-split-list">
        <span><span class="admin-muted">Prompt tokens</span><span class="admin-num">${formatNumber(metering.prompt_tokens ?? 0)}</span></span>
        <span><span class="admin-muted">Completion tokens</span><span class="admin-num">${formatNumber(metering.completion_tokens ?? 0)}</span></span>
        <span><span class="admin-muted">Cached tokens</span><span class="admin-num">${formatNumber(metering.cached_tokens ?? 0)}</span></span>
        <span><span class="admin-muted">AI usage records</span><span class="admin-num">${formatNumber(metering.usage_records ?? 0)}</span></span>
      </div>
      ${metering.tokens_cost_reason ? `<p class="admin-note">${escapeHtml(metering.tokens_cost_reason)}</p>` : ''}`
    : `<div class="admin-callout">
        <strong>Tokens and cost are not available yet.</strong>
        <p>${escapeHtml(metering.tokens_cost_reason ?? 'No AI usage records have been written yet.')}</p>
      </div>`
  const meteringBody = `
    ${reviewMeteringBody}
    <h3 class="admin-subhead">AI tokens and cost</h3>
    ${tokensBody}
    <p class="admin-note">${escapeHtml(metering.note)}</p>
    ${metering.incomplete ? '<p class="admin-warning" role="status">Totals are partial: a metering log exceeds the bounded read limit.</p>' : ''}`

  const wave = data.wave_status
  const installations = data.github_app_installations

  return `
    <div class="admin-page">
      <header class="admin-head">
        <div class="admin-head__copy">
          <p class="admin-eyebrow">Restricted operations</p>
          <h1 class="admin-title">Admin overview</h1>
          <p class="admin-subtitle">Aggregate platform health, bank totals, review activity, and usage limits. No pattern contents, repository names, or secrets are shown.</p>
        </div>
        <div class="admin-head__actions">
          <button type="button" class="admin-button admin-button--primary" data-admin-action="refresh">Refresh</button>
          <a class="admin-button" href="/dashboard">Back to dashboard</a>
        </div>
      </header>

      <div class="admin-meta-strip">
        <span class="admin-health-pill ${healthOk ? 'is-ok' : 'is-down'}">
          <span class="admin-health-pill__dot" aria-hidden="true"></span>
          ${healthOk ? 'Service healthy' : 'Service degraded'}
        </span>
        <span>${escapeHtml(health.service || 'platform-go')}</span>
        <span class="admin-meta-strip__sep" aria-hidden="true">/</span>
        <span>Snapshot ${escapeHtml(formatTimestamp(data.generated_at))}</span>
      </div>

      <section class="admin-section" aria-labelledby="admin-banks-heading">
        <div class="admin-section__head">
          <div>
            <p class="admin-kicker">Data banks</p>
            <h2 id="admin-banks-heading">Aggregate totals</h2>
          </div>
          <p class="admin-section__hint">Updated timestamps come from the bank snapshots.</p>
        </div>
        <div class="admin-bank-grid">${banks}</div>
      </section>

      <section class="admin-section admin-section--split" aria-labelledby="admin-health-heading">
        <div class="admin-panel">
          <div class="admin-panel__head">
            <div>
              <p class="admin-kicker">Runtime</p>
              <h2 id="admin-health-heading">Service health</h2>
            </div>
            <span class="admin-chip ${healthOk ? 'is-ok' : 'is-down'}">${escapeHtml(health.status || 'unknown')}</span>
          </div>
          ${health.available
            ? `<div class="admin-split-list">
                 <span><span class="admin-muted">Service</span><span class="admin-num">${escapeHtml(health.service)}</span></span>
                 <span><span class="admin-muted">Checked at</span><span class="admin-num">${escapeHtml(formatTimestamp(health.checked_at))}</span></span>
                 <span><span class="admin-muted">Durable job storage</span><span class="admin-num">${storage.durable ? 'enabled' : 'memory only'}</span></span>
                 <span><span class="admin-muted">Jobs (active / terminal)</span><span class="admin-num">${formatNumber(storage.active_jobs)} / ${formatNumber(storage.terminal_jobs)}</span></span>
                 <span><span class="admin-muted">Job capacity</span><span class="admin-num">${formatNumber(storage.jobs)} / ${formatNumber(storage.max_jobs)}</span></span>
                 <span><span class="admin-muted">Retention</span><span class="admin-num">${escapeHtml(storage.retention || 'not reported')}</span></span>
               </div>
               ${storage.warning ? '<p class="admin-warning" role="status">Storage is above its capacity warning threshold.</p>' : ''}`
            : unavailableBlock('The service health snapshot is unavailable.')}
        </div>
        <div class="admin-panel">
          <div class="admin-panel__head">
            <div>
              <p class="admin-kicker">Cadence</p>
              <h2>${escapeHtml(wave.label ?? 'Bank promotion status')}</h2>
            </div>
            <span class="admin-chip ${wave.available ? 'is-ok' : ''}">${wave.available ? 'aggregates' : 'unavailable'}</span>
          </div>
          ${wave.available
            ? `<div class="admin-stat-row">
                 <div class="admin-stat">
                   <span class="admin-stat__label">Security bank waves</span>
                   <strong class="admin-stat__value admin-num">${formatNumber(wave.security_waves ?? 0)}</strong>
                 </div>
                 <div class="admin-stat">
                   <span class="admin-stat__label">Bug patterns</span>
                   <strong class="admin-stat__value admin-num">${formatNumber(wave.bug_total ?? 0)}</strong>
                 </div>
               </div>
               ${wave.waves && wave.waves.length > 0
                 ? `<div class="admin-chips">${wave.waves.map((w) =>
                     `<span class="admin-chip">Wave ${formatNumber(w.wave)} <span class="admin-num">${formatNumber(w.curated)} curated / ${formatNumber(w.total_after)} total</span></span>`).join('')}</div>`
                 : ''}`
            : unavailableBlock(wave.reason ?? 'Bank promotion status is unavailable.')}
          <div class="admin-split-list">
            <span><span class="admin-muted">Bug bank updated</span><span class="admin-num">${escapeHtml(formatTimestamp(wave.bug_updated_at))}</span></span>
            <span><span class="admin-muted">Latest bank update</span><span class="admin-num">${escapeHtml(formatTimestamp(wave.bank_updated_at))}</span></span>
          </div>
          ${wave.note ? `<p class="admin-note">${escapeHtml(wave.note)}</p>` : ''}
        </div>
      </section>

      <section class="admin-section admin-section--columns" aria-labelledby="admin-activity-heading">
        <h2 id="admin-activity-heading" class="admin-visually-hidden">Review activity and limits</h2>
        <div class="admin-panel">
          <div class="admin-panel__head">
            <div>
              <p class="admin-kicker">Reviews</p>
              <h2>Review jobs</h2>
            </div>
            <span class="admin-chip ${jobs.available ? 'is-ok' : ''}">${jobs.available ? 'live' : 'unavailable'}</span>
          </div>
          ${jobsBody}
        </div>
        <div class="admin-panel">
          <div class="admin-panel__head">
            <div>
              <p class="admin-kicker">Plans</p>
              <h2>Quota usage</h2>
            </div>
            <span class="admin-chip ${quota.available ? 'is-ok' : ''}">${quota.available ? escapeHtml(quota.month) : 'unavailable'}</span>
          </div>
          ${quotaBody}
        </div>
        <div class="admin-panel">
          <div class="admin-panel__head">
            <div>
              <p class="admin-kicker">Open reviews</p>
              <h2>Anonymous budget</h2>
            </div>
            <span class="admin-chip ${budget.available ? 'is-ok' : ''}">${budget.available ? 'tracked' : 'unavailable'}</span>
          </div>
          ${budgetBody}
        </div>
      </section>

      <section class="admin-section admin-section--split" aria-labelledby="admin-metering-heading">
        <div class="admin-panel">
          <div class="admin-panel__head">
            <div>
              <p class="admin-kicker">Usage ledger</p>
              <h2 id="admin-metering-heading">Metering</h2>
            </div>
            <span class="admin-chip ${metering.available ? 'is-ok' : ''}">${metering.available ? 'log present' : 'unavailable'}</span>
          </div>
          ${meteringBody}
        </div>
        <div class="admin-panel">
          <div class="admin-panel__head">
            <div>
              <p class="admin-kicker">GitHub integration</p>
              <h2>App installations</h2>
            </div>
            <span class="admin-chip ${installations.available ? 'is-ok' : ''}">${installations.available ? 'live' : 'unavailable'}</span>
          </div>
          ${installations.available
            ? `<div class="admin-stat-row">
                 <div class="admin-stat">
                   <span class="admin-stat__label">Installations</span>
                   <strong class="admin-stat__value admin-num">${formatNumber(installations.total ?? 0)}</strong>
                 </div>
                 <div class="admin-stat">
                   <span class="admin-stat__label">Suspended</span>
                   <strong class="admin-stat__value admin-num">${formatNumber(installations.suspended ?? 0)}</strong>
                 </div>
               </div>
               <p class="admin-note">Live from the GitHub App installations API (cached up to 5 minutes). Checked ${escapeHtml(formatTimestamp(installations.checked_at))}.</p>`
            : unavailableBlock(installations.reason)}
        </div>
      </section>

      <footer class="admin-footer">
        <p>Source: <code>/v1/admin/overview</code>. Access is limited to the server-side admin allowlist. Figures are aggregates only.</p>
      </footer>
    </div>`
}

function renderSkeleton(): string {
  return `
    <div class="admin-page" aria-busy="true" aria-live="polite">
      <header class="admin-head">
        <div class="admin-head__copy">
          <p class="admin-eyebrow">Restricted operations</p>
          <h1 class="admin-title">Admin overview</h1>
          <p class="admin-subtitle">Loading aggregate platform data…</p>
        </div>
      </header>
      <div class="admin-skeleton admin-skeleton--strip"></div>
      <div class="admin-bank-grid">
        ${Array.from({ length: 4 }).map(() => '<div class="admin-skeleton admin-skeleton--card"></div>').join('')}
      </div>
      <div class="admin-section admin-section--split">
        <div class="admin-skeleton admin-skeleton--panel"></div>
        <div class="admin-skeleton admin-skeleton--panel"></div>
      </div>
    </div>`
}

function renderStatusPanel(options: Readonly<{
  eyebrow: string
  title: string
  message: string
  actionLabel?: string
  actionHref?: string
  retry?: boolean
}>): string {
  const action = options.retry
    ? '<button type="button" class="admin-button admin-button--primary" data-admin-action="refresh">Try again</button>'
    : options.actionHref && options.actionLabel
      ? `<a class="admin-button admin-button--primary" href="${escapeHtml(options.actionHref)}">${escapeHtml(options.actionLabel)}</a>`
      : ''
  return `
    <div class="admin-page">
      <section class="admin-status-panel" role="alert">
        <p class="admin-eyebrow">${escapeHtml(options.eyebrow)}</p>
        <h1 class="admin-title">${escapeHtml(options.title)}</h1>
        <p class="admin-subtitle">${escapeHtml(options.message)}</p>
        <div class="admin-head__actions">
          ${action}
          <a class="admin-button" href="/dashboard">Back to dashboard</a>
        </div>
      </section>
    </div>`
}

export type MountAdminPageOptions = Readonly<{
  fetchImpl?: typeof fetch
}>

export function mountAdminPage(container: HTMLElement, options: MountAdminPageOptions = {}): () => void {
  let disposed = false
  let controller: AbortController | null = null

  const load = async (showSkeleton: boolean): Promise<void> => {
    controller?.abort()
    const current = new AbortController()
    controller = current
    if (showSkeleton) container.innerHTML = renderSkeleton()
    try {
      const data = await fetchAdminOverview(options.fetchImpl ?? fetch, current.signal)
      if (disposed || current.signal.aborted) return
      container.innerHTML = renderOverview(data)
    } catch (error) {
      if (disposed || current.signal.aborted) return
      if (error instanceof AdminOverviewApiError && error.status === 401) {
        container.innerHTML = renderStatusPanel({
          eyebrow: 'Authentication required',
          title: 'Sign in required',
          message: 'Sign in with an allowlisted admin account to view the admin overview.',
          actionLabel: 'Sign in',
          actionHref: '/login?next=%2Fadmin',
        })
        return
      }
      if (error instanceof AdminOverviewApiError && error.status === 403) {
        container.innerHTML = renderStatusPanel({
          eyebrow: 'Access denied',
          title: 'Admin access required',
          message: 'Your signed-in account is not on the admin allowlist. No aggregate data was returned.',
        })
        return
      }
      const message = error instanceof Error && error.message
        ? error.message
        : 'The admin overview could not be loaded.'
      container.innerHTML = renderStatusPanel({
        eyebrow: 'Admin overview',
        title: 'Could not load aggregate data',
        message,
        retry: true,
      })
    }
  }

  const onClick = (event: Event): void => {
    const target = event.target
    if (!(target instanceof Element)) return
    const button = target.closest<HTMLButtonElement>('[data-admin-action="refresh"]')
    if (!button) return
    button.disabled = true
    void load(true)
  }

  container.addEventListener('click', onClick)
  void load(true)

  return () => {
    disposed = true
    controller?.abort()
    container.removeEventListener('click', onClick)
  }
}
