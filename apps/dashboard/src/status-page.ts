import { observeReveals } from './motion'
import { createPublicFooter, createPublicHeader } from './public-chrome'
import {
  fetchBankStats,
  formatAcceptanceRate,
  formatBankCount,
  type BankStats,
} from './bank-stats'
import { probeServiceHealth, type FetchLike, type HealthCheckState } from './health'

export type MountStatusOptions = Readonly<{
  onNavigate?: (path: string) => void
  fetchImpl?: FetchLike
  probeHealth?: boolean
}>

export type StatusBankRow = Readonly<{
  id: string
  label: string
  available: boolean
  value: string
  detail: string
}>

export function statusBankRows(stats: BankStats): readonly StatusBankRow[] {
  const bug = stats.bug_bank
  const security = stats.security_bank
  const outcome = stats.outcome_bank
  return [
    {
      id: 'bug_bank',
      label: 'Bug Patterns Bank',
      available: bug.available,
      value: bug.available ? formatBankCount(bug.total) : 'Unavailable',
      detail: bug.available
        ? `Index coverage ${bug.coverage || `${bug.indexed}/${bug.index_total}`}`
        : 'The public API reported this aggregate as unavailable.',
    },
    {
      id: 'security_bank',
      label: 'Security Patterns Bank',
      available: security.available,
      value: security.available ? formatBankCount(security.total) : 'Unavailable',
      detail: security.available
        ? `Index coverage ${security.coverage || `${security.indexed}/${security.index_total}`}`
        : 'The public API reported this aggregate as unavailable.',
    },
    {
      id: 'outcome_bank',
      label: 'Outcome Bank',
      available: outcome?.available === true,
      value: outcome?.available ? formatBankCount(outcome.total) : 'Unavailable',
      detail: outcome?.available
        ? `Acceptance rate ${formatAcceptanceRate(outcome)}`
        : 'The public API reported this aggregate as unavailable.',
    },
  ]
}

export function describeHealthState(state: HealthCheckState): Readonly<{
  value: string
  detail: string
}> {
  if (state.kind === 'checking') {
    return { value: 'Checking…', detail: 'Waiting for the edge health check.' }
  }
  const checked = state.checkedAt
  if (state.kind === 'ok') {
    return {
      value: 'Operational',
      detail: `${state.service} responded OK at ${checked}.`,
    }
  }
  return {
    value: 'Unavailable',
    detail: `${state.message} Checked at ${checked}.`,
  }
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

function attachInternalLink(
  link: HTMLAnchorElement,
  href: string,
  onNavigate?: (path: string) => void,
  signal?: AbortSignal,
): void {
  link.href = href
  if (!onNavigate) return
  link.addEventListener(
    'click',
    (event) => {
      if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return
      event.preventDefault()
      onNavigate(href)
    },
    signal ? { signal } : undefined,
  )
}

type StatusCard = Readonly<{
  value: HTMLElement
  detail: HTMLElement
}>

function createStatusCard(kicker: string, title: string, id: string): Readonly<{
  card: HTMLElement
  handle: StatusCard
}> {
  const card = el('article', undefined, 'vf-eval-card')
  card.dataset.reveal = ''
  card.dataset.statusCard = id
  const value = el('p', 'Checking…', 'vf-status-value')
  value.setAttribute('role', 'status')
  const detail = el('p', 'Fetching live data…', 'vf-status-detail')
  card.append(el('span', kicker, 'vf-eval-stat-kicker'), el('h2', title), value, detail)
  return { card, handle: { value, detail } }
}

function setCard(
  handle: StatusCard,
  value: string,
  detail: string,
  state: 'checking' | 'ok' | 'unavailable',
): void {
  handle.value.textContent = value
  handle.value.dataset.statusState = state
  handle.detail.textContent = detail
}

export function mountStatusPage(
  root: HTMLElement,
  options: MountStatusOptions = {},
): () => void {
  document.title = 'System Status — MergeVet'

  const controller = new AbortController()
  const { signal } = controller

  const wrapper = el('div', undefined, 'vf-landing-root vf-eval-root')
  const header = createPublicHeader({
    activePath: '/status',
    signal,
    onNavigate: options.onNavigate,
  })

  const main = el('main', undefined, 'vf-landing-main vf-eval-main')
  const hero = el('section', undefined, 'vf-pricing-hero')
  const heroContainer = el('div', undefined, 'vf-landing-container')
  const heroInner = el('div', undefined, 'vf-pricing-hero-inner')
  const recheckButton = el('button', 'Re-check status', 'vf-status-recheck') as HTMLButtonElement
  recheckButton.type = 'button'
  heroInner.append(
    el('p', 'SYSTEM STATUS', 'vf-landing-eyebrow'),
    el('h1', 'Service health and public bank totals, in plain language.'),
    el(
      'p',
      'This page reads the live edge health probe and the public bank aggregates. The machine-readable endpoints remain at /healthz and /v1/open/bank-stats.',
      'vf-pricing-hero-lead',
    ),
    recheckButton,
  )
  heroContainer.append(heroInner)
  hero.append(heroContainer)

  const section = el('section', undefined, 'vf-landing-section')
  const container = el('div', undefined, 'vf-landing-container')
  const grid = el('div', undefined, 'vf-eval-card-grid')

  const healthCard = createStatusCard('EDGE', 'Edge health', 'health')
  const bugCard = createStatusCard('BUG PATTERNS BANK', 'Bug Patterns Bank', 'bug_bank')
  const securityCard = createStatusCard('SECURITY PATTERNS BANK', 'Security Patterns Bank', 'security_bank')
  const outcomeCard = createStatusCard('OUTCOME BANK', 'Outcome Bank', 'outcome_bank')

  const bankCards = new Map<string, StatusCard>([
    ['bug_bank', bugCard.handle],
    ['security_bank', securityCard.handle],
    ['outcome_bank', outcomeCard.handle],
  ])

  grid.append(healthCard.card, bugCard.card, securityCard.card, outcomeCard.card)
  container.append(grid)
  section.append(container)

  const footer = createPublicFooter({
    signal,
    onNavigate: options.onNavigate,
    fetchImpl: options.fetchImpl,
    probeHealth: false,
  })
  wrapper.append(header, main, footer)
  main.append(hero, section)
  root.replaceChildren(wrapper)

  const fetchImpl = options.fetchImpl ?? (typeof fetch === 'function' ? fetch : undefined)
  let generation = 0

  const renderHealth = (state: HealthCheckState): void => {
    const view = describeHealthState(state)
    setCard(
      healthCard.handle,
      view.value,
      view.detail,
      state.kind === 'ok' ? 'ok' : state.kind === 'error' ? 'unavailable' : 'checking',
    )
    footer.updateHealthState(state)
  }

  const renderBanks = (stats: BankStats | null): void => {
    if (!stats) {
      for (const handle of bankCards.values()) {
        setCard(
          handle,
          'Unavailable',
          'The public bank API did not respond. Use Re-check status to try again.',
          'unavailable',
        )
      }
      return
    }
    for (const row of statusBankRows(stats)) {
      const handle = bankCards.get(row.id)
      if (!handle) continue
      setCard(handle, row.value, row.detail, row.available ? 'ok' : 'unavailable')
    }
  }

  const runChecks = (refresh = true): void => {
    generation += 1
    const current = generation
    renderHealth({ kind: 'checking' })
    setCard(healthCard.handle, 'Checking…', 'Waiting for the edge health check.', 'checking')
    for (const handle of bankCards.values()) {
      setCard(handle, 'Checking…', 'Fetching live data…', 'checking')
    }
    if (fetchImpl) {
      void probeServiceHealth(fetchImpl, signal).then((state) => {
        if (signal.aborted || current !== generation) return
        renderHealth(state)
      })
    } else {
      renderHealth({
        kind: 'error',
        message: 'No fetch implementation is available in this environment.',
        checkedAt: new Date().toISOString(),
      })
    }
    void fetchBankStats(signal, { refresh }).then((stats) => {
      if (signal.aborted || current !== generation) return
      renderBanks(stats)
    })
  }

  recheckButton.addEventListener('click', () => runChecks(true), { signal })
  runChecks()
  observeReveals(wrapper, signal)

  return () => {
    controller.abort()
  }
}
