import { buildGitHubAuthStartUrl, fetchMyDashboard, type AuthUser, type UserDashboardPayload } from './auth-client'
import { isValidGitHubOwner } from './github-names'
import { GITHUB_APP_INSTALL_URL } from './site-config'

export const onboardingPath = '/onboarding'

export function afterLogin(next: string): string {
  return next === '/dashboard' || next === '/dashboard/' ? onboardingPath : next
}

export function activeOwner(user: AuthUser): string {
  try {
    const name = sessionStorage.getItem(`mergevet.owner.${user.id}`) ?? ''
    return isValidGitHubOwner(name) ? name : ''
  } catch {
    return ''
  }
}

type OwnerListener = (userId: string, name: string) => void
const ownerListeners = new Set<OwnerListener>()

export function onOwnerChange(signal: AbortSignal, listener: OwnerListener): void {
  if (signal.aborted) return
  ownerListeners.add(listener)
  signal.addEventListener('abort', () => ownerListeners.delete(listener), { once: true })
}

export function rememberOwner(user: Pick<AuthUser, 'id'>, name: string): void {
  const selected = isValidGitHubOwner(name) ? name : ''
  try {
    const key = `mergevet.owner.${user.id}`
    if (selected) sessionStorage.setItem(key, selected)
    else sessionStorage.removeItem(key)
  } catch {
    // Repository deep links still work without browser storage.
  }
  for (const listener of ownerListeners) listener(user.id, selected)
}

export function ownerChoices(user: AuthUser, orgs: string[], connected: readonly string[]) {
  const choices = new Map<string, { name: string; kind: string }>()
  const add = (name: string, kind: string) => {
    if (isValidGitHubOwner(name) && !choices.has(name.toLowerCase())) {
      choices.set(name.toLowerCase(), { name, kind })
    }
  }
  if (user.github_login) add(user.github_login, 'Personal')
  for (const name of orgs) add(name, 'Organization')
  for (const repo of connected) add(repo.split('/')[0], 'Connected owner')
  return [...choices.values()]
}

export function element<K extends keyof HTMLElementTagNameMap>(tag: K, text = '', cls = '') {
  const node = document.createElement(tag)
  node.textContent = text
  node.className = cls
  return node
}

async function memberships(user: AuthUser, signal: AbortSignal) {
  const empty = { names: [] as string[], complete: false }
  if (!user.github_login) return empty
  try {
    const res = await fetch('/v1/me/github/organizations', { signal, cache: 'no-store' })
    if (!res.ok) return empty
    const data = await res.json()
    if (data.user_id !== user.id || !Array.isArray(data.organizations)) return empty
    return {
      names: data.organizations.filter((name: unknown) => typeof name === 'string'),
      complete: data.complete === true,
    }
  } catch {
    return empty
  }
}

export function mountOwnerPicker(
  host: HTMLElement, user: AuthUser, signal: AbortSignal,
  choose: (name: string, dashboard: UserDashboardPayload) => void,
  navigate: (path: string) => void, compact = false,
) {
  const input = element('input')
  input.type = 'search'
  input.placeholder = 'Search organizations...'
  input.setAttribute('aria-label', 'Search organizations')
  const list = element('div', '', 'vf-owners-list')
  const status = element('p', 'Loading organizations…', 'vf-owners-status')
  status.setAttribute('role', 'status')
  const actions = element('div', '', 'vf-owners-actions')
  const find = element('button', 'Find more organizations')
  find.type = 'button'
  find.addEventListener('click', () => navigate(`${onboardingPath}?find=1`))
  actions.append(find)
  if (user.github_login) {
    const refresh = element('a', 'Refresh list')
    refresh.href = buildGitHubAuthStartUrl({ next: onboardingPath, plan: user.plan })
    refresh.title = 'Sign in again with GitHub to refresh memberships'
    actions.append(refresh)
  }
  if (compact) {
    const view = element('button', 'View all organizations')
    view.type = 'button'
    view.addEventListener('click', () => navigate(onboardingPath))
    actions.append(view)
  }
  const add = element('a', 'Add organization')
  add.href = GITHUB_APP_INSTALL_URL
  add.target = '_blank'
  add.rel = 'noopener noreferrer'
  add.title = 'Manage GitHub App access on GitHub'
  actions.append(add)
  host.classList.add('vf-owners')
  host.replaceChildren(input, list, status, actions)
  if (compact) input.focus()

  void Promise.all([fetchMyDashboard({ signal }), memberships(user, signal)]).then(([dashboard, orgs]) => {
    if (signal.aborted || dashboard.user.id !== user.id) return
    const choices = ownerChoices(user, orgs.names, dashboard.repositories.map(repo => repo.full_name))
    const selected = (activeOwner(user) || user.github_login || '').toLowerCase()
    function filter() {
      list.replaceChildren()
      const q = input.value.trim().toLowerCase()
      const matches = choices.filter(item => item.name.toLowerCase().includes(q))
      for (const { name, kind } of matches) {
        const button = element('button', name)
        button.type = 'button'
        const current = name.toLowerCase() === selected
        button.setAttribute('aria-pressed', String(current))
        button.title = `${name} · ${kind}`
        button.append(element('span', current ? '✓' : compact ? '' : kind))
        button.addEventListener('click', () => choose(name, dashboard))
        list.append(button)
      }
      status.textContent = !matches.length && q ? 'No matching organizations.'
        : !user.github_login ? 'Use a public owner name or sign in with GitHub.'
        : !orgs.complete ? 'Organization list incomplete. Refresh with GitHub.'
        : ''
      status.hidden = !status.textContent
    }
    input.addEventListener('input', filter, { signal })
    filter()
  }).catch(() => {
    if (!signal.aborted) status.textContent = 'Could not load organizations. Please try again.'
  })
}
