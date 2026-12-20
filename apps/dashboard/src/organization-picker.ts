import { buildGitHubAuthStartUrl, type AuthUser } from './auth-client'
import { isValidGitHubOwner } from './github-names'
import { GITHUB_APP_ACCOUNT_PICKER } from './site-config'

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

export function ownerChoices(user: AuthUser, orgs: string[], connected: readonly string[] = [], repositoryOwners: readonly string[] = []) {
  const choices = new Map<string, { name: string; kind: string }>()
  const add = (name: string, kind: string) => {
    if (isValidGitHubOwner(name) && !choices.has(name.toLowerCase())) {
      choices.set(name.toLowerCase(), { name, kind })
    }
  }
  if (user.github_login) add(user.github_login, 'Personal')
  for (const name of orgs) add(name, 'Organization')
  for (const name of repositoryOwners) add(name, 'Repository owner')
  for (const name of connected) add(name, 'Connected owner')
  return [...choices.values()].sort((a, b) => a.name.localeCompare(b.name))
}

export function element<K extends keyof HTMLElementTagNameMap>(tag: K, text = '', cls = '') {
  const node = document.createElement(tag)
  node.textContent = text
  node.className = cls
  return node
}

export function repositoryAccessLink(label = 'Manage automatic reviews on GitHub') {
  const link = element('a', label)
  link.href = GITHUB_APP_ACCOUNT_PICKER
  link.target = '_blank'
  link.rel = 'noopener noreferrer'
  link.title = 'Choose an account and repositories for Veriforge Code Review on GitHub'
  return link
}

export function githubAppInstallChecklist() {
  const box = element('div', '', 'vf-install-checklist')
  box.append(
    element('p', 'GitHub opens the install page with All repositories selected. Before installing, choose Only select repositories and tick the exact repositories Veriforge should review.'),
  )
  const steps = element('ol')
  steps.append(
    element('li', 'Choose Only select repositories — not All repositories.'),
    element('li', 'Tick the exact repositories to review, then click Install.'),
  )
  box.append(steps)
  return box
}

function ownerNames(value: unknown): string[] {
  if (!Array.isArray(value)) return []
  return value.filter((name): name is string => typeof name === 'string' && isValidGitHubOwner(name))
}

async function memberships(user: AuthUser, signal: AbortSignal) {
  const res = await fetch('/v1/me/github/organizations', { signal, cache: 'no-store' })
  if (res.status === 401 || res.status === 403) return null
  if (!res.ok) throw new Error('Organization list unavailable')
  const data = await res.json()
  if (data.user_id !== user.id || !Array.isArray(data.organizations)) return null
  return {
    names: ownerNames(data.organizations),
    owners: ownerNames(data.repository_owners),
    connected: ownerNames(data.connected_owners),
    complete: data.complete === true,
    scopeLimited: data.scope_limited === true,
    accessUrl: typeof data.access_url === 'string' &&
      /^https:\/\/github\.com\/settings\/connections\/applications\/[A-Za-z0-9_-]+$/.test(data.access_url)
      ? data.access_url : 'https://github.com/settings/applications',
  }
}

function pickerIcon(name: 'search' | 'compass' | 'refresh' | 'folder' | 'plus' | 'check') {
  const paths = {
    search: 'M16 10a6 6 0 1 1-12 0 6 6 0 1 1 12 0zm-2 4 6 6',
    compass: 'M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0zm-5-4-6 2-2 6 6-2z',
    refresh: 'M3 11a9 9 0 0 1 15-5l3 3m0-6v6h-6m6 4a9 9 0 0 1-15 5l-3-3m0 6v-6h6',
    folder: 'M3 7a2 2 0 0 1 2-2h5l2 2h7a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z',
    plus: 'M5 12h14M12 5v14',
    check: 'M4 12l5 5L20 6',
  }
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg')
  const path = document.createElementNS(svg.namespaceURI, 'path')
  svg.setAttribute('viewBox', '0 0 24 24')
  svg.setAttribute('aria-hidden', 'true')
  path.setAttribute('d', paths[name])
  svg.append(path)
  return svg
}

export function mountOwnerPicker(
  host: HTMLElement, user: AuthUser, signal: AbortSignal,
  choose: (name: string) => void,
  navigate: (path: string) => void, compact = false,
) {
  const input = element('input')
  input.type = 'search'
  input.placeholder = 'Search organizations...'
  input.setAttribute('aria-label', 'Search organizations')
  const search = element('label', '', 'vf-owners-search')
  search.append(pickerIcon('search'), input)
  const list = element('div', '', 'vf-owners-list')
  const status = element('p', 'Loading organizations…', 'vf-owners-status')
  status.setAttribute('role', 'status')
  const actions = element('div', '', 'vf-owners-actions')
  const sync = buildGitHubAuthStartUrl({ next: onboardingPath, plan: user.plan })
  const find = element('a', 'Find more organizations')
  find.prepend(pickerIcon('compass'))
  find.href = 'https://github.com/settings/applications'
  find.target = '_blank'
  find.rel = 'noopener noreferrer'
  find.title = 'Check organization access in your authorized GitHub apps'
  const refresh = element('button', 'Refresh list')
  refresh.type = 'button'
  refresh.prepend(pickerIcon('refresh'))
  refresh.title = 'Reload the list saved in MergeVet without signing in again'
  const reconnect = element('a', user.github_login ? 'Sync via GitHub sign-in' : 'Sign in with GitHub', 'vf-owners-sync')
  reconnect.href = sync
  reconnect.title = 'Start GitHub authorization to discover new organizations and repositories'
  if (user.github_login) actions.append(find)
  actions.append(refresh)
  if (compact) {
    const view = element('button', 'View all organizations')
    view.prepend(pickerIcon('folder'))
    view.type = 'button'
    view.addEventListener('click', () => navigate(onboardingPath))
    actions.append(view)
    const add = repositoryAccessLink('Add organization')
    add.prepend(pickerIcon('plus'))
    actions.append(add)
  }
  host.classList.add('vf-owners')
  host.replaceChildren(search, list, status, actions)

  const notice = element('div', '', 'vf-owners-notice')
  notice.hidden = true
  if (!compact) host.prepend(notice)
  function renderNotice(orgs: { scopeLimited: boolean }) {
    notice.replaceChildren()
    if (orgs.scopeLimited) {
      notice.append(
        element('p', 'GitHub sign-in only identifies your account (read:user, user:email). It does not grant access to organizations or private repositories.'),
        element('p', 'To review organization repositories, install the Veriforge GitHub App on that organization and choose Only select repositories with the exact repositories ticked. Organization and repository access comes only from the GitHub App installations you approve.'),
        githubAppInstallChecklist(),
      )
      const install = repositoryAccessLink('Install GitHub App for an organization')
      install.classList.add('vf-owners-install')
      notice.append(install)
      return
    }
    notice.append(element('p', 'Some GitHub results may be missing. You can still choose an account below.'))
  }
  let choices: ReturnType<typeof ownerChoices> = []
  function filter(refreshed = false) {
    list.replaceChildren()
    const selected = (activeOwner(user) || (compact ? user.github_login : '') || '').toLowerCase()
    const q = input.value.trim().toLowerCase()
    for (const { name, kind } of choices) {
      if (!name.toLowerCase().includes(q)) continue
      const button = element('button', name)
      button.type = 'button'
      const current = name.toLowerCase() === selected
      button.setAttribute('aria-pressed', String(current))
      button.title = `${name} · ${kind}`
      if (current) button.append(pickerIcon('check'))
      button.addEventListener('click', () => choose(name))
      list.append(button)
    }
    status.textContent = !list.childElementCount && q ? 'No match in your saved list.'
      : refreshed ? 'Reloaded from MergeVet. Sign in again to sync changes from GitHub.'
      : !compact && user.github_login && choices.length === 1 && notice.hidden ? 'GitHub returned only your personal account.'
      : ''
    if (!user.github_login || (compact && (!notice.hidden || refreshed || !list.childElementCount))) {
      status.append(reconnect)
    }
    status.hidden = !status.textContent
  }
  async function load(refreshed: boolean) {
    if (refresh.disabled || signal.aborted) return
    refresh.disabled = true
    status.textContent = 'Loading organizations…'
    status.hidden = false
    notice.hidden = true
    const orgs = await memberships(user, signal).catch(() => ({
      names: [], connected: [], owners: [], complete: false, scopeLimited: false,
      accessUrl: 'https://github.com/settings/applications',
    }))
    if (signal.aborted) return
    refresh.disabled = false
    if (!orgs) {
      choices = []
      list.replaceChildren()
      status.textContent = 'Could not load organizations for this account. Reload the page or try again.'
      status.hidden = false
      return
    }
    find.href = orgs.accessUrl
    choices = ownerChoices(user, orgs.names, orgs.connected, orgs.owners)
    renderNotice(orgs)
    notice.hidden = !user.github_login || (orgs.complete && !orgs.scopeLimited)
    if (!notice.hidden && !compact) notice.append(reconnect)
    else if (!compact && user.github_login) actions.append(reconnect)
    filter(refreshed)
  }
  input.addEventListener('input', () => { if (choices.length) filter() }, { signal })
  refresh.addEventListener('click', () => void load(true), { signal })
  void load(false)
}
