import './styles/user-dashboard.css'

import {
  addUserRepository,
  AuthApiError,
  deleteUserRepository,
  deleteUserReview,
  fetchMyDashboard,
  normalizePlan,
  planDisplayLabel,
  sanitizeAvatarUrl,
  userInitials,
  type AuthPlan,
  type UserDashboardPayload,
  type UserRepository,
  type UserReviewRecord,
} from './auth-client'
import { createBrandMark } from './brand-mark'
import { isValidGitHubOwner, isValidRepoFullName, isValidRepoSegment } from './github-names'
import { githubAppInstallChecklist, onboardingPath, rememberOwner } from './organization-picker'
import { GITHUB_APP_ACCOUNT_PICKER } from './site-config'

export { isValidGitHubOwner, isValidRepoFullName }

const GITHUB_PR_URL_PATTERN =
  /^https:\/\/github\.com\/([A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38})\/([A-Za-z0-9._-]{1,100})\/pull\/[1-9][0-9]*\/?$/
const BRANCH_FORBIDDEN_CHARS = /[\u0000-\u0020\u007F~^:?*[\\\s]/

export function isValidGitHubPrUrl(value: string): boolean {
  const trimmed = value.trim()
  const match = GITHUB_PR_URL_PATTERN.exec(trimmed)
  if (!match) return false
  const repo = match[2]
  return Boolean(repo && isValidRepoSegment(repo))
}

export function isValidGitBranchName(value: string): boolean {
  if (/[\u0000-\u001F\u007F]/.test(value)) return false
  const trimmed = value.trim()
  if (!trimmed || trimmed.length > 120) return false
  if (trimmed === '@') return false
  if (BRANCH_FORBIDDEN_CHARS.test(trimmed)) return false
  if (trimmed.startsWith('-') || trimmed.startsWith('/') || trimmed.endsWith('/')) return false
  if (trimmed.includes('..') || trimmed.includes('//') || trimmed.includes('@{')) return false
  for (const segment of trimmed.split('/')) {
    if (
      !segment ||
      segment.startsWith('.') ||
      segment.endsWith('.') ||
      segment.endsWith('.lock')
    ) {
      return false
    }
  }
  return true
}

function isSafeHttpsGitHubUrl(raw: string | undefined): raw is string {
  if (!raw) return false
  return isValidGitHubPrUrl(raw)
}

export type GitHubRepoPickerItem = Readonly<{
  full_name: string
  description: string
  default_branch: string
  language: string
  stargazers_count: number
  private: boolean
  html_url: string
  updated_at: string
  already_connected: boolean
}>

export type GitHubRepoPickerResponse = Readonly<{
  owner: string
  github_linked: boolean
  github_app_install_url: string
  repositories: readonly GitHubRepoPickerItem[]
}>

export type FetchGitHubReposOptions = Readonly<{
  owner?: string
  fetchImpl?: typeof fetch
  signal?: AbortSignal
}>

type DiscoveredRepo = Pick<GitHubRepoPickerItem, 'full_name' | 'default_branch' | 'private'>
type Inventory = { repositories: DiscoveredRepo[]; complete: boolean }

function allRepositories(connected: readonly UserRepository[], inventory?: Inventory) {
  const visible = new Map<string, UserRepository | DiscoveredRepo>()
  for (const repo of connected) visible.set(repo.full_name.toLowerCase(), repo)
  for (const repo of inventory?.repositories ?? []) {
    const key = repo.full_name.toLowerCase()
    if (!visible.has(key)) visible.set(key, repo)
  }
  return [...visible.values()]
}

function connectDiscovery(repo: DiscoveredRepo, userId: string, options: MountUserDashboardOptions, signal: AbortSignal, reload: () => void) {
  const button = el('button', 'Connect', 'vf-repo-link')
  button.type = 'button'
  button.title = 'Save this repository to your workspace. Automatic reviews require GitHub App access.'
  button.addEventListener('click', async () => {
    if (button.disabled || signal.aborted) return
    button.disabled = true
    button.textContent = 'Connecting…'
    try {
      await addUserRepository({
        expected_user_id: userId, full_name: repo.full_name, default_branch: repo.default_branch, auto_review: true,
      }, { fetchImpl: options.fetchImpl, signal })
      if (!signal.aborted) reload()
    } catch (error) {
      if (signal.aborted) return
      button.disabled = false
      button.textContent = error instanceof AuthApiError ? error.message : 'Could not connect. Retry'
    }
  }, { signal })
  return button
}

export async function fetchGitHubInventory(userId: string, options: FetchGitHubReposOptions): Promise<Inventory> {
  const suffix = options.owner ? `?owner=${encodeURIComponent(options.owner)}` : ''
  const empty = { repositories: [], complete: false }
  try {
    const response = await (options.fetchImpl ?? fetch)(`/v1/me/github/inventory${suffix}`, {
      cache: 'no-store', signal: options.signal,
    })
    if (!response.ok) return empty
    const data = await response.json()
    if (data.user_id !== userId || !Array.isArray(data.repositories)) return empty
    const repositories: DiscoveredRepo[] = []
    for (const repo of data.repositories) {
      if (typeof repo?.full_name !== 'string' || !isValidRepoFullName(repo.full_name)) continue
      if (options.owner && repo.full_name.split('/')[0].toLowerCase() !== options.owner.toLowerCase()) continue
      repositories.push({
        full_name: repo.full_name,
        default_branch: typeof repo.default_branch === 'string' && repo.default_branch ? repo.default_branch : 'main',
        private: repo.private === true,
      })
    }
    return { repositories, complete: data.complete === true }
  } catch {
    return empty
  }
}

const MAX_PICKER_ERROR_CHARS = 240
const MAX_PICKER_DESC_CHARS = 140

function stripControlChars(value: string): string {
  return value.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '')
}

function truncateCodePoints(value: string, maxChars: number): string {
  if (!Number.isFinite(maxChars)) return ''
  const limit = Math.trunc(maxChars)
  if (limit <= 0) return ''
  const chars = Array.from(value)
  if (chars.length <= limit) return value
  if (limit === 1) return '…'
  return `${chars.slice(0, limit - 1).join('').trimEnd()}…`
}

export function sanitizeGitHubAppInstallUrl(raw: unknown): string | undefined {
  if (typeof raw !== 'string') return undefined
  const trimmed = raw.trim()
  if (!trimmed || /[\u0000-\u001F\u007F]/.test(trimmed)) return undefined
  try {
    const parsed = new URL(trimmed)
    if (parsed.protocol !== 'https:') return undefined
    if (parsed.hostname.toLowerCase() !== 'github.com') return undefined
    if (parsed.username || parsed.password || parsed.port) return undefined
    if (!parsed.pathname.startsWith('/') || parsed.pathname.length <= 1) return undefined
    return parsed.toString()
  } catch {
    return undefined
  }
}

export function truncatePickerDescription(raw: string, maxCodePoints = MAX_PICKER_DESC_CHARS): string {
  const normalized = stripControlChars(raw).replace(/\s+/g, ' ').trim()
  if (!normalized) return ''
  return truncateCodePoints(normalized, maxCodePoints)
}

function sanitizeGitHubRepoHtmlUrl(raw: unknown): string {
  const safe = sanitizeGitHubAppInstallUrl(raw)
  return safe ?? ''
}

function sanitizePlainPickerError(raw: string): string {
  const cleaned = stripControlChars(raw).replace(/\s+/g, ' ').trim()
  if (!cleaned) return ''
  if (
    /^(?:<!doctype\b|<\?xml\b)/i.test(cleaned) ||
    /<\/?(?:html|head|body|title|h[1-6]|p|div|section|main|script|style)\b[^>]*>/i.test(cleaned)
  ) {
    return ''
  }
  return truncateCodePoints(cleaned, MAX_PICKER_ERROR_CHARS)
}

function isAbortError(error: unknown): boolean {
  return (
    (typeof DOMException !== 'undefined' &&
      error instanceof DOMException &&
      error.name === 'AbortError') ||
    (error instanceof Error && error.name === 'AbortError')
  )
}

export function parseGitHubRepoPickerResponse(
  raw: unknown,
  status = 502,
): GitHubRepoPickerResponse {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new AuthApiError(
      'Received an invalid GitHub repository payload from MergeVet.',
      status,
      'invalid_response',
    )
  }
  const obj = raw as Record<string, unknown>
  if (!Array.isArray(obj.repositories)) {
    throw new AuthApiError(
      'GitHub repository response is missing repositories list.',
      status,
      'invalid_response',
    )
  }

  const rawOwner = typeof obj.owner === 'string' ? stripControlChars(obj.owner).trim() : ''
  const owner = rawOwner && isValidGitHubOwner(rawOwner) ? rawOwner : ''
  const githubLinked = obj.github_linked === true
  const githubAppInstallUrl = sanitizeGitHubAppInstallUrl(obj.github_app_install_url) ?? ''

  const repositories: GitHubRepoPickerItem[] = []
  for (const entry of obj.repositories) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue
    const item = entry as Record<string, unknown>
    const fullName = typeof item.full_name === 'string' ? item.full_name.trim() : ''
    if (!isValidRepoFullName(fullName)) continue

    const rawBranch = typeof item.default_branch === 'string' ? item.default_branch.trim() : ''
    if (rawBranch && !isValidGitBranchName(rawBranch)) continue
    const defaultBranch = rawBranch || 'main'
    const description =
      typeof item.description === 'string'
        ? stripControlChars(item.description).replace(/\s+/g, ' ').trim()
        : ''
    const language =
      typeof item.language === 'string'
        ? truncateCodePoints(stripControlChars(item.language).trim(), 48)
        : ''
    const stargazersCount =
      typeof item.stargazers_count === 'number' &&
      Number.isFinite(item.stargazers_count) &&
      item.stargazers_count >= 0
        ? Math.trunc(item.stargazers_count)
        : 0
    const updatedAt = typeof item.updated_at === 'string' ? stripControlChars(item.updated_at).trim() : ''

    repositories.push({
      full_name: fullName,
      description,
      default_branch: defaultBranch,
      language,
      stargazers_count: stargazersCount,
      private: item.private === true,
      html_url: sanitizeGitHubRepoHtmlUrl(item.html_url),
      updated_at: updatedAt,
      already_connected: item.already_connected === true,
    })
  }

  return {
    owner,
    github_linked: githubLinked,
    github_app_install_url: githubAppInstallUrl,
    repositories,
  }
}

async function parsePickerErrorBody(
  response: Response,
): Promise<{ message: string; code?: string }> {
  let rawMessage = ''
  let code: string | undefined
  try {
    const text = await response.text()
    if (text) {
      try {
        const rawParsed: unknown = JSON.parse(text)
        if (rawParsed && typeof rawParsed === 'object' && !Array.isArray(rawParsed)) {
          const parsed = rawParsed as Record<string, unknown>
          if (typeof parsed.error === 'string' && parsed.error.trim()) {
            rawMessage = sanitizePlainPickerError(parsed.error)
          } else if (
            parsed.error &&
            typeof parsed.error === 'object' &&
            !Array.isArray(parsed.error) &&
            typeof (parsed.error as Record<string, unknown>).message === 'string'
          ) {
            rawMessage = sanitizePlainPickerError(
              String((parsed.error as Record<string, unknown>).message),
            )
          } else if (typeof parsed.message === 'string' && parsed.message.trim()) {
            rawMessage = sanitizePlainPickerError(parsed.message)
          }
          if (typeof parsed.code === 'string' && parsed.code.trim()) {
            code = parsed.code.trim()
          }
        }
      } catch {
        const contentType = response.headers?.get?.('content-type')?.toLowerCase() ?? ''
        rawMessage = contentType.includes('text/html') ? '' : sanitizePlainPickerError(text)
      }
    }
  } catch {
    // Ignore error body read failures.
  }

  if (rawMessage) return { message: rawMessage, code }
  if (response.status === 400) {
    return { message: 'Invalid GitHub username or organization.', code: code ?? 'invalid_owner' }
  }
  if (response.status === 401) {
    return { message: 'Your session has expired. Please sign in again.', code: code ?? 'unauthorized' }
  }
  if (response.status === 404) {
    return { message: 'GitHub user or organization not found.', code: code ?? 'not_found' }
  }
  if (response.status === 429) {
    return {
      message: 'GitHub rate limit exceeded. Please wait a moment and try again.',
      code: code ?? 'rate_limited',
    }
  }
  if (response.status === 502 || response.status === 503 || response.status === 504) {
    return {
      message: 'Could not reach GitHub right now. Please try again shortly.',
      code: code ?? 'upstream_error',
    }
  }
  return {
    message: `Could not load GitHub repositories (HTTP ${response.status}).`,
    code,
  }
}

export async function fetchGitHubRepos(
  options: FetchGitHubReposOptions = {},
): Promise<GitHubRepoPickerResponse> {
  const fetchFn = options.fetchImpl ?? (typeof fetch === 'function' ? fetch : undefined)
  if (!fetchFn) {
    throw new AuthApiError('Network client is unavailable in this environment.', 0, 'no_fetch')
  }

  const trimmedOwner = typeof options.owner === 'string' ? options.owner.trim() : ''
  if (trimmedOwner && !isValidGitHubOwner(trimmedOwner)) {
    throw new AuthApiError(
      'Enter a valid GitHub username or organization (letters, numbers, and single hyphens, max 39 chars).',
      400,
      'invalid_owner',
    )
  }

  const url = trimmedOwner
    ? `/v1/me/github/repos?owner=${encodeURIComponent(trimmedOwner)}`
    : '/v1/me/github/repos'

  let response: Response
  try {
    response = await fetchFn(url, {
      method: 'GET',
      credentials: 'same-origin',
      headers: { Accept: 'application/json' },
      ...(options.signal ? { signal: options.signal } : {}),
    })
  } catch (error) {
    if (isAbortError(error)) {
      throw error
    }
    throw new AuthApiError(
      'Could not reach MergeVet to load GitHub repositories.',
      0,
      'network_error',
    )
  }

  if (!response.ok) {
    const parsed = await parsePickerErrorBody(response)
    throw new AuthApiError(parsed.message, response.status, parsed.code)
  }

  let body: unknown
  try {
    body = await response.json()
  } catch {
    throw new AuthApiError(
      'Received an invalid JSON response from GitHub repository picker.',
      response.status,
      'invalid_json',
    )
  }

  return parseGitHubRepoPickerResponse(body, response.status)
}

function formatDate(iso: string | undefined): string {
  if (!iso) return 'Date unavailable'
  const date = new Date(iso)
  if (Number.isNaN(date.valueOf())) return 'Date unavailable'
  return new Intl.DateTimeFormat('en', { dateStyle: 'medium', timeStyle: 'short' }).format(date)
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

export function formatReviewMode(mode: unknown): string {
  if (typeof mode !== 'string') return 'REVIEW'
  const cleaned = mode.replace(/[\u0000-\u001F\u007F]/g, '').trim()
  if (!cleaned || !/^[A-Za-z0-9_-]{1,32}$/.test(cleaned)) return 'REVIEW'
  return cleaned.toUpperCase()
}

function statusPillClass(status: string): string {
  if (status === 'completed') return 'vf-ud-status-pill is-completed'
  if (status === 'failed' || status === 'cancelled') return 'vf-ud-status-pill is-failed'
  return 'vf-ud-status-pill is-pending'
}

type FocusSnapshot = Readonly<{
  focusKey?: string
  id?: string
  sectionKey?: string
}>

function findEnclosingFocusSection(container: HTMLElement, target: unknown): string | undefined {
  let found: string | undefined
  const walk = (node: unknown, currentSection: string | undefined): boolean => {
    if (!node || typeof node !== 'object') return false
    const elNode = node as HTMLElement & { children?: ArrayLike<unknown>; dataset?: Record<string, string> }
    const nextSection = elNode.dataset?.focusSection?.trim() || currentSection
    if (elNode === target) {
      found = nextSection
      return true
    }
    if (elNode.children) {
      for (let i = 0; i < elNode.children.length; i += 1) {
        if (walk(elNode.children[i], nextSection)) return true
      }
    }
    return false
  }
  walk(container, undefined)
  return found
}

function captureActiveFocus(container: HTMLElement): FocusSnapshot | null {
  if (typeof document === 'undefined') return null
  const active = document.activeElement as
    | (HTMLElement & { dataset?: Record<string, string>; id?: string })
    | null
  if (!active) return null
  const isInside =
    typeof container.contains === 'function' ? container.contains(active) : active === container
  if (!isInside) return null
  const focusKey = active.dataset?.focusKey?.trim() || undefined
  const id = typeof active.id === 'string' && active.id.trim() ? active.id.trim() : undefined
  const sectionKey = findEnclosingFocusSection(container, active)
  if (!focusKey && !id && !sectionKey) return null
  return { focusKey, id, sectionKey }
}

function isEnabledFocusable(node: HTMLElement | null): node is HTMLElement {
  if (!node || typeof node.focus !== 'function') return false
  if (node.hidden || node.closest?.('[hidden]')) return false
  const maybeDisableable = node as HTMLElement & { disabled?: boolean }
  if (maybeDisableable.disabled) return false
  if (node.getAttribute?.('aria-disabled') === 'true') return false
  return true
}

function findFocusableBySnapshot(root: HTMLElement, snapshot: FocusSnapshot): HTMLElement | null {
  if (typeof root.querySelector === 'function') {
    const escapeCss = (val: string): string =>
      typeof CSS !== 'undefined' && typeof CSS.escape === 'function'
        ? CSS.escape(val)
        : val.replace(/["\\]/g, '\\$&')
    if (snapshot.focusKey) {
      const byKey = root.querySelector<HTMLElement>(`[data-focus-key="${escapeCss(snapshot.focusKey)}"]`)
      if (byKey) return byKey
    }
    if (snapshot.id) {
      const byId = root.querySelector<HTMLElement>(`#${escapeCss(snapshot.id)}`)
      if (byId) return byId
    }
  }
  const walk = (node: unknown): HTMLElement | null => {
    if (!node || typeof node !== 'object') return null
    const candidate = node as HTMLElement & { children?: ArrayLike<unknown> }
    if (snapshot.focusKey && candidate.dataset?.focusKey === snapshot.focusKey) return candidate
    if (snapshot.id && candidate.id === snapshot.id) return candidate
    if (candidate.children) {
      for (let i = 0; i < candidate.children.length; i += 1) {
        const hit = walk(candidate.children[i])
        if (hit) return hit
      }
    }
    return null
  }
  return walk(root)
}

function findFocusSectionContainer(root: HTMLElement, sectionKey: string | undefined): HTMLElement | null {
  if (!sectionKey) return null
  const walk = (node: unknown): HTMLElement | null => {
    if (!node || typeof node !== 'object') return null
    const candidate = node as HTMLElement & { children?: ArrayLike<unknown>; dataset?: Record<string, string> }
    if (candidate.dataset?.focusSection === sectionKey) return candidate
    if (candidate.children) {
      for (let i = 0; i < candidate.children.length; i += 1) {
        const hit = walk(candidate.children[i])
        if (hit) return hit
      }
    }
    return null
  }
  return walk(root)
}

function findFirstEnabledButton(scope: HTMLElement, exclude: HTMLElement | null): HTMLElement | null {
  const walk = (node: unknown): HTMLElement | null => {
    if (!node || typeof node !== 'object') return null
    const candidate = node as HTMLElement & { children?: ArrayLike<unknown> }
    if (
      candidate !== exclude &&
      candidate.tagName === 'BUTTON' &&
      isEnabledFocusable(candidate)
    ) {
      return candidate
    }
    if (candidate.children) {
      for (let i = 0; i < candidate.children.length; i += 1) {
        const hit = walk(candidate.children[i])
        if (hit) return hit
      }
    }
    return null
  }
  return walk(scope)
}

function restoreActiveFocus(root: HTMLElement, snapshot: FocusSnapshot | null): void {
  if (!snapshot) return
  const target = findFocusableBySnapshot(root, snapshot)
  if (isEnabledFocusable(target)) {
    target.focus({ preventScroll: true })
    return
  }
  const section = findFocusSectionContainer(root, snapshot.sectionKey)
  const fallbackButton = findFirstEnabledButton(section ?? root, target)
  if (fallbackButton) {
    fallbackButton.focus({ preventScroll: true })
    return
  }
  const fallbackContainer = section ?? root
  if (typeof fallbackContainer.focus === 'function') {
    fallbackContainer.tabIndex = -1
    fallbackContainer.setAttribute?.('tabindex', '-1')
    fallbackContainer.focus({ preventScroll: true })
  }
}

export type MountUserDashboardOptions = Readonly<{
  view?: 'overview' | 'repositories' | 'secure'
  openImporter?: boolean
  importOwner?: string
  selectedRepo?: string
  onNavigate?: (path: string) => void
  onUnauthorized?: () => void
  onUserUpdated?: () => void
  fetchImpl?: typeof fetch
}>

function githubAppInstallLink(repoFullName: string, installUrl = '') {
  const guide = el('div', undefined, 'vf-ud-install-guide')
  const link = el('a', 'Install GitHub App', 'vf-ds-btn vf-ds-btn-outline vf-ud-btn vf-ud-btn-github') as HTMLAnchorElement
  link.href = sanitizeGitHubAppInstallUrl(installUrl) ?? GITHUB_APP_ACCOUNT_PICKER
  link.target = '_blank'
  link.rel = 'noopener noreferrer'
  link.dataset.installGithubApp = repoFullName
  guide.append(link, githubAppInstallChecklist())
  return guide
}

function repositoryBrowser(
  data: UserDashboardPayload,
  options: MountUserDashboardOptions,
  signal: AbortSignal,
  reload: () => void,
  inventory?: Inventory,
): HTMLElement {
  const root = el('div', undefined, 'vf-repository-browser')
  const link = (label: string, href: string) => {
    const a = el('a', label, 'vf-repo-link')
    a.href = href
    a.addEventListener('click', (event) => {
      if (!options.onNavigate || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return
      event.preventDefault()
      options.onNavigate(href)
    }, { signal })
    return a
  }
  const search = el('input', undefined, 'vf-repo-search')
  search.type = 'search'
  search.placeholder = 'Search repositories…'
  search.setAttribute('aria-label', 'Search repositories')
  const list = el('div', undefined, 'vf-repo-list')
  const empty = el('p', '', 'vf-repo-empty')
  empty.setAttribute('role', 'status')
  const detail = el('section', undefined, 'vf-repo-detail')
  detail.setAttribute('aria-live', 'polite')
  const secure = options.view === 'secure'
  const visibleRepos = allRepositories(data.repositories, inventory)
  const prompt = el('div', undefined, 'vf-repo-prompt')
  prompt.append(createBrandMark(42), el('h2', 'Select a repository'),
    el('p', 'Choose a repository from the list to view its review settings.'))
  const rows = visibleRepos.map((repo) => {
    const button = el('button', repo.full_name, 'vf-repo-choice')
    button.type = 'button'
    button.setAttribute('aria-pressed', 'false')
    button.addEventListener('click', () => {
      if (button.getAttribute('aria-pressed') === 'true') {
        button.setAttribute('aria-pressed', 'false')
        detail.replaceChildren(prompt)
        return
      }
      for (const row of rows) row.button.setAttribute('aria-pressed', String(row.button === button))
      const owner = repo.full_name.split('/')[0]
      rememberOwner(data.user, owner)
      if (!('auto_review' in repo)) {
        detail.replaceChildren(el('h2', repo.full_name),
          el('p', 'Available on GitHub. Not connected to MergeVet yet.'), connectDiscovery(repo, data.user.id, options, signal, reload))
        return
      }
      const appMissing = repo.auto_review && repo.github_app_installed === false
      const info = el('dl', undefined, 'vf-repo-info')
      const details = [
        ['Default branch', repo.default_branch],
        ['Auto-review', appMissing ? 'Not active — GitHub App not installed' : repo.auto_review ? 'Enabled' : 'Disabled'],
      ] as const
      for (const [label, value] of details) info.append(el('dt', label), el('dd', value))
      detail.replaceChildren(
        el('h2', repo.full_name), info,
        link('Create review rule', `/scopes?repo=${encodeURIComponent(repo.full_name)}`),
        link('Manage repositories', '/dashboard?section=overview'),
      )
      if (appMissing) detail.append(githubAppInstallLink(repo.full_name))
    }, { signal })
    const row = el('div', undefined, 'vf-repo-line')
    if (secure) {
      const records = data.reviews.filter((r) =>
        r.repository.toLowerCase() === repo.full_name.toLowerCase() && r.mode === 'security',
      )
      const latest = records.filter((r) => r.status === 'completed')
        .sort((a, b) => Date.parse(b.recorded_at) - Date.parse(a.recorded_at))[0]
      row.append(el('span', repo.full_name), el('span', latest ? String(latest.findings_count) : '—'),
        el('span', latest ? String(latest.high_critical_count) : '—'),
        el('span', latest ? formatDate(latest.recorded_at) : 'Not available'))
    } else {
      row.append(button)
    }
    return { button, row, name: repo.full_name.toLowerCase() }
  })
  const filter = () => {
    const query = search.value.trim().toLowerCase()
    for (const { row, name, button } of rows) {
      row.hidden = !name.includes(query)
      if (row.hidden && button.getAttribute('aria-pressed') === 'true') {
        button.setAttribute('aria-pressed', 'false')
        detail.replaceChildren(prompt)
      }
    }
    empty.hidden = rows.some(({ row }) => !row.hidden)
    empty.textContent = rows.length ? 'No matching repositories.' : 'No repositories connected.'
  }
  search.addEventListener('input', filter, { signal })
  const selected = rows.find(({ name }) => name === options.selectedRepo?.toLowerCase())
  filter()
  const headings = el('div', undefined, 'vf-repo-line vf-repo-head')
  headings.append(el('span', 'Repository'))
  if (secure) {
    root.classList.add('is-security')
    headings.append(el('span', 'Findings'), el('span', 'High / critical'), el('span', 'Last security review'))
    root.append(el('h1', 'Repositories'), el('p', 'Latest completed security review in your recent history. Scan coverage is not available.'),
      search, link('Manage repositories', '/dashboard?section=overview'), list)
  } else {
    const rail = el('section', undefined, 'vf-repo-rail')
    rail.append(el('h1', 'Select a repository'), search, list,
      link('Workspace defaults', '/settings?tab=preferences'))
    if (inventory && !inventory.complete) rail.append(link('Refresh GitHub access', onboardingPath))
    detail.append(prompt)
    root.append(rail, detail)
    selected?.button.click()
  }
  list.append(headings, ...rows.map(({ row }) => row), empty)
  return root
}

export function mountUserDashboardPage(
  container: HTMLElement,
  options: MountUserDashboardOptions = {},
): () => void {
  const controller = new AbortController()
  const { signal } = controller

  let data: UserDashboardPayload | null = null
  let inventory: Inventory | undefined
  let loadEpoch = 0
  let launcherFeedback: { tone: 'error'; message: string } | null = null
  let launcherDraft = ''
  let activeView: 'repos' | 'reviews' | undefined
  let manualOpen = false
  let repoFilter = ''
  let repoNameDraft = ''
  let repoBranchDraft = 'main'
  let repoDraftRevision = 0
  let repoFeedback: { tone: 'ok' | 'error'; message: string } | null = null
  let reviewFeedback: { tone: 'ok' | 'error'; message: string } | null = null
  let busyRepo = false
  let deletingReviewId: string | null = null
  let deletingRepoId: string | null = null
  let renderController: AbortController | null = null
  let pickerListController: AbortController | null = null
  let pickerFetchController: AbortController | null = null

  let pickerOpen = false
  let pickerLoading = false
  let pickerLoaded = false
  let pickerOwnerDraft = ''
  let pickerOwnerTouched = false
  let pickerLoadedOwner = ''
  let pickerFilterDraft = ''
  let pickerGithubLinked = false
  let pickerAppInstallUrl = ''
  let pickerRepos: GitHubRepoPickerItem[] = []
  let pickerError: string | null = null
  let pickerLoadEpoch = 0
  const connectingPickerRepos = new Set<string>()
  const justConnectedPickerRepos = new Set<string>()

  // Register a single mount-level abort listener so re-renders never accumulate listeners.
  signal.addEventListener(
    'abort',
    () => {
      renderController?.abort()
      pickerListController?.abort()
      pickerFetchController?.abort()
    },
    { once: true },
  )

  function resetRenderListeners(): AbortSignal {
    renderController?.abort()
    pickerListController?.abort()
    pickerListController = null
    renderController = new AbortController()
    return renderController.signal
  }

  function renderLoading(): void {
    resetRenderListeners()
    const root = el('div', undefined, 'vf-ud-root vf-user-dash')
    const panel = el('section', undefined, 'vf-ud-panel')
    const head = el('div', undefined, 'vf-ud-panel-head')
    const copyWrap = el('div')
    copyWrap.append(
      el('h2', 'Loading your workspace…'),
      el('p', 'Fetching your connected repositories and recent reviews.'),
    )
    head.append(copyWrap)
    panel.append(head)
    root.append(panel)
    container.replaceChildren(root)
  }

  function renderLoadError(error: unknown): void {
    const rSignal = resetRenderListeners()
    const root = el('div', undefined, 'vf-ud-root vf-user-dash')
    const panel = el('section', undefined, 'vf-ud-panel')
    const head = el('div', undefined, 'vf-ud-panel-head')
    const copyWrap = el('div')
    const message =
      error instanceof AuthApiError
        ? error.message
        : 'Could not load your personal dashboard right now.'
    copyWrap.append(el('h2', 'Unable to load personal dashboard'), el('p', message))
    const retryBtn = el(
      'button',
      'Try again',
      'vf-ds-btn vf-ds-btn-primary vf-ud-btn vf-ud-btn-primary',
    ) as HTMLButtonElement
    retryBtn.type = 'button'
    retryBtn.dataset.focusKey = 'dashboard-retry'
    retryBtn.addEventListener('click', () => void loadDashboard(), { signal: rSignal })
    head.append(copyWrap, retryBtn)
    panel.append(head)
    root.append(panel)
    container.replaceChildren(root)
  }

  function renderDashboard(): void {
    if (!data || signal.aborted) return
    const payload = data
    const focusSnapshot = captureActiveFocus(container)
    const rSignal = resetRenderListeners()

    if (options.openImporter && pickerOpen) {
      const importer = el('div', undefined, 'vf-ud-root vf-user-dash vf-import-view')
      const back = el('a', 'Back to repositories', 'vf-repo-link')
      back.href = '/dashboard'
      importer.append(back)
      importer.append(buildGitHubPickerSection(payload.repositories, rSignal))
      if (repoFeedback) {
        const message = el('p', repoFeedback.message, 'vf-ud-feedback')
        message.setAttribute('role', 'status')
        importer.append(message)
      }
      container.replaceChildren(importer)
      restoreActiveFocus(importer, focusSnapshot)
      return
    }

    const safeUser = payload.user
    const rawEmail = typeof safeUser?.email === 'string' ? safeUser.email.trim() : ''
    const rawDisplayName =
      typeof safeUser?.display_name === 'string' ? safeUser.display_name.trim() : ''
    const displayName = rawDisplayName || rawEmail.split('@')[0]?.trim() || 'My'
    const workspaceSlug =
      typeof safeUser?.workspace_slug === 'string' && safeUser.workspace_slug.trim()
        ? safeUser.workspace_slug.trim()
        : 'personal'
    const safePlan: AuthPlan = normalizePlan(safeUser?.plan)
    const safeReviews: readonly UserReviewRecord[] = Array.isArray(payload.reviews)
      ? payload.reviews
      : []
    const safeRepos: readonly UserRepository[] = Array.isArray(payload.repositories)
      ? payload.repositories
      : []
    const visibleRepos = allRepositories(safeRepos, inventory)
    const isFirstRun = visibleRepos.length === 0 && safeReviews.length === 0
    if (!visibleRepos.length) repoFilter = ''
    if (isFirstRun) activeView = 'repos'
    activeView ??= visibleRepos.length ? 'repos' : 'reviews'

    const root = el('div', undefined, 'vf-ud-root vf-user-dash')
    root.dataset.workspaceSlug = workspaceSlug
    root.dataset.dashboardState = isFirstRun ? 'first-run' : 'active'

    const toggleGitHubPicker = (): void => {
      pickerOpen = !pickerOpen
      if (pickerOpen) {
        manualOpen = false
        pickerError = null
        if (!pickerLoaded && !pickerLoading) {
          void loadGitHubRepos()
          return
        }
        renderDashboard()
      } else {
        pickerLoadEpoch += 1
        pickerFetchController?.abort()
        pickerFetchController = null
        pickerLoading = false
        renderDashboard()
      }
    }

    const buildAvatar = (): HTMLElement => {
      const initials = userInitials({ display_name: rawDisplayName, email: rawEmail })
      const avatar = el('span', undefined, 'vf-ud-avatar')
      avatar.setAttribute('aria-hidden', 'true')
      const safeAvatarUrl = sanitizeAvatarUrl(safeUser?.avatar_url)
      if (safeAvatarUrl) {
        const img = document.createElement('img')
        img.className = 'vf-avatar-img'
        img.alt = ''
        img.width = 32
        img.height = 32
        img.referrerPolicy = 'no-referrer'
        img.decoding = 'async'
        img.setAttribute('alt', '')
        img.setAttribute('width', '32')
        img.setAttribute('height', '32')
        img.setAttribute('referrerpolicy', 'no-referrer')
        const fallbackToInitials = () => {
          if (typeof img.remove === 'function') img.remove()
          avatar.textContent = initials
        }
        img.addEventListener('error', fallbackToInitials, { once: true, signal: rSignal })
        img.src = safeAvatarUrl
        img.setAttribute('src', safeAvatarUrl)
        avatar.append(img)
        if (img.complete === true && img.naturalWidth === 0) {
          fallbackToInitials()
        }
      } else {
        avatar.textContent = initials
      }
      return avatar
    }

    const navigateToPath = (path: string): void => {
      if (options.onNavigate) {
        options.onNavigate(path)
        return
      }
      if (
        typeof window !== 'undefined' &&
        window.location &&
        typeof window.location.assign === 'function'
      ) {
        window.location.assign(path)
      }
    }

    const buildLauncherForm = (): HTMLFormElement => {
      const launcherForm = el('form', undefined, 'vf-ud-launcher-form') as HTMLFormElement
      launcherForm.noValidate = true
      const launcherInput = el('input', undefined, 'vf-ud-input') as HTMLInputElement
      launcherInput.id = 'vf-ud-launcher-pr'
      launcherInput.dataset.focusKey = 'launcher-pr-input'
      launcherInput.type = 'url'
      launcherInput.name = 'pr_url'
      launcherInput.value = launcherDraft
      launcherInput.placeholder = 'Paste a GitHub PR URL'
      launcherInput.setAttribute('aria-label', 'GitHub pull request URL')
      launcherInput.addEventListener(
        'input',
        () => {
          launcherDraft = launcherInput.value
        },
        { signal: rSignal },
      )
      const launcherBtn = el(
        'button',
        'Review PR →',
        'vf-ds-btn vf-ds-btn-primary vf-ud-btn vf-ud-btn-primary',
      ) as HTMLButtonElement
      launcherBtn.type = 'submit'
      launcherBtn.dataset.focusKey = 'launcher-submit'
      launcherForm.append(launcherInput, launcherBtn)
      launcherForm.addEventListener(
        'submit',
        (event) => {
          event.preventDefault()
          const rawUrl = launcherInput.value.trim()
          launcherDraft = rawUrl
          if (!rawUrl) {
            launcherFeedback = null
            navigateToPath('/review')
            return
          }
          if (!isValidGitHubPrUrl(rawUrl)) {
            launcherFeedback = {
              tone: 'error',
              message:
                'Enter a valid public GitHub pull request URL (e.g. https://github.com/owner/repo/pull/123).',
            }
            renderDashboard()
            return
          }
          launcherFeedback = null
          launcherDraft = ''
          navigateToPath(`/review?pr=${encodeURIComponent(rawUrl)}`)
        },
        { signal: rSignal },
      )
      return launcherForm
    }

    // Repositories panel shared across first-run and active states.
    const reposPanel = el('section', undefined, 'vf-ud-panel')
    reposPanel.id = 'vf-ud-repos'
    reposPanel.dataset.section = 'repos'
    reposPanel.dataset.focusSection = 'repos'
    reposPanel.setAttribute('aria-label', 'Repositories')
    const reposHead = el('div', undefined, 'vf-ud-panel-head')
    const manualToggle = el('button', manualOpen ? 'Cancel' : 'Add manually', 'vf-ud-btn vf-ud-manual')
    manualToggle.type = 'button'
    manualToggle.dataset.focusKey = 'manual-toggle'
    manualToggle.setAttribute('aria-expanded', String(manualOpen))
    manualToggle.setAttribute('aria-controls', 'repo-form')
    manualToggle.addEventListener('click', () => {
      manualOpen = !manualOpen
      if (pickerOpen) toggleGitHubPicker()
      else renderDashboard()
    }, { signal: rSignal })
    const importToggleBtn = el(
      'button',
      pickerOpen ? 'Close importer' : 'Import from GitHub',
      pickerOpen
        ? 'vf-ds-btn vf-ds-btn-outline vf-ud-btn is-active'
        : 'vf-ds-btn vf-ds-btn-outline vf-ud-btn vf-ud-btn-github',
    ) as HTMLButtonElement
    importToggleBtn.type = 'button'
    importToggleBtn.dataset.focusKey = 'github-picker-toggle'
    importToggleBtn.dataset.githubPickerToggle = 'true'
    importToggleBtn.setAttribute('aria-expanded', pickerOpen ? 'true' : 'false')
    importToggleBtn.setAttribute('aria-controls', 'vf-ud-github-picker')
    importToggleBtn.addEventListener('click', () => {
      if (safeUser.github_login && options.onNavigate) options.onNavigate(onboardingPath)
      else toggleGitHubPicker()
    }, { signal: rSignal })
    const repoActions = el('div', undefined, 'vf-ud-repo-actions')
    repoActions.append(importToggleBtn, manualToggle)

    const repoForm = el('form', undefined, 'vf-ud-repo-form') as HTMLFormElement
    repoForm.id = 'repo-form'
    repoForm.dataset.focusSection = 'manual'
    repoForm.hidden = !manualOpen
    repoForm.noValidate = true
    const repoInput = el('input', undefined, 'vf-ud-input') as HTMLInputElement
    repoInput.id = 'vf-ud-repo-name'
    repoInput.dataset.focusKey = 'repo-name-input'
    repoInput.type = 'text'
    repoInput.name = 'full_name'
    repoInput.value = repoNameDraft
    repoInput.placeholder = 'owner/repo'
    repoInput.setAttribute('aria-label', 'Repository owner/repo')
    repoInput.addEventListener(
      'input',
      () => {
        repoNameDraft = repoInput.value
        repoDraftRevision += 1
      },
      { signal: rSignal },
    )
    const branchInput = el('input', undefined, 'vf-ud-input') as HTMLInputElement
    branchInput.id = 'vf-ud-repo-branch'
    branchInput.dataset.focusKey = 'repo-branch-input'
    branchInput.type = 'text'
    branchInput.name = 'default_branch'
    branchInput.value = repoBranchDraft
    branchInput.placeholder = 'main'
    branchInput.setAttribute('aria-label', 'Default branch')
    branchInput.addEventListener(
      'input',
      () => {
        repoBranchDraft = branchInput.value
        repoDraftRevision += 1
      },
      { signal: rSignal },
    )
    const addRepoBtn = el(
      'button',
      busyRepo ? 'Adding…' : 'Add Repo',
      'vf-ds-btn vf-ds-btn-outline vf-ud-btn vf-ud-btn-secondary',
    ) as HTMLButtonElement
    addRepoBtn.type = 'submit'
    addRepoBtn.dataset.focusKey = 'repo-add-btn'
    addRepoBtn.disabled = busyRepo
    repoForm.append(repoInput, branchInput, addRepoBtn)
    repoForm.addEventListener(
      'submit',
      (event) => {
        event.preventDefault()
        if (busyRepo) return
        repoNameDraft = repoInput.value
        repoBranchDraft = branchInput.value
        const fullName = repoInput.value.trim()
        const defaultBranch = branchInput.value.trim() || 'main'
        if (!isValidRepoFullName(fullName)) {
          repoFeedback = {
            tone: 'error',
            message: 'Enter a valid repository in owner/repo format (e.g. veriforgeai/veriforge).',
          }
          renderDashboard()
          return
        }
        if (!isValidGitBranchName(defaultBranch)) {
          repoFeedback = {
            tone: 'error',
            message:
              'Enter a valid git branch name (max 120 chars, no spaces, "..", "@{", bare "@", leading "-"/"/", or dot-prefixed/".lock" segments).',
          }
          renderDashboard()
          return
        }
        const submitRevision = repoDraftRevision
        busyRepo = true
        repoFeedback = null
        renderDashboard()
        void addUserRepository(
          { full_name: fullName, default_branch: defaultBranch, auto_review: true },
          { fetchImpl: options.fetchImpl, signal },
        )
          .then(() => {
            if (signal.aborted) return
            busyRepo = false
            repoFilter = ''
            if (repoDraftRevision === submitRevision) {
              repoNameDraft = ''
              repoBranchDraft = 'main'
              manualOpen = false
            }
            repoFeedback = { tone: 'ok', message: `Added ${fullName} to your workspace.` }
            return loadDashboard(true)
          })
          .catch((error: unknown) => {
            if (signal.aborted) return
            busyRepo = false
            repoFeedback = {
              tone: 'error',
              message: error instanceof AuthApiError ? error.message : 'Could not add repository.',
            }
            renderDashboard()
          })
      },
      { signal: rSignal },
    )

    reposPanel.append(reposHead, buildGitHubPickerSection(safeRepos, rSignal), repoForm)
    if (repoFeedback) {
      const fb = el('div', repoFeedback.message, `vf-ud-feedback is-${repoFeedback.tone}`)
      fb.setAttribute('role', repoFeedback.tone === 'error' ? 'alert' : 'status')
      reposPanel.append(fb)
    }

    if (inventory && !inventory.complete) {
      const retry = el('a', 'GitHub list incomplete. Review access and refresh.', 'vf-ud-footer-link')
      retry.href = onboardingPath
      reposPanel.append(retry)
    }
    if (visibleRepos.length > 0) {
      const repoList = el('div', undefined, 'vf-ud-list')
      const rows = visibleRepos.map((repo) => {
        const row = buildRepoRow(repo, safeUser.id, rSignal)
        repoList.append(row)
        return { row, name: repo.full_name.toLowerCase() }
      })
      if (rows.length > 1) {
        const search = el('input', undefined, 'vf-ud-input vf-ud-search')
        search.type = 'search'
        search.placeholder = 'Filter repositories'
        search.setAttribute('aria-label', search.placeholder)
        search.dataset.focusKey = 'repo-filter'
        search.value = repoFilter
        const empty = el('div', 'No repositories match this filter.', 'vf-ud-empty')
        empty.setAttribute('role', 'status')
        const filterRows = () => {
          repoFilter = search.value
          const query = repoFilter.trim().toLowerCase()
          for (const { row, name } of rows) row.hidden = !name.includes(query)
          empty.hidden = rows.some(({ row }) => !row.hidden)
        }
        filterRows()
        search.addEventListener('input', filterRows, { signal: rSignal })
        reposHead.append(search)
        repoList.append(empty)
      } else {
        repoFilter = ''
      }
      reposPanel.append(repoList)
    } else if (!isFirstRun) {
      reposPanel.append(
        el(
          'div',
          'No repositories connected yet.',
          'vf-ud-empty',
        ),
      )
    }
    reposHead.append(repoActions)

    // Calm integrated bottom hairline footer row to Settings
    const footer = el('footer', undefined, 'vf-ud-footer')
    footer.dataset.section = 'settings-footer'
    const footerCopy = el(
      'span',
      'Review rules, notifications & workspace preferences',
      'vf-ud-footer-copy',
    )
    const settingsLink = el(
      'a',
      'Manage in Settings →',
      'vf-ud-footer-link',
    ) as HTMLAnchorElement
    settingsLink.href = '/settings'
    settingsLink.dataset.focusKey = 'dashboard-settings-link'
    settingsLink.dataset.action = 'open-settings'
    settingsLink.addEventListener(
      'click',
      (evt) => {
        const mouseEvt = evt as MouseEvent
        if (
          mouseEvt.metaKey ||
          mouseEvt.ctrlKey ||
          mouseEvt.shiftKey ||
          mouseEvt.altKey ||
          (typeof mouseEvt.button === 'number' && mouseEvt.button !== 0)
        ) {
          return
        }
        if (!options.onNavigate) return
        evt.preventDefault()
        options.onNavigate('/settings')
      },
      { signal: rSignal },
    )
    footer.append(footerCopy, settingsLink)

    const sections = el('div', undefined, 'vf-ud-sections')
    sections.dataset.layout = 'single-column'

    if (isFirstRun) {
      // First-Run Focused Welcome Hero (zero 0/0/0 KPI noise, zero debug identity pills, single primary CTA)
      const welcomeHero = el('header', undefined, 'vf-ud-welcome-hero')
      welcomeHero.dataset.section = 'welcome-hero'
      welcomeHero.dataset.focusSection = 'launcher'

      const welcomeIdentity = el('div', undefined, 'vf-ud-welcome-identity')
      const welcomeTitleRow = el('div', undefined, 'vf-ud-title-row')
      const planPill = el('span', planDisplayLabel(safePlan), `vf-plan-pill is-${safePlan}`)
      welcomeTitleRow.append(buildAvatar(), el('h1', `Welcome, ${displayName}`), planPill)

      welcomeIdentity.append(
        welcomeTitleRow,
        el(
          'p',
          'Review a public pull request or connect your first repository.',
          'vf-ud-welcome-subtitle',
        ),
      )

      const welcomeActions = el('div', undefined, 'vf-ud-welcome-actions')
      welcomeActions.append(buildLauncherForm())
      welcomeHero.append(welcomeIdentity, welcomeActions)

      if (launcherFeedback) {
        const fb = el('div', launcherFeedback.message, 'vf-ud-feedback is-error')
        fb.setAttribute('role', 'alert')
        welcomeHero.append(fb)
      }

      sections.append(reposPanel)
      root.append(welcomeHero, sections, footer)
    } else {
      const header = el('header', undefined, 'vf-ud-header')
      const titleRow = el('div', undefined, 'vf-ud-title-row')
      const h1 = el('h1', `Welcome, ${displayName}`)
      const planPill = el('span', planDisplayLabel(safePlan), `vf-plan-pill is-${safePlan}`)
      titleRow.append(buildAvatar(), h1, planPill)

      header.append(titleRow)

      const kpis = el('section', undefined, 'vf-ud-kpis')
      kpis.dataset.kpiStrip = 'true'
      kpis.setAttribute('aria-label', 'Personal workspace metrics')
      const summary = payload.summary
      for (const [label, value, tone] of [
        ['Reviews', summary.total_reviews, ''],
        ['Completed', summary.completed_reviews, 'is-emerald'],
        ['Total findings', summary.total_findings, ''],
        ['High / critical', summary.high_critical_findings, 'is-amber'],
      ] as const) {
        const metric = el('div', undefined, 'vf-ud-kpi')
        const count = el('strong', value?.toLocaleString() ?? '—', 'vf-ud-kpi-value')
        if (value == null) {
          count.title = 'Not available'
          count.setAttribute('aria-label', count.title)
        } else if (value > 0 && tone) {
          count.className += ` ${tone}`
        }
        metric.append(el('span', label, 'vf-ud-kpi-label'), count)
        kpis.append(metric)
      }

      const launcherPanel = el('section', undefined, 'vf-ud-launcher-bar')
      launcherPanel.dataset.focusSection = 'launcher'
      launcherPanel.setAttribute('aria-label', 'Run PR review')
      launcherPanel.append(buildLauncherForm())
      if (launcherFeedback) {
        const fb = el('div', launcherFeedback.message, 'vf-ud-feedback is-error')
        fb.setAttribute('role', 'alert')
        launcherPanel.append(fb)
      }

      // Recent Reviews Panel
      header.append(launcherPanel)
      const reviewsPanel = el('section', undefined, 'vf-ud-panel')
      reviewsPanel.id = 'vf-ud-reviews'
      reviewsPanel.dataset.section = 'reviews'
      reviewsPanel.dataset.focusSection = 'reviews'
      reviewsPanel.setAttribute('aria-label', 'Recent reviews')
      if (reviewFeedback) {
        const fb = el('div', reviewFeedback.message, `vf-ud-feedback is-${reviewFeedback.tone}`)
        fb.setAttribute('role', reviewFeedback.tone === 'error' ? 'alert' : 'status')
        reviewsPanel.append(fb)
      }

      if (safeReviews.length === 0) {
        reviewsPanel.append(
          el(
            'div',
            'No personal reviews yet. Paste a pull request URL above to get started.',
            'vf-ud-empty',
          ),
        )
      } else {
        const reviewList = el('div', undefined, 'vf-ud-list')
        for (const review of safeReviews) {
          reviewList.append(buildReviewRow(review, rSignal))
        }
        reviewsPanel.append(reviewList)
      }

      const views = el('div', undefined, 'vf-ud-views')
      views.setAttribute('role', 'group')
      views.setAttribute('aria-label', 'Workspace lists')
      for (const [key, label, size, panel] of [
        ['repos', 'Repositories', visibleRepos.length, reposPanel],
        ['reviews', 'Recent reviews', safeReviews.length, reviewsPanel],
      ] as const) {
        const button = el('button', label, 'vf-ud-view')
        button.type = 'button'
        button.dataset.focusKey = `view-${key}`
        button.setAttribute('aria-pressed', String(activeView === key))
        button.setAttribute('aria-controls', panel.id)
        button.append(el('span', String(size)))
        panel.hidden = activeView !== key
        button.addEventListener('click', () => {
          if (activeView === key) return
          activeView = key
          renderDashboard()
        }, { signal: rSignal })
        views.append(button)
      }
      sections.append(reposPanel, reviewsPanel)
      root.append(header, kpis, views, sections, footer)
    }

    container.replaceChildren(root)
    if (focusSnapshot?.sectionKey === 'manual' && !manualOpen && !reposPanel.hidden) {
      manualToggle.focus({ preventScroll: true })
    } else {
      restoreActiveFocus(root, focusSnapshot)
    }
  }

  function buildReviewRow(review: UserReviewRecord, rSignal: AbortSignal): HTMLElement {
    const item = el('article', undefined, 'vf-ud-item')
    item.dataset.reviewJobId = review.job_id

    const safePrUrl = isSafeHttpsGitHubUrl(review.pull_request_url)
      ? review.pull_request_url
      : undefined
    const targetPath = safePrUrl ? `/review?pr=${encodeURIComponent(safePrUrl)}` : '/review'

    const main = el('div', undefined, 'vf-ud-item-main')
    const titleLabel =
      review.pull_request !== undefined
        ? `${review.repository} · PR #${review.pull_request}`
        : review.repository
    const titleLink = el(
      'a',
      titleLabel,
      'vf-ud-item-title vf-ud-item-title-link',
    ) as HTMLAnchorElement
    titleLink.href = targetPath
    titleLink.dataset.openReview = review.job_id
    titleLink.dataset.focusKey = `open-review-${review.job_id}`
    titleLink.addEventListener(
      'click',
      (evt) => {
        const mouseEvt = evt as MouseEvent
        if (
          mouseEvt.metaKey ||
          mouseEvt.ctrlKey ||
          mouseEvt.shiftKey ||
          mouseEvt.altKey ||
          (typeof mouseEvt.button === 'number' && mouseEvt.button !== 0)
        ) {
          return
        }
        if (!options.onNavigate) return
        evt.preventDefault()
        options.onNavigate(targetPath)
      },
      { signal: rSignal },
    )
    main.append(titleLink)

    const meta = el('div', undefined, 'vf-ud-item-meta')
    meta.append(
      el('span', review.status, statusPillClass(review.status)),
      el('span', `${review.findings_count} ${review.findings_count === 1 ? 'finding' : 'findings'} · ${review.high_critical_count} high/crit`),
      el('span', formatReviewMode(review.mode)),
      el('span', formatDate(review.recorded_at)),
    )
    main.append(meta)

    const actions = el('div', undefined, 'vf-ud-item-actions')
    const openBtn = el(
      'button',
      safePrUrl ? 'Open' : 'Review',
      'vf-ds-btn vf-ds-btn-outline vf-ud-btn',
    ) as HTMLButtonElement
    openBtn.type = 'button'
    openBtn.dataset.focusKey = `open-review-btn-${review.job_id}`
    openBtn.addEventListener(
      'click',
      () => {
        if (options.onNavigate) {
          options.onNavigate(targetPath)
        } else if (
          typeof window !== 'undefined' &&
          window.location &&
          typeof window.location.assign === 'function'
        ) {
          window.location.assign(targetPath)
        }
      },
      { signal: rSignal },
    )
    actions.append(openBtn)

    const delBtn = el(
      'button',
      deletingReviewId === review.job_id ? 'Deleting…' : 'Delete',
      'vf-ds-btn vf-ds-btn-outline vf-ud-btn vf-ud-btn-danger',
    ) as HTMLButtonElement
    delBtn.type = 'button'
    delBtn.dataset.deleteReview = review.job_id
    delBtn.dataset.focusKey = `delete-review-${review.job_id}`
    delBtn.disabled = deletingReviewId === review.job_id
    delBtn.addEventListener(
      'click',
      () => {
        if (deletingReviewId) return
        deletingReviewId = review.job_id
        reviewFeedback = null
        renderDashboard()
        void deleteUserReview(review.job_id, { fetchImpl: options.fetchImpl, signal })
          .then(() => {
            if (signal.aborted) return
            deletingReviewId = null
            reviewFeedback = { tone: 'ok', message: 'Review removed from your dashboard.' }
            return loadDashboard(true)
          })
          .catch((error: unknown) => {
            if (signal.aborted) return
            deletingReviewId = null
            reviewFeedback = {
              tone: 'error',
              message: error instanceof AuthApiError ? error.message : 'Could not delete review.',
            }
            renderDashboard()
          })
      },
      { signal: rSignal },
    )
    actions.append(delBtn)

    item.append(main, actions)
    return item
  }

  function buildRepoRow(repo: UserRepository | DiscoveredRepo, userId: string, rSignal: AbortSignal): HTMLElement {
    const item = el('article', undefined, 'vf-ud-item')

    const main = el('div', undefined, 'vf-ud-item-main')
    main.append(el('span', repo.full_name, 'vf-ud-item-title'))
    const meta = el('div', undefined, 'vf-ud-item-meta')
    if (!('id' in repo)) {
      meta.append(el('span', repo.default_branch, 'vf-ud-branch'), el('span', repo.private ? 'Private' : 'Public'))
      main.append(meta)
      item.append(main, connectDiscovery(repo, userId, options, signal, () => void loadDashboard(true)))
      return item
    }
    item.dataset.repoId = repo.id
    const appMissing = repo.auto_review && repo.github_app_installed === false
    meta.append(
      el('span', repo.default_branch, 'vf-ud-branch'),
      el(
        'span',
        appMissing ? 'GitHub App not installed' : repo.auto_review ? 'Auto-review' : 'Manual review',
        appMissing ? 'vf-ud-app-missing' : repo.auto_review ? 'vf-ud-auto' : '',
      ),
    )
    main.append(meta)

    const actions = el('div', undefined, 'vf-ud-item-actions')
    const delBtn = el(
      'button',
      deletingRepoId === repo.id ? 'Removing…' : 'Remove',
      'vf-ds-btn vf-ds-btn-outline vf-ud-btn vf-ud-btn-danger',
    ) as HTMLButtonElement
    delBtn.type = 'button'
    delBtn.dataset.deleteRepo = repo.id
    delBtn.dataset.focusKey = `delete-repo-${repo.id}`
    delBtn.disabled = deletingRepoId === repo.id
    delBtn.addEventListener(
      'click',
      () => {
        if (deletingRepoId) return
        deletingRepoId = repo.id
        repoFeedback = null
        renderDashboard()
        void deleteUserRepository(repo.id, { fetchImpl: options.fetchImpl, signal })
          .then(() => {
            if (signal.aborted) return
            deletingRepoId = null
            const removedKey = repo.full_name.trim().toLowerCase()
            justConnectedPickerRepos.delete(removedKey)
            if (pickerRepos.some((item) => item.full_name.trim().toLowerCase() === removedKey)) {
              pickerRepos = pickerRepos.map((item) =>
                item.full_name.trim().toLowerCase() === removedKey
                  ? { ...item, already_connected: false }
                  : item,
              )
            }
            repoFeedback = { tone: 'ok', message: `Removed ${repo.full_name}.` }
            return loadDashboard(true)
          })
          .catch((error: unknown) => {
            if (signal.aborted) return
            deletingRepoId = null
            repoFeedback = {
              tone: 'error',
              message: error instanceof AuthApiError ? error.message : 'Could not remove repository.',
            }
            renderDashboard()
          })
      },
      { signal: rSignal },
    )
    actions.append(delBtn)
    if (appMissing) actions.prepend(githubAppInstallLink(repo.full_name, pickerAppInstallUrl))

    item.append(main, actions)
    return item
  }

  function renderPickerRepoList(
    listEl: HTMLElement,
    countEl: HTMLElement | null,
    connectedRepoNames: ReadonlySet<string>,
  ): void {
    pickerListController?.abort()
    pickerListController = new AbortController()
    const listSignal = pickerListController.signal

    if (pickerLoading) {
      if (countEl) countEl.textContent = ''
      const loadingEl = el('div', 'Loading GitHub repositories…', 'vf-ud-picker-state')
      loadingEl.setAttribute('role', 'status')
      listEl.replaceChildren(loadingEl)
      return
    }

    if (!pickerLoaded) {
      if (countEl) countEl.textContent = ''
      if (pickerError) {
        listEl.replaceChildren()
      } else {
        listEl.replaceChildren(
          el(
            'div',
            'Enter a GitHub username or organization above and click Load repos to browse public repositories.',
            'vf-ud-picker-state',
          ),
        )
      }
      return
    }

    if (pickerRepos.length === 0) {
      if (countEl) countEl.textContent = ''
      const emptyMsg =
        !pickerLoadedOwner && !pickerGithubLinked
          ? 'Enter a GitHub username or organization above and click Load repos to browse public repositories.'
          : pickerLoadedOwner
            ? `No public repositories found for @${pickerLoadedOwner}.`
            : 'No GitHub repositories found.'
      listEl.replaceChildren(el('div', emptyMsg, 'vf-ud-picker-state'))
      return
    }

    const query = pickerFilterDraft.trim().toLowerCase()
    const filtered = query
      ? pickerRepos.filter((item) => {
          const haystack = `${item.full_name} ${item.description} ${item.language} ${item.default_branch}`.toLowerCase()
          return haystack.includes(query)
        })
      : pickerRepos

    if (countEl) {
      countEl.textContent =
        pickerRepos.length > 0
          ? query
            ? `${filtered.length} of ${pickerRepos.length}`
            : `${pickerRepos.length} ${pickerRepos.length === 1 ? 'repo' : 'repos'}`
          : ''
    }

    if (filtered.length === 0) {
      listEl.replaceChildren(
        el('div', `No repositories match "${pickerFilterDraft.trim()}".`, 'vf-ud-picker-state'),
      )
      return
    }

    const rows: HTMLElement[] = []
    for (const item of filtered) {
      const normalizedKey = item.full_name.trim().toLowerCase()
      const isConnected =
        item.already_connected ||
        connectedRepoNames.has(normalizedKey) ||
        justConnectedPickerRepos.has(normalizedKey)
      const isConnecting = connectingPickerRepos.has(normalizedKey)

      const row = el('article', undefined, 'vf-ud-picker-row')
      row.dataset.pickerRepo = item.full_name

      const main = el('div', undefined, 'vf-ud-picker-row-main')
      const headLine = el('div', undefined, 'vf-ud-picker-row-head')
      headLine.append(el('span', item.full_name, 'vf-ud-picker-repo-name'))
      if (item.private) {
        headLine.append(el('span', 'Private', 'vf-ud-picker-badge is-private'))
      }
      main.append(headLine)

      const truncatedDesc = truncatePickerDescription(item.description)
      if (truncatedDesc) {
        main.append(el('p', truncatedDesc, 'vf-ud-picker-desc'))
      }

      const meta = el('div', undefined, 'vf-ud-picker-meta')
      if (item.language) {
        meta.append(el('span', item.language, 'vf-ud-picker-badge is-lang'))
      }
      meta.append(
        el('span', `★ ${item.stargazers_count}`, 'vf-ud-picker-stat'),
        el('span', `branch: ${item.default_branch}`, 'vf-ud-picker-branch'),
      )
      main.append(meta)

      const actions = el('div', undefined, 'vf-ud-picker-row-actions')
      if (isConnected) {
        const badge = el('span', 'Connected', 'vf-ud-picker-connected')
        badge.dataset.pickerConnected = item.full_name
        actions.append(badge)
        if (options.openImporter) {
          const open = el('a', 'Open', 'vf-repo-link')
          open.href = `/dashboard?repo=${encodeURIComponent(item.full_name)}`
          actions.append(open)
        }
      } else {
        const connectBtn = el(
          'button',
          isConnecting ? 'Connecting…' : '+ Connect',
          'vf-ds-btn vf-ds-btn-outline vf-ud-btn vf-ud-btn-github vf-ud-picker-connect-btn',
        ) as HTMLButtonElement
        connectBtn.type = 'button'
        connectBtn.disabled = isConnecting
        connectBtn.dataset.pickerConnect = item.full_name
        connectBtn.dataset.focusKey = `picker-connect-${item.full_name}`
        connectBtn.setAttribute('aria-label', `Connect ${item.full_name}`)
        connectBtn.addEventListener(
          'click',
          () => {
            void handleConnectPickerRepo(item)
          },
          { signal: listSignal },
        )
        actions.append(connectBtn)
      }

      row.append(main, actions)
      rows.push(row)
    }

    listEl.replaceChildren(...rows)
  }

  function buildGitHubPickerSection(
    safeRepos: readonly UserRepository[],
    rSignal: AbortSignal,
  ): HTMLElement {
    const picker = el('div', undefined, 'vf-ud-picker')
    picker.id = 'vf-ud-github-picker'
    picker.dataset.githubPicker = 'true'
    picker.setAttribute('role', 'region')
    picker.setAttribute('aria-label', 'Import repositories from GitHub')
    picker.hidden = !pickerOpen
    if (!pickerOpen) {
      return picker
    }

    const head = el('div', undefined, 'vf-ud-picker-head')
    const headCopy = el('div', undefined, 'vf-ud-picker-head-copy')
    const subtitle = pickerLoadedOwner
      ? `Up to 30 recently updated public repositories for @${pickerLoadedOwner}. Enter an organization or another username to switch owners.`
      : 'Enter a GitHub organization or username to find public repositories. Private repositories are not listed here.'
    headCopy.append(
      el('h3', 'Import from GitHub', 'vf-ud-picker-title'),
      el('p', subtitle, 'vf-ud-picker-subtitle'),
    )
    head.append(headCopy)

    const safeInstallUrl = sanitizeGitHubAppInstallUrl(pickerAppInstallUrl)
    if (safeInstallUrl) {
      const appLink = el(
        'a',
        'Auto-review PRs with GitHub App ↗',
        'vf-ud-picker-app-link',
      ) as HTMLAnchorElement
      appLink.href = safeInstallUrl
      appLink.target = '_blank'
      appLink.rel = 'noopener noreferrer'
      appLink.setAttribute('href', safeInstallUrl)
      appLink.setAttribute('target', '_blank')
      appLink.setAttribute('rel', 'noopener noreferrer')
      appLink.dataset.githubAppLink = 'true'
      appLink.dataset.focusKey = 'github-picker-app-link'
      head.append(appLink, githubAppInstallChecklist())
    }

    const ownerForm = el('form', undefined, 'vf-ud-picker-owner-form') as HTMLFormElement
    ownerForm.noValidate = true
    ownerForm.dataset.githubPickerOwnerForm = 'true'
    const ownerInput = el(
      'input',
      undefined,
      'vf-ud-input vf-ud-picker-input',
    ) as HTMLInputElement
    ownerInput.id = 'vf-ud-picker-owner'
    ownerInput.type = 'text'
    ownerInput.name = 'owner'
    ownerInput.value = pickerOwnerDraft
    ownerInput.placeholder = 'GitHub username or org'
    ownerInput.setAttribute('aria-label', 'GitHub username or org')
    ownerInput.dataset.focusKey = 'github-picker-owner-input'
    ownerInput.dataset.githubPickerOwner = 'true'
    ownerInput.addEventListener(
      'input',
      () => {
        pickerOwnerDraft = ownerInput.value
        pickerOwnerTouched = true
      },
      { signal: rSignal },
    )

    const loadBtn = el(
      'button',
      pickerLoading ? 'Loading…' : 'Load repos',
      'vf-ds-btn vf-ds-btn-outline vf-ud-btn vf-ud-btn-secondary',
    ) as HTMLButtonElement
    loadBtn.type = 'submit'
    loadBtn.disabled = pickerLoading
    loadBtn.dataset.focusKey = 'github-picker-load-btn'
    loadBtn.dataset.githubPickerLoad = 'true'
    ownerForm.append(ownerInput, loadBtn)
    ownerForm.addEventListener(
      'submit',
      (event) => {
        event.preventDefault()
        if (pickerLoading) return
        pickerOwnerDraft = ownerInput.value
        pickerOwnerTouched = true
        const trimmedOwner = ownerInput.value.trim()
        if (!trimmedOwner) {
          if (pickerGithubLinked) {
            void loadGitHubRepos()
            return
          }
          pickerError = 'Enter a GitHub username or organization to load repositories.'
          renderDashboard()
          return
        }
        if (!isValidGitHubOwner(trimmedOwner)) {
          pickerError =
            'Enter a valid GitHub username or organization (letters, numbers, and single hyphens, max 39 chars).'
          renderDashboard()
          return
        }
        void loadGitHubRepos(trimmedOwner)
      },
      { signal: rSignal },
    )

    picker.append(head, ownerForm)

    if (pickerError) {
      const errEl = el('div', pickerError, 'vf-ud-feedback is-error')
      errEl.setAttribute('role', 'alert')
      errEl.dataset.githubPickerError = 'true'
      picker.append(errEl)
    }

    const connectedRepoNames = new Set(
      safeRepos.map((repo) => repo.full_name.trim().toLowerCase()),
    )

    const listEl = el('div', undefined, 'vf-ds-table-wrap vf-ud-picker-list')
    listEl.dataset.githubPickerList = 'true'

    let countEl: HTMLElement | null = null
    if (pickerRepos.length > 0 || pickerFilterDraft.length > 0) {
      const filterRow = el('div', undefined, 'vf-ud-picker-filter-row')
      const filterInput = el(
        'input',
        undefined,
        'vf-ud-input vf-ud-picker-input',
      ) as HTMLInputElement
      filterInput.id = 'vf-ud-picker-filter'
      filterInput.type = 'search'
      filterInput.name = 'repo_filter'
      filterInput.value = pickerFilterDraft
      filterInput.placeholder = 'Filter repositories...'
      filterInput.setAttribute('aria-label', 'Filter repositories')
      filterInput.dataset.focusKey = 'github-picker-filter-input'
      filterInput.dataset.githubPickerFilter = 'true'

      countEl = el('span', '', 'vf-ud-picker-count')
      countEl.dataset.githubPickerCount = 'true'

      filterInput.addEventListener(
        'input',
        () => {
          pickerFilterDraft = filterInput.value
          renderPickerRepoList(listEl, countEl, connectedRepoNames)
        },
        { signal: rSignal },
      )

      filterRow.append(filterInput, countEl)
      picker.append(filterRow)
    }

    renderPickerRepoList(listEl, countEl, connectedRepoNames)
    picker.append(listEl)
    return picker
  }

  async function loadGitHubRepos(ownerOverride?: string): Promise<void> {
    if (signal.aborted) return
    const requestEpoch = ++pickerLoadEpoch
    pickerFetchController?.abort()
    const fetchController = new AbortController()
    pickerFetchController = fetchController

    pickerLoading = true
    pickerError = null
    pickerFilterDraft = ''
    pickerRepos = []
    pickerLoaded = false
    pickerLoadedOwner = ''
    renderDashboard()

    try {
      const response = await fetchGitHubRepos({
        ...(ownerOverride !== undefined ? { owner: ownerOverride } : {}),
        fetchImpl: options.fetchImpl,
        signal: fetchController.signal,
      })
      if (signal.aborted || requestEpoch !== pickerLoadEpoch) return
      pickerFetchController = null
      pickerLoading = false
      pickerLoaded = true
      pickerError = null
      pickerRepos = [...response.repositories]
      pickerGithubLinked = response.github_linked
      pickerLoadedOwner = response.owner
      pickerAppInstallUrl = response.github_app_install_url
      if (!pickerOwnerTouched && response.owner) {
        pickerOwnerDraft = response.owner
      }
      renderDashboard()
    } catch (error) {
      if (signal.aborted || requestEpoch !== pickerLoadEpoch) return
      if (isAbortError(error)) return
      pickerFetchController = null
      pickerLoading = false
      if (error instanceof AuthApiError && error.status === 401 && options.onUnauthorized) {
        options.onUnauthorized()
        return
      }
      pickerError =
        error instanceof AuthApiError
          ? error.message
          : 'Could not load GitHub repositories right now.'
      renderDashboard()
    }
  }

  async function handleConnectPickerRepo(item: GitHubRepoPickerItem): Promise<void> {
    if (signal.aborted) return
    const normalizedKey = item.full_name.trim().toLowerCase()
    if (connectingPickerRepos.has(normalizedKey)) return

    if (!isValidRepoFullName(item.full_name)) {
      pickerError = `Repository name "${item.full_name}" is invalid.`
      renderDashboard()
      return
    }
    const defaultBranch = item.default_branch.trim()
    if (!isValidGitBranchName(defaultBranch)) {
      pickerError = `Repository "${item.full_name}" has an invalid default branch name.`
      renderDashboard()
      return
    }

    connectingPickerRepos.add(normalizedKey)
    pickerError = null
    repoFeedback = null
    renderDashboard()

    try {
      await addUserRepository(
        { full_name: item.full_name, default_branch: defaultBranch, auto_review: true },
        { fetchImpl: options.fetchImpl, signal },
      )
      if (signal.aborted) return
      connectingPickerRepos.delete(normalizedKey)
      justConnectedPickerRepos.add(normalizedKey)
      repoFilter = ''
      pickerRepos = pickerRepos.map((repo) =>
        repo.full_name.trim().toLowerCase() === normalizedKey
          ? { ...repo, already_connected: true }
          : repo,
      )
      repoFeedback = { tone: 'ok', message: `Added ${item.full_name} to your workspace.` }
      renderDashboard()
      void loadDashboard(true)
    } catch (error) {
      if (signal.aborted) return
      connectingPickerRepos.delete(normalizedKey)
      if (error instanceof AuthApiError && error.status === 401 && options.onUnauthorized) {
        options.onUnauthorized()
        return
      }
      pickerError =
        error instanceof AuthApiError
          ? error.message
          : `Could not connect ${item.full_name}.`
      renderDashboard()
    }
  }

  async function loadDashboard(silent = false): Promise<void> {
    if (signal.aborted) return
    const requestEpoch = ++loadEpoch
    if (!silent) renderLoading()
    try {
      const payload = await fetchMyDashboard({ fetchImpl: options.fetchImpl, signal })
      if (signal.aborted || requestEpoch !== loadEpoch) return
      const discovered = options.view !== 'secure' && !options.openImporter && payload.user.github_login
        ? await fetchGitHubInventory(payload.user.id, { fetchImpl: options.fetchImpl, signal }) : undefined
      if (signal.aborted || requestEpoch !== loadEpoch) return
      data = payload
      inventory = discovered
      if (options.view === 'repositories' && !payload.repositories.length && !inventory?.repositories.length && options.onNavigate) {
        options.onNavigate(onboardingPath)
        return
      }
      if (options.view === 'repositories' || options.view === 'secure') {
        container.replaceChildren(repositoryBrowser(payload, options, resetRenderListeners(), () => void loadDashboard(true), inventory))
        return
      }
      if (options.openImporter && !silent && !pickerLoaded) {
        activeView = 'repos'
        pickerOpen = true
        pickerOwnerDraft = options.importOwner?.trim() ?? ''
        void loadGitHubRepos(pickerOwnerDraft || undefined)
        return
      }
      renderDashboard()
    } catch (error) {
      if (signal.aborted || requestEpoch !== loadEpoch) return
      if (error instanceof AuthApiError && error.status === 401 && options.onUnauthorized) {
        options.onUnauthorized()
        return
      }
      renderLoadError(error)
    }
  }

  void loadDashboard()

  return () => {
    controller.abort()
    renderController?.abort()
    pickerListController?.abort()
    pickerFetchController?.abort()
  }
}
