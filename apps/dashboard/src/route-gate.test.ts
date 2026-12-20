import { afterEach, describe, expect, it, vi } from 'vitest'
import {
  createAsyncRouteLoader,
  resolveAppRoute,
  type MountAppShellOptions,
  type ShellRoute,
} from './app-shell'
import { fetchAdminOverview, mountAdminPage, type AdminOverview } from './admin-page'
import {
  deleteAccount,
  getCachedAuthUser,
  logoutAccount,
  resetAuthClientState,
  setCachedAuthUser,
  type AuthUser,
} from './auth-client'
import { mountAuthPage } from './auth-page'
import {
  loadOnboardingState,
  markOnboardingMilestone,
  ONBOARDING_STORAGE_KEY,
  resetOnboardingState,
} from './onboarding'
import {
  isProtectedPathname,
  mountProtectedShellRoute,
  performSignOut,
  PROTECTED_SHELL_PAGES,
  PUBLIC_SHELL_PAGES,
  shouldRemountAfterAuthBootstrap,
} from './route-gate'
import {
  clearAllSessionReviews,
  getSessionReviewsStorageKey,
  loadSessionReviews,
  SESSION_REVIEWS_STORAGE_KEY,
  upsertSessionReview,
  type SessionReviewEntry,
} from './session-reviews'

type FakeEvent = {
  type: string
  button: number
  metaKey: boolean
  ctrlKey: boolean
  shiftKey: boolean
  altKey: boolean
  defaultPrevented: boolean
  preventDefault: () => void
}

class StubText {
  textValue: string
  constructor(text: string) {
    this.textValue = text
  }
  get textContent(): string {
    return this.textValue
  }
}

class StubEl {
  readonly tagName: string
  className = ''
  id = ''
  name = ''
  type = ''
  href = ''
  htmlFor = ''
  placeholder = ''
  autocomplete = ''
  value = ''
  target = ''
  rel = ''
  hidden = false
  disabled = false
  required = false
  noValidate = false
  dataset: Record<string, string> = {}
  attributes = new Map<string, string>()
  children: Array<StubEl | StubText> = []
  private _text = ''
  private listeners = new Map<string, Set<(e: FakeEvent) => void>>()

  constructor(tag: string) {
    this.tagName = tag.toUpperCase()
  }

  get textContent(): string {
    if (this.children.length === 0) return this._text
    return this._text + this.children.map((c) => c.textContent).join('')
  }

  set textContent(val: string) {
    this._text = val
    this.children = []
  }

  readonly classList = {
    add: (...names: string[]) => {
      const set = new Set(this.className.split(/\s+/).filter(Boolean))
      for (const n of names) set.add(n)
      this.className = Array.from(set).join(' ')
    },
    remove: (...names: string[]) => {
      const set = new Set(this.className.split(/\s+/).filter(Boolean))
      for (const n of names) set.delete(n)
      this.className = Array.from(set).join(' ')
    },
    toggle: (name: string, force?: boolean) => {
      const set = new Set(this.className.split(/\s+/).filter(Boolean))
      const next = force !== undefined ? force : !set.has(name)
      if (next) set.add(name)
      else set.delete(name)
      this.className = Array.from(set).join(' ')
      return next
    },
    contains: (name: string) => this.className.split(/\s+/).includes(name),
  }

  setAttribute(name: string, value: string): void {
    this.attributes.set(name, value)
    if (name === 'id') this.id = value
  }

  getAttribute(name: string): string | null {
    return this.attributes.get(name) ?? null
  }

  removeAttribute(name: string): void {
    this.attributes.delete(name)
  }

  append(...nodes: Array<StubEl | StubText | string>): void {
    for (const n of nodes) {
      this.children.push(typeof n === 'string' ? new StubText(n) : n)
    }
  }

  replaceChildren(...nodes: Array<StubEl | StubText | string>): void {
    this.children = []
    this._text = ''
    this.append(...nodes)
  }

  focus(): void {}
  remove(): void {}
  contains(): boolean {
    return false
  }

  addEventListener(
    type: string,
    listener: (e: FakeEvent) => void,
    opts?: { signal?: AbortSignal },
  ): void {
    if (opts?.signal?.aborted) return
    let set = this.listeners.get(type)
    if (!set) {
      set = new Set()
      this.listeners.set(type, set)
    }
    set.add(listener)
    opts?.signal?.addEventListener('abort', () => set?.delete(listener))
  }

  findAll(predicate: (el: StubEl) => boolean): StubEl[] {
    const out: StubEl[] = []
    const walk = (node: StubEl): void => {
      if (predicate(node)) out.push(node)
      for (const child of node.children) {
        if (child instanceof StubEl) walk(child)
      }
    }
    walk(this)
    return out
  }
}

class MemoryWebStorage {
  private readonly store = new Map<string, string>()

  get length(): number {
    return this.store.size
  }

  key(index: number): string | null {
    return Array.from(this.store.keys())[index] ?? null
  }

  getItem(key: string): string | null {
    return this.store.get(key) ?? null
  }

  setItem(key: string, value: string): void {
    this.store.set(key, value)
  }

  removeItem(key: string): void {
    this.store.delete(key)
  }

  clear(): void {
    this.store.clear()
  }
}

async function flushMicrotasks(): Promise<void> {
  await Promise.resolve()
  await Promise.resolve()
  await Promise.resolve()
}

async function withFakeDom<T>(
  fn: (ctx: {
    root: StubEl
    sessionStorage: MemoryWebStorage
    localStorage: MemoryWebStorage
  }) => Promise<T> | T,
): Promise<T> {
  const origDoc = globalThis.document
  const origWin = globalThis.window
  const sessionStorage = new MemoryWebStorage()
  const localStorage = new MemoryWebStorage()

  const fakeDoc = {
    title: '',
    activeElement: null,
    createElement: (tag: string) => new StubEl(tag),
    createElementNS: (_ns: string, tag: string) => new StubEl(tag),
    createTextNode: (text: string) => new StubText(text),
  }

  const fakeWin = {
    location: {
      origin: 'https://veriforge.sieralabs.com',
      pathname: '/review',
      search: '',
      hash: '',
    },
    history: {
      replaceState: () => {},
      pushState: () => {},
    },
    sessionStorage,
    localStorage,
    addEventListener: () => {},
    removeEventListener: () => {},
  }

  Object.defineProperty(globalThis, 'document', { value: fakeDoc, configurable: true })
  Object.defineProperty(globalThis, 'window', { value: fakeWin, configurable: true })

  try {
    return await fn({ root: new StubEl('div'), sessionStorage, localStorage })
  } finally {
    Object.defineProperty(globalThis, 'document', { value: origDoc, configurable: true })
    Object.defineProperty(globalThis, 'window', { value: origWin, configurable: true })
  }
}

const SAMPLE_USER: AuthUser = {
  id: 'usr_isolated_1',
  email: 'ada@veriforge.dev',
  display_name: 'Ada Lovelace',
  workspace_slug: 'ada',
  plan: 'free',
  created_at: '2026-12-17T10:00:00Z',
}

const SAMPLE_REVIEW_ENTRY: SessionReviewEntry = {
  job_id: 'open-0123456789abcdef01234567',
  kind: 'pr',
  repository: 'veriforgeai/veriforge',
  pull_request: 147,
  mode: 'review',
  status: 'completed',
  findings_count: 2,
  high_critical_count: 1,
  citations_verified: 2,
  recorded_at: '2026-12-17T12:00:00Z',
}

const PROTECTED_PATHS = [
  '/dashboard',
  '/admin',
  '/triage',
  '/secure/attack-surface',
  '/secure/supply-chain',
  '/audit',
  '/poc',
  '/automations',
  '/slack',
  '/analytics',
  '/scopes',
  '/settings',
  '/settings/billing',
  '/missed-findings',
] as const

// Open-review surfaces backed by the anonymous API: no account or API key.
const ALL_4_PUBLIC_SHELL_PATHS = ['/review', '/verify', '/secure', '/workspace'] as const

afterEach(() => {
  resetAuthClientState()
  clearAllSessionReviews()
  resetOnboardingState()
})

describe('dashboard auth gate & shell isolation', () => {
  it('classifies account routes as protected and open-review routes as public', () => {
    expect(PROTECTED_SHELL_PAGES.size).toBe(PROTECTED_PATHS.length)
    expect(PUBLIC_SHELL_PAGES.size).toBe(4)
    for (const path of PROTECTED_PATHS) {
      expect(isProtectedPathname(path)).toBe(true)
      expect(shouldRemountAfterAuthBootstrap(path, null)).toBe(true)
      expect(shouldRemountAfterAuthBootstrap(path, SAMPLE_USER)).toBe(true)
    }
    for (const path of ALL_4_PUBLIC_SHELL_PATHS) {
      expect(isProtectedPathname(path)).toBe(false)
      // Public pages mount immediately; the shell updates its account
      // area in place, so bootstrap must not remount and drop input.
      expect(shouldRemountAfterAuthBootstrap(path, null)).toBe(false)
      expect(shouldRemountAfterAuthBootstrap(path, SAMPLE_USER)).toBe(false)
    }

    for (const publicPath of ['/', '/pricing', '/docs', '/eval', '/login', '/signup', '/forgot-password', '/reset-password']) {
      expect(isProtectedPathname(publicPath)).toBe(false)
    }
    expect(shouldRemountAfterAuthBootstrap('/login', null)).toBe(false)
    expect(shouldRemountAfterAuthBootstrap('/login', SAMPLE_USER)).toBe(true)
    expect(shouldRemountAfterAuthBootstrap('/signup', SAMPLE_USER)).toBe(true)
  })

  it('renders minimal full-page dark loading state with ZERO app shell chrome while !isAuthBootstrapped()', async () => {
    await withFakeDom(({ root }) => {
      const routeLoader = createAsyncRouteLoader()
      const mountShellSpy = vi.fn((_r: HTMLElement, _opts: MountAppShellOptions) => () => {})

      for (const path of ['/dashboard', '/triage', '/settings', '/settings/billing']) {
        const { token } = routeLoader.beginNavigation()
        const route = resolveAppRoute(path)
        const decision = mountProtectedShellRoute({
          root: root as unknown as HTMLElement,
          route,
          currentTarget: path,
          token,
          routeLoader,
          onNavigate: () => {},
          onSignOut: () => {},
          onAuthenticated: () => {},
          loadShellRouteModule: async () => () => undefined,
          mountShell: mountShellSpy,
        })

        expect(decision).toBe('checking')
        expect(mountShellSpy).not.toHaveBeenCalled()
        expect(root.findAll((el) => el.className.includes('vf-sidebar'))).toHaveLength(0)
        expect(root.findAll((el) => el.className.includes('vf-topbar'))).toHaveLength(0)
        expect(root.findAll((el) => el.className.includes('vf-cmd-palette'))).toHaveLength(0)
        expect(root.findAll((el) => el.className.includes('vf-auth-checking-page'))).toHaveLength(1)
        expect(root.textContent).toContain('Checking your workspace session')
      }
    })
  })

  it('redirects unauthenticated users to /login?next= across protected routes without rendering shell or protected content', async () => {
    await withFakeDom(async ({ root }) => {
      setCachedAuthUser(null, true)
      const routeLoader = createAsyncRouteLoader()
      const mountShellSpy = vi.fn((_r: HTMLElement, _opts: MountAppShellOptions) => () => {})
      const loadRouteSpy = vi.fn(async () => () => undefined)

      const targets = [
        '/dashboard',
        '/triage',
        '/audit',
        '/poc',
        '/secure/attack-surface?tab=supply#deps',
        '/secure/supply-chain',
        '/settings',
        '/settings/billing',
      ]

      for (const target of targets) {
        const pathname = target.split(/[?#]/)[0]!
        const route = resolveAppRoute(pathname)
        const { token } = routeLoader.beginNavigation()
        const navigated: string[] = []

        const decision = mountProtectedShellRoute({
          root: root as unknown as HTMLElement,
          route,
          currentTarget: target,
          token,
          routeLoader,
          onNavigate: (path) => navigated.push(path),
          onSignOut: () => {},
          onAuthenticated: () => {},
          loadShellRouteModule: loadRouteSpy,
          mountShell: mountShellSpy,
        })

        expect(decision).toBe('redirect')
        await flushMicrotasks()

        expect(navigated).toEqual([`/login?next=${encodeURIComponent(target)}`])
        expect(mountShellSpy).not.toHaveBeenCalled()
        expect(loadRouteSpy).not.toHaveBeenCalled()
        expect(root.findAll((el) => el.className.includes('vf-sidebar'))).toHaveLength(0)
        expect(root.findAll((el) => el.className.includes('vf-topbar'))).toHaveLength(0)
        expect(root.findAll((el) => el.className.includes('vf-cmd-palette'))).toHaveLength(0)
        expect(root.findAll((el) => el.className.includes('vf-auth-root'))).toHaveLength(0)
      }

      routeLoader.beginNavigation()
    })
  })

  it('encodes query and hash into the /login next parameter', async () => {
    await withFakeDom(async ({ root }) => {
      setCachedAuthUser(null, true)
      const routeLoader = createAsyncRouteLoader()
      const { token } = routeLoader.beginNavigation()
      const navigated: string[] = []
      const decision = mountProtectedShellRoute({
        root: root as unknown as HTMLElement,
        route: resolveAppRoute('/audit'),
        currentTarget: '/audit?owner=acme&page=2#findings',
        token,
        routeLoader,
        onNavigate: (path) => navigated.push(path),
        onSignOut: () => {},
        onAuthenticated: () => {},
        loadShellRouteModule: async () => () => undefined,
      })
      expect(decision).toBe('redirect')
      expect(navigated).toEqual([
        `/login?next=${encodeURIComponent('/audit?owner=acme&page=2#findings')}`,
      ])
    })
  })

  it('replaces history when redirecting anonymous users from protected routes', async () => {
    await withFakeDom(async ({ root }) => {
      setCachedAuthUser(null, true)
      const routeLoader = createAsyncRouteLoader()
      const { token } = routeLoader.beginNavigation()
      const navigated: Array<{ path: string; replace?: boolean }> = []
      const decision = mountProtectedShellRoute({
        root: root as unknown as HTMLElement,
        route: resolveAppRoute('/dashboard'),
        currentTarget: '/dashboard',
        token,
        routeLoader,
        onNavigate: (path, options) => navigated.push({ path, replace: options?.replace }),
        onSignOut: () => {},
        onAuthenticated: () => {},
        loadShellRouteModule: async () => () => undefined,
      })
      expect(decision).toBe('redirect')
      expect(navigated).toEqual([
        { path: `/login?next=${encodeURIComponent('/dashboard')}`, replace: true },
      ])
    })
  })

  it('mounts public open-review routes anonymously, before and after auth bootstrap', async () => {
    await withFakeDom(async ({ root }) => {
      const routeLoader = createAsyncRouteLoader()
      const targets = [
        '/review',
        '/review?pr=https%3A%2F%2Fgithub.com%2Fveriforgeai%2Fveriforge%2Fpull%2F107',
        '/verify',
        '/secure',
        '/workspace',
      ]

      // Before bootstrap resolves (no cached user yet): still mounts.
      for (const target of targets) {
        const pathname = target.split('?')[0]!
        const { token } = routeLoader.beginNavigation()
        let shellMounted = false
        let routeLoaded = false
        const decision = mountProtectedShellRoute({
          root: root as unknown as HTMLElement,
          route: resolveAppRoute(pathname),
          currentTarget: target,
          token,
          routeLoader,
          onNavigate: () => {},
          onSignOut: () => {},
          onAuthenticated: () => {},
          loadShellRouteModule: async () => () => {
            routeLoaded = true
            return undefined
          },
          mountShell: (_r, opts) => {
            shellMounted = true
            opts.mountContent(root as unknown as HTMLElement)
            return () => {}
          },
        })
        expect(decision).toBe('shell')
        await flushMicrotasks()
        expect(shellMounted).toBe(true)
        expect(routeLoaded).toBe(true)
      }

      // After bootstrap with no session: still mounts, never the login page.
      setCachedAuthUser(null, true)
      const { token } = routeLoader.beginNavigation()
      const decision = mountProtectedShellRoute({
        root: root as unknown as HTMLElement,
        route: resolveAppRoute('/review'),
        currentTarget: '/review',
        token,
        routeLoader,
        onNavigate: () => {},
        onSignOut: () => {},
        onAuthenticated: () => {},
        loadShellRouteModule: async () => () => undefined,
        mountShell: (_r, opts) => {
          opts.mountContent(root as unknown as HTMLElement)
          return () => {}
        },
      })
      expect(decision).toBe('shell')
      await flushMicrotasks()
      expect(root.findAll((el) => el.className.includes('vf-auth-root'))).toHaveLength(0)
    })
  })

  it('mounts app shell and loads route module once authenticated', async () => {
    await withFakeDom(async ({ root }) => {
      setCachedAuthUser(SAMPLE_USER, true)
      const routeLoader = createAsyncRouteLoader()
      const { token } = routeLoader.beginNavigation()
      let shellMountedRoute: ShellRoute | undefined
      let routeLoaded = false
      let shellCleanedUp = false

      const decision = mountProtectedShellRoute({
        root: root as unknown as HTMLElement,
        route: resolveAppRoute('/review'),
        currentTarget: '/review?pr=https://github.com/veriforgeai/veriforge/pull/107',
        token,
        routeLoader,
        onNavigate: () => {},
        onSignOut: () => {},
        onAuthenticated: () => {},
        loadShellRouteModule: async () => () => {
          routeLoaded = true
          return undefined
        },
        mountShell: (_r, opts) => {
          shellMountedRoute = opts.route
          opts.mountContent(root as unknown as HTMLElement)
          return () => {
            shellCleanedUp = true
          }
        },
      })

      expect(decision).toBe('shell')
      await flushMicrotasks()
      expect(shellMountedRoute).toEqual({ page: 'review' })
      expect(routeLoaded).toBe(true)

      routeLoader.beginNavigation()
      expect(shellCleanedUp).toBe(true)
    })
  })

  it('clears session reviews and onboarding storage on logout, failed logout, and account deletion', async () => {
    await withFakeDom(async ({ sessionStorage, localStorage }) => {
      // 1. Seed signed-in user state in sessionStorage & localStorage
      setCachedAuthUser(SAMPLE_USER, true, true)
      upsertSessionReview(SAMPLE_REVIEW_ENTRY)
      sessionStorage.setItem(SESSION_REVIEWS_STORAGE_KEY, JSON.stringify([SAMPLE_REVIEW_ENTRY]))
      markOnboardingMilestone('edgeVerified')

      const userKey = getSessionReviewsStorageKey(SAMPLE_USER.id)
      expect(sessionStorage.getItem(userKey)).not.toBeNull()
      expect(localStorage.getItem(ONBOARDING_STORAGE_KEY)).not.toBeNull()

      // Logout via logoutAccount() clears everything
      const okLogoutFetch: typeof fetch = async () =>
        new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        })
      await logoutAccount({ fetchImpl: okLogoutFetch })
      expect(sessionStorage.getItem(userKey)).toBeNull()
      expect(sessionStorage.getItem(SESSION_REVIEWS_STORAGE_KEY)).toBeNull()
      expect(localStorage.getItem(ONBOARDING_STORAGE_KEY)).toBeNull()
      expect(loadSessionReviews(undefined, SAMPLE_USER.id)).toEqual([])
      expect(loadOnboardingState().edgeVerified).toBe(false)

      // 2. Seed again and verify performSignOut clears even when logout network request fails
      setCachedAuthUser(SAMPLE_USER, true, true)
      upsertSessionReview(SAMPLE_REVIEW_ENTRY)
      markOnboardingMilestone('reviewCompleted')
      const navigated: string[] = []
      await performSignOut({
        logoutImpl: async () => {
          throw new Error('network down')
        },
        onNavigate: (path) => navigated.push(path),
      })
      expect(navigated).toEqual(['/login'])
      expect(getCachedAuthUser()).toBeNull()
      expect(sessionStorage.getItem(userKey)).toBeNull()
      expect(localStorage.getItem(ONBOARDING_STORAGE_KEY)).toBeNull()
      expect(loadSessionReviews(undefined, SAMPLE_USER.id)).toEqual([])
      expect(loadOnboardingState().reviewCompleted).toBe(false)

      // 2b. Verify performSignOut clears cached auth user & storage even when custom logoutImpl resolves without clearing cache
      setCachedAuthUser(SAMPLE_USER, true, true)
      upsertSessionReview(SAMPLE_REVIEW_ENTRY)
      markOnboardingMilestone('githubAppOrCliOpened')
      await performSignOut({
        logoutImpl: async () => ({ ok: true }),
        onNavigate: () => {},
      })
      expect(getCachedAuthUser()).toBeNull()
      expect(sessionStorage.getItem(userKey)).toBeNull()
      expect(localStorage.getItem(ONBOARDING_STORAGE_KEY)).toBeNull()

      // 3. Seed again and verify deleteAccount() clears everything
      setCachedAuthUser(SAMPLE_USER, true, true)
      upsertSessionReview(SAMPLE_REVIEW_ENTRY)
      markOnboardingMilestone('securityOrSandboxRun')
      const okDeleteFetch: typeof fetch = async () =>
        new Response(JSON.stringify({ deleted: true }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        })
      await deleteAccount(SAMPLE_USER.email, { fetchImpl: okDeleteFetch })
      expect(sessionStorage.getItem(userKey)).toBeNull()
      expect(sessionStorage.getItem(SESSION_REVIEWS_STORAGE_KEY)).toBeNull()
      expect(localStorage.getItem(ONBOARDING_STORAGE_KEY)).toBeNull()
      expect(loadSessionReviews(undefined, SAMPLE_USER.id)).toEqual([])
      expect(loadOnboardingState().securityOrSandboxRun).toBe(false)
    })
  })
})

describe('admin overview page', () => {
  const sampleOverview: AdminOverview = {
    generated_at: '2026-12-20T10:00:00Z',
    service_health: {
      available: true,
      status: 'ok',
      service: 'platform-go',
      checked_at: '2026-12-20T10:00:00Z',
      storage: {
        durable: true,
        jobs: 3,
        max_jobs: 100,
        active_jobs: 2,
        terminal_jobs: 1,
        retained_content_bytes: 100,
        max_content_bytes: 1000,
        used_ratio: 0.1,
        retention: '24h0m0s',
        warning: false,
      },
    },
    banks: {
      bug: { available: true, total: 120, updated_at: '2026-12-19T10:00:00Z' },
      security: { available: true, total: 45, updated_at: '2026-12-20T08:00:00Z', wave_count: 35 },
      outcome: { available: true, total: 9, updated_at: '2026-12-18T10:00:00Z' },
      hard_negative: { available: true, total: 7, updated_at: '2026-12-17T10:00:00Z' },
    },
    wave_status: {
      label: 'Bank promotion status',
      available: true,
      note: 'Counts come from the published bank aggregates; a live wave runner is not exposed.',
      security_waves: 35,
      waves: [{ wave: 35, curated: 48, total_after: 620 }],
      bug_total: 120,
      bug_updated_at: '2026-12-19T10:00:00Z',
      bank_updated_at: '2026-12-20T08:00:00Z',
    },
    review_jobs: {
      available: true,
      scope: 'current platform process',
      total: 5,
      queued: 1,
      running: 1,
      completed: 2,
      failed: 1,
      cancelled: 0,
    },
    quota_usage: {
      available: true,
      month: '2026-12',
      accounts: 4,
      used_this_month: 12,
      monthly_limit: 400,
    },
    anonymous_budget: {
      available: true,
      hourly_limit: 60,
      hourly_used: 5,
      daily_limit: 300,
      daily_used: 22,
    },
    metering: {
      available: true,
      records: 3,
      input_chars: 4200,
      by_plan: { pro: 2, free: 1 },
      tokens_cost_available: true,
      usage_records: 4,
      prompt_tokens: 1500,
      completion_tokens: 300,
      total_tokens: 1800,
      cached_tokens: 200,
      cost_usd: 0.00175,
      note: 'Review metering counts admitted reviews and input characters; token and cost totals come from the AI service usage log.',
    },
    github_app_installations: {
      available: true,
      reason: '',
      total: 12,
      suspended: 2,
      checked_at: '2026-12-20T10:00:00Z',
    },
  }

  it('classifies /admin as a protected route with page metadata', () => {
    const route = resolveAppRoute('/admin')
    expect(route.page).toBe('admin')
    expect(PROTECTED_SHELL_PAGES.has(route.page)).toBe(true)
  })

  it('maps 403 to a denial state and renders aggregates on success', async () => {
    const deniedFetch = vi.fn(async () => new Response(JSON.stringify({
      error: { code: 'admin_required', message: 'admin access required' },
    }), { status: 403 })) as unknown as typeof fetch
    const container = {
      innerHTML: '',
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
    } as unknown as HTMLElement
    const disposeDenied = mountAdminPage(container, { fetchImpl: deniedFetch })
    await new Promise((resolve) => setTimeout(resolve, 0))
    expect(container.innerHTML).toContain('Admin access required')
    expect(container.innerHTML).not.toContain('Aggregate totals')
    disposeDenied()

    const okFetch = vi.fn(async () => new Response(JSON.stringify(sampleOverview), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    })) as unknown as typeof fetch
    const disposeOk = mountAdminPage(container, { fetchImpl: okFetch })
    await new Promise((resolve) => setTimeout(resolve, 0))
    expect(container.innerHTML).toContain('Admin overview')
    expect(container.innerHTML).toContain('120')
    expect(container.innerHTML).toContain('35 waves')
    expect(container.innerHTML).toContain('Bank promotion status')
    expect(container.innerHTML).toContain('Wave 35')
    expect(container.innerHTML).toContain('a live wave runner is not exposed')
    expect(container.innerHTML).toContain('Total tokens')
    expect(container.innerHTML).toContain('1,800')
    expect(container.innerHTML).toContain('$0.00175')
    expect(container.innerHTML).toContain('12')
    expect(container.innerHTML).toContain('Suspended')
    expect(container.innerHTML).not.toContain('Tokens and cost are not available yet.')
    disposeOk()

    const unavailableOverview: AdminOverview = {
      ...sampleOverview,
      metering: {
        available: false,
        reason: 'No metering records have been written yet.',
        records: 0,
        input_chars: 0,
        tokens_cost_available: false,
        tokens_cost_reason: 'No AI usage records have been written yet.',
        note: 'Review metering counts admitted reviews and input characters; token and cost totals come from the AI service usage log.',
      },
      github_app_installations: {
        available: false,
        reason: 'GitHub App authentication is not configured.',
      },
    }
    const unavailableFetch = vi.fn(async () => new Response(JSON.stringify(unavailableOverview), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    })) as unknown as typeof fetch
    const disposeUnavailable = mountAdminPage(container, { fetchImpl: unavailableFetch })
    await new Promise((resolve) => setTimeout(resolve, 0))
    expect(container.innerHTML).toContain('Tokens and cost are not available yet.')
    expect(container.innerHTML).toContain('No AI usage records have been written yet.')
    expect(container.innerHTML).toContain('GitHub App authentication is not configured.')
    disposeUnavailable()
  })

  it('exposes typed API errors for status handling', async () => {
    const deniedFetch = vi.fn(async () => new Response('{}', { status: 403 })) as unknown as typeof fetch
    await expect(fetchAdminOverview(deniedFetch)).rejects.toMatchObject({ status: 403 })
    const unauthFetch = vi.fn(async () => new Response('{}', { status: 401 })) as unknown as typeof fetch
    await expect(fetchAdminOverview(unauthFetch)).rejects.toMatchObject({ status: 401 })
  })
})
