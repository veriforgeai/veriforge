import {
  mountAppShell,
  pageMetaForRoute,
  resolveAppRoute,
  type MountAppShellOptions,
  type AsyncRouteCleanup,
  type AsyncRouteLoader,
  type ShellRoute,
} from './app-shell'
import {
  clearBrowserWorkspaceState,
  getCachedAuthUser,
  isAuthBootstrapped,
  logoutAccount,
  setCachedAuthUser,
  type AuthUser,
} from './auth-client'

// Access model (must match the platform API):
// - /review is public for exactly one anonymous free scan per IP/device
//   (server-enforced); after that the API returns 401 anon_trial_used and
//   the UI redirects to /login?next=/review.
// - Verify, secure, and workspace require a signed-in account; anonymous
//   visitors redirect to /login?next=<path>.
// - Protected shell pages read or mutate per-account data (dashboard,
//   triage, settings, analytics, automations, missed findings) and
//   require a signed-in session. Codebase audit, PoC proof, dedupe, and
//   outcome recording are authenticated API operations.
export const PUBLIC_SHELL_PAGES: ReadonlySet<ShellRoute['page']> = new Set<ShellRoute['page']>(['review'])

export const PROTECTED_SHELL_PAGES: ReadonlySet<ShellRoute['page']> = new Set<ShellRoute['page']>([
  'verify',
  'secure',
  'workspace',
  'dashboard',
  'admin',
  'triage',
  'secure-attack-surface',
  'secure-supply-chain',
  'audit',
  'poc',
  'automations',
  'slack',
  'analytics',
  'scopes',
  'settings',
  'settings-billing',
  'missed-findings',
])

export function isPublicShellRoute(route: ShellRoute): boolean {
  return PUBLIC_SHELL_PAGES.has(route.page)
}

export function isProtectedRoute(route: ShellRoute): boolean {
  return PROTECTED_SHELL_PAGES.has(route.page)
}

export function isProtectedPathname(pathname: string): boolean {
  return isProtectedRoute(resolveAppRoute(pathname))
}

export function shouldRemountAfterAuthBootstrap(
  pathname: string,
  user: AuthUser | null,
): boolean {
  const route = resolveAppRoute(pathname)
  return (
    isProtectedRoute(route) ||
    ((route.page === 'login' || route.page === 'signup') && Boolean(user))
  )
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

export function mountSessionCheckingState(
  root: HTMLElement,
  routeTitle?: string,
): void {
  if (typeof document !== 'undefined') {
    document.title = routeTitle ? `${routeTitle} — MergeVet` : 'Checking Session — MergeVet'
  }
  const page = el('main', undefined, 'vf-auth-checking-page')
  page.setAttribute('aria-busy', 'true')
  page.setAttribute('aria-label', 'Checking workspace session')

  const card = el('section', undefined, 'vf-auth-gate-card')
  card.append(
    el('h1', 'Checking your workspace session…'),
    el('p', 'Verifying your isolated tenant session with MergeVet.'),
  )
  page.append(card)
  root.replaceChildren(page)
}

export type RouteNavigateOptions = Readonly<{ replace?: boolean }>

export type MountProtectedShellRouteOptions = Readonly<{
  root: HTMLElement
  route: ShellRoute
  currentTarget: string
  token: number
  routeLoader: AsyncRouteLoader
  onNavigate: (path: string, options?: RouteNavigateOptions) => void
  onSignOut: () => Promise<void> | void
  onAuthenticated: (user: AuthUser, nextPath: string) => void
  onMounted?: () => void
  loadShellRouteModule: (
    route: ShellRoute,
    container: HTMLElement,
  ) => Promise<() => AsyncRouteCleanup>
  mountShell?: (root: HTMLElement, options: MountAppShellOptions) => () => void
}>

// Gate pattern: protected routes redirect anonymous visitors to
// /login?next=<encoded path+search+hash>, matching /onboarding in main.ts.
// Login/next handling stays in one place and protected content never renders.
export type ProtectedRouteDecision = 'checking' | 'redirect' | 'shell'

export function mountProtectedShellRoute(
  options: MountProtectedShellRouteOptions,
): ProtectedRouteDecision {
  const {
    root,
    route,
    currentTarget,
    token,
    routeLoader,
    onNavigate,
    onSignOut,
    onAuthenticated,
    onMounted,
    loadShellRouteModule,
    mountShell = mountAppShell,
  } = options

  const routeMeta = pageMetaForRoute(route)

  // Only /review is public (one anonymous free scan, server-enforced).
  // Every other shell route falls through to the protected flow below.
  if (isPublicShellRoute(route)) {
    const shellCleanup = mountShell(root, {
      route,
      onNavigate,
      onSignOut,
      mountContent: (container) => {
        void routeLoader.loadInto(token, {
          container,
          label: routeMeta.title,
          load: () => loadShellRouteModule(route, container),
          onMounted,
        })
        return undefined
      },
    })
    routeLoader.registerCleanup(token, shellCleanup)
    return 'shell'
  }

  if (!isAuthBootstrapped()) {
    mountSessionCheckingState(root, routeMeta.title)
    return 'checking'
  }

  if (!getCachedAuthUser()) {
    onNavigate(`/login?next=${encodeURIComponent(currentTarget)}`, { replace: true })
    return 'redirect'
  }

  const shellCleanup = mountShell(root, {
    route,
    onNavigate,
    onSignOut,
    mountContent: (container) => {
      void routeLoader.loadInto(token, {
        container,
        label: routeMeta.title,
        load: () => loadShellRouteModule(route, container),
        onMounted,
      })
      return undefined
    },
  })
  routeLoader.registerCleanup(token, shellCleanup)
  return 'shell'
}

export type PerformSignOutOptions = Readonly<{
  logoutImpl?: () => Promise<Readonly<{ ok: boolean }>>
  onNavigate: (path: string) => void
  onSignedOut?: () => void
}>

export async function performSignOut(options: PerformSignOutOptions): Promise<void> {
  const logoutFn = options.logoutImpl ?? (() => logoutAccount())
  try {
    await logoutFn()
  } catch {
    // Always clear local auth and browser workspace state even if network logout fails.
  } finally {
    clearBrowserWorkspaceState()
    setCachedAuthUser(null, true)
  }
  try {
    options.onSignedOut?.()
  } catch {
    // Ensure sign-out still navigates to /login even if a notification callback throws.
  }
  options.onNavigate('/login')
}
