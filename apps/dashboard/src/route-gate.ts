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
import type { MountAuthPageOptions } from './auth-page'

// Access model (must match the platform API):
// - Public shell pages run on the anonymous open-review surface
//   (POST /v1/open/reviews, per-IP rate limit plus a shared anonymous
//   budget) and browser-local checks, so they need no account or API key.
// - Protected shell pages read or mutate per-account data (dashboard,
//   triage, settings, analytics, automations, missed findings) and
//   require a signed-in session. Codebase audit, PoC proof, dedupe, and
//   outcome recording are authenticated API operations and are never
//   promised as no-account features.
export const PUBLIC_SHELL_PAGES: ReadonlySet<ShellRoute['page']> = new Set<ShellRoute['page']>([
  'review',
  'verify',
  'secure',
  'workspace',
])

export const PROTECTED_SHELL_PAGES: ReadonlySet<ShellRoute['page']> = new Set<ShellRoute['page']>([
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

export type AuthPageModule = Readonly<{
  mountAuthPage: (root: HTMLElement, options: MountAuthPageOptions) => () => void
}>

export type MountProtectedShellRouteOptions = Readonly<{
  root: HTMLElement
  route: ShellRoute
  currentTarget: string
  token: number
  routeLoader: AsyncRouteLoader
  onNavigate: (path: string) => void
  onSignOut: () => Promise<void> | void
  onAuthenticated: (user: AuthUser, nextPath: string) => void
  onMounted?: () => void
  loadShellRouteModule: (
    route: ShellRoute,
    container: HTMLElement,
  ) => Promise<() => AsyncRouteCleanup>
  loadAuthPageModule?: () => Promise<AuthPageModule>
  mountShell?: (root: HTMLElement, options: MountAppShellOptions) => () => void
}>

export type ProtectedRouteDecision = 'checking' | 'auth-page' | 'shell'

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
    loadAuthPageModule = () => import('./auth-page'),
    mountShell = mountAppShell,
  } = options

  const routeMeta = pageMetaForRoute(route)

  // Public shell pages mount immediately, signed in or not. The shell
  // subscribes to auth state, so the account area updates in place once
  // the session bootstrap resolves; no remount (which would drop any
  // in-progress review input) is needed. The allowlist is explicit:
  // any route not listed as public falls through to the protected flow.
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
    void routeLoader.loadInto(token, {
      container: root,
      label: 'Sign In',
      fullPage: true,
      load: () =>
        loadAuthPageModule().then((mod) => () =>
          mod.mountAuthPage(root, {
            mode: 'login',
            next: currentTarget,
            notice: `Sign in to open ${routeMeta.title}.`,
            onNavigate,
            onAuthenticated,
          }),
        ),
      onMounted,
    })
    return 'auth-page'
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
