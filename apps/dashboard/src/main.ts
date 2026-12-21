import '@fontsource-variable/inter'
import '@fontsource-variable/jetbrains-mono'
import './styles/tokens.css'
import './styles/base.css'
import './styles/motion.css'
import './styles/components.css'
import './styles/shell.css'
import './styles/public-chrome.css'
import './styles/landing.css'
import './styles/pricing.css'
import './styles/auth.css'
import './styles/workspace.css'

import {
  createAsyncRouteLoader,
  installAppShellStyles,
  resolveAppRoute,
  verifyView,
  type AsyncRouteCleanup,
  type ShellRoute,
} from './app-shell'
import {
  clearBrowserWorkspaceState,
  fetchAuthMe,
  getCachedAuthUser,
  isAuthBootstrapped,
  sanitizeNextPath,
  setCachedAuthUser,
  subscribeAuthState,
} from './auth-client'
import type { ProofSummary } from './poc-reports'
import { afterLogin, onboardingPath } from './organization-picker'
import type { LandingRoute } from './landing'
import {
  mountProtectedShellRoute,
  performSignOut,
  shouldRemountAfterAuthBootstrap,
  type RouteNavigateOptions,
} from './route-gate'
import { showToast } from './toast'

const rootElement = document.querySelector<HTMLDivElement>('#app')
if (!rootElement) throw new Error('Dashboard root is missing')
const root: HTMLDivElement = rootElement

const routeLoader = createAsyncRouteLoader()
// Only verdict metadata survives SPA navigation, never files, API keys or output.
let proofOwner = getCachedAuthUser()?.id
let proofs: ProofSummary[] = []
subscribeAuthState((user) => {
  if (proofOwner !== user?.id) {
    proofOwner = user?.id
    proofs = []
  }
})
let activeLandingUpdater: ((nextRoute: LandingRoute) => void) | undefined

function scrollToCurrentHash(): void {
  const hash = window.location.hash
  if (!hash) return
  const targetId = hash.slice(1)
  if (!targetId) return
  queueMicrotask(() => {
    document.getElementById(targetId)?.scrollIntoView({ behavior: 'auto', block: 'start' })
  })
}

function navigateTo(targetPath: string, options: RouteNavigateOptions = {}): void {
  let targetUrl: URL
  try {
    targetUrl = new URL(targetPath, window.location.origin)
  } catch {
    targetUrl = new URL('/', window.location.origin)
  }
  if (targetUrl.origin !== window.location.origin) {
    targetUrl = new URL('/', window.location.origin)
  }
  const nextPathWithHash = `${targetUrl.pathname}${targetUrl.search}${targetUrl.hash}`
  const currentPathWithHash = `${window.location.pathname}${window.location.search}${window.location.hash}`
  if (currentPathWithHash !== nextPathWithHash) {
    if (options.replace) {
      window.history.replaceState(null, '', nextPathWithHash)
    } else {
      window.history.pushState(null, '', nextPathWithHash)
    }
  }
  mountCurrentRoute()
  if (targetUrl.hash) {
    scrollToCurrentHash()
    return
  }
  if (resolveAppRoute(window.location.pathname).page !== 'landing') {
    window.scrollTo({ top: 0, behavior: 'auto' })
  }
}

async function handleSignOut(): Promise<void> {
  await performSignOut({
    onNavigate: navigateTo,
    onSignedOut: () => {
      showToast('Signed out of your personal workspace.', 'neutral')
    },
  })
}

function loadShellRouteModule(
  route: ShellRoute,
  container: HTMLElement,
): Promise<() => AsyncRouteCleanup> {
  const params = new URLSearchParams(window.location.search)
  switch (route.page) {
    case 'verify': {
      const view = verifyView(params)
      if (view !== 'manual') {
        return import('./verify-page').then(
          (mod) => () => mod.mountVerifyPage(container, view, navigateTo),
        )
      }
      return import('./workspace').then(
        (mod) => () => mod.mountWorkspacePage(container, { focus: 'verify', onNavigate: navigateTo }),
      )
    }
    case 'secure':
      return import('./workspace').then(
        (mod) => () => mod.mountWorkspacePage(container, { focus: 'secure', onNavigate: navigateTo }),
      )
    case 'workspace':
      return import('./workspace').then(
        (mod) => () => mod.mountWorkspacePage(container, { focus: 'all', onNavigate: navigateTo }),
      )
    case 'audit': {
      const owner = proofOwner
      return Promise.all([import('./styles/audit.css'), import('./audit-page')]).then(
        ([, mod]) => () => mod.mountAuditPage(container, {
          onNavigate: navigateTo,
          onProof: (summary) => {
            if (!owner || proofOwner !== owner) return
            proofs = [summary, ...proofs.filter((row) => row.id !== summary.id)].slice(0, 50)
          },
        }),
      )
    }
    case 'poc':
      return Promise.all([import('./styles/audit.css'), import('./poc-reports')]).then(
        ([, mod]) => () => mod.mountProofReports(container, proofs, navigateTo),
      )
    case 'secure-attack-surface':
      return Promise.all([
        import('./styles/security-intel.css'),
        import('./security-intel-page'),
      ]).then(([, mod]) => () => mod.mountAttackSurfacePage(container, { onNavigate: navigateTo }))
    case 'secure-supply-chain':
      return Promise.all([
        import('./styles/security-intel.css'),
        import('./security-intel-page'),
      ]).then(([, mod]) => () => mod.mountSupplyChainPage(container, { onNavigate: navigateTo }))
    case 'missed-findings':
      return Promise.all([
        import('./styles/missed-findings.css'),
        import('./missed-findings'),
      ]).then(([, mod]) => () => {
        const cleanup: unknown = mod.mountMissedFindingsPage(container)
        return typeof cleanup === 'function' ? (cleanup as () => void) : undefined
      })
    case 'scopes':
      return Promise.all([import('./styles/scopes.css'), import('./scopes-page')]).then(
        ([, mod]) => () => mod.mountScopesPage(container, {
          onNavigate: navigateTo,
          repository: params.get('repo') ?? undefined,
        }),
      )
    case 'settings':
      return Promise.all([import('./styles/settings.css'), import('./settings-page')]).then(
        ([, mod]) => () =>
          mod.mountSettingsPage(container, {
            onNavigate: navigateTo,
            initialTab: params.get('tab') ?? undefined,
            onAccountDeleted: () => {
              clearBrowserWorkspaceState()
              showToast('Your account and isolated workspace have been permanently deleted.', 'neutral')
              navigateTo('/')
            },
          }),
      )
    case 'settings-billing':
      return Promise.all([import('./styles/billing.css'), import('./billing-page')]).then(
        ([, mod]) => () => mod.mountBillingPage(container, { onNavigate: navigateTo }),
      )
    case 'triage':
      return Promise.all([import('./styles/triage.css'), import('./triage-page')]).then(
        ([, mod]) => () => mod.mountTriagePage(container, { onNavigate: navigateTo }),
      )
    case 'automations':
      return Promise.all([
        import('./styles/automations.css'),
        import('./automations-page'),
      ]).then(([, mod]) => () => mod.mountAutomationsPage(container, {
        onNavigate: navigateTo, activityOnly: params.get('tab') === 'activity',
      }))
    case 'slack':
      return Promise.all([import('./styles/slack.css'), import('./slack-page')]).then(
        ([, mod]) => () => mod.mountSlackPage(container, { onNavigate: navigateTo }),
      )
    case 'analytics':
      return Promise.all([import('./styles/analytics.css'), import('./analytics-page')]).then(
        ([, mod]) => () => mod.mountAnalyticsPage(container, { onNavigate: navigateTo }),
      )
    case 'admin':
      return Promise.all([import('./styles/admin.css'), import('./admin-page')]).then(
        ([, mod]) => () => mod.mountAdminPage(container),
      )
    case 'dashboard':
      return import('./user-dashboard').then(
        (mod) => () =>
          mod.mountUserDashboardPage(container, {
            onNavigate: navigateTo,
            view: params.get('section') === 'overview' ? 'overview'
              : params.get('section') === 'secure' ? 'secure' : 'repositories',
            openImporter: params.get('add') === '1',
            importOwner: params.get('owner') ?? undefined,
            selectedRepo: params.get('repo') ?? undefined,
            onUnauthorized: () => {
              clearBrowserWorkspaceState()
              setCachedAuthUser(null, true)
              mountCurrentRoute()
            },
          }),
      )
    default:
      return Promise.resolve(() => undefined)
  }
}

function mountCurrentRoute(): void {
  const currentTarget = `${window.location.pathname}${window.location.search}${window.location.hash}`
  const route = resolveAppRoute(window.location.pathname)

  const onboarding = window.location.pathname.replace(/\/$/, '') === onboardingPath
  if (!onboarding && route.page === 'landing' && activeLandingUpdater) {
    activeLandingUpdater(route)
    return
  }

  if (route.page === 'login' || route.page === 'signup') {
    if (isAuthBootstrapped() && getCachedAuthUser()) {
      const nextParam = new URLSearchParams(window.location.search).get('next')
      navigateTo(afterLogin(sanitizeNextPath(nextParam, '/dashboard')), { replace: true })
      return
    }
  }

  activeLandingUpdater = undefined
  const { token } = routeLoader.beginNavigation()

  // /review is the dedicated public one-free-PR-scan report page. It mounts
  // on its own (no dashboard shell) for anonymous and signed-in visitors; the
  // server enforces the one-scan trial and accepts the session cookie when
  // the visitor is signed in.
  if (route.page === 'review') {
    void routeLoader.loadInto(token, {
      container: root,
      label: 'Free PR scan',
      fullPage: true,
      load: () =>
        Promise.all([import('./styles/review-page.css'), import('./review-page')]).then(
          ([, mod]) => () => mod.mountReviewPage(root, { onNavigate: navigateTo }),
        ),
    })
    return
  }

  if (onboarding) {
    if (!isAuthBootstrapped()) {
      root.textContent = 'Checking your session…'
      return
    }
    const user = getCachedAuthUser()
    if (!user) {
      navigateTo(`/login?next=${encodeURIComponent(currentTarget)}`, { replace: true })
      return
    }
    void routeLoader.loadInto(token, {
      container: root, label: 'Choose organization', fullPage: true,
      load: () => import('./repository-onboarding').then(mod => () =>
        mod.mountRepositoryOnboarding(root, user, navigateTo)),
    })
    return
  }

  if (route.page === 'landing') {
    void routeLoader.loadInto(token, {
      container: root,
      label: 'MergeVet',
      fullPage: true,
      load: () =>
        import('./landing').then((mod) => () => {
          const cleanup = mod.mountLandingPage(root, route, {
            onNavigate: navigateTo,
            onRegisterRouteUpdater: (updater) => {
              if (routeLoader.currentToken() === token) {
                activeLandingUpdater = updater
              }
            },
          })
          return () => {
            activeLandingUpdater = undefined
            cleanup()
          }
        }),
      onMounted: scrollToCurrentHash,
    })
    return
  }

  if (route.page === 'pricing') {
    void routeLoader.loadInto(token, {
      container: root,
      label: 'Pricing',
      fullPage: true,
      load: () =>
        import('./pricing-page').then((mod) => () => mod.mountPricingPage(root, { onNavigate: navigateTo })),
      onMounted: scrollToCurrentHash,
    })
    return
  }

  if (route.page === 'eval') {
    void routeLoader.loadInto(token, {
      container: root,
      label: 'Eval Benchmarks',
      fullPage: true,
      load: () =>
        Promise.all([import('./styles/eval.css'), import('./eval-page')]).then(
          ([, mod]) => () => mod.mountEvalPage(root, { onNavigate: navigateTo }),
        ),
      onMounted: scrollToCurrentHash,
    })
    return
  }

  if (route.page === 'privacy') {
    void routeLoader.loadInto(token, {
      container: root,
      label: 'Privacy & Data Handling',
      fullPage: true,
      load: () =>
        Promise.all([import('./styles/eval.css'), import('./privacy-page')]).then(
          ([, mod]) => () => mod.mountPrivacyPage(root, { onNavigate: navigateTo }),
        ),
      onMounted: scrollToCurrentHash,
    })
    return
  }

  if (route.page === 'terms') {
    void routeLoader.loadInto(token, {
      container: root,
      label: 'Terms of Service',
      fullPage: true,
      load: () =>
        Promise.all([import('./styles/eval.css'), import('./terms-page')]).then(
          ([, mod]) => () => mod.mountTermsPage(root, { onNavigate: navigateTo }),
        ),
      onMounted: scrollToCurrentHash,
    })
    return
  }

  if (route.page === 'refund') {
    void routeLoader.loadInto(token, {
      container: root,
      label: 'Refund Policy',
      fullPage: true,
      load: () =>
        Promise.all([import('./styles/eval.css'), import('./refund-page')]).then(
          ([, mod]) => () => mod.mountRefundPage(root, { onNavigate: navigateTo }),
        ),
      onMounted: scrollToCurrentHash,
    })
    return
  }

  if (route.page === 'support') {
    void routeLoader.loadInto(token, {
      container: root,
      label: 'Support & Troubleshooting',
      fullPage: true,
      load: () =>
        Promise.all([import('./styles/eval.css'), import('./support-page')]).then(
          ([, mod]) => () => mod.mountSupportPage(root, { onNavigate: navigateTo }),
        ),
      onMounted: scrollToCurrentHash,
    })
    return
  }

  if (route.page === 'changelog') {
    void routeLoader.loadInto(token, {
      container: root,
      label: 'Changelog',
      fullPage: true,
      load: () =>
        Promise.all([import('./styles/eval.css'), import('./changelog-page')]).then(
          ([, mod]) => () => mod.mountChangelogPage(root, { onNavigate: navigateTo }),
        ),
      onMounted: scrollToCurrentHash,
    })
    return
  }

  if (route.page === 'status') {
    void routeLoader.loadInto(token, {
      container: root,
      label: 'System Status',
      fullPage: true,
      load: () =>
        Promise.all([import('./styles/eval.css'), import('./status-page')]).then(
          ([, mod]) => () => mod.mountStatusPage(root, { onNavigate: navigateTo }),
        ),
      onMounted: scrollToCurrentHash,
    })
    return
  }

  if (route.page === 'docs') {
    void routeLoader.loadInto(token, {
      container: root,
      label: 'Documentation',
      fullPage: true,
      load: () =>
        Promise.all([import('./styles/docs.css'), import('./docs-page')]).then(
          ([, mod]) => () =>
            mod.mountDocsPage(root, {
              sectionId: route.sectionId,
              onNavigate: navigateTo,
            }),
        ),
      onMounted: scrollToCurrentHash,
    })
    return
  }

  if (route.page === 'login' || route.page === 'signup') {
    const authMode = route.page
    void routeLoader.loadInto(token, {
      container: root,
      label: authMode === 'login' ? 'Sign In' : 'Sign Up',
      fullPage: true,
      load: () =>
        import('./auth-page').then((mod) => () =>
          mod.mountAuthPage(root, {
            mode: authMode,
            onNavigate: navigateTo,
            onAuthenticated: (user, nextPath) => {
              showToast(`Welcome, ${user.display_name || user.email}!`, 'ok')
              navigateTo(nextPath, { replace: true })
            },
          }),
        ),
      onMounted: scrollToCurrentHash,
    })
    return
  }

  if (route.page === 'forgot-password' || route.page === 'reset-password') {
    const recoveryPage = route.page
    let scrubbedResetToken: string | undefined
    if (recoveryPage === 'reset-password' && window.location.search) {
      const resetParams = new URLSearchParams(window.location.search)
      if (resetParams.has('token')) {
        scrubbedResetToken = (resetParams.get('token') ?? '').trim()
        resetParams.delete('token')
        const remaining = resetParams.toString()
        const cleanedUrl = `${window.location.pathname}${remaining ? `?${remaining}` : ''}${window.location.hash}`
        try {
          window.history.replaceState(null, '', cleanedUrl)
        } catch {
          // Ignore SecurityError in restricted history environments.
        }
      }
    }
    void routeLoader.loadInto(token, {
      container: root,
      label: recoveryPage === 'forgot-password' ? 'Reset Password' : 'Choose New Password',
      fullPage: true,
      load: () =>
        import('./auth-page').then((mod) => () =>
          recoveryPage === 'forgot-password'
            ? mod.mountForgotPasswordPage(root, { onNavigate: navigateTo })
            : mod.mountResetPasswordPage(root, {
                initialToken: scrubbedResetToken,
                onNavigate: navigateTo,
              }),
        ),
      onMounted: scrollToCurrentHash,
    })
    return
  }

  mountProtectedShellRoute({
    root,
    route,
    currentTarget,
    token,
    routeLoader,
    onNavigate: navigateTo,
    onSignOut: handleSignOut,
    onAuthenticated: (user, nextPath) => {
      showToast(`Welcome, ${user.display_name || user.email}!`, 'ok')
      navigateTo(nextPath, { replace: true })
    },
    onMounted: scrollToCurrentHash,
    loadShellRouteModule,
  })
}

installAppShellStyles()
window.addEventListener('popstate', () => {
  mountCurrentRoute()
})
mountCurrentRoute()

void fetchAuthMe()
  .catch(() => {
    setCachedAuthUser(null, true)
    return { authenticated: false, user: null }
  })
  .then(() => {
    if (window.location.pathname.replace(/\/$/, '') === onboardingPath ||
        shouldRemountAfterAuthBootstrap(window.location.pathname, getCachedAuthUser())) {
      mountCurrentRoute()
    }
  })
