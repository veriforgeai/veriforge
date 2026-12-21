import { getCachedAuthUser, subscribeAuthState, type AuthUser } from './auth-client'
import { fetchBankStats, formatBankCount } from './bank-stats'
import { createBrandLogo } from './brand-mark'
import { probeServiceHealth, type FetchLike, type HealthCheckState } from './health'
import {
  GITHUB_APP_INSTALL_URL,
  GITHUB_ORG_URL,
  GITHUB_REPO_URL,
  NPM_PACKAGE_URLS,
  SIERA_LABS_URL,
  SOCIAL_LINKS,
} from './site-config'

export type PublicNavItem = Readonly<{
  label: string
  href: string
  external?: boolean
}>

export type FooterLink = Readonly<{
  label: string
  href: string
  external?: boolean
  direct?: boolean
}>

export type FooterColumn = Readonly<{
  heading: string
  links: readonly FooterLink[]
}>

export const ANNOUNCEMENT_STORAGE_KEY = 'veriforge.announcement.bugbank108.dismissed'

// Fallback copy carries no pattern counts: banner numbers come only from
// the live /v1/open/bank-stats totals, never from a hardcoded copy or the
// embedding index count, so the banner can never disagree with the API.
export const ANNOUNCEMENT_BAR = {
  prefix: 'Research:',
  body: 'Curated bug and security patterns · ',
  cta: 'Explore benchmarks →',
  fullText: 'Research: Curated bug and security patterns · Explore benchmarks →',
  href: '/eval',
} as const

export const PUBLIC_NAV_ITEMS: readonly PublicNavItem[] = [
  { label: 'Verify', href: '/verify' },
  { label: 'Secure', href: '/secure' },
  { label: 'Audit', href: '/audit' },
  { label: 'Docs', href: '/docs' },
  { label: 'Pricing', href: '/pricing' },
  { label: 'FAQ', href: '/#faq' },
  { label: 'Changelog', href: '/changelog' },
] as const

export const PUBLIC_FOOTER_COLUMNS: readonly FooterColumn[] = [
  {
    heading: 'Product',
    links: [
      { label: 'PR Review', href: '/review' },
      { label: 'Codebase Audit', href: '/audit' },
      { label: 'PoC Proof', href: '/poc' },
      { label: 'Verify Code', href: '/verify' },
      { label: 'Security Audit', href: '/secure' },
      { label: 'Coding Agent', href: '/workspace' },
      { label: 'Missed Findings', href: '/missed-findings' },
    ],
  },
  {
    heading: 'Resources',
    links: [
      { label: 'Documentation', href: '/docs' },
      { label: 'Pricing & Limits', href: '/pricing' },
      { label: 'Evaluation Results', href: '/eval' },
      { label: 'Changelog', href: '/changelog' },
      { label: 'Install GitHub App', href: GITHUB_APP_INSTALL_URL, external: true },
      { label: 'GitHub Repository', href: GITHUB_REPO_URL, external: true },
      { label: 'GitHub Organization', href: GITHUB_ORG_URL, external: true },
      { label: 'CLI Package', href: NPM_PACKAGE_URLS.cli, external: true },
      { label: 'TypeScript SDK', href: NPM_PACKAGE_URLS.sdk, external: true },
      { label: 'MCP Server', href: NPM_PACKAGE_URLS.mcp, external: true },
    ],
  },
  {
    heading: 'Company & Status',
    links: [
      { label: 'SIERA Labs', href: SIERA_LABS_URL, external: true },
      { label: 'Terms of Service', href: '/terms' },
      { label: 'Privacy Policy', href: '/privacy' },
      { label: 'Refund Policy', href: '/refund' },
      { label: 'Support', href: '/support' },
      { label: 'Settings & Capabilities', href: '/settings' },
      { label: 'Honest Limitations', href: '/docs#limitations' },
      { label: 'System Status', href: '/status' },
    ],
  },
] as const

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

function resolveSessionStorage(
  storage?: Pick<Storage, 'getItem' | 'setItem'> | null,
): Pick<Storage, 'getItem' | 'setItem'> | null {
  if (storage !== undefined) return storage
  try {
    if (typeof window !== 'undefined' && window.sessionStorage) {
      return window.sessionStorage
    }
  } catch {
    return null
  }
  return null
}

export function isAnnouncementDismissed(
  storage?: Pick<Storage, 'getItem' | 'setItem'> | null,
): boolean {
  const target = resolveSessionStorage(storage)
  if (!target) return false
  try {
    return target.getItem(ANNOUNCEMENT_STORAGE_KEY) === '1'
  } catch {
    return false
  }
}

export function dismissAnnouncement(
  storage?: Pick<Storage, 'getItem' | 'setItem'> | null,
): boolean {
  const target = resolveSessionStorage(storage)
  if (!target) return false
  try {
    target.setItem(ANNOUNCEMENT_STORAGE_KEY, '1')
    return true
  } catch {
    return false
  }
}

function createMenuIcon(open: boolean): SVGSVGElement {
  const ns = 'http://www.w3.org/2000/svg'
  const svg = document.createElementNS(ns, 'svg')
  svg.setAttribute('width', '18')
  svg.setAttribute('height', '18')
  svg.setAttribute('viewBox', '0 0 24 24')
  svg.setAttribute('fill', 'none')
  svg.setAttribute('stroke', 'currentColor')
  svg.setAttribute('stroke-width', '2')
  svg.setAttribute('stroke-linecap', 'round')
  svg.setAttribute('aria-hidden', 'true')
  const path = document.createElementNS(ns, 'path')
  path.setAttribute('d', open ? 'M6 6l12 12M18 6l-12 12' : 'M4 7h16M4 12h16M4 17h16')
  svg.append(path)
  return svg
}

function createDismissIcon(): SVGSVGElement {
  const ns = 'http://www.w3.org/2000/svg'
  const svg = document.createElementNS(ns, 'svg')
  svg.setAttribute('width', '14')
  svg.setAttribute('height', '14')
  svg.setAttribute('viewBox', '0 0 24 24')
  svg.setAttribute('fill', 'none')
  svg.setAttribute('stroke', 'currentColor')
  svg.setAttribute('stroke-width', '2.2')
  svg.setAttribute('stroke-linecap', 'round')
  svg.setAttribute('aria-hidden', 'true')
  const path = document.createElementNS(ns, 'path')
  path.setAttribute('d', 'M6 6l12 12M18 6l-12 12')
  svg.append(path)
  return svg
}


function normalizePath(path: string): string {
  const withoutQuery = path.split(/[?#]/, 1)[0] ?? '/'
  if (withoutQuery.length > 1 && withoutQuery.endsWith('/')) {
    return withoutQuery.slice(0, -1)
  }
  return withoutQuery || '/'
}

export function isPublicNavActive(activePath: string | undefined, href: string): boolean {
  if (!activePath) return false
  if (href.includes('#')) {
    if (activePath === href) return true
    const [hrefPath, hrefHash] = href.split('#')
    const [activePathname, activeHash] = activePath.split('#')
    return Boolean(
      hrefHash &&
        activeHash &&
        hrefHash === activeHash &&
        normalizePath(activePathname ?? '/') === normalizePath(hrefPath ?? '/'),
    )
  }
  const current = normalizePath(activePath)
  const target = normalizePath(href)
  if (target === '/docs') {
    return current === '/docs' || current.startsWith('/docs/')
  }
  return current === target
}

function bindLink(
  link: HTMLAnchorElement,
  item: { href: string; external?: boolean; direct?: boolean },
  onNavigate?: (path: string) => void,
  onBeforeNavigate?: () => void,
  onOverrideClick?: (href: string) => boolean,
  signal?: AbortSignal,
): void {
  link.href = item.href
  if (item.external || item.direct) {
    link.target = '_blank'
    link.rel = 'noopener noreferrer'
    return
  }
  link.addEventListener(
    'click',
    (event) => {
      if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return
      if (onOverrideClick && onOverrideClick(item.href)) {
        event.preventDefault()
        onBeforeNavigate?.()
        return
      }
      if (!onNavigate) return
      event.preventDefault()
      onBeforeNavigate?.()
      onNavigate(item.href)
    },
    signal ? { signal } : undefined,
  )
}

export type PublicHeaderOptions = Readonly<{
  activePath?: string
  signal: AbortSignal
  onNavigate?: (path: string) => void
  onBrandClick?: () => boolean
  onOverrideHref?: (href: string) => boolean
  authUser?: AuthUser | null
}>

export function createPublicHeader(options: PublicHeaderOptions): HTMLElement {
  const header = el('header', undefined, 'vf-landing-header')

  if (!isAnnouncementDismissed()) {
    const announcement = el('div', undefined, 'vf-announcement-bar')
    announcement.setAttribute('role', 'region')
    announcement.setAttribute('aria-label', 'Product announcement')

    const barInner = el('div', undefined, 'vf-landing-container vf-announcement-inner')
    const link = el('a', undefined, 'vf-announcement-link')
    const dot = el('span', undefined, 'vf-announcement-dot')
    dot.setAttribute('aria-hidden', 'true')
    const badge = el('span', ANNOUNCEMENT_BAR.prefix, 'vf-announcement-badge')
    const body = el('span', ` ${ANNOUNCEMENT_BAR.body}`, 'vf-announcement-body')
    void fetchBankStats(options.signal).then((stats) => {
      const sec = stats?.security_bank
      const bug = stats?.bug_bank
      if (!stats || !bug?.available || bug.total <= 0 || !sec?.available || sec.total <= 0) return
      body.textContent = ` ${formatBankCount(bug.total)} bug patterns · ${formatBankCount(sec.total)} security patterns · `
    })
    const cta = el('span', ANNOUNCEMENT_BAR.cta, 'vf-announcement-cta')
    link.append(dot, badge, body, cta)
    bindLink(link, { href: ANNOUNCEMENT_BAR.href }, options.onNavigate, undefined, undefined, options.signal)

    const dismissBtn = el('button', undefined, 'vf-announcement-dismiss') as HTMLButtonElement
    dismissBtn.type = 'button'
    dismissBtn.setAttribute('aria-label', 'Dismiss announcement')
    dismissBtn.append(createDismissIcon())
    dismissBtn.addEventListener(
      'click',
      () => {
        dismissAnnouncement()
        brand.focus()
        announcement.remove()
      },
      { signal: options.signal },
    )

    barInner.append(link, dismissBtn)
    announcement.append(barInner)
    header.append(announcement)
  }

  const container = el('div', undefined, 'vf-landing-container vf-landing-nav-bar')

  const brand = el('a', undefined, 'vf-landing-brand')
  brand.href = '/'
  brand.append(createBrandLogo())
  brand.addEventListener(
    'click',
    (event) => {
      if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return
      closeMobileMenu()
      if (options.onBrandClick && options.onBrandClick()) {
        event.preventDefault()
        return
      }
      if (options.onNavigate) {
        event.preventDefault()
        options.onNavigate('/')
      }
    },
    { signal: options.signal },
  )

  const nav = el('nav', undefined, 'vf-landing-nav')
  nav.setAttribute('aria-label', 'Primary')

  const mobileMenu = el('nav', undefined, 'vf-landing-mobile-menu')
  mobileMenu.id = 'vf-public-mobile-nav'
  mobileMenu.setAttribute('aria-label', 'Mobile navigation')
  mobileMenu.hidden = true

  const menuBtn = el('button', undefined, 'vf-icon-button vf-landing-menu-btn') as HTMLButtonElement
  menuBtn.type = 'button'
  menuBtn.setAttribute('aria-label', 'Toggle navigation menu')
  menuBtn.setAttribute('aria-controls', 'vf-public-mobile-nav')
  menuBtn.setAttribute('aria-expanded', 'false')
  menuBtn.append(createMenuIcon(false))

  let mobileMenuOpen = false
  function isFocusInsideMobileMenu(): boolean {
    if (typeof document === 'undefined') return false
    const active = document.activeElement
    if (!active) return false
    return typeof mobileMenu.contains === 'function' ? mobileMenu.contains(active) : active === mobileMenu
  }
  function setMobileMenu(open: boolean, focusTarget?: HTMLElement | null): void {
    const hadMenuFocus = !open && isFocusInsideMobileMenu()
    mobileMenuOpen = open
    mobileMenu.classList.toggle('is-open', open)
    mobileMenu.hidden = !open
    menuBtn.setAttribute('aria-expanded', String(open))
    menuBtn.replaceChildren(createMenuIcon(open))
    if (!open && (focusTarget || hadMenuFocus)) {
      ;(focusTarget ?? menuBtn).focus()
    }
  }
  function closeMobileMenu(): void {
    if (mobileMenuOpen) {
      setMobileMenu(false, isFocusInsideMobileMenu() ? menuBtn : undefined)
    }
  }

  menuBtn.addEventListener('click', () => setMobileMenu(!mobileMenuOpen), { signal: options.signal })
  if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
    const mobileQuery = window.matchMedia('(max-width: 1080px)')
    mobileQuery.addEventListener(
      'change',
      (event) => {
        if (!event.matches && mobileMenuOpen) {
          setMobileMenu(false, isFocusInsideMobileMenu() ? brand : undefined)
        }
      },
      { signal: options.signal },
    )
  }
  if (typeof window !== 'undefined') {
    window.addEventListener(
      'keydown',
      (event) => {
        if (event.key === 'Escape' && mobileMenuOpen) {
          setMobileMenu(false, menuBtn)
        }
      },
      { signal: options.signal },
    )
  }

  for (const item of PUBLIC_NAV_ITEMS) {
    const active = !item.external && isPublicNavActive(options.activePath, item.href)
    for (const menu of [nav, mobileMenu]) {
      const link = el('a', item.label)
      link.setAttribute('data-public-nav-href', item.href)
      if (active) {
        link.setAttribute('aria-current', 'page')
        link.classList.add('is-active')
      }
      bindLink(link, item, options.onNavigate, closeMobileMenu, options.onOverrideHref, options.signal)
      menu.append(link)
    }
  }

  const actions = el('div', undefined, 'vf-landing-nav-actions')
  const openAppCta = el('a', undefined, 'vf-landing-nav-cta')
  const appTarget = { href: '/signup' }
  bindLink(openAppCta, appTarget, options.onNavigate, closeMobileMenu, undefined, options.signal)

  function syncAuthLinks(user: AuthUser | null): void {
    appTarget.href = user ? '/dashboard' : '/signup'
    openAppCta.href = appTarget.href
    openAppCta.textContent = user ? 'My Dashboard' : 'Start Free →'
    openAppCta.setAttribute('data-auth-state', user ? 'authenticated' : 'anonymous')
  }

  syncAuthLinks(options.authUser !== undefined ? options.authUser : getCachedAuthUser())

  if (options.authUser === undefined) {
    const unsub = subscribeAuthState((nextUser) => {
      if (!options.signal.aborted) syncAuthLinks(nextUser)
    })
    options.signal.addEventListener('abort', unsub, { once: true })
  }

  actions.append(openAppCta, menuBtn)
  container.append(brand, nav, actions)
  header.append(container, mobileMenu)
  return header
}

export type PublicFooterOptions = Readonly<{
  signal?: AbortSignal
  onNavigate?: (path: string) => void
  fetchImpl?: FetchLike
  probeHealth?: boolean
}>

export type PublicFooterElement = HTMLElement &
  Readonly<{ updateHealthState: (state: HealthCheckState) => void }>

export function syncPublicNavActive(root: HTMLElement, activePath: string | undefined): void {
  const visit = (node: HTMLElement): void => {
    const href = typeof node.getAttribute === 'function' ? node.getAttribute('data-public-nav-href') : null
    if (href !== null) {
      const active = isPublicNavActive(activePath, href)
      if (active) {
        node.setAttribute('aria-current', 'page')
        node.classList.add('is-active')
      } else {
        node.setAttribute('aria-current', 'false')
        node.classList.remove('is-active')
      }
    }
    for (const child of Array.from(node.children ?? [])) {
      visit(child as HTMLElement)
    }
  }
  visit(root)
}

type SocialIconId = (typeof SOCIAL_LINKS)[number]['id']

function createSocialIcon(id: SocialIconId): SVGSVGElement {
  const ns = 'http://www.w3.org/2000/svg'
  const svg = document.createElementNS(ns, 'svg')
  svg.setAttribute('width', '17')
  svg.setAttribute('height', '17')
  svg.setAttribute('viewBox', '0 0 24 24')
  svg.setAttribute('fill', 'none')
  svg.setAttribute('stroke', 'currentColor')
  svg.setAttribute('stroke-width', '1.8')
  svg.setAttribute('stroke-linecap', 'round')
  svg.setAttribute('stroke-linejoin', 'round')
  svg.setAttribute('aria-hidden', 'true')
  const shapes: Record<SocialIconId, readonly (readonly [string, Record<string, string>])[]> = {
    x: [
      ['path', { d: 'M4 4l16 16' }],
      ['path', { d: 'M20 4L4 20' }],
    ],
    instagram: [
      ['rect', { x: '3', y: '3', width: '18', height: '18', rx: '5' }],
      ['circle', { cx: '12', cy: '12', r: '4' }],
      ['circle', { cx: '17.2', cy: '6.8', r: '0.6', fill: 'currentColor' }],
    ],
    threads: [
      ['path', { d: 'M15.5 12.6a3.6 3.6 0 1 1-3.6-3.6c2.1 0 3.6 1.7 3.6 3.6 0 2.9-2.1 4.7-4.9 4.7A6.4 6.4 0 1 1 17.2 10' }],
    ],
    linkedin: [
      ['path', { d: 'M6.5 10.5V17' }],
      ['circle', { cx: '6.5', cy: '6.8', r: '0.7', fill: 'currentColor' }],
      ['path', { d: 'M11 17v-6.5' }],
      ['path', { d: 'M11 13.8a3.2 3.2 0 0 1 6.4 0V17' }],
      ['rect', { x: '3', y: '3', width: '18', height: '18', rx: '3.5' }],
    ],
    github: [
      ['path', { d: 'M15 22v-4a4.8 4.8 0 0 0-1-3.5c3 0 6-2 6-5.5.1-1.3-.3-2.5-1-3.5.3-1.2.3-2.4 0-3.5 0 0-1 0-3 1.5a13.4 13.4 0 0 0-8 0C6 2 5 2 5 2c-.3 1.1-.3 2.3 0 3.5A5.4 5.4 0 0 0 4 9c0 3.5 3 5.5 6 5.5a4.8 4.8 0 0 0-1 3.5v4' }],
      ['path', { d: 'M9 18c-4.5 2-5-2-7-2' }],
    ],
  }
  for (const [tag, attrs] of shapes[id]) {
    const node = document.createElementNS(ns, tag)
    for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value)
    svg.append(node)
  }
  return svg
}

function createFooterSocialLinks(): HTMLElement {
  const nav = el('nav', undefined, 'vf-footer-social')
  nav.setAttribute('aria-label', 'MergeVet social links')
  for (const item of SOCIAL_LINKS) {
    const a = el('a', undefined, 'vf-footer-social-link')
    a.href = item.href
    a.target = '_blank'
    a.rel = 'noopener noreferrer'
    a.setAttribute('aria-label', item.label)
    a.title = item.label
    a.append(createSocialIcon(item.id))
    nav.append(a)
  }
  return nav
}

export function createPublicFooter(options: PublicFooterOptions = {}): PublicFooterElement {
  const footer = el('footer', undefined, 'vf-site-footer')
  footer.setAttribute('aria-label', 'Site footer')

  const container = el('div', undefined, 'vf-landing-container')
  const grid = el('div', undefined, 'vf-site-footer-grid')

  const brandCol = el('div', undefined, 'vf-site-footer-brand')
  const brandLink = el('a', undefined, 'vf-landing-brand')
  brandLink.href = '/'
  brandLink.append(createBrandLogo())
  bindLink(brandLink, { href: '/' }, options.onNavigate, undefined, undefined, options.signal)

  const summary = el(
    'p',
    'AI code review by SIERA Labs. Check citations, review project files and inspect verification reports.',
    'vf-site-footer-summary',
  )

  const statusLink = el('a', undefined, 'vf-footer-status-pill')
  // The pill reports live service health and opens the human-readable
  // status page; /healthz remains the machine-readable endpoint.
  statusLink.href = '/status'
  statusLink.setAttribute('aria-label', 'System status')
  bindLink(statusLink, { href: '/status' }, options.onNavigate, undefined, undefined, options.signal)
  const statusDot = el('span', undefined, 'vf-footer-status-dot is-checking')
  statusDot.setAttribute('aria-hidden', 'true')
  const statusText = el('span', 'Checking status…')
  statusLink.append(statusDot, statusText)

  brandCol.append(brandLink, summary, statusLink, createFooterSocialLinks())
  grid.append(brandCol)

  for (const column of PUBLIC_FOOTER_COLUMNS) {
    const colEl = el('div', undefined, 'vf-site-footer-col')
    colEl.append(el('h3', column.heading, 'vf-site-footer-heading'))
    const list = el('ul', undefined, 'vf-site-footer-list')
    for (const item of column.links) {
      const li = el('li')
      const a = el('a', item.label, 'vf-site-footer-link')
      bindLink(a, item, options.onNavigate, undefined, undefined, options.signal)
      if (item.external) {
        const ext = el('span', ' ↗', 'vf-site-footer-ext')
        ext.setAttribute('aria-hidden', 'true')
        a.append(ext)
      }
      li.append(a)
      list.append(li)
    }
    colEl.append(list)
    grid.append(colEl)
  }

  const bottom = el('div', undefined, 'vf-site-footer-bottom')
  const copyright = el('p', undefined, 'vf-site-footer-copy')
  copyright.append(document.createTextNode('© 2026 '))
  const sieraLink = el('a', 'SIERA Labs', 'vf-site-footer-inline')
  sieraLink.href = SIERA_LABS_URL
  sieraLink.target = '_blank'
  sieraLink.rel = 'noopener noreferrer'
  copyright.append(sieraLink, document.createTextNode(' · MergeVet'))

  bottom.append(copyright)

  container.append(grid, bottom)
  footer.append(container)

  const updateHealthState = (state: HealthCheckState): void => {
    statusDot.classList.remove('is-checking', 'is-ok', 'is-error')
    if (state.kind === 'ok') {
      statusDot.classList.add('is-ok')
      statusText.textContent = `Edge operational (${state.service})`
    } else if (state.kind === 'error') {
      statusDot.classList.add('is-error')
      statusText.textContent = 'Health probe unavailable'
    } else {
      statusDot.classList.add('is-checking')
      statusText.textContent = 'Checking status…'
    }
  }

  const resolvedFetch = options.fetchImpl ?? (typeof fetch === 'function' ? fetch : undefined)
  if (options.probeHealth !== false && resolvedFetch) {
    void probeServiceHealth(resolvedFetch, options.signal).then((state) => {
      if (options.signal?.aborted) return
      updateHealthState(state)
    })
  } else {
    statusDot.classList.remove('is-checking')
    statusText.textContent = 'Service status'
  }

  return Object.assign(footer, { updateHealthState })
}
