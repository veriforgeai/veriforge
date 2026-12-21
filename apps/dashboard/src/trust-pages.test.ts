import { describe, expect, it } from 'vitest'
import { resolveAppRoute } from './app-shell'
import { routeForPath } from './landing'
import {
  GITHUB_APP_MINIMAL_PERMISSIONS,
  mountPrivacyPage,
  PRIVACY_CONTACT_EMAIL,
  PRIVACY_CONTACT_MAILTO,
  PRIVACY_DATA_CARDS,
  PRIVACY_DELETION_ROWS,
  PRIVACY_MEMORY_CARDS,
} from './privacy-page'
import { PUBLIC_FOOTER_COLUMNS } from './public-chrome'
import { isProtectedPathname } from './route-gate'
import {
  GITHUB_ISSUES_URL,
  mountSupportPage,
  REPORT_BUG_COMMAND,
  SUPPORT_CONTACT_EMAIL,
  SUPPORT_CONTACT_MAILTO,
  SUPPORT_QUICK_LINKS,
  SUPPORT_TROUBLESHOOTING_CARDS,
} from './support-page'
import {
  mountRefundPage,
  REFUND_CONTACT_EMAIL,
  REFUND_ELIGIBILITY_ROWS,
  REFUND_PRO_RATA_EXAMPLE,
  REFUND_SECTIONS,
} from './refund-page'
import {
  mountTermsPage,
  TERMS_CONTACT_EMAIL,
  TERMS_PLAN_FACTS,
  TERMS_SECTIONS,
} from './terms-page'

type StubEvent = {
  type: string
  button?: number
  metaKey?: boolean
  ctrlKey?: boolean
  shiftKey?: boolean
  altKey?: boolean
  defaultPrevented: boolean
  preventDefault(): void
}

class StubElement {
  readonly tagName: string
  readonly children: (StubElement | { textContent: string })[] = []
  readonly attributes = new Map<string, string>()
  readonly dataset: Record<string, string> = {}
  readonly listeners = new Map<string, Array<(event: StubEvent) => void>>()
  readonly style = { setProperty: () => {} }
  className = ''
  href = ''
  id = ''
  type = ''
  target = ''
  rel = ''
  hidden = false
  private _text = ''

  readonly classList = {
    contains: (token: string) => this.className.split(/\s+/).includes(token),
    add: (...tokens: string[]) => {
      const current = new Set(this.className.split(/\s+/).filter(Boolean))
      for (const token of tokens) current.add(token)
      this.className = Array.from(current).join(' ')
    },
    remove: (...tokens: string[]) => {
      const current = new Set(this.className.split(/\s+/).filter(Boolean))
      for (const token of tokens) current.delete(token)
      this.className = Array.from(current).join(' ')
    },
    toggle: (token: string, force?: boolean) => {
      const current = new Set(this.className.split(/\s+/).filter(Boolean))
      const shouldAdd = force ?? !current.has(token)
      if (shouldAdd) current.add(token)
      else current.delete(token)
      this.className = Array.from(current).join(' ')
      return shouldAdd
    },
  }

  constructor(tag: string) {
    this.tagName = tag.toUpperCase()
  }

  get textContent(): string {
    if (this.children.length === 0) return this._text
    return this._text + this.children.map((child) => child.textContent).join('')
  }

  set textContent(value: string) {
    this._text = value
    this.children.length = 0
  }

  append(...nodes: Array<StubElement | { textContent: string } | string>): void {
    for (const node of nodes) {
      if (typeof node === 'string') {
        this.children.push({ textContent: node })
      } else {
        this.children.push(node)
      }
    }
  }

  replaceChildren(...nodes: Array<StubElement | { textContent: string }>): void {
    this._text = ''
    this.children.length = 0
    this.append(...nodes)
  }

  remove(): void {}
  focus(): void {}

  setAttribute(name: string, value: string): void {
    this.attributes.set(name, value)
    if (name === 'href') this.href = value
  }

  getAttribute(name: string): string | null {
    return this.attributes.get(name) ?? null
  }

  removeAttribute(name: string): void {
    this.attributes.delete(name)
  }

  addEventListener(
    type: string,
    handler: (event: StubEvent) => void,
    options?: { signal?: AbortSignal },
  ): void {
    const list = this.listeners.get(type) ?? []
    list.push(handler)
    this.listeners.set(type, list)
    options?.signal?.addEventListener(
      'abort',
      () => {
        const next = (this.listeners.get(type) ?? []).filter((fn) => fn !== handler)
        this.listeners.set(type, next)
      },
      { once: true },
    )
  }

  click(): void {
    const event: StubEvent = {
      type: 'click',
      button: 0,
      defaultPrevented: false,
      preventDefault() {
        this.defaultPrevented = true
      },
    }
    for (const handler of this.listeners.get('click') ?? []) {
      handler(event)
    }
  }

  findAll(predicate: (node: StubElement) => boolean, acc: StubElement[] = []): StubElement[] {
    if (predicate(this)) acc.push(this)
    for (const child of this.children) {
      if (child instanceof StubElement) {
        child.findAll(predicate, acc)
      }
    }
    return acc
  }

  querySelectorAll(selector: string): StubElement[] {
    if (selector === '[data-reveal]') {
      return this.findAll((el) => 'reveal' in el.dataset)
    }
    return []
  }
}

function withTrustDom(run: (root: StubElement) => void): void {
  const prevDocument = globalThis.document
  const prevWindow = globalThis.window
  const stubDoc = {
    title: '',
    activeElement: null,
    createElement: (tag: string) => new StubElement(tag),
    createElementNS: (_ns: string, tag: string) => new StubElement(tag),
    createTextNode: (text: string) => ({ textContent: text }),
  }
  const stubWin = {
    addEventListener: () => {},
    removeEventListener: () => {},
    matchMedia: () => ({
      matches: false,
      addEventListener: () => {},
      removeEventListener: () => {},
    }),
    sessionStorage: {
      getItem: () => null,
      setItem: () => {},
    },
  }
  Object.defineProperty(globalThis, 'document', { value: stubDoc, configurable: true })
  Object.defineProperty(globalThis, 'window', { value: stubWin, configurable: true })
  try {
    const root = new StubElement('div')
    run(root)
  } finally {
    Object.defineProperty(globalThis, 'document', { value: prevDocument, configurable: true })
    Object.defineProperty(globalThis, 'window', { value: prevWindow, configurable: true })
  }
}

describe('public trust page routing (/privacy and /support)', () => {
  it('resolves /privacy, /privacy/, /support, and /support/ cleanly as public unprotected routes', () => {
    expect(routeForPath('/privacy')).toEqual({ page: 'privacy' })
    expect(routeForPath('/privacy/')).toEqual({ page: 'privacy' })
    expect(routeForPath('/support')).toEqual({ page: 'support' })
    expect(routeForPath('/support/')).toEqual({ page: 'support' })

    expect(resolveAppRoute('/privacy')).toEqual({ page: 'privacy' })
    expect(resolveAppRoute('/privacy/')).toEqual({ page: 'privacy' })
    expect(resolveAppRoute('/support')).toEqual({ page: 'support' })
    expect(resolveAppRoute('/support/')).toEqual({ page: 'support' })

    expect(isProtectedPathname('/privacy')).toBe(false)
    expect(isProtectedPathname('/support')).toBe(false)
  })

  it('links both /privacy and /support in the public footer Company & Status column', () => {
    const companyCol = PUBLIC_FOOTER_COLUMNS.find((col) => col.heading === 'Company & Status')
    expect(companyCol).toBeDefined()
    expect(companyCol!.links).toContainEqual({ label: 'Privacy Policy', href: '/privacy' })
    expect(companyCol!.links).toContainEqual({ label: 'Support', href: '/support' })
  })
})

describe('/privacy trust page rendering and disclosures', () => {
  it('discloses review data flow, secret masking, zero customer code in memory, held-out isolation, minimal GitHub permissions, and contact', () => {
    const allCopy = JSON.stringify({
      PRIVACY_DATA_CARDS,
      PRIVACY_MEMORY_CARDS,
      GITHUB_APP_MINIMAL_PERMISSIONS,
      PRIVACY_DELETION_ROWS,
    })

    expect(allCopy).toContain('12 files / 384 KiB')
    expect(allCopy).toContain('[REDACTED]')
    expect(allCopy).toContain('Fast hybrid retrieval')
    expect(allCopy).toContain('automatic fail-open')
    expect(allCopy).toContain('reviews never block')
    expect(allCopy).toContain('9,879')
    expect(allCopy).not.toContain('qwen3-embedding-8b')
    expect(allCopy).not.toContain('HashedNGramEmbedder')
    expect(allCopy).not.toContain('BM25')
    expect(allCopy).not.toContain('4096-dim')
    expect(allCopy).toContain('Zero customer code')
    expect(allCopy).toContain('Held-out dataset isolation')
    expect(allCopy).toContain('pull_requests: write')
    expect(allCopy).toContain('contents: read')
    expect(allCopy).toContain('checks: write')
    expect(allCopy).toContain(PRIVACY_CONTACT_EMAIL)
    expect(allCopy.toLowerCase()).not.toContain('vb-')
    expect(allCopy).not.toMatch(/qwen|0GM|0g-embed|IDF|RRF|HashedNGram|similarity floor|384-dim|source=0g/)

    withTrustDom((root) => {
      const navigated: string[] = []
      const dispose = mountPrivacyPage(root as unknown as HTMLElement, {
        onNavigate: (path) => navigated.push(path),
        probeHealth: false,
      })

      expect(document.title).toBe('Privacy & Data Handling — MergeVet')

      const main = root.findAll((el) => el.tagName === 'MAIN')[0]!
      expect(main).toBeDefined()
      expect(main.textContent).toContain('pull_requests: write')
      expect(main.textContent).toContain('contents: read')
      expect(main.textContent).toContain('checks: write')
      expect(main.textContent).toContain(PRIVACY_CONTACT_EMAIL)

      const anchors = main.findAll((el) => el.tagName === 'A')
      expect(anchors.length).toBeGreaterThanOrEqual(4)

      for (const anchor of anchors) {
        expect(anchor.href).toBeTruthy()
        if (anchor.href.startsWith('https://')) {
          expect(anchor.target).toBe('_blank')
          expect(anchor.rel).toBe('noopener noreferrer')
        } else if (anchor.href.startsWith('mailto:')) {
          expect(anchor.href).toBe(PRIVACY_CONTACT_MAILTO)
        } else {
          const pathOnly = anchor.href.split('#', 1)[0] ?? '/'
          const route = routeForPath(pathOnly)
          expect(route.page === 'landing' && route.notFound).toBe(false)
        }
      }

      const supportLink = anchors.find((a) => a.href === '/support')!
      expect(supportLink).toBeDefined()
      supportLink.click()
      expect(navigated).toEqual(['/support'])

      dispose()
    })
  })
})

describe('/support trust page rendering and links', () => {
  it('renders quick-start links, GitHub App & CLI troubleshooting, report-bug command, GitHub Issues, and contact with zero broken links', () => {
    expect(SUPPORT_QUICK_LINKS.map((l) => l.href)).toEqual(['/docs', '/eval', '/review', '/privacy'])
    expect(SUPPORT_TROUBLESHOOTING_CARDS.map((c) => c.id)).toEqual([
      'github-app-troubleshooting',
      'cli-troubleshooting',
    ])
    expect(REPORT_BUG_COMMAND).toContain('mergevet report-bug')
    expect(GITHUB_ISSUES_URL).toBe('https://github.com/veriforgeai/veriforge/issues')
    expect(SUPPORT_CONTACT_EMAIL).toBe('hello@mergevet.com')

    withTrustDom((root) => {
      const navigated: string[] = []
      const dispose = mountSupportPage(root as unknown as HTMLElement, {
        onNavigate: (path) => navigated.push(path),
        probeHealth: false,
      })

      expect(document.title).toBe('Support & Troubleshooting — MergeVet')

      const main = root.findAll((el) => el.tagName === 'MAIN')[0]!
      expect(main).toBeDefined()
      expect(main.textContent).toContain('mergevet report-bug')
      expect(main.textContent).toContain(GITHUB_ISSUES_URL)
      expect(main.textContent).toContain(SUPPORT_CONTACT_EMAIL)
      expect(main.textContent).toContain('9,879')
      expect(main.textContent).toContain('12 modified/related files (384 KiB')

      const anchors = main.findAll((el) => el.tagName === 'A')
      const hrefs = anchors.map((a) => a.href)
      expect(hrefs).toContain('/docs')
      expect(hrefs).toContain('/eval')
      expect(hrefs).toContain('/review')
      expect(hrefs).toContain('/privacy')
      expect(hrefs).toContain(GITHUB_ISSUES_URL)
      expect(hrefs).toContain(SUPPORT_CONTACT_MAILTO)

      for (const anchor of anchors) {
        expect(anchor.href).toBeTruthy()
        if (anchor.href.startsWith('https://')) {
          expect(anchor.target).toBe('_blank')
          expect(anchor.rel).toBe('noopener noreferrer')
        } else if (anchor.href.startsWith('mailto:')) {
          expect(anchor.href).toBe(SUPPORT_CONTACT_MAILTO)
        } else {
          const pathOnly = anchor.href.split('#', 1)[0] ?? '/'
          const route = routeForPath(pathOnly)
          expect(route.page === 'landing' && route.notFound).toBe(false)
        }
      }

      const docsLink = anchors.find((a) => a.href === '/docs')!
      const evalLink = anchors.find((a) => a.href === '/eval')!
      const reviewLink = anchors.find((a) => a.href === '/review')!
      docsLink.click()
      evalLink.click()
      reviewLink.click()
      expect(navigated).toEqual(['/docs', '/eval', '/review'])

      dispose()
    })
  })
})

describe('public legal page routing (/terms, /refund, /privacy)', () => {
  it('resolves /terms, /terms/, /refund, /refund/, and /privacy as public unprotected routes', () => {
    expect(routeForPath('/terms')).toEqual({ page: 'terms' })
    expect(routeForPath('/terms/')).toEqual({ page: 'terms' })
    expect(routeForPath('/refund')).toEqual({ page: 'refund' })
    expect(routeForPath('/refund/')).toEqual({ page: 'refund' })
    expect(routeForPath('/privacy')).toEqual({ page: 'privacy' })

    expect(resolveAppRoute('/terms')).toEqual({ page: 'terms' })
    expect(resolveAppRoute('/terms/')).toEqual({ page: 'terms' })
    expect(resolveAppRoute('/refund')).toEqual({ page: 'refund' })
    expect(resolveAppRoute('/refund/')).toEqual({ page: 'refund' })
    expect(resolveAppRoute('/privacy')).toEqual({ page: 'privacy' })

    expect(isProtectedPathname('/terms')).toBe(false)
    expect(isProtectedPathname('/refund')).toBe(false)
    expect(isProtectedPathname('/privacy')).toBe(false)
  })

  it('links /terms, /refund, and /privacy in the public footer Company & Status column', () => {
    const companyCol = PUBLIC_FOOTER_COLUMNS.find((col) => col.heading === 'Company & Status')
    expect(companyCol).toBeDefined()
    expect(companyCol!.links).toContainEqual({ label: 'Terms of Service', href: '/terms' })
    expect(companyCol!.links).toContainEqual({ label: 'Refund Policy', href: '/refund' })
    expect(companyCol!.links).toContainEqual({ label: 'Privacy Policy', href: '/privacy' })
  })
})

describe('Terms of Service content', () => {
  const allCopy = JSON.stringify({ TERMS_SECTIONS, TERMS_PLAN_FACTS })

  it('covers acceptance, advisory service, accounts, acceptable use, IP, availability, termination, liability, changes, and contact', () => {
    expect(allCopy).toContain('operated by Zyva')
    expect(allCopy).toContain('selected repositories only')
    expect(allCopy).toContain('Findings are advisory')
    expect(allCopy).toContain('sandbox-verified proof')
    expect(allCopy).toContain('No guarantee of completeness')
    expect(allCopy).toContain('evade quotas, rate limits, or trial limits')
    expect(allCopy).toContain('Customer code and content remain the customer’s property')
    expect(allCopy).toContain('does not enter the pattern banks')
    expect(allCopy).toContain('No uptime SLA')
    expect(allCopy).toContain('SSO/SAML')
    expect(allCopy).toContain('in the 12 months before the event that gave rise to the claim')
    expect(allCopy).toContain('new effective date')
    expect(allCopy).toContain(TERMS_CONTACT_EMAIL)
    expect(TERMS_CONTACT_EMAIL).toBe('hello@mergevet.com')
  })

  it('states plan prices, quotas, Pro trial length and limits, trial eligibility, taxes, Dodo Payments, and cancellation accurately', () => {
    expect(allCopy).toContain('$0 — 50 reviews per month')
    expect(allCopy).toContain('$15 per month — 200 reviews per month')
    expect(allCopy).toContain('$30 per seat per month — 2-seat minimum — 500 reviews per seat per month, pooled across the team')
    expect(allCopy).toContain('14 days, no card required')
    expect(allCopy).toContain('50 reviews per week')
    expect(allCopy).toContain('5 reviews per hour')
    expect(allCopy).toContain('One trial per GitHub account, per organization, and per repository')
    expect(allCopy).toContain('repository that already had a trial does not get another')
    expect(allCopy).toContain('Prices exclude tax')
    expect(allCopy).toContain('calculated and added at checkout')
    expect(allCopy).toContain('final total is shown before payment')
    expect(allCopy).toContain('Dodo Payments')
    expect(allCopy).toContain('Card details never touch MergeVet servers')
    expect(allCopy).toContain('Access continues until the end of the paid period')
    expect(allCopy).toContain('no further charges after cancellation')
    expect(allCopy).toContain('Pro-rata refunds')
    expect(allCopy).toContain('Duplicate or erroneous charges')
    expect(allCopy).toContain('rate-limited per IP')
  })

  it('never mentions bounty', () => {
    expect(allCopy.toLowerCase()).not.toContain('bounty')
  })
})

describe('Refund Policy content', () => {
  const allCopy = JSON.stringify({
    REFUND_SECTIONS,
    REFUND_ELIGIBILITY_ROWS,
    REFUND_PRO_RATA_EXAMPLE,
  })

  it('spells out the pro-rata formula with a worked example', () => {
    expect(allCopy).toContain('price paid for the current period × (days remaining in the current paid period ÷ total days in the current paid period)')
    expect(REFUND_PRO_RATA_EXAMPLE).toEqual({
      planPriceUsd: 30,
      periodDays: 30,
      remainingDays: 20,
      refundUsd: 20,
    })
    expect(allCopy).toContain('A 30 USD monthly plan')
    expect(allCopy).toContain('30 × 20 ÷ 30 = 20.00 USD')
    const calculated =
      (REFUND_PRO_RATA_EXAMPLE.planPriceUsd * REFUND_PRO_RATA_EXAMPLE.remainingDays) /
      REFUND_PRO_RATA_EXAMPLE.periodDays
    expect(calculated).toBe(REFUND_PRO_RATA_EXAMPLE.refundUsd)
    expect(allCopy).toContain('within the current paid period')
    expect(allCopy).toContain('not provided for time that has already elapsed')
  })

  it('covers materially unavailable service, billing errors, duplicate charges, and how to request by email', () => {
    expect(allCopy).toContain('materially unavailable')
    expect(allCopy).toContain('billing error')
    expect(allCopy).toContain('Duplicate charges and charges that should not have occurred are refunded in full')
    expect(allCopy).toContain('account email and charge date')
    expect(allCopy).toContain(REFUND_CONTACT_EMAIL)
    expect(allCopy).toContain('original payment method')
    expect(allCopy).toContain('Dodo Payments')
    expect(allCopy).toContain('5–10 business days')
    expect(allCopy).toContain('14-day Pro trial')
    expect(allCopy).toContain('no card')
    expect(allCopy).toContain('non-waivable')
  })

  it('never mentions bounty', () => {
    expect(allCopy.toLowerCase()).not.toContain('bounty')
  })
})

describe('Privacy page plain-English disclosures', () => {
  const allCopy = JSON.stringify({
    PRIVACY_DATA_CARDS,
    PRIVACY_MEMORY_CARDS,
    PRIVACY_DELETION_ROWS,
  })

  it('states code never enters pattern banks, selected repositories only, masking before external processing, Dodo Payments, and account/session data', () => {
    expect(allCopy).toContain('Customer code does not enter the pattern banks')
    expect(allCopy).toContain('accesses only the repositories you explicitly select')
    expect(allCopy).toContain('Secret masking before external processing')
    expect(allCopy).toContain('Dodo Payments')
    expect(allCopy).toContain('does not see or store card numbers')
    expect(allCopy).toContain('GitHub profile and email')
    expect(allCopy).toContain('session cookie')
    expect(allCopy).toContain('operated by Zyva')
    expect(allCopy).not.toContain('E2B')
  })
})

describe('legal page rendering and navigation', () => {
  function cardCopy(root: StubElement): string {
    return root
      .findAll(
        (node) =>
          'termsCard' in node.dataset ||
          'legalSection' in node.dataset ||
          'legalCard' in node.dataset,
      )
      .map((node) => node.textContent)
      .join('\n')
  }

  it('mounts the terms page with mapped routes, section cards, and internal navigation', () => {
    const navigated: string[] = []
    withTrustDom((root) => {
      const dispose = mountTermsPage(root as unknown as HTMLElement, {
        onNavigate: (path) => navigated.push(path),
      })
      expect(globalThis.document.title).toBe('Terms of Service — MergeVet')
      const copy = cardCopy(root)
      expect(copy).toContain('14 days')
      expect(copy).toContain('$30 per seat per month')
      const sections = root.findAll((node) => 'legalSection' in node.dataset)
      expect(sections.map((s) => s.dataset.legalSection)).toEqual([
        'agreement-accounts',
        'plans-billing',
        'content-liability',
      ])
      const refundLink = root.findAll((node) => node.tagName === 'A' && node.href === '/refund' && node.listeners.has('click'))[0]
      expect(refundLink).toBeDefined()
      refundLink.click()
      expect(navigated).toContain('/refund')
      dispose()
    })
  })

  it('mounts the refund page with sections, worked example, and internal terms link', () => {
    const navigated: string[] = []
    withTrustDom((root) => {
      const dispose = mountRefundPage(root as unknown as HTMLElement, {
        onNavigate: (path) => navigated.push(path),
      })
      expect(globalThis.document.title).toBe('Refund Policy — MergeVet')
      const copy = cardCopy(root)
      expect(copy).toContain('30 × 20 ÷ 30 = 20.00 USD')
      expect(copy).toContain('hello@mergevet.com')
      const sections = root.findAll((node) => 'legalSection' in node.dataset)
      expect(sections.map((s) => s.dataset.legalSection)).toEqual(['when-refund', 'how-to-request'])
      const termsLink = root.findAll((node) => node.tagName === 'A' && node.href === '/terms' && node.listeners.has('click'))[0]
      expect(termsLink).toBeDefined()
      termsLink.click()
      expect(navigated).toContain('/terms')
      dispose()
    })
  })

  it('includes terms and refund links on the privacy page and operator Zyva', () => {
    withTrustDom((root) => {
      const dispose = mountPrivacyPage(root as unknown as HTMLElement)
      const hrefs = root.findAll((node) => node.tagName === 'A').map((node) => node.href)
      expect(hrefs).toContain('/terms')
      expect(hrefs).toContain('/refund')
      const copy = root
        .findAll((node) => 'privacyCard' in node.dataset)
        .map((node) => node.textContent)
        .join('\n')
      expect(copy).toContain('Dodo Payments')
      dispose()
    })
  })
})
