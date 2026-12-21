import { observeReveals } from './motion'
import { createPublicFooter, createPublicHeader } from './public-chrome'

export type LegalBullet = Readonly<{
  lead: string
  body: string
}>

export type LegalCard = Readonly<{
  id: string
  kicker: string
  title: string
  summary: string
  bullets: readonly LegalBullet[]
}>

export type LegalKvRow = Readonly<{
  key: string
  value: string
}>

export type LegalBlock =
  | Readonly<{ kind: 'cards'; cards: readonly LegalCard[] }>
  | Readonly<{ kind: 'kv'; rows: readonly LegalKvRow[] }>

export type LegalSection = Readonly<{
  id: string
  eyebrow: string
  title: string
  intro: string
  blocks: readonly LegalBlock[]
}>

export type LegalPageLink = Readonly<{
  label: string
  href: string
}>

export type MountLegalOptions = Readonly<{
  onNavigate?: (path: string) => void
  fetchImpl?: typeof fetch
  probeHealth?: boolean
}>

export type LegalDocumentConfig = Readonly<{
  documentTitle: string
  activePath: string
  eyebrow: string
  heading: string
  lead: string
  bannerLabel: string
  bannerText: string
  metaPills: readonly (readonly [string, string])[]
  sections: readonly LegalSection[]
  crossLinks: readonly LegalPageLink[]
  ctaEyebrow: string
  ctaHeading: string
  ctaBody: string
  ctaLinks: readonly LegalPageLink[]
  options?: MountLegalOptions
}>

export function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  text?: string,
  className?: string,
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag)
  if (text !== undefined) node.textContent = text
  if (className) node.className = className
  return node
}

export function attachInternalLink(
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

function renderLegalCard(cardData: LegalCard, staggerIndex: number): HTMLElement {
  const card = el('article', undefined, 'vf-eval-card')
  card.dataset.reveal = ''
  card.dataset.legalCard = cardData.id
  if (staggerIndex > 0) {
    card.style.setProperty('--stagger-index', String(staggerIndex))
  }
  card.append(
    el('span', cardData.kicker, 'vf-eval-stat-kicker'),
    el('h3', cardData.title),
    el('p', cardData.summary),
  )
  const list = el('ul', undefined, 'vf-eval-bullet-list')
  for (const item of cardData.bullets) {
    const li = el('li')
    li.append(el('strong', item.lead), document.createTextNode(item.body))
    list.append(li)
  }
  card.append(list)
  return card
}

function renderKvCard(rows: readonly LegalKvRow[]): HTMLElement {
  const card = el('article', undefined, 'vf-eval-card')
  card.dataset.reveal = ''
  const list = el('ul', undefined, 'vf-eval-kv-list')
  for (const row of rows) {
    const li = el('li')
    li.append(el('span', row.key), el('strong', row.value))
    list.append(li)
  }
  card.append(list)
  return card
}

export function mountLegalDocument(root: HTMLElement, config: LegalDocumentConfig): () => void {
  document.title = config.documentTitle

  const controller = new AbortController()
  const { signal } = controller
  const options = config.options ?? {}

  const wrapper = el('div', undefined, 'vf-landing-root vf-eval-root')
  const header = createPublicHeader({
    activePath: config.activePath,
    signal,
    onNavigate: options.onNavigate,
  })

  const main = el('main', undefined, 'vf-landing-main vf-eval-main')

  const hero = el('section', undefined, 'vf-pricing-hero')
  const heroContainer = el('div', undefined, 'vf-landing-container')
  const heroInner = el('div', undefined, 'vf-pricing-hero-inner')
  heroInner.append(
    el('p', config.eyebrow, 'vf-landing-eyebrow'),
    el('h1', config.heading),
    el('p', config.lead, 'vf-landing-lead'),
  )

  const banner = el('div', undefined, 'vf-pricing-status-banner')
  banner.setAttribute('role', 'note')
  banner.append(
    el('span', config.bannerLabel, 'vf-pricing-status-badge'),
    el('p', config.bannerText),
  )

  const metaStrip = el('div', undefined, 'vf-eval-meta-strip')
  for (const [label, value] of config.metaPills) {
    const pill = el('span', undefined, 'vf-eval-meta-pill')
    pill.append(document.createTextNode(`${label}: `), el('strong', value))
    metaStrip.append(pill)
  }

  heroInner.append(banner, metaStrip)
  heroContainer.append(heroInner)
  hero.append(heroContainer)
  main.append(hero)

  config.sections.forEach((sectionData) => {
    const section = el('section', undefined, 'vf-pricing-section vf-pricing-section-border')
    section.dataset.legalSection = sectionData.id
    const container = el('div', undefined, 'vf-landing-container')
    const head = el('div', undefined, 'vf-landing-section-head')
    head.dataset.reveal = ''
    head.append(
      el('p', sectionData.eyebrow, 'vf-landing-eyebrow'),
      el('h2', sectionData.title),
      el('p', sectionData.intro),
    )

    const body = el('div', undefined, 'vf-eval-card-grid')
    let stagger = 0
    for (const block of sectionData.blocks) {
      if (block.kind === 'kv') {
        body.append(renderKvCard(block.rows))
        stagger += 1
        continue
      }
      for (const cardData of block.cards) {
        body.append(renderLegalCard(cardData, stagger))
        stagger += 1
      }
    }

    container.append(head, body)
    section.append(container)
    main.append(section)
  })

  const crossSection = el('section', undefined, 'vf-pricing-section vf-pricing-section-border')
  const crossContainer = el('div', undefined, 'vf-landing-container')
  const crossNote = el('div', undefined, 'vf-eval-note vf-eval-note-strict')
  const crossP = el('p')
  crossP.append(el('strong', 'Related policies: '))
  config.crossLinks.forEach((link, idx) => {
    if (idx > 0) crossP.append(document.createTextNode(' · '))
    const anchor = el('a', link.label, 'vf-landing-inline-link')
    if (link.href.startsWith('https://')) {
      anchor.href = link.href
      anchor.target = '_blank'
      anchor.rel = 'noopener noreferrer'
    } else if (link.href.startsWith('mailto:')) {
      anchor.href = link.href
    } else {
      attachInternalLink(anchor, link.href, options.onNavigate, signal)
    }
    crossP.append(anchor)
  })
  crossP.append(document.createTextNode('.'))
  crossNote.append(crossP)
  crossContainer.append(crossNote)
  crossSection.append(crossContainer)
  main.append(crossSection)

  const ctaSection = el('section', undefined, 'vf-pricing-section vf-pricing-section-border')
  const ctaContainer = el('div', undefined, 'vf-landing-container')
  const ctaBand = el('div', undefined, 'vf-pricing-cta-band')
  ctaBand.dataset.reveal = ''
  const ctaCopy = el('div', undefined, 'vf-pricing-cta-copy')
  ctaCopy.append(
    el('p', config.ctaEyebrow, 'vf-landing-eyebrow'),
    el('h2', config.ctaHeading),
    el('p', config.ctaBody),
  )
  const ctaActions = el('div', undefined, 'vf-pricing-cta-actions')
  config.ctaLinks.forEach((link, idx) => {
    const btn = el(
      'a',
      link.label,
      `vf-landing-btn ${idx === 0 ? 'vf-landing-btn-primary' : 'vf-landing-btn-secondary'}`,
    )
    if (link.href.startsWith('https://')) {
      btn.href = link.href
      btn.target = '_blank'
      btn.rel = 'noopener noreferrer'
    } else if (link.href.startsWith('mailto:')) {
      btn.href = link.href
    } else {
      attachInternalLink(btn, link.href, options.onNavigate, signal)
    }
    ctaActions.append(btn)
  })
  ctaBand.append(ctaCopy, ctaActions)
  ctaContainer.append(ctaBand)
  ctaSection.append(ctaContainer)
  main.append(ctaSection)

  const footer = createPublicFooter({
    signal,
    onNavigate: options.onNavigate,
    fetchImpl: options.fetchImpl,
    probeHealth: options.probeHealth,
  })

  wrapper.append(header, main, footer)
  root.replaceChildren(wrapper)
  observeReveals(wrapper, signal)

  return () => {
    controller.abort()
  }
}
