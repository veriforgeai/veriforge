import type { FetchLike } from './health'
import { observeReveals } from './motion'
import { createPublicFooter, createPublicHeader } from './public-chrome'

export type MountChangelogOptions = Readonly<{
  onNavigate?: (path: string) => void
  fetchImpl?: FetchLike
  probeHealth?: boolean
}>

export type ChangelogMilestone = Readonly<{
  id: string
  title: string
  summary: string
  linkLabel: string
  href: string
}>

// Milestones are derived from the public documentation and evaluation pages
// already in this repository. No release dates or version numbers are shown.
export const CHANGELOG_MILESTONES: readonly ChangelogMilestone[] = [
  {
    id: 'pr-review',
    title: 'Citation-verified pull request review',
    summary:
      'Open a public GitHub pull request or paste a unified diff and see findings checked against the real source lines. No account is needed to open a review.',
    linkLabel: 'How review works',
    href: '/docs#how-review-works',
  },
  {
    id: 'github-app',
    title: 'GitHub App automated PR reviews',
    summary:
      'Install the GitHub App for webhook-driven reviews that fetch bounded head-SHA context (up to 12 files / 384 KiB, secret-masked) and fail open to diff-only when GitHub API limits are hit.',
    linkLabel: 'GitHub App documentation',
    href: '/docs#github-app',
  },
  {
    id: 'bug-patterns-bank',
    title: 'Production Bug Patterns Bank and hybrid retrieval',
    summary:
      'Curated bug patterns power retrieval with fast hybrid lookup and an automatic fail-open path to local deterministic retrieval on timeout.',
    linkLabel: 'Configuration and retrieval',
    href: '/docs#configuration',
  },
  {
    id: 'outcome-bank',
    title: 'Outcome Bank for metadata-only feedback',
    summary:
      'Records whether findings were fixed, dismissed, or accepted without storing customer code, and publishes aggregate counts through the read-only public API.',
    linkLabel: 'API reference',
    href: '/docs#api-reference',
  },
  {
    id: 'audit-and-poc',
    title: 'Codebase Audit and PoC Proof reports',
    summary:
      'Authenticated workspaces can run codebase audits and review sandbox-verified proof-of-concept reports alongside pull request reviews.',
    linkLabel: 'Workspace security',
    href: '/docs#workspace-security',
  },
  {
    id: 'cli-sdk-mcp',
    title: 'CLI, TypeScript SDK, and MCP server',
    summary:
      'Run reviews locally or in CI with the CLI, script them through the TypeScript SDK, or connect review tooling through the MCP server.',
    linkLabel: 'CLI, SDK and MCP guide',
    href: '/docs#cli-sdk-mcp',
  },
  {
    id: 'evaluation',
    title: 'Public evaluation benchmarks',
    summary:
      'First-catch recall, held-out replay, variance, and retrieval evaluations are published with methodology and dated snapshots.',
    linkLabel: 'Evaluation results',
    href: '/eval',
  },
  {
    id: 'self-hosting',
    title: 'Self-hosting and configuration',
    summary:
      'Environment variables, Docker Compose deployment, limits, and fail-closed authentication options are documented for self-hosted installs.',
    linkLabel: 'Configuration reference',
    href: '/docs#configuration',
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

function attachInternalLink(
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

export function mountChangelogPage(
  root: HTMLElement,
  options: MountChangelogOptions = {},
): () => void {
  document.title = 'Changelog — MergeVet'

  const controller = new AbortController()
  const { signal } = controller

  const wrapper = el('div', undefined, 'vf-landing-root vf-eval-root')
  const header = createPublicHeader({
    activePath: '/changelog',
    signal,
    onNavigate: options.onNavigate,
  })

  const main = el('main', undefined, 'vf-landing-main vf-eval-main')
  const hero = el('section', undefined, 'vf-pricing-hero')
  const heroContainer = el('div', undefined, 'vf-landing-container')
  const heroInner = el('div', undefined, 'vf-pricing-hero-inner')
  heroInner.append(
    el('p', 'CHANGELOG', 'vf-landing-eyebrow'),
    el('h1', 'Recent milestones, linked to their source pages.'),
    el(
      'p',
      'Entries summarize shipped capabilities documented in this repository. Release dates and version numbers are not published here; follow each link for the full documentation or benchmark detail.',
      'vf-pricing-hero-lead',
    ),
  )
  heroContainer.append(heroInner)
  hero.append(heroContainer)

  const section = el('section', undefined, 'vf-landing-section')
  const container = el('div', undefined, 'vf-landing-container')
  const grid = el('div', undefined, 'vf-eval-card-grid')

  for (const milestone of CHANGELOG_MILESTONES) {
    const card = el('article', undefined, 'vf-eval-card')
    card.dataset.reveal = ''
    card.dataset.changelogEntry = milestone.id
    card.append(
      el('span', 'MILESTONE', 'vf-eval-stat-kicker'),
      el('h2', milestone.title),
      el('p', milestone.summary),
    )
    const link = el('a', `${milestone.linkLabel} →`, 'vf-landing-inline-link') as HTMLAnchorElement
    attachInternalLink(link, milestone.href, options.onNavigate, signal)
    card.append(link)
    grid.append(card)
  }
  container.append(grid)
  section.append(container)

  const footer = createPublicFooter({
    signal,
    onNavigate: options.onNavigate,
    fetchImpl: options.fetchImpl,
    probeHealth: options.probeHealth,
  })
  wrapper.append(header, main, footer)
  main.append(hero, section)
  root.replaceChildren(wrapper)
  observeReveals(wrapper, signal)

  return () => {
    controller.abort()
  }
}
