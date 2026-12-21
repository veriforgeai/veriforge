import { observeReveals } from './motion'
import { createPublicFooter, createPublicHeader } from './public-chrome'
import { GITHUB_APP_INSTALL_URL, GITHUB_REPO_URL, SIERA_LABS_URL } from './site-config'

export const PRIVACY_CONTACT_EMAIL = 'hello@mergevet.com'
export const PRIVACY_CONTACT_MAILTO = `mailto:${PRIVACY_CONTACT_EMAIL}`

export type PrivacyBullet = Readonly<{
  lead: string
  body: string
}>

export type PrivacyCard = Readonly<{
  id: string
  kicker: string
  title: string
  summary: string
  bullets: readonly PrivacyBullet[]
}>

export type PrivacyKvRow = Readonly<{
  key: string
  value: string
}>

export const PRIVACY_DATA_CARDS: readonly PrivacyCard[] = [
  {
    id: 'review-processing',
    kicker: 'DATA PROCESSED DURING REVIEWS',
    title: 'What MergeVet reads during PR & CLI reviews',
    summary:
      'MergeVet inspects only the code artifacts required to produce citation-verified findings and explicit coverage reports.',
    bullets: [
      {
        lead: 'Submitted diffs & bounded repo context: ',
        body: 'CLI and API reviews process the unified diff and any optional repository context you submit (up to 50 files / 2,000,000 characters). GitHub App webhook reviews fetch bounded full modified source files and related sibling or relative-import context at the PR head SHA (up to 12 files / 384 KiB, symlink/submodule rejected, fail-open to diff-only).',
      },
      {
        lead: 'Review metadata & citation verification: ',
        body: 'Platform orchestration tracks job IDs, chunk coverage metrics, verified line citations, and dropped-citation counts so incomplete or skipped runs are disclosed openly.',
      },
      {
        lead: 'Selected repositories only: ',
        body: 'The GitHub App accesses only the repositories you explicitly select when installing it. Repositories you did not select are never read, and uninstalling the app revokes access immediately.',
      },
      {
        lead: 'Private repository safeguards: ',
        body: 'GitHub App reviews on private repositories omit public review links and skip public missed-findings comparator collection.',
      },
      {
        lead: 'Local browser audits & ephemeral sandboxes: ',
        body: 'The 9 browser runtime security checks execute locally in your browser; public vulnerability database queries send only package names and versions (never source code). Sandbox-verified triage (codebase audit PoC proof) runs in isolated, ephemeral cloud sandboxes with no internet access, a strict timeout, and immediate teardown after each run.',
      },
    ],
  },
  {
    id: 'secret-masking',
    kicker: 'PRE-DISPATCH PROTECTION',
    title: 'Secret masking before external processing',
    summary:
      'Credentials and secret patterns are masked before any payload leaves MergeVet for external processing or retrieval.',
    bullets: [
      {
        lead: 'Pattern-based redaction ([REDACTED]): ',
        body: 'Before dispatching diffs or fetched context to external inference, MergeVet masks recognized API tokens, secret-shaped plain string literals, Bearer headers, PEM private keys, and secret-named assignments while preserving citation verification with [REDACTED] wildcards.',
      },
      {
        lead: 'Minimized retrieval queries: ',
        body: 'Before querying external retrieval for Bug Patterns Bank recall, MergeVet sends only changed diff hunks and declaration signatures, strips credentials, and caps total query length.',
      },
      {
        lead: 'Fast hybrid retrieval with automatic fail-open: ',
        body: 'Hybrid retrieval runs in-process with zero external network calls, and any external retrieval timeout, error, or budget limit falls back immediately to local deterministic retrieval — reviews never block.',
      },
      {
        lead: 'Honest redaction boundary: ',
        body: 'Shape-based masking catches known token formats and high-entropy or secret-bearing literals, and preserves placeholder and environment-lookup traps, but it cannot recognise a low-entropy passphrase with spaces under an innocuous name, a short PIN-like literal, a hex string indistinguishable from a digest, or a secret split across concatenated fragments. Treat review inputs as external transit and keep real production secrets out of pull requests.',
      },
    ],
  },
  {
    id: 'account-billing-data',
    kicker: 'ACCOUNT, SESSION & PAYMENT DATA',
    title: 'What we collect to run your account and billing',
    summary:
      'MergeVet is operated by Zyva. We collect the account details needed to sign you in, the review metadata that links findings to your workspace, and a session cookie that keeps you signed in. Card numbers are handled only by our payment provider.',
    bullets: [
      {
        lead: 'Account data: ',
        body: 'When you sign in with GitHub we receive your GitHub profile and email to create and secure your isolated workspace.',
      },
      {
        lead: 'Review metadata: ',
        body: 'Reviews store workspace-linked metadata such as repository, pull request, commit, timestamps, findings, and coverage records so you can see and delete your history.',
      },
      {
        lead: 'Cookies & session: ',
        body: 'A session cookie keeps you signed in and protects your workspace. We do not use advertising trackers.',
      },
      {
        lead: 'Payment data: ',
        body: 'Payments are handled by Dodo Payments as merchant and payment provider. MergeVet does not see or store card numbers; we receive only billing status, plan, and limited transaction details such as the last four digits.',
      },
    ],
  },
] as const

export const PRIVACY_MEMORY_CARDS: readonly PrivacyCard[] = [
  {
    id: 'zero-customer-memory',
    kicker: 'MEMORY & ISOLATION',
    title: 'Zero customer code in cross-session memory',
    summary:
      'Your proprietary source code is never written into shared Bug Bank indexes or cross-session memory stores.',
    bullets: [
      {
        lead: 'Code never enters the pattern banks: ',
        body: 'Customer code does not enter the pattern banks. Submitted code, diffs, file paths, and literals are never written into the Bug Patterns Bank, its indexes, or cross-session memory.',
      },
      {
        lead: 'Curated-only Bug Patterns Bank retrieval: ',
        body: 'Retrieval indexes contain strictly MergeVet’s offline-curated Bug Patterns Bank pattern definitions (9,879 curated patterns) — never customer repositories, diffs, file paths, or literals.',
      },
      {
        lead: 'Cross-session memory OFF by default: ',
        body: 'Optional cross-session memory is disabled by default; even when evaluated, it never stores customer code and restricts queries to language names and allowlisted structural tags.',
      },
      {
        lead: 'Offline provenance stripped before prompts: ',
        body: 'Original PR numbers, repository names, and reviewer identities are stripped from curated Bug Patterns Bank entries before injecting a bounded set of compressed hints into any review prompt.',
      },
    ],
  },
  {
    id: 'held-out-isolation',
    kicker: 'BENCHMARK INTEGRITY',
    title: 'Strict held-out isolation & tenant boundaries',
    summary:
      'Evaluation suites and user workspaces are isolated by deterministic guards at load, index, and request time.',
    bullets: [
      {
        lead: 'Held-out dataset isolation: ',
        body: 'Measurement and held-out benchmark entries are rejected at index build time, index load time, and retrieval construction — they are never injected into production prompts and their contents are never published.',
      },
      {
        lead: 'Per-user isolated dashboards: ',
        body: 'GitHub sign-in saves organization and repository names, default branches and privacy flags with the server-side session, not the OAuth token or source code. This snapshot remains readable until that session is revoked or expires (up to seven days), even if GitHub access changes or another session signs in. Connected repositories are saved separately in your workspace.',
      },
      {
        lead: 'Minimal retention by default: ',
        body: 'Open-review lifecycle state defaults to in-memory storage (30-minute retention, 10,000-entry cap) unless an operator explicitly configures persistent state storage.',
      },
    ],
  },
] as const

export const GITHUB_APP_MINIMAL_PERMISSIONS: readonly PrivacyKvRow[] = [
  {
    key: 'pull_requests: write',
    value: 'Post and update one idempotent marker-tracked review comment (<!-- veriforge-review:... -->) with inline verified findings.',
  },
  {
    key: 'contents: read',
    value: 'Read PR diffs plus bounded full modified source files and related sibling/relative-import context at the PR head SHA (up to 12 files / 384 KiB, secret-masked, fail-open to diff-only).',
  },
  {
    key: 'checks: write',
    value: 'Publish review check status and coverage summaries on pull requests.',
  },
  {
    key: 'Webhook verification',
    value: 'GitHub HMAC-SHA256 signature verified on every delivery; 1 MiB payload cap; draft and bot PRs skipped.',
  },
] as const

export const PRIVACY_DELETION_ROWS: readonly PrivacyKvRow[] = [
  {
    key: 'Self-service account deletion',
    value: 'Signed-in users can permanently delete their account and isolated workspace data directly from /settings.',
  },
  {
    key: 'GitHub App revocation',
    value: 'Uninstall the MergeVet GitHub App at any time in GitHub installation settings to immediately revoke repository access.',
  },
  {
    key: 'Data deletion & privacy requests',
    value: `Email ${PRIVACY_CONTACT_EMAIL} with your GitHub username, repository, or job ID for direct data deletion or security inquiries.`,
  },
] as const

export type MountPrivacyOptions = Readonly<{
  onNavigate?: (path: string) => void
  fetchImpl?: typeof fetch
  probeHealth?: boolean
}>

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

function renderPrivacyCard(cardData: PrivacyCard, staggerIndex: number): HTMLElement {
  const card = el('article', undefined, 'vf-eval-card')
  card.dataset.reveal = ''
  card.dataset.privacyCard = cardData.id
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

export function mountPrivacyPage(
  root: HTMLElement,
  options: MountPrivacyOptions = {},
): () => void {
  document.title = 'Privacy & Data Handling — MergeVet'

  const controller = new AbortController()
  const { signal } = controller

  const wrapper = el('div', undefined, 'vf-landing-root vf-eval-root')
  const header = createPublicHeader({
    activePath: '/privacy',
    signal,
    onNavigate: options.onNavigate,
  })

  const main = el('main', undefined, 'vf-landing-main vf-eval-main')

  // 1. Hero
  const hero = el('section', undefined, 'vf-pricing-hero')
  const heroContainer = el('div', undefined, 'vf-landing-container')
  const heroInner = el('div', undefined, 'vf-pricing-hero-inner')
  heroInner.append(
    el('p', 'PRIVACY & DATA HANDLING', 'vf-landing-eyebrow'),
    el('h1', 'Minimal access, secret masking, zero customer code in memory.'),
    el(
      'p',
      'How MergeVet handles pull request diffs, bounded repository context, external model and retrieval calls, GitHub App permissions, and deletion requests.',
      'vf-landing-lead',
    ),
  )

  const banner = el('div', undefined, 'vf-pricing-status-banner')
  banner.setAttribute('role', 'note')
  banner.append(
    el('span', 'TRUST SUMMARY', 'vf-pricing-status-badge'),
    el(
      'p',
      'Customer code is never written into MergeVet’s cross-session Bug Bank or held-out evaluation datasets. External model and retrieval queries are secret-masked and minimized before dispatch.',
    ),
  )

  const metaStrip = el('div', undefined, 'vf-eval-meta-strip')
  const metaPills: readonly (readonly [string, string])[] = [
    ['GitHub App permissions', 'pull_requests: write · contents: read · checks: write'],
    ['Cross-session customer code', 'None (0 written)'],
    ['Privacy contact', PRIVACY_CONTACT_EMAIL],
  ]
  for (const [label, value] of metaPills) {
    const pill = el('span', undefined, 'vf-eval-meta-pill')
    pill.append(document.createTextNode(`${label}: `), el('strong', value))
    metaStrip.append(pill)
  }

  heroInner.append(banner, metaStrip)
  heroContainer.append(heroInner)
  hero.append(heroContainer)

  // 2. Section 01: Review Processing & Secret Masking
  const processingSection = el('section', undefined, 'vf-pricing-section vf-pricing-section-border')
  const processingContainer = el('div', undefined, 'vf-landing-container')
  const processingHead = el('div', undefined, 'vf-landing-section-head')
  processingHead.dataset.reveal = ''
  processingHead.append(
    el('p', '01 / REVIEW PIPELINE DATA FLOW', 'vf-landing-eyebrow'),
    el('h2', 'What we process and how we mask secrets before external calls'),
    el(
      'p',
      'Every pull request and CLI submission passes through deterministic bounds and pattern-based secret redaction before reaching external inference or retrieval endpoints.',
    ),
  )

  const processingGrid = el('div', undefined, 'vf-eval-card-grid')
  PRIVACY_DATA_CARDS.forEach((cardData, idx) => {
    processingGrid.append(renderPrivacyCard(cardData, idx))
  })
  processingContainer.append(processingHead, processingGrid)
  processingSection.append(processingContainer)

  // 3. Section 02: Zero Customer Code in Memory & Held-Out Isolation
  const memorySection = el('section', undefined, 'vf-pricing-section vf-pricing-section-border')
  const memoryContainer = el('div', undefined, 'vf-landing-container')
  const memoryHead = el('div', undefined, 'vf-landing-section-head')
  memoryHead.dataset.reveal = ''
  memoryHead.append(
    el('p', '02 / MEMORY & HELD-OUT ISOLATION', 'vf-landing-eyebrow'),
    el('h2', 'Zero customer code written to shared memory'),
    el(
      'p',
      'MergeVet strictly separates customer submissions, the curated production Bug Bank, and held-out evaluation benchmarks.',
    ),
  )

  const memoryGrid = el('div', undefined, 'vf-eval-card-grid')
  PRIVACY_MEMORY_CARDS.forEach((cardData, idx) => {
    memoryGrid.append(renderPrivacyCard(cardData, idx))
  })
  memoryContainer.append(memoryHead, memoryGrid)
  memorySection.append(memoryContainer)

  // 4. Section 03: GitHub App Minimal Permissions & Data Deletion
  const permissionsSection = el('section', undefined, 'vf-pricing-section vf-pricing-section-border')
  const permissionsContainer = el('div', undefined, 'vf-landing-container')
  const permissionsHead = el('div', undefined, 'vf-landing-section-head')
  permissionsHead.dataset.reveal = ''
  permissionsHead.append(
    el('p', '03 / GITHUB APP PERMISSIONS & DELETION', 'vf-landing-eyebrow'),
    el('h2', 'Minimal repository permissions and direct data deletion'),
    el(
      'p',
      'The MergeVet GitHub App requests only the minimal permissions required to read pull requests and publish citation-verified review feedback.',
    ),
  )

  const permissionsGrid = el('div', undefined, 'vf-eval-card-grid')

  const permsCard = el('article', undefined, 'vf-eval-card')
  permsCard.dataset.reveal = ''
  permsCard.dataset.privacyCard = 'github-permissions'
  permsCard.append(
    el('span', 'GITHUB APP PERMISSIONS', 'vf-eval-stat-kicker'),
    el('h3', 'Minimal least-privilege scopes'),
    el(
      'p',
      'The review GitHub App reads repository contents. Separately, GitHub sign-in requests the OAuth repo scope for private repository discovery. GitHub bundles read and write permissions in this scope. Discovery only reads metadata.',
    ),
  )
  const permsKv = el('ul', undefined, 'vf-eval-kv-list')
  for (const row of GITHUB_APP_MINIMAL_PERMISSIONS) {
    const li = el('li')
    li.append(el('span', row.key), el('strong', row.value))
    permsKv.append(li)
  }
  permsCard.append(permsKv)

  const deletionCard = el('article', undefined, 'vf-eval-card')
  deletionCard.dataset.reveal = ''
  deletionCard.dataset.privacyCard = 'deletion-contact'
  deletionCard.style.setProperty('--stagger-index', '1')
  deletionCard.append(
    el('span', 'RETENTION & DELETION', 'vf-eval-stat-kicker'),
    el('h3', 'Control your workspace data'),
    el(
      'p',
      'Delete your account in-product, revoke the GitHub App at any time, or contact MergeVet support (operated by Zyva) at hello@mergevet.com for privacy and data-deletion requests.',
    ),
  )
  const deletionKv = el('ul', undefined, 'vf-eval-kv-list')
  for (const row of PRIVACY_DELETION_ROWS) {
    const li = el('li')
    li.append(el('span', row.key), el('strong', row.value))
    deletionKv.append(li)
  }
  deletionCard.append(deletionKv)

  permissionsGrid.append(permsCard, deletionCard)

  const contactNote = el('div', undefined, 'vf-eval-note vf-eval-note-strict')
  const contactP = el('p')
  const sieraLink = el('a', 'SIERA Labs', 'vf-landing-inline-link')
  sieraLink.href = SIERA_LABS_URL
  sieraLink.target = '_blank'
  sieraLink.rel = 'noopener noreferrer'
  const emailLink = el('a', PRIVACY_CONTACT_EMAIL, 'vf-landing-inline-link')
  emailLink.href = PRIVACY_CONTACT_MAILTO
  const docsLimLink = el('a', 'Honest Limitations', 'vf-landing-inline-link')
  attachInternalLink(docsLimLink, '/docs#limitations', options.onNavigate, signal)
  const termsLink = el('a', 'Terms of Service', 'vf-landing-inline-link')
  attachInternalLink(termsLink, '/terms', options.onNavigate, signal)
  const refundLink = el('a', 'Refund Policy', 'vf-landing-inline-link')
  attachInternalLink(refundLink, '/refund', options.onNavigate, signal)
  contactP.append(
    el('strong', 'Privacy & security contact: '),
    document.createTextNode('For data deletion requests, security disclosures, or compliance questions about MergeVet (operated by Zyva, built by '),
  )
  contactP.append(
    sieraLink,
    document.createTextNode('), email '),
    emailLink,
    document.createTextNode(', read our '),
    termsLink,
    document.createTextNode(' and '),
    refundLink,
    document.createTextNode(', or review our technical boundaries in '),
    docsLimLink,
    document.createTextNode('.'),
  )
  contactNote.append(contactP)

  permissionsContainer.append(permissionsHead, permissionsGrid, contactNote)
  permissionsSection.append(permissionsContainer)

  // 5. CTA Band
  const ctaSection = el('section', undefined, 'vf-pricing-section vf-pricing-section-border')
  const ctaContainer = el('div', undefined, 'vf-landing-container')
  const ctaBand = el('div', undefined, 'vf-pricing-cta-band')
  ctaBand.dataset.reveal = ''
  const ctaCopy = el('div', undefined, 'vf-pricing-cta-copy')
  ctaCopy.append(
    el('p', 'NEED HELP OR WANT TO AUDIT THE CODE?', 'vf-landing-eyebrow'),
    el('h2', 'Inspect our open-source repository or reach support'),
    el(
      'p',
      'Every secret masker, citation verifier, and retrieval guard is open to inspection on GitHub — or open our support guide for troubleshooting.',
    ),
  )
  const ctaActions = el('div', undefined, 'vf-pricing-cta-actions')
  const supportBtn = el('a', 'Open Support Guide', 'vf-landing-btn vf-landing-btn-primary')
  attachInternalLink(supportBtn, '/support', options.onNavigate, signal)
  const repoBtn = el('a', 'Inspect on GitHub ↗', 'vf-landing-btn vf-landing-btn-secondary')
  repoBtn.href = GITHUB_REPO_URL
  repoBtn.target = '_blank'
  repoBtn.rel = 'noopener noreferrer'
  const appBtn = el('a', 'GitHub App Settings ↗', 'vf-landing-btn vf-landing-btn-secondary')
  appBtn.href = GITHUB_APP_INSTALL_URL
  appBtn.target = '_blank'
  appBtn.rel = 'noopener noreferrer'
  ctaActions.append(supportBtn, repoBtn, appBtn)
  ctaBand.append(ctaCopy, ctaActions)
  ctaContainer.append(ctaBand)
  ctaSection.append(ctaContainer)

  main.append(hero, processingSection, memorySection, permissionsSection, ctaSection)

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
