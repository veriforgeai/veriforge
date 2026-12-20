// Full codebase audit + verified PoC proof dashboard (/audit).
// Talks to the authenticated audit APIs (POST/GET /v1/audits,
// POST /v1/audits/{job_id}/prove) using the dashboard session cookie
// (same-origin, like every other authenticated surface) or an optional
// personal API key held only in memory for this page mount.

import { createIcon } from './app-shell'
import type { ProofSummary } from './poc-reports'

export type AuditEcosystem =
  | 'auto'
  | 'wordpress'
  | 'php'
  | 'go'
  | 'typescript'
  | 'javascript'
  | 'python'
  | 'rust'
  | 'generic'

export type AuditFileInput = Readonly<{ path: string; content: string }>

export type AuditFinding = Readonly<{
  finding_id: string
  rank: number
  risk_score: number
  severity: string
  exposure: string
  file: string
  line: number
  category: string
  title: string
  evidence: string
  pattern_hint_ids: readonly string[]
  source: string
}>

export type AuditEntryPoint = Readonly<{
  kind: string
  file: string
  line: number
  symbol: string
  exposure: string
  missing_guards: readonly string[]
}>

export type AuditResult = Readonly<{
  job_id: string
  status: string
  repository: string
  ref: string
  findings: readonly AuditFinding[]
  warnings: readonly string[]
  surface: Readonly<{
    ecosystems_detected: readonly string[]
    files_scanned: number
    entry_points: readonly AuditEntryPoint[]
    total_entry_points: number
    unauthenticated_count: number
    authenticated_count: number
    admin_count: number
    unknown_exposure_count: number
    unguarded_entry_points: number
  }>
  truncation: Readonly<{
    partial: boolean
    truncated: boolean
    summary: string
    files_received: number
    files_reviewed: number
    files_dropped: number
    dropped_files: readonly string[]
  }>
  bank: Readonly<{ bug_bank_total: number; security_bank_total: number }>
}>

export type ProveVerdict = 'proven' | 'unproven' | 'inconclusive'

export type ProveResult = Readonly<{
  proof_id: string
  finding_id: string
  verdict: ProveVerdict
  verdict_reason: string
  execution_mode: string
  evidence_hash: string
  stdout: string
  stderr: string
  duration_ms: number
}>

/** Parse a Retry-After header: delta-seconds or HTTP-date. Returns null when absent/unparseable. */
export function parseRetryAfterSeconds(header: string | null | undefined, nowMs = Date.now()): number | null {
  const value = header?.trim()
  if (!value) return null
  if (/^\d+$/.test(value)) return Number(value)
  const dateMs = Date.parse(value)
  if (Number.isNaN(dateMs)) return null
  return Math.max(0, Math.ceil((dateMs - nowMs) / 1000))
}

/** Next poll delay honoring Retry-After, capped so setTimeout never overflows or stalls for hours. */
export function auditPollDelayMs(pollIntervalMs: number, retryAfterSeconds: number | null | undefined): number {
  const MAX_POLL_DELAY_MS = 5 * 60 * 1000
  if (!retryAfterSeconds || !Number.isFinite(retryAfterSeconds)) return pollIntervalMs
  return Math.max(pollIntervalMs, Math.min(MAX_POLL_DELAY_MS, retryAfterSeconds * 1000))
}

export class AuditApiError extends Error {
  readonly status: number
  readonly retryAfterSeconds: number | null
  constructor(message: string, status: number, retryAfterSeconds: number | null = null) {
    super(message)
    this.name = 'AuditApiError'
    this.status = status
    this.retryAfterSeconds = retryAfterSeconds
  }
}

// Server caps mirrored client-side (docs/audit-mode.md): 8 MiB body,
// 500 validated files; the review pipeline then admits 50 files /
// 2,000,000 characters and reports the rest as truncation.
export const AUDIT_MAX_FILES = 500
export const AUDIT_MAX_TOTAL_BYTES = 8 * 1024 * 1024
export const AUDIT_PIPELINE_MAX_FILES = 50
export const AUDIT_PIPELINE_MAX_CHARS = 2_000_000

const REPOSITORY_PATTERN = /^[A-Za-z0-9._/@:-]+$/
const REF_PATTERN = /^[A-Za-z0-9._/@:+-]+$/

export function validateAuditPath(path: string): string | null {
  if (!path || path.length > 512) return 'Path must be 1–512 characters.'
  if (path.startsWith('/') || path.includes('\\')) return 'Use a relative path with forward slashes.'
  if (path.startsWith('./')) return 'Remove the leading ./ from the path.'
  if (/%(?:2e|2f|5c|00)/i.test(path)) return 'Percent-encoded traversal is not allowed in paths.'
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f]/.test(path)) return 'Control characters are not allowed in paths.'
  const segments = path.split('/')
  if (segments.some((segment) => segment === '' || segment === '.' || segment === '..')) {
    return 'Path segments cannot be empty, "." or "..".'
  }
  return null
}

export type BundleValidation = Readonly<{
  ok: boolean
  errors: readonly string[]
  warnings: readonly string[]
  totalBytes: number
  totalChars: number
}>

export function validateAuditBundle(files: readonly AuditFileInput[]): BundleValidation {
  const errors: string[] = []
  const warnings: string[] = []
  let totalBytes = 0
  let totalChars = 0
  const seen = new Set<string>()
  if (files.length === 0) errors.push('Add at least one file to audit.')
  if (files.length > AUDIT_MAX_FILES) {
    errors.push(`Too many files: ${files.length} (server limit ${AUDIT_MAX_FILES}).`)
  }
  const encoder = typeof TextEncoder === 'function' ? new TextEncoder() : null
  for (const file of files) {
    const pathError = validateAuditPath(file.path)
    if (pathError) errors.push(`${file.path || '(empty path)'}: ${pathError}`)
    if (seen.has(file.path)) errors.push(`Duplicate path: ${file.path}`)
    seen.add(file.path)
    totalChars += file.content.length
    totalBytes += encoder ? encoder.encode(file.content).length : file.content.length
  }
  if (totalBytes > AUDIT_MAX_TOTAL_BYTES) {
    errors.push(
      `Bundle is ${(totalBytes / 1024 / 1024).toFixed(1)} MiB; the server body cap is 8 MiB. Remove large files.`,
    )
  }
  if (files.length > AUDIT_PIPELINE_MAX_FILES || totalChars > AUDIT_PIPELINE_MAX_CHARS) {
    warnings.push(
      `The review pipeline admits ${AUDIT_PIPELINE_MAX_FILES} files / ${AUDIT_PIPELINE_MAX_CHARS.toLocaleString('en-US')} characters, highest-exposure first. The rest is reported as truncation — a clean result would be partial, not complete.`,
    )
  }
  return { ok: errors.length === 0, errors, warnings, totalBytes, totalChars }
}

export function buildAuditRequest(input: {
  repository: string
  ref: string
  ecosystem: AuditEcosystem
  files: readonly AuditFileInput[]
  checkExternalLinks: boolean
}): { ok: true; body: Record<string, unknown> } | { ok: false; error: string } {
  const repository = input.repository.trim()
  const ref = input.ref.trim()
  if (!repository || repository.length > 200 || !REPOSITORY_PATTERN.test(repository)) {
    return { ok: false, error: 'Repository must be 1–200 characters: letters, digits and . _ / @ : -' }
  }
  if (ref && (ref.length > 128 || !REF_PATTERN.test(ref))) {
    return { ok: false, error: 'Ref must be 1–128 characters: letters, digits and . _ / @ : + -' }
  }
  const bundle = validateAuditBundle(input.files)
  if (!bundle.ok) return { ok: false, error: bundle.errors[0] ?? 'Invalid bundle.' }
  const body: Record<string, unknown> = {
    repository,
    ...(ref ? { ref } : {}),
    ecosystem: input.ecosystem,
    files: input.files.map((file) => ({ path: file.path, content: file.content })),
    wait: false,
    check_external_links: input.checkExternalLinks,
  }
  // JSON escaping can double content size (quotes, control chars), so the
  // 8 MiB server body cap is checked on the serialized request itself.
  const serialized = JSON.stringify(body)
  const serializedBytes =
    typeof TextEncoder === 'function' ? new TextEncoder().encode(serialized).length : serialized.length
  if (serializedBytes > AUDIT_MAX_TOTAL_BYTES) {
    return {
      ok: false,
      error: `Serialized request is ${(serializedBytes / 1024 / 1024).toFixed(1)} MiB after JSON escaping; the server body cap is 8 MiB. Remove or shrink files.`,
    }
  }
  return { ok: true, body }
}

/** Architecture findings are structural claims, not executable defects. */
export function isProvableFinding(finding: Pick<AuditFinding, 'category'>): boolean {
  return finding.category !== 'architecture'
}

export function auditErrorMessage(
  status: number,
  serverMessage?: string,
  retryAfterSeconds?: number | null,
): string {
  if (status === 401) {
    return 'Not authenticated (401). Sign in again, or paste a personal API key with the review scope below — create one under Settings → Billing & API Keys. The key stays in this tab only and is never stored.'
  }
  if (status === 429) {
    const wait =
      typeof retryAfterSeconds === 'number' && Number.isFinite(retryAfterSeconds) && retryAfterSeconds > 0
        ? ` Try again in about ${Math.ceil(retryAfterSeconds)} seconds.`
        : ' Wait for the audit window to reset, then submit again.'
    return `Rate limited (429).${wait}`
  }
  if (status === 503) {
    return 'Service unavailable (503). The prover fails closed when its isolated sandbox is unavailable — no proof is claimed.'
  }
  if (status === 413) return 'Bundle too large (413). The server body cap is 8 MiB.'
  if (serverMessage) return `${serverMessage} (HTTP ${status})`
  return `Request failed with HTTP ${status}.`
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}
function str(value: unknown, fallback = ''): string {
  return typeof value === 'string' ? value : fallback
}
function num(value: unknown, fallback = 0): number {
  return typeof value === 'number' && Number.isFinite(value) ? value : fallback
}
function strList(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((v): v is string => typeof v === 'string') : []
}

export function parseAuditResult(raw: unknown): AuditResult | null {
  if (
    !isRecord(raw) ||
    typeof raw.job_id !== 'string' ||
    typeof raw.status !== 'string' ||
    !Array.isArray(raw.findings) ||
    !isRecord(raw.truncation) ||
    !isRecord(raw.surface_map)
  ) {
    return null
  }
  const surface = isRecord(raw.surface_map) ? raw.surface_map : {}
  const summary = isRecord(surface.summary) ? surface.summary : {}
  const truncation = isRecord(raw.truncation) ? raw.truncation : {}
  const bank = isRecord(raw.bank_context) ? raw.bank_context : {}
  if ((raw.findings as unknown[]).some((f) => !isRecord(f) || typeof f.finding_id !== 'string')) {
    return null
  }
  const findings: AuditFinding[] = (raw.findings as Record<string, unknown>[])
    .map((f) => ({
      finding_id: str(f.finding_id),
      rank: num(f.rank),
      risk_score: num(f.risk_score),
      severity: str(f.severity, 'info'),
      exposure: str(f.exposure, 'unknown'),
      file: str(f.file),
      line: num(f.line),
      category: str(f.category, 'general'),
      title: str(f.title),
      evidence: str(f.evidence),
      pattern_hint_ids: strList(f.pattern_hint_ids),
      source: str(f.source),
    }))
  const entryPoints: AuditEntryPoint[] = (Array.isArray(surface.entry_points)
    ? surface.entry_points
    : []
  )
    .filter(isRecord)
    .map((e) => ({
      kind: str(e.kind),
      file: str(e.file),
      line: num(e.line),
      symbol: str(e.symbol),
      exposure: str(e.exposure, 'unknown'),
      missing_guards: strList(e.missing_guards),
    }))
  return {
    job_id: raw.job_id,
    status: raw.status,
    repository: str(raw.repository),
    ref: str(raw.ref),
    findings,
    warnings: strList(raw.warnings),
    surface: {
      ecosystems_detected: strList(surface.ecosystems_detected),
      files_scanned: num(surface.files_scanned),
      entry_points: entryPoints,
      total_entry_points: num(summary.total_entry_points, entryPoints.length),
      unauthenticated_count: num(summary.unauthenticated_count),
      authenticated_count: num(summary.authenticated_count),
      admin_count: num(summary.admin_count),
      unknown_exposure_count: num(summary.unknown_exposure_count),
      unguarded_entry_points: num(summary.unguarded_entry_points),
    },
    truncation: {
      partial: truncation.partial === true,
      truncated: truncation.truncated === true,
      summary: str(truncation.summary),
      files_received: num(truncation.files_received),
      files_reviewed: num(truncation.files_reviewed),
      files_dropped: num(truncation.files_dropped),
      dropped_files: strList(truncation.dropped_files),
    },
    bank: {
      bug_bank_total: num(bank.bug_bank_total),
      security_bank_total: num(bank.security_bank_total),
    },
  }
}

export function parseProveResult(raw: unknown): ProveResult | null {
  if (!isRecord(raw)) return null
  const verdict = raw.verdict
  if (verdict !== 'proven' && verdict !== 'unproven' && verdict !== 'inconclusive') return null
  const poc = isRecord(raw.poc) ? raw.poc : {}
  const evidence = isRecord(raw.evidence) ? raw.evidence : {}
  const sandbox = isRecord(raw.sandbox) ? raw.sandbox : {}
  return {
    proof_id: str(raw.proof_id),
    finding_id: str(raw.finding_id),
    verdict,
    verdict_reason:
      str(raw.verdict_reason) ||
      (isRecord(raw.error) ? str(raw.error.message) : ''),
    execution_mode: str(poc.execution_mode),
    evidence_hash: str(evidence.evidence_hash),
    stdout: str(evidence.stdout),
    stderr: str(evidence.stderr),
    duration_ms: num(sandbox.duration_ms),
  }
}

export function isTerminalAuditStatus(status: string): boolean {
  return status === 'completed' || status === 'failed' || status === 'cancelled'
}

/**
 * Dropped-file list capped at 10 paths, always stating the full dropped
 * count so a truncated list is never mistaken for the complete set.
 */
export function describeDroppedFiles(
  truncation: Pick<AuditResult['truncation'], 'files_dropped' | 'dropped_files'>,
): string {
  const listed = truncation.dropped_files.slice(0, 10)
  const total = Math.max(truncation.files_dropped, truncation.dropped_files.length)
  if (listed.length === 0) return `${total} dropped`
  const hidden = total - listed.length
  return `${total} dropped: ${listed.join(', ')}${hidden > 0 ? ` — and ${hidden} more not listed` : ''}`
}

/** Honest clean verdict: only complete, completed, zero-finding audits. */export function auditCleanState(
  result: AuditResult,
): 'clean' | 'partial-clean' | 'findings' | 'pending' | 'failed' {
  if (result.status === 'failed' || result.status === 'cancelled') return 'failed'
  if (result.status !== 'completed') return 'pending'
  if (result.findings.length > 0) return 'findings'
  return result.truncation.partial ||
    result.truncation.truncated ||
    result.truncation.files_dropped > 0 ||
    result.truncation.dropped_files.length > 0
    ? 'partial-clean'
    : 'clean'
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

export type MountAuditPageOptions = Readonly<{
  onNavigate?: (path: string) => void
  onProof?: (summary: ProofSummary) => void
  fetchImpl?: typeof fetch
  pollIntervalMs?: number
  maxPolls?: number
}>

export function mountAuditPage(
  container: HTMLElement,
  options: MountAuditPageOptions = {},
): () => void {
  const controller = new AbortController()
  const signal = controller.signal
  const fetchFn =
    options.fetchImpl ??
    (typeof globalThis.fetch === 'function' ? globalThis.fetch.bind(globalThis) : undefined)
  const pollIntervalMs = options.pollIntervalMs ?? 3000
  const maxPolls = options.maxPolls ?? 200

  const files: AuditFileInput[] = []
  const skippedImports: { path: string; reason: string }[] = []
  let submittedSkipped: { path: string; reason: string }[] = []
  let currentJobId = ''
  let pollTimer: ReturnType<typeof setTimeout> | undefined
  let disposed = false

  const root = el('div', undefined, 'vf-audit-root')
  const header = el('header', undefined, 'vf-audit-header')
  header.append(
    el('h1', 'Codebase audit'),
    el(
      'p',
      'Review coverage and findings for the files you provide. The repository name is a label, not a GitHub import.',
      'vf-audit-subtitle',
    ),
  )

  const statusBox = el('div', undefined, 'vf-audit-status')
  statusBox.setAttribute('role', 'status')
  statusBox.setAttribute('aria-live', 'polite')
  statusBox.hidden = true

  const form = el('section', undefined, 'vf-audit-form')
  const scope = el('div', undefined, 'vf-audit-scope')
  scope.append(el('h2', 'Project'))
  const grid = el('div', undefined, 'vf-audit-grid')

  const repoInput = el('input', undefined, 'vf-audit-input') as HTMLInputElement
  repoInput.placeholder = 'owner/repository'
  repoInput.setAttribute('aria-label', 'Repository')
  const refInput = el('input', undefined, 'vf-audit-input') as HTMLInputElement
  refInput.placeholder = 'e.g. main'
  refInput.setAttribute('aria-label', 'Ref')
  const ecosystemSelect = el('select', undefined, 'vf-audit-input') as HTMLSelectElement
  ecosystemSelect.setAttribute('aria-label', 'Ecosystem')
  for (const eco of ['auto', 'wordpress', 'php', 'go', 'typescript', 'javascript', 'python', 'rust', 'generic']) {
    const opt = el('option', eco === 'auto' ? 'Auto-detect' : eco) as HTMLOptionElement
    opt.value = eco
    ecosystemSelect.append(opt)
  }
  const apiKeyInput = el('input', undefined, 'vf-audit-input') as HTMLInputElement
  apiKeyInput.type = 'password'
  apiKeyInput.autocomplete = 'off'
  apiKeyInput.placeholder = 'Optional API key (memory only, never stored)'
  apiKeyInput.setAttribute('aria-label', 'Optional personal API key')

  const labelFor = (text: string, control: HTMLElement): HTMLElement => {
    const label = el('label', undefined, 'vf-audit-label')
    label.append(el('span', text), control)
    return label
  }
  grid.append(
    labelFor('Repository', repoInput),
    labelFor('Branch or ref (optional)', refInput),
    labelFor('Ecosystem', ecosystemSelect),
  )
  scope.append(grid)

  const pastePath = el('input', undefined, 'vf-audit-input') as HTMLInputElement
  pastePath.placeholder = 'path/to/file.php'
  pastePath.setAttribute('aria-label', 'Pasted file path')
  const pasteContent = el('textarea', undefined, 'vf-audit-textarea') as HTMLTextAreaElement
  pasteContent.placeholder = 'Paste file content…'
  pasteContent.rows = 5
  pasteContent.setAttribute('aria-label', 'Pasted file content')
  const addPasteBtn = el('button', 'Add pasted file', 'vf-audit-btn') as HTMLButtonElement
  addPasteBtn.type = 'button'

  const fileInput = el('input') as HTMLInputElement
  fileInput.type = 'file'
  fileInput.multiple = true
  fileInput.hidden = true
  const dirInput = el('input') as HTMLInputElement
  dirInput.type = 'file'
  dirInput.multiple = true
  dirInput.hidden = true
  dirInput.setAttribute('webkitdirectory', '')
  const pickFilesBtn = el('button', 'Choose files', 'vf-audit-btn') as HTMLButtonElement
  pickFilesBtn.type = 'button'
  const pickDirBtn = el('button', 'Choose folder', 'vf-audit-btn') as HTMLButtonElement
  pickDirBtn.type = 'button'

  const fileList = el('ul', undefined, 'vf-audit-file-list')
  const bundleNote = el('p', undefined, 'vf-audit-note')
  bundleNote.setAttribute('role', 'status')

  const externalLabel = el('label', undefined, 'vf-audit-check')
  const externalToggle = el('input') as HTMLInputElement
  externalToggle.type = 'checkbox'
  externalToggle.checked = false
  externalLabel.append(
    externalToggle,
    el('span', 'Check external links in submitted files'),
  )

  const submitBtn = el('button', 'Run codebase audit', 'vf-audit-btn vf-audit-btn-primary') as HTMLButtonElement
  submitBtn.type = 'button'

  const advanced = el('details', undefined, 'vf-audit-advanced')
  advanced.append(el('summary', 'Advanced options'), externalLabel,
    labelFor('Personal API key (optional)', apiKeyInput),
    el('p', 'Leave blank to use your signed-in account.', 'vf-audit-note'))
  scope.append(advanced)
  const source = el('div', undefined, 'vf-audit-source')
  const paste = el('details', undefined, 'vf-audit-paste')
  paste.append(el('summary', 'Paste a file instead'), labelFor('File path', pastePath), pasteContent, addPasteBtn)
  const uploadRow = el('div', undefined, 'vf-audit-row')
  uploadRow.append(pickFilesBtn, pickDirBtn, fileInput, dirInput)
  const chooser = el('div', undefined, 'vf-audit-chooser')
  chooser.append(createIcon('folder'), el('strong', 'Add project files'), uploadRow, bundleNote)
  source.append(el('h2', 'Files'), chooser, fileList, paste)
  const actions = el('div', undefined, 'vf-audit-actions')
  actions.append(el('p', 'Remove secrets before submitting. Leaving this page clears files and full results from this view.', 'vf-audit-note'), submitBtn)
  form.append(scope, source, actions)

  const results = el('section', undefined, 'vf-audit-results')
  results.id = 'poc-proof'
  results.append(
    el('h2', 'Audit results'),
    el('p', 'Findings are not proof. Only a confirmed PoC verdict counts as proven.', 'vf-audit-note'),
  )
  const resultsBody = el('div', undefined, 'vf-audit-results-body')
  const empty = el('div', undefined, 'vf-audit-empty')
  empty.append(createIcon('audit'), el('span', 'No results yet. Coverage and findings will appear here.'))
  resultsBody.append(empty)
  results.append(resultsBody)

  root.append(header, statusBox, form, results)
  container.replaceChildren(root)

  function setStatus(message: string, kind: 'info' | 'error' | 'ok' = 'info'): void {
    statusBox.hidden = !message
    statusBox.textContent = message
    statusBox.dataset.kind = kind
  }

  function renderFileList(): void {
    fileList.replaceChildren(
      ...files.map((file, index) => {
        const item = el('li', undefined, 'vf-audit-file-item')
        item.append(el('span', `${file.path} (${file.content.length.toLocaleString('en-US')} chars)`))
        const remove = el('button', 'Remove', 'vf-audit-btn vf-audit-btn-small') as HTMLButtonElement
        remove.type = 'button'
        remove.addEventListener('click', () => {
          files.splice(index, 1)
          if (files.length === 0) {
            // Pending omissions reset with the bundle; the submitted
            // snapshot stays attached to the displayed audit result.
            skippedImports.length = 0
          }
          renderFileList()
        }, { signal })
        item.append(remove)
        return item
      }),
    )
    if (files.length === 0) {
      bundleNote.textContent =
        'Upload limit: 500 files / 8 MiB. Review limit: 50 files / 2,000,000 characters.'
      return
    }
    const validation = validateAuditBundle(files)
    const parts = [
      `${files.length} file(s), ${validation.totalChars.toLocaleString('en-US')} characters, ${(validation.totalBytes / 1024).toFixed(1)} KiB.`,
      ...validation.errors,
      ...validation.warnings,
    ]
    bundleNote.textContent = parts.join(' ')
  }

  function addFiles(incoming: readonly AuditFileInput[]): void {
    for (const file of incoming) {
      // A file that is now in the bundle is no longer an omission.
      for (let i = skippedImports.length - 1; i >= 0; i -= 1) {
        if (skippedImports[i]?.path === file.path) skippedImports.splice(i, 1)
      }
      const existing = files.findIndex((f) => f.path === file.path)
      if (existing >= 0) files.splice(existing, 1, file)
      else files.push(file)
    }
    renderFileList()
  }

  addPasteBtn.addEventListener('click', () => {
    const path = pastePath.value.trim()
    const pathError = validateAuditPath(path)
    if (pathError) {
      setStatus(pathError, 'error')
      return
    }
    if (!pasteContent.value) {
      setStatus('Paste file content before adding it.', 'error')
      return
    }
    addFiles([{ path, content: pasteContent.value }])
    pastePath.value = ''
    pasteContent.value = ''
    setStatus(`Added ${path}.`, 'ok')
  }, { signal })

  pickFilesBtn.addEventListener('click', () => fileInput.click(), { signal })
  pickDirBtn.addEventListener('click', () => dirInput.click(), { signal })

  async function readPicked(input: HTMLInputElement, useRelativePath: boolean): Promise<void> {
    const picked = Array.from(input.files ?? [])
    input.value = ''
    if (picked.length === 0) return
    const read: AuditFileInput[] = []
    const skipped: { path: string; reason: string }[] = []
    // Aggregate budget enforced before reading: existing bundle bytes plus
    // picked file sizes (replacements do not double-count the old file).
    const encoder = typeof TextEncoder === 'function' ? new TextEncoder() : null
    const existingBytes = new Map(
      files.map((f) => [f.path, encoder ? encoder.encode(f.content).length : f.content.length]),
    )
    let budgetedBytes = [...existingBytes.values()].reduce((a, b) => a + b, 0)
    let newFileCount = files.length
    for (const file of picked) {
      const rawPath = useRelativePath
        ? (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name
        : file.name
      // Strip the picked root folder so paths are bundle-relative.
      const path = useRelativePath && rawPath.includes('/')
        ? rawPath.slice(rawPath.indexOf('/') + 1)
        : rawPath
      const isReplacement = existingBytes.has(path)
      if (!isReplacement && newFileCount >= AUDIT_MAX_FILES) {
        skipped.push({ path, reason: `over the ${AUDIT_MAX_FILES}-file cap` })
        continue
      }
      const replacedBytes = existingBytes.get(path) ?? 0
      if (budgetedBytes - replacedBytes + file.size > AUDIT_MAX_TOTAL_BYTES) {
        skipped.push({ path, reason: 'over the 8 MiB aggregate bundle cap' })
        continue
      }
      try {
        const content = new TextDecoder('utf-8', { fatal: true }).decode(await file.arrayBuffer())
        // eslint-disable-next-line no-control-regex
        if (content.includes('\u0000') || /[\u0001-\u0008\u000b\u000e-\u001f\u007f]/.test(content)) {
          skipped.push({ path, reason: 'binary' })
          continue
        }
        budgetedBytes = budgetedBytes - replacedBytes + file.size
        if (!isReplacement) newFileCount += 1
        existingBytes.set(path, file.size)
        read.push({ path, content })
      } catch {
        skipped.push({ path, reason: 'unreadable' })
      }
    }
    addFiles(read)
    skippedImports.push(...skipped)
    setStatus(
      `Added ${read.length} file(s).${skipped.length ? ` Skipped: ${skipped.slice(0, 8).map((o) => `${o.path} (${o.reason})`).join(', ')}${skipped.length > 8 ? '…' : ''}` : ''}`,
      skipped.length ? 'info' : 'ok',
    )
  }
  fileInput.addEventListener('change', () => void readPicked(fileInput, false), { signal })
  dirInput.addEventListener('change', () => void readPicked(dirInput, true), { signal })

  function authHeaders(): Record<string, string> {
    const key = apiKeyInput.value.trim()
    return {
      Accept: 'application/json',
      'Content-Type': 'application/json',
      ...(key ? { Authorization: `Bearer ${key}` } : {}),
    }
  }

  async function apiJson(
    path: string,
    init: { method: string; body?: unknown },
  ): Promise<{ status: number; data: unknown }> {
    if (!fetchFn) throw new AuditApiError('Network client is unavailable.', 0)
    let response: Response
    try {
      response = await fetchFn(path, {
        method: init.method,
        credentials: 'same-origin',
        headers: authHeaders(),
        ...(init.body !== undefined ? { body: JSON.stringify(init.body) } : {}),
        signal,
      })
    } catch (error) {
      if (signal.aborted) throw error
      throw new AuditApiError('Could not reach the MergeVet audit service.', 0)
    }
    const text = await response.text().catch(() => '')
    let data: unknown = null
    if (text) {
      try {
        data = JSON.parse(text)
      } catch {
        data = null
      }
    }
    if (!response.ok) {
      const serverMessage = isRecord(data) && typeof data.error === 'string' ? data.error : undefined
      const retryAfterSeconds = parseRetryAfterSeconds(response.headers.get('Retry-After'))
      const error = new AuditApiError(
        auditErrorMessage(response.status, serverMessage, retryAfterSeconds),
        response.status,
        retryAfterSeconds,
      )
      // Carry a parseable fail-closed prove body (503 + verdict unproven).
      ;(error as AuditApiError & { data?: unknown }).data = data
      throw error
    }
    return { status: response.status, data }
  }

  function renderUnauthorized(onRetry?: () => void): void {
    resultsBody.querySelector('.vf-audit-auth-panel')?.remove()
    const panel = el('div', undefined, 'vf-audit-alert vf-audit-auth-panel')
    panel.dataset.kind = 'error'
    panel.append(
      el('h3', 'Sign-in required'),
      el('p', auditErrorMessage(401)),
    )
    const row = el('div', undefined, 'vf-audit-row')
    const signIn = el('a', 'Sign in', 'vf-audit-btn vf-audit-btn-primary') as HTMLAnchorElement
    signIn.href = '/login?next=/audit'
    const keys = el('a', 'API keys in Settings', 'vf-audit-btn') as HTMLAnchorElement
    keys.href = '/settings/billing?tab=api-keys'
    const docs = el('a', 'Audit API docs', 'vf-audit-btn') as HTMLAnchorElement
    docs.href = '/docs'
    for (const link of [signIn, keys, docs]) {
      link.addEventListener('click', (event) => {
        if (!options.onNavigate) return
        event.preventDefault()
        options.onNavigate(link.href.replace(window.location.origin, ''))
      }, { signal })
      row.append(link)
    }
    if (onRetry) {
      const retry = el('button', 'Retry with updated credential', 'vf-audit-btn') as HTMLButtonElement
      retry.type = 'button'
      retry.addEventListener('click', () => {
        panel.remove()
        onRetry()
      }, { signal })
      row.append(retry)
    }
    panel.append(row)
    // Keep any current job/findings visible below the auth panel so a
    // replacement credential can resume instead of resubmitting.
    resultsBody.prepend(panel)
  }

  function renderResult(result: AuditResult): void {
    const nodes: HTMLElement[] = []
    const summary = el('div', undefined, 'vf-audit-card')
    summary.append(
      el('h3', `${result.repository}${result.ref ? ` @ ${result.ref}` : ''}`),
      el('p', `Audit ${result.job_id} · ${result.status}`, 'vf-audit-note'),
    )
    const stats = el('dl', undefined, 'vf-audit-stats')
    for (const [name, count] of [
      ['Files scanned', result.surface.files_scanned],
      ['Entry points', result.surface.total_entry_points],
      ['Findings', result.findings.length],
    ] as const) {
      const metric = el('div')
      metric.append(el('dt', name), el('dd', count.toLocaleString()))
      stats.append(metric)
    }
    const details = el('details', undefined, 'vf-audit-coverage')
    details.append(
      el('summary', 'Coverage details'),
      el(
        'p',
        `Entry points: ${result.surface.unauthenticated_count} unauthenticated, ${result.surface.authenticated_count} authenticated, ` +
          `${result.surface.admin_count} admin, ${result.surface.unknown_exposure_count} unknown, ` +
          `${result.surface.unguarded_entry_points} unguarded. ` +
          `Ecosystems: ${result.surface.ecosystems_detected.join(', ') || 'none detected'}. ` +
          `Pattern banks: ${result.bank.bug_bank_total.toLocaleString('en-US')} bug + ${result.bank.security_bank_total.toLocaleString('en-US')} security patterns.`,
        'vf-audit-note',
      ),
    )
    if (result.surface.entry_points.length > 0) {
      const list = el('ul', undefined, 'vf-audit-entry-list')
      for (const entry of result.surface.entry_points.slice(0, 50)) {
        list.append(
          el(
            'li',
            `${entry.exposure} · ${entry.kind} · ${entry.symbol} — ${entry.file}:${entry.line}` +
              (entry.missing_guards.length ? ` (missing: ${entry.missing_guards.join(', ')})` : ''),
          ),
        )
      }
      details.append(list)
      if (result.surface.entry_points.length > 50) {
        details.append(el('p', `Showing 50 of ${result.surface.entry_points.length} entry points.`, 'vf-audit-note'))
      }
    }
    summary.append(stats, details)
    nodes.push(summary)

    if (result.truncation.partial || result.truncation.truncated) {
      const banner = el('div', undefined, 'vf-audit-alert')
      banner.dataset.kind = 'warn'
      banner.append(
        el('h3', 'Partial audit — truncation'),
        el(
          'p',
          `${result.truncation.summary || 'Part of the bundle was not reviewed.'} ` +
            `Reviewed ${result.truncation.files_reviewed} of ${result.truncation.files_received} file(s); ` +
            describeDroppedFiles(result.truncation) +
            '. Do not treat a clean result here as complete.',
        ),
      )
      nodes.push(banner)
    }
    if (result.warnings.length > 0) {
      const warn = el('div', undefined, 'vf-audit-alert')
      warn.dataset.kind = 'warn'
      warn.append(el('h3', 'Warnings'))
      const list = el('ul')
      for (const warning of result.warnings.slice(0, 20)) list.append(el('li', warning))
      if (result.warnings.length > 20) {
        list.append(el('li', `…and ${result.warnings.length - 20} more warning(s) not shown.`))
      }
      warn.append(list)
      nodes.push(warn)
    }

    if (submittedSkipped.length > 0) {
      const omitted = el('div', undefined, 'vf-audit-alert')
      omitted.dataset.kind = 'warn'
      omitted.append(
        el('h3', 'Files omitted before submission'),
        el(
          'p',
          `These files were not sent to the server, so this audit does not cover them: ${submittedSkipped.slice(0, 10).map((o) => `${o.path} (${o.reason})`).join(', ')}${submittedSkipped.length > 10 ? '…' : ''}`,
        ),
      )
      nodes.push(omitted)
    }
    const clean = auditCleanState(result)
    if (clean === 'failed') {
      nodes.push(el('p', `Audit ${result.status}. No findings were produced; submit again to retry.`, 'vf-audit-empty'))
    } else if (clean === 'clean' && submittedSkipped.length === 0) {
      nodes.push(el('p', 'No findings. This complete audit came back clean.', 'vf-audit-empty'))
    } else if (clean === 'clean' || clean === 'partial-clean') {
      nodes.push(
        el(
          'p',
          clean === 'partial-clean'
            ? 'No findings in the reviewed part — but the audit was partial (see truncation above), so this is not a complete clean result.'
            : 'No findings in the submitted files — but files were omitted before submission (see above), so this is not a complete clean result.',
          'vf-audit-empty',
        ),
      )
    } else if (clean === 'pending') {
      nodes.push(el('p', `Audit is ${result.status}… polling for results.`, 'vf-audit-empty'))
    }

    for (const finding of result.findings) {
      nodes.push(renderFinding(result.job_id, finding))
    }
    resultsBody.replaceChildren(...nodes)
  }

  function renderFinding(jobId: string, finding: AuditFinding): HTMLElement {
    const card = el('article', undefined, 'vf-audit-finding')
    card.dataset.severity = finding.severity
    const head = el('div', undefined, 'vf-audit-row vf-audit-finding-head')
    head.append(
      el('span', `#${finding.rank} ${finding.severity}`, 'vf-audit-badge'),
      el('span', finding.category, 'vf-audit-badge'),
      el('span', `${finding.exposure} · risk ${finding.risk_score}/15`, 'vf-audit-badge'),
      el('span', `${finding.pattern_hint_ids.length} pattern hint(s)`, 'vf-audit-badge'),
    )
    card.append(
      head,
      el('h3', finding.title || '(untitled finding)'),
      el('p', `${finding.file}:${finding.line} · ${finding.finding_id} · source ${finding.source || 'review'}`, 'vf-audit-note'),
    )
    if (finding.evidence) {
      const evidence = el('pre', finding.evidence, 'vf-audit-evidence')
      card.append(evidence)
    }
    const proveBox = el('div', undefined, 'vf-audit-prove-box')
    if (!isProvableFinding(finding)) {
      proveBox.append(
        el('p', 'Not provable: architecture findings are structural claims checked deterministically, not executable defects.', 'vf-audit-note'),
      )
    } else {
      const proveBtn = el('button', 'Prove with PoC sandbox', 'vf-audit-btn') as HTMLButtonElement
      proveBtn.type = 'button'
      proveBtn.addEventListener('click', () => {
        void runProve(jobId, finding, proveBtn, proveBox)
      }, { signal })
      proveBox.append(proveBtn)
    }
    card.append(proveBox)
    return card
  }

  function renderProve(box: HTMLElement, proof: ProveResult, unavailable = false): void {
    const verdict = el('p', undefined, 'vf-audit-verdict')
    verdict.dataset.verdict = unavailable ? 'unavailable' : proof.verdict
    verdict.textContent = unavailable
      ? 'Sandbox unavailable. No completed report was received.'
      : `PoC verdict: ${proof.verdict}` + (proof.verdict_reason ? ` — ${proof.verdict_reason}` : '')
    if (unavailable) {
      box.replaceChildren(verdict)
      return
    }
    const meta = el(
      'p',
      `Proof ${proof.proof_id || '(none)'} · mode ${proof.execution_mode || '(none)'} · ` +
        `${proof.duration_ms} ms · evidence SHA-256 ${proof.evidence_hash || '(none)'}`,
      'vf-audit-note',
    )
    box.replaceChildren(verdict, meta)
    const output = [proof.stdout, proof.stderr].filter(Boolean).join('\n')
    if (output) {
      const details = el('details', undefined, 'vf-audit-evidence-details')
      details.append(el('summary', 'Sandbox output (redacted, truncated)'), el('pre', Array.from(output).slice(0, 8000).join(''), 'vf-audit-evidence'))
      box.append(details)
    }
  }

  async function runProve(
    jobId: string,
    finding: AuditFinding,
    button: HTMLButtonElement,
    box: HTMLElement,
  ): Promise<void> {
    button.disabled = true
    button.textContent = 'Running PoC in isolated sandbox…'
    try {
      const { data } = await apiJson(`/v1/audits/${encodeURIComponent(jobId)}/prove`, {
        method: 'POST',
        body: { finding_id: finding.finding_id },
      })
      if (signal.aborted || disposed) return
      const proof = parseProveResult(data)
      if (!proof || !proof.proof_id || proof.finding_id !== finding.finding_id) {
        throw new AuditApiError('Received an invalid prove response.', 502)
      }
      renderProve(box, proof)
      options.onProof?.({
        id: proof.proof_id, auditId: jobId, findingId: finding.finding_id,
        verdict: proof.verdict, receivedAt: Date.now(),
      })
    } catch (error) {
      if (signal.aborted || disposed) return
      const status = error instanceof AuditApiError ? error.status : 0
      const body = (error as { data?: unknown })?.data
      const proof = parseProveResult(body)
      if (status === 503 && proof) {
        renderProve(box, proof, true)
        return
      }
      if (status === 401) {
        box.replaceChildren(el('p', auditErrorMessage(401), 'vf-audit-note'))
        const retryAuth = el('button', 'Retry prove', 'vf-audit-btn') as HTMLButtonElement
        retryAuth.type = 'button'
        retryAuth.addEventListener('click', () => void runProve(jobId, finding, retryAuth, box), { signal })
        box.append(retryAuth)
        return
      }
      box.replaceChildren(
        el('p', error instanceof Error ? error.message : 'Prove request failed.', 'vf-audit-note'),
      )
      const retry = el('button', 'Retry prove', 'vf-audit-btn') as HTMLButtonElement
      retry.type = 'button'
      retry.addEventListener('click', () => void runProve(jobId, finding, retry, box), { signal })
      box.append(retry)
    }
  }

  async function poll(jobId: string, attempt: number): Promise<void> {
    if (disposed || signal.aborted || jobId !== currentJobId) return
    // A 429 carries a Retry-After; honor it before the next poll instead
    // of hammering the rate limiter at the regular interval.
    let nextDelayMs = pollIntervalMs
    try {
      const { data } = await apiJson(`/v1/audits/${encodeURIComponent(jobId)}`, { method: 'GET' })
      const result = parseAuditResult(data)
      if (!result) throw new AuditApiError('Received an invalid audit response.', 502)
      renderResult(result)
      if (isTerminalAuditStatus(result.status)) {
        setStatus(
          result.status === 'completed'
            ? `Audit ${jobId} completed: ${result.findings.length} finding(s).`
            : `Audit ${jobId} ${result.status}.`,
          result.status === 'completed' ? 'ok' : 'error',
        )
        submitBtn.disabled = false
        return
      }
      setStatus(`Audit ${jobId} is ${result.status}… (poll ${attempt + 1})`)
    } catch (error) {
      if (signal.aborted || disposed) return
      const status = error instanceof AuditApiError ? error.status : 0
      if (status === 401) {
        renderUnauthorized(() => {
          submitBtn.disabled = true
          void poll(jobId, attempt)
        })
        setStatus(auditErrorMessage(401), 'error')
        submitBtn.disabled = false
        return
      }
      setStatus(error instanceof Error ? error.message : 'Polling failed.', 'error')
      if (status !== 429 && status !== 0) {
        submitBtn.disabled = false
        return
      }
      if (status === 429 && error instanceof AuditApiError && error.retryAfterSeconds) {
        nextDelayMs = auditPollDelayMs(pollIntervalMs, error.retryAfterSeconds)
      }
    }
    if (attempt + 1 >= maxPolls) {
      setStatus(`Still running after ${maxPolls} polls. Job ${jobId} — reload later or query GET /v1/audits/${jobId} via the API.`, 'error')
      submitBtn.disabled = false
      return
    }
    pollTimer = setTimeout(() => void poll(jobId, attempt + 1), nextDelayMs)
  }

  submitBtn.addEventListener('click', () => {
    void (async () => {
      const built = buildAuditRequest({
        repository: repoInput.value,
        ref: refInput.value,
        ecosystem: ecosystemSelect.value as AuditEcosystem,
        files,
        checkExternalLinks: externalToggle.checked,
      })
      if (!built.ok) {
        setStatus(built.error, 'error')
        return
      }
      submittedSkipped = [...skippedImports]
      submitBtn.disabled = true
      setStatus('Submitting codebase audit…')
      try {
        const { data } = await apiJson('/v1/audits', { method: 'POST', body: built.body })
        const result = parseAuditResult(data)
        if (!result) throw new AuditApiError('Received an invalid audit response.', 502)
        currentJobId = result.job_id
        renderResult(result)
        if (isTerminalAuditStatus(result.status)) {
          setStatus(
            `Audit ${result.job_id} ${result.status}: ${result.findings.length} finding(s).`,
            result.status === 'completed' ? 'ok' : 'error',
          )
          submitBtn.disabled = false
          return
        }
        setStatus(`Audit ${result.job_id} accepted (${result.status}) — polling…`)
        pollTimer = setTimeout(() => void poll(result.job_id, 0), pollIntervalMs)
      } catch (error) {
        if (signal.aborted || disposed) return
        submitBtn.disabled = false
        const status = error instanceof AuditApiError ? error.status : 0
        if (status === 401) renderUnauthorized()
        setStatus(error instanceof Error ? error.message : 'Audit submission failed.', 'error')
      }
    })()
  }, { signal })

  renderFileList()

  return () => {
    disposed = true
    if (pollTimer) clearTimeout(pollTimer)
    controller.abort()
    apiKeyInput.value = ''
  }
}
