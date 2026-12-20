import { createIcon, isPlainPrimaryClick } from './app-shell'
import type { ProveVerdict } from './audit-page'

export type ProofSummary = Readonly<{
  id: string
  auditId: string
  findingId: string
  verdict: ProveVerdict
  receivedAt: number
}>

const verdicts: Record<ProveVerdict, readonly [string, string]> = {
  proven: ['Proven', 'The reported behavior was confirmed.'],
  unproven: ['Unproven', 'The behavior was not confirmed. This does not rule it out.'],
  inconclusive: ['Inconclusive', 'The available evidence was not enough to decide.'],
}

function el<K extends keyof HTMLElementTagNameMap>(tag: K, text = '', cls = '') {
  const node = document.createElement(tag)
  node.className = cls
  node.textContent = text
  return node
}

export function mountProofReports(
  container: HTMLElement,
  reports: readonly ProofSummary[],
  navigate: (path: string) => void,
): void {
  const root = el('div', '', 'vf-audit-root vf-proof-root')
  const header = el('header', '', 'vf-audit-header')
  header.append(
    el('h1', 'Proof of concept'),
    el('p', 'See which audit findings were confirmed and which still need review.', 'vf-audit-subtitle'),
  )
  const split = el('div', '', 'vf-proof-split')
  const column = el('section', '', 'vf-proof-reports')
  const bar = el('div', '', 'vf-proof-bar')
  const heading = el('h2', 'Reports')
  heading.append(el('span', 'This tab', 'vf-audit-badge'))
  bar.append(heading)
  const body = el('div', '', 'vf-proof-body')
  column.append(bar, body)
  if (!reports.length) {
    const empty = el('div', '', 'vf-proof-empty')
    const mark = el('div', '', 'vf-proof-mark')
    mark.append(createIcon('poc'))
    const back = el('a', 'Open Codebase', 'vf-audit-btn')
    back.href = '/audit'
    back.addEventListener('click', (event) => {
      if (!isPlainPrimaryClick(event)) return
      event.preventDefault()
      navigate('/audit')
    })
    empty.append(mark, el('h3', 'No reports in this tab'),
      el('p', 'Verdicts appear here after you receive a PoC result in Codebase. Not every finding has a verdict.', 'vf-audit-note'),
      back)
    body.append(empty)
  } else {
    const filter = el('select', '', 'vf-audit-input')
    filter.setAttribute('aria-label', 'Filter by verdict')
    filter.append(new Option('All verdicts', ''))
    for (const [key, [label]] of Object.entries(verdicts)) filter.append(new Option(label, key))
    bar.append(filter)
    const list = el('ul', '', 'vf-proof-list')
    const none = el('p', 'No reports match this verdict.', 'vf-audit-note')
    none.setAttribute('role', 'status')
    const rows = reports.map((report) => {
      const item = el('li')
      const label = el('span', verdicts[report.verdict][0], 'vf-proof-label')
      label.dataset.verdict = report.verdict
      const ids = el('div')
      ids.append(
        el('strong', `Finding ${report.findingId}`),
        el('p', `Audit ${report.auditId}`, 'vf-audit-note'),
        el('p', `Proof ${report.id}`, 'vf-audit-note'),
      )
      const time = el('time', new Date(report.receivedAt).toLocaleString(), 'vf-audit-note')
      time.dateTime = new Date(report.receivedAt).toISOString()
      item.append(ids, label, time)
      list.append(item)
      return { item, verdict: report.verdict }
    })
    const update = () => {
      for (const { item, verdict } of rows) item.hidden = !!filter.value && filter.value !== verdict
      none.hidden = rows.some(({ item }) => !item.hidden)
    }
    filter.addEventListener('change', update)
    update()
    body.append(list, none)
  }
  const guide = el('aside', '', 'vf-proof-guide')
  guide.append(el('h2', 'Understanding verdicts'))
  for (const [key, [title, text]] of Object.entries(verdicts)) {
    const label = el('h3', title, 'vf-proof-label')
    label.dataset.verdict = key
    guide.append(label, el('p', text, 'vf-audit-note'))
  }
  guide.append(el('p', 'This tab keeps the last 50 completed reports. Unavailable sandbox requests are not reports. Refreshing or signing out clears the list.', 'vf-audit-note vf-proof-retention'))
  split.append(column, guide)
  root.append(header, split)
  container.replaceChildren(root)
}
