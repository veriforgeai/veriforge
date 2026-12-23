import {
  fetchBankStats,
  formatAcceptanceRate,
  formatBankCount,
  categoriesWithRemainder,
  outcomeCategoriesWithRemainder,
  outcomeDispositionRows,
  outcomeLanguageRow,
} from './bank-stats'
import evalResultsData from './eval-results.json'
import { observeReveals } from './motion'
import { createPublicFooter, createPublicHeader } from './public-chrome'
import { formatBenchmarkDateLabel } from './landing'

export type EvalSnapshotMeta = Readonly<{
  dated_snapshot: boolean
  live_updating: boolean
  audit_date: string
  audit_date_label: string
  model: string
  commit: string
  pr_range: string
  temperature: number
}>

export type EvalPr92Run = Readonly<{
  id: string
  label: string
  caught: number
  total: number
  bug_bank_enabled?: boolean
  citations_verified?: number
  citations_dropped?: number
  bug_bank_hints_injected?: number
  note: string
}>

export type EvalReplayRun = Readonly<{
  id: string
  label: string
  caught: number
  total: number
  regressions_on_before_caught?: number
  note: string
}>

export type EvalTsRound4Run = Readonly<{
  id: string
  label: string
  bugs_caught: number
  bugs_total: number
  traps_clean: number
  traps_total: number
  false_positives: number
  low_false_positives: number
  medium_plus_false_positives: number
}>

export type EvalRound4Language = Readonly<{
  language: string
  bugs_caught_strict: number
  bugs_caught_best_evidence: number
  bugs_total: number
  traps_clean: number
  traps_total: number
}>

export type EvalLanguageCount = Readonly<{
  language: string
  count: number
}>

export type EvalRetrievalConfig = Readonly<{
  id: string
  label: string
  recall_at_5_hits: number
  recall_at_5_total: number
  hint_hit_count: number
  hint_hit_total: number
  caught: number | null
  caught_total: number | null
  traps_clean: number | null
  traps_total: number | null
  false_positives: number | null
  retrieval_p50_ms: number
  retrieval_p95_ms: number
  production_status: string
  verdict: string
}>

export type EvalLanguageRecall = Readonly<{
  language: string
  hits: number
  total: number
}>

export type EvalFullN58Config = Readonly<{
  id: string
  label: string
  recall_at_5_hits: number
  recall_at_5_total: number
  hint_hit_count: number
  hint_hit_total: number
  retrieval_p50_ms: number
  retrieval_p95_ms: number
  per_language_recall: readonly EvalLanguageRecall[]
  delta_vs_a_pts?: number
  delta_vs_b_pts?: number
  per_language_regressions?: number
}>

export type EvalFullN58RetrievalCheck = Readonly<{
  audit_date: string
  audit_date_label: string
  indexed_bank: number
  sample_size: number
  held_out_isolated: boolean
  recall_at_25_upper_bound_hits: number
  recall_at_25_upper_bound_total: number
  per_language: readonly EvalLanguageCount[]
  configs: readonly EvalFullN58Config[]
}>

export type EvalRetrievalUpgradeBenchmark = Readonly<{
  audit_date: string
  audit_date_label: string
  model: string
  indexed_bank_at_measurement: number
  hybrid_bank_at_measurement: number
  held_out_bugs: number
  clean_traps: number
  held_out_isolated: boolean
  configs: readonly EvalRetrievalConfig[]
  full_n58_retrieval_check?: EvalFullN58RetrievalCheck
}>

export type EvalResults = Readonly<{
  schema_version: number
  snapshot: EvalSnapshotMeta
  pr92_first_catch: Readonly<{
    pr_number: number
    total_findings: number
    category: string
    bug_bank_enabled_for_first_catch: boolean
    runs: readonly EvalPr92Run[]
  }>
  held_out_replay: Readonly<{
    sample_size: number
    bug_bank_enabled: boolean
    temperature: number
    selection_method: string
    per_language: readonly EvalLanguageCount[]
    runs: readonly EvalReplayRun[]
  }>
  ts_round4_held_out: Readonly<{
    suite: string
    planted_bugs: number
    clean_traps: number
    bug_bank_enabled: boolean
    runs: readonly EvalTsRound4Run[]
  }>
  round4_fixtures: Readonly<{
    prompt_variant: string
    planted_bugs_per_language: number
    clean_traps_per_language: number
    languages: readonly EvalRound4Language[]
  }>
  dataset_counts: Readonly<{
    measurement_dataset: Readonly<{
      total_entries: number
      confirmed: number
      candidate: number
      injected_into_prompts: boolean
      contents_published: boolean
      by_language: readonly EvalLanguageCount[]
    }>
    production_bug_bank: Readonly<{
      curated_patterns: number
      languages: readonly string[]
    }>
  }>
  limits: Readonly<{
    max_files_before_truncation: number
  }>
  retrieval_upgrade_benchmark?: EvalRetrievalUpgradeBenchmark
  daily_benchmark: EvalDailyBenchmark
}>

export type EvalDailyBenchmarkMode = Readonly<{
  hints: boolean
  recall: Readonly<{
    caught: number
    total: number
    rate: number | null
    label: string
    errored: number
  }>
  trap_fp_strict: Readonly<{
    false_positives: number
    clean: number
    errored: number
    total: number
    label: string
  }>
  trap_fp_mechanism_targeted: Readonly<{
    false_positives: number
    total: number
    label: string
  }>
  total_findings: number
  latency_ms: Readonly<{
    n: number
    mean: number | null
    median: number | null
    p95: number | null
  }>
  cost: Readonly<{
    status: string
    usd: number | null
    tokens: number | null
    cases_with_usage?: number
    cases?: number
    note?: string
  }>
  adjudicated_precision?: Readonly<{
    status: string
    tp: number
    fp: number
    precision: number | null
    note?: string
  }> | null
  taxonomy: Readonly<{
    counts: Readonly<Record<string, number>>
    total_misses: number
  }>
  hint_stats?: Readonly<{
    cases_with_hints: number
    total_hints: number
    max_hints_per_case: number
  }>
}>

export type EvalDailyBenchmark = Readonly<{
  schema_version: number
  benchmark: string
  date: string
  status: string
  generated_at: string
  finalized_at: string
  freeze: Readonly<{
    date: string
    captured_at: string
    commit: string
    sample_benchmark_id: string
    sample_manifest_sha256: string
    sample_cases_sha256: string
    sample_count: number
    sample_counts: Readonly<{
      class: Readonly<Record<string, number>>
      kind: Readonly<Record<string, number>>
    }>
    bank_totals: Readonly<Record<string, number | null>>
    config: Readonly<{
      mode: string
      temperature: string | number
      single_run: boolean
      label: string
    }>
  }>
  modes: Readonly<{
    on: EvalDailyBenchmarkMode
    off?: EvalDailyBenchmarkMode
  }>
  delta: Readonly<{
    comparison: string
    previous_date: string | null
    previous_commit: string | null
    note: string
    modes: Readonly<
      Record<
        string,
        Readonly<{
          recall_caught: number
          recall_total: number
          recall_rate: number | null
          trap_fp_strict: number
          trap_fp_mechanism_targeted: number
          total_findings: number
          precision?: number | null
          precision_tp?: number | null
          precision_fp?: number | null
        }> | null
      >
    >
    bank_totals: Readonly<Record<string, number | null>>
    baseline?: Readonly<{
      label: string
      recall: string
      trap_fp_strict: string
      trap_fp_mechanism_targeted: string
      total_findings: number
      bank_totals: Readonly<Record<string, number>>
    }>
  }>
  historical?: Readonly<Record<string, unknown>> | null
  notes?: readonly string[] | null
}>

export const EVAL_RESULTS: EvalResults = evalResultsData

export function formatCount(value: number): string {
  return value.toLocaleString('en-US')
}

export function formatPercent(numerator: number, denominator: number): string {
  if (denominator <= 0) return '0%'
  const pct = (numerator / denominator) * 100
  if (Number.isInteger(pct)) return `${pct}%`
  return `${pct.toFixed(1)}%`
}

export function formatRatio(numerator: number, denominator: number): string {
  return `${numerator}/${denominator}`
}

export function formatRatioWithPercent(numerator: number, denominator: number): string {
  return `${formatRatio(numerator, denominator)} (${formatPercent(numerator, denominator)})`
}

export function computeStrictPrecision(bugsCaught: number, falsePositives: number): Readonly<{
  numerator: number
  denominator: number
  percent: string
}> {
  const denominator = bugsCaught + falsePositives
  return {
    numerator: bugsCaught,
    denominator,
    percent: formatPercent(bugsCaught, denominator),
  }
}

export type EvalHeadlineStat = Readonly<{
  id: string
  kicker: string
  value: string
  sub: string
  label: string
  highlighted?: boolean
}>

export function buildEvalHeadlineStats(data: EvalResults): readonly EvalHeadlineStat[] {
  const prBefore = data.pr92_first_catch.runs.find((r) => r.id === 'before')
  const prCli = data.pr92_first_catch.runs.find((r) => r.id === 'after-cli-context')
  const replayBefore = data.held_out_replay.runs.find((r) => r.id === 'before')
  const replayRun1 = data.held_out_replay.runs.find((r) => r.id === 'after-run-1')
  const replayRun2 = data.held_out_replay.runs.find((r) => r.id === 'after-run-2')
  const tsRun2 = data.ts_round4_held_out.runs.find((r) => r.id === 'after-run-2')
  const tsRun2Precision = tsRun2
    ? computeStrictPrecision(tsRun2.bugs_caught, tsRun2.false_positives)
    : undefined

  return [
    {
      id: 'pr92-cli',
      kicker: `PR #${data.pr92_first_catch.pr_number} · CLI + REPO CONTEXT`,
      value: prCli ? formatRatio(prCli.caught, prCli.total) : '—',
      sub: prCli
        ? `${formatPercent(prCli.caught, prCli.total)} recall${prBefore ? ` (from ${formatRatio(prBefore.caught, prBefore.total)})` : ''}`
        : '',
      label:
        prCli?.citations_verified !== undefined && prCli.citations_dropped !== undefined
          ? `Bug bank OFF; ${prCli.citations_verified} citations verified, ${prCli.citations_dropped} dropped.`
          : 'First-catch recall with bug bank OFF.',
      highlighted: true,
    },
    {
      id: 'held-out-replay',
      kicker: `HELD-OUT REPLAY · N=${data.held_out_replay.sample_size}`,
      value:
        replayBefore && replayRun1
          ? `${formatRatio(replayBefore.caught, replayBefore.total)} → ${formatRatio(replayRun1.caught, replayRun1.total)}`
          : '—',
      sub:
        replayBefore && replayRun1 && replayRun2
          ? `${formatRatio(replayRun2.caught, replayRun2.total)} (${formatPercent(replayRun2.caught, replayRun2.total)}) run 2 · ${formatPercent(replayBefore.caught, replayBefore.total)} → ${formatPercent(replayRun1.caught, replayRun1.total)}`
          : '',
      label: 'Stratified replay across Go, TS, Python, and Rust (bug bank OFF).',
    },
    {
      id: 'ts-round4-bugs',
      kicker: `${data.ts_round4_held_out.suite.toUpperCase()} · HELD-OUT`,
      value: tsRun2 ? formatRatio(tsRun2.bugs_caught, tsRun2.bugs_total) : '—',
      sub: tsRun2Precision
        ? `Planted bugs · ${tsRun2Precision.percent} (${formatRatio(tsRun2Precision.numerator, tsRun2Precision.denominator)}) strict precision in run 2`
        : '',
      label: tsRun2
        ? `${formatRatio(tsRun2.traps_clean, tsRun2.traps_total)} traps clean in run 2 (${tsRun2.low_false_positives} low-severity FP, ${tsRun2.medium_plus_false_positives} med+ FP).`
        : '',
    },
    {
      id: 'measurement-confirmed',
      kicker: 'MEASUREMENT DATASET',
      value: `${data.dataset_counts.measurement_dataset.confirmed}`,
      sub: `Confirmed (${data.dataset_counts.measurement_dataset.total_entries} total · ${data.dataset_counts.measurement_dataset.candidate} candidate)`,
      label: 'Held-out entries across Go, TypeScript, Rust, and Python — never injected into prompts.',
    },
  ] as const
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

type EvalTableRow = Readonly<{
  cells: readonly string[]
  className?: string
}>

function createTable(
  headers: readonly string[],
  rows: readonly (readonly string[] | EvalTableRow)[],
  nowrapColumns: readonly number[] = [],
): HTMLElement {
  const nowrapSet = new Set(nowrapColumns)
  const wrap = el('div', undefined, 'vf-eval-table-wrap')
  const table = el('table', undefined, 'vf-eval-table')

  const thead = el('thead')
  const headRow = el('tr')
  for (const heading of headers) {
    headRow.append(el('th', heading))
  }
  thead.append(headRow)

  const tbody = el('tbody')
  for (const row of rows) {
    const cells = Array.isArray(row) ? row : (row as EvalTableRow).cells
    const rowClass = Array.isArray(row) ? undefined : (row as EvalTableRow).className
    const tr = el('tr', undefined, rowClass)
    cells.forEach((cell, idx) => {
      const classes: string[] = []
      if (idx === 0) classes.push('vf-eval-td-cap')
      if (nowrapSet.has(idx)) classes.push('vf-eval-td-nowrap')
      const td = el('td', cell, classes.length > 0 ? classes.join(' ') : undefined)
      td.dataset.label = headers[idx] ?? ''
      tr.append(td)
    })
    tbody.append(tr)
  }

  table.append(thead, tbody)
  wrap.append(table)
  return wrap
}

function formatPr92RunDetails(run: EvalPr92Run): string {
  const parts: string[] = [run.note]
  if (run.citations_verified !== undefined && run.citations_dropped !== undefined) {
    parts.push(`citations verified ${run.citations_verified} / dropped ${run.citations_dropped}`)
  }
  if (run.bug_bank_hints_injected !== undefined) {
    parts.push(`${run.bug_bank_hints_injected} bug-bank hints injected for this diff`)
  }
  return parts.join(' · ')
}

function formatReplayRunDetails(run: EvalReplayRun): string {
  if (run.regressions_on_before_caught !== undefined) {
    return `${run.note} · ${run.regressions_on_before_caught} regressions on before-caught entries`
  }
  return run.note
}

function formatTsRound4FalsePositives(run: EvalTsRound4Run): string {
  if (run.false_positives === 0) {
    return '0 false positives'
  }
  return `${run.low_false_positives} low-severity false positive (${run.medium_plus_false_positives} medium/high/critical)`
}

function formatRound4BugCell(lang: EvalRound4Language): string {
  if (lang.bugs_caught_strict === lang.bugs_caught_best_evidence) {
    return formatRatioWithPercent(lang.bugs_caught_strict, lang.bugs_total)
  }
  return `${formatRatio(lang.bugs_caught_strict, lang.bugs_total)} strict (${formatPercent(lang.bugs_caught_strict, lang.bugs_total)}) · ${formatRatio(lang.bugs_caught_best_evidence, lang.bugs_total)} best-evidence (${formatPercent(lang.bugs_caught_best_evidence, lang.bugs_total)})`
}

export function formatRound4Note(lang: EvalRound4Language, data: EvalResults): string {
  if (lang.language === 'TypeScript') {
    const run2 = data.ts_round4_held_out.runs.find((r) => r.id === 'after-run-2')
    if (run2) {
      const precision = computeStrictPrecision(run2.bugs_caught, run2.false_positives)
      return `Matches before and after run 1; after run 2 (final deployed) scored ${formatRatio(run2.traps_clean, run2.traps_total)} traps clean with ${run2.low_false_positives} low-severity FP (${precision.percent} strict precision, ${formatRatio(precision.numerator, precision.denominator)})`
    }
  }
  if (lang.bugs_caught_strict < lang.bugs_caught_best_evidence) {
    return `${formatRatio(lang.bugs_caught_strict, lang.bugs_total)} strict location; ${formatRatio(lang.bugs_caught_best_evidence, lang.bugs_total)} best-evidence location`
  }
  if (lang.bugs_caught_strict === lang.bugs_total && lang.traps_clean === lang.traps_total) {
    return 'All planted bugs caught and all clean traps clean'
  }
  return `${formatRatio(lang.bugs_caught_strict, lang.bugs_total)} planted bugs caught; ${formatRatio(lang.traps_clean, lang.traps_total)} clean traps clean`
}

export function buildRound4TableRows(data: EvalResults): readonly EvalTableRow[] {
  const languageRows: EvalTableRow[] = data.round4_fixtures.languages.map((lang) => ({
    cells: [
      lang.language,
      formatRound4BugCell(lang),
      formatRatioWithPercent(lang.traps_clean, lang.traps_total),
      formatRound4Note(lang, data),
    ],
  }))

  const hasPythonInRound4 = data.round4_fixtures.languages.some(
    (lang) => lang.language.toLowerCase() === 'python',
  )
  if (!hasPythonInRound4) {
    const replayPython =
      data.held_out_replay.per_language.find((l) => l.language.toLowerCase() === 'python')?.count ?? 0
    const datasetPython =
      data.dataset_counts.measurement_dataset.by_language.find(
        (l) => l.language.toLowerCase() === 'python',
      )?.count ?? 0
    languageRows.push({
      className: 'is-scope-note',
      cells: [
        'Python',
        'Held-out suite',
        'Held-out suite',
        `Covered in Section 03 n=${data.held_out_replay.sample_size} held-out replay (${replayPython} Python entries) and Section 05 measurement dataset (${datasetPython} Python entries) — not part of the ${data.round4_fixtures.languages.length}-language Round 4 synthetic trap set`,
      ],
    })
  }

  return languageRows
}

export function formatLatencyPairMs(p50Ms: number, p95Ms: number): string {
  const fmt = (ms: number): string => {
    if (ms >= 1000) return `${(ms / 1000).toFixed(1)}s`
    if (ms < 10 && !Number.isInteger(ms)) return `${ms.toFixed(1)}ms`
    return `${Math.round(ms)}ms`
  }
  return `${fmt(p50Ms)} / ${fmt(p95Ms)}`
}

export function buildFullN58TableRows(
  check: EvalFullN58RetrievalCheck,
): readonly EvalTableRow[] {
  return check.configs.map((cfg) => {
    const langBreakdown = cfg.per_language_recall
      .map((item) => `${item.language} ${formatRatio(item.hits, item.total)}`)
      .join(' · ')
    const deltaNote =
      cfg.delta_vs_a_pts !== undefined && cfg.delta_vs_b_pts !== undefined
        ? ` (+${cfg.delta_vs_a_pts.toFixed(1)} pts vs A, +${cfg.delta_vs_b_pts.toFixed(1)} pts vs B, ${cfg.per_language_regressions ?? 0} regressions)`
        : ''
    return {
      className: cfg.id === 'B+Hybrid' ? 'is-highlighted' : undefined,
      cells: [
        cfg.label,
        `${formatRatioWithPercent(cfg.recall_at_5_hits, cfg.recall_at_5_total)}${deltaNote}`,
        formatRatioWithPercent(cfg.hint_hit_count, cfg.hint_hit_total),
        formatLatencyPairMs(cfg.retrieval_p50_ms, cfg.retrieval_p95_ms),
        langBreakdown,
      ],
    }
  })
}

export function buildRetrievalUpgradeTableRows(
  benchmark: EvalRetrievalUpgradeBenchmark,
): readonly EvalTableRow[] {
  return benchmark.configs.map((cfg) => {
    const caughtCell =
      cfg.caught !== null && cfg.caught_total !== null
        ? formatRatioWithPercent(cfg.caught, cfg.caught_total)
        : '— (retrieval eval)'
    const precisionCell =
      cfg.caught !== null &&
      cfg.traps_clean !== null &&
      cfg.traps_total !== null &&
      cfg.false_positives !== null
        ? `${computeStrictPrecision(cfg.caught, cfg.false_positives).percent} (${formatRatio(cfg.traps_clean, cfg.traps_total)} traps, ${cfg.false_positives} FP)`
        : '— (0 regressions)'
    return {
      className: cfg.production_status === 'ON' ? 'is-highlighted' : undefined,
      cells: [
        cfg.label,
        formatRatioWithPercent(cfg.recall_at_5_hits, cfg.recall_at_5_total),
        formatRatioWithPercent(cfg.hint_hit_count, cfg.hint_hit_total),
        caughtCell,
        precisionCell,
        formatLatencyPairMs(cfg.retrieval_p50_ms, cfg.retrieval_p95_ms),
        `${cfg.production_status} — ${cfg.verdict}`,
      ],
    }
  })
}

export const DAILY_BENCHMARK_TAXONOMY_LABELS: Readonly<Record<string, string>> = {
  category_bank_gap: 'category bank gap',
  retrieval_hint_not_selected: 'retrieval hint not selected',
  hint_selected_but_dismissed: 'hint selected but dismissed',
  context_file_incomplete: 'context file incomplete',
  deterministic_checker_missing: 'deterministic checker missing',
  trap_discipline_over_suppressed: 'trap discipline over-suppressed',
  other: 'other',
}

function formatLatencyMsValue(ms: number | null): string {
  if (ms === null || ms === undefined) return '—'
  if (ms >= 1000) return `${(ms / 1000).toFixed(1)}s`
  return `${Math.round(ms)}ms`
}

export function formatDailyLatencyMs(latency: EvalDailyBenchmarkMode['latency_ms']): string {
  if (!latency || !latency.n) return '—'
  return `${formatLatencyMsValue(latency.mean)} mean · ${formatLatencyMsValue(latency.median)} median · ${formatLatencyMsValue(latency.p95)} p95`
}

export function formatDailyCost(cost: EvalDailyBenchmarkMode['cost']): string {
  if (!cost || cost.status !== 'measured' || cost.usd === null || cost.usd === undefined) return 'not measured'
  const usd = cost.usd < 0.01 ? `$${cost.usd.toFixed(4)}` : `$${cost.usd.toFixed(2)}`
  const tokens = cost.tokens === null || cost.tokens === undefined ? '' : ` (${formatCount(cost.tokens)} tokens)`
  return `${usd}${tokens}`
}

export function formatDailyAdjudicatedPrecision(mode: EvalDailyBenchmarkMode | undefined): string {
  const adj = mode?.adjudicated_precision
  if (!adj || adj.status !== 'adjudicated' || adj.precision === null || adj.precision === undefined) {
    return '— (not adjudicated)'
  }
  const total = adj.tp + adj.fp
  return `${formatPercent(adj.tp, total)} (${formatRatio(adj.tp, total)} findings)`
}

function signedDelta(value: number | null | undefined): string {
  if (value === null || value === undefined) return '—'
  if (value === 0) return '0'
  return value > 0 ? `+${value}` : `${value}`
}

export function buildDailyBenchmarkTableRows(data: EvalResults): readonly (readonly string[])[] {
  const daily = data.daily_benchmark
  const on = daily.modes.on
  const onMisses = on.recall.total - on.recall.caught
  const sampleCount = daily.freeze.sample_count
  const onHintCell = on.hint_stats
    ? `${on.hint_stats.cases_with_hints} / ${sampleCount} cases with hints (${on.hint_stats.total_hints} total, max ${on.hint_stats.max_hints_per_case} per case)`
    : '—'
  return [
    [
      'Known bugs caught (recall)',
      `${on.recall.caught} / ${on.recall.total} (${formatPercent(on.recall.caught, on.recall.total)})`,
    ],
    ['Trap false positives (strict)', `${on.trap_fp_strict.false_positives} / ${on.trap_fp_strict.total}`],
    [
      'Trap false positives (mechanism-targeted)',
      `${on.trap_fp_mechanism_targeted.false_positives} / ${on.trap_fp_mechanism_targeted.total}`,
    ],
    ['Total findings', `${on.total_findings}`],
    ['Missed known bugs', `${onMisses}`],
    ['Adjudicated precision', formatDailyAdjudicatedPrecision(on)],
    ['Latency per review', formatDailyLatencyMs(on.latency_ms)],
    ['Reviewer cost (metered)', formatDailyCost(on.cost)],
    ['Hints delivered', onHintCell],
  ]
}

export function buildDailyBenchmarkTaxonomyLine(mode: EvalDailyBenchmarkMode): string {
  const counts = mode.taxonomy?.counts ?? {}
  const parts = Object.entries(counts)
    .filter(([, count]) => typeof count === 'number' && count > 0)
    .map(([cls, count]) => `${DAILY_BENCHMARK_TAXONOMY_LABELS[cls] ?? cls} ×${count}`)
  if (parts.length === 0) return 'none'
  return parts.join(', ')
}

function signedPoints(value: number | null | undefined): string {
  if (value === null || value === undefined) return '—'
  const pts = value * 100
  const fixed = pts.toFixed(1)
  return pts > 0 ? `+${fixed} pts` : `${fixed} pts`
}

export function buildDailyBenchmarkDeltaLine(data: EvalResults): string {
  const delta = data.daily_benchmark.delta
  if (delta.comparison === 'previous_dated_run') {
    const on = delta.modes.on
    if (!on) return ''
    return `Delta vs the previous bank-ON dated result (${delta.previous_date}): recall ${signedDelta(on.recall_caught)} caught (${signedPoints(on.recall_rate)}), trap FP strict ${signedDelta(on.trap_fp_strict)}, mechanism-targeted ${signedDelta(on.trap_fp_mechanism_targeted)}, adjudicated precision ${signedPoints(on.precision)}, findings ${signedDelta(on.total_findings)}; bank totals bug ${signedDelta(delta.bank_totals.bug)}, security ${signedDelta(delta.bank_totals.security)}, outcome ${signedDelta(delta.bank_totals.outcome)}.`
  }
  if (delta.comparison === 'incompatible_sample') {
    return `No delta vs ${delta.previous_date ?? 'the previous dated result'}: that result used a different frozen sample.`
  }
  return 'First published bank-ON daily result: no previous bank-ON dated result to compare yet.'
}

export type EvalCalibrationRound = Readonly<{
  round: string
  sample: string
  knownBugsCaught: string
  cleanCasesFlagged: string
  precision: string
}>

export const EVAL_CALIBRATION_ROUNDS: readonly EvalCalibrationRound[] = [
  { round: 'r25', sample: 'Frozen', knownBugsCaught: '12 / 12', cleanCasesFlagged: '1 / 10', precision: '91.3%' },
  { round: 'r25', sample: 'Bank-needed', knownBugsCaught: '15 / 15', cleanCasesFlagged: '0 / 15', precision: '98.4%' },
  { round: 'r26', sample: 'Frozen', knownBugsCaught: '12 / 12', cleanCasesFlagged: '0 / 10', precision: '100%' },
  { round: 'r26', sample: 'Bank-needed', knownBugsCaught: '15 / 15', cleanCasesFlagged: '0 / 15', precision: '98.4%' },
  { round: 'r27', sample: 'Frozen', knownBugsCaught: '12 / 12', cleanCasesFlagged: '1 / 10', precision: '100%' },
  { round: 'r27', sample: 'Bank-needed', knownBugsCaught: '15 / 15', cleanCasesFlagged: '0 / 15', precision: '96.7%' },
] as const

export function buildCalibrationBenchmarkTableRows(): readonly (readonly string[])[] {
  return EVAL_CALIBRATION_ROUNDS.map((row) => [
    row.round,
    row.sample,
    row.knownBugsCaught,
    row.cleanCasesFlagged,
    row.precision,
  ])
}

export type MountEvalOptions = Readonly<{
  onNavigate?: (path: string) => void
  fetchImpl?: typeof fetch
  probeHealth?: boolean
  data?: EvalResults
}>

export function mountEvalPage(
  root: HTMLElement,
  options: MountEvalOptions = {},
): () => void {
  const data = options.data ?? EVAL_RESULTS
  document.title = 'Evaluation Results — MergeVet'

  const controller = new AbortController()
  const { signal } = controller

  const wrapper = el('div', undefined, 'vf-landing-root vf-eval-root')
  const header = createPublicHeader({
    activePath: '/eval',
    signal,
    onNavigate: options.onNavigate,
  })

  const main = el('main', undefined, 'vf-landing-main vf-eval-main')

  // 1. Hero + Snapshot Banner + Headline Stat Cards
  const hero = el('section', undefined, 'vf-pricing-hero')
  const heroContainer = el('div', undefined, 'vf-landing-container')
  const heroInner = el('div', undefined, 'vf-pricing-hero-inner')
  heroInner.append(
    el('p', 'EVALUATION SNAPSHOT', 'vf-landing-eyebrow'),
    el('h1', 'Measured recall, precision, and variance.'),
    el(
      'p',
      `Dated audit snapshot from ${data.snapshot.audit_date_label} on model ${data.snapshot.model}, measured at commit ${data.snapshot.commit} (${data.snapshot.pr_range}). All first-catch recall measurements were run with the production bug bank OFF.`,
      'vf-landing-lead',
    ),
  )

  const snapshotBanner = el('div', undefined, 'vf-pricing-status-banner')
  snapshotBanner.setAttribute('role', 'note')
  snapshotBanner.append(
    el('span', 'DATED SNAPSHOT', 'vf-pricing-status-badge'),
    el(
      'p',
      `These numbers are dated snapshot measurements recorded on ${data.snapshot.audit_date_label} at commit ${data.snapshot.commit} (${data.snapshot.pr_range}) — not live-updating telemetry. Both post-change replay runs are reported to show real temperature-${data.snapshot.temperature} variance.`,
    ),
  )

  const metaStrip = el('div', undefined, 'vf-eval-meta-strip')
  const metaItems: readonly (readonly [string, string])[] = [
    ['Audit', data.snapshot.audit_date_label],
    ['Model', data.snapshot.model],
    ['Commit', `${data.snapshot.commit} (${data.snapshot.pr_range})`],
    ['First-catch bug bank', data.pr92_first_catch.bug_bank_enabled_for_first_catch ? 'ON' : 'OFF'],
    ['Temperature', String(data.snapshot.temperature)],
  ]
  for (const [label, value] of metaItems) {
    const pill = el('span', undefined, 'vf-eval-meta-pill')
    pill.append(document.createTextNode(`${label}: `), el('strong', value))
    metaStrip.append(pill)
  }

  heroInner.append(snapshotBanner, metaStrip)
  heroContainer.append(heroInner)

  const statGrid = el('div', undefined, 'vf-eval-stat-grid')
  const headlineStats = buildEvalHeadlineStats(data)
  headlineStats.forEach((stat, idx) => {
    const card = el(
      'article',
      undefined,
      `vf-eval-stat-card${stat.highlighted ? ' is-highlighted' : ''}`,
    )
    card.dataset.reveal = ''
    card.style.setProperty('--stagger-index', String(idx))
    card.append(
      el('span', stat.kicker, 'vf-eval-stat-kicker'),
      el('strong', stat.value, 'vf-eval-stat-value'),
      el('span', stat.sub, 'vf-eval-stat-sub'),
      el('p', stat.label, 'vf-eval-stat-label'),
    )
    statGrid.append(card)
  })
  heroContainer.append(statGrid)
  hero.append(heroContainer)

  // 2. Section 01: Daily benchmark (bank ON only)
  const daily = data.daily_benchmark
  const dailyLabel = formatBenchmarkDateLabel(daily.date)
  const dailyCounts = daily.freeze.sample_counts
  const dailySection = el('section', undefined, 'vf-pricing-section vf-pricing-section-border')
  const dailyContainer = el('div', undefined, 'vf-landing-container')
  const dailyHead = el('div', undefined, 'vf-landing-section-head')
  dailyHead.dataset.reveal = ''
  dailyHead.append(
    el('p', `01 / DAILY BENCHMARK · ${dailyLabel.toUpperCase()}`, 'vf-landing-eyebrow'),
    el('h2', `Daily benchmark — bank ON, ${dailyLabel}`),
    el(
      'p',
      `A frozen ${daily.freeze.sample_count}-case sample (${dailyCounts.class.buggy} known bugs and ${dailyCounts.class.trap} clean-code traps; ${dailyCounts.kind.bug} bug, ${dailyCounts.kind.security} security, ${dailyCounts.kind.trap} trap) runs through the configured reviewer once on the same date in the bank-ON product configuration, with Bug Pattern hints delivered. Single run per case — these are point measurements, not averaged scores.`,
      'vf-landing-lead',
    ),
  )
  dailyContainer.append(
    dailyHead,
    createTable(['Metric', 'Bank ON'], buildDailyBenchmarkTableRows(data), [1]),
    el(
      'p',
      `Misses by cause (bank ON): ${buildDailyBenchmarkTaxonomyLine(daily.modes.on)}. Each missed known bug gets one primary cause in the frozen misses taxonomy.`,
      'vf-eval-note',
    ),
    el(
      'p',
      'Adjudicated precision comes from blind adjudication of every finding reported in the bank-ON run; until every finding has a verdict, precision is reported as not adjudicated.',
      'vf-eval-note',
    ),
  )
  const dailyDeltaLine = buildDailyBenchmarkDeltaLine(data)
  if (dailyDeltaLine) dailyContainer.append(el('p', dailyDeltaLine, 'vf-eval-note'))
  const dailyResultLink = el('a', `Dated result JSON (${daily.date}) ↗`, 'vf-landing-inline-link')
  dailyResultLink.href = `/benchmarks/daily/${daily.date}.json`
  dailyResultLink.target = '_blank'
  dailyResultLink.rel = 'noopener noreferrer'
  const dailyFreeze = el('p', undefined, 'vf-eval-note')
  dailyFreeze.append(
    document.createTextNode(
      `Freeze: ${dailyLabel} · commit ${daily.freeze.commit.slice(0, 8)} · Bug Patterns Bank ${formatBankCount(daily.freeze.bank_totals.bug ?? 0)} · Security Patterns Bank ${formatBankCount(daily.freeze.bank_totals.security ?? 0)} · Outcome Bank ${formatBankCount(daily.freeze.bank_totals.outcome ?? 0)} · Hard negatives ${daily.freeze.bank_totals.hard_negative == null ? "not reported" : formatBankCount(daily.freeze.bank_totals.hard_negative)} · manifest sha256 ${daily.freeze.sample_manifest_sha256} · single run per case. `,
    ),
    dailyResultLink,
  )
  dailyContainer.append(
    dailyFreeze,
    el(
      'p',
      `Earlier history: the ${data.snapshot.audit_date_label} held-out replay (${data.held_out_replay.runs.length} dated runs) used a different ${data.held_out_replay.sample_size}-case sample. It stays below as dated history and is not compared as a same-sample delta.`,
      'vf-eval-note',
    ),
  )
  dailySection.append(dailyContainer)

  // 2b. Section 01B: Clean-twin calibration benchmark (bank ON only)
  const calibrationSection = el('section', undefined, 'vf-pricing-section vf-pricing-section-border')
  const calibrationContainer = el('div', undefined, 'vf-landing-container')
  const calibrationHead = el('div', undefined, 'vf-landing-section-head')
  calibrationHead.dataset.reveal = ''
  calibrationHead.append(
    el('p', '01B / CALIBRATION BENCHMARK · 22 DEC 2026', 'vf-landing-eyebrow'),
    el('h2', 'Clean-twin calibration — bank ON, three stable rounds'),
    el(
      'p',
      'Clean-twin sample v2.1 pairs known-bug cases with clean twins: the frozen sample has 12 known bugs and 10 clean cases, and the bank-needed sample has 15 known bugs and 15 clean cases. The Bug Patterns Bank was on in every round. Every finding on a clean twin counts as a false alarm, clean-code cases are counted separately from precision, and precision is adjudicated on findings from known-bug cases.',
      'vf-landing-lead',
    ),
  )
  calibrationContainer.append(
    calibrationHead,
    createTable(
      ['Round', 'Sample', 'Known bugs caught', 'Clean-code cases flagged', 'Precision'],
      buildCalibrationBenchmarkTableRows(),
      [2, 3, 4],
    ),
    el(
      'p',
      'Totals across r25–r27: 81 / 81 known bugs caught, 2 / 75 clean-code cases flagged, and 91.3–100% precision across both samples and all three rounds. No bank-off result is displayed for this calibration.',
      'vf-eval-note',
    ),
    el(
      'p',
      'External check, 23 Dec 2026: the internal numbers above are not real-world pull-request precision. On 10 random public pull requests from other repositories, review produced 8 findings on changed lines: 1 verified security bug, strict true-bug precision 1 / 8, and 4 / 8 including true low-severity hardening advice. Low-severity hardening suggestions are now labelled separately and never counted as PR review findings.',
      'vf-eval-note',
    ),
    el(
      'p',
      'Python calibration loop, 23 Dec 2026: eight rounds of fresh random public Python pull requests (15, 15, 20, 30, 40, 60, 80 and 98 PRs; no PR reused), every changed-line finding adjudicated manually against head source. Strict true-bug precision per round: 0 / 9, 2 / 6, 0 / 6, 2 / 18, 3 / 7, 6 / 12, 5 / 19 and 12 / 34 (35.3% on the largest round). From round 5, low/info findings sit in a separate visible hardening bucket and are not counted as PR findings, so later denominators are medium-or-higher findings only; round 5 also contained a deliberate demo-regression PR supplying 2 of its 3 true bugs. The 90% external-precision target is not met yet; calibration continues.',
      'vf-eval-note',
    ),
  )
  calibrationSection.append(calibrationContainer)

  // 3. Section 02: PR #92 First-Catch Recall
  const pr92Section = el('section', undefined, 'vf-pricing-section vf-pricing-section-border')
  const pr92Container = el('div', undefined, 'vf-landing-container')
  const pr92Head = el('div', undefined, 'vf-landing-section-head')
  pr92Head.dataset.reveal = ''
  pr92Head.append(
    el('p', `02 / PR #${data.pr92_first_catch.pr_number} RECALL`, 'vf-landing-eyebrow'),
    el('h2', `PR #${data.pr92_first_catch.pr_number} before & after first-catch recall`),
    el(
      'p',
      `Measured against ${data.pr92_first_catch.total_findings} real ${data.pr92_first_catch.category}. First-catch runs kept the bug bank OFF so improvements reflect reviewer and context changes rather than hint replay.`,
    ),
  )

  const pr92Table = createTable(
    ['Configuration', 'Caught', 'Recall', 'Verification & Context'],
    data.pr92_first_catch.runs.map((run) => [
      run.label,
      formatRatio(run.caught, run.total),
      formatPercent(run.caught, run.total),
      formatPr92RunDetails(run),
    ]),
    [1, 2],
  )
  pr92Container.append(pr92Head, pr92Table)
  pr92Section.append(pr92Container)

  // 4. Section 03: Held-out Measurement Bank Replay (Stratified n=12)
  const replaySection = el('section', undefined, 'vf-pricing-section vf-pricing-section-border')
  const replayContainer = el('div', undefined, 'vf-landing-container')
  const replayHead = el('div', undefined, 'vf-landing-section-head')
  replayHead.dataset.reveal = ''
  const replayLangBreakdown = data.held_out_replay.per_language
    .map((item) => `${item.count} ${item.language}`)
    .join(', ')
  replayHead.append(
    el('p', `03 / HELD-OUT REPLAY (N=${data.held_out_replay.sample_size})`, 'vf-landing-eyebrow'),
    el('h2', `Stratified n=${data.held_out_replay.sample_size} held-out replay`),
    el(
      'p',
      `Stratified across ${replayLangBreakdown}. ${data.held_out_replay.selection_method}. Bug bank OFF for all runs.`,
    ),
  )

  const replayTable = createTable(
    ['Run', 'Caught', 'Recall', 'Notes'],
    data.held_out_replay.runs.map((run) => [
      run.label,
      formatRatio(run.caught, run.total),
      formatPercent(run.caught, run.total),
      formatReplayRunDetails(run),
    ]),
    [1, 2],
  )

  const run1 = data.held_out_replay.runs.find((r) => r.id === 'after-run-1')
  const run2 = data.held_out_replay.runs.find((r) => r.id === 'after-run-2')
  const varianceNote = el('div', undefined, 'vf-eval-note')
  const varianceP = el('p')
  varianceP.append(
    el('strong', 'Run-to-run variance note: '),
    document.createTextNode(
      run1 && run2
        ? `Both post-change runs are shown side by side (${formatRatioWithPercent(run1.caught, run1.total)} in run 1 vs ${formatRatioWithPercent(run2.caught, run2.total)} in run 2 on the final deployed build). Variance between identical replays reflects model sampling nondeterminism at temperature ${data.held_out_replay.temperature}. Run 2 had ${run2.regressions_on_before_caught ?? 0} regressions on entries caught before the change.`
        : `Variance reflects model sampling nondeterminism at temperature ${data.held_out_replay.temperature}.`,
    ),
  )
  varianceNote.append(varianceP)

  replayContainer.append(replayHead, replayTable, varianceNote)
  replaySection.append(replayContainer)

  // 5. Section 04: Round 4 Fixture Sets & ts-round4 Held-out Variance
  const round4Section = el('section', undefined, 'vf-pricing-section vf-pricing-section-border')
  const round4Container = el('div', undefined, 'vf-landing-container')
  const round4Head = el('div', undefined, 'vf-landing-section-head')
  round4Head.dataset.reveal = ''
  round4Head.append(
    el('p', '04 / ROUND 4 FIXTURES & TRAPS', 'vf-landing-eyebrow'),
    el('h2', 'Per-language Round 4 sets & ts-round4 variance'),
    el(
      'p',
      `The Round 4 synthetic trap suite covers ${data.round4_fixtures.languages.map((l) => l.language).join(', ')} (${data.round4_fixtures.planted_bugs_per_language} planted bugs and ${data.round4_fixtures.clean_traps_per_language} clean traps per language under the ${data.round4_fixtures.prompt_variant}); Python is evaluated in Section 03's stratified held-out replay. Clean traps are scored strictly: any finding on a clean trap counts against precision.`,
    ),
  )

  const round4Table = createTable(
    ['Language', 'Planted Bugs', 'Clean Traps', 'Notes'],
    buildRound4TableRows(data),
    [2],
  )

  const tsSubhead = el(
    'h3',
    `${data.ts_round4_held_out.suite} held-out before/after runs`,
    'vf-eval-subhead',
  )
  const tsSubcopy = el(
    'p',
    `${data.ts_round4_held_out.planted_bugs} planted bugs + ${data.ts_round4_held_out.clean_traps} clean traps, bug bank OFF. Both post-change runs are reported to expose trap variance.`,
    'vf-eval-subcopy',
  )

  const tsTable = createTable(
    ['Run', 'Planted Bugs', 'Clean Traps', 'Strict Precision', 'False Positives'],
    data.ts_round4_held_out.runs.map((run) => {
      const precision = computeStrictPrecision(run.bugs_caught, run.false_positives)
      return [
        run.label,
        formatRatioWithPercent(run.bugs_caught, run.bugs_total),
        formatRatioWithPercent(run.traps_clean, run.traps_total),
        `${precision.percent} (${formatRatio(precision.numerator, precision.denominator)})`,
        formatTsRound4FalsePositives(run),
      ]
    }),
    [1, 2, 3],
  )

  round4Container.append(round4Head, round4Table, tsSubhead, tsSubcopy, tsTable)
  round4Section.append(round4Container)

  // 5. Section 04: Dataset & Production Bug Bank Counts + Strict Bank Split
  const datasetSection = el('section', undefined, 'vf-pricing-section vf-pricing-section-border')
  const datasetContainer = el('div', undefined, 'vf-landing-container')
  const datasetHead = el('div', undefined, 'vf-landing-section-head')
  datasetHead.dataset.reveal = ''
  datasetHead.append(
    el('p', '05 / DATASET & BANK SPLIT', 'vf-landing-eyebrow'),
    el('h2', 'Aggregate counts and strict prompt isolation'),
    el(
      'p',
      'Only aggregate dataset counts are published. Held-out measurement entries are kept strictly separate from the production bug bank.',
    ),
  )

  const countGrid = el('div', undefined, 'vf-eval-card-grid')

  const measurementCard = el('article', undefined, 'vf-eval-card')
  measurementCard.dataset.reveal = ''
  measurementCard.append(
    el('span', 'HELD-OUT MEASUREMENT DATASET', 'vf-eval-stat-kicker'),
    el('h3', `${data.dataset_counts.measurement_dataset.total_entries} aggregate entries`),
    el(
      'p',
      `${data.dataset_counts.measurement_dataset.confirmed} confirmed and ${data.dataset_counts.measurement_dataset.candidate} candidate entries across ${data.dataset_counts.measurement_dataset.by_language.length} languages. Entry contents and identifiers are never published.`,
    ),
  )
  const measurementKv = el('ul', undefined, 'vf-eval-kv-list')
  const measurementRows: readonly (readonly [string, string])[] = [
    ['Total entries', String(data.dataset_counts.measurement_dataset.total_entries)],
    ['Confirmed / candidate', `${data.dataset_counts.measurement_dataset.confirmed} confirmed · ${data.dataset_counts.measurement_dataset.candidate} candidate`],
    ...data.dataset_counts.measurement_dataset.by_language.map(
      (entry) => [entry.language, String(entry.count)] as const,
    ),
  ]
  for (const [k, v] of measurementRows) {
    const li = el('li')
    li.append(el('span', k), el('strong', v))
    measurementKv.append(li)
  }
  measurementCard.append(measurementKv)

  const bankCard = el('article', undefined, 'vf-eval-card')
  bankCard.dataset.reveal = ''
  bankCard.style.setProperty('--stagger-index', '1')
  const bank = data.dataset_counts.production_bug_bank
  bankCard.append(
    el('span', 'PRODUCTION BUG PATTERNS BANK (CURRENT)', 'vf-eval-stat-kicker'),
    el('h3', `${formatCount(bank.curated_patterns)} curated patterns`),
    el(
      'p',
      `Current production bank totals: ${formatCount(bank.curated_patterns)} curated Bug Patterns Bank patterns across ${bank.languages.join(', ')} plus markup and config patterns. Audit runs above remain the dated ${data.snapshot.audit_date_label} bug-bank-OFF snapshot. Injected hints are bounded per review.`,
    ),
  )
  const bankKv = el('ul', undefined, 'vf-eval-kv-list')
  const bankRows: readonly (readonly [string, string])[] = [
    ['Curated patterns', formatCount(bank.curated_patterns)],
    ['Languages', bank.languages.join(', ')],
    ['Hints injected per review', 'Bounded compressed hints'],
    ['Measurement entries in prompts', data.dataset_counts.measurement_dataset.injected_into_prompts ? 'Yes' : 'Never (0)'],
  ]
  for (const [k, v] of bankRows) {
    const li = el('li')
    li.append(el('span', k), el('strong', v))
    bankKv.append(li)
  }
  bankCard.append(bankKv)
  void fetchBankStats(signal).then((stats) => {
    const bug = stats?.bug_bank
    if (!bug?.available || !bug.updated_at) return
    const li = el('li')
    li.append(el('span', 'Updated'), el('strong', bug.updated_at.slice(0, 10)))
    bankKv.append(li)
  })

  const secCard = el('article', undefined, 'vf-eval-card')
  secCard.dataset.reveal = ''
  secCard.style.setProperty('--stagger-index', '2')
  const secTitle = el('h3', 'Curated security patterns')
  const secBody = el(
    'p',
    'Separate Security Patterns Bank, served to paying customers through the MergeVet service. Aggregate counts only; pattern contents are never published.',
  )
  const secKv = el('ul', undefined, 'vf-eval-kv-list')
  secCard.append(el('span', 'SECURITY PATTERNS BANK (LIVE)', 'vf-eval-stat-kicker'), secTitle, secBody, secKv)
  void fetchBankStats().then((stats) => {
    const sec = stats?.security_bank
    if (!sec?.available) return
    secTitle.textContent = `${formatBankCount(sec.total)} curated security patterns`
    const rows: (readonly [string, string])[] = [
      ['Total patterns', formatBankCount(sec.total)],
      ['Index coverage', sec.coverage || `${sec.indexed}/${sec.index_total}`],
      ...(sec.wave_count > 0 ? [['Curation waves', String(sec.wave_count)] as const] : []),
      ['Top categories', ''],
      ...categoriesWithRemainder(sec, 8).map(([cat, n]) => [cat, formatBankCount(n)] as const),
    ]
    if (sec.updated_at) rows.push(['Updated', sec.updated_at.slice(0, 10)])
    secKv.replaceChildren(
      ...rows.map(([k, v]) => {
        const li = el('li')
        li.append(el('span', k), el('strong', v))
        return li
      }),
    )
  })

  const outcomeCard = el('article', undefined, 'vf-eval-card')
  outcomeCard.dataset.reveal = ''
  outcomeCard.style.setProperty('--stagger-index', '3')
  const outcomeTitle = el('h3', 'Verified finding outcomes')
  const outcomeBody = el(
    'p',
    'Metadata-only Outcome Bank tracking developer finding dispositions without storing source code, file paths, or finding text. Aggregate counts only.',
  )
  const outcomeKv = el('ul', undefined, 'vf-eval-kv-list')
  outcomeCard.append(el('span', 'OUTCOME BANK (LIVE)', 'vf-eval-stat-kicker'), outcomeTitle, outcomeBody, outcomeKv)
  void fetchBankStats(signal).then((stats) => {
    const out = stats?.outcome_bank
    if (!out?.available) return
    outcomeTitle.textContent = `${formatBankCount(out.total)} verified outcomes`
    const rows: (readonly [string, string])[] = [
      ['Total outcomes', formatBankCount(out.total)],
      ['Acceptance rate', `${formatAcceptanceRate(out)} (${formatBankCount(out.decided_total)} decided)`],
      ...outcomeDispositionRows(out),
      ['Learning-loop weights', out.weights_enabled ? `ON (${formatBankCount(out.weighted_patterns)} patterns)` : 'OFF (default safe)'],
      ...outcomeCategoriesWithRemainder(out, 4).map(([cat, n]) => [cat, formatBankCount(n)] as const),
    ]
    const langRow = outcomeLanguageRow(out)
    if (langRow) rows.push(langRow)
    if (typeof out.updated_at === 'string' && out.updated_at.length > 0) {
      rows.push(['Updated', out.updated_at.slice(0, 10)])
    }
    outcomeKv.replaceChildren(
      ...rows.map(([k, v]) => {
        const li = el('li')
        li.append(el('span', k), el('strong', v))
        return li
      }),
    )
  })

  countGrid.append(measurementCard, bankCard, secCard, outcomeCard)

  const splitNote = el('div', undefined, 'vf-eval-note vf-eval-note-strict')
  const splitP = el('p')
  splitP.append(
    el('strong', 'Bank split policy: '),
    document.createTextNode(
      `Measurement and held-out entries are NEVER injected into review prompts. Only curated production patterns are indexed into the production bug bank, and injected hints are bounded per review. Held-out entry contents are not published.`,
    ),
  )
  splitNote.append(splitP)

  datasetContainer.append(datasetHead, countGrid, splitNote)
  datasetSection.append(datasetContainer)

  // 6. Section 05: Methodology & Honest Limitations
  const methodSection = el('section', undefined, 'vf-pricing-section vf-pricing-section-border')
  const methodContainer = el('div', undefined, 'vf-landing-container')
  const methodHead = el('div', undefined, 'vf-landing-section-head')
  methodHead.dataset.reveal = ''
  methodHead.append(
    el('p', '06 / METHODOLOGY & LIMITATIONS', 'vf-landing-eyebrow'),
    el('h2', 'How we measure and where the numbers stop'),
    el(
      'p',
      'Every benchmark has blind spots. Below are the exact scoring rules used in this audit alongside the real limitations of the sample and runtime.',
    ),
  )

  const methodGrid = el('div', undefined, 'vf-eval-card-grid')

  const methodCard = el('article', undefined, 'vf-eval-card')
  methodCard.dataset.reveal = ''
  methodCard.append(el('span', 'METHODOLOGY', 'vf-eval-stat-kicker'), el('h3', 'Scoring & verification rules'))
  const methodList = el('ul', undefined, 'vf-eval-bullet-list')
  const methodItems: readonly (readonly [string, string])[] = [
    [
      'Daily benchmark (bank ON only): ',
      `The ${data.daily_benchmark.date} daily run uses a frozen ${data.daily_benchmark.freeze.sample_count}-case sample, one run per case in the bank-ON product configuration with hints delivered, blind adjudication of findings for precision, and a misses taxonomy that assigns one primary cause to each missed known bug.`,
    ],
    [
      'Bug bank OFF for first-catch measurement: ',
      'First-catch recall runs disable production bug-bank hint injection so results measure base review capability rather than memorised hints.',
    ],
    [
      'Stratified subset with no cherry-picking: ',
      `The n=${data.held_out_replay.sample_size} replay selects the first, middle, and last confirmed entry per language across Go, TypeScript, Python, and Rust.`,
    ],
    [
      'Deterministic citation verification: ',
      'Every emitted finding must quote evidence that matches the submitted diff; findings whose quoted evidence does not match the diff are dropped.',
    ],
    [
      'Strict trap scoring: ',
      'Clean traps expect zero findings. Any finding reported on a clean trap — even low severity — counts against strict precision.',
    ],
  ]
  for (const [lead, body] of methodItems) {
    const li = el('li')
    li.append(el('strong', lead), document.createTextNode(body))
    methodList.append(li)
  }
  methodCard.append(methodList)

  const limitsCard = el('article', undefined, 'vf-eval-card')
  limitsCard.dataset.reveal = ''
  limitsCard.style.setProperty('--stagger-index', '1')
  limitsCard.append(el('span', 'HONEST LIMITATIONS', 'vf-eval-stat-kicker'), el('h3', 'What these numbers do not prove'))
  const limitsList = el('ul', undefined, 'vf-eval-bullet-list')
  const fixtureSetTotal =
    data.round4_fixtures.planted_bugs_per_language + data.round4_fixtures.clean_traps_per_language
  const tsRun1 = data.ts_round4_held_out.runs.find((r) => r.id === 'after-run-1')
  const tsRun2 = data.ts_round4_held_out.runs.find((r) => r.id === 'after-run-2')
  const limitItems: readonly (readonly [string, string])[] = [
    [
      'Small sample sizes & wide confidence intervals: ',
      `A ${data.held_out_replay.sample_size}-entry replay, a ${data.pr92_first_catch.total_findings}-finding PR, and ${fixtureSetTotal}-fixture sets have wide statistical confidence intervals and cannot establish tight generalisation bounds.`,
    ],
    [
      'Model variance between identical runs: ',
      `Repeated runs at temperature ${data.snapshot.temperature} still vary (for example, ${run1 ? formatRatio(run1.caught, run1.total) : ''} vs ${run2 ? formatRatio(run2.caught, run2.total) : ''} on the held-out replay and ${tsRun1?.low_false_positives ?? 0} vs ${tsRun2?.low_false_positives ?? 0} low-severity false positive on ${data.ts_round4_held_out.suite}).`,
    ],
    [
      'Bounded GitHub App webhook context: ',
      'GitHub App webhook reviews fetch bounded full modified source files and related sibling or relative-import context at the PR head SHA (up to 12 files / 384 KiB, secret-masked, fail-open to diff-only) — broader multi-hop repo graphs still benefit from the local CLI.',
    ],
    [
      `Truncation beyond ${data.limits.max_files_before_truncation} files: `,
      `Reviews truncate inputs beyond ${data.limits.max_files_before_truncation} files, so larger pull requests omit trailing files from model coverage.`,
    ],
    [
      'Sparse diff excerpts: ',
      'When a diff provides only sparse surrounding lines without full file or caller context, contract-level invariants can still be missed.',
    ],
  ]
  for (const [lead, body] of limitItems) {
    const li = el('li')
    li.append(el('strong', lead), document.createTextNode(body))
    limitsList.append(li)
  }
  limitsCard.append(limitsList)

  methodGrid.append(methodCard, limitsCard)
  methodContainer.append(methodHead, methodGrid)
  methodSection.append(methodContainer)

  // 6b. Section 06: Retrieval Upgrade Held-Out Benchmark (A/B/B+Hybrid/C/D)
  let retrievalSection: HTMLElement | undefined
  if (data.retrieval_upgrade_benchmark) {
    const rb = data.retrieval_upgrade_benchmark
    retrievalSection = el('section', undefined, 'vf-pricing-section vf-pricing-section-border')
    const rbContainer = el('div', undefined, 'vf-landing-container')
    const rbHead = el('div', undefined, 'vf-landing-section-head')
    rbHead.dataset.reveal = ''
    rbHead.append(
      el('p', '07 / RETRIEVAL BENCHMARK', 'vf-landing-eyebrow'),
      el('h2', 'Held-out retrieval & hybrid matching measurement'),
      el(
        'p',
        `Measured on ${rb.audit_date_label} against the same ${rb.held_out_bugs} held-out bugs and ${rb.clean_traps} clean traps (A–D on ${formatCount(rb.indexed_bank_at_measurement)} indexed patterns with identical ${rb.model} prompts; B+Hybrid recall@5 measured on the expanded ${formatCount(rb.hybrid_bank_at_measurement)}-pattern bank; held-out entries strictly isolated). Every optional retrieval layer is enabled in production only if it beats the previous configuration.`,
      ),
    )

    const rbTable = createTable(
      [
        'Configuration',
        'Recall@5',
        'Hint Hit Rate',
        'Held-Out Caught',
        'Precision / Traps',
        'Retrieval p50 / p95',
        'Production Decision',
      ],
      buildRetrievalUpgradeTableRows(rb),
      [1, 2, 3, 5],
    )

    const rbNote = el('div', undefined, 'vf-eval-note vf-eval-note-strict')
    const rbNoteP = el('p')
    rbNoteP.append(
      el('strong', 'Honest rollout verdict: '),
      document.createTextNode(
        `Production uses Config B paired with Config B+Hybrid — fast hybrid retrieval with automatic fail-open to local deterministic retrieval, so reviews never block. Config C (local CPU scoring) and Config D (cross-session memory under zero-customer-code concept tags) did not beat Config B and are deliberately left OFF.`,
      ),
    )
    rbNote.append(rbNoteP)

    rbContainer.append(rbHead, rbTable, rbNote)

    if (rb.full_n58_retrieval_check) {
      const n58 = rb.full_n58_retrieval_check
      const n58LangSummary = n58.per_language
        .map((item) => `${item.count} ${item.language}`)
        .join(', ')
      const n58Subhead = el(
        'h3',
        `Full n=${n58.sample_size} confirmed held-out retrieval check (${formatCount(n58.indexed_bank)}-pattern bank)`,
        'vf-eval-subhead',
      )
      const n58Subcopy = el(
        'p',
        `Measured on ${n58.audit_date_label} across all ${n58.sample_size} confirmed held-out entries (${n58LangSummary}; held-out entries strictly isolated). Recall@25 upper bound: ${formatRatioWithPercent(n58.recall_at_25_upper_bound_hits, n58.recall_at_25_upper_bound_total)}.`,
        'vf-eval-subcopy',
      )
      const n58Table = createTable(
        [
          'Configuration',
          'Recall@5',
          'Hint Hit Rate',
          'Retrieval p50 / p95',
          'Per-Language Recall@5',
        ],
        buildFullN58TableRows(n58),
        [1, 2, 3],
      )
      rbContainer.append(n58Subhead, n58Subcopy, n58Table)
    }

    retrievalSection.append(rbContainer)
  }

  // 7. CTA Band (reusing pricing CTA classes)
  const ctaSection = el('section', undefined, 'vf-pricing-section vf-pricing-section-border')
  const ctaContainer = el('div', undefined, 'vf-landing-container')
  const ctaBand = el('div', undefined, 'vf-pricing-cta-band')
  ctaBand.dataset.reveal = ''
  const ctaCopy = el('div', undefined, 'vf-pricing-cta-copy')
  ctaCopy.append(
    el('p', 'TEST IT ON YOUR DIFF', 'vf-landing-eyebrow'),
    el('h2', 'Verify the reviewer on a real pull request'),
    el(
      'p',
      'Run a citation-verified review against any public GitHub PR or unified diff, or read the technical docs on verification and coverage bounds.',
    ),
  )
  const ctaActions = el('div', undefined, 'vf-pricing-cta-actions')
  const startReview = el('a', 'Start a PR review', 'vf-landing-btn vf-landing-btn-primary')
  attachInternalLink(startReview, '/review', options.onNavigate, signal)
  const readDocs = el('a', 'Read documentation', 'vf-landing-btn vf-landing-btn-secondary')
  attachInternalLink(readDocs, '/docs', options.onNavigate, signal)
  ctaActions.append(startReview, readDocs)
  ctaBand.append(ctaCopy, ctaActions)
  ctaContainer.append(ctaBand)
  ctaSection.append(ctaContainer)

  const sections: HTMLElement[] = [hero, dailySection, calibrationSection, pr92Section, replaySection, round4Section, datasetSection, methodSection]
  if (retrievalSection) {
    sections.push(retrievalSection)
  }
  sections.push(ctaSection)
  main.append(...sections)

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
