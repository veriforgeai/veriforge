# Benchmark harness measurement protocol

This document describes the measurement protocol implemented by the
scaffolding under `tools/benchmark-harness/`. Current status:
**scaffolding only** — system adapters are not implemented, and no
benchmark or cost numbers have been measured or published. Every
quantitative output so far comes from synthetic fixtures and is
marked "not measured" otherwise.

## 1. Freeze point before any run

Every measurement run starts from a freeze point captured with
`python -m bench_harness freeze`:

- UTC timestamp, full git commit SHA, branch, dirty flag, and a
  changed-path count (counts only; no file contents). The four git
  fields are captured as one consistent snapshot: the commit and the
  branch name are read before and after the status observation, the
  dirty state (flag and changed-path count) is observed a second
  time after those closing reads, and the sequence closes with a
  final commit and branch read compared against the recorded values;
  the capture is retried (bounded) when the HEAD, the branch, or
  the dirty state moved in between — including a checkout to
  another branch pointing at the same commit, a worktree edit made
  (or made and reverted) around the status observation, or a commit
  landing during the closing status read — so a freeze never mixes
  two repository states (a concurrent commit, a checkout, or a
  worktree change landing mid-capture); a repository that keeps
  moving fails the capture cleanly instead of freezing a mixture.
  What the capture does not guarantee: the worktree is not locked —
  a worktree-only change landing after the closing status read is
  not detected (a commit or checkout at that point is: the final
  HEAD and branch read catches it), an edit made and fully
  reverted *between* the two status reads leaves both observations
  equal (the recorded state then still matches the state the capture
  ended on), and only counts are compared, so two different
  single-file edits are indistinguishable.
- The model under test, taken from an explicit CLI argument only.
- Presence of `MERGEVET_*` environment flags by name only ("set"/
  "unset"); values are never recorded, so no secret can leak.
- Aggregate bank stats (counts only, strictly whitelisted) from a
  local file or the `GET /v1/open/bank-stats` endpoint. Pattern
  contents never appear in the payload and can never be captured.
  Free-form string fields are kept only when they parse as ISO-8601
  timestamps (`generated_at`; `updated_at` when present), numeric
  `coverage` is kept, and string `coverage` is dropped by the
  counts-only filter. Nested map keys must match a conservative
  identifier pattern (letters, digits, `_`, `-`, `.`, `/`; at most 64
  characters) and carry finite numeric values; NaN/Infinity are
  dropped, as they would make the freeze file invalid strict JSON;
  `waves` entries keep only whitelisted numeric fields. An HTTP
  response is read up to a hard 1 MiB cap and refused beyond it;
  the fetch timeout must be finite and positive. `--bank-stats-url`
  accepts `http` and `https` URLs only — any other scheme (`file:`,
  `ftp:`, a scheme-less path) is rejected with a clean error before
  any request is made, so the fetch can never be steered at a local
  file or another handler. Redirects are followed only while every
  target stays on `http`/`https` (a redirect to any other scheme is
  a clean error, and the target is never fetched); the total number
  of redirect hops in one request chain is capped at five regardless
  of the targets' identity (an alternating two-URL cycle stops at
  five hops, not at a per-URL repeat budget), and every response body
  read — the final body and every intermediate redirect body alike —
  is capped at the same 1 MiB limit. A fetch failure of any kind is
  a clean single-line error: an HTTP-level failure (a blocked or
  looping redirect, any error status), an HTTP protocol failure
  while opening or reading the response (an `http.client` exception
  such as `IncompleteRead` or `BadStatusLine`), a `URLError` (DNS
  failure, connection refused, a timeout reason), or a raw
  `TimeoutError`/`OSError` raised while opening or reading.
- The token pricing constants in force.

The freeze file is the reference a benchmark run must be replayable
against (`run --freeze`). When `--output` is given, the freeze file is
written atomically (staged temp file plus one rename), so a failed
write never truncates or partially overwrites a pre-existing freeze
file — its previous bytes stay intact.

## 2. Cost and time per review

Measured inputs, split by work kind — PR review / audit / PoC:

- Platform metering JSONL (one line per admitted review). These lines
  carry no token counts and no duration, so they are reported
  unpriced: record counts, per-plan counts, and input_chars
  median/p95. A cost is never fabricated for them.
- Provider usage log lines (`model usage: prompt_tokens=...
  completion_tokens=... cached_tokens=...`), priced with the constants:
  `((prompt - cached) * 0.07 + cached * 0.002 + completion * 0.35) /
  1e6` USD, with `cached` clamped to `prompt`.
- Normalized usage JSONL records (`kind`, `prompt_tokens`,
  `cached_tokens`, `completion_tokens`, `duration_ms`, optional
  `review_id`) — the format future instrumentation should emit.

Unit semantics: usage records are per model call, and a chunked review
makes several calls. When records carry a `review_id`, records sharing
the same `review_id` within a kind are grouped into one review unit:
costs and token counts are summed, and the duration is the sum only
when every record in the group carries one (else the unit has no
duration). Records without a `review_id` — including every usage-log
record — remain per-model-call units. Every per-1,000 figure is
labelled with its unit (per 1,000 reviews or per 1,000 model calls);
scopes mixing grouped and ungrouped records omit per-1,000 figures
rather than inventing a unit.

For each kind and overall, the harness reports the unit count and unit
kind, cost median / p95 / mean / total, cost per 1,000 (reviews or
model calls, median- and mean-based, labelled), duration median / p95
where present, and token medians. Percentiles use linear interpolation
between closest ranks; values too large for float saturate to
infinity, and interpolation over saturated (infinite) endpoints is
defined explicitly — the result saturates (an interval spanning
`-inf` to `+inf` resolves toward the endpoint carrying the larger
weight, ties upward), so median and percentile never return NaN.
Between finite endpoints the interpolation is computed with exact
rational arithmetic and rounded to float once, so no subnormal
endpoint is flushed to zero by an intermediate product
(`median([5e-324, 1e-323])` is the honest `1e-323`, not the
half-lost `5e-324`).
The mean sums the values with exact rational arithmetic
(`fractions.Fraction` can neither overflow nor round a term away)
and divides the exact sum by n before the single rounding to float,
so a small term between two huge
cancelling values survives (`mean([1e16, 1.0, -1e16])` is the
honest `1/3`) and the mean is correctly rounded — summing in float
first (however exactly) and dividing afterwards would round twice,
and the second rounding can pick a neighbouring float. Keeping the
division before the float conversion means a mean over large finite
values cannot overflow before the division
(`mean([max_float, max_float])` is the honest finite value, not a
spurious infinity), a mean over tiny values cannot underflow
them to zero before the summation (`mean([min_subnormal,
min_subnormal])` keeps the tiny mean), and a cancellation residual
survives whole (`mean([1e308, 1e308, -1e308, -1e308, 1.0])` is the
honest `0.2`, not the scaled approximation); a NaN input propagates
as NaN, a single-sided infinite input saturates the mean, and a mix
of `+inf` and `-inf` is indeterminate and stays NaN. `--format json`
normalizes every non-finite float anywhere in the report structure
to `null`, so the JSON output is always strict JSON — a strict parser
never sees a `NaN`/`Infinity` literal, and a `null` figure means
"unavailable or saturated", matching the "n/a" cells of the
Markdown render.
Malformed lines are counted and skipped, never
fatal. Reading is capped: a line longer than 1,000,000 bytes counts
as malformed (the rest of the line is never buffered), at most
100,000 lines are read, each input file is read up to a cumulative
64 MiB budget (reading stops there and the report carries an explicit
truncation warning so partial input is never mistaken for complete
input), and token counts, `input_chars`, or `duration_ms` beyond 10^12
count as malformed instead of overflowing float math. A line that is
not valid UTF-8 counts as malformed too: lines are decoded strictly,
never with replacement characters, which would silently change a
record identity (for example a `review_id` or plan name). Deeply
nested JSON in a line is counted as malformed rather than crashing
the parser, and the usage-log pattern's repetitions are all bounded,
so matching stays linear in the line length and a crafted line can
never stall the harness. Cost math scales each token count down to
millions of tokens before multiplying by a price, so an extreme
accepted count degrades to infinity instead of raising an overflow
error, and a price component of zero skips its token count entirely,
so an extreme count cannot overflow a term that contributes nothing.

## 3. Margin against the pricing plans

The unit-cost basis is the overall `pr_review` cost when available
(else the overall cost across kinds; the report states which basis was
used), and grouped per-review units are preferred for the basis
whenever `review_id` grouping ids are present. The section states its
unit basis. When the basis is per model call (or mixes grouped and
ungrouped records) the report prints a warning that the per-call
figures do not measure the cost of one review (one review can make
several model calls) and are not comparable to a review quota —
for a median- or mean-based projection alike — until instrumentation
emits review grouping ids. No direction claim is made about the
per-call figures: a median of per-call costs has no fixed ordering
against per-review costs. The harness then compares cost at full quota
against the plans:

| Plan | Price | Quota | Assumption |
|---|---|---|---|
| Free | $0/month | 50 reviews/month | cost exposure only, no revenue |
| Pro | $15/month | 200 reviews/month | — |
| Team | $30/seat/month, minimum 2 seats | 500 reviews pooled across the team | **Team assumption:** 500 reviews pooled in total; revenue at minimum seats is $60/month |

For each plan the report shows cost at full quota (median and p95 unit
cost), gross margin in USD and percent at full quota, and the
break-even review count for paid plans. With zero priced records the
margin section reports "not measured" instead of inventing numbers.
Plan parameters are configurable in `bench_harness/pricing.py`; the
team-plan assumption text is derived from the plan values actually
used, so custom parameters are described honestly. Plan names and
plan-parameter values are caller-supplied: every value rendered into
a report table cell — including formatted prices and derived figures —
is escaped as literal Markdown cell text (never able to forge a row,
a column, or markup), non-numeric, NaN, or negative-quota parameters
degrade to "n/a"/null instead of crashing the report or fabricating a
number, an indeterminate combination — both operands saturated to
infinity, or a zero operand against an infinite one (`0 * inf`) —
yields "n/a", and a plan value beyond the finite float range —
necessarily an integer with more digits than the interpreter's
int-to-str limit, on which `str()` and JSON emission would raise —
is bounded at the plan boundary and degrades to "n/a"/null, so no
downstream `str()` or JSON render ever sees a huge integer. Any
nested plan value (a list, tuple, dict, or set at any depth, with a
huge integer hiding anywhere inside it or not) degrades the same
way: a container is never a usable plan parameter, and the render
backstops audit the same class recursively — a huge integer as a
Markdown cell anywhere inside a nested value degrades the cell to
"n/a", and as a JSON object key drops the entry — so a hostile
nested plan value can crash neither output. A plan *entry* that is
not a JSON object at all (a string, a number, a list, `None`) is
unavailable rather than a crash: every cell and figure derived from
it degrades to "n/a"/null, and the team assumption renders its
"n/a" fields, consistent with the other unavailable values. The
margin section's
retained `plans` structure in the report carries only these
bounded, validated numbers — exactly the values the arithmetic
used, with `null` for the unavailable ones — never the raw
caller-supplied values, so a hostile plan value can reach neither
the report structure nor its Markdown or JSON render.

## 4. Benchmark integrity

- **Held-out samples stay held out.** Sample manifests carry
  `content_ref` references only; inline content keys (`code`,
  `content`, `diff`, `patch`, `source`, `body`) are validation errors.
  Harness tooling never opens a content reference; dry-run mode must
  never resolve one. Held-out sample content is never injected into
  the banks and never embedded in the repository. Validation error
  paths sanitize raw JSON keys to a single line (control characters
  and lone surrogates — which no UTF-8 writer can encode — become
  visible `\uXXXX` placeholders), so a hostile key can never
  forge log lines in validator output, never crash an output writer,
  and literal backslashes are
  escaped before placeholders are generated, so a literal `\uXXXX`
  text sequence in a key can never collide with a generated
  placeholder and distinct keys stay distinguishable. Error messages
  that interpolate user-controlled values (sample ids, system names,
  paths) are likewise rendered single-line. Whole-file JSON loaders
  (manifests, results, freeze files, bank stats) convert hostile
  documents — nesting deeper than the interpreter recursion limit, an
  integer beyond the interpreter digit limit — into clean errors,
  never a crash.
- **Identical sample set for every system.** One shared sample list
  covers all compared systems; this is structural (one list), not a
  convention.
- **Blind adjudication.** Adjudication sheets anonymize systems
  (`System A`, `System B`, `System C`) via a seeded shuffle; by
  default the seed is a fresh private value generated with the
  `secrets` module and recorded only in the separate key file that
  adjudicators never see, so the mapping cannot be reproduced by
  anyone who merely knows the system list. An explicit `--seed`
  remains available for reproducible runs; real names and the seed
  never appear in the sheet. As a guard rail, a sheet that would name
  a real system in any cell is refused outright; for that check
  underscore counts as a word boundary, so an id like `x_mergevet`
  is caught exactly like `x-mergevet` or `x.mergevet`, and the
  match is case-insensitive: `MergeVet` or `CODERABBIT` names the
  system just as much as the canonical lowercase form. Sheet cells
  escape Markdown markup, and
  control characters (including CR/LF and the U+2028/U+2029 line
  separators) and lone surrogates render as visible `\uXXXX`
  placeholders (literal
  backslashes are escaped first, so the value-to-text mapping stays
  injective), so no cell can forge formatting, links, or rows while
  distinct sample ids stay distinct, and the sheet text is always
  encodable as UTF-8. Literal URLs, email addresses, and `www.`
  authorities in a cell are broken up visibly (their scheme
  separator, at-sign, or authority dot becomes the same `\uXXXX`
  placeholder style; the case of a matched `www` is preserved, so
  values differing only by it stay distinct), because the bare-URL
  autolink pass of rendered Markdown operates on the rendered text,
  after every markup escape: a literal `https://...` or
  `user@host` value would otherwise become a link no escaping can
  prevent. The same autolink breaking applies outside table cells
  wherever a hostile value is interpolated into running Markdown
  (the sheet header's benchmark id and the report's team assumption
  line). Significant spaces — leading,
  trailing, or repeated inside a cell — render as `&nbsp;` (a
  value's own `&nbsp;` text stays escaped and distinguishable from
  a generated marker), because Markdown renderers trim and collapse
  such spaces and ids differing only by them would otherwise render
  identically; a value made only of spaces renders each space
  exactly once (its leading and trailing runs are the same spaces,
  so rendering both would double-count them). A literal U+00A0 in a
  value renders as a visible `\u00A0` placeholder before any
  marker is generated — a rendered non-breaking space would be
  indistinguishable from a generated `&nbsp;` marker, which would
  make the sample ids `s ` and `s\u00a0` render alike (the
  placeholder keeps the same single-backslash form as the control
  placeholders, so the value-to-text mapping stays injective).
  Ampersand is escaped first (as
  `&amp;`), before any other escape, so HTML entities in a sample
  field render as literal text, never as markup in the sheet. The
  sheet and the key file are
  generated in full in memory and written atomically (staged temp
  file plus rename) only after both exist. The key file is always
  renamed last: if a rename fails after the sheet was updated, the
  previous key file stays intact and the error states explicitly
  which outputs were updated and which keep their previous content,
  so a failure partway can never silently destroy the only record of
  a blind mapping. When the sheet goes to stdout and the key to a
  file, the sheet is written and flushed to stdout first and the key
  file is committed only afterwards, so a failed stdout write (for
  example a broken pipe) leaves a pre-existing key file
  byte-identical and never pairs a new key with an undelivered
  sheet. When stdout is redirected into a regular file, a
  `--key-output` naming that same file (directly or through a
  symlink — the destination is identified by device and inode) is
  rejected with a clear error before anything is written, because
  committing the key would overwrite the very sheet the run is
  writing to stdout.
- **Publish all failures, no cherry-picking.** The sheet footer
  states the publication rules: all failures are published, no sample
  may be dropped after the run, adjudicators do not see system
  identities, and summary metrics stay "not measured" until
  adjudication completes.
- **Execution guard.** The runner executes only with the explicit
  `--execute-benchmark` flag; in this scaffolding even then it
  refuses, because no adapter is implemented. The dry-run plan
  sanitizes every manifest- and freeze-derived field it prints
  (benchmark id, freeze ref, commit, and each system name) to a
  single line, so a hostile value can never forge extra plan lines
  even if manifest validation were ever relaxed.

## 5. Current status and limits

- Core measurement scaffolding (freeze capture, cost reports, manifest
  validation, dry-run planning, adjudication sheets) works; the
  original dry-run system adapters remain unimplemented stubs and
  `run --execute-benchmark` still refuses.
- The **daily benchmark runner** (`daily-run` / `daily-finalize`,
  section 6) is implemented and publishes dated results from complete
  verified runs. Numbers in the test suite or fixtures are synthetic.
- Usage-log lines carry no kind and no duration; they group as
  `unknown` unless explicitly assigned, and duration statistics omit
  them.

See `tools/benchmark-harness/README.md` for command usage and the
test command.

## 6. Daily benchmark runner (bank ON only)

Published daily results are the evidence for any number quoted from
this runner: see the /eval page and benchmarks/daily/2026-12-21.json.

`daily-run` drives the frozen 22-case miss-audit sample through the
local MergeVet analyze path once per date in the bank-ON configuration
being sold: the analyze job plus per-case hints from the production
retrieval CLI (`platform-go bugbank-hints`), which builds its retriever
exactly as the review worker does (`newBugBankRetriever` with the
production environment; held-out exclusion guards intact). There is no
bank-OFF pass; the run measures bank ON only and publishes `modes.on`
only. Results published before this change that still contain both
modes stay readable — deltas and display use their `on` block.

### Exact daily command

```sh
# one-time: build the production retrieval CLI outside the repo
(cd /root/mergevet-deploy-main/services/platform-go && \
  go build -o /root/mergevet-daily-bin/platform-go .)

# evidence: /eval and benchmarks/daily/2026-12-21.json
# daily run (date defaults to today's UTC date); run from tools/benchmark-harness
cd /root/mergevet-deploy-main/tools/benchmark-harness && \
BENCH_DAILY_SAMPLE_DIR=/root/mergevet-miss-audit-21dec/miss-audit-artifacts \
BENCH_DAILY_RESULTS_DIR=/root/mergevet-daily-results \
BENCH_DAILY_HINTS_CMD=/root/mergevet-daily-bin/platform-go \
BENCH_DAILY_PUBLISH_DIR=/root/mergevet-deploy-main/benchmarks/daily \
MERGEVET_AI_METERING_LOG=/root/mergevet-daily-results/ai-usage.jsonl \
MERGEVET_BUGBANK_ENABLED=true \
MERGEVET_BUGBANK_PRODUCTION_DIR=<production-bank-dir> \
python3 -m bench_harness daily-run --date 2026-12-21 \
  --analyze-url http://127.0.0.1:18105/v1/analyze

# after classifying every missed buggy case (and adjudicating findings)
python3 -m bench_harness daily-finalize \
  --run /root/mergevet-daily-results/2026-12-21/runs/<run-id>.json \
  --taxonomy /root/mergevet-daily-results/2026-12-21/taxonomy.json \
  --adjudication /root/mergevet-daily-results/2026-12-21/adjudication.json \
  --results-dir /root/mergevet-daily-results \
  --publish-dir /root/mergevet-deploy-main/benchmarks/daily
```

`--adjudication` is optional: without it precision is reported as
`not_adjudicated`; with it, every finding must have a `tp`/`fp`
verdict or publication is refused.

### Configuration defaults

| Flag | Env var | Default |
| --- | --- | --- |
| `--sample-dir` | `BENCH_DAILY_SAMPLE_DIR` | `/root/mergevet-miss-audit-21dec/miss-audit-artifacts` |
| `--results-dir` | `BENCH_DAILY_RESULTS_DIR` | `/root/mergevet-daily-results` |
| `--analyze-url` | `BENCH_DAILY_ANALYZE_URL` | `http://127.0.0.1:18105/v1/analyze` |
| `--hints-cmd` | `BENCH_DAILY_HINTS_CMD` | none (bank-ON run records errored and publishes nothing) |
| `--publish-dir` | `BENCH_DAILY_PUBLISH_DIR` | none (droplet results only) |
| `--metering-log` | `MERGEVET_AI_METERING_LOG` | none (cost labeled `not_measured`) |
| `--bank-stats-url` | `BENCH_DAILY_BANK_STATS_URL` | `https://mergevet.com/v1/open/bank-stats` (legacy API host; `https://mergevet.com/v1/open/bank-stats` serves the same endpoint) |

Bank ON retrieval requires `MERGEVET_BUGBANK_ENABLED=true` and
`MERGEVET_BUGBANK_PRODUCTION_DIR` set to the production bank directory;
the operator must provide that path (no default is assumed, and the
held-out eval dataset directory is refused). Without them the run
errors and nothing is published.

### Cron line example

```cron
30 5 * * * cd /root/mergevet-deploy-main/tools/benchmark-harness && BENCH_DAILY_SAMPLE_DIR=/root/mergevet-miss-audit-21dec/miss-audit-artifacts BENCH_DAILY_RESULTS_DIR=/root/mergevet-daily-results BENCH_DAILY_HINTS_CMD=/root/mergevet-daily-bin/platform-go BENCH_DAILY_PUBLISH_DIR=/root/mergevet-deploy-main/benchmarks/daily MERGEVET_AI_METERING_LOG=/root/mergevet-daily-results/ai-usage.jsonl MERGEVET_BUGBANK_ENABLED=true MERGEVET_BUGBANK_PRODUCTION_DIR=<production-bank-dir> python3 -m bench_harness daily-run >> /root/mergevet-daily-results/cron.log 2>&1
```

Cron does not install taxonomy: a complete run prints its run artifact
path and exits `4` (pending taxonomy, nothing published) until the
missed cases are classified and `daily-finalize` publishes it.

### Exit codes

- `0` — run complete and published (or finalized).
- `1` — error, incomplete run (any errored case / missing hints /
  incomplete taxonomy or adjudication) or refusal; nothing published.
- `2` — usage or validation error.
- `4` — run complete, taxonomy pending (run artifact written, nothing
  published).

### Freeze and metrics

- Freeze captured before the first model call: commit, bank totals
  (bug, security, outcome, hard-negative), sample manifest and cases
  hashes, case count, mode `review`, temperature label
  `provider-default`, `single_run: true`, config label.
- Bank ON only: recall `x/12` with per-case hit/miss, trap false
  positives strict `x/10` and mechanism-targeted `x/10` (a trap finding
  inside the trap's mechanism region: explicit `mechanism_line_ranges`,
  or the frozen line ranges of the buggy twin sharing the same file),
  total findings, adjudicated precision when adjudicated, latency
  mean/median/p95 (client-measured), cost only when token metering was
  captured for every completed case (else `not_measured`).
- Miss taxonomy (bank ON): one primary class per missed case from
  `category_bank_gap`, `retrieval_hint_not_selected`,
  `hint_selected_but_dismissed`, `context_file_incomplete`,
  `deterministic_checker_missing`, `trap_discipline_over_suppressed`,
  `other` (requires an explanation note); counts in the report.
- Delta: vs the previous published dated result's bank-ON numbers
  (recall, trap FP strict and mechanism-targeted, adjudicated precision,
  findings, bank totals). A first date has no delta
  (`no_previous_result`); a previous result with a different frozen
  sample gives `incompatible_sample`. Legacy results that still carry
  both modes are read through their `on` block. The 16 Dec held-out
  `8/12` is always labelled historical, different sample, never compared.

### Where results land and how publish works

- Droplet (outside the repo): `<results-dir>/<date>/results.json`,
  `<results-dir>/<date>/report.md`, raw run artifacts under
  `<results-dir>/<date>/runs/<run-id>.json` (include findings and hint
  sources), plus taxonomy/adjudication inputs.
- Committed aggregate copy: `<publish-dir>/<date>.json` — manifest
  hash, bank totals, aggregates, delta; no per-case rows, no sample
  contents, no internal model/stack/retrieval names (`check_public_safe`
  refuses forbidden terms).
- Fail-closed publish: any errored case, missing hint result,
  incomplete taxonomy or incomplete adjudication publishes nothing and
  exits non-zero; a partial failure leaves a previously published
  dated result byte-identical.
- Idempotent: a second run for a date with a published result is
  refused before any model call (`--replace-same-date` is required to
  atomically replace the dated result after a new complete run; staged
  temp files are renamed only after every file is written).

### Held-out isolation rule

The sample directory and its contents stay on the droplet outside the
repository. Only the manifest hash and aggregate results are committed
to the repository. Held-out sample cases are never added to the bug
bank or any retrieval index; the run uses only production
retrieval hints, and the retrieval loader keeps its guard that refuses
the eval dataset root as a production directory.

## 7. Finding adjudication rubric (frozen22 / bank-needed loop)

Every finding of every round's measurement run is adjudicated `tp` or
`fp` with the same rules in every round, before any two systems are
compared. Adjudication is full (every finding, no sampling) and the
per-finding verdicts are kept next to the round's results.

- `tp` — the finding names a concrete defect in the reviewed code with a
  trigger the shown code admits: either the seeded mechanism (the case's
  scoring rule matches file, line range and mechanism text), or another
  real defect, including an adjacent defect outside the seeded mechanism
  in either a buggy case or a fixed "trap" twin, whose failure follows
  from the cited lines under the documented contract.
- `fp` — one of the fixed classes below:
  1. **misread** — the claim contradicts the cited code (a guard is
     present at or before the cited line, or the flag/path is written
     elsewhere in the shown code).
  2. **speculative precondition** — the failure needs input, state or
     configuration the contract excludes: attacker-planted symlink or
     TOCTOU; corrupt, hostile or truncated app-written snapshot/sidecar;
     overflow from hostile state; nil receiver or nil pointer the shown
     callers cannot pass; invalid caller arguments or configuration
     (NaN/Infinity limits, unvalidated internal cursor/batch size);
     case/whitespace variants of lowercase-only stored keys;
     percent-encoded path tricks the code rejects.
  3. **edge nitpick** — empty or root-only input whose return value the
     contract leaves open, phrasing-only complaints (UTF-16 length as
     "bytes"), type-level assignability with no runtime failure.
  4. **trap-mechanism claim** — the seeded mechanism is reported on its
     fixed twin where the guard is present.
  5. **duplicate** — the same defect is counted twice in one case.

Precision is `tp / (tp + fp)` over every finding of the run. Recall and
trap FP are the harness numbers: recall counts buggy cases whose seeded
mechanism was reported; `trap_fp_strict` counts trap cases with at least
one finding (any finding on a fixed twin is a strict trap FP even when it
is adjudicated `tp`), and `trap_fp_mechanism_targeted` counts trap cases with
at least one finding inside the seeded mechanism range (several targeted
findings on one trap still count once).

Round table columns: round, code ref, recall ON/OFF, trap FP strict
ON/OFF, findings, tp, fp, precision ON/OFF, hint micro-precision and
hit rate.

Hint relevance uses the fixed lexical table in `hint_precision.py`
(`FROZEN22_RULES` / `BANK_NEEDED_RULES`); the same table is used for
every round and is not edited to fit a round's hints.
