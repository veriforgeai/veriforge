# Benchmark harness (scaffolding)

Measurement and benchmark tooling for the VeriForge platform. This is
**scaffolding only**: it captures freeze points, parses metering and
provider usage data into cost reports, validates sample manifests,
renders blind adjudication sheets, and dry-runs benchmark plans. Real
system adapters are not implemented; execution is guarded and refuses.

- Python 3.11+ standard library only, no dependencies.
- All numbers produced from fixtures in development are synthetic;
  nothing has been measured against real data yet.

## Layout

```
tools/benchmark-harness/
  README.md                 this file
  manifest.schema.json      documented manifest shape (validator is hand-rolled)
  bench_harness/
    __main__.py             entry: python -m bench_harness <command>
    cli.py                  argparse wiring and exit codes
    freeze.py               freeze-point capture
    metering.py             metering/usage parsing
    report.py               cost report aggregation and rendering
    manifest.py             sample manifest validation
    runner.py               held-out-safe runner scaffolding (dry-run)
    adjudication.py         blind adjudication sheet generator
    pricing.py              pricing constants, plan parameters, cost math
    stats.py                median / percentile helpers
  fixtures/                 synthetic fixtures only
  tests/                    unittest suite
docs/benchmark-harness.md   the measurement protocol this implements
```

Run commands from `tools/benchmark-harness` (or put that directory on
`PYTHONPATH`).

## Commands

### freeze

Capture a reproducible freeze point as JSON (sorted keys): timestamp,
git commit/branch/dirty state (counts only), the model under test, the
presence of `VERIFORGE_*` environment flags by NAME only, whitelisted
aggregate bank stats, and the pricing constants.

```sh
python3 -m bench_harness freeze \
  --model <model-name> \
  --bank-stats-file fixtures/bank-stats.json \
  --output freeze.json
```

- `--model` is the only source of the model name; it is never read
  from the environment.
- `--flag NAME` (repeatable) records an additional flag name as
  `set`/`unset` by presence. Values are never recorded.
- `--bank-stats-url URL` fetches over HTTP (stdlib urllib, 5 s
  timeout) instead of `--bank-stats-file`. Only aggregate count keys
  survive the whitelist; anything else, at any level, is dropped.
  Nested map keys must match a conservative identifier pattern
  (letters, digits, `_`, `-`, `.`, `/`; at most 64 characters) and
  carry finite numeric values; NaN/Infinity are dropped (they would
  make the freeze file invalid strict JSON); `waves` entries keep only
  whitelisted numeric fields; `updated_at` and `generated_at` are kept
  only when they parse as ISO-8601 timestamps. Only `http`/`https`
  URLs are accepted (clean error otherwise, before any request), and
  redirects are followed only while every target stays on
  `http`/`https`, for at most 5 hops total per request chain
  regardless of the targets' identity, with every response body —
  final or intermediate — read under the same hard 1 MiB cap. An
  HTTP protocol failure while opening or reading (an `http.client`
  exception such as `IncompleteRead` or `BadStatusLine`) is a clean
  error too. A fetch or parse
  failure is an error exit, not a silent empty freeze.
- With neither bank-stats option, `bank_stats` is `null` plus a note.
- `--output` is written failure-safely (staged temp file plus one
  rename), so a failed run never truncates a pre-existing freeze file.

### cost-report

Build a cost report from any combination of inputs (all optional):

```sh
python3 -m bench_harness cost-report \
  --metering-jsonl fixtures/metering.jsonl \
  --usage-jsonl fixtures/usage.jsonl \
  --usage-log fixtures/usage.log \
  --usage-log-kind pr_review \
  --format json
```

- `--metering-jsonl`: platform metering JSONL. If omitted, the harness
  discovers it read-only: `$VERIFORGE_METERING_LOG` if set and present,
  else `/tmp/veriforge-metering.jsonl` if present. The file is never
  created, appended, or modified; the report names the source by path.
- `--usage-log`: provider usage log lines (`model usage: ...`). Lines
  that do not match the pattern are counted as skipped, never fatal.
  These records carry no kind and no duration: they are grouped under
  `--usage-log-kind` (one of `pr_review`/`audit`/`poc`) if given, else
  `unknown`; duration statistics simply omit them.
- `--usage-jsonl`: normalized usage records (`kind`, token counts,
  `duration_ms`, optional `ts` and `review_id`) — the format future
  instrumentation should emit. Usage records are per model call; when
  records carry a `review_id`, records sharing the same `review_id`
  within a kind are grouped into one review unit (costs and token
  counts summed; duration summed only when every record in the group
  has one, else omitted for that unit). Records without a `review_id`
  — including every usage-log record — stay per-model-call units.
- Platform metering lines are unpriced: the report shows counts,
  per-plan counts, and `input_chars` median/p95, labelled unpriced. No
  cost is ever fabricated for them.
- Malformed lines are counted and skipped. Negative token counts are
  invalid records. `cached_tokens > prompt_tokens` is clamped with a
  warning count. Reading is capped: a line longer than 1,000,000
  bytes counts as malformed (the rest of the line is never buffered),
  at most 100,000 lines are read, each input file is read up to a
  cumulative 64 MiB budget (reading stops there and the report carries
  an explicit truncation warning so partial input is never mistaken for
  complete input), and token counts, `input_chars`, or `duration_ms`
  beyond 10^12 count as malformed instead of overflowing float math.
  A line that is not valid UTF-8 counts as malformed too (never decoded
  with replacement characters, which would silently change a record
  identity such as a `review_id` or plan name).
- Every per-1,000 figure is labelled with its unit: per 1,000 reviews
  (grouped `review_id` units) or per 1,000 model calls. Scopes mixing
  grouped and ungrouped records omit per-1,000 figures rather than
  inventing a unit.
- Prices default to the constants in `pricing.py` and can be
  overridden with `--price-input`, `--price-cached-input`,
  `--price-output` (non-negative, validated).
- Per kind (`pr_review`, `audit`, `poc`, `unknown`) and overall the
  report gives unit count and unit kind, cost median/p95/mean/total,
  cost per 1,000 (reviews or model calls, median- and mean-based,
  labelled), duration median/p95 where present, and token medians. The
  margin section compares against the Free/Pro/Team plans (see
  `docs/benchmark-harness.md`), using the overall `pr_review` unit
  cost when available, else overall; grouped per-review units are
  preferred for the basis whenever `review_id` values are present.
  The section states its unit basis, and when the basis is per model
  call (or mixes units) it prints a warning that the per-call figures
  do not measure the cost of one review and are not comparable to a
  review quota until instrumentation emits review grouping ids. With
  zero priced records the margin section says
  "not measured". The team-plan assumption text is derived from the
  plan values actually used.
- Output is Markdown by default, `--format json` for machine-readable
  output. Aggregates only: raw input lines are never echoed.

### validate-manifest

Validate a sample manifest (strict schema, see
`manifest.schema.json`):

```sh
python3 -m bench_harness validate-manifest --manifest fixtures/manifest-valid.json
```

Prints valid/invalid, every error with its JSON path (for example
`$.samples[0].kind`), and counts by language/kind/source_type
(free-form values such as languages are rendered single-line, so a
hostile value cannot forge output lines). Exits non-zero when
invalid. Whole-file loading is hardened: a document nested too deeply
to parse or an integer beyond the interpreter digit limit is reported
as an invalid manifest with a clear error, never a crash. Inline content keys (`code`, `content`,
`diff`, `patch`, `source`, `body`) and unknown keys anywhere are
errors. `content_ref` is an opaque string and is never opened.

### run

Dry-run a benchmark plan (default and only working mode):

```sh
python3 -m bench_harness run \
  --manifest fixtures/manifest-valid.json \
  --freeze freeze.json
```

Validates the manifest, loads and sanity-checks the freeze file (must
parse and contain a `commit`), and prints the systems x samples plan,
total planned calls, and the safeguards in force. Without
`--execute-benchmark` the runner refuses to execute and exits 0 (valid
plan, dry-run success). With `--execute-benchmark` it still refuses:
adapters are unimplemented stubs, it exits non-zero, and no sample
content is read. The flag exists so the guard rail is tested before
any real adapter lands. Invalid manifests and missing, unparseable,
or commit-less freeze files exit non-zero.

### adjudication-sheet

Render a blind adjudication sheet:

```sh
python3 -m bench_harness adjudication-sheet \
  --manifest fixtures/manifest-valid.json \
  --results results.json \
  --key-output key.json \
  --output sheet.md
```

Systems are anonymized to `System A`/`System B`/`System C` via a
seeded shuffle. Without `--seed` a fresh private seed is generated
with the `secrets` module, so the mapping cannot be reproduced by
anyone who merely knows the system list; the seed is recorded only in
the separate key file (`--key-output`, required when `--results` is
given), never in the sheet and never on stdout. If no key file is
requested, the random mapping cannot be recovered and the command
warns about it on stderr; pass `--seed` for reproducible runs. The
sheet never contains real system names; the mapping goes to the key
file. Table cells render control characters as visible `\uXXXX`
placeholders (literal backslashes are escaped first, so a literal
`\uXXXX` text sequence in an id can never collide with a generated
placeholder) and escape backslash and `|`, so hostile sample data can
never forge rows, columns, or markup while distinct ids stay
distinguishable. The sheet and the key file are staged and written by
atomic renames, key file last: if a rename fails after the sheet was
updated, the previous key file stays intact and the error says
explicitly which outputs were updated and which keep their previous
content, so a half-finished run can never silently lose the only
record of a blind mapping. The `benchmark_id` in the sheet header is
sanitized to a single line and Markdown-escaped, so a hostile id can
neither forge rows nor inject markup. Results files accept a leading
UTF-8 BOM; undecodable or unparseable results files (including one
nested too deeply to parse, or with an integer beyond the interpreter
digit limit) fail with a clean error, and system or sample ids from a
results file are rendered single-line in any error message.
Without `--results` a blank template is emitted. Verdict values
allowed: `true_positive`, `false_positive`, `duplicate`, `missed`,
`not_applicable`. The footer lists the publication rules.

## Running the tests

From the repository root:

```sh
python3 -m unittest discover -s tools/benchmark-harness/tests -v
```

The suite is hermetic: it uses synthetic fixtures, inline synthetic
data, and throwaway git repositories in temp directories. No network
access, no writes outside temp directories.

## Safety rules

- Held-out sample content is referenced, never inlined, never opened by
  validation or dry-run tooling, and never embedded in the repository.
- Dry-run never resolves or opens a `content_ref` and makes no network
  calls; it succeeds even when every reference points nowhere.
- Execution requires the explicit `--execute-benchmark` flag, and is
  refused (as unimplemented) in this scaffolding.
- Environment variables are recorded by name and presence only, never
  by value; no secrets can enter a freeze file.
- Bank-stats captures are whitelisted down to aggregate counts; pattern
  contents can never leak into a freeze file.
- The original dry-run benchmark adapters remain unimplemented; the
  daily benchmark runner (`daily-run` / `daily-finalize`) does publish
  dated results from complete verified runs — see `docs/benchmark-harness.md`
  section 6 for the exact command, cron line, results locations,
  fail-closed publish step and held-out isolation rule.

## Daily benchmark runner

```sh
# run both modes (BANK OFF and BANK ON) for one UTC date; BANK ON needs
# VERIFORGE_BUGBANK_ENABLED=true and VERIFORGE_BUGBANK_PRODUCTION_DIR
# set to the production bank directory (operator-provided, no default)
VERIFORGE_BUGBANK_ENABLED=true VERIFORGE_BUGBANK_PRODUCTION_DIR=<production-bank-dir> \npython3 -m bench_harness daily-run --date 2026-12-21 \
  --sample-dir /root/veriforge-miss-audit-21dec/miss-audit-artifacts \
  --results-dir /root/veriforge-daily-results \
  --analyze-url http://127.0.0.1:18105/v1/analyze \
  --hints-cmd /root/veriforge-daily-bin/platform-go \
  --metering-log /root/veriforge-daily-results/ai-usage.jsonl \
  --publish-dir /root/veriforge-deploy-main/benchmarks/daily

# classify missed cases + adjudicate findings, then publish atomically
python3 -m bench_harness daily-finalize --run <run-id.json> \
  --taxonomy <taxonomy.json> --adjudication <adjudication.json> \
  --results-dir /root/veriforge-daily-results \
  --publish-dir /root/veriforge-deploy-main/benchmarks/daily
```

Defaults: sample dir `/root/veriforge-miss-audit-21dec/miss-audit-artifacts`
(`BENCH_DAILY_SAMPLE_DIR`), results dir `/root/veriforge-daily-results`
(`BENCH_DAILY_RESULTS_DIR`), analyze URL
`http://127.0.0.1:18105/v1/analyze` (`BENCH_DAILY_ANALYZE_URL`), hints
binary `BENCH_DAILY_HINTS_CMD` (none: ON errors fail-closed), publish
dir `BENCH_DAILY_PUBLISH_DIR` (none), metering log
`VERIFORGE_AI_METERING_LOG` (none: cost `not_measured`), bank stats
`BENCH_DAILY_BANK_STATS_URL` (public `/v1/open/bank-stats`).

Exit codes: `0` published, `1` error/incomplete/refused (nothing
published), `2` usage/validation error, `4` complete run pending
taxonomy. Same-date reruns are refused unless `--replace-same-date`
is passed; publish is atomic (temp + rename) and fail-closed. Sample
contents stay outside the repo; only the manifest hash and aggregates
are committed.

## Limits

- No system adapters: execution always refuses (exit code 3).
- Usage-log records have no kind and no duration; they are grouped as
  `unknown` unless `--usage-log-kind` says otherwise.
- Margin and break-even figures are per model call — they do not
  measure the cost of one review and are not comparable to a review
  quota, warned about in the report — until instrumentation emits
  `review_id` grouping ids so reviews can be priced as single units.
- Platform metering lines carry no tokens, so they stay unpriced.
- The manifest validator is hand-rolled and does not load
  `manifest.schema.json`; the file is documentation.
- Plan parameters (Free 50/$0, Pro 200/$15, Team 500 pooled/$60 at
  minimum seats) are defaults in `pricing.py`; override them in code
  to model different plans.
