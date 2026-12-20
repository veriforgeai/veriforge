# Veriforge Hard Negative Bank v1

The **Hard Negative Bank** records findings that real execution or a real
reviewer disposition did not support, using metadata-only records:

- a sandbox PoC proof that came back `unproven` (the target blocked or did
  not exhibit the exploit condition) or `inconclusive` (timeout, crash, or
  unsupported runtime), recorded automatically by the
  [PoC prover](poc-prover.md);
- a finding disposition of `rejected` or `false_positive`, recorded
  automatically from the [Outcome Bank](outcome-bank.md) submission paths
  (API, external program, and the GitHub App outcome command).

Hard negatives are the counterweight to the Bug Patterns Bank: they show
which finding shapes real targets and real reviewers push back on, so hint
ranking and adjudication can learn from misses as well as hits. Public
exposure is aggregate counts only.

## Privacy & Zero-Code Invariant

Hard-negative records **never store source code, diffs, file paths, finding
prose, raw repository names, or raw user identifiers**.

- `finding_fingerprint`: 64-character lowercase SHA-256 hex digest
  identifying the finding.
- `repo_hash`: 64-character lowercase SHA-256 hex digest of the repository
  (hashed server-side) or of the authenticated actor scope.
- `reason`: a bounded machine-readable slug (`poc_not_reproduced`,
  `poc_inconclusive`, `finding_rejected`, `finding_false_positive`, or a
  caller-supplied lowercase slug). Free prose is rejected, so code or
  finding text cannot be smuggled in through it.
- API request decoding uses strict `DisallowUnknownFields` and an 8 KiB
  body cap, rejecting any payload containing code, diff, or unknown keys
  with HTTP `400`.
- Formal JSON Schema:
  [`contracts/hard-negative-record.schema.json`](../contracts/hard-negative-record.schema.json).

## Schema (v1)

| Field | Type | Constraints |
|---|---|---|
| `version` | integer | `1` |
| `id` | string | `hn-<24-hex>` |
| `finding_fingerprint` | string | 64-char lowercase hex SHA-256 |
| `category` | enum | `concurrency \| error-handling \| security \| resource-lifecycle \| api-contract \| ui-state \| data-integrity \| uncategorized` |
| `language` | enum | `Go \| Rust \| TypeScript \| JavaScript \| Python \| PHP \| Gno \| Markdown \| CSS \| TOML \| YAML \| Other` |
| `pattern_ids` | string[] (optional) | Up to 10 unique `pb-*` / `sb-*` hint pattern IDs |
| `verdict` | enum | `unproven \| inconclusive \| rejected \| false_positive` |
| `reason` | string | Bounded lowercase slug, max 80 chars |
| `repo_hash` | string | 64-char lowercase hex SHA-256 |
| `source` | enum | `poc_prover \| outcome \| github_app \| api \| patch_loop` |
| `observations` | integer | `>= 1` |
| `timestamp` | string | RFC 3339 UTC timestamp |

Repeated observations of the same `(finding_fingerprint, verdict)` update
one record and increment `observations` instead of inflating the unique
total; a different verdict for the same finding stays distinguishable.

## Durable Persistence & Retention

- **Storage path**: configured via `VERIFORGE_HARD_NEGATIVE_BANK_PATH`,
  defaulting to
  `<VERIFORGE_EVAL_DATASET_DIR>/hard-negative-bank/hard-negative-bank.json`
  when `VERIFORGE_EVAL_DATASET_DIR` is set, so records survive container
  recreates.
- **File safety**: atomic temp-file write + `fsync` + `0600` permissions +
  directory sync; symlinks are rejected.
- **Fail-open**: any store I/O error during auto-recording is logged and
  never blocks a proof, a review, or an outcome submission. A store that
  fails to open falls back to a process-local in-memory store.
- **Retention**: records are retained for **90 days**
  (`VERIFORGE_HARD_NEGATIVE_RETENTION_DAYS`, default `90`, max `365`,
  capped at 50,000 records, oldest pruned first). Aggregates cover the
  retained window.

## Endpoints

### `POST /v1/hard-negatives` (Authenticated)

Records or updates one hard negative from metadata fields only
(`finding_fingerprint`, `verdict`, optional `category`, `language`,
`pattern_ids`, `reason`, and `repo` or `repo_hash` — raw repository names
are hashed server-side and never persisted). Authentication matches
`POST /v1/outcomes` (personal API key, platform bearer token, or dashboard
session with CSRF); unauthenticated calls return `401`, and payloads
carrying code or unknown fields return `400`. Rate limited per
authenticated actor (default `120/hour`,
`VERIFORGE_HARD_NEGATIVE_RATE_LIMIT` / `VERIFORGE_HARD_NEGATIVE_RATE_WINDOW`).

### `GET /v1/open/hard-negative-stats` (Public, Aggregate-Only)

Returns live aggregate counts (`total`, `observations`, `by_verdict`,
`by_category`, `by_language`, `by_source`, `retention_days`, `updated_at`)
with `Cache-Control: no-store`. Also surfaced as `hard_negative_bank` in
`GET /v1/open/bank-stats`. No fingerprints, repository hashes, or record
identifiers are ever published.

## Honest Limitations

- An `inconclusive` proof is weak evidence: it can mean an unsupported
  runtime or a harness gap rather than a wrong finding. Aggregates keep
  `inconclusive` separate from `unproven` for exactly that reason.
- Infrastructure failures (sandbox unavailable, broker errors) are never
  recorded as hard negatives; only completed sandbox evaluations and real
  reviewer dispositions count. Proofs run against caller-supplied
  replacement files are likewise never recorded against the audited
  finding, because the tested code is not the audited source.
- If the configured durable store cannot open, auto-recording stays
  fail-open in memory but explicit `POST /v1/hard-negatives` submissions
  return `503` instead of acknowledging records that would vanish on
  restart.
- Records carry no code, so the bank supports aggregate learning and
  ranking signals, not replay of the original finding.
