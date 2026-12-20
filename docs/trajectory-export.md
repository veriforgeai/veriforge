# Veriforge Structured Trajectories & Internal Export v1

Every completed verification of an audited finding is recorded as a
**structured trajectory**: a hashed target slice, a label, metadata-only
steps, and sandbox verification proof by hash. Trajectories are the
training/evaluation-grade record of *how* a verdict was reached, without
ever storing or exporting raw code.

Recorded automatically (fail-open) from:

- the [PoC prover](poc-prover.md): every completed `proven`, `unproven`,
  or `inconclusive` sandbox proof of the audited source;
- [Outcome Bank](outcome-bank.md) `rejected` / `false_positive`
  dispositions (API, external, and GitHub App paths);
- the patch-verification loop (`patch_verified` / `patch_failed`, see
  [poc-prover.md](poc-prover.md)).

Caller-supplied replacement-file proofs are never recorded against the
audited finding, and sandbox infrastructure failures never become
trajectories.

## Schema (v1)

Formal JSON Schema:
[`contracts/trajectory-record.schema.json`](../contracts/trajectory-record.schema.json).

| Field | Meaning |
|---|---|
| `version` | `1` |
| `id` | `traj-<24-hex>` |
| `target_slice` | `finding_fingerprint` (SHA-256), `category`, `language`, optional `pattern_ids`, `repo_hash` (SHA-256). No raw code, file paths, or finding prose — ever. |
| `label` | `proven \| unproven \| inconclusive \| rejected \| false_positive \| patch_verified \| patch_failed` |
| `steps` | 1–32 metadata-only steps (`seq`, `kind`, `status`, optional `detail_code`, `duration_ms`). Kinds, statuses, and detail codes are bounded lowercase slugs; free prose is rejected, so code or secrets cannot enter a trajectory. |
| `verification_proof` | `canary_matched`, `evidence_hash` (SHA-256), `sandbox_mode` (`e2b` or `none`), `verdict`, `exit_code`, `timed_out` |
| `source` | `poc_prover \| outcome \| github_app \| patch_loop` |
| `held_out` | Always `false`. Held-out measurement data is never recorded in this bank and never exported; validation rejects `held_out: true` records, and the export filters them again as defense in depth. |
| `created_at` | RFC 3339 UTC timestamp |

## Persistence & Retention

- **Storage path**: `VERIFORGE_TRAJECTORY_BANK_PATH`, defaulting to
  `<VERIFORGE_EVAL_DATASET_DIR>/trajectory-bank/trajectory-bank.json`.
- Atomic temp-file write + `fsync` + `0600` + directory sync; symlinks
  rejected. Store-open failure falls back to volatile in-memory storage
  (auto-recording stays fail-open; the export then reports
  `X-Veriforge-Trajectory-Persistence: volatile`).
- **Retention**: 90 days (`VERIFORGE_TRAJECTORY_RETENTION_DAYS`, max 365),
  capped at 50,000 records, oldest pruned first.

## Internal Export

### `GET /v1/internal/trajectories/export.jsonl?limit=<1-1000>`

Internal-only JSON Lines export (one trajectory record per line,
`application/x-ndjson`, default limit 500).

- **Authentication**: platform bearer token with the `owner` or `operator`
  role only. Unauthenticated calls return `401`; other roles return
  `403`. Personal API keys and dashboard sessions are not internal
  credentials and are rejected.
- **Scope**: only trajectories for the authenticated principal's bound
  repository are exported.
- **Ingress**: the dashboard nginx proxy serves this route on the operator
  listener only; the public listener returns `404` for it.
- Every exported line passes secret redaction as defense in depth, even
  though records contain hashes and slugs only.
- Response headers: `X-Veriforge-Trajectory-Count` and
  `X-Veriforge-Trajectory-Persistence` (`durable` or `volatile`).

## Honest Limitations

- Trajectories deliberately carry no code, so they support aggregate
  learning, ranking, and audit of verdict quality — not replay of the
  original finding or patch.
- Outcome-sourced trajectories have `sandbox_mode: "none"` and
  `canary_matched: false`: a reviewer disposition is evidence, not a
  sandbox proof, and the schema says so explicitly.
