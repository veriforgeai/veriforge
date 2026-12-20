# PoC Prover (Isolated E2B Sandbox)

The PoC prover takes a finding from a completed codebase audit
(`POST /v1/audits`), generates a bounded proof-of-concept harness, and executes
it **exclusively inside an ephemeral E2B cloud sandbox** via the existing
`services/sandbox-runner` Unix-socket broker.

Untrusted PoC code is **never** executed on the host droplet or inside the
`platform-go` container.

## Security & Isolation Guarantees

- **E2B-only execution**: Every proof runs in a fresh per-run E2B cloud sandbox
  created with `allow_internet_access=False`, preventing any network access to
  production Veriforge, the host droplet, or external services. The sandbox is
  destroyed in a `finally:` block after each run.
- **Fail-closed availability**: When `VERIFORGE_CODING_SANDBOX_SOCKET` is unset,
  `E2B_API_KEY` is missing, or the E2B broker returns an error, the endpoint
  returns HTTP `503 Service Unavailable` with `verdict: "unproven"`. It never
  falls back to local execution.
- **Resource & output caps**: Enforced by `services/sandbox-runner` (`10s`
  command timeout, `64 KiB` per-stream output cap, `1 MiB` streamed abort+kill
  ceiling, `50` files / `100k` chars per file / `400k` chars total, `2`
  concurrent runs) plus response truncation (`16 KiB` per stream) and secret
  redaction on all outputs, scripts, and logs.
- **No faked proofs**: A finding receives `verdict: "proven"` **only** when the
  sandbox exits with status `0`, does not time out, and prints the exact
  per-run random canary (`VERIFORGE_POC_VERDICT:PROVEN:<canary>`). Blocked
  targets return `verdict: "unproven"`; timeouts, missing markers, crashes, or
  unsupported runtimes return `verdict: "inconclusive"`.

## Endpoint & Contracts

- Request schema: [`contracts/poc-prove-request.schema.json`](../contracts/poc-prove-request.schema.json)
- Response schema: [`contracts/poc-prove-result.schema.json`](../contracts/poc-prove-result.schema.json)

### `POST /v1/audits/{job_id}/prove` (Authenticated)

Requires the same authentication and job-ownership check as
`GET /v1/audits/{job_id}` (personal `vf_live_` API key, platform bearer token
with `audit_read`, or dashboard session cookie with CSRF).

```json
{
  "finding_id": "audf-0123456789abcdef"
}
```

Or select by 0-based index into the audit's ranked findings (`finding_index`),
with optional `files` override (strictly validated against path traversal and
secret-filename rules) and optional `language` (`"auto"`, `"python"`, `"node"`,
or `"php"`).

### Response fields

- `verdict`: `"proven" | "unproven" | "inconclusive"`
- `verdict_reason`: plain-language explanation of the sandbox outcome
- `sandbox`: `runtime: "e2b"`, `language`, `entrypoint`, `internet_access: false`,
  `exit_code`, `timed_out`, `truncated`, `duration_ms`
- `evidence`: truncated, secret-redacted `stdout` and `stderr`, `marker_matched`,
  and SHA-256 `evidence_hash`
- `poc`: `generator`, `execution_mode`, `entrypoint`, secret-redacted `script`,
  and SHA-256 `script_hash`

Completed `unproven` and `inconclusive` proofs are recorded automatically
as metadata-only hard negatives (fail-open; proven verdicts and sandbox
infrastructure failures are never recorded). See
[hard-negative-bank.md](hard-negative-bank.md).

### `POST /v1/audits/{job_id}/patch-prove` (Authenticated)

Fail-before / pass-after patch verification with the same authentication,
job-ownership, and E2B-only isolation as the prove endpoint.

- Request schema: [`contracts/poc-patch-loop-request.schema.json`](../contracts/poc-patch-loop-request.schema.json)
- Response schema: [`contracts/poc-patch-loop-result.schema.json`](../contracts/poc-patch-loop-result.schema.json)

```json
{
  "finding_id": "audf-0123456789abcdef",
  "max_iterations": 5,
  "patch_iterations": [
    { "files": [{ "path": "plugin.php", "content": "<?php // patched copy" }] }
  ]
}
```

The exploit must first reproduce on the original code with a real per-run
canary (**fail-before**). Candidate patches are then overlaid onto a
sandbox copy of the bundle only — the audited files are never mutated —
and re-run with a fresh canary per iteration (**pass-after**) until the
canary is absent. `verdict: "proven"` means the patch is verified:
canary present before, absent after. Iterations default to 5 with a hard
cap of 8 (`max_iterations` above 8 is rejected with `400`).

Honest verdicts: a trap original that never reproduces stays `unproven`
with `iterations_used: 0` (no patch can verify against an exploit that
never fired); a still-vulnerable patch ends `unproven`; a broken patch
ends `inconclusive`; sandbox unavailability at any stage fails closed
with `503` and `verdict: "unproven"`. Patch source code is never echoed
in the response — only per-run verdict, `marker_matched`, and
`evidence_hash` summaries. Audited-source runs record a
`patch_verified` / `patch_failed` trajectory (see
[trajectory-export.md](trajectory-export.md)); a non-reproducing original
records a metadata-only hard negative. The TypeScript SDK exposes this as
`provePatchLoop`; there is no CLI or MCP wrapper yet.

## Configuration

| Environment variable | Default | Purpose |
| --- | --- | --- |
| `VERIFORGE_CODING_SANDBOX_SOCKET` | unset (Compose sets `/run/veriforge-sandbox/runner.sock`) | Unix socket path to `services/sandbox-runner` |
| `VERIFORGE_E2B_PHP_TEMPLATE` | `veriforge-php` | Custom E2B template alias/ID containing `php-cli` and `php-sqlite3` used for PHP PoC runs (built with `services/sandbox-runner/build_php_template.py`) |
| `VERIFORGE_POC_RATE_LIMIT` | `30` | Authenticated PoC prove runs per window |
| `VERIFORGE_POC_RATE_WINDOW` | `1h` | Sliding window for PoC prover rate limit |

## Honest Limitations

- WordPress/PHP findings execute directly under a real PHP 8.2 CLI binary
  inside the offline E2B `veriforge-php` sandbox template
  (`php_e2b_direct_harness`), with WordPress hooks, auth/nonce checks,
  sanitizers, and an in-memory SQLite3 `$wpdb` stubbed rather than a full
  WordPress + MySQL installation. Complex plugins that depend on full
  WordPress core bootstrapping, Composer autoloading outside the bundle, or
  MySQL-specific syntax may fail to bootstrap and return `inconclusive`.
- Python and Node findings execute directly against the staged target module
  inside the default E2B sandbox (`python_e2b_harness` / `node_e2b_harness`).
- When E2B or the configured PHP template is unavailable, the prover fails
  closed with HTTP `503 Service Unavailable` and `verdict: "unproven"`; it
  never falls back to host execution or synthetic proofs.
