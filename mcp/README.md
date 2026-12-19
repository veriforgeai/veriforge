# @sieralabsveriforge/mcp

Stdio MCP server exposing Veriforge's open PR reviewer, codebase audit,
isolated PoC prover, advisory dedupe, and Outcome Bank tools for MCP-capable
agents. It uses `@sieralabsveriforge/sdk`. Open review, bug-report, and
outcome-stats tools require no API key; audit, prove, dedupe, and
record-outcome tools use `VERIFORGE_API_KEY`.

## Run published package

```bash
VERIFORGE_BASE_URL=https://veriforge.sieralabs.com npx -y @sieralabsveriforge/mcp
```

The default base URL is already `https://veriforge.sieralabs.com`, the public
Veriforge service. Set `VERIFORGE_BASE_URL` when the service is
reachable through another host or reverse proxy. Remote base URLs must use
HTTPS; plaintext HTTP is accepted only for loopback addresses.

## Build from source

From the repository root:

```bash
npm install
npm run build
node mcp/bin/veriforge-mcp.js
```

## MCP client configuration

```json
{
  "mcpServers": {
    "veriforge": {
      "command": "npx",
      "args": ["-y", "@sieralabsveriforge/mcp"],
      "env": {
        "VERIFORGE_BASE_URL": "https://veriforge.sieralabs.com"
      }
    }
  }
}
```

## Tools

| Tool | Auth | Purpose |
| --- | --- | --- |
| `veriforge_review_pull_request` | None | Submit a public GitHub PR URL and return the open review result |
| `veriforge_review_diff` | None | Submit unified diff text and return the open review result |
| `veriforge_get_review` | None | Poll an `open-*` job while it is queued or running |
| `veriforge_report_bug` | None | Submit a bug report (`missed-bug`, `false-positive`, `product-bug`, or `other`) |
| `veriforge_outcome_stats` | None | Fetch live public aggregate-only Outcome Bank stats |
| `veriforge_record_outcome` | `VERIFORGE_API_KEY` | Record a metadata-only finding disposition in the Outcome Bank |
| `veriforge_submit_audit` | `VERIFORGE_API_KEY` | Submit a file bundle (1..500 files, <= 8 MiB) to `POST /v1/audits` (defaults to `wait: false`) |
| `veriforge_get_audit` | `VERIFORGE_API_KEY` | Poll or fetch an `audit-*` job from `GET /v1/audits/{job_id}` |
| `veriforge_prove_finding` | `VERIFORGE_API_KEY` | Run a finding PoC inside an isolated E2B sandbox (`POST /v1/audits/{job_id}/prove`; requires `finding_id` or `finding_index`) |
| `veriforge_dedupe_advisory` | `VERIFORGE_API_KEY` | Read-only pre-submit duplicate check against public OSV.dev advisories (`POST /v1/audits/dedupe`) |

Review submission accepts `mode` (`review`, `security`, or `qa`), `wait`, and
`wait_seconds`. Submissions default to `wait: false` so agents receive a job ID
for explicit polling; set `wait: true` only in runtimes with a longer tool
deadline. Open-review recording lets polling return terminal recorded results
after the platform's short in-memory lifecycle entry has been evicted, subject
to the recording retention budget.

`veriforge_report_bug` accepts required `title` and `description`, plus optional
`category` (`missed-bug`, `false-positive`, `product-bug`, or `other`, default
`other`), `review_id`, `repo`, `url`, and `contact`, and returns the stored
report `id` and `status: "received"` as JSON.

## Deployment note

Run the stdio server in the agent's own environment. If it is instead run as a
shared long-lived process on allowlisted owner infrastructure, every agent using
that process shares the infrastructure's unlimited open-review rate identity.
A non-allowlisted host still gives all agents using one shared MCP process a
single per-IP rate bucket; it does not distinguish those callers. Use separate
egress identities or a caller-aware limiter when each agent needs its own
allowance.

## Partial reviews (truncation)

Review limits are 50 files, 2,000,000 characters, and 20 chunks. Input over
the limits is truncated and the result is a **partial review**: check
`result.truncation.partial` and `result.truncation.summary` (reasons,
received-versus-reviewed counts, dropped file names). Findings cover only
the reviewed portion; no findings there is not proof the dropped portion is
clean. Never present a partial review as a full or clean review.
