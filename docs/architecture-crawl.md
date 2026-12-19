# Architecture crawl

Deterministic cross-artifact consistency checks. Pattern banks catch
bug shapes inside one file; these checkers catch claims that disagree
across files — copy versus routes, examples versus schemas, anchors
versus targets, and measured claims versus evidence. No model is in
the loop: every checker is a plain rule with a regression fixture that
reconstructs a real miss, a fixed version that must stay clean, and
clean traps that must stay silent.

The four categories run in two places: as CI tests on this
repository (below), and inside the Veriforge product itself on
submitted projects (see
[Product structure findings](#product-structure-findings)). The
implementations differ — for example the CI example checker targets
this repository's review-result contract, while the product checker
selects among submitted schema contracts — so a passing CI check
does not by itself establish the product result for a project.

Run them from the repository root:

```bash
python3 -m unittest discover -s tests/archcrawl -v
```

CI runs the same command in the shared-contracts job.

## Checkers

1. **Docs vs code** (`tests/archcrawl/docs_vs_code.py`) — every
   endpoint or page claim in `README.md`, `docs/*.md`, and the landing,
   docs, and pricing copy must resolve to a real route: Go platform
   handlers, Rust gateway routes, Python AI service paths, dashboard
   SPA routes, or nginx locations. External URLs the browser calls
   (for example OSV.dev) are ignored. Regression fixture: copy
   claiming a workspace binding endpoint and page that no route backs
   is caught; the fixed `/workspace` plus `POST /v1/open/reviews`
   copy, wildcard account routes, concrete job IDs, and external API
   URLs stay silent.

2. **Example vs schema** (`tests/archcrawl/example_vs_schema.py`) —
   documented review-result JSON examples are validated against
   `contracts/review-result.schema.json` (required fields present, no
   fields outside the contract), and prose must not present optional
   finding fields (`file`, `line`, `evidence`) as always present.
   Regression fixture: an example intro implying every finding
   carries file, line, and evidence is caught; the fixed "when the
   result provides them" wording and scan-endpoint examples with
   their own finding shape stay silent.

3. **Internal anchors and links** (`tests/archcrawl/anchors_links.py`) —
   markdown links in README and docs must point at existing files,
   `#anchors` must match a heading slug in the target file (GitHub
   slug rules, duplicate headings get `-1` suffixes), and dashboard
   `/docs#anchor` hrefs must name an id the dashboard code defines.
   Regression fixture: a card anchor to a nonexistent section id and
   a markdown anchor with no matching heading are caught; valid
   anchors and duplicate-heading suffixes stay silent.

4. **Claim vs evidence** (`tests/archcrawl/claim_vs_evidence.py`) —
   public measured / precision / benchmark wording with numbers must
   point at a real measurement artifact in the same paragraph (the
   `/eval` page, a RESULT or eval doc, a dated snapshot, or a PR
   reference). Planted-bug fixture results must be labeled fixture
   and must never be dressed up as measured precision or recall.
   Design terms such as "precision-first rules" carry no numbers and
   are not claims; files that are themselves measurement artifacts
   are exempt. Regression fixture: fixture results labeled "measured
   precision" are caught; the fixed "Fixture results" label and a
   dated benchmark audit pointing at `/eval` stay silent.

5. **Outcome-inference invariants**
   (`services/platform-go/outcome_inference_invariants_test.go`) —
   permanent Go regression tests for inferred fixed outcomes: the
   touched set is the previous-head to current-head comparison, not
   the pull request's accumulated diff; truncated, partial, or
   chunk-incomplete reviews are skipped; explicit records are never
   overwritten by inference and explicit identity equals inference
   identity (covered with the existing outcome tests); renamed files
   are excluded from the compare set; a merge base that is not the
   previous head yields no touched paths; touched paths match
   exact-case. The completeness gate is the pure
   `inferenceCompleteReview` helper so each guard is tested directly.

## Product structure findings

Veriforge runs the first four checkers on submitted projects and
reports defects as first-class findings with category `architecture`,
severity `medium` (docs-vs-code, example-vs-schema, claim-vs-evidence)
or `low` (anchors and links), the exact claim line as evidence, and
file and line. The outcome-inference invariants stay regression tests
only; they are not product findings.

- **Codebase audit** (`POST /v1/audits`): the submitted bundle is
  treated as the complete project, so all four checkers run over the
  whole validated bundle. Structure findings appear in the audit
  `findings` list with `source: "deterministic"`, alongside
  surface-map and review-pipeline findings. A docs-only bundle with
  no route definitions skips docs-vs-code and says so in `warnings`
  instead of guessing.
- **Review** (open review, GitHub App, authenticated review): a
  review diff is partial, so only self-contained checks run —
  same-file and submitted-target anchors, example-vs-schema when the
  schema is in the submission, and claim-vs-evidence labeling.
  Structure findings merge after citation verification with the
  deterministic CSS findings; titles start with `Structure:` because
  review results carry no category field. Absence-based checks
  (docs-vs-code, missing link targets, dashboard card anchors) need
  the complete project and run in audit mode only.

Product limits, honestly: routes are collected from literal and
common dynamic route definitions in Go, Rust, Python,
JavaScript/TypeScript (including Next.js-style file routes), PHP, and
nginx configuration. Same-file constants and variables, string
concatenation, `fmt.Sprintf` / `format!` / `concat!` / `sprintf`
formatting, f-string, template-literal, and PHP interpolation, and a
single same-file router prefix (`nest`, `APIRouter(prefix=...)`,
`app.use`, `Route::prefix`, and similar) are resolved
deterministically without running submitted code. A registration
whose runtime prefix is unknown (for example `prefix + "/users"`)
cannot prove a documented endpoint exists, so documented endpoints
ending in its known literal suffix are skipped with an explicit
warning instead of reported, while unrelated missing endpoints are
still caught. Cross-file constants, multiple router prefixes in one
file, and fully runtime-built route strings with no literal suffix
remain unresolved.
External links are fetched only when an audit opts in
(`check_external_links: true`, or the operator sets
`VERIFORGE_AUDIT_EXTERNAL_LINKS=on`; `=off` forces it off, and the
default is off). Checking is bounded (50 links, limited concurrency,
per-request and total timeouts, redirect and body caps, a short
result cache) and SSRF-hardened: http/https on default ports only,
no URL credentials, every DNS answer must be a public address, and
connections are pinned to validated addresses. Only a definitive
404/410 (confirmed with a bounded GET when HEAD is unreliable) is
reported as a low-severity broken link; blocked, rate-limited,
unreachable, or timed-out links are inconclusive warnings, never
broken-link findings. Illustrative example/local/internal hosts are
never fetched. JSON examples are validated against discovered
contracts present in the submission (JSON Schema, contract JSON,
OpenAPI JSON/YAML with local `$ref`/`allOf`), and only when the
example clearly instances one schema: ambiguous equal matches are
skipped, abbreviated examples never trigger missing-required, and
complex composition (`anyOf`/`oneOf`, pattern properties, nested
validation) is not evaluated. OpenAPI YAML support covers the
common indentation-map/list subset; anchors, tags, and block
scalars are not guessed.
Measured claims need a measurement evidence pointer (eval or
result artifact, benchmark report link, or PR reference) in the
same paragraph; an unrelated link does not count. Architecture
findings are not eligible for sandbox PoC proof: the deterministic
cross-artifact check is the proof.
