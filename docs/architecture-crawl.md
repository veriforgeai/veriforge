# Architecture crawl

Deterministic cross-artifact consistency checks. Pattern banks catch
bug shapes inside one file; these checkers catch claims that disagree
across files — copy versus routes, examples versus schemas, anchors
versus targets, and measured claims versus evidence. No model is in
the loop: every checker is a plain rule with a regression fixture that
reconstructs a real miss, a fixed version that must stay clean, and
clean traps that must stay silent.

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
