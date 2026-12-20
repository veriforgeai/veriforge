# Veriforge Retrieval

## Source of Truth & Precision Gate

The deterministic curated Bug Patterns Bank remains the sole source of truth for pattern definitions. Optional external recall, fast in-process hybrid matching, and memory layers only choose and remember candidate patterns from the curated production bank:

1. **Deterministic precision gate:** Every finding produced during a review still passes deterministic citation verification against the submitted diff/source. A retrieved hint alone never creates a finding.
2. **Held-out isolation:** Measurement and held-out entries are rejected at index build time, index load time, and retrieval construction.
3. **Fail-open guarantee:** Per-request timeouts, transport errors, missing or stale indexes, or monthly budget limits fall back immediately to local deterministic retrieval. Retrieval never blocks or fails a review.

## Privacy & Data Minimization

- **Index side:** Only Veriforge's own curated Bug Patterns Bank pattern text is indexed. No customer repositories or held-out benchmarks are indexed.
- **Query side:** Before querying any optional external retrieval layer, MergeVet extracts only changed diff hunks and declaration signatures, strips credentials and secrets, and caps total query length. Those minimized hunks and signatures can contain customer source lines, identifiers, and literals, so treat external retrieval queries as external transit with secrets masked, not as zero-code egress.
- **Feature defaults:** All external retrieval layers default to **OFF**. Enabling any layer requires explicit operator opt-in after held-out evaluation passes.

## Monthly Budget Guard

All optional external retrieval layers share a thread-safe monthly budget guard priced at the provider's published list rates. When the monthly limit is reached, external retrieval is disabled and reviews continue with local deterministic retrieval. Operator variable names and defaults are listed in [docs/configuration.md](configuration.md).

## Local Hybrid Matching

Fast in-process hybrid matching combines lexical and structural signals with the available retrieval ranking using pure local computation (no network calls, no per-call cost). It preserves the underlying ranking scores and remains fail-open to local deterministic retrieval. Optional local or hosted scoring layers stay pluggable and default **OFF** until a re-benchmark shows improvement without regressions.

## Optional Cross-Session Memory

An optional cross-session memory layer can suggest previously seen pattern identifiers and is default **OFF**.

- **Zero customer code:** memory sync writes only adjudicated compressed curated Bug Patterns Bank patterns and rejects held-out or measurement entries. Runtime recall sends only language names, fixed allowlisted structural concept tags, and already-recalled pattern class names — never customer source lines, identifiers, paths, or literals.
- **Merge & precision gate:** recalled identifiers are verified against the deterministic local production bank before merge; hints remain bounded per review and are labelled in metadata and logs.
