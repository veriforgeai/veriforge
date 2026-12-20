# Veriforge Retrieval Benchmark — Held-Out Evaluation (18 Dec 2026)

## Objective

Measure optional retrieval layers incrementally on the **same held-out benchmark** with **identical reviewer prompts** (`configured reviewer`, temperature `0`, deterministic citation verification) and enable in production **only** the layers that beat the previous configuration:

- **Config A (Baseline):** Local deterministic retrieval
- **Config B (+ External semantic retrieval):** Optional external embedding recall
- **Config C (+ Local scoring):** Optional local CPU cross-encoder scoring
- **Config D (+ Cross-session memory):** Optional cross-session pattern memory over Config B (strict zero-customer-code allowlisted structural-tag queries)

## Strict Isolation & Privacy Guarantees

1. **Zero held-out leakage:** All held-out measurement entries are rejected before index build, memory archival, or runtime injection. Held-out entry contents and identifiers are never published.
2. **Deterministic citation gate:** Every finding emitted under any retrieval config must pass deterministic diff citation verification; a Bug Patterns Bank hint alone never creates a finding.
3. **Zero customer code in memory:** memory sync archives only adjudicated production Bug Patterns Bank patterns. Runtime memory recall sends only language names, fixed allowlisted structural concept tags, and bank class names.
4. **Minimized query privacy:** Only changed hunks and enclosing signatures (secret-redacted before dispatch) are sent to external retrieval.

## Benchmark Summary (12 Held-Out Bugs + 4 Clean Traps)

Measured on **18 Dec 2026 (UTC)** against the 4,109-pattern production index (prior to later curation waves; all four configs evaluated against the same index and identical 12 stratified held-out bugs across Go, Python, Rust, TypeScript plus 4 clean traps):

| Config | Layer | Recall@5 | Hint Hit Rate | Held-Out Caught | Precision / Clean Traps | Retrieval p50 / p95 | Production Status |
|---|---|---:|---:|---:|---:|---:|---|
| **A** | Local deterministic baseline | 3/12 (25.0%) | 11/12 (91.7%) | 6/12 (50.0%) | 100% (4/4 traps, 0 FP) | 2ms / 4ms | Always-on fail-open fallback |
| **B** | + External semantic retrieval | **7/12 (58.3%)** | **12/12 (100%)** | **8/12 (66.7%)** | **100% (4/4 traps, 0 FP)** | **3.0s / 5.4s** | **ON** |
| **C** | + Local CPU scoring | 6/12 (50.0%) | 12/12 (100%) | 6/12 (50.0%) | 100% (4/4 traps, 0 FP) | 71.5s / 94.1s | **OFF** |
| **D** | + Cross-session memory (over Config B) | 7/12 (58.3%) | 12/12 (100%) | 7/12 (58.3%)* | 100% (4/4 traps, 0 FP) | 9.8s / 14.5s | **OFF** |

*\*Config D had 1 AI analyze client timeout (193.7s) on a held-out entry; all 16/16 retrieval queries completed within the 30s timeout and failed open cleanly where memory returned no matching archived identifier.*

## Layer-by-Layer Analysis & Decisions

### 1. Config B — ENABLED
- **Delta vs Config A:** +33.3 pts Recall@5 (3/12 → 7/12, **2.33x**), +8.3 pts Hint Hit Rate (91.7% → 100%), +16.7 pts end-to-end held-out catch rate (6/12 → 8/12), **0 false positives** across all 4 clean traps.
- **Latency:** 3.0s p50 / 5.4s p95 retrieval latency. Whole-bank indexing of 4,109 patterns is a one-off cost; incremental wave updates reuse unchanged vectors and embed only new patterns in under a second.

### 2. Config C — DELIBERATELY LEFT OFF
- **Delta vs Config B:** -8.3 pts Recall@5 (7/12 → 6/12), -16.7 pts held-out catch rate (8/12 → 6/12), and +68.5s p50 latency (3.0s → 71.5s, p95 94.1s). Two queries fell back cleanly when scores fell below the operator-set minimum and one timed out at 90s and failed open cleanly to external retrieval.
- **Architecture note:** the pluggable scoring layer remains available to re-benchmark and enable if a low-latency option becomes available.

### 3. Config D — DELIBERATELY LEFT OFF
- **Delta vs Config B:** +0.0 pts Recall@5 (7/12 → 7/12), +6.8s p50 retrieval latency (3.0s → 9.8s, p95 14.5s), and much higher per-review cost because memory-backed recall consumes large prompt and renewal budgets per query.
- **Root cause:** archival compaction succeeded (4,109/4,109 patterns compacted in 4/4 batches, 86 archived messages), and reducing recall work cut latency to ~6–10s. Under the non-negotiable privacy rule (zero customer code in memory — only allowlisted structural concept tags), the memory layer does not reliably pinpoint novel archived identifiers beyond what external semantic retrieval already recalls at far lower cost.

## Reproducing the Benchmark

The platform's `benchmark-retrieval` CLI runs the configs against a held-out dataset and the configured retrieval layers; dataset paths, index paths, and API credentials are supplied by the operator via flags or environment and stay out of published artifacts.
