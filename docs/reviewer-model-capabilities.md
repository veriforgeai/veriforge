# Reviewer model capabilities in Veriforge

Probed live against the configured model provider with the production
reviewer model on 2026-12-20, then implemented where measurable. Anything the provider
rejects degrades gracefully: optional request fields are stripped and
retried once on HTTP 400, and no measurement is claimed for a capability
that did not answer.

## Probe results

| Capability | Result |
| --- | --- |
| `response_format` strict `json_schema` | Accepted and honoured; schema tokens count toward the prompt |
| `reasoning_effort` | `minimal`, `low`, `medium`, `high`, `xhigh`, `max` accepted; `none` rejected with HTTP 400 for this model, so it is never sent (`none`/`off` in config omits the field) |
| Prompt caching | Real hits: a repeated stable prefix reported `prompt_tokens_details.cached_tokens` 3,572 of 3,642 prompt tokens; review prompts report 2,164 of 2,262 (95.7%) cached |
| Usage details | `prompt_tokens_details.cached_tokens` and `completion_tokens_details.reasoning_tokens` are reported and logged per call with a cost estimate at list prices (input $0.07/MTok, cached input $0.002/MTok, output $0.35/MTok) |
| Context | 1M tokens; per-call review caps are sized well inside it (800,000 reviewed chars + 400,000 context chars + 130k output budget) |

## Implemented

- **Structured findings output** with contract validation and a plain
  prompt/parser retry on schema rejection or invalid payload, so no
  finding is lost. `VERIFORGE_AI_STRUCTURED_OUTPUT=off` disables it.
- **Reasoning effort per task**: light reviews run `low`, security/audit
  and larger reviews run `high` (env-configurable). On the same buggy
  fixture both efforts found the same 2 defects; low took 1,845 ms /
  $0.000234 uncached, high 5,427 ms / $0.000612. The clean trap was
  clean at both efforts.
- **Cached-prefix prompt order**: system instructions, mode guidance,
  and advisory pattern hints first; per-job material after. Repeat
  review cost fell from $0.000234 to $0.000087 (−63%) at 95.7% cached
  prompt tokens.
- **Long context**: raised per-call caps, a project map in the prompt,
  and read-only context that can disprove a suspicion in the same call.
  A SQL-concatenation handler flagged without context (1 finding) was
  clean with its validating caller as context (0 findings).
- **Routing pre-filter**: large multi-file review/qa jobs get a
  low-effort classification pass. Only high-confidence trivial files
  with no deterministic risk signal are routed out, skipped volume is
  capped at 30%, every skip is logged with its path, classifier failure
  fails open, and security/audit jobs are never routed. On a 10-file
  fixture (5 buggy, 5 trivial) it skipped 2 trivial files, skipped no
  buggy file, and all 5 findings survived. It is deliberately
  conservative: on small fixtures the classification call can cost more
  than the skipped review volume saves, so it only engages at 8+ files
  and 60,000+ chars and can be disabled with
  `VERIFORGE_AI_ROUTING_PREFILTER=off`.

## Queued

- **Multimodal / PDF input**: The reviewer model accepts image, audio, video, and PDF
  input, but Veriforge audit inputs are repository text today; there is
  no clean fit in the audit docs path yet. Queued until an audit input
  surface carries non-text artifacts (for example screenshots or spec
  PDFs attached to a review), at which point it should reuse the same
  structured-output and metering path.
