# @mergevet/sdk

Typed TypeScript client for MergeVet's open, unauthenticated PR review API.
It sends no API key, account token, or signup material.

## Use

```ts
import { MergeVetClient } from "@mergevet/sdk";

const client = new MergeVetClient({
  baseUrl: process.env.MERGEVET_BASE_URL, // defaults to https://mergevet.com
});

const result = await client.submitPullRequestReview(
  "https://github.com/owner/repo/pull/123",
  { mode: "review", wait: true, waitSeconds: 600 },
);

if (result.status !== "completed" && result.status !== "failed" && result.status !== "cancelled") {
  const finished = await client.getOpenReview(result.job_id);
  console.log(finished.findings);
}
```

`submitDiffReview(diff, options)` accepts a unified diff instead of a pull
request URL. `wait: false` returns quickly with `202 Accepted` semantics; poll
`getOpenReview(job_id)` until the status is terminal. When open-review recording is enabled, terminal results remain available through polling after short-lived in-memory lifecycle entries are evicted, subject to the recording retention budget.

`reportBug({ title, description, category?, reviewId?, repo?, url?, contact? })`
submits an unauthenticated bug report to `POST /v1/open/bug-reports` and returns
`{ id, status: "received", ... }`. `getBugReport(id)` fetches a submitted report
by ID from `GET /v1/open/bug-reports/{id}`.

Authenticated methods (pass `apiKey` or set `MERGEVET_API_KEY`) include
`submitAudit`, `getAudit`, `proveFinding`, `provePatchLoop`
(fail-before / pass-after patch verification in E2B only; iterations
default to 5 with a hard cap of 8), `recordOutcome`, and
`dedupeAdvisory`.

The default base URL is the public MergeVet service, https://mergevet.com.
Set `MERGEVET_BASE_URL` (or pass `baseUrl`) when calling from another machine.
The legacy `VERIFORGE_BASE_URL` and `VERIFORGE_API_KEY` variables are still read
as fallbacks. Remote base URLs must use HTTPS; plaintext HTTP is accepted only
for loopback addresses such as `localhost`, `127.0.0.1`, or `::1`.

## Partial reviews (truncation)

Review limits are 50 files, 2,000,000 characters, and 20 chunks. Input over
the limits is truncated and the result is a **partial review**: check
`result.truncation.partial` and `result.truncation.summary` (reasons,
received-versus-reviewed counts, dropped file names). Findings cover only
the reviewed portion; no findings there is not proof the dropped portion is
clean. Never present a partial review as a full or clean review.

## Source and license

Source: https://github.com/veriforgeai/veriforge (BUSL-1.1, see
https://github.com/veriforgeai/veriforge/blob/main/LICENSE).
Service: https://mergevet.com
