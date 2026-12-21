import assert from "node:assert/strict";
import test from "node:test";

import { MergeVetApiError, MergeVetClient } from "../src/index.js";
import type { BugReportResult, OpenReviewResult } from "../src/index.js";

type FetchCall = {
  url: string;
  init?: RequestInit;
};

function resultPayload(): OpenReviewResult {
  return {
    job_id: "open-0123456789abcdef01234567",
    status: "completed",
    findings: [],
    model_status: "reviewed",
    model: "muse-ember-1.1",
    repository: "octo/repo",
    pull_request: 7,
    pull_request_url: "https://github.com/octo/repo/pull/7",
    commit_sha: "0123456789abcdef0123456789abcdef01234567",
    mode: "review",
    files_reviewed: 1,
    truncated: false,
    truncation: {
      truncated: false,
      partial: false,
      reasons: [],
      limits: { max_files: 50, max_characters: 2000000, max_chunks: 20 },
      files_received: 1,
      files_reviewed: 1,
      files_dropped: 0,
      dropped_files: [],
      dropped_files_omitted: 0,
      partial_files: [],
      partial_files_omitted: 0,
      characters_received: 10,
      characters_reviewed: 10,
      characters_dropped: 0,
      chunks_received: 1,
      chunks_reviewed: 1,
      chunks_dropped: 0,
      received_counts_are_lower_bounds: false,
      summary: "Complete review input: 1 of 1 files and 10 characters admitted within the review limits: 50 files, 2,000,000 characters, 20 chunks.",
    },
    rate_limit: { limit: 30, remaining: 29, reset_at: "2026-01-01T00:00:00Z" },
  };
}

function mockFetch(payload: unknown, status = 200) {
  const calls: FetchCall[] = [];
  const fetchMock = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    calls.push({ url: String(input), init });
    return new Response(typeof payload === "string" ? payload : JSON.stringify(payload), {
      status,
      headers: { "content-type": "application/json" },
    });
  };
  return { fetchMock: fetchMock as typeof fetch, calls };
}

test("pull request submission posts the open API body without credentials", async () => {
  const { fetchMock, calls } = mockFetch(resultPayload());
  const client = new MergeVetClient({ baseUrl: "https://platform.example.test/prefix/", fetch: fetchMock });

  const result = await client.submitPullRequestReview("https://github.com/octo/repo/pull/7", {
    mode: "security",
    wait: false,
    waitSeconds: 30,
  });

  assert.deepEqual(result, resultPayload());
  assert.equal(calls[0]?.url, "https://platform.example.test/prefix/v1/open/reviews");
  assert.equal(calls[0]?.init?.method, "POST");
  assert.ok(calls[0]?.init?.signal instanceof AbortSignal);
  assert.equal(calls[0]?.init?.signal?.aborted, false);
  const headers = calls[0]?.init?.headers as Headers;
  assert.equal(headers.get("content-type"), "application/json");
  assert.equal(headers.get("authorization"), null);
  assert.deepEqual(JSON.parse(String(calls[0]?.init?.body)), {
    pull_request_url: "https://github.com/octo/repo/pull/7",
    mode: "security",
    wait: false,
    wait_seconds: 30,
  });
});

test("pull request submission accepts the API trailing-slash URL form", async () => {
  const { fetchMock, calls } = mockFetch(resultPayload());
  const client = new MergeVetClient({ baseUrl: "https://platform.example.test", fetch: fetchMock });

  await client.submitPullRequestReview("https://github.com/octo/repo/pull/7/", { wait: false });

  assert.equal(calls.length, 1);
  assert.deepEqual(JSON.parse(String(calls[0]?.init?.body)).pull_request_url, "https://github.com/octo/repo/pull/7/");
});

test("diff submission posts the unified diff", async () => {
  const { fetchMock, calls } = mockFetch(resultPayload(), 202);
  const client = new MergeVetClient({ baseUrl: "https://platform.example.test", fetch: fetchMock });

  await client.submitDiffReview("diff --git a/a.go b/a.go\n");

  assert.deepEqual(JSON.parse(String(calls[0]?.init?.body)), { diff: "diff --git a/a.go b/a.go\n", wait: true, wait_seconds: 180 });
});

test("requested wait includes the initial server wait", async () => {
  const calls: FetchCall[] = [];
  const fetchMock = (async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    calls.push({ url: String(input), init });
    await new Promise((resolve) => setTimeout(resolve, 1100));
    return new Response(JSON.stringify({ ...resultPayload(), status: "running", findings: [] }), {
      status: 202,
      headers: { "content-type": "application/json" },
    });
  }) as typeof fetch;
  const client = new MergeVetClient({ baseUrl: "https://platform.example.test", fetch: fetchMock });

  const result = await client.submitPullRequestReview("https://github.com/octo/repo/pull/7", { waitSeconds: 1 });

  assert.equal(result.status, "running");
  assert.equal(calls.length, 1);
});

test("the default base URL is the public MergeVet service", async () => {
  const previousMergeVet = process.env.MERGEVET_BASE_URL;
  const previousVeriforge = process.env.VERIFORGE_BASE_URL;
  delete process.env.MERGEVET_BASE_URL;
  delete process.env.VERIFORGE_BASE_URL;
  try {
    const { fetchMock, calls } = mockFetch(resultPayload());
    const client = new MergeVetClient({ fetch: fetchMock });

    await client.getOpenReview("open-0123456789abcdef01234567");

    assert.equal(calls[0]?.url, "https://mergevet.com/v1/open/reviews/open-0123456789abcdef01234567");
  } finally {
    if (previousMergeVet !== undefined) {
      process.env.MERGEVET_BASE_URL = previousMergeVet;
    }
    if (previousVeriforge !== undefined) {
      process.env.VERIFORGE_BASE_URL = previousVeriforge;
    }
  }
});

test("MERGEVET_BASE_URL configures the default remote endpoint", async () => {
  const previous = process.env.MERGEVET_BASE_URL;
  process.env.MERGEVET_BASE_URL = "https://platform.example.test/env";
  try {
    const { fetchMock, calls } = mockFetch(resultPayload());
    const client = new MergeVetClient({ fetch: fetchMock });

    await client.getOpenReview("open-0123456789abcdef01234567");

    assert.equal(calls[0]?.url, "https://platform.example.test/env/v1/open/reviews/open-0123456789abcdef01234567");
  } finally {
    if (previous === undefined) {
      delete process.env.MERGEVET_BASE_URL;
    } else {
      process.env.MERGEVET_BASE_URL = previous;
    }
  }
});

test("legacy VERIFORGE_BASE_URL is still honored as a fallback, and MERGEVET_BASE_URL wins", async () => {
  const previousMergeVet = process.env.MERGEVET_BASE_URL;
  const previousVeriforge = process.env.VERIFORGE_BASE_URL;
  delete process.env.MERGEVET_BASE_URL;
  process.env.VERIFORGE_BASE_URL = "https://legacy.example.test/env";
  try {
    const { fetchMock, calls } = mockFetch(resultPayload());
    const client = new MergeVetClient({ fetch: fetchMock });

    await client.getOpenReview("open-0123456789abcdef01234567");

    assert.equal(calls[0]?.url, "https://legacy.example.test/env/v1/open/reviews/open-0123456789abcdef01234567");

    process.env.MERGEVET_BASE_URL = "https://platform.example.test/env";
    const preferred = mockFetch(resultPayload());
    const preferredClient = new MergeVetClient({ fetch: preferred.fetchMock });

    await preferredClient.getOpenReview("open-0123456789abcdef01234567");

    assert.equal(preferred.calls[0]?.url, "https://platform.example.test/env/v1/open/reviews/open-0123456789abcdef01234567");
  } finally {
    if (previousMergeVet === undefined) {
      delete process.env.MERGEVET_BASE_URL;
    } else {
      process.env.MERGEVET_BASE_URL = previousMergeVet;
    }
    if (previousVeriforge === undefined) {
      delete process.env.VERIFORGE_BASE_URL;
    } else {
      process.env.VERIFORGE_BASE_URL = previousVeriforge;
    }
  }
});

test("explicit baseUrl works when process is unavailable", () => {
  const descriptor = Object.getOwnPropertyDescriptor(globalThis, "process");
  Object.defineProperty(globalThis, "process", { value: undefined, configurable: true, writable: true });
  try {
    assert.doesNotThrow(() => new MergeVetClient({ baseUrl: "https://platform.example.test" }));
  } finally {
    if (descriptor) {
      Object.defineProperty(globalThis, "process", descriptor);
    }
  }
});

test("invalid input is rejected before making a request", async () => {
  const { fetchMock, calls } = mockFetch(resultPayload());
  const client = new MergeVetClient({ baseUrl: "https://platform.example.test", fetch: fetchMock });

  await assert.rejects(client.submitPullRequestReview("https://evil.example/octo/repo/pull/7"), /github\.com/);
  await assert.rejects(client.submitDiffReview(""), /must not be empty/);
  await assert.rejects(client.submitDiffReview("diff", { waitSeconds: 901 }), /waitSeconds/);
  await assert.rejects(client.getOpenReview("not-an-open-job"), /jobId/);
  assert.equal(calls.length, 0);
});

test("recordOutcome posts authenticated metadata-only payload to /v1/outcomes", async () => {
  const fp = "a".repeat(64);
  const responseBody = {
    id: "out-0123456789abcdef01234567",
    updated: false,
    finding_fingerprint: fp,
    outcome: "fixed",
    pattern_ids: ["pb-go-nil-check"],
    category: "error-handling",
    language: "Go",
    source: "mcp",
    timestamp: "2026-12-19T12:00:00Z",
    rate_limit: { limit: 120, remaining: 119, reset_at: "2026-12-19T13:00:00Z" },
  };
  const { fetchMock, calls } = mockFetch(responseBody, 201);
  const client = new MergeVetClient({
    baseUrl: "https://platform.example.test",
    apiKey: "vf_live_testsecret",
    fetch: fetchMock,
  });

  const res = await client.recordOutcome({
    outcome: "fixed",
    findingFingerprint: fp,
    patternIds: ["pb-go-nil-check"],
    category: "error-handling",
    language: "Go",
    repo: "veriforgeai/veriforge",
    source: "mcp",
  });

  assert.deepEqual(res, responseBody);
  assert.equal(calls[0]?.url, "https://platform.example.test/v1/outcomes");
  assert.equal(calls[0]?.init?.method, "POST");
  const headers = calls[0]?.init?.headers as Headers;
  assert.equal(headers.get("authorization"), "Bearer vf_live_testsecret");
  assert.deepEqual(JSON.parse(String(calls[0]?.init?.body)), {
    outcome: "fixed",
    finding_fingerprint: fp,
    pattern_ids: ["pb-go-nil-check"],
    category: "error-handling",
    language: "Go",
    repo: "veriforgeai/veriforge",
    source: "mcp",
  });
});

test("recordOutcome rejects missing apiKey or invalid inputs before sending", async () => {
  const { fetchMock, calls } = mockFetch({});
  const unauthClient = new MergeVetClient({
    baseUrl: "https://platform.example.test",
    apiKey: "",
    fetch: fetchMock,
  });
  await assert.rejects(
    unauthClient.recordOutcome({ outcome: "accepted", findingFingerprint: "a".repeat(64) }),
    /apiKey/,
  );

  const authClient = new MergeVetClient({
    baseUrl: "https://platform.example.test",
    apiKey: "vf_live_key",
    fetch: fetchMock,
  });
  await assert.rejects(
    authClient.recordOutcome({ outcome: "accepted", findingFingerprint: "not-hex" }),
    /findingFingerprint/,
  );
  await assert.rejects(
    authClient.recordOutcome({ outcome: "accepted" }),
    /findingFingerprint or both jobId and findingIndex/,
  );
  assert.equal(calls.length, 0);
});

test("getOutcomeStats fetches /v1/open/outcome-stats", async () => {
  const payload = {
    bank: "outcome",
    available: true,
    total: 45,
    decided_total: 45,
    acceptance_rate: 0.8444,
    by_outcome: { fixed: 38, false_positive: 7 },
    by_category: { security: 13 },
    by_language: { Go: 18 },
    by_source: { seed_dogfood: 45 },
    weighted_patterns: 0,
    weights_enabled: false,
    generated_at: "2026-12-19T12:00:00Z",
  };
  const { fetchMock, calls } = mockFetch(payload);
  const client = new MergeVetClient({ baseUrl: "https://platform.example.test", fetch: fetchMock });
  const stats = await client.getOutcomeStats();
  assert.equal(stats.total, 45);
  assert.equal(calls[0]?.url, "https://platform.example.test/v1/open/outcome-stats");
});

test("baseUrl rejects credentials, non-http schemes, query, and fragment components", () => {
  assert.throws(() => new MergeVetClient({ baseUrl: "ftp://example.test" }), /http or https/);
  assert.throws(() => new MergeVetClient({ baseUrl: "http://user:pass@example.test" }), /credentials/);
  assert.throws(() => new MergeVetClient({ baseUrl: "http://example.test" }), /remote baseUrl must use https/);
  assert.throws(() => new MergeVetClient({ baseUrl: "http://127.evil.test" }), /remote baseUrl must use https/);
  assert.doesNotThrow(() => new MergeVetClient({ baseUrl: "http://localhost:8088" }));
  assert.doesNotThrow(() => new MergeVetClient({ baseUrl: "http://127.0.0.2:8088" }));
  assert.doesNotThrow(() => new MergeVetClient({ baseUrl: "http://[::1]:8088" }));
  assert.throws(() => new MergeVetClient({ baseUrl: "http://example.test/path?x=1" }), /query or fragment/);
  assert.throws(() => new MergeVetClient({ baseUrl: "http://example.test/path#x" }), /query or fragment/);
});

test("structured API errors expose status, code, and body", async () => {
  const body = { error: { code: "rate_limited", message: "open review rate limit exceeded for this IP" } };
  const { fetchMock } = mockFetch(body, 429);
  const client = new MergeVetClient({ baseUrl: "https://platform.example.test", fetch: fetchMock });

  const error = await client.submitDiffReview("diff").catch((caught: unknown) => caught);

  assert.ok(error instanceof MergeVetApiError);
  assert.equal(error.status, 429);
  assert.equal(error.code, "rate_limited");
  assert.equal(error.message, "MergeVet API error 429: open review rate limit exceeded for this IP");
  assert.deepEqual(error.body, body);
});

test("plain-text API errors remain available without JSON parsing requirements", async () => {
  const { fetchMock } = mockFetch("not found", 404);
  const client = new MergeVetClient({ baseUrl: "https://platform.example.test", fetch: fetchMock });

  const error = await client.getOpenReview("open-0123456789abcdef01234567").catch((caught: unknown) => caught);

  assert.ok(error instanceof MergeVetApiError);
  assert.equal(error.status, 404);
  assert.equal(error.body, "not found");
});

test("fetch is invoked without the client as its receiver", async () => {
  let receiver: unknown = "not-called";
  function fetchMock(this: unknown): Promise<Response> {
    receiver = this;
    return Promise.resolve(new Response(JSON.stringify(resultPayload())));
  }
  const client = new MergeVetClient({ baseUrl: "https://platform.example.test", fetch: fetchMock as typeof fetch });

  await client.getOpenReview("open-0123456789abcdef01234567");

  assert.equal(receiver, undefined);
});

test("requests do not follow redirects to unvalidated targets", async () => {
  const { fetchMock, calls } = mockFetch(resultPayload());
  const client = new MergeVetClient({ baseUrl: "https://platform.example.test", fetch: fetchMock });

  await client.submitDiffReview("diff", { wait: false });

  assert.equal(calls[0]?.init?.redirect, "error");
});

test("polling failure returns the accepted result with its job id", async () => {
  const running = { ...resultPayload(), status: "running" as const };
  let calls = 0;
  const fetchMock = async (): Promise<Response> => {
    calls += 1;
    if (calls > 1) {
      throw new TypeError("poll connection failed");
    }
    return new Response(JSON.stringify(running), { status: 202, headers: { "content-type": "application/json" } });
  };
  const client = new MergeVetClient({ baseUrl: "https://platform.example.test", fetch: fetchMock as typeof fetch });

  const result = await client.submitDiffReview("diff", { waitSeconds: 1 });

  assert.equal(result.job_id, running.job_id);
  assert.equal(result.status, "running");
  assert.equal(calls, 2);
});

test("the initial server wait is capped for native fetch headers", async () => {
  const { fetchMock, calls } = mockFetch(resultPayload());
  const client = new MergeVetClient({ baseUrl: "https://platform.example.test", fetch: fetchMock });

  await client.submitDiffReview("diff", { waitSeconds: 900 });

  assert.deepEqual(JSON.parse(String(calls[0]?.init?.body)), { diff: "diff", wait: true, wait_seconds: 180 });
});

function bugReportPayload(): BugReportResult {
  return {
    id: "bug-0123456789abcdef01234567",
    status: "received",
    title: "Missed null check",
    description: "Parser crashed on empty header",
    category: "missed-bug",
    review_id: "open-0123456789abcdef01234567",
    repo: "octo/repo",
    url: "https://github.com/octo/repo/pull/7",
    created_at: "2026-12-17T08:00:00Z",
    rate_limit: { limit: 30, remaining: 29, reset_at: "2026-12-17T09:00:00Z" },
  };
}

test("reportBug posts to /v1/open/bug-reports without credentials", async () => {
  const { fetchMock, calls } = mockFetch(bugReportPayload(), 201);
  const client = new MergeVetClient({ baseUrl: "https://platform.example.test/prefix/", fetch: fetchMock });

  const result = await client.reportBug({
    title: " Missed null check ",
    description: " Parser crashed on empty header ",
    category: "missed-bug",
    reviewId: "open-0123456789abcdef01234567",
    repo: "octo/repo",
    url: "https://github.com/octo/repo/pull/7",
    contact: "dev@example.com",
  });

  assert.deepEqual(result, bugReportPayload());
  assert.equal(calls[0]?.url, "https://platform.example.test/prefix/v1/open/bug-reports");
  assert.equal(calls[0]?.init?.method, "POST");
  assert.ok(calls[0]?.init?.signal instanceof AbortSignal);
  assert.equal(calls[0]?.init?.signal?.aborted, false);
  const headers = calls[0]?.init?.headers as Headers;
  assert.equal(headers.get("authorization"), null);
  assert.deepEqual(JSON.parse(String(calls[0]?.init?.body)), {
    title: "Missed null check",
    description: "Parser crashed on empty header",
    category: "missed-bug",
    review_id: "open-0123456789abcdef01234567",
    repo: "octo/repo",
    url: "https://github.com/octo/repo/pull/7",
    contact: "dev@example.com",
  });
});

test("reportBug and getBugReport validate input before sending requests", async () => {
  const { fetchMock, calls } = mockFetch(bugReportPayload());
  const client = new MergeVetClient({ baseUrl: "https://platform.example.test", fetch: fetchMock });

  await assert.rejects(client.reportBug({ title: "   ", description: "desc" }), /title/);
  await assert.rejects(client.reportBug({ title: "a".repeat(201), description: "desc" }), /at most 200 characters/);
  await assert.rejects(client.reportBug({ title: "bug", description: "" }), /description/);
  await assert.rejects(client.reportBug({ title: "bug", description: "a".repeat(10_001) }), /at most 10000 characters/);
  await assert.rejects(
    client.reportBug({ title: "bug", description: "desc", category: "invalid" as never }),
    /category/,
  );
  await assert.rejects(client.getBugReport("not-a-bug-id"), /bug report id/);
  assert.equal(calls.length, 0);

  const maxTitle = "a".repeat(200);
  const maxDescription = "b".repeat(10_000);
  await client.reportBug({ title: ` ${maxTitle} `, description: ` ${maxDescription} ` });
  assert.deepEqual(JSON.parse(String(calls[0]?.init?.body)), {
    title: maxTitle,
    description: maxDescription,
  });

  const fetched = await client.getBugReport("bug-0123456789abcdef01234567");
  assert.equal(fetched.id, "bug-0123456789abcdef01234567");
  assert.equal(calls[1]?.url, "https://platform.example.test/v1/open/bug-reports/bug-0123456789abcdef01234567");
  assert.ok(calls[1]?.init?.signal instanceof AbortSignal);
  assert.equal(calls[1]?.init?.signal?.aborted, false);
});

test("submitAudit, getAudit, proveFinding, and dedupeAdvisory authenticate and validate inputs", async () => {
  const calls: Array<{ url: string; method: string; auth: string | null; body?: unknown }> = [];
  const client = new MergeVetClient({
    baseUrl: "https://platform.example.test",
    apiKey: "vf_live_test",
    fetch: async (input, init) => {
      const url = String(input);
      const headers = new Headers(init?.headers);
      calls.push({
        url,
        method: init?.method ?? "GET",
        auth: headers.get("authorization"),
        body: typeof init?.body === "string" ? JSON.parse(init.body) : undefined,
      });
      if (url.endsWith("/v1/audits/dedupe")) {
        return new Response(JSON.stringify({
          read_only: true,
          source: "osv.dev",
          ecosystem: "npm",
          package: "lodash",
          advisories_checked: 1,
          likely_duplicate: true,
          confidence: "high",
          matches: [],
          note: "ok",
          rate_limit: { limit: 60, remaining: 59, reset_at: "2026-12-19T19:00:00Z" },
          checked_at: "2026-12-19T18:00:00Z",
        }), { status: 200 });
      }
      if (url.endsWith("/prove")) {
        return new Response(JSON.stringify({
          proof_id: "poc-0123456789abcdef01234567",
          job_id: "audit-0123456789abcdef01234567",
          finding_id: "audf-0123456789abcdef",
          verdict: "proven",
          verdict_reason: "ok",
          sandbox: { runtime: "e2b", language: "python", entrypoint: "poc.py", internet_access: false, exit_code: 0, timed_out: false, truncated: false, duration_ms: 10 },
          evidence: { stdout: "", stderr: "", marker_matched: true, evidence_hash: "a".repeat(64) },
          poc: { generator: "deterministic_harness", execution_mode: "python_e2b_harness", entrypoint: "poc.py", script: "", script_hash: "b".repeat(64) },
          rate_limit: { limit: 30, remaining: 29, reset_at: "2026-12-19T19:00:00Z" },
          created_at: "2026-12-19T18:00:00Z",
        }), { status: 200 });
      }
      return new Response(JSON.stringify({
        job_id: "audit-0123456789abcdef01234567",
        status: "completed",
        repository: "wp/sample",
        ref: "1.0.0",
        mode: "audit",
        surface_map: {
          ecosystems_detected: ["wordpress"],
          files_scanned: 1,
          entry_points: [],
          access_control: { capability_checks: [], nonce_checks: [], auth_guards: [] },
          summary: {
            total_entry_points: 0,
            unauthenticated_count: 0,
            authenticated_count: 0,
            admin_count: 0,
            unknown_exposure_count: 0,
            unguarded_entry_points: 0,
            capability_check_count: 0,
            nonce_check_count: 0,
            auth_guard_count: 0,
          },
        },
        findings: [],
        truncation: {
          truncated: false,
          partial: false,
          reasons: [],
          limits: { max_files: 50, max_characters: 2000000, max_chunks: 20 },
          files_received: 1,
          files_reviewed: 1,
          files_dropped: 0,
          dropped_files: [],
          dropped_files_omitted: 0,
          partial_files: [],
          partial_files_omitted: 0,
          characters_received: 10,
          characters_reviewed: 10,
          characters_dropped: 0,
          chunks_received: 1,
          chunks_reviewed: 1,
          chunks_dropped: 0,
          received_counts_are_lower_bounds: false,
          summary: "ok",
        },
        bank_context: {
          bug_bank_available: true,
          bug_bank_total: 1,
          bug_bank_security_total: 1,
          security_bank_available: true,
          security_bank_total: 1,
          injected_hint_ids: [],
        },
        rate_limit: { limit: 60, remaining: 59, reset_at: "2026-12-19T19:00:00Z" },
        created_at: "2026-12-19T18:00:00Z",
      }), { status: 200 });
    },
  });

  await assert.rejects(
    client.submitAudit({ repository: "wp/sample", files: [{ path: "../evil.php", content: "x" }] }),
    /segments|traversal|relative/i,
  );
  await assert.rejects(
    client.proveFinding({ jobId: "audit-0123456789abcdef01234567" }),
    /exactly one/i,
  );
  await assert.rejects(
    client.dedupeAdvisory({ ecosystem: "npm", package: "lodash", findingTitle: "Bug", cwe: "bad" }),
    /CWE-/,
  );
  assert.equal(calls.length, 0);

  const submitted = await client.submitAudit({
    repository: "wp/sample",
    ecosystem: "wordpress",
    files: [{ path: "plugin.php", content: "<?php echo 1;" }],
  });
  assert.equal(submitted.job_id, "audit-0123456789abcdef01234567");
  assert.equal(calls[0]?.auth, "Bearer vf_live_test");
  assert.equal((calls[0]?.body as { wait?: boolean }).wait, false);

  const fetchedAudit = await client.getAudit("audit-0123456789abcdef01234567");
  assert.equal(fetchedAudit.status, "completed");

  const proved = await client.proveFinding({
    jobId: "audit-0123456789abcdef01234567",
    findingId: "audf-0123456789abcdef",
  });
  assert.equal(proved.verdict, "proven");

  const deduped = await client.dedupeAdvisory({
    ecosystem: "npm",
    package: "lodash",
    version: "4.17.15",
    findingTitle: "Prototype pollution",
    cwe: "CWE-1321",
  });
  assert.equal(deduped.likely_duplicate, true);
  assert.equal(calls.length, 4);

  // Polling error in submitAudit(wait: true) preserves accepted job_id
  let pollAttempt = 0;
  const pollFailClient = new MergeVetClient({
    baseUrl: "https://platform.example.test",
    apiKey: "vf_live_test",
    fetch: async (input) => {
      const url = String(input);
      if (url.endsWith("/v1/audits")) {
        return new Response(JSON.stringify({ ...submitted, status: "queued" }), { status: 202 });
      }
      pollAttempt += 1;
      return new Response(JSON.stringify({ error: { code: "unavailable", message: "retry" } }), { status: 503 });
    },
  });
  const preserved = await pollFailClient.submitAudit({
    repository: "wp/sample",
    files: [{ path: "plugin.php", content: "<?php echo 1;" }],
    wait: true,
    waitSeconds: 5,
  });
  assert.equal(preserved.job_id, "audit-0123456789abcdef01234567");
  assert.equal(preserved.status, "queued");
  assert.equal(pollAttempt, 1);
});

test("provePatchLoop authenticates, validates the iteration cap, and posts candidate patches", async () => {
  const calls: Array<{ url: string; auth: string | null; body?: unknown }> = [];
  const client = new MergeVetClient({
    baseUrl: "https://platform.example.test",
    apiKey: "vf-test-key",
    fetch: async (input, init) => {
      const headers = new Headers(init?.headers);
      calls.push({
        url: String(input),
        auth: headers.get("authorization"),
        body: typeof init?.body === "string" ? JSON.parse(init.body) : undefined,
      });
      const run = {
        verdict: "proven",
        verdict_reason: "ok",
        marker_matched: true,
        evidence_hash: "a".repeat(64),
        language: "php",
        execution_mode: "php_e2b_harness",
        exit_code: 0,
        timed_out: false,
        duration_ms: 10,
      };
      return new Response(JSON.stringify({
        proof_id: "poc-0123456789abcdef01234567",
        job_id: "audit-0123456789abcdef01234567",
        finding_id: "audf-0123456789abcdef",
        verdict: "proven",
        verdict_reason: "patch verified",
        iterations_used: 1,
        max_iterations: 5,
        before: run,
        attempts: [{ iteration: 1, ...run, verdict: "unproven", marker_matched: false, exit_code: 10 }],
        sandbox_runtime: "e2b",
        rate_limit: { limit: 30, remaining: 29, reset_at: "2026-12-19T19:00:00Z", unlimited: false },
        created_at: "2026-12-19T18:00:00Z",
      }), { status: 200 });
    },
  });

  await assert.rejects(
    client.provePatchLoop({
      jobId: "audit-0123456789abcdef01234567",
      findingId: "audf-0123456789abcdef",
      maxIterations: 9,
      patchIterations: [{ files: [{ path: "plugin.php", content: "<?php // safe" }] }],
    }),
    /between 1 and 8/,
  );
  await assert.rejects(
    client.provePatchLoop({
      jobId: "audit-0123456789abcdef01234567",
      findingId: "audf-0123456789abcdef",
      patchIterations: [],
    }),
    /between 1 and 8/,
  );
  assert.equal(calls.length, 0);

  const result = await client.provePatchLoop({
    jobId: "audit-0123456789abcdef01234567",
    findingId: "audf-0123456789abcdef",
    patchIterations: [{ files: [{ path: "plugin.php", content: "<?php // safe" }] }],
  });
  assert.equal(result.verdict, "proven");
  assert.equal(result.before.marker_matched, true);
  assert.equal(result.attempts[0]?.marker_matched, false);
  assert.equal(calls.length, 1);
  assert.match(calls[0]!.url, /\/v1\/audits\/audit-0123456789abcdef01234567\/patch-prove$/);
  assert.equal(calls[0]?.auth, "Bearer vf-test-key");
  const body = calls[0]?.body as { patch_iterations?: unknown[] };
  assert.equal(body.patch_iterations?.length, 1);
});
