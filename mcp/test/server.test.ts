import assert from "node:assert/strict";
import test from "node:test";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import {
  VeriforgeClient,
  type AdvisoryDedupeResult,
  type AuditResult,
  type BugReportInput,
  type BugReportResult,
  type OpenReviewResult,
  type OutcomeBankStats,
  type ProveFindingResult,
  type RecordOutcomeInput,
  type RecordOutcomeResult,
  type SubmitReviewOptions,
} from "@sieralabsveriforge/sdk";

import { createVeriforgeMcpServer, type VeriforgeReviewClient } from "../src/index.js";

function resultPayload(): OpenReviewResult {
  return {
    job_id: "open-0123456789abcdef01234567",
    status: "queued",
    findings: [],
    model_status: "skipped",
    repository: "octo/repo",
    pull_request: 7,
    pull_request_url: "https://github.com/octo/repo/pull/7",
    commit_sha: "0123456789abcdef0123456789abcdef01234567",
    mode: "review",
    files_reviewed: 0,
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

function bugReportPayload(): BugReportResult {
  return {
    id: "bug-0123456789abcdef01234567",
    status: "received",
    title: "Missed race condition",
    description: "Map mutated without mutex in handler",
    category: "missed-bug",
    review_id: "open-0123456789abcdef01234567",
    repo: "octo/repo",
    url: "https://github.com/octo/repo/pull/7",
    created_at: "2026-12-17T08:00:00Z",
    rate_limit: { limit: 30, remaining: 29, reset_at: "2026-12-17T09:00:00Z" },
  };
}

async function connectedClient(reviewClient: VeriforgeReviewClient) {
  const server = createVeriforgeMcpServer({ client: reviewClient });
  const client = new Client({ name: "veriforge-test", version: "0.1.0" });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await Promise.all([
    server.connect(serverTransport),
    client.connect(clientTransport),
  ]);
  return { server, client };
}

test("MCP server exposes the open review and bug report tools", async () => {
  const reviewClient: VeriforgeReviewClient = {
    submitPullRequestReview: async () => resultPayload(),
    submitDiffReview: async () => resultPayload(),
    getOpenReview: async () => resultPayload(),
    reportBug: async () => bugReportPayload(),
  };
  const { server, client } = await connectedClient(reviewClient);
  try {
    const { tools } = await client.listTools();
    assert.deepEqual(tools.map((tool) => tool.name).sort(), [
      "veriforge_dedupe_advisory",
      "veriforge_get_audit",
      "veriforge_get_review",
      "veriforge_outcome_stats",
      "veriforge_prove_finding",
      "veriforge_record_outcome",
      "veriforge_report_bug",
      "veriforge_review_diff",
      "veriforge_review_pull_request",
      "veriforge_submit_audit",
    ]);
  } finally {
    await Promise.all([client.close(), server.close()]);
  }
});

test("pull request tool defaults to asynchronous submission and returns JSON", async () => {
  const calls: Array<{ pullRequestUrl: string; options?: SubmitReviewOptions }> = [];
  const reviewClient: VeriforgeReviewClient = {
    submitPullRequestReview: async (pullRequestUrl, options) => {
      calls.push({ pullRequestUrl, options });
      return resultPayload();
    },
    submitDiffReview: async () => resultPayload(),
    getOpenReview: async () => resultPayload(),
    reportBug: async () => bugReportPayload(),
  };
  const { server, client } = await connectedClient(reviewClient);
  try {
    const result = await client.callTool({
      name: "veriforge_review_pull_request",
      arguments: { pull_request_url: "https://github.com/octo/repo/pull/7" },
    });

    assert.deepEqual(calls, [{
      pullRequestUrl: "https://github.com/octo/repo/pull/7",
      options: { mode: undefined, wait: false, waitSeconds: undefined },
    }]);
    const content = result.content as Array<{ type: string; text: string }>;
    assert.equal(content[0]?.type, "text");
    assert.deepEqual(JSON.parse(content[0]?.text ?? ""), resultPayload());
  } finally {
    await Promise.all([client.close(), server.close()]);
  }
});

test("get review tool forwards the open job id", async () => {
  const jobIds: string[] = [];
  const reviewClient: VeriforgeReviewClient = {
    submitPullRequestReview: async () => resultPayload(),
    submitDiffReview: async () => resultPayload(),
    getOpenReview: async (jobId) => {
      jobIds.push(jobId);
      return { ...resultPayload(), status: "completed", model_status: "reviewed" };
    },
    reportBug: async () => bugReportPayload(),
  };
  const { server, client } = await connectedClient(reviewClient);
  try {
    await client.callTool({
      name: "veriforge_get_review",
      arguments: { job_id: "open-0123456789abcdef01234567" },
    });

    assert.deepEqual(jobIds, ["open-0123456789abcdef01234567"]);
  } finally {
    await Promise.all([client.close(), server.close()]);
  }
});

test("report bug tool forwards fields and returns JSON", async () => {
  const reports: BugReportInput[] = [];
  const reviewClient: VeriforgeReviewClient = {
    submitPullRequestReview: async () => resultPayload(),
    submitDiffReview: async () => resultPayload(),
    getOpenReview: async () => resultPayload(),
    reportBug: async (input) => {
      reports.push(input);
      return bugReportPayload();
    },
  };
  const { server, client } = await connectedClient(reviewClient);
  try {
    const result = await client.callTool({
      name: "veriforge_report_bug",
      arguments: {
        title: "Missed race condition",
        description: "Map mutated without mutex in handler",
        category: "missed-bug",
        review_id: "open-0123456789abcdef01234567",
        repo: "octo/repo",
        url: "https://github.com/octo/repo/pull/7",
        contact: "dev@example.com",
      },
    });

    assert.deepEqual(reports, [{
      title: "Missed race condition",
      description: "Map mutated without mutex in handler",
      category: "missed-bug",
      reviewId: "open-0123456789abcdef01234567",
      repo: "octo/repo",
      url: "https://github.com/octo/repo/pull/7",
      contact: "dev@example.com",
    }]);
    const content = result.content as Array<{ type: string; text: string }>;
    assert.equal(content[0]?.type, "text");
    assert.deepEqual(JSON.parse(content[0]?.text ?? ""), bugReportPayload());
  } finally {
    await Promise.all([client.close(), server.close()]);
  }
});

test("record outcome and outcome stats tools delegate cleanly", async () => {
  const recorded: RecordOutcomeInput[] = [];
  const fp = "b".repeat(64);
  const outcomeRes: RecordOutcomeResult = {
    id: "out-0123456789abcdef01234567",
    updated: false,
    finding_fingerprint: fp,
    outcome: "fixed",
    category: "security",
    language: "Go",
    source: "mcp",
    timestamp: "2026-12-19T12:00:00Z",
    rate_limit: { limit: 120, remaining: 119, reset_at: "2026-12-19T13:00:00Z" },
  };
  const statsRes: OutcomeBankStats = {
    bank: "outcome",
    available: true,
    total: 46,
    decided_total: 46,
    acceptance_rate: 0.8478,
    by_outcome: { fixed: 39, false_positive: 7 },
    by_category: { security: 14 },
    by_language: { Go: 19 },
    by_source: { seed_dogfood: 45, mcp: 1 },
    weighted_patterns: 0,
    weights_enabled: false,
    generated_at: "2026-12-19T12:00:00Z",
  };
  const reviewClient: VeriforgeReviewClient = {
    submitPullRequestReview: async () => resultPayload(),
    submitDiffReview: async () => resultPayload(),
    getOpenReview: async () => resultPayload(),
    reportBug: async () => bugReportPayload(),
    recordOutcome: async (input) => {
      recorded.push(input);
      return outcomeRes;
    },
    getOutcomeStats: async () => statsRes,
  };
  const { server, client } = await connectedClient(reviewClient);
  try {
    const recResult = await client.callTool({
      name: "veriforge_record_outcome",
      arguments: {
        outcome: "fixed",
        finding_fingerprint: fp,
        category: "security",
        language: "Go",
      },
    });
    assert.deepEqual(recorded, [{
      outcome: "fixed",
      findingFingerprint: fp,
      jobId: undefined,
      findingIndex: undefined,
      patternIds: undefined,
      category: "security",
      language: "Go",
      repo: undefined,
      source: "mcp",
    }]);
    const recContent = recResult.content as Array<{ type: string; text: string }>;
    assert.deepEqual(JSON.parse(recContent[0]?.text ?? ""), outcomeRes);

    const statsResult = await client.callTool({ name: "veriforge_outcome_stats", arguments: {} });
    const statsContent = statsResult.content as Array<{ type: string; text: string }>;
    assert.deepEqual(JSON.parse(statsContent[0]?.text ?? ""), statsRes);
  } finally {
    await Promise.all([client.close(), server.close()]);
  }
});

function auditPayload(): AuditResult {
  return {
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
    findings: [
      {
        finding_id: "audf-0123456789abcdef",
        rank: 1,
        risk_score: 12,
        severity: "high",
        exposure: "unauthenticated",
        file: "plugin.php",
        line: 5,
        category: "security",
        title: "Unauthenticated SQL injection",
        evidence: "$wpdb->query($_POST['id'])",
        evidence_ref: "plugin.php:5",
        pattern_hint_ids: [],
        source: "deterministic",
        validated: true,
        citation_verified: true,
      },
    ],
    truncation: resultPayload().truncation,
    model_status: "reviewed",
    bank_context: {
      bug_bank_available: true,
      bug_bank_total: 8463,
      bug_bank_security_total: 700,
      security_bank_available: true,
      security_bank_total: 4373,
      injected_hint_ids: [],
    },
    rate_limit: { limit: 60, remaining: 59, reset_at: "2026-12-19T19:00:00Z" },
    created_at: "2026-12-19T18:00:00Z",
  };
}

function provePayload(): ProveFindingResult {
  return {
    proof_id: "poc-0123456789abcdef01234567",
    job_id: "audit-0123456789abcdef01234567",
    finding_id: "audf-0123456789abcdef",
    verdict: "proven",
    verdict_reason: "Canary matched in isolated E2B sandbox.",
    sandbox: {
      runtime: "e2b",
      language: "python",
      entrypoint: "poc.py",
      internet_access: false,
      exit_code: 0,
      timed_out: false,
      truncated: false,
      duration_ms: 420,
    },
    evidence: {
      stdout: "VERIFORGE_POC_VERDICT:PROVEN:abc123",
      stderr: "",
      marker_matched: true,
      evidence_hash: "a".repeat(64),
    },
    poc: {
      generator: "deterministic_harness",
      execution_mode: "php_wp_e2b_harness",
      entrypoint: "poc.py",
      script: "print('ok')",
      script_hash: "b".repeat(64),
    },
    rate_limit: { limit: 30, remaining: 29, reset_at: "2026-12-19T19:00:00Z" },
    created_at: "2026-12-19T18:01:00Z",
  };
}

function dedupePayload(): AdvisoryDedupeResult {
  return {
    read_only: true,
    source: "osv.dev",
    ecosystem: "npm",
    package: "lodash",
    version: "4.17.15",
    advisories_checked: 2,
    likely_duplicate: true,
    confidence: "high",
    matches: [
      {
        id: "GHSA-p6mc-m468-83gw",
        aliases: ["CVE-2020-8203"],
        summary: "Prototype pollution in lodash",
        advisory_url: "https://osv.dev/vulnerability/GHSA-p6mc-m468-83gw",
        cwe_ids: ["CWE-1321"],
        matched_signals: ["version_affected", "cwe_exact"],
        score: 0.92,
      },
    ],
    note: "Read-only public OSV.dev advisory check.",
    rate_limit: { limit: 60, remaining: 59, reset_at: "2026-12-19T19:00:00Z" },
    checked_at: "2026-12-19T18:02:00Z",
  };
}

test("audit, prove, and dedupe MCP tools work via mocked fetch and surface 401/404/503/validation errors", async () => {
  const requests: Array<{ url: string; method: string; auth: string | null; body: unknown }> = [];
  let mode: "ok" | "401" | "404" | "503" = "ok";

  const mockFetch: typeof fetch = async (input, init) => {
    const url = String(input);
    const headers = new Headers(init?.headers);
    const body = typeof init?.body === "string" ? JSON.parse(init.body) : undefined;
    requests.push({ url, method: init?.method ?? "GET", auth: headers.get("authorization"), body });

    if (mode === "401") {
      return new Response(JSON.stringify({ error: { code: "unauthorized", message: "invalid api key" } }), { status: 401 });
    }
    if (mode === "404") {
      return new Response(JSON.stringify({ error: { code: "job_not_found", message: "audit job not found" } }), { status: 404 });
    }
    if (mode === "503") {
      return new Response(JSON.stringify({ error: { code: "sandbox_unavailable", message: "E2B sandbox unavailable" } }), { status: 503 });
    }
    if (url.endsWith("/v1/audits/dedupe")) {
      return new Response(JSON.stringify(dedupePayload()), { status: 200 });
    }
    if (url.endsWith("/prove")) {
      return new Response(JSON.stringify(provePayload()), { status: 200 });
    }
    if (url.endsWith("/v1/audits")) {
      return new Response(JSON.stringify({ ...auditPayload(), status: "queued" }), { status: 202 });
    }
    return new Response(JSON.stringify(auditPayload()), { status: 200 });
  };

  const sdkClient = new VeriforgeClient({
    baseUrl: "https://veriforge.example",
    apiKey: "vf_live_testkey",
    fetch: mockFetch,
  });
  const { server, client } = await connectedClient(sdkClient);
  try {
    // 1. Submit audit (defaults to wait: false)
    const submitRes = await client.callTool({
      name: "veriforge_submit_audit",
      arguments: {
        repository: "wp/sample",
        ecosystem: "wordpress",
        files: [{ path: "plugin.php", content: "<?php echo 1;" }],
      },
    });
    assert.equal(submitRes.isError, undefined);
    const submitJson = JSON.parse((submitRes.content as Array<{ text: string }>)[0]!.text);
    assert.equal(submitJson.job_id, "audit-0123456789abcdef01234567");
    assert.equal(requests[0]?.auth, "Bearer vf_live_testkey");
    assert.equal((requests[0]?.body as { wait?: boolean }).wait, false);

    // 2. Get audit
    const getRes = await client.callTool({
      name: "veriforge_get_audit",
      arguments: { job_id: "audit-0123456789abcdef01234567" },
    });
    assert.equal(getRes.isError, undefined);
    const getJson = JSON.parse((getRes.content as Array<{ text: string }>)[0]!.text);
    assert.equal(getJson.status, "completed");

    // 3. Prove finding
    const proveRes = await client.callTool({
      name: "veriforge_prove_finding",
      arguments: {
        job_id: "audit-0123456789abcdef01234567",
        finding_id: "audf-0123456789abcdef",
        language: "auto",
      },
    });
    assert.equal(proveRes.isError, undefined);
    const proveJson = JSON.parse((proveRes.content as Array<{ text: string }>)[0]!.text);
    assert.equal(proveJson.verdict, "proven");

    // 4. Dedupe advisory
    const dedupeRes = await client.callTool({
      name: "veriforge_dedupe_advisory",
      arguments: {
        ecosystem: "npm",
        package: "lodash",
        version: "4.17.15",
        finding_title: "Prototype pollution in lodash",
        cwe: "CWE-1321",
      },
    });
    assert.equal(dedupeRes.isError, undefined);
    const dedupeJson = JSON.parse((dedupeRes.content as Array<{ text: string }>)[0]!.text);
    assert.equal(dedupeJson.likely_duplicate, true);
    assert.equal(dedupeJson.matches[0]?.id, "GHSA-p6mc-m468-83gw");

    // 5. Validation error: prove with neither finding_id nor finding_index
    const badProve = await client.callTool({
      name: "veriforge_prove_finding",
      arguments: { job_id: "audit-0123456789abcdef01234567" },
    });
    assert.equal(badProve.isError, true);
    assert.match((badProve.content as Array<{ text: string }>)[0]!.text, /exactly one of finding_id or finding_index/i);

    // 6. 401 unauthorized surfaced as tool error
    mode = "401";
    const unauth = await client.callTool({
      name: "veriforge_get_audit",
      arguments: { job_id: "audit-0123456789abcdef01234567" },
    });
    assert.equal(unauth.isError, true);
    assert.match((unauth.content as Array<{ text: string }>)[0]!.text, /401/);

    // 7. 404 not found surfaced as tool error
    mode = "404";
    const notFound = await client.callTool({
      name: "veriforge_get_audit",
      arguments: { job_id: "audit-0123456789abcdef01234567" },
    });
    assert.equal(notFound.isError, true);
    assert.match((notFound.content as Array<{ text: string }>)[0]!.text, /404/);

    // 8. 503 prove unavailable surfaced as tool error
    mode = "503";
    const unavailable = await client.callTool({
      name: "veriforge_prove_finding",
      arguments: { job_id: "audit-0123456789abcdef01234567", finding_index: 0 },
    });
    assert.equal(unavailable.isError, true);
    assert.match((unavailable.content as Array<{ text: string }>)[0]!.text, /503/);
  } finally {
    await Promise.all([client.close(), server.close()]);
  }
});
