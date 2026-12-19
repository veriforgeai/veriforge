import assert from "node:assert/strict";
import { mkdtemp, mkdir, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";

import { collectAuditBundle, MAX_AUDIT_BODY_BYTES, MAX_AUDIT_FILES, validateAuditPath } from "../src/audit-bundle.js";
import { runCli } from "../src/cli.js";
import type { AdvisoryDedupeResult, AuditResult, ProveResult } from "../src/types.js";

function sampleAuditResult(status: AuditResult["status"] = "completed"): AuditResult {
  return {
    job_id: "audit-0123456789abcdef01234567",
    status,
    repository: "local/fixture",
    ref: "HEAD-0000000",
    mode: "audit",
    surface_map: {
      ecosystems_detected: ["wordpress"],
      files_scanned: 1,
      entry_points: [],
      access_control: { capability_checks: [], nonce_checks: [], auth_guards: [] },
      summary: {
        total_entry_points: 1,
        unauthenticated_count: 1,
        authenticated_count: 0,
        admin_count: 0,
        unknown_exposure_count: 0,
        unguarded_entry_points: 1,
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
        line: 4,
        category: "security",
        title: "Unauthenticated SQL injection",
        evidence: "$wpdb->query($_POST['id'])",
        evidence_ref: "plugin.php:4",
        pattern_hint_ids: [],
        source: "deterministic",
        validated: true,
        citation_verified: true,
      },
    ],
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
      characters_received: 64,
      characters_reviewed: 64,
      characters_dropped: 0,
      chunks_received: 1,
      chunks_reviewed: 1,
      chunks_dropped: 0,
      received_counts_are_lower_bounds: false,
      summary: "Complete audit input.",
    },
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

function sampleProveResult(): ProveResult {
  return {
    proof_id: "poc-0123456789abcdef01234567",
    job_id: "audit-0123456789abcdef01234567",
    finding_id: "audf-0123456789abcdef",
    verdict: "proven",
    verdict_reason: "Canary matched inside E2B sandbox.",
    sandbox: {
      runtime: "e2b",
      language: "python",
      entrypoint: "poc.py",
      internet_access: false,
      exit_code: 0,
      timed_out: false,
      truncated: false,
      duration_ms: 350,
    },
    evidence: {
      stdout: "VERIFORGE_POC_VERDICT:PROVEN:abc",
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

function sampleDedupeResult(): AdvisoryDedupeResult {
  return {
    read_only: true,
    source: "osv.dev",
    ecosystem: "npm",
    package: "lodash",
    version: "4.17.15",
    advisories_checked: 3,
    likely_duplicate: true,
    confidence: "high",
    matches: [
      {
        id: "GHSA-p6mc-m468-83gw",
        aliases: ["CVE-2020-8203"],
        summary: "Prototype Pollution in lodash",
        advisory_url: "https://osv.dev/vulnerability/GHSA-p6mc-m468-83gw",
        cwe_ids: ["CWE-1321"],
        matched_signals: ["version_affected"],
        score: 0.9,
      },
    ],
    note: "Read-only public OSV.dev advisory check.",
    rate_limit: { limit: 60, remaining: 59, reset_at: "2026-12-19T19:00:00Z" },
    checked_at: "2026-12-19T18:02:00Z",
  };
}

function captureIo(overrides: Partial<Parameters<typeof runCli>[1]> = {}) {
  let out = "";
  let err = "";
  return {
    io: {
      stdout: (t: string) => {
        out += t;
      },
      stderr: (t: string) => {
        err += t;
      },
      pollIntervalMs: 5,
      overallTimeoutMs: 5_000,
      ...overrides,
    },
    get stdout() {
      return out;
    },
    get stderr() {
      return err;
    },
  };
}

test("validateAuditPath mirrors server path safety rules", () => {
  assert.equal(validateAuditPath("plugin.php"), null);
  assert.equal(validateAuditPath("includes/admin/settings.php"), null);
  assert.notEqual(validateAuditPath(""), null);
  assert.notEqual(validateAuditPath("/etc/passwd"), null);
  assert.notEqual(validateAuditPath("./plugin.php"), null);
  assert.notEqual(validateAuditPath("../secret.php"), null);
  assert.notEqual(validateAuditPath("a\\b.php"), null);
  assert.notEqual(validateAuditPath("a/%2e%2e/b.php"), null);
  assert.notEqual(validateAuditPath("bad\x07name.php"), null);
});

test("collectAuditBundle skips .git, node_modules, symlinks, binary, oversize, and enforces file/body caps", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "veriforge-audit-bundle-"));
  try {
    await mkdir(path.join(dir, ".git"));
    await writeFile(path.join(dir, ".git", "config"), "ignored");
    await mkdir(path.join(dir, "node_modules", "pkg"), { recursive: true });
    await writeFile(path.join(dir, "node_modules", "pkg", "index.js"), "ignored");
    await writeFile(path.join(dir, "good.php"), "<?php echo 'ok';\n");
    await writeFile(path.join(dir, "bom.php"), Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from("<?php echo 'bom';\n")]));
    await writeFile(path.join(dir, "bad-utf8.txt"), Buffer.from([0xff, 0xfe, 0x80]));
    await writeFile(path.join(dir, "binary.bin"), Buffer.from([0x89, 0x50, 0x4e, 0x00, 0x01]));
    await writeFile(path.join(dir, "big.txt"), "x".repeat(4096));
    await symlink(path.join(dir, "good.php"), path.join(dir, "link.php"));
    await writeFile(path.join(dir, "enc%2ename.txt"), "disallowed");

    const bundle = await collectAuditBundle(dir, {
      maxSingleFileBytes: 1024,
      maxFiles: MAX_AUDIT_FILES,
      maxBodyBytes: MAX_AUDIT_BODY_BYTES,
    });

    assert.deepEqual(bundle.files.map((f) => f.path), ["bom.php", "good.php"]);
    assert.equal(bundle.files[0]?.content.charCodeAt(0), 0xfeff);
    assert.equal(bundle.skippedIgnoredDirs, 2);
    assert.equal(bundle.skippedBinary, 2);
    assert.equal(bundle.skippedOversize, 1);
    assert.equal(bundle.skippedSpecial, 1);
    assert.equal(bundle.skippedInvalidPath, 1);

    // Enforce file count cap
    const capDir = await mkdtemp(path.join(tmpdir(), "veriforge-audit-cap-"));
    try {
      await writeFile(path.join(capDir, "a.txt"), "a");
      await writeFile(path.join(capDir, "b.txt"), "b");
      await writeFile(path.join(capDir, "c.txt"), "c");
      const capped = await collectAuditBundle(capDir, { maxFiles: 2 });
      assert.deepEqual(capped.files.map((f) => f.path), ["a.txt", "b.txt"]);
      assert.equal(capped.skippedFileCap, 1);

      // Enforce body byte cap
      const bodyCapped = await collectAuditBundle(capDir, { maxBodyBytes: 2048 + 40 });
      assert.equal(bodyCapped.files.length, 1);
      assert.equal(bodyCapped.skippedBodyCap, 2);
    } finally {
      await rm(capDir, { recursive: true, force: true });
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("veriforge audit submit and status with --wait work with mocked fetch and emit JSON/human output", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "veriforge-audit-cli-"));
  try {
    await writeFile(path.join(dir, "plugin.php"), "<?php add_action('wp_ajax_nopriv_x', 'x');\n");
    await writeFile(path.join(dir, "logo.png"), Buffer.from([0x00, 0x01, 0x02]));

    const calls: Array<{ url: string; method: string; auth: string | null; body?: unknown }> = [];
    let pollCount = 0;
    const fetchImpl: typeof fetch = async (input, init) => {
      const url = String(input);
      const headers = new Headers(init?.headers);
      const body = typeof init?.body === "string" ? JSON.parse(init.body) : undefined;
      calls.push({ url, method: init?.method ?? "GET", auth: headers.get("authorization"), body });

      if (url.endsWith("/v1/audits")) {
        return new Response(JSON.stringify(sampleAuditResult("queued")), { status: 202 });
      }
      pollCount += 1;
      return new Response(
        JSON.stringify(sampleAuditResult(pollCount >= 2 ? "completed" : "running")),
        { status: 200 },
      );
    };

    const cap = captureIo({
      cwd: dir,
      env: { VERIFORGE_API_KEY: "vf_live_secret" },
      fetchImpl,
    });
    const code = await runCli(
      ["audit", "submit", dir, "--repo", "wp/sample", "--ecosystem", "wordpress", "--wait", "--json"],
      cap.io,
    );
    assert.equal(code, 0, cap.stderr);
    assert.match(cap.stderr, /skipped 1 binary or invalid UTF-8 file/i);
    assert.equal(calls.length, 3);
    assert.equal(calls[0]?.auth, "Bearer vf_live_secret");
    assert.equal((calls[0]?.body as { repository: string }).repository, "wp/sample");
    assert.equal((calls[0]?.body as { wait: boolean }).wait, true);
    const parsed = JSON.parse(cap.stdout) as AuditResult;
    assert.equal(parsed.status, "completed");
    assert.equal(parsed.findings?.[0]?.finding_id, "audf-0123456789abcdef");

    // Status poll with --wait in human mode
    pollCount = 0;
    const statusCap = captureIo({
      env: { VERIFORGE_API_KEY: "vf_live_secret" },
      fetchImpl,
    });
    const statusCode = await runCli(
      ["audit", "status", "audit-0123456789abcdef01234567", "--wait"],
      statusCap.io,
    );
    assert.equal(statusCode, 0, statusCap.stderr);
    assert.match(statusCap.stdout, /Job: audit-0123456789abcdef01234567/);
    assert.match(statusCap.stdout, /Unauthenticated SQL injection/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("veriforge prove and dedupe succeed and handle 401, 404, 503, and validation errors", async () => {
  let statusToReturn = 200;
  let errorPayload: unknown;
  const calls: Array<{ url: string; body?: unknown }> = [];

  const fetchImpl: typeof fetch = async (input, init) => {
    const url = String(input);
    const body = typeof init?.body === "string" ? JSON.parse(init.body) : undefined;
    calls.push({ url, body });
    if (statusToReturn !== 200) {
      return new Response(JSON.stringify(errorPayload), { status: statusToReturn });
    }
    if (url.endsWith("/prove")) {
      return new Response(JSON.stringify(sampleProveResult()), { status: 200 });
    }
    if (url.endsWith("/dedupe")) {
      return new Response(JSON.stringify(sampleDedupeResult()), { status: 200 });
    }
    return new Response(JSON.stringify(sampleAuditResult()), { status: 200 });
  };

  // Prove success (JSON)
  const proveCap = captureIo({ env: { VERIFORGE_API_KEY: "vf_live_key" }, fetchImpl });
  const proveCode = await runCli(
    ["prove", "--job-id", "audit-0123456789abcdef01234567", "--finding-id", "audf-0123456789abcdef", "--language", "auto", "--json"],
    proveCap.io,
  );
  assert.equal(proveCode, 0, proveCap.stderr);
  assert.equal((JSON.parse(proveCap.stdout) as ProveResult).verdict, "proven");

  // Dedupe success (human)
  const dedupeCap = captureIo({ env: { VERIFORGE_API_KEY: "vf_live_key" }, fetchImpl });
  const dedupeCode = await runCli(
    ["dedupe", "--ecosystem", "npm", "--package", "lodash", "--version", "4.17.15", "--title", "Prototype pollution", "--cwe", "CWE-1321", "--keywords", "merge,defaultsDeep"],
    dedupeCap.io,
  );
  assert.equal(dedupeCode, 0, dedupeCap.stderr);
  assert.match(dedupeCap.stdout, /Likely duplicate: yes \(confidence: high\)/);
  assert.match(dedupeCap.stdout, /GHSA-p6mc-m468-83gw/);

  // 401 error
  statusToReturn = 401;
  errorPayload = { error: { code: "unauthorized", message: "authentication required" } };
  const unauthCap = captureIo({ env: { VERIFORGE_API_KEY: "bad" }, fetchImpl });
  assert.equal(await runCli(["audit", "status", "audit-0123456789abcdef01234567"], unauthCap.io), 2);
  assert.match(unauthCap.stderr, /401/);

  // 404 error
  statusToReturn = 404;
  errorPayload = { error: { code: "job_not_found", message: "audit job not found" } };
  const notFoundCap = captureIo({ env: { VERIFORGE_API_KEY: "vf_live_key" }, fetchImpl });
  assert.equal(await runCli(["audit", "status", "audit-0123456789abcdef01234567"], notFoundCap.io), 2);
  assert.match(notFoundCap.stderr, /404/);

  // 503 prove unavailable
  statusToReturn = 503;
  errorPayload = { error: { code: "sandbox_unavailable", message: "E2B sandbox unavailable" } };
  const unavailCap = captureIo({ env: { VERIFORGE_API_KEY: "vf_live_key" }, fetchImpl });
  assert.equal(
    await runCli(["prove", "--job-id", "audit-0123456789abcdef01234567", "--finding-index", "0"], unavailCap.io),
    2,
  );
  assert.match(unavailCap.stderr, /503/);

  // Validation errors: missing API key, both finding-id and finding-index, bad ecosystem
  const noKeyCap = captureIo({ env: {}, fetchImpl });
  assert.equal(await runCli(["dedupe", "--ecosystem", "npm", "--package", "lodash", "--title", "Bug"], noKeyCap.io), 2);
  assert.match(noKeyCap.stderr, /VERIFORGE_API_KEY/);

  const bothCap = captureIo({ env: { VERIFORGE_API_KEY: "vf_live_key" }, fetchImpl });
  assert.equal(
    await runCli(["prove", "--job-id", "audit-0123456789abcdef01234567", "--finding-id", "audf-0123456789abcdef", "--finding-index", "0"], bothCap.io),
    2,
  );
  assert.match(bothCap.stderr, /exactly one/i);

  const badEcoCap = captureIo({ env: { VERIFORGE_API_KEY: "vf_live_key" }, fetchImpl });
  assert.equal(await runCli(["dedupe", "--ecosystem", "bogus", "--package", "x", "--title", "Bug"], badEcoCap.io), 2);
  assert.match(badEcoCap.stderr, /--ecosystem/);

  // Help flags exit 0
  for (const args of [["audit", "--help"], ["prove", "--help"], ["dedupe", "--help"]]) {
    const hCap = captureIo({ env: {} });
    assert.equal(await runCli(args, hCap.io), 0);
    assert.match(hCap.stdout, /Usage:/);
  }

  // Empty --dir exits 2
  const emptyDirCap = captureIo({ env: { VERIFORGE_API_KEY: "vf_live_key" }, fetchImpl });
  assert.equal(await runCli(["audit", "submit", "--dir="], emptyDirCap.io), 2);
  assert.match(emptyDirCap.stderr, /--dir/);

  // Completed audit with model_status skipped prints result and exits 2
  const skippedFetch: typeof fetch = async () =>
    new Response(
      JSON.stringify({
        ...sampleAuditResult("completed"),
        model_status: "skipped",
        findings: [null, { ...sampleAuditResult().findings![0], evidence: 123 as unknown as string }],
      }),
      { status: 200 },
    );
  const skippedCap = captureIo({ env: { VERIFORGE_API_KEY: "vf_live_key" }, fetchImpl: skippedFetch });
  assert.equal(await runCli(["audit", "status", "audit-0123456789abcdef01234567"], skippedCap.io), 2);
  assert.match(skippedCap.stdout, /<malformed finding>/);
  assert.match(skippedCap.stderr, /model_status: skipped/);

  // Dedupe formatter tolerates null match and missing score
  const weirdDedupeFetch: typeof fetch = async () =>
    new Response(
      JSON.stringify({
        ...sampleDedupeResult(),
        matches: [null, { id: "GHSA-1", aliases: [], summary: "Test", advisory_url: "https://osv.dev/vulnerability/GHSA-1", matched_signals: [], score: undefined }],
      }),
      { status: 200 },
    );
  const weirdDedupeCap = captureIo({ env: { VERIFORGE_API_KEY: "vf_live_key" }, fetchImpl: weirdDedupeFetch });
  assert.equal(
    await runCli(["dedupe", "--ecosystem", "npm", "--package", "lodash", "--title", "Test"], weirdDedupeCap.io),
    0,
  );
  assert.match(weirdDedupeCap.stdout, /score n\/a/);
});
