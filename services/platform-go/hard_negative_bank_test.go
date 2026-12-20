package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/sieralabs/veriforge/services/platform-go/outcomebank"
)

const hardNegativeTestToken = "hard-negative-test-token"

func setupHardNegativeHandler(t *testing.T) http.Handler {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("VERIFORGE_USERS_DIR", filepath.Join(dir, "users"))
	t.Setenv("VERIFORGE_EVAL_DATASET_DIR", dir)
	t.Setenv("VERIFORGE_TRAJECTORY_BANK_PATH", "")
	t.Setenv("VERIFORGE_AUDIT_STORE_DIR", filepath.Join(dir, "audits"))
	t.Setenv("VERIFORGE_BUGBANK_ENABLED", "false")
	t.Setenv("VERIFORGE_RATE_LIMIT_ALLOWLIST", "")
	outcomeStore, err := outcomebank.OpenStore(outcomebank.StoreConfig{
		Path:               filepath.Join(dir, "outcome-bank.json"),
		IncludeDogfoodSeed: false,
	})
	if err != nil {
		t.Fatalf("open outcome store: %v", err)
	}
	auth, err := NewAuthorizer([]configuredPrincipal{{
		Token: hardNegativeTestToken,
		Principal: Principal{
			ID:         "owner-1",
			TenantID:   "tenant-a",
			Repository: "wp/fixture-plugin",
			Role:       RoleOwner,
		},
	}})
	if err != nil {
		t.Fatalf("new authorizer: %v", err)
	}
	users, err := newUserAccountServiceFromEnv()
	if err != nil {
		t.Fatalf("new user account service: %v", err)
	}
	return newHandlerWithOrchestratorUsersAndOutcomes(NewOrchestrator(RetryPolicy{MaxAttempts: 1}), auth, users, outcomeStore)
}

func hardNegativeStats(t *testing.T, handler http.Handler) hardNegativeStatsResponse {
	t.Helper()
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/open/hard-negative-stats", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("hard-negative stats: expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var stats hardNegativeStatsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &stats); err != nil {
		t.Fatal(err)
	}
	return stats
}

func TestHardNegativeSubmitAuthCodeRejectionDedupeAndStats(t *testing.T) {
	handler := setupHardNegativeHandler(t)
	fp := outcomebank.HashFindingFingerprint("audit-1", "fixture.php", 7, "Missing capability check")
	validBody := `{"finding_fingerprint":"` + fp + `","category":"security","language":"PHP","pattern_ids":["sb-php-missing-capability-check"],"verdict":"unproven","repo":"wp/fixture-plugin"}`

	// Unauthenticated -> 401.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/hard-negatives", strings.NewReader(validBody)))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d: %s", rec.Code, rec.Body.String())
	}

	// Authenticated but carrying source code -> 400, never stored.
	codeBody := `{"finding_fingerprint":"` + fp + `","verdict":"unproven","code":"<?php echo 1;"}`
	req := httptest.NewRequest(http.MethodPost, "/v1/hard-negatives", strings.NewReader(codeBody))
	req.Header.Set("Authorization", "Bearer "+hardNegativeTestToken)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when code field present, got %d: %s", rec.Code, rec.Body.String())
	}

	// Free-prose reason -> 400.
	proseBody := `{"finding_fingerprint":"` + fp + `","verdict":"unproven","reason":"looked fine to me"}`
	req = httptest.NewRequest(http.MethodPost, "/v1/hard-negatives", strings.NewReader(proseBody))
	req.Header.Set("Authorization", "Bearer "+hardNegativeTestToken)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on prose reason, got %d: %s", rec.Code, rec.Body.String())
	}

	// Valid submission -> 201, repeat -> 200 dedupe with observations=2.
	for i, want := range []int{http.StatusCreated, http.StatusOK} {
		req = httptest.NewRequest(http.MethodPost, "/v1/hard-negatives", strings.NewReader(validBody))
		req.Header.Set("Authorization", "Bearer "+hardNegativeTestToken)
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("submit %d: expected %d, got %d: %s", i, want, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "wp/fixture-plugin") {
			t.Fatalf("response must never echo the raw repository: %s", rec.Body.String())
		}
	}

	stats := hardNegativeStats(t, handler)
	if stats.Total != 1 || stats.Observations != 2 || stats.ByVerdict["unproven"] != 1 || stats.BySource["api"] != 1 {
		t.Fatalf("unexpected hard-negative stats: %+v", stats)
	}

	// bank-stats carries the aggregate-only hard_negative_bank section.
	bankRec := httptest.NewRecorder()
	handler.ServeHTTP(bankRec, httptest.NewRequest(http.MethodGet, "/v1/open/bank-stats", nil))
	if bankRec.Code != http.StatusOK || !strings.Contains(bankRec.Body.String(), `"hard_negative_bank"`) {
		t.Fatalf("bank-stats must include hard_negative_bank: %d %s", bankRec.Code, bankRec.Body.String())
	}
	if strings.Contains(bankRec.Body.String(), fp) {
		t.Fatal("bank-stats must never leak hard-negative fingerprints")
	}
}

func TestHardNegativeAutoRecordFromOutcomeDispositions(t *testing.T) {
	handler := setupHardNegativeHandler(t)
	fp := outcomebank.HashFindingFingerprint("open-1", "a.go", 12, "Unchecked error")

	postOutcome := func(outcome string) {
		t.Helper()
		body := `{"finding_fingerprint":"` + fp + `","outcome":"` + outcome + `","category":"error-handling","language":"Go","repo":"wp/fixture-plugin"}`
		req := httptest.NewRequest(http.MethodPost, "/v1/outcomes", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+hardNegativeTestToken)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
			t.Fatalf("outcome %s: expected 201/200, got %d: %s", outcome, rec.Code, rec.Body.String())
		}
	}

	postOutcome("false_positive")
	stats := hardNegativeStats(t, handler)
	if stats.Total != 1 || stats.ByVerdict["false_positive"] != 1 || stats.BySource["outcome"] != 1 {
		t.Fatalf("false_positive outcome must auto-record a hard negative: %+v", stats)
	}

	// A later fixed disposition for the same finding adds no hard negative.
	postOutcome("fixed")
	stats = hardNegativeStats(t, handler)
	if stats.Total != 1 {
		t.Fatalf("fixed outcome must not add a hard negative: %+v", stats)
	}
}

func TestHardNegativeAutoRecordFromPocProver(t *testing.T) {
	var mode string
	sockPath := startMockSandboxUnixServer(t, func(w http.ResponseWriter, r *http.Request) {
		var runReq codingRunRequest
		if err := json.NewDecoder(r.Body).Decode(&runReq); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		canarySplitRe := regexp.MustCompile(`(?s)\\?"c_a\\?"\s*:\s*\\?"([^"\\]+)\\?"[^}]*?\\?"c_b\\?"\s*:\s*\\?"([^"\\]+)\\?"`)
		var canary string
		for _, f := range runReq.Files {
			if f.Path == runReq.Entrypoint {
				if sm := canarySplitRe.FindStringSubmatch(f.Content); sm != nil {
					canary = sm[1] + sm[2]
				}
			}
		}
		zero, ten := 0, 10
		if mode == "proven" {
			writeJSON(w, http.StatusOK, sandboxBrokerRunResponse{
				ExitCode: &zero, Stdout: "VERIFORGE_POC_VERDICT:PROVEN:" + canary + "\n", DurationMs: 10,
			})
			return
		}
		writeJSON(w, http.StatusOK, sandboxBrokerRunResponse{
			ExitCode: &ten, Stdout: "VERIFORGE_POC_VERDICT:UNPROVEN:blocked_by_guard\n", DurationMs: 10,
		})
	})
	t.Setenv("VERIFORGE_CODING_SANDBOX_SOCKET", sockPath)

	dir := t.TempDir()
	t.Setenv("VERIFORGE_USERS_DIR", filepath.Join(dir, "users"))
	t.Setenv("VERIFORGE_EVAL_DATASET_DIR", dir)
	t.Setenv("VERIFORGE_TRAJECTORY_BANK_PATH", "")
	t.Setenv("VERIFORGE_AUDIT_STORE_DIR", filepath.Join(dir, "audits"))
	t.Setenv("VERIFORGE_BUGBANK_ENABLED", "false")
	t.Setenv("VERIFORGE_RATE_LIMIT_ALLOWLIST", "")

	aiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var job ReviewJob
		_ = json.NewDecoder(r.Body).Decode(&job)
		writeJSON(w, http.StatusOK, aiAnalysisResponse{
			JobID: job.JobID, Status: string(StateCompleted), Findings: []aiFinding{}, ModelStatus: "reviewed", Model: "test-model",
		})
	}))
	t.Cleanup(aiServer.Close)

	auth, err := NewAuthorizer([]configuredPrincipal{{
		Token:     hardNegativeTestToken,
		Principal: Principal{ID: "owner-1", TenantID: "tenant-a", Repository: "wp/fixture-plugin", Role: RoleOwner},
	}})
	if err != nil {
		t.Fatal(err)
	}
	users, err := newUserAccountServiceFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	outcomeStore, err := outcomebank.OpenStore(outcomebank.StoreConfig{IncludeDogfoodSeed: false})
	if err != nil {
		t.Fatal(err)
	}
	orch := NewOrchestrator(RetryPolicy{MaxAttempts: 1})
	worker := newReviewWorkerFromEnvWithTimeout(orch, aiServer.URL, 10*time.Millisecond, 5*time.Second)
	handler := newHandlerWithOrchestratorUsersAndOutcomes(orch, auth, users, outcomeStore)

	waitFalse := false
	payload, _ := json.Marshal(auditSubmitRequest{
		Repository: "wp/fixture-plugin", Ref: "1.0.0", Ecosystem: "wordpress",
		Files: []ReviewContentItem{{Path: "fixture.php", Content: vulnerableWPFixture}}, Wait: &waitFalse,
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/audits", bytes.NewReader(payload))
	req.Header.Set("Authorization", "Bearer "+hardNegativeTestToken)
	req.Header.Set("X-Veriforge-Tenant", "tenant-a")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("audit submit: %d %s", rec.Code, rec.Body.String())
	}
	var submitted AuditResult
	_ = json.Unmarshal(rec.Body.Bytes(), &submitted)
	if !worker.processOnce(t.Context()) {
		t.Fatal("expected worker to process audit job")
	}
	pollReq := httptest.NewRequest(http.MethodGet, "/v1/audits/"+submitted.JobID, nil)
	pollReq.Header.Set("Authorization", "Bearer "+hardNegativeTestToken)
	pollReq.Header.Set("X-Veriforge-Tenant", "tenant-a")
	pollRec := httptest.NewRecorder()
	handler.ServeHTTP(pollRec, pollReq)
	var completed AuditResult
	_ = json.Unmarshal(pollRec.Body.Bytes(), &completed)
	if len(completed.Findings) == 0 {
		t.Fatal("expected deterministic finding on vulnerable fixture")
	}

	callProve := func() pocProveResult {
		t.Helper()
		body, _ := json.Marshal(pocProveRequest{FindingID: completed.Findings[0].FindingID})
		proveReq := httptest.NewRequest(http.MethodPost, "/v1/audits/"+submitted.JobID+"/prove", bytes.NewReader(body))
		proveReq.Header.Set("Authorization", "Bearer "+hardNegativeTestToken)
		proveReq.Header.Set("X-Veriforge-Tenant", "tenant-a")
		proveRec := httptest.NewRecorder()
		handler.ServeHTTP(proveRec, proveReq)
		if proveRec.Code != http.StatusOK {
			t.Fatalf("prove: %d %s", proveRec.Code, proveRec.Body.String())
		}
		var res pocProveResult
		_ = json.Unmarshal(proveRec.Body.Bytes(), &res)
		return res
	}

	mode = "unproven"
	if res := callProve(); res.Verdict != PocVerdictUnproven {
		t.Fatalf("expected unproven, got %+v", res)
	}
	if res := callProve(); res.Verdict != PocVerdictUnproven {
		t.Fatalf("expected unproven on repeat, got %+v", res)
	}
	stats := hardNegativeStats(t, handler)
	if stats.Total != 1 || stats.Observations != 2 || stats.ByVerdict["unproven"] != 1 || stats.BySource["poc_prover"] != 1 {
		t.Fatalf("unproven proofs must auto-record one deduped hard negative: %+v", stats)
	}

	mode = "proven"
	if res := callProve(); res.Verdict != PocVerdictProven {
		t.Fatalf("expected proven, got %+v", res)
	}
	stats = hardNegativeStats(t, handler)
	if stats.Total != 1 || stats.Observations != 2 {
		t.Fatalf("proven verdict must not add a hard negative: %+v", stats)
	}

	// Caller-supplied replacement files describe different code than the
	// audited source: an unproven verdict there must not be recorded
	// against the original finding.
	mode = "unproven"
	body, _ := json.Marshal(pocProveRequest{
		FindingID: completed.Findings[0].FindingID,
		Files:     []ReviewContentItem{{Path: "fixture.php", Content: vulnerableWPFixture}},
	})
	replaceReq := httptest.NewRequest(http.MethodPost, "/v1/audits/"+submitted.JobID+"/prove", bytes.NewReader(body))
	replaceReq.Header.Set("Authorization", "Bearer "+hardNegativeTestToken)
	replaceReq.Header.Set("X-Veriforge-Tenant", "tenant-a")
	replaceRec := httptest.NewRecorder()
	handler.ServeHTTP(replaceRec, replaceReq)
	if replaceRec.Code != http.StatusOK {
		t.Fatalf("replacement prove: %d %s", replaceRec.Code, replaceRec.Body.String())
	}
	stats = hardNegativeStats(t, handler)
	if stats.Total != 1 || stats.Observations != 2 {
		t.Fatalf("replacement-file proof must not add a hard negative: %+v", stats)
	}

	// Completed proofs of the audited source are structured trajectories:
	// unproven, unproven, proven. The replacement-file proof is excluded.
	exportReq := httptest.NewRequest(http.MethodGet, "/v1/internal/trajectories/export.jsonl", nil)
	exportReq.Header.Set("Authorization", "Bearer "+hardNegativeTestToken)
	exportRec := httptest.NewRecorder()
	handler.ServeHTTP(exportRec, exportReq)
	if exportRec.Code != http.StatusOK {
		t.Fatalf("trajectory export: %d %s", exportRec.Code, exportRec.Body.String())
	}
	lines := strings.Split(strings.TrimSpace(exportRec.Body.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 trajectory lines, got %d: %s", len(lines), exportRec.Body.String())
	}
	wantLabels := []string{"unproven", "unproven", "proven"}
	for i, line := range lines {
		var record struct {
			Label             string `json:"label"`
			HeldOut           bool   `json:"held_out"`
			VerificationProof struct {
				CanaryMatched bool   `json:"canary_matched"`
				SandboxMode   string `json:"sandbox_mode"`
				EvidenceHash  string `json:"evidence_hash"`
			} `json:"verification_proof"`
		}
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatal(err)
		}
		if record.Label != wantLabels[i] || record.HeldOut || record.VerificationProof.SandboxMode != "e2b" || len(record.VerificationProof.EvidenceHash) != 64 {
			t.Fatalf("trajectory %d mismatch: %s", i, line)
		}
		if wantLabels[i] == "proven" && !record.VerificationProof.CanaryMatched {
			t.Fatalf("proven trajectory must carry canary_matched=true: %s", line)
		}
	}
	if strings.Contains(exportRec.Body.String(), "wp/fixture-plugin") || strings.Contains(exportRec.Body.String(), "fixture.php") {
		t.Fatalf("trajectory export must never contain raw repo or file paths: %s", exportRec.Body.String())
	}
}

func TestHardNegativeSubmitFailsClosedWhenDurableStoreUnavailable(t *testing.T) {
	// Point the configured store path at a directory so opening it fails
	// and the service falls back to volatile in-memory storage.
	t.Setenv("VERIFORGE_HARD_NEGATIVE_BANK_PATH", t.TempDir())
	handler := setupHardNegativeHandler(t)
	fp := outcomebank.HashFindingFingerprint("audit-1", "fixture.php", 7, "Missing capability check")
	body := `{"finding_fingerprint":"` + fp + `","verdict":"unproven"}`
	req := httptest.NewRequest(http.MethodPost, "/v1/hard-negatives", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+hardNegativeTestToken)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("explicit submission must return 503 when durable storage is unavailable, got %d: %s", rec.Code, rec.Body.String())
	}
}
