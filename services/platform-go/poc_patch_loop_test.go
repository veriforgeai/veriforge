package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sieralabs/veriforge/services/platform-go/outcomebank"
)

// setupPatchLoopHandler builds a completed audit over the vulnerable WP
// fixture plus a mock E2B broker whose verdict depends on the staged
// target content: PATCHED_SAFE blocks the exploit, PATCHED_BROKEN is
// inconclusive, anything else reproduces with the per-run canary.
func setupPatchLoopHandler(t *testing.T) (http.Handler, string, string, *atomic.Int32) {
	t.Helper()
	return setupPatchLoopHandlerMode(t, true)
}

func setupPatchLoopHandlerMode(t *testing.T, withSandbox bool) (http.Handler, string, string, *atomic.Int32) {
	t.Helper()
	var runs atomic.Int32
	sockPath := ""
	if withSandbox {
		sockPath = startMockSandboxUnixServer(t, func(w http.ResponseWriter, r *http.Request) {
			runs.Add(1)
			var runReq codingRunRequest
			if err := json.NewDecoder(r.Body).Decode(&runReq); err != nil {
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			canarySplitRe := regexp.MustCompile(`(?s)\\?"c_a\\?"\s*:\s*\\?"([^"\\]+)\\?"[^}]*?\\?"c_b\\?"\s*:\s*\\?"([^"\\]+)\\?"`)
			var canary, target string
			for _, f := range runReq.Files {
				if f.Path == runReq.Entrypoint {
					if sm := canarySplitRe.FindStringSubmatch(f.Content); sm != nil {
						canary = sm[1] + sm[2]
					}
				}
				if f.Path == "fixture.php" {
					target = f.Content
				}
			}
			zero, ten, twenty := 0, 10, 20
			switch {
			case strings.Contains(target, "PATCHED_SAFE"):
				writeJSON(w, http.StatusOK, sandboxBrokerRunResponse{
					ExitCode: &ten, Stdout: "VERIFORGE_POC_VERDICT:UNPROVEN:blocked_by_capability_check\n", DurationMs: 10,
				})
			case strings.Contains(target, "PATCHED_EXIT10"):
				// Target terminates during load with exit code 10 and no
				// harness verdict marker: probe never completed.
				writeJSON(w, http.StatusOK, sandboxBrokerRunResponse{
					ExitCode: &ten, Stdout: "", DurationMs: 10,
				})
			case strings.Contains(target, "PATCHED_BROKEN"):
				writeJSON(w, http.StatusOK, sandboxBrokerRunResponse{
					ExitCode: &twenty, Stdout: "VERIFORGE_POC_VERDICT:INCONCLUSIVE:module_import_error\n", DurationMs: 10,
				})
			default:
				writeJSON(w, http.StatusOK, sandboxBrokerRunResponse{
					ExitCode: &zero, Stdout: "VERIFORGE_POC_VERDICT:PROVEN:" + canary + "\n", DurationMs: 10,
				})
			}
		})
	}
	t.Setenv("VERIFORGE_CODING_SANDBOX_SOCKET", sockPath)

	dir := t.TempDir()
	t.Setenv("VERIFORGE_USERS_DIR", filepath.Join(dir, "users"))
	t.Setenv("VERIFORGE_EVAL_DATASET_DIR", dir)
	t.Setenv("VERIFORGE_AUDIT_STORE_DIR", filepath.Join(dir, "audits"))
	t.Setenv("VERIFORGE_TRAJECTORY_BANK_PATH", "")
	t.Setenv("VERIFORGE_HARD_NEGATIVE_BANK_PATH", "")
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
	return handler, submitted.JobID, completed.Findings[0].FindingID, &runs
}

func callPatchProve(t *testing.T, handler http.Handler, jobID string, req pocPatchLoopRequest) (int, pocPatchLoopResult, string) {
	t.Helper()
	body, _ := json.Marshal(req)
	httpReq := httptest.NewRequest(http.MethodPost, "/v1/audits/"+jobID+"/patch-prove", bytes.NewReader(body))
	httpReq.Header.Set("Authorization", "Bearer "+hardNegativeTestToken)
	httpReq.Header.Set("X-Veriforge-Tenant", "tenant-a")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httpReq)
	var result pocPatchLoopResult
	_ = json.Unmarshal(rec.Body.Bytes(), &result)
	return rec.Code, result, rec.Body.String()
}

func patchIteration(content string) pocPatchIteration {
	return pocPatchIteration{Files: []ReviewContentItem{{Path: "fixture.php", Content: content}}}
}

func TestPatchLoopFailBeforePassAfter(t *testing.T) {
	handler, jobID, findingID, runs := setupPatchLoopHandler(t)

	code, result, body := callPatchProve(t, handler, jobID, pocPatchLoopRequest{
		FindingID:       findingID,
		PatchIterations: []pocPatchIteration{patchIteration("<?php // PATCHED_SAFE capability check added")},
	})
	if code != http.StatusOK {
		t.Fatalf("patch-prove: %d %s", code, body)
	}
	if result.Verdict != PocVerdictProven || result.IterationsUsed != 1 || result.MaxIterations != defaultPocPatchMaxIterations {
		t.Fatalf("expected proven patch verification in 1 iteration: %+v", result)
	}
	if result.Before.Verdict != PocVerdictProven || !result.Before.MarkerMatched {
		t.Fatalf("fail-before must reproduce with canary: %+v", result.Before)
	}
	if len(result.Attempts) != 1 || result.Attempts[0].Verdict != PocVerdictUnproven || result.Attempts[0].MarkerMatched {
		t.Fatalf("pass-after must show canary absent: %+v", result.Attempts)
	}
	if result.SandboxRuntime != "e2b" || runs.Load() != 2 {
		t.Fatalf("expected 2 E2B runs, got runtime=%q runs=%d", result.SandboxRuntime, runs.Load())
	}
	if strings.Contains(body, "PATCHED_SAFE") {
		t.Fatal("response must never echo patch source code")
	}

	// A patch_verified trajectory is recorded for the audited source.
	exportReq := httptest.NewRequest(http.MethodGet, "/v1/internal/trajectories/export.jsonl", nil)
	exportReq.Header.Set("Authorization", "Bearer "+hardNegativeTestToken)
	exportRec := httptest.NewRecorder()
	handler.ServeHTTP(exportRec, exportReq)
	if exportRec.Code != http.StatusOK || !strings.Contains(exportRec.Body.String(), `"label":"patch_verified"`) {
		t.Fatalf("expected patch_verified trajectory: %d %s", exportRec.Code, exportRec.Body.String())
	}
}

func TestPatchLoopTrapStillVulnerableAndInconclusive(t *testing.T) {
	handler, jobID, findingID, _ := setupPatchLoopHandler(t)

	// Trap: original already blocks the exploit -> unproven, no patch runs.
	code, result, body := callPatchProve(t, handler, jobID, pocPatchLoopRequest{
		FindingID:       findingID,
		Files:           []ReviewContentItem{{Path: "fixture.php", Content: "<?php // PATCHED_SAFE already guarded"}},
		PatchIterations: []pocPatchIteration{patchIteration("<?php // PATCHED_SAFE")},
	})
	if code != http.StatusOK || result.Verdict != PocVerdictUnproven || result.IterationsUsed != 0 || len(result.Attempts) != 0 {
		t.Fatalf("trap must stay unproven with zero patch iterations: %d %+v %s", code, result, body)
	}

	// Still vulnerable, then safe on the second candidate -> proven at 2.
	code, result, body = callPatchProve(t, handler, jobID, pocPatchLoopRequest{
		FindingID: findingID,
		PatchIterations: []pocPatchIteration{
			patchIteration(vulnerableWPFixture),
			patchIteration("<?php // PATCHED_SAFE"),
		},
	})
	if code != http.StatusOK || result.Verdict != PocVerdictProven || result.IterationsUsed != 2 {
		t.Fatalf("expected proven on second iteration: %d %+v %s", code, result, body)
	}

	// Broken patch -> inconclusive, never verified.
	code, result, body = callPatchProve(t, handler, jobID, pocPatchLoopRequest{
		FindingID:       findingID,
		PatchIterations: []pocPatchIteration{patchIteration("<?php // PATCHED_BROKEN syntax error")},
	})
	if code != http.StatusOK || result.Verdict != PocVerdictInconclusive || result.IterationsUsed != 1 {
		t.Fatalf("broken patch must stay inconclusive: %d %+v %s", code, result, body)
	}

	// Patch that terminates before the probe completes (exit 10, no
	// verdict marker) -> inconclusive, never verified.
	code, result, body = callPatchProve(t, handler, jobID, pocPatchLoopRequest{
		FindingID:       findingID,
		PatchIterations: []pocPatchIteration{patchIteration("<?php // PATCHED_EXIT10 exit during load")},
	})
	if code != http.StatusOK || result.Verdict != PocVerdictInconclusive || len(result.Attempts) != 1 || result.Attempts[0].Verdict != PocVerdictInconclusive {
		t.Fatalf("incomplete pass-after probe must stay inconclusive: %d %+v %s", code, result, body)
	}

	// Every candidate still vulnerable -> unproven at the cap.
	eight := make([]pocPatchIteration, hardCapPocPatchIterations)
	for i := range eight {
		eight[i] = patchIteration(vulnerableWPFixture)
	}
	maxIter := hardCapPocPatchIterations
	code, result, body = callPatchProve(t, handler, jobID, pocPatchLoopRequest{
		FindingID:       findingID,
		MaxIterations:   &maxIter,
		PatchIterations: eight,
	})
	if code != http.StatusOK || result.Verdict != PocVerdictUnproven || result.IterationsUsed != hardCapPocPatchIterations {
		t.Fatalf("still-vulnerable patches must end unproven at cap: %d %+v %s", code, result, body)
	}
}

func TestPatchLoopValidationAuthAndFailClosed(t *testing.T) {
	handler, jobID, findingID, _ := setupPatchLoopHandler(t)

	// Unauthenticated -> 401.
	body, _ := json.Marshal(pocPatchLoopRequest{
		FindingID:       findingID,
		PatchIterations: []pocPatchIteration{patchIteration("<?php // PATCHED_SAFE")},
	})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/audits/"+jobID+"/patch-prove", bytes.NewReader(body)))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d: %s", rec.Code, rec.Body.String())
	}

	// max_iterations above the hard cap -> 400.
	overCap := hardCapPocPatchIterations + 1
	code, _, respBody := callPatchProve(t, handler, jobID, pocPatchLoopRequest{
		FindingID:       findingID,
		MaxIterations:   &overCap,
		PatchIterations: []pocPatchIteration{patchIteration("<?php // PATCHED_SAFE")},
	})
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 above hard cap, got %d: %s", code, respBody)
	}

	// No candidate patches -> 400.
	code, _, respBody = callPatchProve(t, handler, jobID, pocPatchLoopRequest{FindingID: findingID})
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 with no patch iterations, got %d: %s", code, respBody)
	}

	// Merged candidate workspace that cannot fit alongside the harness
	// -> explicit 400 instead of a silently truncated run.
	manyFiles := make([]ReviewContentItem, maxCodingFiles)
	for i := range manyFiles {
		manyFiles[i] = ReviewContentItem{Path: "mod" + strings.Repeat("x", i+1) + ".php", Content: "<?php // module"}
	}
	code, _, respBody = callPatchProve(t, handler, jobID, pocPatchLoopRequest{
		FindingID:       findingID,
		PatchIterations: []pocPatchIteration{{Files: manyFiles}},
	})
	if code != http.StatusBadRequest || !strings.Contains(respBody, "merged workspace") {
		t.Fatalf("expected 400 for oversized merged workspace, got %d: %s", code, respBody)
	}

	// Sandbox unavailable -> fail-closed 503 with verdict unproven.
	unavailableHandler, unavailableJobID, unavailableFindingID, _ := setupPatchLoopHandlerMode(t, false)
	code, _, respBody = callPatchProve(t, unavailableHandler, unavailableJobID, pocPatchLoopRequest{
		FindingID:       unavailableFindingID,
		PatchIterations: []pocPatchIteration{patchIteration("<?php // PATCHED_SAFE")},
	})
	if code != http.StatusServiceUnavailable || !strings.Contains(respBody, `"verdict":"unproven"`) {
		t.Fatalf("expected fail-closed 503 unproven, got %d: %s", code, respBody)
	}
}
