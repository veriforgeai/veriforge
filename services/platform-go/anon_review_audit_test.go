package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func newAnonReviewAuditTestServices(t *testing.T) (*openReviewService, *auditService, *pocProverService) {
	t.Helper()
	t.Setenv("VERIFORGE_AUDIT_STORE_DIR", t.TempDir())
	t.Setenv("VERIFORGE_EVAL_DATASET_DIR", t.TempDir())
	t.Setenv("VERIFORGE_OPEN_REVIEW_RECORDINGS_DIR", t.TempDir())
	t.Setenv("MERGEVET_ANON_TRIAL_STATE_PATH", t.TempDir()+"/anon-trial.json")
	t.Setenv("MERGEVET_ANON_TRIAL_ALLOWLIST", "")
	t.Setenv("MERGEVET_ANON_TRIAL_ALLOWLIST_PATH", "")
	t.Setenv("VERIFORGE_BUGBANK_ENABLED", "false")
	t.Setenv("VERIFORGE_AUDIT_RATE_LIMIT", "100")
	t.Setenv("VERIFORGE_POC_RATE_LIMIT", "100")
	o := NewOrchestrator(RetryPolicy{MaxAttempts: 1})
	open := newOpenReviewService(o)
	authorizer, err := NewAuthorizerWithConfig(AuthModeDogfood, []configuredPrincipal{{Token: "test-token", Principal: Principal{ID: "test-user", TenantID: "test-tenant", Repository: "org/repo", Role: RoleOwner}}}, defaultTenantQuota)
	if err != nil {
		t.Fatalf("NewAuthorizerWithConfig: %v", err)
	}
	audit := newAuditService(o, authorizer, open, nil)
	return open, audit, newPocProverService(audit)
}

func submitAnonTrialDiff(t *testing.T, open *openReviewService, device string) openReviewResponse {
	t.Helper()
	body := fmt.Sprintf(`{"diff":%q,"wait":false}`, openTestDiff)
	req := httptest.NewRequest(http.MethodPost, "/v1/open/reviews", strings.NewReader(body))
	req.Header.Set(deviceFingerprintHeader, device)
	rec := httptest.NewRecorder()
	open.submitHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("open review submit status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var resp openReviewResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode open review response: %v", err)
	}
	return resp
}

func TestAnonymousTrialAuditDeriveStatusAndProveGate(t *testing.T) {
	open, audit, prover := newAnonReviewAuditTestServices(t)
	trial := submitAnonTrialDiff(t, open, "anon-review-device-a")

	// Anonymous derivation from the trial job builds a codebase audit.
	deriveReq := httptest.NewRequest(http.MethodPost, "/v1/open/reviews/"+trial.JobID+"/audit", nil)
	deriveReq.SetPathValue("job_id", trial.JobID)
	deriveRec := httptest.NewRecorder()
	audit.auditFromOpenReviewHandler().ServeHTTP(deriveRec, deriveReq)
	if deriveRec.Code != http.StatusAccepted && deriveRec.Code != http.StatusOK {
		t.Fatalf("anon audit derive status = %d, body = %s", deriveRec.Code, deriveRec.Body.String())
	}
	var auditResp AuditResult
	if err := json.Unmarshal(deriveRec.Body.Bytes(), &auditResp); err != nil {
		t.Fatalf("decode audit derive response: %v", err)
	}
	if !auditJobIDPattern.MatchString(auditResp.JobID) {
		t.Fatalf("derived audit job id %q does not match audit pattern", auditResp.JobID)
	}
	if auditResp.Repository != trial.Repository {
		t.Fatalf("derived audit repository = %q, want %q", auditResp.Repository, trial.Repository)
	}

	// Anonymous polling works for the derived trial audit job.
	statusReq := httptest.NewRequest(http.MethodGet, "/v1/audits/"+auditResp.JobID, nil)
	statusReq.SetPathValue("job_id", auditResp.JobID)
	statusRec := httptest.NewRecorder()
	audit.statusHandler().ServeHTTP(statusRec, statusReq)
	if statusRec.Code != http.StatusOK {
		t.Fatalf("anon audit status = %d, body = %s", statusRec.Code, statusRec.Body.String())
	}

	// Anonymous prove of the same trial audit reaches the finding lookup.
	proveReq := httptest.NewRequest(http.MethodPost, "/v1/audits/"+auditResp.JobID+"/prove", strings.NewReader(`{"finding_id":"finding-missing"}`))
	proveReq.SetPathValue("job_id", auditResp.JobID)
	proveRec := httptest.NewRecorder()
	prover.proveHandler().ServeHTTP(proveRec, proveReq)
	if proveRec.Code == http.StatusUnauthorized {
		t.Fatalf("anon prove of trial audit job was rejected as unauthenticated: %s", proveRec.Body.String())
	}
	// Without an E2B sandbox the prover fails closed: 503 with an unproven
	// verdict, never a faked proof. Reaching that response proves the gate passed.
	if proveRec.Code != http.StatusServiceUnavailable || !strings.Contains(proveRec.Body.String(), `"sandbox_unavailable"`) || !strings.Contains(proveRec.Body.String(), `"verdict":"unproven"`) {
		t.Fatalf("anon prove without sandbox = %d, body = %s", proveRec.Code, proveRec.Body.String())
	}

	// The gate is scoped: an unrelated job id never becomes reachable.
	unknown := "audit-0123456789abcdef01234567"
	unknownStatus := httptest.NewRequest(http.MethodGet, "/v1/audits/"+unknown, nil)
	unknownStatus.SetPathValue("job_id", unknown)
	unknownRec := httptest.NewRecorder()
	audit.statusHandler().ServeHTTP(unknownRec, unknownStatus)
	if unknownRec.Code != http.StatusUnauthorized {
		t.Fatalf("anon status of unknown audit job = %d, want 401, body = %s", unknownRec.Code, unknownRec.Body.String())
	}
	unknownProve := httptest.NewRequest(http.MethodPost, "/v1/audits/"+unknown+"/prove", strings.NewReader(`{"finding_id":"x"}`))
	unknownProve.SetPathValue("job_id", unknown)
	unknownProveRec := httptest.NewRecorder()
	prover.proveHandler().ServeHTTP(unknownProveRec, unknownProve)
	if unknownProveRec.Code != http.StatusUnauthorized {
		t.Fatalf("anon prove of unknown audit job = %d, want 401, body = %s", unknownProveRec.Code, unknownProveRec.Body.String())
	}
	unknownDerive := httptest.NewRequest(http.MethodPost, "/v1/open/reviews/open-0123456789abcdef01234567/audit", nil)
	unknownDerive.SetPathValue("job_id", "open-0123456789abcdef01234567")
	unknownDeriveRec := httptest.NewRecorder()
	audit.auditFromOpenReviewHandler().ServeHTTP(unknownDeriveRec, unknownDerive)
	if unknownDeriveRec.Code != http.StatusUnauthorized {
		t.Fatalf("anon derive from unknown open job = %d, want 401, body = %s", unknownDeriveRec.Code, unknownDeriveRec.Body.String())
	}
}

func TestAnonymousTrialAuditOwnerMismatchStaysClosed(t *testing.T) {
	open, audit, prover := newAnonReviewAuditTestServices(t)
	open.trialStore().attachJob("audit-0123456789abcdef01234567")
	now := time.Now().UTC()
	rec := &auditStoredRecord{
		JobID:              "audit-0123456789abcdef01234567",
		OwnerKey:           "user:someone-else",
		OrchestratorTenant: "audit-user:someone-else",
		Repository:         "wp/test-plugin",
		CreatedAt:          now,
	}
	audit.saveRecord(rec)

	jobID := "audit-0123456789abcdef01234567"
	statusReq := httptest.NewRequest(http.MethodGet, "/v1/audits/"+jobID, nil)
	statusReq.SetPathValue("job_id", jobID)
	statusRec := httptest.NewRecorder()
	audit.statusHandler().ServeHTTP(statusRec, statusReq)
	if statusRec.Code != http.StatusUnauthorized {
		t.Fatalf("anon status of non-trial audit job = %d, want 401, body = %s", statusRec.Code, statusRec.Body.String())
	}

	proveReq := httptest.NewRequest(http.MethodPost, "/v1/audits/"+jobID+"/prove", strings.NewReader(`{"finding_id":"x"}`))
	proveReq.SetPathValue("job_id", jobID)
	proveRec := httptest.NewRecorder()
	prover.proveHandler().ServeHTTP(proveRec, proveReq)
	if proveRec.Code != http.StatusUnauthorized {
		t.Fatalf("anon prove of non-trial audit job = %d, want 401, body = %s", proveRec.Code, proveRec.Body.String())
	}
}

func TestPocProveRateLimitChargedWithoutMatchingFinding(t *testing.T) {
	t.Setenv("VERIFORGE_AUDIT_STORE_DIR", t.TempDir())
	t.Setenv("VERIFORGE_EVAL_DATASET_DIR", t.TempDir())
	t.Setenv("VERIFORGE_OPEN_REVIEW_RECORDINGS_DIR", t.TempDir())
	t.Setenv("MERGEVET_ANON_TRIAL_STATE_PATH", t.TempDir()+"/anon-trial.json")
	t.Setenv("MERGEVET_ANON_TRIAL_ALLOWLIST", "")
	t.Setenv("MERGEVET_ANON_TRIAL_ALLOWLIST_PATH", "")
	t.Setenv("VERIFORGE_BUGBANK_ENABLED", "false")
	t.Setenv("VERIFORGE_AUDIT_RATE_LIMIT", "100")
	t.Setenv("VERIFORGE_POC_RATE_LIMIT", "1")
	t.Setenv("VERIFORGE_CODING_SANDBOX_SOCKET", "")
	o := NewOrchestrator(RetryPolicy{MaxAttempts: 1})
	open := newOpenReviewService(o)
	authorizer, err := NewAuthorizerWithConfig(AuthModeDogfood, []configuredPrincipal{{Token: "test-token", Principal: Principal{ID: "test-user", TenantID: "test-tenant", Repository: "org/repo", Role: RoleOwner}}}, defaultTenantQuota)
	if err != nil {
		t.Fatalf("NewAuthorizerWithConfig: %v", err)
	}
	audit := newAuditService(o, authorizer, open, nil)
	prover := newPocProverService(audit)

	trial := submitAnonTrialDiff(t, open, "anon-poc-limit-device")
	deriveReq := httptest.NewRequest(http.MethodPost, "/v1/open/reviews/"+trial.JobID+"/audit", nil)
	deriveReq.SetPathValue("job_id", trial.JobID)
	deriveRec := httptest.NewRecorder()
	audit.auditFromOpenReviewHandler().ServeHTTP(deriveRec, deriveReq)
	if deriveRec.Code != http.StatusAccepted && deriveRec.Code != http.StatusOK {
		t.Fatalf("anon audit derive status = %d, body = %s", deriveRec.Code, deriveRec.Body.String())
	}
	var auditResp AuditResult
	if err := json.Unmarshal(deriveRec.Body.Bytes(), &auditResp); err != nil {
		t.Fatalf("decode audit derive response: %v", err)
	}

	// First attempt is rejected before finding resolution (no sandbox and no
	// matching finding): it must still spend the proof rate-limit budget.
	first := httptest.NewRequest(http.MethodPost, "/v1/audits/"+auditResp.JobID+"/prove", strings.NewReader(`{"finding_id":"finding-missing"}`))
	first.SetPathValue("job_id", auditResp.JobID)
	firstRec := httptest.NewRecorder()
	prover.proveHandler().ServeHTTP(firstRec, first)
	if firstRec.Code != http.StatusServiceUnavailable || !strings.Contains(firstRec.Body.String(), "sandbox_unavailable") {
		t.Fatalf("first prove before finding resolution = %d, want 503 sandbox_unavailable, body = %s", firstRec.Code, firstRec.Body.String())
	}

	// The second attempt must be throttled by the already-spent budget.
	second := httptest.NewRequest(http.MethodPost, "/v1/audits/"+auditResp.JobID+"/prove", strings.NewReader(`{"finding_id":"finding-missing"}`))
	second.SetPathValue("job_id", auditResp.JobID)
	secondRec := httptest.NewRecorder()
	prover.proveHandler().ServeHTTP(secondRec, second)
	if secondRec.Code != http.StatusTooManyRequests || !strings.Contains(secondRec.Body.String(), "rate_limit_exceeded") {
		t.Fatalf("second prove after charged limit = %d, want 429 rate_limit_exceeded, body = %s", secondRec.Code, secondRec.Body.String())
	}
}
