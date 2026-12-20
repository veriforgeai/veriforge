package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sieralabs/veriforge/services/platform-go/outcomebank"
	"github.com/sieralabs/veriforge/services/platform-go/trajectories"
)

const trajectoryReviewerToken = "trajectory-reviewer-token"

func setupTrajectoryHandler(t *testing.T) http.Handler {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("VERIFORGE_USERS_DIR", filepath.Join(dir, "users"))
	t.Setenv("VERIFORGE_EVAL_DATASET_DIR", dir)
	t.Setenv("VERIFORGE_TRAJECTORY_BANK_PATH", "")
	t.Setenv("VERIFORGE_HARD_NEGATIVE_BANK_PATH", "")
	t.Setenv("VERIFORGE_AUDIT_STORE_DIR", filepath.Join(dir, "audits"))
	t.Setenv("VERIFORGE_BUGBANK_ENABLED", "false")
	t.Setenv("VERIFORGE_RATE_LIMIT_ALLOWLIST", "")
	outcomeStore, err := outcomebank.OpenStore(outcomebank.StoreConfig{
		Path:               filepath.Join(dir, "outcome-bank.json"),
		IncludeDogfoodSeed: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	auth, err := NewAuthorizer([]configuredPrincipal{
		{
			Token:     hardNegativeTestToken,
			Principal: Principal{ID: "owner-1", TenantID: "tenant-a", Repository: "wp/fixture-plugin", Role: RoleOwner},
		},
		{
			Token:     trajectoryReviewerToken,
			Principal: Principal{ID: "reviewer-1", TenantID: "tenant-a", Repository: "wp/fixture-plugin", Role: RoleReviewer},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	users, err := newUserAccountServiceFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	return newHandlerWithOrchestratorUsersAndOutcomes(NewOrchestrator(RetryPolicy{MaxAttempts: 1}), auth, users, outcomeStore)
}

func TestTrajectoryExportInternalAuthAndJSONL(t *testing.T) {
	handler := setupTrajectoryHandler(t)
	fp := outcomebank.HashFindingFingerprint("open-1", "fixture.php", 7, "Missing capability check")

	// Record a repo-less false-positive disposition: the principal bound
	// repository fallback must keep it exportable under that repository.
	body := `{"finding_fingerprint":"` + fp + `","outcome":"false_positive","category":"security","language":"PHP"}`
	req := httptest.NewRequest(http.MethodPost, "/v1/outcomes", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+hardNegativeTestToken)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("outcome submit: %d %s", rec.Code, rec.Body.String())
	}

	export := func(token, query string) *httptest.ResponseRecorder {
		exportReq := httptest.NewRequest(http.MethodGet, "/v1/internal/trajectories/export.jsonl"+query, nil)
		if token != "" {
			exportReq.Header.Set("Authorization", "Bearer "+token)
		}
		exportRec := httptest.NewRecorder()
		handler.ServeHTTP(exportRec, exportReq)
		return exportRec
	}

	// Unauthenticated -> 401.
	if rec := export("", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d: %s", rec.Code, rec.Body.String())
	}
	// Reviewer role is not an internal export credential -> 403.
	if rec := export(trajectoryReviewerToken, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for reviewer role, got %d: %s", rec.Code, rec.Body.String())
	}
	// Public-ingress marked requests are rejected even with a valid
	// internal credential (defense in depth with the nginx rule).
	publicReq := httptest.NewRequest(http.MethodGet, "/v1/internal/trajectories/export.jsonl", nil)
	publicReq.Header.Set("Authorization", "Bearer "+hardNegativeTestToken)
	publicReq.Header.Set("X-Veriforge-Public-Ingress", "1")
	publicRec := httptest.NewRecorder()
	handler.ServeHTTP(publicRec, publicReq)
	if publicRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on public ingress, got %d: %s", publicRec.Code, publicRec.Body.String())
	}
	// Invalid limit -> 400.
	if rec := export(hardNegativeTestToken, "?limit=0"); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid limit, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = export(hardNegativeTestToken, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("export: expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/x-ndjson") {
		t.Fatalf("export must be JSONL, got content-type %q", ct)
	}
	if strings.Contains(rec.Body.String(), "wp/fixture-plugin") || strings.Contains(rec.Body.String(), "fixture.php") {
		t.Fatalf("export must never contain raw repo or file paths: %s", rec.Body.String())
	}
	lines := strings.Split(strings.TrimSpace(rec.Body.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected exactly 1 trajectory line, got %d: %s", len(lines), rec.Body.String())
	}
	var record trajectories.Record
	if err := json.Unmarshal([]byte(lines[0]), &record); err != nil {
		t.Fatal(err)
	}
	if record.Label != trajectories.LabelFalsePositive || record.HeldOut {
		t.Fatalf("unexpected trajectory record: %+v", record)
	}
	if record.TargetSlice.FindingFingerprint != fp || record.VerificationProof.SandboxMode != "none" {
		t.Fatalf("unexpected target slice / proof: %+v", record)
	}
	if err := record.Validate(); err != nil {
		t.Fatalf("exported record must validate: %v", err)
	}
}
