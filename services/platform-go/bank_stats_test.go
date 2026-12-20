package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func writeSnapshot(t *testing.T, snap secBankSnapshot, key []byte) string {
	t.Helper()
	if len(key) > 0 {
		body, err := canonicalSnapshotBytes(snap)
		if err != nil {
			t.Fatal(err)
		}
		mac := hmac.New(sha256.New, key)
		mac.Write(body)
		snap.Signature = hex.EncodeToString(mac.Sum(nil))
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "sec-bank.json")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func sampleSnapshot() secBankSnapshot {
	return secBankSnapshot{
		Version:   1,
		UpdatedAt: "2026-12-19T06:31:00Z",
		Security: bankAggregate{
			Bank:       "security",
			Total:      620,
			ByCategory: map[string]int{"injection": 76, "auth": 81, "other": 463},
			ByAuthor:   map[string]int{"human": 620},
			BySource:   map[string]int{"ghsa": 616, "review-comment": 4},
			Indexed:    620,
			IndexTotal: 620,
			Coverage:   "620/620",
			Waves:      []bankWaveStat{{Wave: 13, Curated: 48, TotalAfter: 620}},
			WaveCount:  13,
		},
	}
}

func TestAdminOverviewRequiresSessionAndAllowlist(t *testing.T) {
	dir := t.TempDir()
	mux, svc := newTestUserAccountMux(t, dir)
	_, unprovenCookie := signupTestUser(t, mux, "admin@example.com")
	_, memberCookie := signupTestUser(t, mux, "member@example.com")
	_, adminToken, err := svc.store.loginOrCreateGitHubUser(7, "admin", "admin", "admin-gh@example.com", "", "pro")
	if err != nil {
		t.Fatalf("loginOrCreateGitHubUser: %v", err)
	}
	handler := newAdminOverviewHandler(adminOverviewDeps{
		orchestrator: &Orchestrator{jobs: map[string]*reviewRecord{
			"job-1": {state: StateCompleted},
			"job-2": {state: StateFailed},
		}},
		users:       svc,
		openReviews: &openReviewService{budget: &openBudget{hourlyLimit: 60, dailyLimit: 300}},
		getenv: func(key string) string {
			if key == adminEmailsEnv {
				return "admin@example.com,admin-gh@example.com"
			}
			return ""
		},
	})

	anon := doJSONRequest(t, handler, http.MethodGet, "http://veriforge.local/v1/admin/overview", nil, nil, nil)
	if anon.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous status = %d, want 401", anon.Code)
	}
	member := doJSONRequest(t, handler, http.MethodGet, "http://veriforge.local/v1/admin/overview", nil, memberCookie, nil)
	if member.Code != http.StatusForbidden {
		t.Fatalf("non-admin status = %d, want 403", member.Code)
	}
	// Password signup does not prove email ownership, so an allowlisted
	// email alone must not grant admin access.
	unproven := doJSONRequest(t, handler, http.MethodGet, "http://veriforge.local/v1/admin/overview", nil, unprovenCookie, nil)
	if unproven.Code != http.StatusForbidden {
		t.Fatalf("unproven email status = %d, want 403", unproven.Code)
	}
	req := httptest.NewRequest(http.MethodGet, "http://veriforge.local/v1/admin/overview", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: adminToken})
	admin := httptest.NewRecorder()
	handler.ServeHTTP(admin, req)
	if admin.Code != http.StatusOK {
		t.Fatalf("admin status = %d, body = %s", admin.Code, admin.Body.String())
	}
	assertNoStoreHeader(t, admin)
	var payload adminOverviewResponse
	if err := json.Unmarshal(admin.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode admin overview: %v", err)
	}
	if !payload.ServiceHealth.Available || payload.ServiceHealth.Status != "ok" {
		t.Fatalf("service health = %+v", payload.ServiceHealth)
	}
	if payload.ReviewJobs.Total != 2 || payload.ReviewJobs.Completed != 1 || payload.ReviewJobs.Failed != 1 {
		t.Fatalf("review jobs = %+v", payload.ReviewJobs)
	}
	if !payload.AnonymousBudget.Available || payload.AnonymousBudget.HourlyLimit != 60 || payload.AnonymousBudget.DailyLimit != 300 {
		t.Fatalf("anonymous budget = %+v", payload.AnonymousBudget)
	}
	if payload.WaveStatus.Available {
		t.Fatalf("wave status should be honestly unavailable: %+v", payload.WaveStatus)
	}
	if payload.GitHubAppInstallations.Available {
		t.Fatalf("github app installations should be honestly unavailable: %+v", payload.GitHubAppInstallations)
	}
	if payload.Metering.TokensCostAvailable {
		t.Fatalf("tokens/cost must not be reported as available: %+v", payload.Metering)
	}
	if _, ok := payload.Banks["bug"]; !ok {
		t.Fatalf("missing bug bank aggregate: %+v", payload.Banks)
	}
}

func TestAdminOverviewGitHubLoginAllowlist(t *testing.T) {
	store, err := newUserAccountStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	svc := newUserAccountService(store)
	profile, token, err := store.loginOrCreateGitHubUser(42, "0xCuy", "0xcuy", "cuy@example.com", "", "pro")
	if err != nil {
		t.Fatalf("loginOrCreateGitHubUser: %v", err)
	}
	if profile.GitHubLogin != "0xCuy" {
		t.Fatalf("profile login = %q", profile.GitHubLogin)
	}
	handler := newAdminOverviewHandler(adminOverviewDeps{
		users: svc,
		getenv: func(key string) string {
			if key == adminGitHubLoginsEnv {
				return "@0xcuy, another-admin"
			}
			return ""
		},
	})
	req := httptest.NewRequest(http.MethodGet, "http://veriforge.local/v1/admin/overview", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("github allowlisted admin status = %d, body = %s", rec.Code, rec.Body.String())
	}
}

func TestLoadSecBankAggregateSigned(t *testing.T) {
	key := []byte("test-key")
	keyPath := filepath.Join(t.TempDir(), "hmac.key")
	if err := os.WriteFile(keyPath, key, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VERIFORGE_SEC_BANK_STATS_PATH", writeSnapshot(t, sampleSnapshot(), key))
	t.Setenv("VERIFORGE_SEC_BANK_STATS_HMAC_KEY_FILE", keyPath)
	agg := loadSecBankAggregate()
	if !agg.Available || agg.Total != 620 || agg.WaveCount != 13 || agg.Coverage != "620/620" {
		t.Fatalf("unexpected aggregate: %+v", agg)
	}
}

func TestLoadSecBankAggregateRejectsBadSignature(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "hmac.key")
	if err := os.WriteFile(keyPath, []byte("test-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	snap := sampleSnapshot()
	snap.Signature = "deadbeef"
	t.Setenv("VERIFORGE_SEC_BANK_STATS_PATH", writeSnapshot(t, snap, nil))
	t.Setenv("VERIFORGE_SEC_BANK_STATS_HMAC_KEY_FILE", keyPath)
	if agg := loadSecBankAggregate(); agg.Available {
		t.Fatalf("bad signature must be unavailable: %+v", agg)
	}
}

func TestLoadSecBankAggregateMissingFile(t *testing.T) {
	t.Setenv("VERIFORGE_SEC_BANK_STATS_PATH", filepath.Join(t.TempDir(), "nope.json"))
	t.Setenv("VERIFORGE_SEC_BANK_STATS_HMAC_KEY_FILE", "")
	if agg := loadSecBankAggregate(); agg.Available {
		t.Fatalf("missing snapshot must be unavailable: %+v", agg)
	}
}

func TestBankStatsHandlerAggregatesOnly(t *testing.T) {
	t.Setenv("VERIFORGE_SEC_BANK_STATS_PATH", writeSnapshot(t, sampleSnapshot(), nil))
	t.Setenv("VERIFORGE_SEC_BANK_STATS_HMAC_KEY_FILE", "")
	rec := httptest.NewRecorder()
	bankStatsHandler()(rec, httptest.NewRequest(http.MethodGet, "/v1/open/bank-stats", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	var body struct {
		BugBank      bankAggregate `json:"bug_bank"`
		SecurityBank bankAggregate `json:"security_bank"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.SecurityBank.Total != 620 || !body.SecurityBank.Available {
		t.Fatalf("security bank: %+v", body.SecurityBank)
	}
	if body.BugBank.Total <= 0 || !body.BugBank.Available {
		t.Fatalf("bug bank: %+v", body.BugBank)
	}
	if body.BugBank.UpdatedAt == "" {
		t.Fatalf("bug bank updated_at must be set from latest adjudicated provenance: %+v", body.BugBank)
	}
}
