package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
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

func TestGitHubAppInstallationsSummaryPaginatesAndCaches(t *testing.T) {
	key := generateTestRSAKey(t)
	current := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	var hits atomic.Int32
	var sawAuth, sawAccept, sawVersion atomic.Bool

	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/app/installations" {
			http.Error(w, "unexpected path", http.StatusNotFound)
			return
		}
		if r.URL.Query().Get("per_page") != "100" {
			http.Error(w, "expected per_page=100", http.StatusBadRequest)
			return
		}
		if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
			verifyTestRS256JWT(t, strings.TrimPrefix(auth, "Bearer "), &key.PublicKey)
			sawAuth.Store(true)
		}
		if r.Header.Get("Accept") == "application/vnd.github+json" {
			sawAccept.Store(true)
		}
		if r.Header.Get("X-GitHub-Api-Version") == githubAppAPIVersion {
			sawVersion.Store(true)
		}
		hits.Add(1)
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		type installation struct {
			ID          int64   `json:"id"`
			SuspendedAt *string `json:"suspended_at"`
		}
		var items []installation
		if page == 1 {
			for i := 0; i < 100; i++ {
				item := installation{ID: int64(i + 1)}
				if i == 4 || i == 77 {
					suspended := "2026-12-01T00:00:00Z"
					item.SuspendedAt = &suspended
				}
				items = append(items, item)
			}
		} else if page == 2 {
			suspended := "2026-12-02T00:00:00Z"
			items = []installation{{ID: 101}, {ID: 102, SuspendedAt: &suspended}}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(items)
	}))
	defer api.Close()

	svc := newGitHubAppService(nil, githubAppConfig{
		AppID:      "123456",
		PrivateKey: key,
		APIBase:    api.URL,
	})
	svc.now = func() time.Time { return current }

	total, suspended, checkedAt, err := svc.installationsSummary(context.Background())
	if err != nil {
		t.Fatalf("installationsSummary: %v", err)
	}
	if total != 102 || suspended != 3 {
		t.Fatalf("counts = total %d suspended %d, want 102/3", total, suspended)
	}
	if !checkedAt.Equal(current) {
		t.Fatalf("checkedAt = %v, want fetch time %v", checkedAt, current)
	}
	if hits.Load() != 2 {
		t.Fatalf("expected 2 paginated API calls, got %d", hits.Load())
	}
	if !sawAuth.Load() || !sawAccept.Load() || !sawVersion.Load() {
		t.Fatalf("request headers incomplete auth=%v accept=%v version=%v", sawAuth.Load(), sawAccept.Load(), sawVersion.Load())
	}

	total, suspended, checkedAt, err = svc.installationsSummary(context.Background())
	if err != nil || total != 102 || suspended != 3 {
		t.Fatalf("cached call = total %d suspended %d err %v", total, suspended, err)
	}
	if !checkedAt.Equal(current) {
		t.Fatalf("cached checkedAt = %v, want fetch time %v", checkedAt, current)
	}
	if hits.Load() != 2 {
		t.Fatalf("cache miss within 5 minutes: hits=%d", hits.Load())
	}

	current = current.Add(6 * time.Minute)
	if _, _, _, err := svc.installationsSummary(context.Background()); err != nil {
		t.Fatalf("refresh after TTL: %v", err)
	}
	if hits.Load() != 4 {
		t.Fatalf("expected refresh after 5 minute cache, hits=%d", hits.Load())
	}
}

func TestGitHubAppInstallationsSummaryFailOpen(t *testing.T) {
	key := generateTestRSAKey(t)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "forbidden", http.StatusForbidden)
	}))
	defer api.Close()

	svc := newGitHubAppService(nil, githubAppConfig{
		AppID:      "123456",
		PrivateKey: key,
		APIBase:    api.URL,
	})
	if _, _, _, err := svc.installationsSummary(context.Background()); err == nil {
		t.Fatal("expected an error for a failing GitHub API")
	}

	deps := adminOverviewDeps{githubApp: svc}
	summary := deps.installationsSummary(context.Background())
	if summary.Available || summary.Reason == "" {
		t.Fatalf("failing API must be unavailable with a reason: %+v", summary)
	}

	unconfigured := adminOverviewDeps{}
	summary = unconfigured.installationsSummary(context.Background())
	if summary.Available || summary.Total != 0 || !strings.Contains(summary.Reason, "not configured") {
		t.Fatalf("missing app auth must be unavailable with a reason: %+v", summary)
	}
}

func TestAdminOverviewWaveStatusFromBankAggregates(t *testing.T) {
	t.Setenv("VERIFORGE_SEC_BANK_STATS_PATH", writeSnapshot(t, sampleSnapshot(), nil))
	t.Setenv("VERIFORGE_SEC_BANK_STATS_HMAC_KEY_FILE", "")
	_, svc := newTestUserAccountMux(t, t.TempDir())
	deps := adminOverviewDeps{
		orchestrator: &Orchestrator{jobs: map[string]*reviewRecord{}},
		users:        svc,
		openReviews:  &openReviewService{budget: &openBudget{hourlyLimit: 60, dailyLimit: 300}},
	}
	snap := deps.snapshot(context.Background(), time.Now().UTC())
	wave := snap.WaveStatus
	if !wave.Available || wave.Label != "Bank promotion status" {
		t.Fatalf("wave status must be available with the bank promotion label: %+v", wave)
	}
	if wave.SecurityWaves != 13 || len(wave.Waves) != 1 || wave.Waves[0].Wave != 13 {
		t.Fatalf("security wave counts not exposed: %+v", wave)
	}
	if wave.BugTotal <= 0 || wave.BugUpdatedAt == "" {
		t.Fatalf("bug total and updated_at not exposed: %+v", wave)
	}
	if wave.BankUpdatedAt == "" {
		t.Fatalf("latest bank update missing: %+v", wave)
	}
	if wave.Note == "" || strings.Contains(strings.ToLower(wave.Note), "running") {
		t.Fatalf("wave note must stay honest about aggregates: %q", wave.Note)
	}

	t.Setenv("VERIFORGE_SEC_BANK_STATS_PATH", filepath.Join(t.TempDir(), "missing.json"))
	snap = deps.snapshot(context.Background(), time.Now().UTC())
	if snap.WaveStatus.Available || snap.WaveStatus.Reason == "" {
		t.Fatalf("missing security snapshot must be unavailable with a reason: %+v", snap.WaveStatus)
	}
	if snap.WaveStatus.BugTotal <= 0 {
		t.Fatalf("bug total should still be reported when the security bank is unavailable: %+v", snap.WaveStatus)
	}
}

func TestAdminMeteringAggregatesAIUsageLog(t *testing.T) {
	dir := t.TempDir()
	reviewLog := filepath.Join(dir, "reviews.jsonl")
	aiLog := filepath.Join(dir, "ai-usage.jsonl")
	reviews := strings.Join([]string{
		`{"ts":"2026-12-20T10:00:00Z","plan":"pro","input_chars":1200}`,
		`not json`,
		`{"ts":"2026-12-20T10:01:00Z","plan":"","input_chars":-5}`,
	}, "\n") + "\n"
	if err := os.WriteFile(reviewLog, []byte(reviews), 0o600); err != nil {
		t.Fatal(err)
	}
	usage := strings.Join([]string{
		`{"ts":"2026-12-20T10:00:00Z","prompt_tokens":1000,"completion_tokens":200,"total_tokens":1200,"cached_tokens":300,"reasoning_tokens":50,"cost_usd":0.00125}`,
		`{"ts":"2026-12-20T10:02:00Z","prompt_tokens":500,"completion_tokens":100,"total_tokens":600,"cached_tokens":0,"reasoning_tokens":0,"cost_usd":0.0005}`,
		`{"ts":"2026-12-20T10:03:00Z","prompt_tokens":-10,"completion_tokens":-1,"total_tokens":40,"cached_tokens":-2,"cost_usd":-3}`,
		`broken line`,
	}, "\n") + "\n"
	if err := os.WriteFile(aiLog, []byte(usage), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VERIFORGE_METERING_LOG", reviewLog)
	t.Setenv("VERIFORGE_AI_METERING_LOG", aiLog)

	summary := readAdminMetering()
	if !summary.Available || summary.Records != 2 || summary.InputChars != 1200 {
		t.Fatalf("review metering aggregates: %+v", summary)
	}
	if !summary.TokensCostAvailable || summary.UsageRecords != 3 {
		t.Fatalf("AI usage aggregates: %+v", summary)
	}
	if summary.PromptTokens != 1500 || summary.CompletionTokens != 300 || summary.TotalTokens != 1840 || summary.CachedTokens != 300 {
		t.Fatalf("AI token aggregates: %+v", summary)
	}
	if summary.CostUSD != 0.00175 {
		t.Fatalf("cost_usd = %v, want 0.00175", summary.CostUSD)
	}
	if summary.Incomplete {
		t.Fatalf("small logs must not be marked incomplete: %+v", summary)
	}

	t.Setenv("VERIFORGE_AI_METERING_LOG", filepath.Join(dir, "missing.jsonl"))
	summary = readAdminMetering()
	if summary.TokensCostAvailable || summary.TokensCostReason == "" {
		t.Fatalf("missing AI usage log must be unavailable with a reason: %+v", summary)
	}
	if !summary.Available || summary.Records != 2 {
		t.Fatalf("review metering must stay available: %+v", summary)
	}
}

func TestReadAIUsageMeteringIgnoresSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.jsonl")
	if err := os.WriteFile(target, []byte(fmt.Sprintf(`{"prompt_tokens":5}`+"\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "ai.jsonl")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	t.Setenv("VERIFORGE_AI_METERING_LOG", link)
	summary := adminMeteringSummary{}
	readAIUsageMetering(&summary)
	if summary.TokensCostAvailable || summary.UsageRecords != 0 {
		t.Fatalf("symlink usage log must not be read: %+v", summary)
	}
}
