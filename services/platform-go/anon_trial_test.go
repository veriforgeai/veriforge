package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAnonTrialOneScanPerIPAndDevice(t *testing.T) {
	t.Setenv(anonTrialStatePathEnv, filepath.Join(t.TempDir(), "anon-trial.json"))
	t.Setenv(anonTrialAllowlistEnv, "")
	t.Setenv(anonTrialAllowlistPathEnv, "")
	store := newAnonTrialStore()
	fp := strings.Repeat("ab", 32)

	claim, ok := store.claim("203.0.113.7", fp)
	if !ok {
		t.Fatal("first anonymous scan must be allowed")
	}
	claim.attachJob("open-0123456789abcdef01234567")
	if !store.isTrialJob("open-0123456789abcdef01234567") {
		t.Fatal("trial job must be pollable anonymously")
	}
	if _, ok := store.claim("203.0.113.7", strings.Repeat("cd", 32)); ok {
		t.Fatal("second scan from same IP must be denied")
	}
	if _, ok := store.claim("198.51.100.9", fp); ok {
		t.Fatal("second scan from same device must be denied")
	}

	// Durable across restarts, hashes only.
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(os.Getenv(anonTrialStatePathEnv)), "anon-trial.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "203.0.113.7") || strings.Contains(string(raw), fp) {
		t.Fatal("state file must not contain raw IP or device fingerprint")
	}
	reloaded := newAnonTrialStore()
	if _, ok := reloaded.claim("203.0.113.7", ""); ok {
		t.Fatal("trial must stay used after restart")
	}
}

func TestAnonTrialReleaseRefundsFailedScan(t *testing.T) {
	t.Setenv(anonTrialStatePathEnv, filepath.Join(t.TempDir(), "anon-trial.json"))
	t.Setenv(anonTrialAllowlistEnv, "")
	t.Setenv(anonTrialAllowlistPathEnv, "")
	store := newAnonTrialStore()
	claim, ok := store.claim("203.0.113.8", "")
	if !ok {
		t.Fatal("first scan allowed")
	}
	claim.release()
	if _, ok := store.claim("203.0.113.8", ""); !ok {
		t.Fatal("released claim must allow retry")
	}
}

func TestAnonTrialAllowlistExemptsOperator(t *testing.T) {
	dir := t.TempDir()
	allowPath := filepath.Join(dir, "allowlist.txt")
	if err := os.WriteFile(allowPath, []byte("203.0.113.99\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(anonTrialStatePathEnv, filepath.Join(dir, "anon-trial.json"))
	t.Setenv(anonTrialAllowlistEnv, "")
	t.Setenv(anonTrialAllowlistPathEnv, allowPath)
	store := newAnonTrialStore()
	for i := 0; i < 3; i++ {
		claim, ok := store.claim("203.0.113.99", strings.Repeat("ef", 32))
		if !ok {
			t.Fatalf("allowlisted operator scan %d must be allowed", i)
		}
		claim.attachJob("open-aaaaaaaaaaaaaaaaaaaaaaaa")
	}
	// World-readable allowlist is ignored.
	if err := os.Chmod(allowPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok := store.claim("203.0.113.100", ""); !ok {
		t.Fatal("first non-allowlisted scan allowed")
	}
	if _, ok := store.claim("203.0.113.100", ""); ok {
		t.Fatal("second non-allowlisted scan denied")
	}
}

// attachTestSession wires a signed-in session into an open review service
// and returns a handler wrapper that presents the session cookie, for
// tests of account-only endpoints (coding turns/run).
func attachTestSession(t *testing.T, openReviews *openReviewService) func(http.Handler) http.Handler {
	t.Helper()
	store, err := newUserAccountStore(t.TempDir())
	if err != nil {
		t.Fatalf("newUserAccountStore: %v", err)
	}
	t.Cleanup(func() { store.wal.Close() })
	_, token, err := store.signup("coding-test@example.com", "strong-pass-1234", "Coding Test", "free")
	if err != nil {
		t.Fatalf("signup: %v", err)
	}
	openReviews.setUserAccounts(newUserAccountService(store))
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
			next.ServeHTTP(w, r)
		})
	}
}

// End-to-end at the HTTP boundary: first anonymous scan admitted and
// pollable, second from the same IP denied with anon_trial_used.
func TestAnonTrialHTTPEndToEnd(t *testing.T) {
	t.Setenv(anonTrialStatePathEnv, filepath.Join(t.TempDir(), "anon-trial.json"))
	t.Setenv(anonTrialAllowlistEnv, "")
	t.Setenv(anonTrialAllowlistPathEnv, "")
	service := newIsolatedOpenReviewService(t, NewOrchestrator(RetryPolicy{MaxAttempts: 1}))
	submit := func(diff string) (int, string) {
		body, _ := json.Marshal(map[string]any{"diff": diff, "wait": false})
		req := httptest.NewRequest(http.MethodPost, "/v1/open/reviews", strings.NewReader(string(body)))
		req.RemoteAddr = "203.0.113.50:12345"
		req.Header.Set(deviceFingerprintHeader, strings.Repeat("ab", 32))
		rec := httptest.NewRecorder()
		service.submitHandler().ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	code, body := submit(openTestDiff)
	if code != http.StatusOK && code != http.StatusAccepted {
		t.Fatalf("first anonymous scan = %d %s, want admitted", code, body)
	}
	var first openReviewResponse
	if err := json.Unmarshal([]byte(body), &first); err != nil || first.JobID == "" {
		t.Fatalf("first scan response job_id missing: %v %s", err, body)
	}
	// Result pollable without an account.
	req := httptest.NewRequest(http.MethodGet, "/v1/open/reviews/"+first.JobID, nil)
	req.RemoteAddr = "203.0.113.50:12345"
	req.SetPathValue("job_id", first.JobID)
	rec := httptest.NewRecorder()
	service.statusHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK && rec.Code != http.StatusAccepted {
		t.Fatalf("trial job poll = %d %s, want admitted", rec.Code, rec.Body.String())
	}
	// Second scan from same IP/device denied to login.
	code, body = submit(strings.Replace(openTestDiff, "added", "added-again", 1))
	if code != http.StatusUnauthorized || !strings.Contains(body, "anon_trial_used") {
		t.Fatalf("second anonymous scan = %d %s, want 401 anon_trial_used", code, body)
	}
}
