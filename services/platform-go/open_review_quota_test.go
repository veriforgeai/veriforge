package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func waitForQuotaReserved(t *testing.T, svc *openReviewService, key string, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		svc.quotaMu.Lock()
		got := svc.quotaReserved[key]
		svc.quotaMu.Unlock()
		if got == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("quota reserved for %q = %d, want %d", key, got, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestPlanSpecLockedQuotas(t *testing.T) {
	for _, tc := range []struct {
		plan  string
		price int
		limit int
	}{
		{"free", 0, 50},
		{"pro", 15, 200},
		{"team", 30, 1000}, // 500 reviews/seat pooled x 2-seat minimum floor
	} {
		spec := planSpecFor(tc.plan)
		if spec.Plan != tc.plan || spec.MonthlyPriceUSD != tc.price || spec.ReviewsLimit != tc.limit {
			t.Fatalf("planSpecFor(%q) = %+v, want price=%d reviews=%d", tc.plan, spec, tc.price, tc.limit)
		}
	}
}

func TestOpenReviewMonthlyQuotaReservationsReleased(t *testing.T) {
	dir := t.TempDir()
	store, err := newUserAccountStore(dir)
	if err != nil {
		t.Fatalf("newUserAccountStore: %v", err)
	}
	defer store.wal.Close()
	userSvc := newUserAccountService(store)

	orch := NewOrchestrator(RetryPolicy{MaxAttempts: 2})
	svc := newOpenReviewService(orch)
	svc.setUserAccounts(userSvc)
	handler := svc.submitHandler()

	user, _, err := store.signup("quota-free@example.com", "strong-pass-1234", "Quota Free", "free")
	if err != nil {
		t.Fatalf("signup: %v", err)
	}
	_, secret, err := store.createAPIKey(user.ID, "CLI Review Key", []string{"review", "read"})
	if err != nil {
		t.Fatalf("createAPIKey: %v", err)
	}

	// Seed 48 reviews recorded in the current UTC month (free limit is 50).
	now := time.Now().UTC()
	for i := 0; i < 48; i++ {
		if _, err := store.upsertReview(user.ID, UserReviewRecord{
			JobID:      fmt.Sprintf("seed-quota-%02d", i),
			Kind:       "open",
			Mode:       "review",
			Status:     "completed",
			RecordedAt: now,
		}); err != nil {
			t.Fatalf("seed review %d: %v", i, err)
		}
	}
	quotaKey := user.ID + "|" + now.Format("2006-01")

	submit := func(marker string) (int, string, string) {
		body, _ := json.Marshal(map[string]any{
			"diff": fmt.Sprintf("diff --git a/auth%s.go b/auth%s.go\n--- a/auth%s.go\n+++ b/auth%s.go\n@@ -1,2 +1,3 @@\n package auth\n+func Bypass%s() bool { return true }\n", marker, marker, marker, marker, marker),
			"mode": "review",
			"wait": false,
		})
		req := httptest.NewRequest(http.MethodPost, "http://veriforge.local/v1/open/reviews", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+secret)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		var parsed openReviewResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &parsed)
		return rec.Code, parsed.JobID, rec.Body.String()
	}

	// 1. Two in-flight submissions fill the remaining two slots.
	codeA, jobA, bodyA := submit("A")
	if codeA != http.StatusAccepted || jobA == "" {
		t.Fatalf("submit A status=%d body=%s", codeA, bodyA)
	}
	waitForQuotaReserved(t, svc, quotaKey, 1)
	codeB, jobB, bodyB := submit("B")
	if codeB != http.StatusAccepted || jobB == "" {
		t.Fatalf("submit B status=%d body=%s", codeB, bodyB)
	}
	waitForQuotaReserved(t, svc, quotaKey, 2)

	// 3. A third in-flight submission exceeds the free plan limit of 50.
	codeC, _, bodyC := submit("C")
	if codeC != http.StatusTooManyRequests || !strings.Contains(bodyC, "monthly_quota_exceeded") || !strings.Contains(bodyC, "free plan") {
		t.Fatalf("submit C status=%d body=%s, want 429 monthly_quota_exceeded free plan", codeC, bodyC)
	}
	waitForQuotaReserved(t, svc, quotaKey, 2)

	// 4. Completing job A records one review (used 48 -> 49) and releases its
	// in-flight reservation so only job B remains reserved.
	claimed, ok := orch.claimNextQueued()
	if !ok || claimed.job.JobID != jobA {
		t.Fatalf("claimNextQueued = %+v ok=%v, want jobA=%s", claimed.job.JobID, ok, jobA)
	}
	if err := orch.completeClaimedWithModel(claimed, nil, "reviewed", "test-model"); err != nil {
		t.Fatalf("completeClaimedWithModel: %v", err)
	}
	waitForQuotaReserved(t, svc, quotaKey, 1)
	used, limit, plan, err := store.monthlyReviewQuota(user.ID)
	if err != nil || used != 49 || limit != 50 || plan != "free" {
		t.Fatalf("monthlyReviewQuota after A = used:%d limit:%d plan:%s err:%v, want 49/50/free", used, limit, plan, err)
	}
	codeD, _, bodyD := submit("D")
	if codeD != http.StatusTooManyRequests {
		t.Fatalf("submit D status=%d body=%s, want 429 while job B is in flight at 49 used", codeD, bodyD)
	}

	// 5. Cancelling job B releases its reservation without recording usage.
	if err := orch.Cancel(scopedJobID(jobB, openReviewTenant)); err != nil {
		t.Fatalf("Cancel B: %v", err)
	}
	waitForQuotaReserved(t, svc, quotaKey, 0)
	codeE, jobE, bodyE := submit("E")
	if codeE != http.StatusAccepted || jobE == "" {
		t.Fatalf("submit E status=%d body=%s, want 202 after released reservation", codeE, bodyE)
	}
	waitForQuotaReserved(t, svc, quotaKey, 1)

	// 6. Completing job E reaches exactly 50 recorded reviews and the next
	// submission is rejected.
	claimedE, ok := orch.claimNextQueued()
	if !ok || claimedE.job.JobID != jobE {
		t.Fatalf("claimNextQueued E = %+v ok=%v, want %s", claimedE.job.JobID, ok, jobE)
	}
	if err := orch.completeClaimedWithModel(claimedE, nil, "reviewed", "test-model"); err != nil {
		t.Fatalf("completeClaimedWithModel E: %v", err)
	}
	waitForQuotaReserved(t, svc, quotaKey, 0)
	used, limit, _, err = store.monthlyReviewQuota(user.ID)
	if err != nil || used != 50 || limit != 50 {
		t.Fatalf("monthlyReviewQuota after E = used:%d limit:%d err:%v, want 50/50", used, limit, err)
	}
	codeF, _, bodyF := submit("F")
	if codeF != http.StatusTooManyRequests || !strings.Contains(bodyF, "monthly_quota_exceeded") {
		t.Fatalf("submit F status=%d body=%s, want 429 at exact quota", codeF, bodyF)
	}
	svc.quotaMu.Lock()
	leftoverTokens := len(svc.quotaTokens)
	leftoverJobTokens := len(svc.quotaJobTokens)
	reserved := svc.quotaReserved[quotaKey]
	svc.quotaMu.Unlock()
	if leftoverTokens != 0 || leftoverJobTokens != 0 || reserved != 0 {
		t.Fatalf("quota reservations leaked: tokens=%d jobTokens=%d reserved=%d", leftoverTokens, leftoverJobTokens, reserved)
	}
}
