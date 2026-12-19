package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// Architecture Crawl v1, checker 5: permanent regression tests for the
// outcome-inference invariants. Each case reconstructs a pre-fix
// failure mode: disappearance of a finding is evidence of a fix only
// when the follow-up head was completely reviewed and the exact file
// changed between the previous reviewed head and the current head.

// A truncated or chunk-incomplete review must never ground inference,
// and neither may a model-skipped or model-failed result.
func TestInferenceCompleteReviewGate(t *testing.T) {
	complete := ReviewResult{ModelStatus: "reviewed"}
	cases := []struct {
		name      string
		result    ReviewResult
		truncated bool
		coverage  *openReviewCoverage
		want      bool
	}{
		{"reviewed complete", complete, false, &openReviewCoverage{Complete: true}, true},
		{"reviewed no coverage object", complete, false, nil, true},
		{"truncated input skipped", complete, true, &openReviewCoverage{Complete: true}, false},
		{
			"partial truncation skipped",
			ReviewResult{ModelStatus: "reviewed", Truncation: &openReviewTruncation{Partial: true}},
			false, &openReviewCoverage{Complete: true}, false,
		},
		{"chunk coverage incomplete skipped", complete, false, &openReviewCoverage{Complete: false}, false},
		{"model skipped", ReviewResult{ModelStatus: "skipped"}, false, nil, false},
		{"model failed", ReviewResult{ModelStatus: "failed"}, false, nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := inferenceCompleteReview(tc.result, tc.truncated, tc.coverage); got != tc.want {
				t.Fatalf("inferenceCompleteReview = %v, want %v", got, tc.want)
			}
		})
	}
}

// The touched set is the previous-head to current-head comparison, not
// the pull request's accumulated diff: a file touched earlier in the
// PR but not since the previous review cannot prove a fix.
func TestInferredTouchedSetIsHeadToHeadNotAccumulated(t *testing.T) {
	_, _, store, _ := setupOutcomeTestHandler(t, false)
	svc := &outcomeBankService{store: store, now: func() time.Time {
		return time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	}}
	previous := headReport{jobID: "open-prev", findings: []ReviewFinding{
		{File: "auth.go", Line: 10, Title: "Unchecked token error"},
	}}
	// auth.go is in the accumulated PR diff but the head-to-head
	// comparison is empty: disappearance alone records nothing.
	if n := svc.recordInferredFixedOutcomes(42, "veriforgeai/veriforge", previous, nil, nil); n != 0 {
		t.Fatalf("accumulated-only touched file recorded %d outcomes, want 0", n)
	}
	// The same disappearance with auth.go in the head-to-head set is
	// the positive control.
	if n := svc.recordInferredFixedOutcomes(42, "veriforgeai/veriforge", previous, nil, []string{"auth.go"}); n != 1 {
		t.Fatalf("head-to-head touched file recorded %d outcomes, want 1", n)
	}
}

// Touched paths match exact-case: Auth.go changing does not prove a
// finding in auth.go was fixed.
func TestInferredTouchedPathExactCase(t *testing.T) {
	_, _, store, _ := setupOutcomeTestHandler(t, false)
	svc := &outcomeBankService{store: store}
	previous := headReport{jobID: "open-prev", findings: []ReviewFinding{
		{File: "auth.go", Line: 10, Title: "Unchecked token error"},
	}}
	if n := svc.recordInferredFixedOutcomes(42, "veriforgeai/veriforge", previous, nil, []string{"Auth.go"}); n != 0 {
		t.Fatalf("case-mismatched touched path recorded %d outcomes, want 0", n)
	}
}

// Compare results: renames are excluded (no rename correspondence), and
// a merge base that is not the previous head yields no paths at all.
func TestFetchCompareChangedFilesInvariants(t *testing.T) {
	body := `{"merge_base_commit":{"sha":"aaaa"},"files":[
		{"filename":"auth.go","status":"modified"},
		{"filename":"new.go","previous_filename":"old.go","status":"renamed"},
		{"filename":"moved.go","previous_filename":"elsewhere.go","status":"modified"}
	]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	svc := &githubAppService{apiBase: srv.URL, client: srv.Client()}

	paths, err := svc.fetchCompareChangedFiles(context.Background(), "token", "o", "r", "aaaa", "bbbb")
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 1 || paths[0] != "auth.go" {
		t.Fatalf("paths = %v, want only [auth.go] (renames excluded)", paths)
	}

	paths, err = svc.fetchCompareChangedFiles(context.Background(), "token", "o", "r", "cccc", "bbbb")
	if err != nil {
		t.Fatal(err)
	}
	if paths != nil {
		t.Fatalf("merge-base mismatch paths = %v, want nil", paths)
	}
}
