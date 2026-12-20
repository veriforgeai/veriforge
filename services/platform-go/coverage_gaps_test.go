package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sieralabs/veriforge/services/platform-go/outcomebank"
)

// Coverage gaps for the audit / prove / outcome / access paths. These tests
// extend the existing suites (audit_test.go, outcome_bank_test.go,
// open_budget_test.go, supply_chain_checks_test.go, truncation_test.go,
// poc_prover_test.go) into the untested corners: the exact 401 error body
// shapes for missing versus malformed credentials, audit-bundle truncation
// boundary values and dropped-list omission counters, the outcome weight
// readiness gate threshold boundary through the platform service wiring,
// supply-chain pinning discrimination, the anonymous budget header
// decrement and 429 body shape, and the architecture-finding 422 on prove.

const (
	missingCredentialMessage = "authentication required (API key, bearer token, or dashboard session)"
	invalidBearerMessage     = "invalid bearer credential"
)

// TestAuditAccessPathsRejectMissingAndInvalidCredentialsWithBodyShape
// asserts that the audit submit, status, and prove endpoints answer 401
// with the standard error envelope, and that the message distinguishes a
// request with no credentials from one with a malformed or unknown
// credential. The existing tests only check the status code.
func TestAuditAccessPathsRejectMissingAndInvalidCredentialsWithBodyShape(t *testing.T) {
	handler, _, _, _ := newAuditTestHandler(t, false)
	const jobID = "audit-0123456789abcdef01234567"
	cases := []struct {
		name       string
		method     string
		path       string
		authHeader string
		wantMsg    string
	}{
		{"submit no credentials", http.MethodPost, "/v1/audits", "", missingCredentialMessage},
		{"submit unknown bearer", http.MethodPost, "/v1/audits", "Bearer not-a-platform-token", invalidBearerMessage},
		{"submit non-bearer scheme", http.MethodPost, "/v1/audits", "Basic dXNlcjpwYXNz", invalidBearerMessage},
		{"status no credentials", http.MethodGet, "/v1/audits/" + jobID, "", missingCredentialMessage},
		{"status unknown bearer", http.MethodGet, "/v1/audits/" + jobID, "Bearer not-a-platform-token", invalidBearerMessage},
		{"prove no credentials", http.MethodPost, "/v1/audits/" + jobID + "/prove", "", missingCredentialMessage},
		{"prove unknown bearer", http.MethodPost, "/v1/audits/" + jobID + "/prove", "Bearer not-a-platform-token", invalidBearerMessage},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var body io.Reader
			if tc.method == http.MethodPost {
				body = strings.NewReader(`{"repository":"wp/test-plugin"}`)
			}
			req := httptest.NewRequest(tc.method, tc.path, body)
			if tc.authHeader != "" {
				req.Header.Set("Authorization", tc.authHeader)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401; body %s", rec.Code, rec.Body.String())
			}
			var errResp ErrorResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
				t.Fatalf("body is not the standard error envelope: %v; body %s", err, rec.Body.String())
			}
			if errResp.Error.Code != "unauthorized" {
				t.Fatalf("error.code = %q, want %q", errResp.Error.Code, "unauthorized")
			}
			if errResp.Error.Message != tc.wantMsg {
				t.Fatalf("error.message = %q, want %q", errResp.Error.Message, tc.wantMsg)
			}
		})
	}
}

// TestOutcomeSubmitRejectsMissingAndInvalidCredentialsWithBodyShape asserts
// the 401 body shape for both outcome endpoints, including the distinct
// envelope used for an invalid personal API key.
func TestOutcomeSubmitRejectsMissingAndInvalidCredentialsWithBodyShape(t *testing.T) {
	handler, _, _, _ := setupOutcomeTestHandler(t, false)
	fp := outcomebank.HashFindingFingerprint("open-401", "a.go", 1, "finding")
	validBody := `{"finding_fingerprint":"` + fp + `","outcome":"fixed"}`
	cases := []struct {
		name       string
		path       string
		authHeader string
		wantMsg    string
	}{
		{"outcomes no credentials", "/v1/outcomes", "", missingCredentialMessage},
		{"outcomes unknown bearer", "/v1/outcomes", "Bearer not-a-platform-token", invalidBearerMessage},
		{"outcomes non-bearer scheme", "/v1/outcomes", "Token platform-bearer-token", invalidBearerMessage},
		{"external no credentials", "/v1/outcomes/external", "", missingCredentialMessage},
		{"external unknown bearer", "/v1/outcomes/external", "Bearer not-a-platform-token", invalidBearerMessage},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(validBody))
			if tc.authHeader != "" {
				req.Header.Set("Authorization", tc.authHeader)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401; body %s", rec.Code, rec.Body.String())
			}
			var errResp ErrorResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
				t.Fatalf("body is not the standard error envelope: %v; body %s", err, rec.Body.String())
			}
			if errResp.Error.Code != "unauthorized" || errResp.Error.Message != tc.wantMsg {
				t.Fatalf("error = {%q %q}, want {unauthorized %q}", errResp.Error.Code, errResp.Error.Message, tc.wantMsg)
			}
		})
	}
	// A well-formed personal API key that does not exist is rejected with the
	// API-key-specific envelope: {"error": "<message>"}.
	t.Run("outcomes bogus personal api key", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/outcomes", strings.NewReader(validBody))
		req.Header.Set("Authorization", "Bearer vf_live_bogus-key-not-a-real-credential")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401; body %s", rec.Code, rec.Body.String())
		}
		var apiErr struct {
			Error string `json:"error"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &apiErr); err != nil {
			t.Fatalf("body is not the api-key error envelope: %v; body %s", err, rec.Body.String())
		}
		if apiErr.Error != errInvalidAPIKey.Error() {
			t.Fatalf("error = %q, want %q", apiErr.Error, errInvalidAPIKey.Error())
		}
	})
}

func coverageAuditFiles(t *testing.T, count int) []ReviewContentItem {
	t.Helper()
	files := make([]ReviewContentItem, 0, count)
	for i := 0; i < count; i++ {
		files = append(files, ReviewContentItem{
			Path:    fmt.Sprintf("src/file-%03d.php", i),
			Content: "<?php\nfunction fn() { return 1; }\n",
		})
	}
	return files
}

func postCoverageAudit(t *testing.T, handler http.Handler, files []ReviewContentItem) AuditResult {
	t.Helper()
	waitFalse := false
	payload, err := json.Marshal(auditSubmitRequest{
		Repository: "wp/test-plugin",
		Files:      files,
		Wait:       &waitFalse,
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/audits", bytes.NewReader(payload))
	req.Header.Set("Authorization", "Bearer owner-audit-token")
	req.Header.Set("X-Veriforge-Tenant", "tenant-a")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("audit submit status = %d, want 202; body %s", rec.Code, rec.Body.String())
	}
	var res AuditResult
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("decode audit response: %v", err)
	}
	return res
}

// TestAuditBundleTruncationFileLimitBoundaryExactAtAndOneOver pins the
// audit bundle file-limit boundary: exactly maxReviewContents files must
// be admitted whole with no truncation flag, summary, or warning, while a
// single file over the cap flips the response to an honest partial review.
// The existing suite only covers a bundle well past the limit (55 files).
func TestAuditBundleTruncationFileLimitBoundaryExactAtAndOneOver(t *testing.T) {
	handler, _, _, _ := newAuditTestHandler(t, false)

	atLimit := postCoverageAudit(t, handler, coverageAuditFiles(t, maxReviewContents))
	if atLimit.Truncation == nil {
		t.Fatal("clean audit response must still carry truncation metadata")
	}
	tr := atLimit.Truncation
	if tr.Truncated || tr.Partial {
		t.Fatalf("bundle exactly at the file limit must not be truncated: %+v", tr)
	}
	if tr.FilesReceived != maxReviewContents || tr.FilesReviewed != maxReviewContents || tr.FilesDropped != 0 {
		t.Fatalf("at-limit counts = %+v", tr)
	}
	if len(tr.Reasons) != 0 || len(tr.DroppedFiles) != 0 || len(tr.PartialFiles) != 0 {
		t.Fatalf("at-limit response must carry no reasons or dropped/partial lists: %+v", tr)
	}
	if !strings.HasPrefix(tr.Summary, "Complete review input:") {
		t.Fatalf("at-limit summary = %q", tr.Summary)
	}
	for _, warning := range atLimit.Warnings {
		if strings.Contains(warning, "Partial review") {
			t.Fatalf("at-limit audit must not warn about a partial review: %q", warning)
		}
	}
	if err := validateOpenReviewTruncation(tr); err != nil {
		t.Fatalf("at-limit truncation metadata is inconsistent: %v", err)
	}

	oneOver := postCoverageAudit(t, handler, coverageAuditFiles(t, maxReviewContents+1))
	if oneOver.Truncation == nil {
		t.Fatal("over-limit audit response must carry truncation metadata")
	}
	tr = oneOver.Truncation
	if !tr.Truncated || !tr.Partial {
		t.Fatalf("one file over the limit must be flagged partial: %+v", tr)
	}
	if tr.FilesReceived != maxReviewContents+1 || tr.FilesReviewed != maxReviewContents || tr.FilesDropped != 1 {
		t.Fatalf("one-over counts = received %d reviewed %d dropped %d", tr.FilesReceived, tr.FilesReviewed, tr.FilesDropped)
	}
	if len(tr.DroppedFiles) != 1 || tr.DroppedFilesOmitted != 0 {
		t.Fatalf("dropped list = %v omitted %d, want exactly the one dropped file", tr.DroppedFiles, tr.DroppedFilesOmitted)
	}
	if len(tr.Reasons) != 1 || tr.Reasons[0] != truncationReasonFileLimit {
		t.Fatalf("reasons = %v, want [file_limit]", tr.Reasons)
	}
	if !strings.Contains(tr.Summary, "Partial review") || !strings.Contains(tr.Summary, "50 of 51 files") {
		t.Fatalf("summary must state the partial review with counts: %q", tr.Summary)
	}
	if len(oneOver.Warnings) == 0 || oneOver.Warnings[0] != tr.Summary {
		t.Fatalf("partial review summary must lead the warnings: %v", oneOver.Warnings)
	}
	if err := validateOpenReviewTruncation(tr); err != nil {
		t.Fatalf("one-over truncation metadata is inconsistent: %v", err)
	}
}

// TestAuditBundleDroppedFileListOmittedCountersWhenCapped submits the
// largest admissible bundle (500 files, 450 dropped) and asserts the
// dropped-file list is capped at maxTruncationListedFiles while the
// omitted counter keeps the total exact.
func TestAuditBundleDroppedFileListOmittedCountersWhenCapped(t *testing.T) {
	handler, _, _, _ := newAuditTestHandler(t, false)
	res := postCoverageAudit(t, handler, coverageAuditFiles(t, maxAuditSubmittedFiles))
	tr := res.Truncation
	if tr == nil || !tr.Truncated {
		t.Fatalf("max-size bundle must be flagged truncated: %+v", tr)
	}
	wantDropped := maxAuditSubmittedFiles - maxReviewContents
	if tr.FilesReceived != maxAuditSubmittedFiles || tr.FilesReviewed != maxReviewContents || tr.FilesDropped != wantDropped {
		t.Fatalf("counts = received %d reviewed %d dropped %d", tr.FilesReceived, tr.FilesReviewed, tr.FilesDropped)
	}
	if len(tr.DroppedFiles) != maxTruncationListedFiles {
		t.Fatalf("listed dropped files = %d, want the cap %d", len(tr.DroppedFiles), maxTruncationListedFiles)
	}
	if tr.DroppedFilesOmitted != wantDropped-maxTruncationListedFiles {
		t.Fatalf("dropped_files_omitted = %d, want %d", tr.DroppedFilesOmitted, wantDropped-maxTruncationListedFiles)
	}
	if tr.PartialFilesOmitted != 0 || len(tr.PartialFiles) != 0 {
		t.Fatalf("no partial files expected at the file limit: %+v", tr)
	}
	if err := validateOpenReviewTruncation(tr); err != nil {
		t.Fatalf("capped truncation metadata is inconsistent: %v", err)
	}
}

// TestPrepareAuditBundleCharacterLimitBoundary pins the character-cap
// boundary on the audit bundle admission path: a bundle totalling exactly
// maxChunkedReviewTotalContentChars characters is admitted whole, while one
// character more triggers an honest character_limit truncation.
func TestPrepareAuditBundleCharacterLimitBoundary(t *testing.T) {
	filesAtLimit := make([]ReviewContentItem, 0, 25)
	for i := 0; i < 25; i++ {
		filesAtLimit = append(filesAtLimit, ReviewContentItem{
			Path:    fmt.Sprintf("src/chunk%02d.go", i),
			Content: strings.Repeat("a\n", 40000), // 80,000 runes per file, 2,000,000 total
		})
	}
	surface, _ := buildAuditSurfaceMap(filesAtLimit, "")
	admitted, tr, warnings := prepareAuditBundleContents(filesAtLimit, surface)
	if tr.Truncated || tr.Partial {
		t.Fatalf("bundle exactly at the character cap must not be truncated: %+v", tr)
	}
	if len(admitted) != 25 || tr.FilesReviewed != 25 {
		t.Fatalf("at-cap bundle must be admitted whole: admitted %d, %+v", len(admitted), tr)
	}
	if tr.CharactersReceived != maxChunkedReviewTotalContentChars || tr.CharactersReviewed != maxChunkedReviewTotalContentChars || tr.CharactersDropped != 0 {
		t.Fatalf("at-cap character counts = received %d reviewed %d dropped %d", tr.CharactersReceived, tr.CharactersReviewed, tr.CharactersDropped)
	}
	for _, warning := range warnings {
		if strings.Contains(warning, "Partial review") {
			t.Fatalf("at-cap bundle must not warn about a partial review: %q", warning)
		}
	}

	oneOver := append([]ReviewContentItem(nil), filesAtLimit...)
	oneOver[24] = ReviewContentItem{Path: oneOver[24].Path, Content: oneOver[24].Content + "a"}
	surface, _ = buildAuditSurfaceMap(oneOver, "")
	admitted, tr, warnings = prepareAuditBundleContents(oneOver, surface)
	if !tr.Truncated || !tr.Partial {
		t.Fatalf("one character over the cap must be flagged partial: %+v", tr)
	}
	found := false
	for _, reason := range tr.Reasons {
		if reason == truncationReasonCharacterLimit {
			found = true
		}
	}
	if !found {
		t.Fatalf("reasons = %v, want character_limit", tr.Reasons)
	}
	if tr.CharactersReceived != maxChunkedReviewTotalContentChars+1 {
		t.Fatalf("characters_received = %d, want %d", tr.CharactersReceived, maxChunkedReviewTotalContentChars+1)
	}
	if tr.CharactersReviewed != maxChunkedReviewTotalContentChars || tr.CharactersDropped != 1 {
		t.Fatalf("clipped counts = reviewed %d dropped %d, want %d and 1", tr.CharactersReviewed, tr.CharactersDropped, maxChunkedReviewTotalContentChars)
	}
	if len(tr.PartialFiles) != 1 || tr.PartialFiles[0] != "src/chunk24.go" {
		t.Fatalf("the clipped file must be named in partial_files: %+v", tr)
	}
	if len(warnings) == 0 || !strings.Contains(warnings[0], "Partial review") {
		t.Fatalf("over-cap bundle must warn about the partial review: %v", warnings)
	}
	if err := validateOpenReviewTruncation(tr); err != nil {
		t.Fatalf("over-cap truncation metadata is inconsistent: %v", err)
	}
}

// TestOutcomeWeightProviderGateBoundaryAndFlagOff exercises the platform
// service wiring of the outcome readiness gate: with the weights flag off
// the provider is never exposed, regardless of tally volume; with the flag
// on, a pattern one decision below outcomebank.DefaultWeightMinSamples
// stays neutral 1.0, and the deciding outcome at the threshold activates
// the bounded multiplier.
func TestOutcomeWeightProviderGateBoundaryAndFlagOff(t *testing.T) {
	store, err := outcomebank.OpenStore(outcomebank.StoreConfig{})
	if err != nil {
		t.Fatalf("open in-memory outcome store: %v", err)
	}
	const patternID = "pb-go-coverage-gate"
	recordFixed := func(start, n int) {
		t.Helper()
		for i := start; i < start+n; i++ {
			_, _, err := store.Record(outcomebank.OutcomeRecord{
				Version:            outcomebank.RecordVersion,
				FindingFingerprint: outcomebank.HashFindingFingerprint("job-gate", "a.go", i, "finding"),
				Outcome:            outcomebank.OutcomeFixed,
				PatternIDs:         []string{patternID},
				Category:           "error-handling",
				Language:           "Go",
				ActorHash:          outcomebank.HashActor("user", "coverage-user"),
				Source:             outcomebank.SourceAPI,
				Timestamp:          time.Now().UTC(),
			})
			if err != nil {
				t.Fatalf("record outcome %d: %v", i, err)
			}
		}
	}

	// One decision below the configured minimum sample count.
	recordFixed(0, outcomebank.DefaultWeightMinSamples-1)
	below := outcomebank.DefaultWeightMinSamples - 1

	t.Setenv("VERIFORGE_OUTCOME_WEIGHTS_ENABLED", "false")
	t.Setenv("VERIFORGE_OUTCOME_WEIGHT_MIN_SAMPLES", strconv.Itoa(outcomebank.DefaultWeightMinSamples))
	svcOff := newOutcomeBankService(store, nil, nil, nil)
	if enabled, provider := svcOff.patternWeightProvider(); enabled || provider != nil {
		t.Fatalf("flag off must never expose a weight provider: enabled %v provider %v", enabled, provider != nil)
	}
	agg := svcOff.aggregateStats()
	if agg.WeightReadiness.ThresholdMet {
		t.Fatalf("below-threshold tally must not meet the gate: %+v", agg.WeightReadiness)
	}

	t.Setenv("VERIFORGE_OUTCOME_WEIGHTS_ENABLED", "true")
	svcOn := newOutcomeBankService(store, nil, nil, nil)
	enabled, provider := svcOn.patternWeightProvider()
	if !enabled || provider == nil {
		t.Fatalf("flag on with a live store must expose the weight provider: enabled %v", enabled)
	}
	if w := provider(patternID); w != 1.0 {
		t.Fatalf("pattern with %d decided outcomes (min %d) must stay neutral, got %v", below, outcomebank.DefaultWeightMinSamples, w)
	}

	// The deciding outcome: exactly at the minimum sample count the weight
	// departs from 1.0, bounded by the hard multiplier cap.
	recordFixed(outcomebank.DefaultWeightMinSamples-1, 1)
	if w := provider(patternID); w <= 1.0 || w > outcomebank.MaxWeightMultiplier {
		t.Fatalf("pattern at the %d-decision threshold must apply a weight in (1.0, %.2f], got %v", outcomebank.DefaultWeightMinSamples, outcomebank.MaxWeightMultiplier, w)
	}
	if w := provider("pb-never-seen"); w != 1.0 {
		t.Fatalf("unknown pattern must stay neutral, got %v", w)
	}

	// Readiness report: threshold met, yet the flag-off blockers keep the
	// gate closed and volume alone never marks enablement ready.
	agg = svcOn.aggregateStats()
	if !agg.WeightReadiness.ThresholdMet || agg.WeightReadiness.PatternsMeetingThreshold != 1 {
		t.Fatalf("threshold must be met at the boundary: %+v", agg.WeightReadiness)
	}
	if agg.WeightReadiness.EnablementReady {
		t.Fatalf("volume alone must never mark the gate enablement-ready: %+v", agg.WeightReadiness)
	}
	t.Setenv("VERIFORGE_OUTCOME_WEIGHTS_ENABLED", "false")
	svcOff = newOutcomeBankService(store, nil, nil, nil)
	agg = svcOff.aggregateStats()
	if !agg.WeightReadiness.ThresholdMet {
		t.Fatalf("tally threshold is volume-based and stays met: %+v", agg.WeightReadiness)
	}
	blockers := map[string]bool{}
	for _, b := range agg.WeightReadiness.Blockers {
		blockers[b] = true
	}
	if !blockers["weights_flag_off"] || agg.WeightReadiness.EnablementReady {
		t.Fatalf("flag off must block enablement even with the threshold met: blockers %v ready %v", agg.WeightReadiness.Blockers, agg.WeightReadiness.EnablementReady)
	}
	if enabled, provider := svcOff.patternWeightProvider(); enabled || provider != nil {
		t.Fatalf("flag off must not expose the provider even above the threshold: %v", enabled)
	}
}

// TestSupplyChainActionPinningDiscriminatesSHAFromMutableRefs proves the
// unpinned-action check is discriminating: a full 40-hex commit SHA pin is
// clean, while tag, branch, missing, and abbreviated-SHA pins are each
// flagged with the matching title.
func TestSupplyChainActionPinningDiscriminatesSHAFromMutableRefs(t *testing.T) {
	fullSHA := strings.Repeat("0123456789abcdef", 2) + strings.Repeat("a", 8) // 40 hex
	if len(fullSHA) != 40 {
		t.Fatalf("fixture sha length = %d", len(fullSHA))
	}
	cases := []struct {
		name         string
		uses         string
		wantFindings int
		wantTitleIn  string
	}{
		{"full commit sha pin stays clean", "actions/checkout@" + fullSHA, 0, ""},
		{"tag pin is mutable", "actions/checkout@v4", 1, "mutable ref"},
		{"branch pin is mutable", "actions/checkout@main", 1, "mutable ref"},
		{"abbreviated sha is not a full pin", "actions/checkout@0123456", 1, "mutable ref"},
		{"missing ref is unpinned", "actions/checkout", 1, "not pinned to any ref"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			workflow := "name: ci\non:\n  push:\njobs:\n  build:\n    steps:\n      - uses: " + tc.uses + "\n"
			findings := supplyChainLocalFindings([]ReviewContentItem{{Path: ".github/workflows/ci.yml", Content: workflow}}, true)
			if len(findings) != tc.wantFindings {
				t.Fatalf("findings = %v, want %d", titlesOf(findings), tc.wantFindings)
			}
			if tc.wantFindings == 1 && !strings.Contains(findings[0].Title, tc.wantTitleIn) {
				t.Fatalf("title %q must mention %q", findings[0].Title, tc.wantTitleIn)
			}
		})
	}
}

// TestSupplyChainEnvReferenceStaysCleanLiteralFlagged pairs the clean and
// dirty secret cases inside one config file: an env-var reference must not
// be flagged while a literal value on the next line is, with the finding
// pointing at the literal's exact line.
func TestSupplyChainEnvReferenceStaysCleanLiteralFlagged(t *testing.T) {
	config := strings.Join([]string{
		"token_env: ${GITHUB_TOKEN}",
		`token: "literal-operator-token-abcdef123456"`,
	}, "\n")
	findings := supplyChainLocalFindings([]ReviewContentItem{{Path: "config/app.yaml", Content: config}}, true)
	if len(findings) != 1 {
		t.Fatalf("env reference must stay clean and literal must be flagged exactly once, got %v", titlesOf(findings))
	}
	if findings[0].Line != 2 {
		t.Fatalf("finding must point at the literal line 2, got %d", findings[0].Line)
	}
	if !strings.Contains(findings[0].Title, "token") {
		t.Fatalf("finding title must name the secret key: %q", findings[0].Title)
	}
	if strings.Contains(findings[0].Evidence, "literal-operator-token") {
		t.Fatalf("redacted evidence must not carry the secret value: %q", findings[0].Evidence)
	}
}

// TestOpenReviewBudgetRemainingHeaderDecrementsAnd429BodyShape asserts the
// anonymous budget remaining headers decrement with each accepted
// submission, and that the exhausted-budget 429 carries the exact error
// envelope and a numeric Retry-After hint.
func TestOpenReviewBudgetRemainingHeaderDecrementsAnd429BodyShape(t *testing.T) {
	t.Setenv("VERIFORGE_OPEN_BUDGET_HOURLY", "2")
	t.Setenv("VERIFORGE_OPEN_BUDGET_DAILY", "100")
	t.Setenv("VERIFORGE_OPEN_BUDGET_GLOBAL_CONCURRENCY", "100")
	t.Setenv("VERIFORGE_OPEN_BUDGET_PER_IP_CONCURRENCY", "100")
	t.Setenv("VERIFORGE_OPEN_BUDGET_STATE_PATH", filepath.Join(t.TempDir(), "open-budget.json"))

	orch := NewOrchestrator(RetryPolicy{MaxAttempts: 1})
	service := newIsolatedOpenReviewService(t, orch)
	handler := service.submitHandler()

	first := postOpenBudgetReview(t, handler, "203.0.113.10:1000", openBudgetTestDiff("DecrementA"), "")
	if first.Code != http.StatusAccepted {
		t.Fatalf("first submit status = %d; body %s", first.Code, first.Body.String())
	}
	if got := first.Header().Get("X-Veriforge-Open-Budget-Hourly-Limit"); got != "2" {
		t.Fatalf("hourly limit header = %q, want 2", got)
	}
	if got := first.Header().Get("X-Veriforge-Open-Budget-Hourly-Remaining"); got != "1" {
		t.Fatalf("hourly remaining after first charge = %q, want 1", got)
	}
	if got := first.Header().Get("X-Veriforge-Open-Budget-Daily-Remaining"); got != "99" {
		t.Fatalf("daily remaining after first charge = %q, want 99", got)
	}

	second := postOpenBudgetReview(t, handler, "203.0.113.11:1000", openBudgetTestDiff("DecrementB"), "")
	if second.Code != http.StatusAccepted {
		t.Fatalf("second submit status = %d; body %s", second.Code, second.Body.String())
	}
	if got := second.Header().Get("X-Veriforge-Open-Budget-Hourly-Remaining"); got != "0" {
		t.Fatalf("hourly remaining after second charge = %q, want 0", got)
	}

	third := postOpenBudgetReview(t, handler, "203.0.113.12:1000", openBudgetTestDiff("DecrementC"), "")
	if third.Code != http.StatusTooManyRequests {
		t.Fatalf("third submit status = %d, want 429; body %s", third.Code, third.Body.String())
	}
	var errResp ErrorResponse
	if err := json.Unmarshal(third.Body.Bytes(), &errResp); err != nil {
		t.Fatalf("429 body is not the standard error envelope: %v; body %s", err, third.Body.String())
	}
	if errResp.Error.Code != "open_budget_exhausted_hourly" {
		t.Fatalf("429 error.code = %q, want open_budget_exhausted_hourly", errResp.Error.Code)
	}
	if !strings.Contains(errResp.Error.Message, "sign in with an API key") {
		t.Fatalf("429 error.message must carry the sign-in retry hint: %q", errResp.Error.Message)
	}
	retryAfter, err := strconv.Atoi(third.Header().Get("Retry-After"))
	if err != nil || retryAfter < 1 {
		t.Fatalf("Retry-After = %q, want a positive integer", third.Header().Get("Retry-After"))
	}
	if got := third.Header().Get("X-Veriforge-Open-Budget-Hourly-Remaining"); got != "0" {
		t.Fatalf("429 hourly remaining header = %q, want 0", got)
	}
}

// TestPocProverArchitectureFindingReturns422 proves the prove endpoint
// rejects an architecture-category finding with 422 finding_not_provable,
// while a regular security finding on the same completed audit passes the
// eligibility gate and fails later at target-file resolution instead. The
// sandbox socket env var is set so the availability check (which runs
// before the eligibility gate) passes; no sandbox call is ever made on
// either path.
func TestPocProverArchitectureFindingReturns422(t *testing.T) {
	t.Setenv("VERIFORGE_AUDIT_STORE_DIR", t.TempDir())
	t.Setenv("VERIFORGE_EVAL_DATASET_DIR", t.TempDir())
	t.Setenv("VERIFORGE_BUGBANK_ENABLED", "false")
	t.Setenv("VERIFORGE_CODING_SANDBOX_SOCKET", filepath.Join(t.TempDir(), "missing-runner.sock"))

	auth, err := NewAuthorizer([]configuredPrincipal{{
		Token: "owner-prove-token",
		Principal: Principal{
			ID:         "owner-1",
			TenantID:   "tenant-a",
			Repository: "wp/fixture-plugin",
			Role:       RoleOwner,
		},
	}})
	if err != nil {
		t.Fatalf("NewAuthorizer: %v", err)
	}
	o := NewOrchestrator(RetryPolicy{MaxAttempts: 1})
	audits := newAuditService(o, auth, nil, nil)
	const jobID = "audit-0123456789abcdef01234567"
	audits.saveRecord(&auditStoredRecord{
		JobID:              jobID,
		OwnerKey:           "tenant:tenant-a",
		OrchestratorTenant: "tenant-a",
		Repository:         "wp/fixture-plugin",
		TerminalStatus:     StateCompleted,
		TerminalFindings: []AuditFinding{
			{
				FindingID: "audf-arch-0001",
				Category:  structureCategory,
				File:      "docs/api.md",
				Line:      3,
				Title:     "Documented endpoint is missing from the implementation",
			},
			{
				FindingID: "audf-sql-0002",
				Category:  "security",
				File:      "plugin.php",
				Line:      5,
				Title:     "SQL query interpolates request input",
			},
		},
		CreatedAt: time.Now().UTC(),
	})
	prover := newPocProverService(audits)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/audits/{job_id}/prove", prover.proveHandler())

	prove := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/audits/"+jobID+"/prove", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer owner-prove-token")
		req.Header.Set("X-Veriforge-Tenant", "tenant-a")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	archRec := prove(`{"finding_id":"audf-arch-0001"}`)
	if archRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("architecture finding prove status = %d, want 422; body %s", archRec.Code, archRec.Body.String())
	}
	var errResp ErrorResponse
	if err := json.Unmarshal(archRec.Body.Bytes(), &errResp); err != nil {
		t.Fatalf("422 body is not the standard error envelope: %v; body %s", err, archRec.Body.String())
	}
	if errResp.Error.Code != "finding_not_provable" {
		t.Fatalf("422 error.code = %q, want finding_not_provable", errResp.Error.Code)
	}
	if !strings.Contains(errResp.Error.Message, "architecture structure findings") {
		t.Fatalf("422 error.message = %q, want the architecture ineligibility explanation", errResp.Error.Message)
	}

	// The regular finding on the same audit is not blocked by the gate: it
	// proceeds past eligibility and stops at target-file resolution because
	// this synthetic record kept no orchestrator job contents.
	securityRec := prove(`{"finding_id":"audf-sql-0002"}`)
	if securityRec.Code == http.StatusUnprocessableEntity {
		t.Fatalf("security finding must not hit the architecture 422 gate: %s", securityRec.Body.String())
	}
	if securityRec.Code != http.StatusBadRequest {
		t.Fatalf("security finding prove status = %d, want 400; body %s", securityRec.Code, securityRec.Body.String())
	}
	if err := json.Unmarshal(securityRec.Body.Bytes(), &errResp); err != nil {
		t.Fatalf("decode security finding response: %v", err)
	}
	if errResp.Error.Code != "target_files_unavailable" {
		t.Fatalf("security finding error.code = %q, want target_files_unavailable", errResp.Error.Code)
	}
}
