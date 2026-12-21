package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newTestCodingMux(t *testing.T, aiURL, sandboxSocket string, limit int, allowlist string) (http.Handler, *codingAgentService) {
	t.Helper()
	t.Setenv("VERIFORGE_OPEN_REVIEW_RECORDINGS_DIR", "")
	t.Setenv("VERIFORGE_OPEN_TRUST_X_FORWARDED_FOR", "false")
	o := NewOrchestrator(RetryPolicy{MaxAttempts: 1})
	openReviews := &openReviewService{
		orchestrator:     o,
		limiter:          newIPRateLimiter(limit, time.Hour),
		budget:           testOpenBudget(defaultOpenBudgetHourly, defaultOpenBudgetDaily, defaultOpenBudgetGlobalConcurrency, defaultOpenBudgetPerIPConcurrency),
		allowlist:        parseIPAllowlist(allowlist),
		waitTimeout:      time.Minute,
		preparationSlots: make(chan struct{}, 2),
	}
	svc := &codingAgentService{
		openReviews:   openReviews,
		codingLimiter: newCodingRateLimiter(defaultCodingRateHourlyLimit, defaultCodingRateDailyLimit, nil),
		aiCodeURL:     aiURL,
		aiClient:      newCodingHTTPClient(5 * time.Second),
		sandboxSocket: sandboxSocket,
		turnSlots:     make(chan struct{}, codingTurnConcurrency),
		runSlots:      make(chan struct{}, codingRunConcurrency),
		jobTimeout:    10 * time.Second,
		now:           func() time.Time { return time.Now().UTC() },
		jobs:          make(map[string]*codingTurnJob),
	}
	if sandboxSocket != "" {
		svc.sandboxClient = newCodingSandboxClient(sandboxSocket, 5*time.Second)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/open/coding/turns", svc.submitTurnHandler())
	mux.HandleFunc("GET /v1/open/coding/turns/{job_id}", svc.getTurnHandler())
	mux.HandleFunc("POST /v1/open/coding/run", svc.runHandler())
	return attachTestSession(t, openReviews)(mux), svc
}

func waitForCodingTurnTerminal(t *testing.T, handler http.Handler, jobID string) map[string]any {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		req := httptest.NewRequest(http.MethodGet, "/v1/open/coding/turns/"+jobID, nil)
		req.RemoteAddr = "203.0.113.10:12345"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET turn returned %d: %s", rec.Code, rec.Body.String())
		}
		var payload map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
			t.Fatalf("decode poll response: %v", err)
		}
		status, _ := payload["status"].(string)
		if status == "completed" || status == "failed" {
			return payload
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("coding job %s did not reach terminal state in time", jobID)
	return nil
}

func TestAICodeURLDerivation(t *testing.T) {
	t.Setenv("VERIFORGE_AI_CODE_URL", "")
	t.Setenv("VERIFORGE_AI_ANALYZE_URL", "http://ai:8090/v1/analyze")
	if got := aiCodeURLFromEnv(); got != "http://ai:8090/v1/code" {
		t.Fatalf("expected /v1/code replacement, got %q", got)
	}

	t.Setenv("VERIFORGE_AI_ANALYZE_URL", "http://ai:8090/custom/")
	if got := aiCodeURLFromEnv(); got != "http://ai:8090/custom/v1/code" {
		t.Fatalf("expected /v1/code append, got %q", got)
	}

	t.Setenv("VERIFORGE_AI_CODE_URL", "http://127.0.0.1:9999/v1/code")
	if got := aiCodeURLFromEnv(); got != "http://127.0.0.1:9999/v1/code" {
		t.Fatalf("expected explicit VERIFORGE_AI_CODE_URL, got %q", got)
	}
}

func TestCodingDiscoveryRankingAndCaps(t *testing.T) {
	files := []codingFileInput{
		{Path: "src/notes.txt", Content: "auth login auth login auth\n"},
		{Path: "src/auth.py", Content: "def verify_session():\n    return True\n"},
		{Path: "src/auth_test.py", Content: "def test_auth():\n    assert verify_session()\n"},
		{Path: "src/zeta.py", Content: "print('hello')\n"},
		{Path: "src/alpha.py", Content: "print('hello')\n"},
	}

	// Path match beats content-only; test file is penalized when message doesn't mention test/spec.
	selected, discovered := discoverCodingContext("Fix auth bug", nil, files)
	if len(selected) < 2 {
		t.Fatalf("expected at least 2 discovered files, got %d", len(selected))
	}
	if selected[0].Path != "src/auth.py" {
		t.Fatalf("expected path match src/auth.py first, got %q (%+v)", selected[0].Path, discovered)
	}
	if !strings.Contains(discovered[0].Reason, "path match: auth") {
		t.Fatalf("expected path match reason, got %q", discovered[0].Reason)
	}
	// When message mentions tests, auth_test.py should rise (no penalty).
	_, discoveredWithTests := discoverCodingContext("Update auth test assertions", nil, files)
	var scoreWithout, scoreWith float64
	for _, d := range discovered {
		if d.Path == "src/auth_test.py" {
			scoreWithout = d.Score
		}
	}
	for _, d := range discoveredWithTests {
		if d.Path == "src/auth_test.py" {
			scoreWith = d.Score
		}
	}
	if scoreWith <= scoreWithout {
		t.Fatalf("expected test mention lift for auth_test.py: without=%v with=%v", scoreWithout, scoreWith)
	}

	// Fallback when no query tokens match: entrypoints first, then smallest, deterministic tie-break by path.
	noMatchFiles := []codingFileInput{
		{Path: "z.py", Content: "x = 1\n"},
		{Path: "a.py", Content: "x = 1\n"},
		{Path: "main.py", Content: strings.Repeat("y", 100)},
	}
	fallbackSelected, fallbackDisc := discoverCodingContext("quantumflux", nil, noMatchFiles)
	if len(fallbackSelected) != 3 {
		t.Fatalf("expected 3 fallback files, got %d", len(fallbackSelected))
	}
	if fallbackSelected[0].Path != "main.py" || fallbackSelected[1].Path != "a.py" || fallbackSelected[2].Path != "z.py" {
		t.Fatalf("unexpected fallback order: %+v", fallbackDisc)
	}
	if fallbackDisc[0].Reason != "entrypoint" {
		t.Fatalf("expected entrypoint reason, got %q", fallbackDisc[0].Reason)
	}

	// Context caps: at most 12 files and 120,000 total chars.
	manyFiles := make([]codingFileInput, 20)
	for i := range manyFiles {
		manyFiles[i] = codingFileInput{
			Path:    "mod/" + string(rune('a'+i)) + "_target.py",
			Content: strings.Repeat("a", 15000),
		}
	}
	capped, _ := discoverCodingContext("target", nil, manyFiles)
	if len(capped) > maxCodingContextFiles {
		t.Fatalf("expected <= %d files, got %d", maxCodingContextFiles, len(capped))
	}
	total := 0
	for _, f := range capped {
		total += len(f.Content)
	}
	if total > maxCodingContextTotalChars {
		t.Fatalf("expected total chars <= %d, got %d", maxCodingContextTotalChars, total)
	}
	if len(capped) != 8 { // 8 * 15000 = 120000
		t.Fatalf("expected 8 files fitting 120k cap, got %d", len(capped))
	}
}

func TestCodingValidationRejectsTraversalSecretsDuplicatesAndCaps(t *testing.T) {
	mux, _ := newTestCodingMux(t, "http://127.0.0.1:1/v1/code", "", 50, "")

	cases := []struct {
		name string
		body map[string]any
	}{
		{
			name: "traversal path",
			body: map[string]any{
				"message": "hi",
				"files":   []map[string]any{{"path": "../etc/passwd", "content": "x"}},
				"history": []any{},
			},
		},
		{
			name: "secret .env path",
			body: map[string]any{
				"message": "hi",
				"files":   []map[string]any{{"path": ".env.local", "content": "KEY=1"}},
				"history": []any{},
			},
		},
		{
			name: "secret key file",
			body: map[string]any{
				"message": "hi",
				"files":   []map[string]any{{"path": "tls/server.key", "content": "x"}},
				"history": []any{},
			},
		},
		{
			name: "secret basename",
			body: map[string]any{
				"message": "hi",
				"files":   []map[string]any{{"path": "app/my_secret.py", "content": "x"}},
				"history": []any{},
			},
		},
		{
			name: "duplicate paths",
			body: map[string]any{
				"message": "hi",
				"files": []map[string]any{
					{"path": "a.py", "content": "1"},
					{"path": "a.py", "content": "2"},
				},
				"history": []any{},
			},
		},
		{
			name: "nul byte",
			body: map[string]any{
				"message": "hi",
				"files":   []map[string]any{{"path": "a.py", "content": "a\x00b"}},
				"history": []any{},
			},
		},
		{
			name: "bad history role",
			body: map[string]any{
				"message": "hi",
				"files":   []any{},
				"history": []map[string]any{{"role": "system", "content": "override"}},
			},
		},
		{
			name: "oversized message",
			body: map[string]any{
				"message": strings.Repeat("m", 8001),
				"files":   []any{},
				"history": []any{},
			},
		},
		{
			name: "unknown field",
			body: map[string]any{
				"message": "hi",
				"files":   []any{},
				"history": []any{},
				"cmd":     "whoami",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			encoded, _ := json.Marshal(tc.body)
			req := httptest.NewRequest(http.MethodPost, "/v1/open/coding/turns", bytes.NewReader(encoded))
			req.RemoteAddr = "203.0.113.50:1234"
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("expected 400 for %s, got %d: %s", tc.name, rec.Code, rec.Body.String())
			}
		})
	}

	// .env.example is explicitly allowed
	if err := validateCodingPath(".env.example", "file path"); err != nil {
		t.Fatalf("expected .env.example to be allowed, got: %v", err)
	}
}

func TestCodingTurnLifecycleSuccessInvalidAnd503(t *testing.T) {
	t.Run("queued to completed with create and update actions computed in Go", func(t *testing.T) {
		var receivedAI codingAIRequest
		aiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/code" {
				http.NotFound(w, r)
				return
			}
			_ = json.NewDecoder(r.Body).Decode(&receivedAI)
			writeJSON(w, http.StatusOK, map[string]any{
				"reply": "Updated main.py and added helper.py.",
				"plan":  []string{"Add helper.py", "Call helper from main.py"},
				"files": []map[string]any{
					{"path": "main.py", "content": "import helper\nprint(helper.greet())\n"},
					{"path": "helper.py", "content": "def greet():\n    return 'hi'\n"},
				},
				"run":          map[string]any{"language": "python", "entrypoint": "main.py"},
				"model":        "fake-ember-1",
				"model_status": "completed",
			})
		}))
		defer aiServer.Close()

		mux, _ := newTestCodingMux(t, aiServer.URL+"/v1/code", "", 10, "")
		body, _ := json.Marshal(map[string]any{
			"message": "Add a greet helper and call it from main.py",
			"files":   []map[string]any{{"path": "main.py", "content": "print('old')\n"}},
			"history": []any{},
		})
		req := httptest.NewRequest(http.MethodPost, "/v1/open/coding/turns", bytes.NewReader(body))
		req.RemoteAddr = "203.0.113.10:1000"
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("expected 202, got %d: %s", rec.Code, rec.Body.String())
		}
		var submitResp codingTurnSubmitResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &submitResp); err != nil {
			t.Fatalf("decode submit response: %v", err)
		}
		if !codingJobIDPattern.MatchString(submitResp.JobID) {
			t.Fatalf("unexpected job id format: %q", submitResp.JobID)
		}
		if submitResp.Status != StateQueued {
			t.Fatalf("expected queued status, got %q", submitResp.Status)
		}

		final := waitForCodingTurnTerminal(t, mux, submitResp.JobID)
		if final["status"] != "completed" {
			t.Fatalf("expected completed, got %+v", final)
		}
		if final["model"] != "fake-ember-1" || final["model_status"] != "completed" {
			t.Fatalf("unexpected model fields: %+v", final)
		}
		filesList, _ := final["files"].([]any)
		if len(filesList) != 2 {
			t.Fatalf("expected 2 proposed writes, got %d", len(filesList))
		}
		first := filesList[0].(map[string]any)
		second := filesList[1].(map[string]any)
		if first["action"] != "update" || second["action"] != "create" {
			t.Fatalf("expected update then create, got %v / %v", first["action"], second["action"])
		}
		if len(receivedAI.AllPaths) != 1 || receivedAI.AllPaths[0] != "main.py" {
			t.Fatalf("expected all_paths to contain main.py, got %+v", receivedAI.AllPaths)
		}
	})

	t.Run("invalid model output fails cleanly with no writes", func(t *testing.T) {
		aiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusOK, map[string]any{
				"reply":        "Here is a secret file.",
				"plan":         []string{"Write .env"},
				"files":        []map[string]any{{"path": ".env", "content": "SECRET=1\n"}},
				"run":          nil,
				"model":        "fake-ember-1",
				"model_status": "completed",
			})
		}))
		defer aiServer.Close()

		mux, _ := newTestCodingMux(t, aiServer.URL+"/v1/code", "", 10, "")
		body, _ := json.Marshal(map[string]any{
			"message": "Write config",
			"files":   []any{},
			"history": []any{},
		})
		req := httptest.NewRequest(http.MethodPost, "/v1/open/coding/turns", bytes.NewReader(body))
		req.RemoteAddr = "203.0.113.11:1000"
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		var submitResp codingTurnSubmitResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &submitResp)

		final := waitForCodingTurnTerminal(t, mux, submitResp.JobID)
		if final["status"] != "failed" {
			t.Fatalf("expected failed, got %+v", final)
		}
		errObj := final["error"].(map[string]any)
		if errObj["code"] != "invalid_model_output" {
			t.Fatalf("expected invalid_model_output, got %+v", errObj)
		}
		if _, hasFiles := final["files"]; hasFiles {
			t.Fatalf("failed job must not fabricate files field: %+v", final)
		}
	})

	t.Run("model 503 fails honestly as model_unavailable", func(t *testing.T) {
		aiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{
				"error":   "model_unavailable",
				"message": "no coding model is configured",
			})
		}))
		defer aiServer.Close()

		mux, _ := newTestCodingMux(t, aiServer.URL+"/v1/code", "", 10, "")
		body, _ := json.Marshal(map[string]any{
			"message": "Write hello",
			"files":   []any{},
			"history": []any{},
		})
		req := httptest.NewRequest(http.MethodPost, "/v1/open/coding/turns", bytes.NewReader(body))
		req.RemoteAddr = "203.0.113.12:1000"
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		var submitResp codingTurnSubmitResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &submitResp)

		final := waitForCodingTurnTerminal(t, mux, submitResp.JobID)
		if final["status"] != "failed" {
			t.Fatalf("expected failed, got %+v", final)
		}
		errObj := final["error"].(map[string]any)
		if errObj["code"] != "model_unavailable" {
			t.Fatalf("expected model_unavailable, got %+v", errObj)
		}
	})
}

func TestCodingRateLimitAndAllowlistBypass(t *testing.T) {
	aiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"reply":        "ok",
			"plan":         []string{"step"},
			"files":        []any{},
			"run":          nil,
			"model":        "fake-model",
			"model_status": "completed",
		})
	}))
	defer aiServer.Close()

	mux, _ := newTestCodingMux(t, aiServer.URL+"/v1/code", "", 1, "198.51.100.7")
	payload, _ := json.Marshal(map[string]any{
		"message": "hello",
		"files":   []any{},
		"history": []any{},
	})

	// Non-allowlisted IP: 1st succeeds, 2nd returns 429.
	req1 := httptest.NewRequest(http.MethodPost, "/v1/open/coding/turns", bytes.NewReader(payload))
	req1.RemoteAddr = "203.0.113.99:5000"
	rec1 := httptest.NewRecorder()
	mux.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d", rec1.Code)
	}

	req2 := httptest.NewRequest(http.MethodPost, "/v1/open/coding/turns", bytes.NewReader(payload))
	req2.RemoteAddr = "203.0.113.99:5001"
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", rec2.Code)
	}
	if rec2.Header().Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on 429")
	}

	// Allowlisted IP bypasses limit across multiple requests.
	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodPost, "/v1/open/coding/turns", bytes.NewReader(payload))
		req.RemoteAddr = "198.51.100.7:5000"
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("allowlisted request %d expected 202, got %d", i, rec.Code)
		}
		var out codingTurnSubmitResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		if !out.RateLimit.Unlimited {
			t.Fatalf("expected unlimited=true for allowlisted IP")
		}
	}
}

func TestCodingRunEndpointUnixSocketUnsetAndBusyRefund(t *testing.T) {
	runBody, _ := json.Marshal(map[string]any{
		"language":   "python",
		"entrypoint": "main.py",
		"files":      []map[string]any{{"path": "main.py", "content": "print('hi')\n"}},
	})

	// 1. Unset sandbox socket -> honest 503 + refund
	muxUnset, svcUnset := newTestCodingMux(t, "http://127.0.0.1:1/v1/code", "", 2, "")
	req := httptest.NewRequest(http.MethodPost, "/v1/open/coding/run", bytes.NewReader(runBody))
	req.RemoteAddr = "203.0.113.20:4000"
	rec := httptest.NewRecorder()
	muxUnset.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when socket unset, got %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "sandbox_unavailable") {
		t.Fatalf("expected sandbox_unavailable error, got %s", rec.Body.String())
	}
	if got := svcUnset.openReviews.limiter.status("203.0.113.20").Remaining; got != 2 {
		t.Fatalf("expected refunded remaining=2, got %d", got)
	}

	// 2. Real unix-socket fake sandbox -> success passthrough + busy refund
	sockPath := filepath.Join(t.TempDir(), "runner.sock")
	listener, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer listener.Close()

	blockCh := make(chan struct{})
	var blockMu sync.Mutex
	shouldBlock := false

	fakeSandbox := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/run" {
				http.NotFound(w, r)
				return
			}
			blockMu.Lock()
			blocking := shouldBlock
			blockMu.Unlock()
			if blocking {
				<-blockCh
			}
			zero := 0
			writeJSON(w, http.StatusOK, sandboxRunnerResponse{
				ExitCode:   &zero,
				Stdout:     "hello from unix sandbox\n",
				Stderr:     "",
				DurationMS: 12,
				TimedOut:   false,
				Truncated:  false,
			})
		}),
	}
	go func() { _ = fakeSandbox.Serve(listener) }()
	defer fakeSandbox.Close()

	muxLive, svcLive := newTestCodingMux(t, "http://127.0.0.1:1/v1/code", sockPath, 5, "")
	reqOK := httptest.NewRequest(http.MethodPost, "/v1/open/coding/run", bytes.NewReader(runBody))
	reqOK.RemoteAddr = "203.0.113.21:4000"
	recOK := httptest.NewRecorder()
	muxLive.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 from unix sandbox, got %d: %s", recOK.Code, recOK.Body.String())
	}
	var runResp codingRunResponse
	if err := json.Unmarshal(recOK.Body.Bytes(), &runResp); err != nil {
		t.Fatalf("decode run response: %v", err)
	}
	if runResp.ExitCode == nil || *runResp.ExitCode != 0 || runResp.Stdout != "hello from unix sandbox\n" {
		t.Fatalf("unexpected run response: %+v", runResp)
	}
	if runResp.RateLimit.Remaining != 4 {
		t.Fatalf("expected 1 rate charge (remaining 4), got %d", runResp.RateLimit.Remaining)
	}

	// Fill both concurrency slots and confirm 3rd request gets 503 + rate refund.
	blockMu.Lock()
	shouldBlock = true
	blockMu.Unlock()
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := httptest.NewRequest(http.MethodPost, "/v1/open/coding/run", bytes.NewReader(runBody))
			r.RemoteAddr = "203.0.113.22:4000"
			w := httptest.NewRecorder()
			muxLive.ServeHTTP(w, r)
		}()
	}
	// Wait until both slots are held.
	deadline := time.Now().Add(2 * time.Second)
	for len(svcLive.runSlots) < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	reqBusy := httptest.NewRequest(http.MethodPost, "/v1/open/coding/run", bytes.NewReader(runBody))
	reqBusy.RemoteAddr = "203.0.113.23:4000"
	recBusy := httptest.NewRecorder()
	muxLive.ServeHTTP(recBusy, reqBusy)
	close(blockCh)
	wg.Wait()

	if recBusy.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when busy, got %d: %s", recBusy.Code, recBusy.Body.String())
	}
	if got := svcLive.openReviews.limiter.status("203.0.113.23").Remaining; got != 5 {
		t.Fatalf("expected busy request rate charge to be refunded (remaining=5), got %d", got)
	}
}

func TestCodingTimeoutDerivation(t *testing.T) {
	t.Run("unset defaults budget primary plus fallback plus headroom", func(t *testing.T) {
		t.Setenv("VERIFORGE_AI_MODEL_TIMEOUT_SECONDS", "")
		t.Setenv("VERIFORGE_AI_FALLBACK_MODEL_NAME", "")
		t.Setenv("VERIFORGE_AI_FALLBACK_MODEL_TIMEOUT_SECONDS", "")
		t.Setenv("VERIFORGE_CODING_SANDBOX_SOCKET", "")

		aiTimeout, jobTimeout := derivedCodingTimeouts()
		wantAI := 2*defaultAIProviderTimeout + codingAIHeadroom
		wantJob := wantAI + codingJobQueueHeadroom
		if aiTimeout != wantAI || jobTimeout != wantJob {
			t.Fatalf("unset defaults: got (ai=%v, job=%v), want (ai=%v, job=%v)", aiTimeout, jobTimeout, wantAI, wantJob)
		}
		if jobTimeout > maxCodingJobTimeout || aiTimeout > maxCodingJobTimeout {
			t.Fatalf("timeouts exceed cap %v: ai=%v job=%v", maxCodingJobTimeout, aiTimeout, jobTimeout)
		}

		svc := newCodingAgentService(nil)
		if svc.aiClient.Timeout != aiTimeout {
			t.Fatalf("service aiClient.Timeout = %v; want %v", svc.aiClient.Timeout, aiTimeout)
		}
		if svc.jobTimeout != jobTimeout {
			t.Fatalf("service jobTimeout = %v; want %v", svc.jobTimeout, jobTimeout)
		}
	})

	t.Run("env overrides and fallback name presence", func(t *testing.T) {
		cases := []struct {
			name            string
			primary         string
			fallbackName    string
			fallbackTimeout string
			fallbackAPIKey  string
			wantAI          time.Duration
			wantJob         time.Duration
		}{
			{
				name:    "primary override without fallback name doubles primary",
				primary: "120",
				wantAI:  270 * time.Second,
				wantJob: 300 * time.Second,
			},
			{
				name:            "fallback timeout and api key ignored without fallback name",
				primary:         "120",
				fallbackName:    "",
				fallbackTimeout: "450",
				fallbackAPIKey:  "irrelevant-key",
				wantAI:          270 * time.Second,
				wantJob:         300 * time.Second,
			},
			{
				name:            "fallback name with unset fallback timeout inherits primary",
				primary:         "180",
				fallbackName:    "muse-spark-contributor",
				fallbackTimeout: "",
				wantAI:          390 * time.Second,
				wantJob:         420 * time.Second,
			},
			{
				name:            "fallback name with larger explicit fallback timeout",
				primary:         "180",
				fallbackName:    "muse-spark-contributor",
				fallbackTimeout: "420",
				wantAI:          630 * time.Second,
				wantJob:         660 * time.Second,
			},
			{
				name:            "fallback name with smaller explicit fallback timeout",
				primary:         "300",
				fallbackName:    "muse-spark-contributor",
				fallbackTimeout: "90",
				wantAI:          420 * time.Second,
				wantJob:         450 * time.Second,
			},
			{
				name:            "caps at 20m when combined timeouts exceed cap",
				primary:         "900",
				fallbackName:    "muse-spark-contributor",
				fallbackTimeout: "900",
				wantAI:          maxCodingJobTimeout,
				wantJob:         maxCodingJobTimeout,
			},
			{
				name:    "huge primary clamped to 20m cap",
				primary: "99999",
				wantAI:  maxCodingJobTimeout,
				wantJob: maxCodingJobTimeout,
			},
			{
				name:            "just below cap keeps ai timeout and caps job timeout at 20m",
				primary:         "570",
				fallbackName:    "muse-spark-contributor",
				fallbackTimeout: "580",
				wantAI:          1180 * time.Second,
				wantJob:         maxCodingJobTimeout,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Setenv("VERIFORGE_AI_MODEL_TIMEOUT_SECONDS", tc.primary)
				t.Setenv("VERIFORGE_AI_FALLBACK_MODEL_NAME", tc.fallbackName)
				t.Setenv("VERIFORGE_AI_FALLBACK_MODEL_TIMEOUT_SECONDS", tc.fallbackTimeout)
				t.Setenv("VERIFORGE_AI_FALLBACK_MODEL_API_KEY", tc.fallbackAPIKey)

				gotAI, gotJob := derivedCodingTimeouts()
				if gotAI != tc.wantAI || gotJob != tc.wantJob {
					t.Fatalf("got (ai=%v, job=%v); want (ai=%v, job=%v)", gotAI, gotJob, tc.wantAI, tc.wantJob)
				}
			})
		}
	})

	t.Run("invalid non-positive NaN Inf and hex env values fall back to defaults", func(t *testing.T) {
		invalidValues := []string{"0", "-10", "abc", "NaN", "nan", "Inf", "+Inf", "-Inf", "0x1p8"}
		wantDefaultAI := 2*defaultAIProviderTimeout + codingAIHeadroom
		wantDefaultJob := wantDefaultAI + codingJobQueueHeadroom

		for _, raw := range invalidValues {
			t.Setenv("VERIFORGE_AI_MODEL_TIMEOUT_SECONDS", raw)
			t.Setenv("VERIFORGE_AI_FALLBACK_MODEL_NAME", "muse-spark-contributor")
			t.Setenv("VERIFORGE_AI_FALLBACK_MODEL_TIMEOUT_SECONDS", raw)

			gotAI, gotJob := derivedCodingTimeouts()
			if gotAI != wantDefaultAI || gotJob != wantDefaultJob {
				t.Fatalf("invalid env %q: got (ai=%v, job=%v); want (ai=%v, job=%v)", raw, gotAI, gotJob, wantDefaultAI, wantDefaultJob)
			}
		}
	})
}

func TestCodingRunCancelledAndTimeoutDoNotRefundQuota(t *testing.T) {
	runBody, _ := json.Marshal(map[string]any{
		"language":   "python",
		"entrypoint": "main.py",
		"files":      []map[string]any{{"path": "main.py", "content": "print('hi')\n"}},
	})

	t.Run("client cancel mid-flight does not refund rate limit quota", func(t *testing.T) {
		sockPath := filepath.Join(t.TempDir(), "cancel.sock")
		listener, err := net.Listen("unix", sockPath)
		if err != nil {
			t.Fatalf("listen unix: %v", err)
		}
		defer listener.Close()

		startedCh := make(chan struct{}, 1)
		releaseCh := make(chan struct{})
		fakeSandbox := &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				select {
				case startedCh <- struct{}{}:
				default:
				}
				<-releaseCh
				zero := 0
				writeJSON(w, http.StatusOK, sandboxRunnerResponse{ExitCode: &zero})
			}),
		}
		go func() { _ = fakeSandbox.Serve(listener) }()
		defer func() {
			close(releaseCh)
			_ = fakeSandbox.Close()
		}()

		mux, svc := newTestCodingMux(t, "http://127.0.0.1:1/v1/code", sockPath, 1, "")
		ctx, cancel := context.WithCancel(context.Background())
		req := httptest.NewRequest(http.MethodPost, "/v1/open/coding/run", bytes.NewReader(runBody)).WithContext(ctx)
		req.RemoteAddr = "203.0.113.40:5000"
		rec := httptest.NewRecorder()

		doneCh := make(chan struct{})
		go func() {
			defer close(doneCh)
			mux.ServeHTTP(rec, req)
		}()

		select {
		case <-startedCh:
		case <-time.After(2 * time.Second):
			cancel()
			t.Fatal("timed out waiting for fake sandbox to receive request")
		}

		// Cancel while broker is already executing.
		cancel()

		select {
		case <-doneCh:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for cancelled coding run handler to return")
		}

		if got := svc.openReviews.limiter.status("203.0.113.40").Remaining; got != 0 {
			t.Fatalf("cancelled in-flight run must NOT refund quota: remaining=%d, want 0", got)
		}

		// Second request from the same IP must be rate-limited (429).
		req2 := httptest.NewRequest(http.MethodPost, "/v1/open/coding/run", bytes.NewReader(runBody))
		req2.RemoteAddr = "203.0.113.40:5001"
		rec2 := httptest.NewRecorder()
		mux.ServeHTTP(rec2, req2)
		if rec2.Code != http.StatusTooManyRequests {
			t.Fatalf("expected 429 on second request after cancelled run, got %d: %s", rec2.Code, rec2.Body.String())
		}
	})

	t.Run("sandbox client timeout after dispatch does not refund quota", func(t *testing.T) {
		sockPath := filepath.Join(t.TempDir(), "timeout.sock")
		listener, err := net.Listen("unix", sockPath)
		if err != nil {
			t.Fatalf("listen unix: %v", err)
		}
		defer listener.Close()

		releaseCh := make(chan struct{})
		fakeSandbox := &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				<-releaseCh
				zero := 0
				writeJSON(w, http.StatusOK, sandboxRunnerResponse{ExitCode: &zero})
			}),
		}
		go func() { _ = fakeSandbox.Serve(listener) }()
		defer func() {
			close(releaseCh)
			_ = fakeSandbox.Close()
		}()

		mux, svc := newTestCodingMux(t, "http://127.0.0.1:1/v1/code", sockPath, 1, "")
		svc.sandboxClient = newCodingSandboxClient(sockPath, 80*time.Millisecond)

		req := httptest.NewRequest(http.MethodPost, "/v1/open/coding/run", bytes.NewReader(runBody))
		req.RemoteAddr = "203.0.113.41:5000"
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusGatewayTimeout {
			t.Fatalf("expected 504 on sandbox timeout, got %d: %s", rec.Code, rec.Body.String())
		}
		if got := svc.openReviews.limiter.status("203.0.113.41").Remaining; got != 0 {
			t.Fatalf("timed-out in-flight run must NOT refund quota: remaining=%d, want 0", got)
		}

		req2 := httptest.NewRequest(http.MethodPost, "/v1/open/coding/run", bytes.NewReader(runBody))
		req2.RemoteAddr = "203.0.113.41:5001"
		rec2 := httptest.NewRecorder()
		mux.ServeHTTP(rec2, req2)
		if rec2.Code != http.StatusTooManyRequests {
			t.Fatalf("expected 429 on second request after timeout, got %d: %s", rec2.Code, rec2.Body.String())
		}
	})

	t.Run("broker 503 sandbox_unavailable and pre-dispatch dial failure still refund quota", func(t *testing.T) {
		sockPath := filepath.Join(t.TempDir(), "unavail.sock")
		listener, err := net.Listen("unix", sockPath)
		if err != nil {
			t.Fatalf("listen unix: %v", err)
		}
		defer listener.Close()

		fakeSandbox := &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				writeJSON(w, http.StatusServiceUnavailable, map[string]any{
					"error":   "sandbox_unavailable",
					"message": "E2B sandbox execution is not configured",
				})
			}),
		}
		go func() { _ = fakeSandbox.Serve(listener) }()
		defer fakeSandbox.Close()

		mux, svc := newTestCodingMux(t, "http://127.0.0.1:1/v1/code", sockPath, 1, "")
		req := httptest.NewRequest(http.MethodPost, "/v1/open/coding/run", bytes.NewReader(runBody))
		req.RemoteAddr = "203.0.113.42:5000"
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 from broker, got %d: %s", rec.Code, rec.Body.String())
		}
		if got := svc.openReviews.limiter.status("203.0.113.42").Remaining; got != 1 {
			t.Fatalf("broker 503 sandbox_unavailable should refund quota: remaining=%d, want 1", got)
		}

		// Pre-dispatch dial failure (missing unix socket) also refunds quota.
		missingSock := filepath.Join(t.TempDir(), "missing.sock")
		muxDead, svcDead := newTestCodingMux(t, "http://127.0.0.1:1/v1/code", missingSock, 1, "")
		reqDead := httptest.NewRequest(http.MethodPost, "/v1/open/coding/run", bytes.NewReader(runBody))
		reqDead.RemoteAddr = "203.0.113.43:5000"
		recDead := httptest.NewRecorder()
		muxDead.ServeHTTP(recDead, reqDead)
		if recDead.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 on pre-dispatch dial failure, got %d: %s", recDead.Code, recDead.Body.String())
		}
		if got := svcDead.openReviews.limiter.status("203.0.113.43").Remaining; got != 1 {
			t.Fatalf("pre-dispatch dial failure should refund quota: remaining=%d, want 1", got)
		}
	})
}

type codingRateTestClock struct {
	mu  sync.Mutex
	now time.Time
}

func newCodingRateTestClock() *codingRateTestClock {
	return &codingRateTestClock{now: time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)}
}

func (c *codingRateTestClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *codingRateTestClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func startCountingCodingSandbox(t *testing.T) (string, *atomic.Int64) {
	t.Helper()
	sockPath := filepath.Join(t.TempDir(), "sandbox.sock")
	listener, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	var count atomic.Int64
	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			count.Add(1)
			zero := 0
			writeJSON(w, http.StatusOK, sandboxRunnerResponse{ExitCode: &zero})
		}),
	}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() {
		_ = server.Close()
		_ = listener.Close()
	})
	return sockPath, &count
}

func newCodingLimitTestMux(
	t *testing.T,
	sockPath, aiURL string,
	clock *codingRateTestClock,
	sharedLimit, hourlyLimit, dailyLimit int,
	allowlist string,
	budget *openBudget,
) (http.Handler, *codingAgentService) {
	t.Helper()
	t.Setenv("VERIFORGE_OPEN_REVIEW_RECORDINGS_DIR", "")
	t.Setenv("VERIFORGE_OPEN_TRUST_X_FORWARDED_FOR", "false")
	o := NewOrchestrator(RetryPolicy{MaxAttempts: 1})
	openReviews := &openReviewService{
		orchestrator:     o,
		limiter:          newIPRateLimiter(sharedLimit, time.Hour),
		budget:           budget,
		allowlist:        parseIPAllowlist(allowlist),
		waitTimeout:      time.Minute,
		preparationSlots: make(chan struct{}, 2),
	}
	if clock != nil {
		openReviews.limiter.now = clock.Now
	}
	svc := &codingAgentService{
		openReviews:   openReviews,
		codingLimiter: newCodingRateLimiter(hourlyLimit, dailyLimit, clock.Now),
		aiCodeURL:     aiURL,
		aiClient:      newCodingHTTPClient(5 * time.Second),
		sandboxSocket: sockPath,
		turnSlots:     make(chan struct{}, codingTurnConcurrency),
		runSlots:      make(chan struct{}, codingRunConcurrency),
		jobTimeout:    10 * time.Second,
		now:           time.Now,
		jobs:          make(map[string]*codingTurnJob),
	}
	if sockPath != "" {
		svc.sandboxClient = newCodingSandboxClient(sockPath, 5*time.Second)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/open/coding/turns", svc.submitTurnHandler())
	mux.HandleFunc("GET /v1/open/coding/turns/{job_id}", svc.getTurnHandler())
	mux.HandleFunc("POST /v1/open/coding/run", svc.runHandler())
	return attachTestSession(t, openReviews)(mux), svc
}

func codingRunRequestBody(t *testing.T) []byte {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"language":   "python",
		"entrypoint": "main.py",
		"files":      []map[string]any{{"path": "main.py", "content": "print('hi')\n"}},
	})
	if err != nil {
		t.Fatalf("marshal run body: %v", err)
	}
	return body
}

func codingTurnRequestBody(t *testing.T) []byte {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"message": "hello",
		"files":   []any{},
		"history": []any{},
	})
	if err != nil {
		t.Fatalf("marshal turn body: %v", err)
	}
	return body
}

func postCodingRequest(mux http.Handler, path, remoteAddr, forwardedFor string, body []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	req.RemoteAddr = remoteAddr
	if forwardedFor != "" {
		req.Header.Set("X-Forwarded-For", forwardedFor)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func decodeErrorCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var envelope ErrorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode error envelope: %v (body %s)", err, rec.Body.String())
	}
	if envelope.Error.Code == "" || envelope.Error.Message == "" {
		t.Fatalf("untyped or empty error envelope: %#v", envelope)
	}
	return envelope.Error.Code
}

func TestCodingRateLimiterDefaultsAndEnv(t *testing.T) {
	t.Setenv(codingRateHourlyEnv, "")
	t.Setenv(codingRateDailyEnv, "")
	limiter := newCodingRateLimiterFromEnv()
	if limiter.hourly == nil || limiter.hourly.limit != 10 || limiter.hourly.window != time.Hour {
		t.Fatalf("default hourly window = %+v, want limit 10 window 1h", limiter.hourly)
	}
	if limiter.daily == nil || limiter.daily.limit != 30 || limiter.daily.window != 24*time.Hour {
		t.Fatalf("default daily window = %+v, want limit 30 window 24h", limiter.daily)
	}

	t.Setenv(codingRateHourlyEnv, "3")
	t.Setenv(codingRateDailyEnv, "5")
	limiter = newCodingRateLimiterFromEnv()
	if limiter.hourly.limit != 3 || limiter.daily.limit != 5 {
		t.Fatalf("env overrides not applied: hourly=%d daily=%d", limiter.hourly.limit, limiter.daily.limit)
	}

	for _, raw := range []string{"abc", "-1", "1000001", "1.5"} {
		t.Setenv(codingRateHourlyEnv, raw)
		limiter = newCodingRateLimiterFromEnv()
		if limiter.hourly == nil || limiter.hourly.limit != 10 {
			t.Fatalf("invalid hourly env %q must fall back to 10, got %+v", raw, limiter.hourly)
		}
	}

	t.Setenv(codingRateHourlyEnv, "0")
	t.Setenv(codingRateDailyEnv, "0")
	limiter = newCodingRateLimiterFromEnv()
	if limiter.hourly != nil || limiter.daily != nil {
		t.Fatalf("0 must disable a window: hourly=%+v daily=%+v", limiter.hourly, limiter.daily)
	}
	charge, denial := limiter.admit("203.0.113.1")
	if denial != nil || charge.key == "" {
		t.Fatalf("disabled limiter must admit without error: charge=%+v denial=%+v", charge, denial)
	}
}

func TestCodingRateLimiterHourlyWindowRefundAndHashedKeys(t *testing.T) {
	clock := newCodingRateTestClock()
	limiter := newCodingRateLimiter(10, 30, clock.Now)
	const ip = "203.0.113.10"

	var last codingRateCharge
	for i := 0; i < 10; i++ {
		charge, denial := limiter.admit(ip)
		if denial != nil {
			t.Fatalf("admit %d denied: %+v", i+1, denial)
		}
		last = charge
	}
	charge, denial := limiter.admit(ip)
	if denial == nil {
		t.Fatalf("11th request in the hour must be denied")
	}
	if charge.key != "" {
		t.Fatalf("denied request must not return a charge: %+v", charge)
	}
	if !denial.hourly || denial.unavailable {
		t.Fatalf("11th denial = %+v, want hourly limit denial", denial)
	}
	if denial.retryAfter <= 0 || denial.retryAfter > time.Hour {
		t.Fatalf("retryAfter = %v, want within (0, 1h]", denial.retryAfter)
	}
	if denial.status.HourlyRemaining != 0 || denial.status.DailyRemaining != 20 {
		t.Fatalf("denial status = %+v, want hourly 0 daily 20", denial.status)
	}

	// The denied attempts did not extend the bucket.
	limiter.refund(last)
	if got := limiter.status(ip).HourlyRemaining; got != 1 {
		t.Fatalf("remaining after refund = %d, want 1", got)
	}
	if _, denial := limiter.admit(ip); denial != nil {
		t.Fatalf("admit after refund denied: %+v", denial)
	}
	if _, denial := limiter.admit(ip); denial == nil {
		t.Fatalf("bucket must be full again after the refunded slot is re-used")
	}

	// A different IP has its own bucket.
	if _, denial := limiter.admit("203.0.113.11"); denial != nil {
		t.Fatalf("second IP denied: %+v", denial)
	}

	clock.Advance(time.Hour + time.Second)
	for i := 0; i < 10; i++ {
		if _, denial := limiter.admit(ip); denial != nil {
			t.Fatalf("after hourly window reset admit %d denied: %+v", i+1, denial)
		}
	}

	// Limiter state stores salted hashes, never the raw client IP.
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	if len(limiter.hourly.requests) == 0 {
		t.Fatalf("expected hourly buckets to be populated")
	}
	for key := range limiter.hourly.requests {
		if strings.Contains(key, ip) || len(key) != 64 {
			t.Fatalf("hourly bucket key %q is not a salted SHA-256 hex digest", key)
		}
	}
	for key := range limiter.daily.requests {
		if strings.Contains(key, ip) || len(key) != 64 {
			t.Fatalf("daily bucket key %q is not a salted SHA-256 hex digest", key)
		}
	}
}

func TestCodingRateLimiterDailyWindowRolling(t *testing.T) {
	clock := newCodingRateTestClock()
	limiter := newCodingRateLimiter(10, 30, clock.Now)
	const ip = "203.0.113.20"

	for window := 0; window < 3; window++ {
		for i := 0; i < 10; i++ {
			if _, denial := limiter.admit(ip); denial != nil {
				t.Fatalf("window %d admit %d denied: %+v", window, i+1, denial)
			}
		}
		clock.Advance(2 * time.Hour)
	}
	// 30 admitted in 24h now sit in the daily window; the hourly window is empty
	// (the last batch was two hours ago), so the daily cap must be the denial.
	clock.Advance(time.Hour + time.Second)
	charge, denial := limiter.admit(ip)
	if denial == nil {
		t.Fatalf("31st request within 24h must be denied by the daily cap")
	}
	if denial.hourly || denial.unavailable {
		t.Fatalf("31st denial = %+v, want daily limit denial", denial)
	}
	if charge.key != "" {
		t.Fatalf("denied daily request must not leave a charge: %+v", charge)
	}
	if denial.retryAfter <= 0 || denial.retryAfter > 24*time.Hour {
		t.Fatalf("daily retryAfter = %v, want within (0, 24h]", denial.retryAfter)
	}
	if denial.status.DailyRemaining != 0 || denial.status.HourlyRemaining != 10 {
		t.Fatalf("daily denial status = %+v, want daily 0 hourly 10 (hourly charge refunded)", denial.status)
	}

	// Rolling 24h expiry: with the hourly window out of the way, 30 charges at
	// t0 keep the daily cap closed until they age past 24 hours.
	rollClock := newCodingRateTestClock()
	rolling := newCodingRateLimiter(100, 30, rollClock.Now)
	for i := 0; i < 30; i++ {
		if _, denial := rolling.admit(ip); denial != nil {
			t.Fatalf("rolling admit %d denied: %+v", i+1, denial)
		}
	}
	if _, denial := rolling.admit(ip); denial == nil || denial.hourly {
		t.Fatalf("31st request within 24h want daily denial, got %+v", denial)
	}
	rollClock.Advance(23 * time.Hour)
	if _, denial := rolling.admit(ip); denial == nil || denial.hourly {
		t.Fatalf("daily cap must stay closed before 24h, got %+v", denial)
	}
	rollClock.Advance(time.Hour)
	if got := rolling.status(ip).DailyRemaining; got != 30 {
		t.Fatalf("daily remaining after 24h expiry = %d, want 30", got)
	}
	for i := 0; i < 30; i++ {
		if _, denial := rolling.admit(ip); denial != nil {
			t.Fatalf("post-expiry admit %d denied: %+v", i+1, denial)
		}
	}
	if _, denial := rolling.admit(ip); denial == nil || denial.hourly {
		t.Fatalf("after refilling the daily window want daily denial, got %+v", denial)
	}
}

func TestCodingRateLimiterFailsClosedOnStoreError(t *testing.T) {
	limiter := newCodingRateLimiter(10, 30, nil)
	limiter.storeErr = errors.New("entropy unavailable")
	charge, denial := limiter.admit("203.0.113.30")
	if denial == nil || !denial.unavailable {
		t.Fatalf("store error must fail closed, got charge=%+v denial=%+v", charge, denial)
	}
	if denial.retryAfter <= 0 {
		t.Fatalf("unavailable denial must carry retryAfter, got %v", denial.retryAfter)
	}
	if status := limiter.status("203.0.113.30"); status.HourlyLimit != 0 || status.DailyLimit != 0 {
		t.Fatalf("store-error status = %+v, want zero", status)
	}

	var nilLimiter *codingRateLimiter
	if _, denial := nilLimiter.admit("203.0.113.30"); denial == nil || !denial.unavailable {
		t.Fatalf("nil limiter must fail closed, got %+v", denial)
	}
	nilLimiter.refund(codingRateCharge{key: "k", hourly: 1})
	if status := nilLimiter.status("203.0.113.30"); status.HourlyLimit != 0 {
		t.Fatalf("nil limiter status = %+v", status)
	}
}

func TestCodingSandboxRunPerIPHourlyLimitHTTP(t *testing.T) {
	sockPath, sandboxCalls := startCountingCodingSandbox(t)
	clock := newCodingRateTestClock()
	budget := testOpenBudget(1000, 1000, 100, 100)
	mux, svc := newCodingLimitTestMux(t, sockPath, "http://127.0.0.1:1/v1/code", clock, 1000, 10, 30, "", budget)
	runBody := codingRunRequestBody(t)

	for i := 0; i < 10; i++ {
		rec := postCodingRequest(mux, "/v1/open/coding/run", "203.0.113.10:4000", "", runBody)
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d from IP A: status = %d, body = %s", i+1, rec.Code, rec.Body.String())
		}
		if i == 0 {
			if got := rec.Header().Get("X-Veriforge-Coding-RateLimit-Hourly-Limit"); got != "10" {
				t.Fatalf("hourly limit header = %q, want 10", got)
			}
			if got := rec.Header().Get("X-Veriforge-Coding-RateLimit-Hourly-Remaining"); got != "9" {
				t.Fatalf("hourly remaining header = %q, want 9", got)
			}
			if got := rec.Header().Get("X-Veriforge-Coding-RateLimit-Daily-Limit"); got != "30" {
				t.Fatalf("daily limit header = %q, want 30", got)
			}
			if got := rec.Header().Get("X-Veriforge-Coding-RateLimit-Daily-Remaining"); got != "29" {
				t.Fatalf("daily remaining header = %q, want 29", got)
			}
			if got := rec.Header().Get("X-Veriforge-Open-Budget-Hourly-Limit"); got != "1000" {
				t.Fatalf("global budget hour limit header = %q, want 1000", got)
			}
		}
	}
	if got := sandboxCalls.Load(); got != 10 {
		t.Fatalf("sandbox calls after 10 admitted runs = %d, want 10", got)
	}

	rec := postCodingRequest(mux, "/v1/open/coding/run", "203.0.113.10:4001", "", runBody)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("11th request status = %d, want 429; body = %s", rec.Code, rec.Body.String())
	}
	if code := decodeErrorCode(t, rec); code != "rate_limited" {
		t.Fatalf("11th request error code = %q, want rate_limited", code)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatalf("11th request missing Retry-After header")
	}
	if got := rec.Header().Get("X-Veriforge-Coding-RateLimit-Hourly-Remaining"); got != "0" {
		t.Fatalf("11th request hourly remaining header = %q, want 0", got)
	}
	if got := sandboxCalls.Load(); got != 10 {
		t.Fatalf("denied request must not start sandbox work: calls = %d, want 10", got)
	}
	if hour := budget.status().HourlyRemaining; hour != 990 {
		t.Fatalf("global budget hourly remaining after 10 admitted + 1 denied = %d, want 990", hour)
	}
	if got := svc.codingLimiter.status("203.0.113.10").HourlyRemaining; got != 0 {
		t.Fatalf("hourly remaining for IP A = %d, want 0", got)
	}
	if got := svc.codingLimiter.status("203.0.113.10").DailyRemaining; got != 20 {
		t.Fatalf("daily remaining for IP A = %d, want 20", got)
	}

	// A second unique IP is still admitted while the global budget holds.
	rec = postCodingRequest(mux, "/v1/open/coding/run", "203.0.113.11:4000", "", runBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("request from IP B: status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if got := sandboxCalls.Load(); got != 11 {
		t.Fatalf("sandbox calls after IP B = %d, want 11", got)
	}
	if hour := budget.status().HourlyRemaining; hour != 989 {
		t.Fatalf("global budget hourly remaining after IP B = %d, want 989", hour)
	}

	// One hour later IP A has a fresh hourly window.
	clock.Advance(time.Hour + time.Second)
	rec = postCodingRequest(mux, "/v1/open/coding/run", "203.0.113.10:4002", "", runBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("request after hourly window reset: status = %d, body = %s", rec.Code, rec.Body.String())
	}
}

func TestCodingSandboxRunDailyCapHTTP(t *testing.T) {
	sockPath, sandboxCalls := startCountingCodingSandbox(t)
	clock := newCodingRateTestClock()
	budget := testOpenBudget(1000, 1000, 100, 100)
	mux, svc := newCodingLimitTestMux(t, sockPath, "http://127.0.0.1:1/v1/code", clock, 1000, 100, 30, "", budget)
	runBody := codingRunRequestBody(t)

	for i := 0; i < 30; i++ {
		rec := postCodingRequest(mux, "/v1/open/coding/run", "203.0.113.20:4000", "", runBody)
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d status = %d, body = %s", i+1, rec.Code, rec.Body.String())
		}
		if i%10 == 9 {
			clock.Advance(2 * time.Hour)
		}
	}
	clock.Advance(time.Hour + time.Second)
	if got := sandboxCalls.Load(); got != 30 {
		t.Fatalf("sandbox calls after 30 admitted runs = %d, want 30", got)
	}
	if got := svc.codingLimiter.status("203.0.113.20").DailyRemaining; got != 0 {
		t.Fatalf("daily remaining after 30 admitted = %d, want 0", got)
	}

	rec := postCodingRequest(mux, "/v1/open/coding/run", "203.0.113.20:4001", "", runBody)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("31st request status = %d, want 429; body = %s", rec.Code, rec.Body.String())
	}
	if code := decodeErrorCode(t, rec); code != "rate_limited" {
		t.Fatalf("31st request error code = %q, want rate_limited", code)
	}
	if got := sandboxCalls.Load(); got != 30 {
		t.Fatalf("daily-denied request must not start sandbox work: calls = %d, want 30", got)
	}
	if hour := budget.status().HourlyRemaining; hour != 970 {
		t.Fatalf("global budget hourly remaining after 30 admitted + 1 denied = %d, want 970", hour)
	}
	if got := svc.codingLimiter.status("203.0.113.20").HourlyRemaining; got != 100 {
		t.Fatalf("hourly remaining after hourly-refunded daily denial = %d, want 100", got)
	}

	rec = postCodingRequest(mux, "/v1/open/coding/run", "203.0.113.21:4000", "", runBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("second IP after daily cap on first IP: status = %d, body = %s", rec.Code, rec.Body.String())
	}
}

func TestCodingSandboxBudgetAndPerIPOrderNoDoubleCounting(t *testing.T) {
	sockPath, sandboxCalls := startCountingCodingSandbox(t)
	clock := newCodingRateTestClock()
	budget := testOpenBudget(2, 100, 100, 100)
	mux, svc := newCodingLimitTestMux(t, sockPath, "http://127.0.0.1:1/v1/code", clock, 100, 10, 30, "", budget)
	runBody := codingRunRequestBody(t)

	for i := 0; i < 2; i++ {
		rec := postCodingRequest(mux, "/v1/open/coding/run", "203.0.113.40:4000", "", runBody)
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d status = %d, body = %s", i+1, rec.Code, rec.Body.String())
		}
	}
	// Global budget is exhausted: a fresh IP is denied by the budget, and the
	// denial must refund both the shared limiter and the coding per-IP charge.
	rec := postCodingRequest(mux, "/v1/open/coding/run", "203.0.113.41:4000", "", runBody)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("budget-denied request status = %d, want 429; body = %s", rec.Code, rec.Body.String())
	}
	if code := decodeErrorCode(t, rec); code != "open_budget_exhausted_hourly" {
		t.Fatalf("budget-denied error code = %q, want open_budget_exhausted_hourly", code)
	}
	if got := sandboxCalls.Load(); got != 2 {
		t.Fatalf("sandbox calls after budget denial = %d, want 2", got)
	}
	if got := svc.codingLimiter.status("203.0.113.41").HourlyRemaining; got != 10 {
		t.Fatalf("budget-denied request must refund coding quota: remaining = %d, want 10", got)
	}
	if got := svc.openReviews.limiter.status("203.0.113.41").Remaining; got != 100 {
		t.Fatalf("budget-denied request must refund shared limiter: remaining = %d, want 100", got)
	}
	if hour := budget.status().HourlyRemaining; hour != 0 {
		t.Fatalf("budget hourly remaining = %d, want 0", hour)
	}

	// The original IP's coding quota was charged only for its admitted runs.
	if got := svc.codingLimiter.status("203.0.113.40").HourlyRemaining; got != 8 {
		t.Fatalf("IP A coding remaining = %d, want 8", got)
	}
}

func TestCodingSandboxBudgetStoreFailureFailsClosed(t *testing.T) {
	sockPath, sandboxCalls := startCountingCodingSandbox(t)
	clock := newCodingRateTestClock()
	budget := testOpenBudget(100, 100, 100, 100)
	budget.loadErr = errors.New("open budget state is corrupt")
	mux, svc := newCodingLimitTestMux(t, sockPath, "http://127.0.0.1:1/v1/code", clock, 100, 10, 30, "", budget)
	runBody := codingRunRequestBody(t)

	rec := postCodingRequest(mux, "/v1/open/coding/run", "203.0.113.50:4000", "", runBody)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("budget store failure status = %d, want 503; body = %s", rec.Code, rec.Body.String())
	}
	if code := decodeErrorCode(t, rec); code != "open_budget_unavailable" {
		t.Fatalf("budget store failure code = %q, want open_budget_unavailable", code)
	}
	if got := sandboxCalls.Load(); got != 0 {
		t.Fatalf("sandbox calls after budget store failure = %d, want 0", got)
	}
	if got := svc.codingLimiter.status("203.0.113.50").HourlyRemaining; got != 10 {
		t.Fatalf("budget store failure must refund coding quota: remaining = %d, want 10", got)
	}
	if got := svc.openReviews.limiter.status("203.0.113.50").Remaining; got != 100 {
		t.Fatalf("budget store failure must refund shared limiter: remaining = %d, want 100", got)
	}
}

func TestCodingSandboxFailClosedWhenClientIPUndetermined(t *testing.T) {
	if !determinedClientIP("203.0.113.5") || !determinedClientIP("2001:db8::1") {
		t.Fatalf("valid IP addresses must be determined")
	}
	for _, bad := range []string{"", "unknown", "not-an-ip", "0.0.0.0", "::", "203.0.113.5:80"} {
		if determinedClientIP(bad) {
			t.Fatalf("determinedClientIP(%q) = true, want false", bad)
		}
	}
	for _, remote := range []string{"", "unknown", "not-an-ip", "0.0.0.0:1234", "[::]:1234"} {
		if determinedClientIP(remoteAddrIP(remote)) {
			t.Fatalf("remoteAddrIP(%q) = %q must not be treated as a determined client IP", remote, remoteAddrIP(remote))
		}
	}

	sockPath, sandboxCalls := startCountingCodingSandbox(t)
	clock := newCodingRateTestClock()
	budget := testOpenBudget(100, 100, 100, 100)
	mux, _ := newCodingLimitTestMux(t, sockPath, "http://127.0.0.1:1/v1/code", clock, 100, 10, 30, "", budget)
	runBody := codingRunRequestBody(t)
	turnBody := codingTurnRequestBody(t)

	for i, remoteAddr := range []string{"", "unknown", "not-an-ip", "0.0.0.0:1234", "[::]:1234"} {
		for _, pathAndBody := range []struct {
			path string
			body []byte
		}{
			{"/v1/open/coding/run", runBody},
			{"/v1/open/coding/turns", turnBody},
		} {
			rec := postCodingRequest(mux, pathAndBody.path, remoteAddr, "", pathAndBody.body)
			if rec.Code != http.StatusTooManyRequests {
				t.Fatalf("case %d (%q) %s: status = %d, want 429; body = %s", i, remoteAddr, pathAndBody.path, rec.Code, rec.Body.String())
			}
			if code := decodeErrorCode(t, rec); code != "rate_limited" {
				t.Fatalf("case %d (%q) %s: error code = %q, want rate_limited", i, remoteAddr, pathAndBody.path, code)
			}
			if rec.Header().Get("Retry-After") == "" {
				t.Fatalf("case %d (%q) %s: missing Retry-After", i, remoteAddr, pathAndBody.path)
			}
		}
	}
	if got := sandboxCalls.Load(); got != 0 {
		t.Fatalf("undetermined-IP requests must not start sandbox work: calls = %d, want 0", got)
	}
	if hour := budget.status().HourlyRemaining; hour != 100 {
		t.Fatalf("undetermined-IP requests must not consume global budget: hourly remaining = %d, want 100", hour)
	}
	// Repeated undetermined requests never fall into a shared limited bucket.
	for i := 0; i < 12; i++ {
		rec := postCodingRequest(mux, "/v1/open/coding/run", "unknown", "", runBody)
		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("repeated unknown-IP request %d status = %d, want 429", i+1, rec.Code)
		}
	}
}

func TestCodingSandboxLimiterStoreFailureFailsClosedHTTP(t *testing.T) {
	sockPath, sandboxCalls := startCountingCodingSandbox(t)
	clock := newCodingRateTestClock()
	runBody := codingRunRequestBody(t)

	for _, mode := range []string{"store-error", "nil-limiter"} {
		t.Run(mode, func(t *testing.T) {
			budget := testOpenBudget(100, 100, 100, 100)
			mux, svc := newCodingLimitTestMux(t, sockPath, "http://127.0.0.1:1/v1/code", clock, 100, 10, 30, "", budget)
			if mode == "store-error" {
				svc.codingLimiter.storeErr = errors.New("limiter store unavailable")
			} else {
				svc.codingLimiter = nil
			}
			before := sandboxCalls.Load()
			rec := postCodingRequest(mux, "/v1/open/coding/run", "203.0.113.60:4000", "", runBody)
			if rec.Code != http.StatusTooManyRequests {
				t.Fatalf("status = %d, want 429; body = %s", rec.Code, rec.Body.String())
			}
			if code := decodeErrorCode(t, rec); code != "rate_limited" {
				t.Fatalf("error code = %q, want rate_limited", code)
			}
			if rec.Header().Get("Retry-After") == "" {
				t.Fatalf("missing Retry-After header")
			}
			if got := sandboxCalls.Load(); got != before {
				t.Fatalf("limiter failure must not start sandbox work: calls = %d, want %d", got, before)
			}
			if got := svc.openReviews.limiter.status("203.0.113.60").Remaining; got != 100 {
				t.Fatalf("limiter failure must refund shared limiter: remaining = %d, want 100", got)
			}
			if hour := budget.status().HourlyRemaining; hour != 100 {
				t.Fatalf("limiter failure must not consume global budget: hourly remaining = %d, want 100", hour)
			}
		})
	}
}

func TestCodingSandboxSpoofedForwardingHeadersDoNotResetBucket(t *testing.T) {
	sockPath, sandboxCalls := startCountingCodingSandbox(t)
	clock := newCodingRateTestClock()
	budget := testOpenBudget(1000, 1000, 100, 100)
	mux, svc := newCodingLimitTestMux(t, sockPath, "http://127.0.0.1:1/v1/code", clock, 1000, 10, 30, "198.51.100.80", budget)
	runBody := codingRunRequestBody(t)

	for i := 0; i < 10; i++ {
		forged := "198.51.100." + string(rune('1'+i))
		rec := postCodingRequest(mux, "/v1/open/coding/run", "203.0.113.70:4000", forged, runBody)
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d with forged X-Forwarded-For: status = %d, body = %s", i+1, rec.Code, rec.Body.String())
		}
	}
	rec := postCodingRequest(mux, "/v1/open/coding/run", "203.0.113.70:4001", "10.9.9.9", runBody)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("11th request with fresh forged X-Forwarded-For: status = %d, want 429; body = %s", rec.Code, rec.Body.String())
	}
	if got := svc.codingLimiter.status("203.0.113.70").HourlyRemaining; got != 0 {
		t.Fatalf("forged forwarding headers must not reset the bucket: remaining = %d, want 0", got)
	}

	// Allowlisted IP bypasses both the coding per-IP limiter and the global
	// budget when no untrusted forwarding header is present.
	beforeBudget := budget.status().HourlyRemaining
	for i := 0; i < 12; i++ {
		rec := postCodingRequest(mux, "/v1/open/coding/run", "198.51.100.80:4000", "", runBody)
		if rec.Code != http.StatusOK {
			t.Fatalf("allowlisted request %d: status = %d, body = %s", i+1, rec.Code, rec.Body.String())
		}
	}
	if got := svc.codingLimiter.status("198.51.100.80"); got.HourlyRemaining != 10 || got.DailyRemaining != 30 {
		t.Fatalf("allowlisted requests must not consume coding quota: %+v", got)
	}
	if after := budget.status().HourlyRemaining; after != beforeBudget {
		t.Fatalf("allowlisted requests must not consume global budget: %d -> %d", beforeBudget, after)
	}

	// A forged forwarding header from an untrusted source does not grant the
	// allowlist bypass.
	for i := 0; i < 10; i++ {
		rec := postCodingRequest(mux, "/v1/open/coding/run", "198.51.100.80:4001", "203.0.113.1", runBody)
		if rec.Code != http.StatusOK {
			t.Fatalf("forged-allowlist request %d: status = %d, body = %s", i+1, rec.Code, rec.Body.String())
		}
	}
	rec = postCodingRequest(mux, "/v1/open/coding/run", "198.51.100.80:4002", "203.0.113.1", runBody)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("forged X-Forwarded-For on allowlisted IP must not bypass: status = %d, want 429", rec.Code)
	}
	if got := sandboxCalls.Load(); got != 32 {
		t.Fatalf("sandbox calls = %d, want 32", got)
	}
}

func TestCodingSandboxTrustedProxySelectionStaysPerClientIP(t *testing.T) {
	sockPath, _ := startCountingCodingSandbox(t)
	clock := newCodingRateTestClock()
	budget := testOpenBudget(100, 100, 100, 100)
	mux, svc := newCodingLimitTestMux(t, sockPath, "http://127.0.0.1:1/v1/code", clock, 100, 10, 30, "", budget)
	t.Setenv("VERIFORGE_OPEN_TRUST_X_FORWARDED_FOR", "true")
	t.Setenv("VERIFORGE_OPEN_TRUSTED_PROXY_COUNT", "1")
	runBody := codingRunRequestBody(t)

	for i := 0; i < 10; i++ {
		rec := postCodingRequest(mux, "/v1/open/coding/run", "10.0.0.1:443", "198.51.100.5, 203.0.113.9", runBody)
		if rec.Code != http.StatusOK {
			t.Fatalf("trusted proxy request %d: status = %d, body = %s", i+1, rec.Code, rec.Body.String())
		}
	}
	rec := postCodingRequest(mux, "/v1/open/coding/run", "10.0.0.1:443", "198.51.100.5, 203.0.113.9", runBody)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("11th request from same forwarded client: status = %d, want 429", rec.Code)
	}
	if got := svc.codingLimiter.status("198.51.100.5").HourlyRemaining; got != 0 {
		t.Fatalf("forwarded client remaining = %d, want 0", got)
	}
	// A different forwarded client behind the same trusted proxy has its own bucket.
	rec = postCodingRequest(mux, "/v1/open/coding/run", "10.0.0.1:443", "198.51.100.6, 203.0.113.9", runBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("second forwarded client: status = %d, body = %s", rec.Code, rec.Body.String())
	}
}

func TestCodingTurnsShareGlobalBudgetAndReleaseInFlightOnFinish(t *testing.T) {
	var aiCalls atomic.Int64
	aiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		aiCalls.Add(1)
		writeJSON(w, http.StatusOK, map[string]any{
			"reply":        "ok",
			"plan":         []string{"step"},
			"files":        []any{},
			"run":          nil,
			"model":        "fake-model",
			"model_status": "completed",
		})
	}))
	defer aiServer.Close()

	clock := newCodingRateTestClock()
	budget := testOpenBudget(1, 100, 8, 2)
	mux, svc := newCodingLimitTestMux(t, "", aiServer.URL+"/v1/code", clock, 1000, 10, 30, "", budget)
	turnBody := codingTurnRequestBody(t)

	rec := postCodingRequest(mux, "/v1/open/coding/turns", "203.0.113.30:4000", "", turnBody)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("first turn status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var submitted codingTurnSubmitResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &submitted); err != nil {
		t.Fatalf("decode submit response: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		job, ok := svc.snapshotJob(submitted.JobID)
		terminal := ok && (job.status == StateCompleted || job.status == StateFailed)
		budget.mu.Lock()
		_, pending := budget.inFlight[submitted.JobID]
		inFlight := len(budget.inFlight)
		budget.mu.Unlock()
		if terminal && !pending {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("coding turn job did not finish and release its budget slot (terminal=%v inFlight=%d)", terminal, inFlight)
		}
		time.Sleep(10 * time.Millisecond)
	}

	rec = postCodingRequest(mux, "/v1/open/coding/turns", "203.0.113.31:4000", "", turnBody)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("second turn after budget exhaustion status = %d, want 429; body = %s", rec.Code, rec.Body.String())
	}
	if code := decodeErrorCode(t, rec); code != "open_budget_exhausted_hourly" {
		t.Fatalf("second turn error code = %q, want open_budget_exhausted_hourly", code)
	}
	if got := aiCalls.Load(); got != 1 {
		t.Fatalf("AI coding calls = %d, want 1 (budget-denied turn must not dispatch)", got)
	}
	if got := svc.codingLimiter.status("203.0.113.31").HourlyRemaining; got != 10 {
		t.Fatalf("budget-denied turn must refund coding quota: remaining = %d, want 10", got)
	}
	if got := svc.codingLimiter.status("203.0.113.30").HourlyRemaining; got != 9 {
		t.Fatalf("admitted turn coding remaining = %d, want 9", got)
	}
}

func TestCodingRunPreAdmissionFailuresRefundCodingQuotaAndBudget(t *testing.T) {
	sockPath, sandboxCalls := startCountingCodingSandbox(t)
	clock := newCodingRateTestClock()
	budget := testOpenBudget(100, 100, 100, 100)
	mux, svc := newCodingLimitTestMux(t, sockPath, "http://127.0.0.1:1/v1/code", clock, 100, 10, 30, "", budget)

	rec := postCodingRequest(mux, "/v1/open/coding/run", "203.0.113.80:4000", "", []byte("{not json"))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid body status = %d, want 400; body = %s", rec.Code, rec.Body.String())
	}
	if got := svc.codingLimiter.status("203.0.113.80"); got.HourlyRemaining != 10 || got.DailyRemaining != 30 {
		t.Fatalf("invalid body must not consume coding quota: %+v", got)
	}
	if got := rec.Header().Get("X-Veriforge-Coding-RateLimit-Hourly-Remaining"); got != "10" {
		t.Fatalf("invalid body coding remaining header = %q, want 10", got)
	}
	if got := rec.Header().Get("X-Veriforge-Open-Budget-Hourly-Remaining"); got != "100" {
		t.Fatalf("invalid body budget remaining header = %q, want 100", got)
	}
	if hour := budget.status().HourlyRemaining; hour != 100 {
		t.Fatalf("invalid body must not consume global budget: hourly remaining = %d, want 100", hour)
	}
	if got := sandboxCalls.Load(); got != 0 {
		t.Fatalf("invalid body must not start sandbox work: calls = %d, want 0", got)
	}
}

func TestCodingRunRefundableSandboxFailureRefundsAllLayers(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "unavail.sock")
	listener, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer listener.Close()
	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{
				"error":   "sandbox_unavailable",
				"message": "E2B sandbox execution is not configured",
			})
		}),
	}
	go func() { _ = server.Serve(listener) }()
	defer server.Close()

	clock := newCodingRateTestClock()
	budget := testOpenBudget(100, 100, 100, 100)
	mux, svc := newCodingLimitTestMux(t, sockPath, "http://127.0.0.1:1/v1/code", clock, 100, 10, 30, "", budget)

	rec := postCodingRequest(mux, "/v1/open/coding/run", "203.0.113.90:4000", "", codingRunRequestBody(t))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("broker 503 status = %d, want 503; body = %s", rec.Code, rec.Body.String())
	}
	if got := svc.codingLimiter.status("203.0.113.90"); got.HourlyRemaining != 10 || got.DailyRemaining != 30 {
		t.Fatalf("refundable sandbox failure must refund coding quota: %+v", got)
	}
	if hour := budget.status().HourlyRemaining; hour != 100 {
		t.Fatalf("refundable sandbox failure must refund global budget: hourly remaining = %d, want 100", hour)
	}
	if got := svc.openReviews.limiter.status("203.0.113.90").Remaining; got != 100 {
		t.Fatalf("refundable sandbox failure must refund shared limiter: remaining = %d, want 100", got)
	}
	if got := rec.Header().Get("X-Veriforge-Coding-RateLimit-Hourly-Remaining"); got != "10" {
		t.Fatalf("refundable sandbox failure coding remaining header = %q, want 10", got)
	}
	if got := rec.Header().Get("X-Veriforge-Open-Budget-Hourly-Remaining"); got != "100" {
		t.Fatalf("refundable sandbox failure budget remaining header = %q, want 100", got)
	}
	if got := rec.Header().Get("Ratelimit-Remaining"); got != "100" {
		t.Fatalf("refundable sandbox failure shared remaining header = %q, want 100", got)
	}
}
