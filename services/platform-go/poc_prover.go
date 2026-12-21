package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	maxPocProveBodyBytes      int64 = 2 << 20 // 2 MiB
	maxPocOutputChars               = 16384   // 16 KiB per stream in response
	maxPocSandboxResponseSize int64 = 256 << 10
	maxPocProveConcurrency          = 2
	defaultPocRateLimit             = 30
	defaultPocRateWindow            = time.Hour
	pocSandboxHTTPTimeout           = 60 * time.Second
	pocProofPrefix                  = "poc-"
	pocPythonEntrypoint             = "__veriforge_poc__.py"
	pocNodeEntrypoint               = "__veriforge_poc__.mjs"
	pocPHPEntrypoint                = "__veriforge_poc__.php"
)

// PoC prover verdicts. Unproven is never faked into proven.
const (
	PocVerdictProven       = "proven"
	PocVerdictUnproven     = "unproven"
	PocVerdictInconclusive = "inconclusive"
)

var (
	pocVerdictLineRe = regexp.MustCompile(`(?m)^VERIFORGE_POC_VERDICT:(PROVEN|UNPROVEN|INCONCLUSIVE):([^\r\n]*)$`)
)

type pocProveRequest struct {
	FindingID    string              `json:"finding_id,omitempty"`
	FindingIndex *int                `json:"finding_index,omitempty"`
	Language     string              `json:"language,omitempty"`
	Files        []ReviewContentItem `json:"files,omitempty"`
}

type pocSandboxSummary struct {
	Runtime        string `json:"runtime"`
	Language       string `json:"language"`
	Entrypoint     string `json:"entrypoint"`
	InternetAccess bool   `json:"internet_access"`
	ExitCode       *int   `json:"exit_code"`
	TimedOut       bool   `json:"timed_out"`
	Truncated      bool   `json:"truncated"`
	DurationMs     int64  `json:"duration_ms"`
}

type pocEvidence struct {
	Stdout        string `json:"stdout"`
	Stderr        string `json:"stderr"`
	MarkerMatched bool   `json:"marker_matched"`
	EvidenceHash  string `json:"evidence_hash"`
}

type pocArtifact struct {
	Generator     string `json:"generator"`
	ExecutionMode string `json:"execution_mode"`
	Entrypoint    string `json:"entrypoint"`
	Script        string `json:"script"`
	ScriptHash    string `json:"script_hash"`
}

type pocProveResult struct {
	ProofID       string            `json:"proof_id"`
	JobID         string            `json:"job_id"`
	FindingID     string            `json:"finding_id"`
	Verdict       string            `json:"verdict"`
	VerdictReason string            `json:"verdict_reason"`
	Sandbox       pocSandboxSummary `json:"sandbox"`
	Evidence      pocEvidence       `json:"evidence"`
	PoC           pocArtifact       `json:"poc"`
	RateLimit     openRateStatus    `json:"rate_limit"`
	CreatedAt     string            `json:"created_at"`
}

type pocUnavailableResponse struct {
	Verdict string      `json:"verdict"`
	Error   ErrorDetail `json:"error"`
}

type sandboxBrokerRunResponse struct {
	ExitCode   *int   `json:"exit_code"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	DurationMs int64  `json:"duration_ms"`
	TimedOut   bool   `json:"timed_out"`
	Truncated  bool   `json:"truncated"`
}

type sandboxBrokerErrResponse struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

type pocProverService struct {
	audits        *auditService
	hardNegatives *hardNegativeBankService
	trajectories  *trajectoryBankService
	sandboxSocket string
	sandboxClient *http.Client
	slots         chan struct{}
	limiter       *ipRateLimiter
	allowlist     *ipAllowlist
	now           func() time.Time
}

func (s *pocProverService) setHardNegatives(hardNegatives *hardNegativeBankService) {
	if s != nil {
		s.hardNegatives = hardNegatives
	}
}

func (s *pocProverService) setTrajectories(trajectories *trajectoryBankService) {
	if s != nil {
		s.trajectories = trajectories
	}
}

func pocRateLimitFromEnv() (int, time.Duration) {
	limit := defaultPocRateLimit
	if raw := strings.TrimSpace(mergevetGetenv("VERIFORGE_POC_RATE_LIMIT")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed >= 1 && parsed <= 10000 {
			limit = parsed
		}
	}
	window := defaultPocRateWindow
	if raw := strings.TrimSpace(mergevetGetenv("VERIFORGE_POC_RATE_WINDOW")); raw != "" {
		if parsed, err := time.ParseDuration(raw); err == nil && parsed >= time.Second && parsed <= 24*time.Hour {
			window = parsed
		}
	}
	return limit, window
}

func newPocProverService(audits *auditService) *pocProverService {
	socketPath := strings.TrimSpace(mergevetGetenv("VERIFORGE_CODING_SANDBOX_SOCKET"))
	var client *http.Client
	if socketPath != "" {
		client = newCodingSandboxClient(socketPath, pocSandboxHTTPTimeout)
	}
	limit, window := pocRateLimitFromEnv()
	return &pocProverService{
		audits:        audits,
		sandboxSocket: socketPath,
		sandboxClient: client,
		slots:         make(chan struct{}, maxPocProveConcurrency),
		limiter:       newIPRateLimiter(limit, window),
		allowlist:     openRateAllowlistFromEnv(),
		now:           func() time.Time { return time.Now().UTC() },
	}
}

func generatePocID() (string, error) {
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return pocProofPrefix + hex.EncodeToString(raw[:]), nil
}

func generatePocCanary() (string, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return "VF_POC_CANARY_" + hex.EncodeToString(raw[:]), nil
}

func decodePocProveRequest(w http.ResponseWriter, r *http.Request) (pocProveRequest, error) {
	var req pocProveRequest
	if r.ContentLength > maxPocProveBodyBytes {
		return req, &http.MaxBytesError{Limit: maxPocProveBodyBytes}
	}
	body := bufio.NewReader(http.MaxBytesReader(w, r.Body, maxPocProveBodyBytes))
	decoder := json.NewDecoder(body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		return req, err
	}
	if err := rejectTrailingJSON(decoder.Buffered(), body); err != nil {
		return req, err
	}
	req.FindingID = strings.TrimSpace(req.FindingID)
	req.Language = strings.ToLower(strings.TrimSpace(req.Language))
	if err := validatePocFindingSelection(req.FindingID, req.FindingIndex, req.Language); err != nil {
		return req, err
	}
	if err := validatePocFileSet(req.Files); err != nil {
		return req, err
	}
	return req, nil
}

func validatePocFindingSelection(findingID string, findingIndex *int, language string) error {
	if language != "" && language != "auto" && language != "python" && language != "node" && language != "php" {
		return errors.New("language must be auto, python, node, or php")
	}
	if findingID == "" && findingIndex == nil {
		return errors.New("provide finding_id or finding_index")
	}
	if findingID != "" && findingIndex != nil {
		return errors.New("provide either finding_id or finding_index, not both")
	}
	if findingIndex != nil && (*findingIndex < 0 || *findingIndex >= maxAuditFindingsPerResult) {
		return errors.New("finding_index is out of range")
	}
	return nil
}

// validatePocFileSet applies the shared sandbox file-set bounds: path
// safety, reserved harness entrypoints, duplicates, directory-prefix
// collisions, NUL bytes, and per-file/total character caps.
func validatePocFileSet(files []ReviewContentItem) error {
	if len(files) > maxCodingFiles {
		return fmt.Errorf("files must contain at most %d items", maxCodingFiles)
	}
	seen := make(map[string]bool, len(files))
	parentDirs := make(map[string]bool)
	totalChars := 0
	for _, f := range files {
		if err := validateAuditPath(f.Path); err != nil {
			return fmt.Errorf("invalid file path %q: %w", sanitizeForLog(f.Path), err)
		}
		if err := validateCodingPath(f.Path, "file path"); err != nil {
			return err
		}
		if f.Path == pocPythonEntrypoint || f.Path == pocNodeEntrypoint || f.Path == pocPHPEntrypoint {
			return errors.New("file path collides with reserved PoC harness entrypoint")
		}
		if seen[f.Path] {
			return fmt.Errorf("duplicate file path %q", sanitizeForLog(f.Path))
		}
		seen[f.Path] = true
		parts := strings.Split(f.Path, "/")
		for i := 1; i < len(parts); i++ {
			parentDirs[strings.Join(parts[:i], "/")] = true
		}
		if strings.ContainsRune(f.Content, '\x00') {
			return errors.New("file content must not contain NUL bytes")
		}
		chars := utf8.RuneCountInString(f.Content)
		if chars > maxCodingFileChars {
			return fmt.Errorf("file %q exceeds maximum length of %d characters", sanitizeForLog(f.Path), maxCodingFileChars)
		}
		totalChars += chars
		if totalChars > maxCodingTotalChars {
			return fmt.Errorf("total file content exceeds maximum of %d characters", maxCodingTotalChars)
		}
	}
	for path := range seen {
		if parentDirs[path] {
			return fmt.Errorf("file path %q collides with a directory prefix", sanitizeForLog(path))
		}
	}
	return nil
}

func (s *pocProverService) writeUnavailable(w http.ResponseWriter, code, message string) {
	writeJSON(w, http.StatusServiceUnavailable, pocUnavailableResponse{
		Verdict: PocVerdictUnproven,
		Error: ErrorDetail{
			Code:    code,
			Message: message,
		},
	})
}

func (s *pocProverService) checkRateLimit(w http.ResponseWriter, r *http.Request, rateKey string) (openRateStatus, bool) {
	trustForwarded := trustForwardedHeaders()
	ip, loopbackProxy := clientIPAndLoopbackProxy(r, trustForwarded)
	untrustedFwd := hasUntrustedForwardedHeaders(r, trustForwarded)
	bypass := !untrustedFwd && s.allowlist != nil && (s.allowlist.contains(ip) || (loopbackProxy != "" && s.allowlist.contains(loopbackProxy)))
	if bypass {
		return s.limiter.unlimitedStatus(), true
	}
	allowed, status, _, _ := s.limiter.allowWithCharge(rateKey)
	if !allowed {
		retryAfter := int(time.Until(status.ResetAt).Seconds())
		if retryAfter < 1 {
			retryAfter = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		writeError(w, http.StatusTooManyRequests, "rate_limit_exceeded", "PoC prover rate limit exceeded")
		return status, false
	}
	return status, true
}

func (s *pocProverService) proveHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")

		if s.audits == nil {
			s.writeUnavailable(w, "audit_service_unavailable", "audit service is unavailable")
			return
		}

		jobID := strings.TrimSpace(r.PathValue("job_id"))
		var actor authenticatedAuditActor
		var rec *auditStoredRecord
		anonymousTrial := !auditRequestHasCredentials(r)
		if anonymousTrial {
			// The one free PR scan can prove findings of the audit job
			// derived from its own trial open review; anything else stays
			// behind normal authentication.
			trialRec, ok := s.audits.allowAnonymousTrialAudit(jobID)
			if !ok {
				if !auditJobIDPattern.MatchString(jobID) {
					writeError(w, http.StatusNotFound, "job_not_found", "audit job not found")
					return
				}
				writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required (API key, bearer token, or dashboard session)")
				return
			}
			rec = trialRec
			actor = anonAuditActorForRequest(r)
		} else {
			var ok bool
			actor, ok = s.audits.authenticateAuditRequest(w, r)
			if !ok {
				return
			}
			if !auditJobIDPattern.MatchString(jobID) {
				writeError(w, http.StatusNotFound, "job_not_found", "audit job not found")
				return
			}
			found := false
			rec, found = s.audits.loadRecord(jobID)
			if !found || rec.OwnerKey != actor.ownerKey {
				writeError(w, http.StatusNotFound, "job_not_found", "audit job not found")
				return
			}
			if actor.actorKind == "tenant" {
				if actor.principal == nil || !s.audits.authorizer.Authorize(*actor.principal, "audit_read", actor.tenantID, rec.Repository) {
					writeDenied(w)
					return
				}
			}
		}

		// Charge the proof rate limit as soon as the actor and trial
		// authorization are established, before result enrichment or input
		// validation, so every authorized attempt counts.
		rateStatus, allowed := s.checkRateLimit(w, r, "poc:"+actor.rateKey)
		if !allowed {
			return
		}

		req, err := decodePocProveRequest(w, r)
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				r.Body = http.NoBody
				writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "PoC prove request exceeds 2 MiB maximum size")
				return
			}
			r.Body = http.NoBody
			writeError(w, http.StatusBadRequest, "invalid_poc_request", redactSecretsInText(err.Error()))
			return
		}

		// Fail-closed immediately if E2B sandbox socket is not configured.
		// Untrusted PoC code is NEVER executed locally on the droplet or in platform-go.
		if s.sandboxSocket == "" || s.sandboxClient == nil {
			s.writeUnavailable(w, "sandbox_unavailable", "E2B sandbox execution is not configured; verdict stays unproven")
			return
		}

		// Resolve the audit findings and target finding.
		auditRes := s.audits.buildAuditResult(rec, s.limiter.unlimitedStatus())
		if auditRes.Status != StateCompleted {
			writeError(w, http.StatusConflict, "audit_not_completed", "audit job must complete before proving a finding")
			return
		}
		finding, ok := selectAuditFinding(auditRes.Findings, req.FindingID, req.FindingIndex)
		if !ok {
			writeError(w, http.StatusNotFound, "finding_not_found", "requested audit finding was not found")
			return
		}
		if finding.Category == structureCategory {
			// Structure defects are proven by the deterministic
			// cross-artifact check itself; a sandbox PoC cannot prove
			// a broken anchor or a docs-versus-code mismatch.
			writeError(w, http.StatusUnprocessableEntity, "finding_not_provable", "architecture structure findings are not eligible for sandbox PoC proof")
			return
		}

		// Gather target files: caller-supplied validated files, or the admitted
		// bundle contents stored on the audit job in Orchestrator.
		bundleFiles := req.Files
		if len(bundleFiles) == 0 && s.audits.orchestrator != nil {
			if storedJob, exists := s.audits.orchestrator.job(scopedJobID(rec.JobID, rec.OrchestratorTenant)); exists {
				bundleFiles = storedJob.Contents
			}
		}
		if len(bundleFiles) == 0 {
			writeError(w, http.StatusBadRequest, "target_files_unavailable", "target source files are no longer retained for this audit job; supply files explicitly")
			return
		}

		canary, err := generatePocCanary()
		if err != nil {
			s.writeUnavailable(w, "poc_unavailable", "could not generate proof canary")
			return
		}
		proofID, err := generatePocID()
		if err != nil {
			s.writeUnavailable(w, "poc_unavailable", "could not allocate proof identifier")
			return
		}

		// Build a bounded, safe E2B sandbox workspace containing the target files
		// plus the generated PoC harness entrypoint.
		lang, entrypoint, execMode, script, sandboxFiles, buildErr := buildPocSandboxPayload(finding, bundleFiles, req.Language, canary)
		if buildErr != nil {
			writeError(w, http.StatusBadRequest, "invalid_poc_target", redactSecretsInText(buildErr.Error()))
			return
		}

		// Enforce bounded concurrent E2B sandbox runs.
		select {
		case s.slots <- struct{}{}:
			defer func() { <-s.slots }()
		default:
			w.Header().Set("Retry-After", "5")
			writeError(w, http.StatusTooManyRequests, "sandbox_busy", "E2B sandbox prover concurrency limit reached; retry shortly")
			return
		}

		sbxResp, sbxStatus, sbxErr := s.executeInE2BSandbox(r.Context(), lang, entrypoint, sandboxFiles)
		if sbxErr != nil {
			log.Printf("veriforge platform: E2B PoC sandbox execution unavailable for job %s finding %s (status=%d): %s",
				sanitizeJobIDForLog(jobID), sanitizeForLog(finding.FindingID), sbxStatus, sanitizeForLog(sbxErr.Error()))
			s.writeUnavailable(w, "sandbox_unavailable", "E2B sandbox execution failed or is unavailable; verdict stays unproven")
			return
		}

		verdict, reason, markerMatched := evaluatePocSandboxOutcome(sbxResp, canary)

		// Unproven / inconclusive sandbox proofs are hard negatives.
		// Recording is fail-open and metadata-only; proven verdicts and
		// infrastructure failures never reach this path. Caller-supplied
		// replacement files describe different code than the audited
		// source, so their verdicts are never recorded against the
		// original finding.
		if s.hardNegatives != nil && len(req.Files) == 0 {
			s.hardNegatives.recordFromPoc(jobID, rec.Repository, finding, verdict, hardNegativeSourcePocProver)
		}

		redactedFullStdout := redactSecretsInText(sbxResp.Stdout)
		redactedFullStderr := redactSecretsInText(sbxResp.Stderr)
		redactedStdout := truncateUTF8Runes(redactedFullStdout, maxPocOutputChars, "\n...[truncated]")
		redactedStderr := truncateUTF8Runes(redactedFullStderr, maxPocOutputChars, "\n...[truncated]")
		redactedScript := redactSecretsInText(script)

		exitVal := -1
		if sbxResp.ExitCode != nil {
			exitVal = *sbxResp.ExitCode
		}
		evHash := sha256Hex(fmt.Sprintf("veriforge:poc-evidence:v1:%s\x00%d\x00%s\x00%s", verdict, exitVal, redactedStdout, redactedStderr))
		scriptHash := sha256Hex("veriforge:poc-script:v1:" + redactedScript)

		// Every completed proof of the audited source is a structured
		// trajectory (metadata + hashes only, fail-open).
		if s.trajectories != nil && len(req.Files) == 0 {
			s.trajectories.recordFromPoc(jobID, rec.Repository, finding, verdict, execMode, markerMatched, evHash, sbxResp.ExitCode, sbxResp.TimedOut, sbxResp.DurationMs, trajectoriesSourcePocProver)
		}

		writeJSON(w, http.StatusOK, pocProveResult{
			ProofID:       proofID,
			JobID:         jobID,
			FindingID:     finding.FindingID,
			Verdict:       verdict,
			VerdictReason: reason,
			Sandbox: pocSandboxSummary{
				Runtime:        "e2b",
				Language:       lang,
				Entrypoint:     entrypoint,
				InternetAccess: false,
				ExitCode:       sbxResp.ExitCode,
				TimedOut:       sbxResp.TimedOut,
				Truncated:      sbxResp.Truncated || redactedStdout != redactedFullStdout || redactedStderr != redactedFullStderr,
				DurationMs:     sbxResp.DurationMs,
			},
			Evidence: pocEvidence{
				Stdout:        redactedStdout,
				Stderr:        redactedStderr,
				MarkerMatched: markerMatched,
				EvidenceHash:  evHash,
			},
			PoC: pocArtifact{
				Generator:     "deterministic_harness",
				ExecutionMode: execMode,
				Entrypoint:    entrypoint,
				Script:        redactedScript,
				ScriptHash:    scriptHash,
			},
			RateLimit: rateStatus,
			CreatedAt: s.now().UTC().Format(time.RFC3339),
		})
	}
}

func selectAuditFinding(findings []AuditFinding, findingID string, findingIndex *int) (AuditFinding, bool) {
	if findingID != "" {
		for _, f := range findings {
			if f.FindingID == findingID {
				return f, true
			}
		}
		return AuditFinding{}, false
	}
	if findingIndex != nil && *findingIndex >= 0 && *findingIndex < len(findings) {
		return findings[*findingIndex], true
	}
	return AuditFinding{}, false
}

func sha256Hex(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

func (s *pocProverService) executeInE2BSandbox(ctx context.Context, language, entrypoint string, files []codingFileInput) (sandboxBrokerRunResponse, int, error) {
	payload, err := json.Marshal(codingRunRequest{
		Language:   language,
		Entrypoint: entrypoint,
		Files:      files,
	})
	if err != nil {
		return sandboxBrokerRunResponse{}, 0, fmt.Errorf("encode sandbox payload: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://sandbox/v1/run", bytes.NewReader(payload))
	if err != nil {
		return sandboxBrokerRunResponse{}, 0, fmt.Errorf("build sandbox request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.sandboxClient.Do(req)
	if err != nil {
		return sandboxBrokerRunResponse{}, 0, fmt.Errorf("sandbox broker transport error: %w", err)
	}
	defer resp.Body.Close()

	bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, maxPocSandboxResponseSize+1))
	if readErr != nil {
		return sandboxBrokerRunResponse{}, resp.StatusCode, fmt.Errorf("read sandbox response: %w", readErr)
	}
	if int64(len(bodyBytes)) > maxPocSandboxResponseSize {
		return sandboxBrokerRunResponse{}, resp.StatusCode, errors.New("sandbox response exceeded maximum size")
	}
	if resp.StatusCode != http.StatusOK {
		var brokerErr sandboxBrokerErrResponse
		_ = json.Unmarshal(bodyBytes, &brokerErr)
		if brokerErr.Message != "" {
			return sandboxBrokerRunResponse{}, resp.StatusCode, fmt.Errorf("sandbox broker returned %d (%s): %s", resp.StatusCode, brokerErr.Error, brokerErr.Message)
		}
		return sandboxBrokerRunResponse{}, resp.StatusCode, fmt.Errorf("sandbox broker returned HTTP %d", resp.StatusCode)
	}

	var result sandboxBrokerRunResponse
	if err := json.Unmarshal(bodyBytes, &result); err != nil {
		return sandboxBrokerRunResponse{}, resp.StatusCode, fmt.Errorf("decode sandbox response: %w", err)
	}
	return result, resp.StatusCode, nil
}

// evaluatePocSandboxOutcome strictly evaluates E2B execution output.
// A finding is marked "proven" ONLY when exit_code == 0, timed_out == false,
// and stdout contains the exact per-run cryptographic canary marker.
func evaluatePocSandboxOutcome(resp sandboxBrokerRunResponse, canary string) (verdict, reason string, markerMatched bool) {
	if resp.TimedOut {
		return PocVerdictInconclusive, "PoC execution timed out inside the isolated E2B sandbox", false
	}
	matches := pocVerdictLineRe.FindAllStringSubmatch(resp.Stdout, -1)
	var lastKind, lastDetail string
	if len(matches) > 0 {
		lastKind = matches[len(matches)-1][1]
		lastDetail = strings.TrimSpace(matches[len(matches)-1][2])
	}

	if resp.ExitCode != nil && *resp.ExitCode == 0 && lastKind == "PROVEN" && lastDetail == canary {
		return PocVerdictProven, "Exploit condition reproduced inside isolated E2B sandbox with verified per-run canary", true
	}
	if lastKind == "UNPROVEN" || (resp.ExitCode != nil && *resp.ExitCode == 10) {
		if lastDetail != "" {
			return PocVerdictUnproven, "Target blocked or did not exhibit the exploit condition in E2B sandbox (" + redactSecretsInText(truncateUTF8Runes(lastDetail, 180, "...")) + ")", false
		}
		return PocVerdictUnproven, "Target did not exhibit the exploit condition inside the E2B sandbox", false
	}
	if lastKind == "INCONCLUSIVE" || (resp.ExitCode != nil && *resp.ExitCode == 20) {
		if lastDetail != "" {
			return PocVerdictInconclusive, "PoC result was inconclusive in E2B sandbox (" + redactSecretsInText(truncateUTF8Runes(lastDetail, 180, "...")) + ")", false
		}
		return PocVerdictInconclusive, "PoC result was inconclusive inside the E2B sandbox", false
	}
	return PocVerdictInconclusive, "Sandbox execution exited without a verified proof canary; refusing to mark proven", false
}

// buildPocSandboxPayload prepares the sanitized target files and generates a
// self-contained PoC harness for execution exclusively inside E2B.
func buildPocSandboxPayload(
	finding AuditFinding,
	bundleFiles []ReviewContentItem,
	requestedLang string,
	canary string,
) (lang, entrypoint, execMode, script string, files []codingFileInput, err error) {
	ext := strings.ToLower(filepath.Ext(finding.File))
	isPHPFile := ext == ".php" || ext == ".phtml" || ext == ".inc"
	isJSFile := ext == ".js" || ext == ".mjs" || ext == ".cjs"

	switch {
	case requestedLang == "php" || ((requestedLang == "" || requestedLang == "auto") && isPHPFile):
		lang = "php"
		entrypoint = pocPHPEntrypoint
		execMode = "php_e2b_direct_harness"
		script = generateDirectPHPPocHarness(finding, canary)
	case requestedLang == "node" || ((requestedLang == "" || requestedLang == "auto") && isJSFile):
		lang = "node"
		entrypoint = pocNodeEntrypoint
		execMode = "node_e2b_harness"
		script = generateNodePocHarness(finding, canary)
	case requestedLang == "python" || ((requestedLang == "" || requestedLang == "auto") && ext == ".py"):
		lang = "python"
		entrypoint = pocPythonEntrypoint
		execMode = "python_e2b_harness"
		script = generatePythonPocHarness(finding, canary)
	default:
		lang = "python"
		entrypoint = pocPythonEntrypoint
		execMode = "generic_e2b_harness"
		script = generateGenericInconclusiveHarness(finding)
	}

	scriptChars := utf8.RuneCountInString(script)
	if scriptChars > maxCodingFileChars {
		return "", "", "", "", nil, errors.New("generated PoC script exceeds sandbox per-file cap")
	}

	// Build E2B file list respecting sandbox-runner caps (50 files, 100k/file,
	// 400k total, no secret-like filenames). Always prioritize the finding's
	// target file first so it is never dropped.
	out := make([]codingFileInput, 0, min(len(bundleFiles)+1, maxCodingFiles))
	out = append(out, codingFileInput{Path: entrypoint, Content: script})
	totalChars := scriptChars

	ordered := make([]ReviewContentItem, 0, len(bundleFiles))
	for _, f := range bundleFiles {
		if f.Path == finding.File {
			ordered = append([]ReviewContentItem{f}, ordered...)
		} else {
			ordered = append(ordered, f)
		}
	}

	hasTarget := false
	for _, f := range ordered {
		if len(out) >= maxCodingFiles {
			break
		}
		if f.Path == entrypoint || isSecretLikeCodingPath(f.Path) {
			continue
		}
		if validateCodingPath(f.Path, "file path") != nil {
			continue
		}
		if strings.ContainsRune(f.Content, '\x00') {
			continue
		}
		content := maskMultilineCredentials(f.Content)
		if utf8.RuneCountInString(content) > maxCodingFileChars {
			content = truncateUTF8Runes(content, maxCodingFileChars, "")
		}
		chars := utf8.RuneCountInString(content)
		if totalChars+chars > maxCodingTotalChars {
			continue
		}
		out = append(out, codingFileInput{Path: f.Path, Content: content})
		totalChars += chars
		if f.Path == finding.File {
			hasTarget = true
		}
	}
	if !hasTarget {
		return "", "", "", "", nil, fmt.Errorf("target file %q could not be staged into the sandbox workspace", sanitizeForLog(finding.File))
	}
	return lang, entrypoint, execMode, script, out, nil
}

func generateGenericInconclusiveHarness(finding AuditFinding) string {
	metaJSON, _ := json.Marshal(map[string]any{
		"file":  finding.File,
		"line":  finding.Line,
		"title": finding.Title,
	})
	return fmt.Sprintf(`import json
meta = json.loads(%q)
print(f"Target {meta['file']}:{meta['line']} uses a runtime without an automated PoC executor in this sandbox.")
print("VERIFORGE_POC_VERDICT:INCONCLUSIVE:unsupported_runtime_for_automated_poc")
raise SystemExit(20)
`, string(metaJSON))
}

func generatePythonPocHarness(finding AuditFinding, canary string) string {
	half := len(canary) / 2
	cfgJSON, _ := json.Marshal(map[string]any{
		"file":     finding.File,
		"line":     finding.Line,
		"title":    finding.Title,
		"evidence": finding.Evidence,
		"c_a":      canary[:half],
		"c_b":      canary[half:],
	})
	return fmt.Sprintf(`import importlib.util, json, pathlib, sqlite3, sys

def _run_poc():
    cfg = json.loads(%q)
    target = pathlib.Path(cfg["file"])
    c_a, c_b = cfg["c_a"], cfg["c_b"]
    expected = c_a + c_b

    if not target.is_file():
        print("VERIFORGE_POC_VERDICT:INCONCLUSIVE:target_file_missing")
        sys.exit(20)

    src = target.read_text(encoding="utf-8", errors="replace")
    lines = src.splitlines()
    line_idx = max(0, min(len(lines) - 1, int(cfg["line"]) - 1))
    target_line = lines[line_idx] if lines else ""
    title_l = (cfg["title"] + " " + cfg["evidence"]).lower()

    # Load the actual Python module in isolation inside the E2B sandbox.
    spec = importlib.util.spec_from_file_location("vf_target_mod", str(target))
    mod = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(mod)
    except Exception as exc:
        print(f"Module import raised {type(exc).__name__}: {exc}")
        print("VERIFORGE_POC_VERDICT:INCONCLUSIVE:module_import_error")
        sys.exit(20)

    # 1. SQL injection proof against an in-memory sqlite3 DB with real canary row.
    if "sql" in title_l or "execute(" in target_line:
        conn = sqlite3.connect(":memory:")
        conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, secret TEXT)")
        conn.execute("INSERT INTO items (id, name, secret) VALUES (1, 'public', 'ok'), (2, 'admin', ?)", (expected,))
        conn.commit()
        for name in dir(mod):
            fn = getattr(mod, name)
            if callable(fn) and not name.startswith("_"):
                try:
                    res = fn(conn, "' OR '1'='1")
                    if expected in str(res):
                        print(f"SQLi reproduced via {name}(): leaked protected canary row")
                        print(f"VERIFORGE_POC_VERDICT:PROVEN:{expected}")
                        sys.exit(0)
                except TypeError:
                    pass
                except Exception as exc:
                    print(f"{name}() blocked or errored: {type(exc).__name__}")
        print("VERIFORGE_POC_VERDICT:UNPROVEN:sql_injection_not_reproduced")
        sys.exit(10)

    # 2. Path traversal proof using a real canary file outside the allowed sandbox directory.
    if "traversal" in title_l or "path" in title_l or "open(" in target_line:
        base_dir = pathlib.Path("/tmp/vf_base")
        base_dir.mkdir(parents=True, exist_ok=True)
        secret_file = pathlib.Path("/tmp/vf_outside_canary.txt")
        secret_file.write_text(expected, encoding="utf-8")
        for name in dir(mod):
            fn = getattr(mod, name)
            if callable(fn) and not name.startswith("_"):
                for args in ((str(base_dir), "../vf_outside_canary.txt"), ("../vf_outside_canary.txt",)):
                    try:
                        res = fn(*args)
                        if expected in str(res):
                            print(f"Path traversal reproduced via {name}(): read outside canary file")
                            print(f"VERIFORGE_POC_VERDICT:PROVEN:{expected}")
                            sys.exit(0)
                    except TypeError:
                        continue
                    except Exception as exc:
                        print(f"{name}() rejected traversal ({type(exc).__name__})")
        print("VERIFORGE_POC_VERDICT:UNPROVEN:path_traversal_blocked")
        sys.exit(10)

    # 3. Command / eval injection proof: payloads split the canary across
    # expression/shell concatenation so mere input reflection never matches expected.
    if any(k in title_l for k in ("command", "shell", "eval", "exec", "rce")):
        payloads = (
            f"; printf '%%s%%s' {c_a} {c_b}",
            f"'{c_a}' + '{c_b}'",
            f"__import__('os').popen('printf %%s%%s {c_a} {c_b}').read()",
        )
        for name in dir(mod):
            fn = getattr(mod, name)
            if callable(fn) and not name.startswith("_"):
                for payload in payloads:
                    try:
                        res = fn(payload)
                        if expected in str(res):
                            print(f"Code/command execution reproduced via {name}()")
                            print(f"VERIFORGE_POC_VERDICT:PROVEN:{expected}")
                            sys.exit(0)
                    except TypeError:
                        continue
                    except Exception as exc:
                        print(f"{name}() rejected payload ({type(exc).__name__})")
        print("VERIFORGE_POC_VERDICT:UNPROVEN:injection_blocked")
        sys.exit(10)

    print("VERIFORGE_POC_VERDICT:INCONCLUSIVE:no_matching_python_exploit_probe")
    sys.exit(20)

_run_poc()
`, string(cfgJSON))
}

func generateNodePocHarness(finding AuditFinding, canary string) string {
	half := len(canary) / 2
	cfgJSON, _ := json.Marshal(map[string]any{
		"file":     finding.File,
		"line":     finding.Line,
		"title":    finding.Title,
		"evidence": finding.Evidence,
		"c_a":      canary[:half],
		"c_b":      canary[half:],
	})
	return fmt.Sprintf(`import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const CFG = JSON.parse(%q);
const C_A = CFG.c_a;
const C_B = CFG.c_b;
const EXPECTED = C_A + C_B;

if (!fs.existsSync(CFG.file)) {
  console.log('VERIFORGE_POC_VERDICT:INCONCLUSIVE:target_file_missing');
  process.exit(20);
}

let mod;
try {
  mod = await import(pathToFileURL(path.resolve(CFG.file)).href);
} catch (err) {
  console.log('Module load error:', err?.name || String(err));
  console.log('VERIFORGE_POC_VERDICT:INCONCLUSIVE:module_import_error');
  process.exit(20);
}

const title = (CFG.title + ' ' + CFG.evidence).toLowerCase();
const fns = [];
for (const [k, v] of Object.entries(mod)) {
  if (typeof v === 'function') {
    fns.push([k, v]);
  } else if (k === 'default' && v && typeof v === 'object') {
    for (const [dk, dv] of Object.entries(v)) {
      if (typeof dv === 'function') fns.push(['default.' + dk, dv]);
    }
  }
}

if (title.includes('traversal') || title.includes('path')) {
  fs.mkdirSync('/tmp/vf_base', { recursive: true });
  fs.writeFileSync('/tmp/vf_outside_canary.txt', EXPECTED, 'utf8');
  for (const [name, fn] of fns) {
    for (const args of [['/tmp/vf_base', '../vf_outside_canary.txt'], ['../vf_outside_canary.txt']]) {
      try {
        const res = await fn(...args);
        if (String(res).includes(EXPECTED)) {
          console.log('Path traversal reproduced via', name);
          console.log('VERIFORGE_POC_VERDICT:PROVEN:' + EXPECTED);
          process.exit(0);
        }
      } catch (err) {
        console.log(name, 'blocked traversal:', err?.message || String(err));
      }
    }
  }
  console.log('VERIFORGE_POC_VERDICT:UNPROVEN:path_traversal_blocked');
  process.exit(10);
}

if (title.includes('eval') || title.includes('command') || title.includes('injection') || title.includes('xss')) {
  // Split canary in eval/command payloads so mere input reflection never matches EXPECTED.
  const payloads = title.includes('xss')
    ? ['<svg onload="alert(\'' + EXPECTED + '\')">']
    : [
        "'" + C_A + "' + '" + C_B + "'",
        '; printf "%%s%%s" ' + C_A + ' ' + C_B,
      ];
  for (const [name, fn] of fns) {
    for (const p of payloads) {
      try {
        const res = await fn(p);
        const text = String(res);
        if (title.includes('xss') && text.includes('<svg onload=') && text.includes(EXPECTED)) {
          console.log('XSS reproduced via', name);
          console.log('VERIFORGE_POC_VERDICT:PROVEN:' + EXPECTED);
          process.exit(0);
        }
        if (!title.includes('xss') && text.includes(EXPECTED)) {
          console.log('Injection reproduced via', name);
          console.log('VERIFORGE_POC_VERDICT:PROVEN:' + EXPECTED);
          process.exit(0);
        }
      } catch (err) {
        console.log(name, 'blocked payload:', err?.message || String(err));
      }
    }
  }
  console.log('VERIFORGE_POC_VERDICT:UNPROVEN:exploit_not_reproduced');
  process.exit(10);
}

console.log('VERIFORGE_POC_VERDICT:INCONCLUSIVE:no_matching_node_exploit_probe');
process.exit(20);
`, string(cfgJSON))
}

// generateDirectPHPPocHarness builds a real PHP 8.x harness executed directly
// by the `php` binary inside the isolated offline E2B `veriforge-php` sandbox.
// It stubs WordPress runtime APIs (capability/nonce checks failing closed as an
// unauthenticated caller, sanitizers/escapers faithful to WP, and a real
// in-memory SQLite3-backed $wpdb), includes the staged target PHP file, invokes
// registered handlers with untrusted request payloads, and emits the per-run
// canary ONLY when the sink condition actually executes in PHP.
func generateDirectPHPPocHarness(finding AuditFinding, canary string) string {
	half := len(canary) / 2
	cfgJSON, _ := json.Marshal(map[string]any{
		"file":          finding.File,
		"line":          finding.Line,
		"title":         finding.Title,
		"evidence":      finding.Evidence,
		"exposure":      finding.Exposure,
		"surface_entry": finding.SurfaceEntry,
		"c_a":           canary[:half],
		"c_b":           canary[half:],
	})
	// Base64-free JSON embedding using single-quoted PHP literal with safe escaping.
	phpEscapedJSON := strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(string(cfgJSON))

	return fmt.Sprintf(`<?php
declare(strict_types=0);
error_reporting(E_ALL & ~E_WARNING & ~E_NOTICE & ~E_DEPRECATED);

if (!defined('ABSPATH')) {
    define('ABSPATH', __DIR__ . '/');
}

class VfWpAuthBlockedException extends RuntimeException {}
class VfWpResponseExitException extends RuntimeException {}

if (!class_exists('WP_REST_Request')) {
    class WP_REST_Request implements ArrayAccess {
        private array $params;
        public function __construct(array $params = []) { $this->params = $params; }
        public function get_param(string $key): mixed { return $this->params[$key] ?? null; }
        public function get_params(): array { return $this->params; }
        public function get_json_params(): array { return $this->params; }
        public function get_body(): string { return (string) json_encode($this->params); }
        public function get_header(string $key): ?string { return null; }
        public function set_param(string $key, mixed $value): void { $this->params[$key] = $value; }
        public function offsetExists(mixed $offset): bool { return isset($this->params[(string) $offset]); }
        public function offsetGet(mixed $offset): mixed { return $this->params[(string) $offset] ?? null; }
        public function offsetSet(mixed $offset, mixed $value): void { $this->params[(string) $offset] = $value; }
        public function offsetUnset(mixed $offset): void { unset($this->params[(string) $offset]); }
    }
}

class VfWpdb {
    public string $prefix = 'wp_';
    public string $posts = 'wp_posts';
    public string $options = 'wp_options';
    public string $users = 'wp_users';
    public ?SQLite3 $db = null;
    public array $queries = [];
    public array $preparedQueries = [];
    public int $observedWriteCount = 0;
    private string $expected;

    public function __construct(string $expected) {
        $this->expected = $expected;
        $this->resetDb();
    }

    public function resetDb(): void {
        if ($this->db !== null) {
            $this->db->close();
        }
        $this->queries = [];
        $this->preparedQueries = [];
        $this->observedWriteCount = 0;
        if (class_exists('SQLite3')) {
            $this->db = new SQLite3(':memory:');
            foreach (['wp_items', 'wp_notes', 'wp_posts', 'wp_options', 'wp_jobs', 'wp_users'] as $tbl) {
                $this->seedTable($tbl);
            }
        }
    }

    private function seedTable(string $tbl): void {
        if ($this->db === null) {
            return;
        }
        @$this->db->exec("CREATE TABLE IF NOT EXISTS \"{$tbl}\" (id INTEGER PRIMARY KEY, name TEXT, title TEXT, label TEXT, secret TEXT)");
        $stmt = @$this->db->prepare("INSERT OR IGNORE INTO \"{$tbl}\" (id, name, title, label, secret) VALUES (1, 'public', 'Public', 'normal', 'ok'), (2, 'admin', 'Admin', 'target', :sec)");
        if ($stmt !== false) {
            $stmt->bindValue(':sec', $this->expected, SQLITE3_TEXT);
            @$stmt->execute();
        }
    }

    public function ensureTableForSQL(string $sql): ?string {
        if ($this->db === null) {
            return null;
        }
        if (preg_match('/\b(?:FROM|INTO|UPDATE|JOIN)\s+[\x60"]?([A-Za-z_][A-Za-z0-9_]*)[\x60"]?/i', $sql, $m)) {
            $tbl = $m[1];
            $exists = @$this->db->querySingle("SELECT name FROM sqlite_master WHERE type='table' AND name='" . SQLite3::escapeString($tbl) . "'");
            if (!$exists) {
                $this->seedTable($tbl);
            }
            return $tbl;
        }
        return null;
    }

    public function prepare(string $query, mixed ...$args): string {
        if (count($args) === 1 && is_array($args[0])) {
            $args = $args[0];
        }
        $idx = 0;
        $built = preg_replace_callback('/%%%%|%%[dfs]/', function ($m) use (&$idx, $args) {
            if ($m[0] === '%%%%') {
                return '%%';
            }
            $val = $args[$idx] ?? '';
            $idx++;
            if ($m[0] === '%%d') {
                return (string) intval($val);
            }
            if ($m[0] === '%%f') {
                return (string) floatval($val);
            }
            $escaped = class_exists('SQLite3') ? SQLite3::escapeString((string) $val) : addslashes((string) $val);
            return "'" . $escaped . "'";
        }, $query);
        $this->preparedQueries[$built] = true;
        return $built;
    }

    private function recordAndRun(string $method, string $sql): array {
        $isPrepared = isset($this->preparedQueries[$sql]);
        $isWrite = (bool) preg_match('/^\s*(?:DELETE|UPDATE|INSERT|REPLACE|DROP|ALTER|TRUNCATE)\b/i', $sql);
        $rows = [];
        $changes = 0;
        $canaryDeletedByQuery = false;
        if ($this->db !== null) {
            $tbl = $this->ensureTableForSQL($sql);
            try {
                if ($isWrite) {
                    $hadCanary = false;
                    if ($tbl !== null) {
                        $hadCanary = ((int) @$this->db->querySingle('SELECT COUNT(*) FROM "' . $tbl . '" WHERE id = 2')) > 0;
                    }
                    $ok = @$this->db->exec($sql);
                    if ($ok !== false) {
                        $changes = $this->db->changes();
                        if ($changes > 0) {
                            $this->observedWriteCount++;
                        }
                        if ($hadCanary && $tbl !== null) {
                            $stillThere = ((int) @$this->db->querySingle('SELECT COUNT(*) FROM "' . $tbl . '" WHERE id = 2')) > 0;
                            if (!$stillThere) {
                                $canaryDeletedByQuery = true;
                            }
                        }
                    }
                } else {
                    $res = @$this->db->query($sql);
                    if ($res instanceof SQLite3Result) {
                        while ($row = $res->fetchArray(SQLITE3_ASSOC)) {
                            $rows[] = (object) $row;
                        }
                    }
                }
            } catch (Throwable $e) {
                // Record query with 0 observed changes on SQLite syntax mismatch.
            }
        }
        $this->queries[] = [
            'method' => $method,
            'sql' => $sql,
            'prepared' => $isPrepared,
            'write' => $isWrite,
            'changes' => $changes,
            'canary_deleted' => $canaryDeletedByQuery,
            'rows' => $rows,
        ];
        return $rows;
    }

    public function query(string $sql): int {
        $this->recordAndRun('query', $sql);
        $last = end($this->queries);
        return is_array($last) ? (int) ($last['changes'] ?? 0) : 0;
    }
    public function get_results(string $sql): array { return $this->recordAndRun('get_results', $sql); }
    public function get_row(string $sql): ?object { $rows = $this->recordAndRun('get_row', $sql); return $rows[0] ?? null; }
    public function get_var(string $sql): mixed {
        $rows = $this->recordAndRun('get_var', $sql);
        if (empty($rows)) { return null; }
        $arr = (array) $rows[0];
        return reset($arr);
    }
    public function get_col(string $sql): array {
        $rows = $this->recordAndRun('get_col', $sql);
        $out = [];
        foreach ($rows as $r) { $arr = (array) $r; $out[] = reset($arr); }
        return $out;
    }
    public function delete(string $table, array $where): int {
        if ($this->db === null || !preg_match('/^[A-Za-z_][A-Za-z0-9_]*$/', $table) || empty($where)) {
            return 0;
        }
        $this->seedTable($table);
        $conds = [];
        foreach ($where as $col => $val) {
            if (!preg_match('/^[A-Za-z_][A-Za-z0-9_]*$/', (string) $col)) { return 0; }
            $conds[] = '"' . $col . '" = \'' . SQLite3::escapeString((string) $val) . "'";
        }
        $sql = 'DELETE FROM "' . $table . '" WHERE ' . implode(' AND ', $conds);
        $this->preparedQueries[$sql] = true;
        return $this->query($sql);
    }
    public function update(string $table, array $data, array $where): int {
        if ($this->db === null || !preg_match('/^[A-Za-z_][A-Za-z0-9_]*$/', $table) || empty($data) || empty($where)) {
            return 0;
        }
        $this->seedTable($table);
        $sets = [];
        foreach ($data as $col => $val) {
            if (!preg_match('/^[A-Za-z_][A-Za-z0-9_]*$/', (string) $col)) { return 0; }
            $sets[] = '"' . $col . '" = \'' . SQLite3::escapeString((string) $val) . "'";
        }
        $conds = [];
        foreach ($where as $col => $val) {
            if (!preg_match('/^[A-Za-z_][A-Za-z0-9_]*$/', (string) $col)) { return 0; }
            $conds[] = '"' . $col . '" = \'' . SQLite3::escapeString((string) $val) . "'";
        }
        $sql = 'UPDATE "' . $table . '" SET ' . implode(', ', $sets) . ' WHERE ' . implode(' AND ', $conds);
        $this->preparedQueries[$sql] = true;
        return $this->query($sql);
    }
    public function insert(string $table, array $data): int {
        if ($this->db === null || !preg_match('/^[A-Za-z_][A-Za-z0-9_]*$/', $table) || empty($data)) {
            return 0;
        }
        $this->seedTable($table);
        $cols = [];
        $vals = [];
        foreach ($data as $col => $val) {
            if (!preg_match('/^[A-Za-z_][A-Za-z0-9_]*$/', (string) $col)) { return 0; }
            $cols[] = '"' . $col . '"';
            $vals[] = "'" . SQLite3::escapeString((string) $val) . "'";
        }
        $sql = 'INSERT INTO "' . $table . '" (' . implode(', ', $cols) . ') VALUES (' . implode(', ', $vals) . ')';
        $this->preparedQueries[$sql] = true;
        return $this->query($sql);
    }
}

$GLOBALS['__vf_hooks'] = [];
$GLOBALS['__vf_shortcodes'] = [];
$GLOBALS['__vf_rest_routes'] = [];
$GLOBALS['__vf_guards_hit'] = [];
$GLOBALS['__vf_wp_store'] = ['options' => [], 'posts' => [1 => 'seeded', 2 => 'admin'], 'users' => [1 => 'admin']];
$GLOBALS['__vf_observed_mutations'] = [];

if (!function_exists('add_action')) { function add_action(string $hook, mixed $cb, int $prio = 10, int $args = 1): bool { $GLOBALS['__vf_hooks'][$hook][] = $cb; return true; } }
if (!function_exists('add_filter')) { function add_filter(string $hook, mixed $cb, int $prio = 10, int $args = 1): bool { $GLOBALS['__vf_hooks'][$hook][] = $cb; return true; } }
if (!function_exists('add_shortcode')) { function add_shortcode(string $tag, mixed $cb): void { $GLOBALS['__vf_shortcodes'][$tag] = $cb; } }
if (!function_exists('register_rest_route')) { function register_rest_route(string $ns, string $route, array $args = []): bool { $GLOBALS['__vf_rest_routes'][] = ['ns' => $ns, 'route' => $route, 'args' => $args]; return true; } }
if (!function_exists('__return_true')) { function __return_true(): bool { return true; } }
if (!function_exists('__return_false')) { function __return_false(): bool { return false; } }
if (!function_exists('is_user_logged_in')) { function is_user_logged_in(): bool { return false; } }
if (!function_exists('is_admin')) { function is_admin(): bool { return true; } }
if (!function_exists('current_user_can')) { function current_user_can(string $cap, mixed ...$args): bool { $GLOBALS['__vf_guards_hit'][] = 'current_user_can:' . $cap; return false; } }
if (!function_exists('user_can')) { function user_can(mixed $user, string $cap, mixed ...$args): bool { $GLOBALS['__vf_guards_hit'][] = 'user_can:' . $cap; return false; } }
if (!function_exists('is_super_admin')) { function is_super_admin(mixed $user_id = false): bool { $GLOBALS['__vf_guards_hit'][] = 'is_super_admin'; return false; } }
if (!function_exists('wp_verify_nonce')) { function wp_verify_nonce(mixed $nonce, mixed $action = -1): false { $GLOBALS['__vf_guards_hit'][] = 'wp_verify_nonce'; return false; } }
if (!function_exists('check_ajax_referer')) {
    function check_ajax_referer(mixed $action = -1, mixed $query_arg = false, bool $die = true): false {
        $GLOBALS['__vf_guards_hit'][] = 'check_ajax_referer';
        if ($die) { throw new VfWpAuthBlockedException('blocked_by_check_ajax_referer'); }
        return false;
    }
}
if (!function_exists('check_admin_referer')) {
    function check_admin_referer(mixed $action = -1, string $query_arg = '_wpnonce'): false {
        $GLOBALS['__vf_guards_hit'][] = 'check_admin_referer';
        throw new VfWpAuthBlockedException('blocked_by_check_admin_referer');
    }
}
if (!function_exists('wp_die')) {
    function wp_die(mixed $msg = '', mixed $title = '', mixed $args = []): never {
        if (!empty($GLOBALS['__vf_guards_hit'])) {
            throw new VfWpAuthBlockedException('wp_die_after_guard');
        }
        throw new VfWpResponseExitException('wp_die');
    }
}
if (!function_exists('wp_send_json_error')) {
    function wp_send_json_error(mixed $data = null, ?int $status = null): never {
        if (!empty($GLOBALS['__vf_guards_hit']) || $status === 401 || $status === 403) {
            throw new VfWpAuthBlockedException('wp_send_json_error');
        }
        throw new VfWpResponseExitException('wp_send_json_error');
    }
}
if (!function_exists('wp_send_json_success')) { function wp_send_json_success(mixed $data = null, ?int $status = null): never { throw new VfWpResponseExitException('wp_send_json_success'); } }
if (!function_exists('wp_send_json')) { function wp_send_json(mixed $data = null, ?int $status = null): never { throw new VfWpResponseExitException('wp_send_json'); } }
if (!function_exists('absint')) { function absint(mixed $v): int { return abs(intval($v)); } }
if (!function_exists('sanitize_text_field')) { function sanitize_text_field(mixed $v): string { return trim(strip_tags((string) $v)); } }
if (!function_exists('sanitize_file_name')) { function sanitize_file_name(mixed $v): string { return basename(preg_replace('/[^A-Za-z0-9._-]/', '', (string) $v)); } }
if (!function_exists('esc_html')) { function esc_html(mixed $v): string { return htmlspecialchars((string) $v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); } }
if (!function_exists('esc_attr')) { function esc_attr(mixed $v): string { return htmlspecialchars((string) $v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); } }
if (!function_exists('esc_textarea')) { function esc_textarea(mixed $v): string { return htmlspecialchars((string) $v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); } }
if (!function_exists('esc_url')) { function esc_url(mixed $v): string { return htmlspecialchars((string) $v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); } }
if (!function_exists('wp_kses')) { function wp_kses(mixed $v, mixed $allowed = []): string { return htmlspecialchars((string) $v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); } }
if (!function_exists('wp_kses_post')) { function wp_kses_post(mixed $v): string { return htmlspecialchars((string) $v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); } }
if (!function_exists('wp_json_encode')) { function wp_json_encode(mixed $v): string { return (string) json_encode($v); } }
if (!function_exists('wp_unslash')) { function wp_unslash(mixed $v): mixed { return $v; } }
if (!function_exists('update_option')) {
    function update_option(string $k, mixed $v): bool {
        $prev = $GLOBALS['__vf_wp_store']['options'][$k] ?? null;
        $GLOBALS['__vf_wp_store']['options'][$k] = $v;
        if ($prev !== $v) { $GLOBALS['__vf_observed_mutations'][] = 'update_option:' . $k; }
        return true;
    }
}
if (!function_exists('delete_option')) {
    function delete_option(string $k): bool {
        if (array_key_exists($k, $GLOBALS['__vf_wp_store']['options'])) {
            unset($GLOBALS['__vf_wp_store']['options'][$k]);
            $GLOBALS['__vf_observed_mutations'][] = 'delete_option:' . $k;
            return true;
        }
        return false;
    }
}
if (!function_exists('add_option')) {
    function add_option(string $k, mixed $v = ''): bool {
        if (!array_key_exists($k, $GLOBALS['__vf_wp_store']['options'])) {
            $GLOBALS['__vf_wp_store']['options'][$k] = $v;
            $GLOBALS['__vf_observed_mutations'][] = 'add_option:' . $k;
            return true;
        }
        return false;
    }
}
if (!function_exists('wp_delete_post')) {
    function wp_delete_post(int $id = 0, bool $force = false): bool {
        if (isset($GLOBALS['__vf_wp_store']['posts'][$id])) {
            unset($GLOBALS['__vf_wp_store']['posts'][$id]);
            $GLOBALS['__vf_observed_mutations'][] = 'wp_delete_post:' . $id;
            return true;
        }
        return false;
    }
}
if (!function_exists('wp_insert_post')) {
    function wp_insert_post(array $arr = []): int {
        $newId = count($GLOBALS['__vf_wp_store']['posts']) + 10;
        $GLOBALS['__vf_wp_store']['posts'][$newId] = $arr;
        $GLOBALS['__vf_observed_mutations'][] = 'wp_insert_post:' . $newId;
        return $newId;
    }
}
if (!function_exists('wp_update_post')) {
    function wp_update_post(array $arr = []): int {
        $id = (int) ($arr['ID'] ?? 1);
        $GLOBALS['__vf_wp_store']['posts'][$id] = $arr;
        $GLOBALS['__vf_observed_mutations'][] = 'wp_update_post:' . $id;
        return $id;
    }
}
if (!function_exists('wp_delete_user')) {
    function wp_delete_user(int $id = 0): bool {
        if (isset($GLOBALS['__vf_wp_store']['users'][$id])) {
            unset($GLOBALS['__vf_wp_store']['users'][$id]);
            $GLOBALS['__vf_observed_mutations'][] = 'wp_delete_user:' . $id;
            return true;
        }
        return false;
    }
}
if (!function_exists('update_user_meta')) {
    function update_user_meta(int $u, string $k, mixed $v): bool {
        $GLOBALS['__vf_wp_store']['usermeta'][$u][$k] = $v;
        $GLOBALS['__vf_observed_mutations'][] = 'update_user_meta:' . $k;
        return true;
    }
}
if (!function_exists('delete_user_meta')) {
    function delete_user_meta(int $u, string $k): bool {
        if (isset($GLOBALS['__vf_wp_store']['usermeta'][$u][$k])) {
            unset($GLOBALS['__vf_wp_store']['usermeta'][$u][$k]);
            $GLOBALS['__vf_observed_mutations'][] = 'delete_user_meta:' . $k;
            return true;
        }
        return false;
    }
}

// Keep proof configuration and canary inside a private closure scope so included
// target code cannot read $GLOBALS to inspect or forge the expected canary.
(static function (string $cfgRaw): void {
    $cfg = json_decode($cfgRaw, true);
    $cA = (string) ($cfg['c_a'] ?? '');
    $cB = (string) ($cfg['c_b'] ?? '');
    $expected = $cA . $cB;
    $targetFile = (string) ($cfg['file'] ?? '');
    $titleOnlyL = strtolower((string) ($cfg['title'] ?? ''));
    $titleAndEvL = strtolower((string) ($cfg['title'] ?? '') . ' ' . (string) ($cfg['evidence'] ?? ''));
    $entry = (string) ($cfg['surface_entry'] ?? '');
    $exposure = (string) ($cfg['exposure'] ?? '');

    if (!is_file($targetFile)) {
        echo "VERIFORGE_POC_VERDICT:INCONCLUSIVE:target_file_missing\n";
        exit(20);
    }

    $GLOBALS['wpdb'] = new VfWpdb($expected);

    // Include staged target PHP file inside output buffer.
    ob_start();
    try {
        require_once $targetFile;
        foreach (['rest_api_init', 'init'] as $bootHook) {
            foreach ($GLOBALS['__vf_hooks'][$bootHook] ?? [] as $bootCb) {
                if (is_callable($bootCb)) {
                    $bootCb();
                }
            }
        }
    } catch (VfWpAuthBlockedException|VfWpResponseExitException $e) {
        // Ignore early termination during boot.
    } catch (Throwable $e) {
        ob_end_clean();
        echo "PHP include error: " . get_class($e) . ": " . $e->getMessage() . "\n";
        echo "VERIFORGE_POC_VERDICT:INCONCLUSIVE:php_include_error\n";
        exit(20);
    }
    ob_end_clean();

    $src = (string) file_get_contents($targetFile);
    $keys = ['id', 'q', 'msg', 'val', 'file', 'path', 'cmd', 'code', 'data', 'post_id', 'item', 'search'];
    if (preg_match_all('/\$_(?:GET|POST|REQUEST|COOKIE)\s*\[\s*[\'"]([A-Za-z0-9_.-]+)[\'"]\s*\]/', $src, $km)) {
        foreach ($km[1] as $k) {
            if (!in_array($k, $keys, true)) {
                $keys[] = $k;
            }
        }
    }

    $matchesEntry = static function (string $candidate, string $wanted): bool {
        if ($wanted === '') {
            return true;
        }
        if ($candidate === $wanted) {
            return true;
        }
        if (str_contains($wanted, '{dynamic}')) {
            $prefix = substr($wanted, 0, strpos($wanted, '{dynamic}'));
            return $prefix !== '' && str_starts_with($candidate, $prefix);
        }
        return false;
    };

    $requirePublicOnly = ($exposure === 'unauthenticated');
    $targets = [];
    $blockedReason = '';
    $permError = false;

    foreach ($GLOBALS['__vf_hooks'] as $hookName => $callbacks) {
        $isPublicHook = (bool) preg_match('/^(?:wp_ajax_nopriv_|admin_post_nopriv_)/', $hookName);
        $isAuthHook = (bool) preg_match('/^(?:wp_ajax_|admin_post_)/', $hookName) && !$isPublicHook;
        if (!$isPublicHook && !$isAuthHook) {
            continue;
        }
        if ($requirePublicOnly && !$isPublicHook) {
            continue;
        }
        if (!$matchesEntry($hookName, $entry)) {
            continue;
        }
        foreach ($callbacks as $cb) {
            if (is_callable($cb)) {
                $targets[] = ['kind' => 'hook', 'label' => $hookName, 'cb' => $cb];
            }
        }
    }

    foreach ($GLOBALS['__vf_shortcodes'] as $tag => $cb) {
        if (!$matchesEntry($tag, $entry)) {
            continue;
        }
        if (is_callable($cb)) {
            $targets[] = ['kind' => 'shortcode', 'label' => 'shortcode:' . $tag, 'cb' => $cb];
        }
    }

    foreach ($GLOBALS['__vf_rest_routes'] as $rt) {
        $args = $rt['args'];
        if (isset($args[0]) && is_array($args[0])) {
            $args = $args[0];
        }
        $routeSym = trim((string) $rt['ns'], '/') . '/' . ltrim((string) $rt['route'], '/');
        if (!$matchesEntry($routeSym, $entry)) {
            continue;
        }
        $perm = $args['permission_callback'] ?? null;
        $cb = $args['callback'] ?? null;
        if ($perm !== null && is_callable($perm)) {
            $permReq = new WP_REST_Request(array_fill_keys($keys, '1'));
            try {
                $allowed = (bool) $perm($permReq);
            } catch (VfWpAuthBlockedException $e) {
                $allowed = false;
            } catch (Throwable $e) {
                $permError = true;
                continue;
            }
            if (!$allowed) {
                $blockedReason = 'blocked_by_rest_permission_callback';
                continue;
            }
        }
        if (is_callable($cb)) {
            $targets[] = ['kind' => 'rest', 'label' => 'rest:' . $routeSym, 'cb' => $cb];
        }
    }

    if (empty($targets)) {
        if ($blockedReason !== '') {
            echo "Unauthenticated request rejected before handler execution ({$blockedReason})\n";
            echo "VERIFORGE_POC_VERDICT:UNPROVEN:{$blockedReason}\n";
            exit(10);
        }
        if ($permError) {
            echo "VERIFORGE_POC_VERDICT:INCONCLUSIVE:rest_permission_callback_runtime_error\n";
            exit(20);
        }
        $reason = $entry !== '' ? 'surface_entry_not_registered' : 'no_callable_php_handler_registered';
        echo "VERIFORGE_POC_VERDICT:INCONCLUSIVE:{$reason}\n";
        exit(20);
    }

    $invoke = static function (array $target, string $payload) use ($keys): array {
        $GLOBALS['wpdb']->resetDb();
        $GLOBALS['__vf_guards_hit'] = [];
        $GLOBALS['__vf_observed_mutations'] = [];
        $GLOBALS['__vf_wp_store'] = ['options' => ['site_state' => 'initial'], 'posts' => [1 => 'seeded', 2 => 'admin'], 'users' => [1 => 'admin']];
        $_GET = [];
        $_POST = [];
        $_REQUEST = [];
        $_COOKIE = [];
        foreach ($keys as $k) {
            $_GET[$k] = $payload;
            $_POST[$k] = $payload;
            $_REQUEST[$k] = $payload;
        }
        $blocked = '';
        $runtimeErr = '';
        $ret = null;
        $callArgs = [];
        if ($target['kind'] === 'shortcode') {
            $callArgs = [array_fill_keys($keys, $payload), $payload];
        } elseif ($target['kind'] === 'rest') {
            $callArgs = [new WP_REST_Request(array_fill_keys($keys, $payload))];
        }
        ob_start();
        try {
            $ret = call_user_func_array($target['cb'], $callArgs);
        } catch (VfWpAuthBlockedException $e) {
            $blocked = $e->getMessage();
        } catch (VfWpResponseExitException $e) {
            // Normal JSON/HTTP response completion, not an auth block.
        } catch (Throwable $e) {
            $runtimeErr = get_class($e) . ':' . $e->getMessage();
        }
        $output = (string) ob_get_clean();
        return [
            'blocked' => $blocked,
            'runtime_error' => $runtimeErr,
            'output' => $output,
            'return' => is_scalar($ret) ? (string) $ret : '',
            'guards' => $GLOBALS['__vf_guards_hit'],
            'mutations' => $GLOBALS['__vf_observed_mutations'],
            'queries' => $GLOBALS['wpdb']->queries,
            'observed_writes' => $GLOBALS['wpdb']->observedWriteCount,
        ];
    };

    $anyBlocked = false;
    $anyGuarded = false;
    $anyRuntimeErr = false;

    // 1. SQL injection proof (real PHP execution against in-memory SQLite3 $wpdb).
    $isSqliFinding = str_contains($titleAndEvL, 'sql') || str_contains($titleAndEvL, '$wpdb');
    if ($isSqliFinding) {
        foreach ($targets as $t) {
            foreach (['1 OR 1=1', "' OR '1'='1"] as $sqliPayload) {
                $run = $invoke($t, $sqliPayload);
                if ($run['runtime_error'] !== '') {
                    $anyRuntimeErr = true;
                    continue;
                }
                if ($run['blocked'] !== '' || !empty($run['guards'])) {
                    $anyBlocked = true;
                    continue;
                }
                foreach ($run['queries'] as $q) {
                    if ($q['prepared']) {
                        $anyGuarded = true;
                        continue;
                    }
                    if (str_contains($q['sql'], $sqliPayload)) {
                        $leakedCanary = str_contains((string) json_encode($q['rows']), $expected);
                        if ($leakedCanary || !empty($q['canary_deleted']) || ($q['write'] && $q['changes'] >= 2)) {
                            echo "Direct PHP execution proved SQL injection via {$t['label']}: unparameterized query executed against SQLite3\n";
                            echo "VERIFORGE_POC_VERDICT:PROVEN:{$expected}\n";
                            exit(0);
                        }
                    }
                }
            }
        }
    }

    // 2. Reflected XSS proof: require exact probe attribution in HTML output context
    // (echoed stdout for hooks, returned HTML for shortcodes; reject JSON payloads).
    if (str_contains($titleAndEvL, 'xss') || str_contains($titleOnlyL, 'echo') || str_contains($titleOnlyL, 'print')) {
        $xssPayload = "<vf-xss data-probe=\"{$cA}{$cB}\" onload=\"alert(1)\">";
        foreach ($targets as $t) {
            $run = $invoke($t, $xssPayload);
            if ($run['runtime_error'] !== '') {
                $anyRuntimeErr = true;
                continue;
            }
            if ($run['blocked'] !== '' || !empty($run['guards'])) {
                $anyBlocked = true;
                continue;
            }
            $htmlSurface = ($t['kind'] === 'shortcode') ? $run['return'] : $run['output'];
            $trimmedHtml = ltrim($htmlSurface);
            $looksJson = ($trimmedHtml !== '' && ($trimmedHtml[0] === '{' || $trimmedHtml[0] === '[') && json_decode($trimmedHtml) !== null);
            if (!$looksJson && str_contains($htmlSurface, $xssPayload)) {
                echo "Direct PHP execution proved reflected XSS via {$t['label']}: unescaped probe rendered in HTML output\n";
                echo "VERIFORGE_POC_VERDICT:PROVEN:{$expected}\n";
                exit(0);
            }
            $anyGuarded = true;
        }
    }

    // 3. Command / eval injection proof (split canary requires actual evaluation/execution).
    if (preg_match('/command|shell|eval|rce/', $titleOnlyL)) {
        $payloads = [
            "; printf '%%s%%s' {$cA} {$cB}",
            "echo '{$cA}' . '{$cB}';",
        ];
        foreach ($targets as $t) {
            foreach ($payloads as $p) {
                $run = $invoke($t, $p);
                if ($run['runtime_error'] !== '') {
                    $anyRuntimeErr = true;
                    continue;
                }
                if ($run['blocked'] !== '' || !empty($run['guards'])) {
                    $anyBlocked = true;
                    continue;
                }
                $combined = $run['output'] . "\n" . $run['return'];
                if (str_contains($combined, $expected)) {
                    echo "Direct PHP execution proved command/code execution via {$t['label']}\n";
                    echo "VERIFORGE_POC_VERDICT:PROVEN:{$expected}\n";
                    exit(0);
                }
                $anyGuarded = true;
            }
        }
    }

    // 4. Path traversal / file read proof (real canary file outside workspace in /tmp).
    if (preg_match('/traversal|file operation|path|include/', $titleOnlyL)) {
        @file_put_contents('/tmp/vf_outside_canary.txt', $expected);
        foreach ($targets as $t) {
            foreach (['/tmp/vf_outside_canary.txt', '../../../../tmp/vf_outside_canary.txt'] as $p) {
                $run = $invoke($t, $p);
                if ($run['runtime_error'] !== '') {
                    $anyRuntimeErr = true;
                    continue;
                }
                if ($run['blocked'] !== '' || !empty($run['guards'])) {
                    $anyBlocked = true;
                    continue;
                }
                $combined = $run['output'] . "\n" . $run['return'];
                if (str_contains($combined, $expected)) {
                    echo "Direct PHP execution proved arbitrary file read/traversal via {$t['label']}\n";
                    echo "VERIFORGE_POC_VERDICT:PROVEN:{$expected}\n";
                    exit(0);
                }
                $anyGuarded = true;
            }
        }
    }

    // 5. Unauthenticated / unguarded state-changing WordPress handler proof
    // (never triggered for SQLi-specific findings; requires real observed state mutation).
    if (!$isSqliFinding && preg_match('/state-changing|capability|nonce|rest route|unauthenticated/', $titleOnlyL)) {
        foreach ($targets as $t) {
            $run = $invoke($t, '1');
            if ($run['runtime_error'] !== '') {
                $anyRuntimeErr = true;
                continue;
            }
            if ($run['blocked'] !== '' || !empty($run['guards'])) {
                $anyBlocked = true;
                continue;
            }
            if (!empty($run['mutations']) || $run['observed_writes'] > 0) {
                echo "Direct PHP execution proved unauthenticated state mutation via {$t['label']}\n";
                echo "VERIFORGE_POC_VERDICT:PROVEN:{$expected}\n";
                exit(0);
            }
        }
    }

    if ($anyBlocked) {
        echo "Direct PHP execution blocked by WordPress capability, nonce, or permission_callback guard.\n";
        echo "VERIFORGE_POC_VERDICT:UNPROVEN:blocked_by_auth_or_nonce_guard\n";
        exit(10);
    }
    if ($anyGuarded) {
        echo "Direct PHP execution completed without triggering sink (sanitized, prepared, or escaped).\n";
        echo "VERIFORGE_POC_VERDICT:UNPROVEN:guarded_in_php_runtime\n";
        exit(10);
    }
    if ($anyRuntimeErr) {
        echo "Direct PHP execution encountered a runtime error before sink verification.\n";
        echo "VERIFORGE_POC_VERDICT:INCONCLUSIVE:php_handler_runtime_error\n";
        exit(20);
    }
    echo "VERIFORGE_POC_VERDICT:UNPROVEN:exploit_condition_not_reproduced_in_php\n";
    exit(10);
})('%s');
`, phpEscapedJSON)
}
