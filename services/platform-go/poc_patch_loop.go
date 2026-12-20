package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/sieralabs/veriforge/services/platform-go/hardnegatives"
	"github.com/sieralabs/veriforge/services/platform-go/trajectories"
)

const (
	maxPocPatchLoopBodyBytes     int64 = 8 << 20 // 8 MiB across original + patch iterations
	defaultPocPatchMaxIterations       = 5
	hardCapPocPatchIterations          = 8
)

type pocPatchIteration struct {
	Files []ReviewContentItem `json:"files"`
}

type pocPatchLoopRequest struct {
	FindingID       string              `json:"finding_id,omitempty"`
	FindingIndex    *int                `json:"finding_index,omitempty"`
	Language        string              `json:"language,omitempty"`
	Files           []ReviewContentItem `json:"files,omitempty"`
	MaxIterations   *int                `json:"max_iterations,omitempty"`
	PatchIterations []pocPatchIteration `json:"patch_iterations"`
}

type pocPatchRunSummary struct {
	Verdict       string `json:"verdict"`
	VerdictReason string `json:"verdict_reason"`
	MarkerMatched bool   `json:"marker_matched"`
	EvidenceHash  string `json:"evidence_hash"`
	Language      string `json:"language"`
	ExecutionMode string `json:"execution_mode"`
	ExitCode      *int   `json:"exit_code"`
	TimedOut      bool   `json:"timed_out"`
	DurationMs    int64  `json:"duration_ms"`
}

type pocPatchAttempt struct {
	Iteration int `json:"iteration"`
	pocPatchRunSummary
}

type pocPatchLoopResult struct {
	ProofID        string             `json:"proof_id"`
	JobID          string             `json:"job_id"`
	FindingID      string             `json:"finding_id"`
	Verdict        string             `json:"verdict"`
	VerdictReason  string             `json:"verdict_reason"`
	IterationsUsed int                `json:"iterations_used"`
	MaxIterations  int                `json:"max_iterations"`
	Before         pocPatchRunSummary `json:"before"`
	Attempts       []pocPatchAttempt  `json:"attempts"`
	SandboxRuntime string             `json:"sandbox_runtime"`
	RateLimit      openRateStatus     `json:"rate_limit"`
	CreatedAt      string             `json:"created_at"`
}

func decodePocPatchLoopRequest(w http.ResponseWriter, r *http.Request) (pocPatchLoopRequest, int, error) {
	var req pocPatchLoopRequest
	if r.ContentLength > maxPocPatchLoopBodyBytes {
		return req, 0, &http.MaxBytesError{Limit: maxPocPatchLoopBodyBytes}
	}
	body := bufio.NewReader(http.MaxBytesReader(w, r.Body, maxPocPatchLoopBodyBytes))
	decoder := json.NewDecoder(body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		return req, 0, err
	}
	if err := rejectTrailingJSON(decoder.Buffered(), body); err != nil {
		return req, 0, err
	}
	req.FindingID = strings.TrimSpace(req.FindingID)
	req.Language = strings.ToLower(strings.TrimSpace(req.Language))
	if err := validatePocFindingSelection(req.FindingID, req.FindingIndex, req.Language); err != nil {
		return req, 0, err
	}
	if err := validatePocFileSet(req.Files); err != nil {
		return req, 0, err
	}
	maxIterations := defaultPocPatchMaxIterations
	if req.MaxIterations != nil {
		maxIterations = *req.MaxIterations
	}
	if maxIterations < 1 || maxIterations > hardCapPocPatchIterations {
		return req, 0, fmt.Errorf("max_iterations must be between 1 and %d", hardCapPocPatchIterations)
	}
	if len(req.PatchIterations) == 0 {
		return req, 0, errors.New("patch_iterations must contain at least one candidate patch")
	}
	if len(req.PatchIterations) > hardCapPocPatchIterations {
		return req, 0, fmt.Errorf("patch_iterations must contain at most %d candidate patches", hardCapPocPatchIterations)
	}
	for i, iteration := range req.PatchIterations {
		if len(iteration.Files) == 0 {
			return req, 0, fmt.Errorf("patch_iterations[%d].files must contain at least one patched file", i)
		}
		if err := validatePocFileSet(iteration.Files); err != nil {
			return req, 0, fmt.Errorf("patch_iterations[%d]: %w", i, err)
		}
	}
	return req, maxIterations, nil
}

// mergePatchFiles overlays one candidate patch onto a copy of the original
// bundle. The original bundle and the stored audit contents are never
// mutated; patches exist only inside the sandbox workspace copy.
func mergePatchFiles(original, patch []ReviewContentItem) []ReviewContentItem {
	merged := make([]ReviewContentItem, 0, len(original)+len(patch))
	index := make(map[string]int, len(original)+len(patch))
	for _, f := range original {
		index[f.Path] = len(merged)
		merged = append(merged, f)
	}
	for _, f := range patch {
		if i, exists := index[f.Path]; exists {
			merged[i] = f
			continue
		}
		index[f.Path] = len(merged)
		merged = append(merged, f)
	}
	return merged
}

type pocRunOutcome struct {
	summary pocPatchRunSummary
	// probeCompleted is true only when the harness emitted an explicit
	// verdict marker, proving the probe actually ran to completion. An
	// exit code alone (e.g. a target calling exit(10) during load) is
	// not completion evidence and must never verify a patch.
	probeCompleted bool
}

// runPocOnce executes one bounded PoC harness run exclusively inside the
// E2B sandbox broker and evaluates the per-run canary verdict.
func (s *pocProverService) runPocOnce(ctx context.Context, finding AuditFinding, bundleFiles []ReviewContentItem, language string) (pocRunOutcome, error) {
	canary, err := generatePocCanary()
	if err != nil {
		return pocRunOutcome{}, fmt.Errorf("generate proof canary: %w", err)
	}
	lang, entrypoint, execMode, _, sandboxFiles, buildErr := buildPocSandboxPayload(finding, bundleFiles, language, canary)
	if buildErr != nil {
		return pocRunOutcome{}, &pocTargetError{err: buildErr}
	}
	sbxResp, sbxStatus, sbxErr := s.executeInE2BSandbox(ctx, lang, entrypoint, sandboxFiles)
	if sbxErr != nil {
		return pocRunOutcome{}, &pocSandboxError{status: sbxStatus, err: sbxErr}
	}
	verdict, reason, markerMatched := evaluatePocSandboxOutcome(sbxResp, canary)
	probeCompleted := pocVerdictLineRe.MatchString(sbxResp.Stdout)
	redactedStdout := truncateUTF8Runes(redactSecretsInText(sbxResp.Stdout), maxPocOutputChars, "\n...[truncated]")
	redactedStderr := truncateUTF8Runes(redactSecretsInText(sbxResp.Stderr), maxPocOutputChars, "\n...[truncated]")
	exitVal := -1
	if sbxResp.ExitCode != nil {
		exitVal = *sbxResp.ExitCode
	}
	evHash := sha256Hex(fmt.Sprintf("veriforge:poc-evidence:v1:%s\x00%d\x00%s\x00%s", verdict, exitVal, redactedStdout, redactedStderr))
	return pocRunOutcome{probeCompleted: probeCompleted, summary: pocPatchRunSummary{
		Verdict:       verdict,
		VerdictReason: reason,
		MarkerMatched: markerMatched,
		EvidenceHash:  evHash,
		Language:      lang,
		ExecutionMode: execMode,
		ExitCode:      sbxResp.ExitCode,
		TimedOut:      sbxResp.TimedOut,
		DurationMs:    sbxResp.DurationMs,
	}}, nil
}

type pocTargetError struct{ err error }

func (e *pocTargetError) Error() string { return e.err.Error() }

type pocSandboxError struct {
	status int
	err    error
}

func (e *pocSandboxError) Error() string { return e.err.Error() }

// patchProveHandler runs the fail-before / pass-after patch verification
// loop: the exploit must reproduce with a real per-run canary on the
// original code, then the canary must be absent (verdict unproven) on a
// patched sandbox copy. Iterations are capped (default 5, hard cap 8).
// Everything executes exclusively inside E2B; when the sandbox is
// unavailable the endpoint fails closed with 503 and verdict unproven.
func (s *pocProverService) patchProveHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")

		if s.audits == nil {
			s.writeUnavailable(w, "audit_service_unavailable", "audit service is unavailable")
			return
		}
		actor, ok := s.audits.authenticateAuditRequest(w, r)
		if !ok {
			return
		}
		jobID := strings.TrimSpace(r.PathValue("job_id"))
		if !auditJobIDPattern.MatchString(jobID) {
			writeError(w, http.StatusNotFound, "job_not_found", "audit job not found")
			return
		}
		rec, found := s.audits.loadRecord(jobID)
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

		req, maxIterations, err := decodePocPatchLoopRequest(w, r)
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				r.Body = http.NoBody
				writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "PoC patch loop request exceeds 8 MiB maximum size")
				return
			}
			r.Body = http.NoBody
			writeError(w, http.StatusBadRequest, "invalid_patch_loop_request", redactSecretsInText(err.Error()))
			return
		}

		// Fail-closed immediately if the E2B sandbox is not configured.
		// Untrusted code is NEVER executed locally.
		if s.sandboxSocket == "" || s.sandboxClient == nil {
			s.writeUnavailable(w, "sandbox_unavailable", "E2B sandbox execution is not configured; verdict stays unproven")
			return
		}

		auditRes := s.audits.buildAuditResult(rec, s.limiter.unlimitedStatus())
		if auditRes.Status != StateCompleted {
			writeError(w, http.StatusConflict, "audit_not_completed", "audit job must complete before patch-verifying a finding")
			return
		}
		finding, ok := selectAuditFinding(auditRes.Findings, req.FindingID, req.FindingIndex)
		if !ok {
			writeError(w, http.StatusNotFound, "finding_not_found", "requested audit finding was not found")
			return
		}
		if finding.Category == structureCategory {
			writeError(w, http.StatusUnprocessableEntity, "finding_not_provable", "architecture structure findings are not eligible for sandbox PoC proof")
			return
		}

		originalFiles := req.Files
		if len(originalFiles) == 0 && s.audits.orchestrator != nil {
			if storedJob, exists := s.audits.orchestrator.job(scopedJobID(rec.JobID, rec.OrchestratorTenant)); exists {
				originalFiles = storedJob.Contents
			}
		}
		if len(originalFiles) == 0 {
			writeError(w, http.StatusBadRequest, "target_files_unavailable", "target source files are no longer retained for this audit job; supply files explicitly")
			return
		}
		auditedSource := len(req.Files) == 0

		// Every merged candidate workspace (plus the harness entrypoint)
		// must fit the sandbox file cap whole. A candidate that would be
		// silently truncated during staging is rejected up front instead
		// of being evaluated incomplete.
		for i, iteration := range req.PatchIterations {
			merged := mergePatchFiles(originalFiles, iteration.Files)
			if len(merged) > maxCodingFiles-1 {
				writeError(w, http.StatusBadRequest, "invalid_patch_loop_request",
					fmt.Sprintf("patch_iterations[%d] merged workspace has %d files; at most %d fit the sandbox alongside the harness", i, len(merged), maxCodingFiles-1))
				return
			}
			if err := validatePocFileSet(merged); err != nil {
				writeError(w, http.StatusBadRequest, "invalid_patch_loop_request",
					redactSecretsInText(fmt.Sprintf("patch_iterations[%d] merged workspace: %s", i, err.Error())))
				return
			}
		}
		if len(originalFiles) > maxCodingFiles-1 {
			writeError(w, http.StatusBadRequest, "invalid_patch_loop_request",
				fmt.Sprintf("original workspace has %d files; at most %d fit the sandbox alongside the harness", len(originalFiles), maxCodingFiles-1))
			return
		}

		proofID, err := generatePocID()
		if err != nil {
			s.writeUnavailable(w, "poc_unavailable", "could not allocate proof identifier")
			return
		}

		select {
		case s.slots <- struct{}{}:
			defer func() { <-s.slots }()
		default:
			w.Header().Set("Retry-After", "5")
			writeError(w, http.StatusTooManyRequests, "sandbox_busy", "E2B sandbox prover concurrency limit reached; retry shortly")
			return
		}
		rateStatus, allowed := s.checkRateLimit(w, r, "poc:"+actor.rateKey)
		if !allowed {
			return
		}

		failClosed := func(stage string, runErr error) {
			var targetErr *pocTargetError
			if errors.As(runErr, &targetErr) {
				writeError(w, http.StatusBadRequest, "invalid_poc_target", redactSecretsInText(targetErr.Error()))
				return
			}
			log.Printf("veriforge platform: E2B patch-loop sandbox unavailable for job %s finding %s stage %s: %s",
				sanitizeJobIDForLog(jobID), sanitizeForLog(finding.FindingID), stage, sanitizeForLog(runErr.Error()))
			s.writeUnavailable(w, "sandbox_unavailable", "E2B sandbox execution failed or is unavailable; verdict stays unproven")
		}

		// Fail-before: the exploit must reproduce on the original code.
		before, err := s.runPocOnce(r.Context(), finding, originalFiles, req.Language)
		if err != nil {
			failClosed("before", err)
			return
		}

		result := pocPatchLoopResult{
			ProofID:        proofID,
			JobID:          jobID,
			FindingID:      finding.FindingID,
			MaxIterations:  maxIterations,
			Before:         before.summary,
			Attempts:       []pocPatchAttempt{},
			SandboxRuntime: "e2b",
			RateLimit:      rateStatus,
			CreatedAt:      s.now().UTC().Format(time.RFC3339),
		}

		if before.summary.Verdict != PocVerdictProven {
			// Trap or inconclusive original: there is no reproduced
			// exploit to patch-verify, and no patch run can change that.
			result.Verdict = before.summary.Verdict
			if before.summary.Verdict == PocVerdictUnproven {
				result.VerdictReason = "Exploit did not reproduce on the original code, so no patch can be verified against it"
			} else {
				result.VerdictReason = "Exploit reproduction on the original code was inconclusive, so patch verification cannot proceed honestly"
			}
			if auditedSource {
				if s.hardNegatives != nil {
					s.hardNegatives.recordFromPoc(jobID, rec.Repository, finding, before.summary.Verdict, hardnegatives.SourcePatchLoop)
				}
				if s.trajectories != nil {
					s.trajectories.recordFromPoc(jobID, rec.Repository, finding, before.summary.Verdict, before.summary.ExecutionMode, before.summary.MarkerMatched, before.summary.EvidenceHash, before.summary.ExitCode, before.summary.TimedOut, before.summary.DurationMs, trajectoriesSourcePatchLoop)
				}
			}
			writeJSON(w, http.StatusOK, result)
			return
		}

		// Pass-after: try candidate patches on sandbox copies only, with a
		// fresh canary per run, until the canary is absent or the cap hits.
		iterations := min(maxIterations, len(req.PatchIterations))
		verified := false
		var lastAttempt *pocPatchAttempt
		for i := 0; i < iterations; i++ {
			patchedFiles := mergePatchFiles(originalFiles, req.PatchIterations[i].Files)
			after, runErr := s.runPocOnce(r.Context(), finding, patchedFiles, req.Language)
			if runErr != nil {
				failClosed(fmt.Sprintf("after_%d", i+1), runErr)
				return
			}
			attempt := pocPatchAttempt{Iteration: i + 1, pocPatchRunSummary: after.summary}
			if attempt.Verdict == PocVerdictUnproven && !after.probeCompleted {
				// The target terminated before the probe completed (no
				// harness verdict marker). That is inconclusive, never a
				// verified patch.
				attempt.Verdict = PocVerdictInconclusive
				attempt.VerdictReason = "Patched target terminated before the pass-after probe completed; the patch is not verified"
			}
			result.Attempts = append(result.Attempts, attempt)
			lastAttempt = &result.Attempts[len(result.Attempts)-1]
			if attempt.Verdict == PocVerdictUnproven && !attempt.MarkerMatched && after.probeCompleted {
				verified = true
				break
			}
		}
		result.IterationsUsed = len(result.Attempts)

		switch {
		case verified:
			result.Verdict = PocVerdictProven
			result.VerdictReason = "Exploit reproduced with a verified canary on the original code and was absent on the patched sandbox copy"
		case lastAttempt != nil && lastAttempt.Verdict == PocVerdictInconclusive:
			result.Verdict = PocVerdictInconclusive
			result.VerdictReason = "Patch attempts ended inconclusive inside the E2B sandbox; the patch is not verified"
		default:
			result.Verdict = PocVerdictUnproven
			result.VerdictReason = "Exploit still reproduced on every patched sandbox copy within the iteration cap; the patch is not verified"
		}

		if auditedSource && s.trajectories != nil && lastAttempt != nil {
			label := trajectories.LabelPatchFailed
			if verified {
				label = trajectories.LabelPatchVerified
			}
			steps := []trajectories.Step{
				{Seq: 1, Kind: "audit_finding", Status: "selected"},
				{Seq: 2, Kind: "fail_before", Status: "completed", DetailCode: "proven", DurationMs: before.summary.DurationMs},
			}
			for _, attempt := range result.Attempts {
				steps = append(steps, trajectories.Step{
					Seq:        len(steps) + 1,
					Kind:       "patch_iteration",
					Status:     "completed",
					DetailCode: trajectories.SlugifyDetail(attempt.Verdict),
					DurationMs: attempt.DurationMs,
				})
			}
			steps = append(steps, trajectories.Step{
				Seq:        len(steps) + 1,
				Kind:       "pass_after",
				Status:     "completed",
				DetailCode: trajectories.SlugifyDetail(result.Verdict),
			})
			s.trajectories.record(trajectories.Record{
				TargetSlice: trajectoryTargetSlice(jobID, rec.Repository, finding),
				Label:       label,
				Steps:       steps,
				VerificationProof: trajectories.VerificationProof{
					CanaryMatched: lastAttempt.MarkerMatched,
					EvidenceHash:  lastAttempt.EvidenceHash,
					SandboxMode:   "e2b",
					Verdict:       lastAttempt.Verdict,
					ExitCode:      lastAttempt.ExitCode,
					TimedOut:      lastAttempt.TimedOut,
				},
				Source:  trajectories.SourcePatchLoop,
				HeldOut: false,
			})
		}

		writeJSON(w, http.StatusOK, result)
	}
}
