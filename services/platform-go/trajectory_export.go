package main

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/sieralabs/veriforge/services/platform-go/outcomebank"
	"github.com/sieralabs/veriforge/services/platform-go/trajectories"
)

const trajectoriesSourceGitHubApp = trajectories.SourceGitHubApp

const trajectoriesSourcePocProver = trajectories.SourcePocProver

const trajectoriesSourcePatchLoop = trajectories.SourcePatchLoop

func trajectorySourceForOutcome(source outcomebank.Source) trajectories.Source {
	if source == outcomebank.SourceGitHubApp {
		return trajectories.SourceGitHubApp
	}
	return trajectories.SourceOutcome
}

const (
	defaultTrajectoryExportLimit = 500
	maxTrajectoryExportLimit     = 1000
)

type trajectoryBankService struct {
	store                  *trajectories.Store
	persistenceUnavailable bool
	authorizer             *Authorizer
	now                    func() time.Time
}

func newTrajectoryStoreFromEnv() (*trajectories.Store, bool) {
	cfg := trajectories.StoreConfigFromEnv(os.Getenv)
	store, err := trajectories.OpenStore(cfg)
	if err != nil {
		// Fail-open: trajectory recording never blocks proofs or outcomes.
		log.Printf("veriforge platform: trajectory bank store open failed (%s), falling back to fail-open in-memory store: %s",
			sanitizeForLog(cfg.Path), sanitizeForLog(err.Error()))
		fallbackCfg := cfg
		fallbackCfg.Path = ""
		fallback, fbErr := trajectories.OpenStore(fallbackCfg)
		if fbErr != nil {
			log.Printf("veriforge platform: trajectory bank in-memory fallback failed: %s", sanitizeForLog(fbErr.Error()))
			return nil, cfg.Path != ""
		}
		return fallback, true
	}
	// An intentional in-memory store (no configured path) is volatile too:
	// the export header must never claim durability it does not have.
	return store, cfg.Path == ""
}

func newTrajectoryBankService(store *trajectories.Store, persistenceUnavailable bool, authorizer *Authorizer) *trajectoryBankService {
	return &trajectoryBankService{
		store:                  store,
		persistenceUnavailable: persistenceUnavailable,
		authorizer:             authorizer,
		now:                    func() time.Time { return time.Now().UTC() },
	}
}

// record is the fail-open auto-record path. A storage failure is logged
// and never blocks the caller's primary result.
func (s *trajectoryBankService) record(rec trajectories.Record) {
	if s == nil || s.store == nil {
		return
	}
	if rec.CreatedAt.IsZero() && s.now != nil {
		rec.CreatedAt = s.now().UTC()
	}
	if _, err := s.store.Record(rec); err != nil {
		log.Printf("veriforge platform: trajectory record failed (fail-open): %s", sanitizeForLog(err.Error()))
	}
}

func trajectoryTargetSlice(jobID, repository string, finding AuditFinding) trajectories.TargetSlice {
	return trajectories.TargetSlice{
		FindingFingerprint: outcomebank.HashFindingFingerprint(jobID, finding.File, finding.Line, finding.Title),
		Category:           hardNegativeCategory(finding.Category),
		Language:           hardNegativeLanguage(finding),
		PatternIDs:         hardNegativePatternIDs(finding.PatternHintIDs),
		RepoHash:           outcomebank.HashActor("repo", strings.ToLower(strings.TrimSpace(repository))),
	}
}

// recordFromPoc records one completed sandbox proof as a structured
// trajectory. Caller-supplied replacement files never reach this path.
func (s *trajectoryBankService) recordFromPoc(
	jobID, repository string,
	finding AuditFinding,
	verdict, execMode string,
	markerMatched bool,
	evidenceHash string,
	exitCode *int,
	timedOut bool,
	durationMs int64,
	source trajectories.Source,
) {
	label := trajectories.Label(verdict)
	if !trajectories.ValidLabels[label] {
		return
	}
	sandboxStatus := "completed"
	if timedOut {
		sandboxStatus = "timed_out"
	}
	s.record(trajectories.Record{
		TargetSlice: trajectoryTargetSlice(jobID, repository, finding),
		Label:       label,
		Steps: []trajectories.Step{
			{Seq: 1, Kind: "audit_finding", Status: "selected"},
			{Seq: 2, Kind: "poc_harness", Status: "generated", DetailCode: trajectories.SlugifyDetail(execMode)},
			{Seq: 3, Kind: "sandbox_execution", Status: sandboxStatus, DetailCode: "e2b", DurationMs: durationMs},
			{Seq: 4, Kind: "verdict_evaluated", Status: "completed", DetailCode: trajectories.SlugifyDetail(verdict)},
		},
		VerificationProof: trajectories.VerificationProof{
			CanaryMatched: markerMatched,
			EvidenceHash:  evidenceHash,
			SandboxMode:   "e2b",
			Verdict:       verdict,
			ExitCode:      exitCode,
			TimedOut:      timedOut,
		},
		Source:  source,
		HeldOut: false,
	})
}

// recordFromOutcome records a rejected / false-positive disposition.
func (s *trajectoryBankService) recordFromOutcome(fingerprint, category, language string, patternIDs []string, outcome outcomebank.Outcome, repoHash string, source trajectories.Source) {
	var label trajectories.Label
	switch outcome {
	case outcomebank.OutcomeRejected:
		label = trajectories.LabelRejected
	case outcomebank.OutcomeFalsePositive:
		label = trajectories.LabelFalsePositive
	default:
		return
	}
	if !outcomebank.IsSHA256Hex(repoHash) {
		repoHash = outcomebank.HashActor("repo", "unknown")
	}
	s.record(trajectories.Record{
		TargetSlice: trajectories.TargetSlice{
			FindingFingerprint: fingerprint,
			Category:           hardNegativeCategory(category),
			Language:           language,
			PatternIDs:         hardNegativePatternIDs(patternIDs),
			RepoHash:           repoHash,
		},
		Label: label,
		Steps: []trajectories.Step{
			{Seq: 1, Kind: "outcome_disposition", Status: "recorded", DetailCode: string(label)},
		},
		VerificationProof: trajectories.VerificationProof{
			CanaryMatched: false,
			EvidenceHash:  sha256Hex("veriforge:trajectory-outcome:v1:" + fingerprint + ":" + string(outcome)),
			SandboxMode:   "none",
			Verdict:       string(label),
			ExitCode:      nil,
			TimedOut:      false,
		},
		Source:  source,
		HeldOut: false,
	})
}

// exportHandler serves the internal-only JSONL trajectory export. Only a
// platform bearer principal with the owner or operator role may export,
// and only trajectories for that principal's bound repository. Personal
// API keys and dashboard sessions are not internal credentials and are
// rejected. Unauthenticated calls return 401.
func (s *trajectoryBankService) exportHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		// Defense in depth with the nginx operator-listener rule: a
		// request marked as public ingress never reaches the export,
		// even with a valid internal credential.
		if strings.TrimSpace(r.Header.Get("X-Veriforge-Public-Ingress")) == "1" {
			writeError(w, http.StatusNotFound, "not_found", "not found")
			return
		}
		if s.authorizer == nil {
			writeError(w, http.StatusServiceUnavailable, "trajectory_export_unavailable", "trajectory export authentication is unavailable")
			return
		}
		principal, ok := s.authorizer.Authenticate(r)
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "internal platform authentication required")
			return
		}
		if principal.Role != RoleOwner && principal.Role != RoleOperator {
			writeDenied(w)
			return
		}
		limit := defaultTrajectoryExportLimit
		if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
			parsed, err := strconv.Atoi(raw)
			if err != nil || parsed < 1 || parsed > maxTrajectoryExportLimit {
				writeError(w, http.StatusBadRequest, "invalid_limit", "limit must be an integer between 1 and 1000")
				return
			}
			limit = parsed
		}
		if s.store == nil {
			writeError(w, http.StatusServiceUnavailable, "trajectory_export_unavailable", "trajectory bank storage is unavailable")
			return
		}
		repoHash := outcomebank.HashActor("repo", strings.ToLower(strings.TrimSpace(principal.Repository)))
		records := s.store.Snapshot(repoHash, limit)

		// Build the full JSONL body first so the count header always
		// matches the lines actually written.
		var body bytes.Buffer
		encoder := json.NewEncoder(&body)
		written := 0
		for _, rec := range records {
			if rec.HeldOut {
				continue
			}
			line, err := json.Marshal(rec)
			if err != nil {
				continue
			}
			// Defense in depth: records carry hashes and slugs only, but
			// every exported line still passes secret redaction.
			redacted := redactSecretsInText(string(line))
			var roundTrip trajectories.Record
			if err := json.Unmarshal([]byte(redacted), &roundTrip); err != nil {
				continue
			}
			if err := encoder.Encode(roundTrip); err != nil {
				continue
			}
			written++
		}
		persistence := "durable"
		if s.persistenceUnavailable {
			persistence = "volatile"
		}
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.Header().Set("X-Veriforge-Trajectory-Persistence", persistence)
		w.Header().Set("X-Veriforge-Trajectory-Count", strconv.Itoa(written))
		w.WriteHeader(http.StatusOK)
		if _, err := w.Write(body.Bytes()); err != nil {
			log.Printf("veriforge platform: trajectory export write failed: %s", sanitizeForLog(err.Error()))
		}
	}
}
