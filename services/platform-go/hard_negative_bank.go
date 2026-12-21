package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sieralabs/veriforge/services/platform-go/bugbank"
	"github.com/sieralabs/veriforge/services/platform-go/hardnegatives"
	"github.com/sieralabs/veriforge/services/platform-go/outcomebank"
)

const (
	maxHardNegativeBodyBytes      int64 = 8 << 10 // 8 KiB: metadata-only, never accepts source code
	defaultHardNegativeRateLimit        = 120
	defaultHardNegativeRateWindow       = time.Hour
)

const hardNegativeSourcePocProver = hardnegatives.SourcePocProver

const hardnegativesSourceGitHubApp = hardnegatives.SourceGitHubApp

func hardNegativeSourceForOutcome(source outcomebank.Source) hardnegatives.Source {
	if source == outcomebank.SourceGitHubApp {
		return hardnegatives.SourceGitHubApp
	}
	return hardnegatives.SourceOutcome
}

type hardNegativeSubmitRequest struct {
	FindingFingerprint string   `json:"finding_fingerprint"`
	Category           string   `json:"category,omitempty"`
	Language           string   `json:"language,omitempty"`
	PatternIDs         []string `json:"pattern_ids,omitempty"`
	Verdict            string   `json:"verdict"`
	Reason             string   `json:"reason,omitempty"`
	Repo               string   `json:"repo,omitempty"`
	RepoHash           string   `json:"repo_hash,omitempty"`
}

type hardNegativeSubmitResponse struct {
	ID                 string         `json:"id"`
	Updated            bool           `json:"updated"`
	FindingFingerprint string         `json:"finding_fingerprint"`
	Category           string         `json:"category"`
	Language           string         `json:"language"`
	PatternIDs         []string       `json:"pattern_ids,omitempty"`
	Verdict            string         `json:"verdict"`
	Reason             string         `json:"reason"`
	Observations       int            `json:"observations"`
	Timestamp          string         `json:"timestamp"`
	RateLimit          openRateStatus `json:"rate_limit"`
}

type hardNegativeStatsResponse struct {
	hardnegatives.AggregateStats
	GeneratedAt string `json:"generated_at"`
	Note        string `json:"note"`
}

type hardNegativeBankService struct {
	store *hardnegatives.Store
	// persistenceUnavailable is true when a configured durable store
	// failed to open and the service fell back to volatile in-memory
	// storage. Auto-recording stays fail-open, but explicit submissions
	// must not be acknowledged as durable in that state.
	persistenceUnavailable bool
	outcomes               *outcomeBankService
	limiter                *ipRateLimiter
	allowlist              *ipAllowlist
	now                    func() time.Time
}

func newHardNegativeStoreFromEnv() (*hardnegatives.Store, bool) {
	cfg := hardnegatives.StoreConfigFromEnv(mergevetGetenv)
	store, err := hardnegatives.OpenStore(cfg)
	if err != nil {
		// Fail-open so a storage issue never blocks reviews, proofs, or
		// outcome recording.
		log.Printf("veriforge platform: hard-negative bank store open failed (%s), falling back to fail-open in-memory store: %s",
			sanitizeForLog(cfg.Path), sanitizeForLog(err.Error()))
		fallbackCfg := cfg
		fallbackCfg.Path = ""
		fallback, fbErr := hardnegatives.OpenStore(fallbackCfg)
		if fbErr != nil {
			log.Printf("veriforge platform: hard-negative bank in-memory fallback failed: %s", sanitizeForLog(fbErr.Error()))
			return nil, cfg.Path != ""
		}
		return fallback, cfg.Path != ""
	}
	return store, false
}

func hardNegativeRateLimitFromEnv() (int, time.Duration) {
	limit := defaultHardNegativeRateLimit
	if raw := strings.TrimSpace(mergevetGetenv("VERIFORGE_HARD_NEGATIVE_RATE_LIMIT")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed >= 1 && parsed <= 10000 {
			limit = parsed
		}
	}
	window := defaultHardNegativeRateWindow
	if raw := strings.TrimSpace(mergevetGetenv("VERIFORGE_HARD_NEGATIVE_RATE_WINDOW")); raw != "" {
		if parsed, err := time.ParseDuration(raw); err == nil && parsed >= time.Second && parsed <= 24*time.Hour {
			window = parsed
		}
	}
	return limit, window
}

func newHardNegativeBankService(store *hardnegatives.Store, persistenceUnavailable bool, outcomes *outcomeBankService) *hardNegativeBankService {
	limit, window := hardNegativeRateLimitFromEnv()
	return &hardNegativeBankService{
		store:                  store,
		persistenceUnavailable: persistenceUnavailable,
		outcomes:               outcomes,
		limiter:                newIPRateLimiter(limit, window),
		allowlist:              openRateAllowlistFromEnv(),
		now:                    func() time.Time { return time.Now().UTC() },
	}
}

func (s *hardNegativeBankService) aggregateStats() hardnegatives.AggregateStats {
	if s == nil || s.store == nil {
		return (*hardnegatives.Store)(nil).AggregateStats()
	}
	return s.store.AggregateStats()
}

func (s *hardNegativeBankService) statsHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		now := time.Now().UTC()
		if s != nil && s.now != nil {
			now = s.now().UTC()
		}
		writeJSON(w, http.StatusOK, hardNegativeStatsResponse{
			AggregateStats: s.aggregateStats(),
			GeneratedAt:    now.Format(time.RFC3339),
			Note:           "Aggregate counts only. No source code, finding text, fingerprints, repositories, or user identifiers are ever published.",
		})
	}
}

// record is the fail-open auto-record path shared by the PoC prover, the
// patch loop, and outcome dispositions. A storage failure is logged and
// never blocks the caller's primary result.
func (s *hardNegativeBankService) record(rec hardnegatives.Record) {
	if s == nil || s.store == nil {
		return
	}
	if rec.Timestamp.IsZero() && s.now != nil {
		rec.Timestamp = s.now().UTC()
	}
	if _, _, err := s.store.Record(rec); err != nil {
		log.Printf("veriforge platform: hard-negative record failed (fail-open): %s", sanitizeForLog(err.Error()))
	}
}

func hardNegativeCategory(raw string) string {
	if category, ok := outcomebank.NormalizeCategory(raw); ok {
		return category
	}
	return "uncategorized"
}

func hardNegativeLanguage(finding AuditFinding) string {
	if strings.HasSuffix(strings.ToLower(finding.File), ".php") ||
		strings.HasSuffix(strings.ToLower(finding.File), ".phtml") ||
		strings.HasSuffix(strings.ToLower(finding.File), ".inc") {
		return "PHP"
	}
	if derived, ok := bugbank.LanguageFromPath(finding.File); ok && outcomebank.ValidLanguages[derived] {
		return derived
	}
	return "Other"
}

func hardNegativePatternIDs(raw []string) []string {
	normalized, err := outcomebank.NormalizePatternIDs(raw)
	if err != nil {
		return nil
	}
	return normalized
}

// recordFromPoc auto-records an unproven or inconclusive sandbox proof.
// Proven verdicts and infrastructure failures never reach this path.
func (s *hardNegativeBankService) recordFromPoc(jobID, repository string, finding AuditFinding, verdict string, source hardnegatives.Source) {
	v, ok := hardnegatives.NormalizeVerdict(verdict)
	if !ok || (v != hardnegatives.VerdictUnproven && v != hardnegatives.VerdictInconclusive) {
		return
	}
	s.record(hardnegatives.Record{
		FindingFingerprint: outcomebank.HashFindingFingerprint(jobID, finding.File, finding.Line, finding.Title),
		Category:           hardNegativeCategory(finding.Category),
		Language:           hardNegativeLanguage(finding),
		PatternIDs:         hardNegativePatternIDs(finding.PatternHintIDs),
		Verdict:            v,
		Reason:             hardnegatives.DefaultReason(v),
		RepoHash:           outcomebank.HashActor("repo", strings.ToLower(strings.TrimSpace(repository))),
		Source:             source,
	})
}

// recordFromOutcome auto-records a rejected or false-positive disposition.
func (s *hardNegativeBankService) recordFromOutcome(fingerprint, category, language string, patternIDs []string, outcome outcomebank.Outcome, repoHash string, source hardnegatives.Source) {
	var v hardnegatives.Verdict
	switch outcome {
	case outcomebank.OutcomeRejected:
		v = hardnegatives.VerdictRejected
	case outcomebank.OutcomeFalsePositive:
		v = hardnegatives.VerdictFalsePositive
	default:
		return
	}
	if !outcomebank.IsSHA256Hex(repoHash) {
		repoHash = outcomebank.HashActor("repo", "unknown")
	}
	s.record(hardnegatives.Record{
		FindingFingerprint: fingerprint,
		Category:           hardNegativeCategory(category),
		Language:           language,
		PatternIDs:         hardNegativePatternIDs(patternIDs),
		Verdict:            v,
		Reason:             hardnegatives.DefaultReason(v),
		RepoHash:           repoHash,
		Source:             source,
	})
}

func decodeHardNegativeSubmitRequest(w http.ResponseWriter, r *http.Request) (hardNegativeSubmitRequest, error) {
	var req hardNegativeSubmitRequest
	if r.ContentLength > maxHardNegativeBodyBytes {
		return req, &http.MaxBytesError{Limit: maxHardNegativeBodyBytes}
	}
	body := bufio.NewReader(http.MaxBytesReader(w, r.Body, maxHardNegativeBodyBytes))
	decoder := json.NewDecoder(body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		return req, err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return req, errors.New("request body must contain a single JSON object")
	}
	return req, nil
}

func (s *hardNegativeBankService) submitHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if s.outcomes == nil {
			writeError(w, http.StatusServiceUnavailable, "hard_negative_bank_unavailable", "hard-negative bank authentication is unavailable")
			return
		}
		actor, ok := s.outcomes.authenticateOutcomeRequest(w, r)
		if !ok {
			return
		}
		if s.store == nil || s.persistenceUnavailable {
			writeError(w, http.StatusServiceUnavailable, "hard_negative_bank_unavailable", "hard-negative bank durable storage is unavailable")
			return
		}

		trustForwarded := trustForwardedHeaders()
		ip, loopbackProxy := clientIPAndLoopbackProxy(r, trustForwarded)
		untrustedFwd := hasUntrustedForwardedHeaders(r, trustForwarded)
		bypass := !untrustedFwd && s.allowlist != nil && (s.allowlist.contains(ip) || (loopbackProxy != "" && s.allowlist.contains(loopbackProxy)))
		var rateStatus openRateStatus
		if bypass {
			rateStatus = s.limiter.unlimitedStatus()
		} else {
			allowed, status, _, _ := s.limiter.allowWithCharge(actor.rateKey)
			rateStatus = status
			if !allowed {
				retryAfter := int(time.Until(status.ResetAt).Seconds())
				if retryAfter < 1 {
					retryAfter = 1
				}
				w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
				writeError(w, http.StatusTooManyRequests, "rate_limit_exceeded", "hard-negative feedback rate limit exceeded")
				return
			}
		}

		req, err := decodeHardNegativeSubmitRequest(w, r)
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "hard-negative payload exceeds 8 KiB metadata-only limit")
				return
			}
			writeError(w, http.StatusBadRequest, "invalid_hard_negative_request", "invalid hard-negative payload; only metadata fields are accepted (no source code)")
			return
		}

		fingerprint := strings.ToLower(strings.TrimSpace(req.FindingFingerprint))
		if !outcomebank.IsSHA256Hex(fingerprint) {
			writeError(w, http.StatusBadRequest, "invalid_finding_fingerprint", "finding_fingerprint must be a 64-character lowercase SHA-256 hex digest")
			return
		}
		verdict, ok := hardnegatives.NormalizeVerdict(req.Verdict)
		if !ok {
			writeError(w, http.StatusBadRequest, "invalid_verdict", "verdict must be one of unproven, inconclusive, rejected, or false_positive")
			return
		}
		reason, ok := hardnegatives.NormalizeReason(req.Reason, verdict)
		if !ok {
			writeError(w, http.StatusBadRequest, "invalid_reason", "reason must be a bounded lowercase slug (letters, digits, underscores)")
			return
		}
		category, ok := outcomebank.NormalizeCategory(req.Category)
		if !ok {
			writeError(w, http.StatusBadRequest, "invalid_category", "category must be a supported Veriforge taxonomy label")
			return
		}
		language, ok := outcomebank.NormalizeLanguage(req.Language)
		if !ok {
			writeError(w, http.StatusBadRequest, "invalid_language", "language is not in the supported Veriforge language set")
			return
		}
		patternIDs, err := outcomebank.NormalizePatternIDs(req.PatternIDs)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_pattern_ids", err.Error())
			return
		}

		// Raw repository names are hashed server-side and never persisted.
		repoHash := outcomebank.HashActor(actor.actorKind, actor.actorRaw)
		if rawRepoHash := strings.ToLower(strings.TrimSpace(req.RepoHash)); rawRepoHash != "" {
			if !outcomebank.IsSHA256Hex(rawRepoHash) {
				writeError(w, http.StatusBadRequest, "invalid_repo_hash", "repo_hash must be a 64-character lowercase SHA-256 hex digest")
				return
			}
			repoHash = outcomebank.HashActor("scoped_repo_hash", actor.actorKind+":"+actor.actorRaw+":"+rawRepoHash)
		} else if repo := strings.TrimSpace(req.Repo); repo != "" {
			if !repoFullNamePattern.MatchString(repo) || len(repo) > maxUserRepoFullNameChars {
				writeError(w, http.StatusBadRequest, "invalid_repo", "repo must match owner/repo")
				return
			}
			repoHash = outcomebank.HashActor("repo", strings.ToLower(repo))
		}

		now := time.Now().UTC()
		if s.now != nil {
			now = s.now().UTC()
		}
		stored, updated, err := s.store.Record(hardnegatives.Record{
			FindingFingerprint: fingerprint,
			Category:           category,
			Language:           language,
			PatternIDs:         patternIDs,
			Verdict:            verdict,
			Reason:             reason,
			RepoHash:           repoHash,
			Source:             hardnegatives.SourceAPI,
			Timestamp:          now,
		})
		if err != nil {
			log.Printf("veriforge platform: failed to persist hard-negative record: %s", sanitizeForLog(err.Error()))
			writeError(w, http.StatusServiceUnavailable, "hard_negative_persist_failed", "hard negative could not be durably stored")
			return
		}

		statusCode := http.StatusCreated
		if updated {
			statusCode = http.StatusOK
		}
		writeJSON(w, statusCode, hardNegativeSubmitResponse{
			ID:                 stored.ID,
			Updated:            updated,
			FindingFingerprint: stored.FindingFingerprint,
			Category:           stored.Category,
			Language:           stored.Language,
			PatternIDs:         stored.PatternIDs,
			Verdict:            string(stored.Verdict),
			Reason:             stored.Reason,
			Observations:       stored.Observations,
			Timestamp:          stored.Timestamp.UTC().Format(time.RFC3339),
			RateLimit:          rateStatus,
		})
	}
}
