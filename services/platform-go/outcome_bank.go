package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sieralabs/veriforge/services/platform-go/bugbank"
	"github.com/sieralabs/veriforge/services/platform-go/outcomebank"
)

const (
	maxOutcomeBodyBytes      int64 = 8 << 10 // 8 KiB: metadata-only, never accepts source code
	defaultOutcomeRateLimit        = 120
	defaultOutcomeRateWindow       = time.Hour
	maxOutcomeJobIDChars           = 128
	maxOutcomeFindingIndex         = 1000
)

type outcomeSubmitRequest struct {
	FindingFingerprint string   `json:"finding_fingerprint,omitempty"`
	JobID              string   `json:"job_id,omitempty"`
	FindingID          string   `json:"finding_id,omitempty"`
	FindingIndex       *int     `json:"finding_index,omitempty"`
	Outcome            string   `json:"outcome"`
	PatternIDs         []string `json:"pattern_ids,omitempty"`
	Category           string   `json:"category,omitempty"`
	Language           string   `json:"language,omitempty"`
	Repo               string   `json:"repo,omitempty"`
	ActorHash          string   `json:"actor_hash,omitempty"`
	Source             string   `json:"source,omitempty"`
}

type outcomeSubmitResponse struct {
	ID                  string              `json:"id"`
	Updated             bool                `json:"updated"`
	FindingFingerprint  string              `json:"finding_fingerprint"`
	Outcome             outcomebank.Outcome `json:"outcome"`
	ExternalDisposition string              `json:"external_disposition,omitempty"`
	PatternIDs          []string            `json:"pattern_ids,omitempty"`
	Category            string              `json:"category"`
	Language            string              `json:"language"`
	Source              outcomebank.Source  `json:"source"`
	Timestamp           string              `json:"timestamp"`
	RateLimit           openRateStatus      `json:"rate_limit"`
}

type outcomeStatsResponse struct {
	outcomebank.AggregateStats
	GeneratedAt string `json:"generated_at"`
	Note        string `json:"note"`
}

type outcomeBankService struct {
	store         *outcomebank.Store
	hardNegatives *hardNegativeBankService
	trajectories  *trajectoryBankService
	weightCfg     outcomebank.WeightConfig
	openReviews   *openReviewService
	audits        *auditService
	authorizer    *Authorizer
	userAccounts  *userAccountService
	limiter       *ipRateLimiter
	allowlist     *ipAllowlist
	now           func() time.Time
}

func (s *outcomeBankService) setHardNegatives(hardNegatives *hardNegativeBankService) {
	if s != nil {
		s.hardNegatives = hardNegatives
	}
}

func (s *outcomeBankService) setTrajectories(trajectories *trajectoryBankService) {
	if s != nil {
		s.trajectories = trajectories
	}
}

func (s *outcomeBankService) setAuditService(audits *auditService) {
	if s != nil {
		s.audits = audits
	}
}

func newOutcomeStoreFromEnv() *outcomebank.Store {
	cfg := outcomebank.StoreConfigFromEnv(mergevetGetenv)
	store, err := outcomebank.OpenStore(cfg)
	if err != nil {
		// Fail-open so a storage issue on outcome-bank.json never blocks
		// platform startup or code reviews.
		log.Printf("veriforge platform: outcome bank store open failed (%s), falling back to fail-open in-memory store: %s",
			sanitizeForLog(cfg.Path), sanitizeForLog(err.Error()))
		fallbackCfg := cfg
		fallbackCfg.Path = ""
		fallback, fbErr := outcomebank.OpenStore(fallbackCfg)
		if fbErr != nil {
			log.Printf("veriforge platform: outcome bank in-memory fallback failed: %s", sanitizeForLog(fbErr.Error()))
			return nil
		}
		return fallback
	}
	return store
}

func outcomeRateLimitFromEnv() (int, time.Duration) {
	limit := defaultOutcomeRateLimit
	if raw := strings.TrimSpace(mergevetGetenv("VERIFORGE_OUTCOME_RATE_LIMIT")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed >= 1 && parsed <= 10000 {
			limit = parsed
		}
	}
	window := defaultOutcomeRateWindow
	if raw := strings.TrimSpace(mergevetGetenv("VERIFORGE_OUTCOME_RATE_WINDOW")); raw != "" {
		if parsed, err := time.ParseDuration(raw); err == nil && parsed >= time.Second && parsed <= 24*time.Hour {
			window = parsed
		}
	}
	return limit, window
}

func newOutcomeBankService(
	store *outcomebank.Store,
	openReviews *openReviewService,
	authorizer *Authorizer,
	userAccounts *userAccountService,
) *outcomeBankService {
	limit, window := outcomeRateLimitFromEnv()
	return &outcomeBankService{
		store:        store,
		weightCfg:    outcomebank.WeightConfigFromEnv(mergevetGetenv),
		openReviews:  openReviews,
		authorizer:   authorizer,
		userAccounts: userAccounts,
		limiter:      newIPRateLimiter(limit, window),
		allowlist:    openRateAllowlistFromEnv(),
		now:          func() time.Time { return time.Now().UTC() },
	}
}

func (s *outcomeBankService) aggregateStats() outcomebank.AggregateStats {
	if s == nil || s.store == nil {
		return (*outcomebank.Store)(nil).AggregateStats(outcomebank.WeightConfigFromEnv(mergevetGetenv))
	}
	return s.store.AggregateStats(s.weightCfg)
}

func (s *outcomeBankService) patternWeightProvider() (bool, bugbank.OutcomeWeightProvider) {
	if s == nil || s.store == nil || !s.weightCfg.Enabled {
		return false, nil
	}
	store := s.store
	cfg := s.weightCfg
	return true, func(patternID string) float64 {
		return store.PatternWeight(patternID, cfg)
	}
}

func (s *outcomeBankService) statsHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		agg := s.aggregateStats()
		now := time.Now().UTC()
		if s != nil && s.now != nil {
			now = s.now().UTC()
		}
		writeJSON(w, http.StatusOK, outcomeStatsResponse{
			AggregateStats: agg,
			GeneratedAt:    now.Format(time.RFC3339),
			Note:           "Aggregate counts only. No source code, finding text, repositories, or user identifiers are ever published.",
		})
	}
}

type authenticatedOutcomeActor struct {
	actorKind     string
	actorRaw      string
	defaultSource outcomebank.Source
	rateKey       string
	// boundRepository is the platform principal's bound repository, used
	// as the repo-hash fallback so repo-less submissions stay exportable
	// under that repository. Empty for user/dashboard actors.
	boundRepository string
}

func (s *outcomeBankService) authenticateOutcomeRequest(w http.ResponseWriter, r *http.Request) (authenticatedOutcomeActor, bool) {
	// 1. Personal API key (Authorization: Bearer vf_live_...)
	if _, hasPersonalKey := parsePersonalAPIKeyHeader(r); hasPersonalKey {
		if s.openReviews == nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "personal API key authentication is unavailable")
			return authenticatedOutcomeActor{}, false
		}
		user, ok := s.openReviews.authenticatePersonalAPIKey(w, r, "review")
		if !ok {
			return authenticatedOutcomeActor{}, false
		}
		return authenticatedOutcomeActor{
			actorKind:     "user",
			actorRaw:      user.ID,
			defaultSource: outcomebank.SourceAPI,
			rateKey:       "user:" + user.ID,
		}, true
	}

	// 2. Platform bearer token (Authorization: Bearer <token>)
	if strings.TrimSpace(r.Header.Get("Authorization")) != "" {
		if s.authorizer != nil {
			if principal, ok := s.authorizer.Authenticate(r); ok {
				return authenticatedOutcomeActor{
					actorKind:       "tenant",
					actorRaw:        principal.TenantID + ":" + principal.ID,
					defaultSource:   outcomebank.SourceAPI,
					rateKey:         "tenant:" + principal.TenantID,
					boundRepository: principal.Repository,
				}, true
			}
		}
		writeError(w, http.StatusUnauthorized, "unauthorized", "invalid bearer credential")
		return authenticatedOutcomeActor{}, false
	}

	// 3. Dashboard session cookie (requires CSRF check)
	if _, err := r.Cookie(sessionCookieName); err == nil {
		if s.userAccounts == nil || s.userAccounts.initErr != nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "session authentication is unavailable")
			return authenticatedOutcomeActor{}, false
		}
		if !s.userAccounts.enforceCSRF(w, r, false) {
			return authenticatedOutcomeActor{}, false
		}
		profile, ok := s.userAccounts.requireSession(w, r)
		if !ok {
			return authenticatedOutcomeActor{}, false
		}
		return authenticatedOutcomeActor{
			actorKind:     "user",
			actorRaw:      profile.ID,
			defaultSource: outcomebank.SourceDashboard,
			rateKey:       "user:" + profile.ID,
		}, true
	}

	writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required (API key, bearer token, or dashboard session)")
	return authenticatedOutcomeActor{}, false
}

func decodeOutcomeSubmitRequest(w http.ResponseWriter, r *http.Request) (outcomeSubmitRequest, error) {
	var req outcomeSubmitRequest
	if r.ContentLength > maxOutcomeBodyBytes {
		return req, &http.MaxBytesError{Limit: maxOutcomeBodyBytes}
	}
	body := bufio.NewReader(http.MaxBytesReader(w, r.Body, maxOutcomeBodyBytes))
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

func (s *outcomeBankService) lookupOpenReviewJob(jobID string) (ReviewResult, bool) {
	if s.openReviews == nil || jobID == "" {
		return ReviewResult{}, false
	}
	if s.openReviews.orchestrator != nil {
		if res, _, _, ok := s.openReviews.orchestrator.openSnapshotOwned(jobID, openReviewTenant); ok {
			return res, true
		}
	}
	if s.openReviews.recorder != nil {
		if rec, ok, err := s.openReviews.recorder.snapshot(jobID); err == nil && ok {
			return ReviewResult{
				JobID:    rec.JobID,
				Status:   rec.Status,
				Findings: rec.Findings,
				BugBank:  rec.BugBank,
			}, true
		}
	}
	return ReviewResult{}, false
}

func (s *outcomeBankService) lookupAuditFinding(jobID, ownerKey, findingID string, findingIndex *int) (AuditFinding, bool) {
	if s.audits == nil || !auditJobIDPattern.MatchString(jobID) {
		return AuditFinding{}, false
	}
	rec, ok := s.audits.loadRecord(jobID)
	if !ok || rec.OwnerKey != ownerKey {
		return AuditFinding{}, false
	}
	res := s.audits.buildAuditResult(rec, s.limiter.unlimitedStatus())
	return selectAuditFinding(res.Findings, findingID, findingIndex)
}

func outcomeActorOwnerKey(actor authenticatedOutcomeActor) string {
	if actor.actorKind == "user" {
		return "user:" + actor.actorRaw
	}
	if actor.actorKind == "tenant" {
		if idx := strings.IndexByte(actor.actorRaw, ':'); idx > 0 {
			return "tenant:" + actor.actorRaw[:idx]
		}
		return "tenant:" + actor.actorRaw
	}
	return ""
}

func (s *outcomeBankService) externalSubmitHandler() http.HandlerFunc {
	return s.submitHandlerWithMode(true)
}

func (s *outcomeBankService) submitHandler() http.HandlerFunc {
	return s.submitHandlerWithMode(false)
}

func (s *outcomeBankService) submitHandlerWithMode(externalOnly bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")

		actor, ok := s.authenticateOutcomeRequest(w, r)
		if !ok {
			return
		}
		if s.store == nil {
			writeError(w, http.StatusServiceUnavailable, "outcome_bank_unavailable", "outcome bank storage is unavailable")
			return
		}

		// Reuse existing IP allowlist + sliding-window rate limiter semantics.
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
				writeError(w, http.StatusTooManyRequests, "rate_limit_exceeded", "outcome feedback rate limit exceeded")
				return
			}
		}

		req, err := decodeOutcomeSubmitRequest(w, r)
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "outcome payload exceeds 8 KiB metadata-only limit")
				return
			}
			writeError(w, http.StatusBadRequest, "invalid_outcome_request", "invalid outcome payload; only metadata fields are accepted (no source code)")
			return
		}

		source := actor.defaultSource
		if externalOnly {
			source = outcomebank.SourceExternal
		}
		if strings.TrimSpace(req.Source) != "" {
			parsedSrc, srcOK := outcomebank.NormalizeSource(req.Source)
			if !srcOK || parsedSrc == outcomebank.SourceSeedDogfood || parsedSrc == outcomebank.SourceGitHubApp || parsedSrc == outcomebank.SourceGitHubAppInferred || (externalOnly && parsedSrc != outcomebank.SourceExternal) {
				writeError(w, http.StatusBadRequest, "invalid_source", "source must be one of api, cli, mcp, dashboard, or external")
				return
			}
			source = parsedSrc
		}

		var outcome outcomebank.Outcome
		var externalDisposition string
		if externalOnly || source == outcomebank.SourceExternal {
			mapped, disp, okE := outcomebank.NormalizeExternalOutcome(req.Outcome)
			if okE {
				outcome = mapped
				externalDisposition = disp
			} else if !externalOnly {
				canonical, okC := outcomebank.NormalizeOutcome(req.Outcome)
				if !okC {
					writeError(w, http.StatusBadRequest, "invalid_outcome", "external outcome must be resolved, duplicate, rejected, or false_positive")
					return
				}
				outcome = canonical
			} else {
				writeError(w, http.StatusBadRequest, "invalid_outcome", "external outcome must be resolved, duplicate, rejected, or false_positive")
				return
			}
		} else {
			canonical, okC := outcomebank.NormalizeOutcome(req.Outcome)
			if !okC {
				writeError(w, http.StatusBadRequest, "invalid_outcome", "outcome must be one of accepted, fixed, rejected, false_positive, or ignored")
				return
			}
			outcome = canonical
		}

		categoryProvided := strings.TrimSpace(req.Category) != ""
		category, ok := outcomebank.NormalizeCategory(req.Category)
		if !ok {
			writeError(w, http.StatusBadRequest, "invalid_category", "category must be a supported Veriforge taxonomy label")
			return
		}

		languageProvided := strings.TrimSpace(req.Language) != ""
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

		// Resolve finding_fingerprint directly or via job_id + (finding_id | finding_index).
		fingerprint := strings.ToLower(strings.TrimSpace(req.FindingFingerprint))
		jobID := strings.TrimSpace(req.JobID)
		findingID := strings.TrimSpace(req.FindingID)
		if len(jobID) > maxOutcomeJobIDChars || strings.ContainsRune(jobID, '\x00') {
			writeError(w, http.StatusBadRequest, "invalid_job_id", "job_id is invalid")
			return
		}

		if fingerprint != "" {
			if !outcomebank.IsSHA256Hex(fingerprint) {
				writeError(w, http.StatusBadRequest, "invalid_finding_fingerprint", "finding_fingerprint must be a 64-character lowercase SHA-256 hex digest")
				return
			}
			// Optional best-effort enrichment of pattern_ids from the referenced job.
			if jobID != "" && len(patternIDs) == 0 {
				if strings.HasPrefix(jobID, auditJobPrefix) && (findingID != "" || req.FindingIndex != nil) {
					if af, found := s.lookupAuditFinding(jobID, outcomeActorOwnerKey(actor), findingID, req.FindingIndex); found {
						if normalized, normErr := outcomebank.NormalizePatternIDs(af.PatternHintIDs); normErr == nil {
							patternIDs = normalized
						}
					}
				} else if res, found := s.lookupOpenReviewJob(jobID); found && res.BugBank != nil {
					rawIDs := make([]string, 0, len(res.BugBank.Entries))
					for _, e := range res.BugBank.Entries {
						rawIDs = append(rawIDs, e.ID)
					}
					if normalized, normErr := outcomebank.NormalizePatternIDs(rawIDs); normErr == nil {
						patternIDs = normalized
					}
				}
			}
		} else if strings.HasPrefix(jobID, auditJobPrefix) {
			if findingID == "" && req.FindingIndex == nil {
				writeError(w, http.StatusBadRequest, "missing_finding_identity", "provide finding_fingerprint or audit job_id with finding_id/finding_index")
				return
			}
			if req.FindingIndex != nil && (*req.FindingIndex < 0 || *req.FindingIndex > maxOutcomeFindingIndex) {
				writeError(w, http.StatusBadRequest, "invalid_finding_index", "finding_index is out of range")
				return
			}
			af, found := s.lookupAuditFinding(jobID, outcomeActorOwnerKey(actor), findingID, req.FindingIndex)
			if !found {
				writeError(w, http.StatusNotFound, "finding_not_found", "referenced audit finding was not found; provide finding_fingerprint directly if expired")
				return
			}
			fingerprint = outcomebank.HashFindingFingerprint(jobID, af.File, af.Line, af.Title)
			if !categoryProvided {
				if derivedCat, okCat := outcomebank.NormalizeCategory(af.Category); okCat {
					category = derivedCat
				}
			}
			if !languageProvided {
				if strings.HasSuffix(strings.ToLower(af.File), ".php") {
					language = "PHP"
				} else if derived, okLang := bugbank.LanguageFromPath(af.File); okLang && outcomebank.ValidLanguages[derived] {
					language = derived
				}
			}
			if len(patternIDs) == 0 && len(af.PatternHintIDs) > 0 {
				if normalized, normErr := outcomebank.NormalizePatternIDs(af.PatternHintIDs); normErr == nil {
					patternIDs = normalized
				}
			}
		} else {
			if jobID == "" || req.FindingIndex == nil {
				writeError(w, http.StatusBadRequest, "missing_finding_identity", "provide finding_fingerprint (64-hex SHA-256) or job_id with finding_index")
				return
			}
			idx := *req.FindingIndex
			if idx < 0 || idx > maxOutcomeFindingIndex {
				writeError(w, http.StatusBadRequest, "invalid_finding_index", "finding_index is out of range")
				return
			}
			res, found := s.lookupOpenReviewJob(jobID)
			if !found {
				writeError(w, http.StatusNotFound, "job_not_found", "referenced review job was not found; provide finding_fingerprint directly if the job has expired")
				return
			}
			if idx >= len(res.Findings) {
				writeError(w, http.StatusBadRequest, "finding_index_out_of_range", "finding_index exceeds findings count for the referenced review job")
				return
			}
			finding := res.Findings[idx]
			fingerprint = outcomebank.HashFindingFingerprint(jobID, finding.File, finding.Line, finding.Title)
			if !languageProvided {
				if derived, ok := bugbank.LanguageFromPath(finding.File); ok && outcomebank.ValidLanguages[derived] {
					language = derived
				}
			}
			if len(patternIDs) == 0 && res.BugBank != nil {
				rawIDs := make([]string, 0, len(res.BugBank.Entries))
				for _, e := range res.BugBank.Entries {
					rawIDs = append(rawIDs, e.ID)
				}
				if normalized, normErr := outcomebank.NormalizePatternIDs(rawIDs); normErr == nil {
					patternIDs = normalized
				}
			}
		}

		// Compute hashed actor identifier; raw repository/account names are never persisted.
		actorHash := outcomebank.HashActor(actor.actorKind, actor.actorRaw)
		if rawActorHash := strings.ToLower(strings.TrimSpace(req.ActorHash)); rawActorHash != "" {
			if !outcomebank.IsSHA256Hex(rawActorHash) {
				writeError(w, http.StatusBadRequest, "invalid_actor_hash", "actor_hash must be a 64-character lowercase SHA-256 hex digest")
				return
			}
			actorHash = outcomebank.HashActor("scoped", actor.actorKind+":"+actor.actorRaw+":"+rawActorHash)
		} else if repo := strings.TrimSpace(req.Repo); repo != "" {
			if !repoFullNamePattern.MatchString(repo) || len(repo) > maxUserRepoFullNameChars {
				writeError(w, http.StatusBadRequest, "invalid_repo", "repo must match owner/repo")
				return
			}
			actorHash = outcomebank.HashActor("scoped_repo", actor.actorKind+":"+actor.actorRaw+":"+strings.ToLower(repo))
		}

		now := time.Now().UTC()
		if s.now != nil {
			now = s.now().UTC()
		}
		stored, updated, err := s.store.Record(outcomebank.OutcomeRecord{
			Version:            outcomebank.RecordVersion,
			FindingFingerprint: fingerprint,
			Outcome:            outcome,
			PatternIDs:         patternIDs,
			Category:           category,
			Language:           language,
			ActorHash:          actorHash,
			Timestamp:          now,
			Source:             source,
		})
		if err != nil {
			log.Printf("veriforge platform: failed to persist outcome record: %s", sanitizeForLog(err.Error()))
			writeError(w, http.StatusServiceUnavailable, "outcome_persist_failed", "outcome could not be durably stored")
			return
		}

		// Rejected / false-positive dispositions are hard negatives and
		// structured trajectories. Recording is fail-open and
		// metadata-only.
		{
			repoHash := actorHash
			if repo := strings.TrimSpace(req.Repo); repo != "" {
				repoHash = outcomebank.HashActor("repo", strings.ToLower(repo))
			} else if actor.boundRepository != "" {
				repoHash = outcomebank.HashActor("repo", strings.ToLower(strings.TrimSpace(actor.boundRepository)))
			}
			if s.hardNegatives != nil {
				s.hardNegatives.recordFromOutcome(stored.FindingFingerprint, stored.Category, stored.Language, stored.PatternIDs, stored.Outcome, repoHash, hardNegativeSourceForOutcome(source))
			}
			if s.trajectories != nil {
				s.trajectories.recordFromOutcome(stored.FindingFingerprint, stored.Category, stored.Language, stored.PatternIDs, stored.Outcome, repoHash, trajectorySourceForOutcome(source))
			}
		}

		statusCode := http.StatusCreated
		if updated {
			statusCode = http.StatusOK
		}
		writeJSON(w, statusCode, outcomeSubmitResponse{
			ID:                  stored.ID,
			Updated:             updated,
			FindingFingerprint:  stored.FindingFingerprint,
			Outcome:             stored.Outcome,
			ExternalDisposition: externalDisposition,
			PatternIDs:          stored.PatternIDs,
			Category:            stored.Category,
			Language:            stored.Language,
			Source:              stored.Source,
			Timestamp:           stored.Timestamp.UTC().Format(time.RFC3339),
			RateLimit:           rateStatus,
		})
	}
}

// recordGitHubAppOutcome parses an explicit `/veriforge outcome ...` command
// from an HMAC-verified GitHub App comment event. Comment text and code are
// never persisted. Returns (stored, updated, handled, err).
func (s *outcomeBankService) recordGitHubAppOutcome(
	installationID int64,
	repoFullName string,
	prNumber int,
	commentID int64,
	inReplyToID int64,
	commentPath string,
	commentBody string,
) (outcomebank.OutcomeRecord, bool, bool, error) {
	if s == nil || s.store == nil {
		return outcomebank.OutcomeRecord{}, false, false, nil
	}
	firstLine := strings.TrimSpace(strings.SplitN(strings.ReplaceAll(commentBody, "\r\n", "\n"), "\n", 2)[0])
	fields := strings.Fields(firstLine)
	if len(fields) < 3 || !strings.EqualFold(fields[0], "/veriforge") || !strings.EqualFold(fields[1], "outcome") {
		return outcomebank.OutcomeRecord{}, false, false, nil
	}
	outcome, ok := outcomebank.NormalizeOutcome(fields[2])
	if !ok {
		return outcomebank.OutcomeRecord{}, false, true, errors.New("outcome must be accepted, fixed, rejected, false_positive, or ignored")
	}

	var fingerprint string
	category := "uncategorized"
	language := "Other"
	if derived, ok := bugbank.LanguageFromPath(commentPath); ok && outcomebank.ValidLanguages[derived] {
		language = derived
	}
	var patternIDs []string

	for _, tok := range fields[3:] {
		if strings.Contains(tok, "=") {
			k, v, _ := strings.Cut(tok, "=")
			switch strings.ToLower(strings.TrimSpace(k)) {
			case "fingerprint", "finding":
				candidate := strings.ToLower(strings.TrimSpace(v))
				if !outcomebank.IsSHA256Hex(candidate) {
					return outcomebank.OutcomeRecord{}, false, true, errors.New("fingerprint must be a 64-character lowercase SHA-256 hex digest")
				}
				fingerprint = candidate
			case "category":
				cat, ok := outcomebank.NormalizeCategory(v)
				if !ok {
					return outcomebank.OutcomeRecord{}, false, true, errors.New("invalid category")
				}
				category = cat
			case "language":
				lang, ok := outcomebank.NormalizeLanguage(v)
				if !ok {
					return outcomebank.OutcomeRecord{}, false, true, errors.New("invalid language")
				}
				language = lang
			case "patterns", "pattern_ids":
				parts := strings.Split(v, ",")
				norm, err := outcomebank.NormalizePatternIDs(parts)
				if err != nil {
					return outcomebank.OutcomeRecord{}, false, true, err
				}
				patternIDs = norm
			}
			continue
		}
		if fingerprint == "" && outcomebank.IsSHA256Hex(strings.ToLower(tok)) {
			fingerprint = strings.ToLower(tok)
		}
	}

	if fingerprint == "" && commentPath != "" && s.openReviews != nil && s.openReviews.orchestrator != nil {
		// Align explicit and inferred identities: when the comment path
		// matches exactly one finding on the latest reviewed head, use
		// that finding's fingerprint so an explicit disposition and a
		// later inferred fixed outcome share one dedupe key.
		if report, ok := s.openReviews.orchestrator.reportForPullRequest(openReviewTenant, strings.ToLower(strings.TrimSpace(repoFullName)), prNumber); ok {
			var matched []ReviewFinding
			for _, f := range report.findings {
				if f.File == commentPath {
					matched = append(matched, f)
				}
			}
			if len(matched) == 1 {
				fingerprint = outcomebank.HashFindingFingerprint(report.jobID, matched[0].File, matched[0].Line, matched[0].Title)
			}
		}
	}
	if fingerprint == "" {
		targetCommentID := commentID
		if inReplyToID > 0 {
			targetCommentID = inReplyToID
		}
		fingerprint = outcomebank.HashFindingFingerprint(
			fmt.Sprintf("ghapp:%s#%d", strings.ToLower(strings.TrimSpace(repoFullName)), prNumber),
			commentPath,
			int(targetCommentID%1000000000),
			strconv.FormatInt(targetCommentID, 10),
		)
	}

	actorHash := outcomebank.HashActor("github_app", fmt.Sprintf("installation:%d:repo:%s", installationID, strings.ToLower(strings.TrimSpace(repoFullName))))
	now := time.Now().UTC()
	if s.now != nil {
		now = s.now().UTC()
	}
	stored, updated, err := s.store.Record(outcomebank.OutcomeRecord{
		Version:            outcomebank.RecordVersion,
		FindingFingerprint: fingerprint,
		Outcome:            outcome,
		PatternIDs:         patternIDs,
		Category:           category,
		Language:           language,
		ActorHash:          actorHash,
		Timestamp:          now,
		Source:             outcomebank.SourceGitHubApp,
	})
	if err == nil {
		repoHash := outcomebank.HashActor("repo", strings.ToLower(strings.TrimSpace(repoFullName)))
		if s.hardNegatives != nil {
			s.hardNegatives.recordFromOutcome(stored.FindingFingerprint, stored.Category, stored.Language, stored.PatternIDs, stored.Outcome,
				repoHash, hardnegativesSourceGitHubApp)
		}
		if s.trajectories != nil {
			s.trajectories.recordFromOutcome(stored.FindingFingerprint, stored.Category, stored.Language, stored.PatternIDs, stored.Outcome,
				repoHash, trajectoriesSourceGitHubApp)
		}
	}
	return stored, updated, true, err
}

// normalizeFindingIdentity folds a finding title for cross-head matching:
// case and whitespace differences from a re-review must not resurrect a
// finding that is still present, and line shifts must not hide one.
func normalizeFindingIdentity(file, title string) string {
	return strings.ToLower(strings.TrimSpace(file)) + "\x00" +
		strings.Join(strings.Fields(strings.ToLower(strings.TrimSpace(title))), " ")
}

// recordInferredFixedOutcomes records a fixed outcome for every finding
// that was present on the previous reviewed head of a pull request, is
// absent on the new reviewed head, and whose file the follow-up diff
// touched. The touched-file requirement keeps model variance or a
// truncated re-review from inventing fixes: disappearance alone is not
// evidence, disappearance after the file changed is. Records carry
// source github_app_inferred so inferred outcomes stay distinguishable
// from explicit developer dispositions and the dogfood seed. Returns
// how many outcomes were recorded or updated; fail-open by design.
func (s *outcomeBankService) recordInferredFixedOutcomes(
	installationID int64,
	repoFullName string,
	previous headReport,
	current []ReviewFinding,
	touchedFiles []string,
) int {
	if s == nil || s.store == nil || len(previous.findings) == 0 {
		return 0
	}
	touched := make(map[string]bool, len(touchedFiles))
	for _, f := range touchedFiles {
		touched[strings.TrimSpace(f)] = true
	}
	stillPresent := make(map[string]bool, len(current))
	for _, f := range current {
		stillPresent[normalizeFindingIdentity(f.File, f.Title)] = true
	}
	actorHash := outcomebank.HashActor("github_app", fmt.Sprintf(
		"installation:%d:repo:%s", installationID,
		strings.ToLower(strings.TrimSpace(repoFullName))))
	now := time.Now().UTC()
	if s.now != nil {
		now = s.now().UTC()
	}
	recorded := 0
	seen := make(map[string]bool, len(previous.findings))
	for _, f := range previous.findings {
		identity := normalizeFindingIdentity(f.File, f.Title)
		if seen[identity] || stillPresent[identity] {
			continue
		}
		seen[identity] = true
		if !touched[strings.TrimSpace(f.File)] {
			continue
		}
		language := "Other"
		if derived, ok := bugbank.LanguageFromPath(f.File); ok && outcomebank.ValidLanguages[derived] {
			language = derived
		}
		stored, _, err := s.store.Record(outcomebank.OutcomeRecord{
			Version:            outcomebank.RecordVersion,
			FindingFingerprint: outcomebank.HashFindingFingerprint(previous.jobID, f.File, f.Line, f.Title),
			Outcome:            outcomebank.OutcomeFixed,
			Category:           "uncategorized",
			Language:           language,
			ActorHash:          actorHash,
			Timestamp:          now,
			Source:             outcomebank.SourceGitHubAppInferred,
		})
		if err != nil {
			log.Printf("veriforge platform: inferred outcome record failed: %s", sanitizeForLog(err.Error()))
			continue
		}
		if stored.Source != outcomebank.SourceGitHubAppInferred {
			continue // explicit disposition already recorded; not an inferred write
		}
		recorded++
	}
	return recorded
}
