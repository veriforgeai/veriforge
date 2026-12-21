package main

import (
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Anonymous one-free-PR-scan access for the public /review report page.
//
// The /review page runs one anonymous trial open review (the visitor's single
// free scan, tracked in the anon trial store by IP/device hash), then derives
// a codebase audit from that trial job's already-admitted pull request
// contents and runs sandbox PoC proofs on the audit's findings. Everything
// here is scoped to the trial: an audit job is reachable anonymously only
// while the trial store still lists it AND its record carries the
// anonymous-trial owner key. Anything else fails closed with the normal
// authentication error. POST /v1/audits itself stays authenticated-only, so
// anonymous visitors can never submit arbitrary audit bundles.

const (
	anonAuditOwnerKey           = "anon-trial"
	anonAuditOrchestratorTenant = "audit-anon-trial"
)

// auditRequestHasCredentials reports whether the request carries any audit
// authentication credential (API key, platform bearer token, or the dashboard
// session cookie).
func auditRequestHasCredentials(r *http.Request) bool {
	if strings.TrimSpace(r.Header.Get("Authorization")) != "" {
		return true
	}
	if _, err := r.Cookie(sessionCookieName); err == nil {
		return true
	}
	return false
}

func (s *auditService) trialStore() *anonTrialStore {
	if s.openReviews == nil {
		return nil
	}
	return s.openReviews.trialStore()
}

// allowAnonymousTrialAudit resolves an audit job reachable with the trial
// capability alone: the job must be listed in the anon trial store and owned
// by the anonymous-trial owner key.
func (s *auditService) allowAnonymousTrialAudit(jobID string) (*auditStoredRecord, bool) {
	if !auditJobIDPattern.MatchString(jobID) {
		return nil, false
	}
	store := s.trialStore()
	if store == nil || !store.isTrialJob(jobID) {
		return nil, false
	}
	rec, found := s.loadRecord(jobID)
	if !found || rec.OwnerKey != anonAuditOwnerKey {
		return nil, false
	}
	return rec, true
}

func anonAuditActorForRequest(r *http.Request) authenticatedAuditActor {
	ip, _ := clientIPAndLoopbackProxy(r, trustForwardedHeaders())
	return authenticatedAuditActor{
		actorKind:          "anon_trial",
		ownerKey:           anonAuditOwnerKey,
		orchestratorTenant: anonAuditOrchestratorTenant,
		rateKey:            "audit:anon:" + ip,
	}
}

// checkAnonAuditReadRate bounds anonymous status polling per client IP.
func (s *auditService) checkAnonAuditReadRate(w http.ResponseWriter, r *http.Request) (openRateStatus, bool) {
	trustForwarded := trustForwardedHeaders()
	ip, loopbackProxy := clientIPAndLoopbackProxy(r, trustForwarded)
	untrustedFwd := hasUntrustedForwardedHeaders(r, trustForwarded)
	bypass := !untrustedFwd && s.allowlist != nil && (s.allowlist.contains(ip) || (loopbackProxy != "" && s.allowlist.contains(loopbackProxy)))
	if bypass {
		return s.limiter.unlimitedStatus(), true
	}
	allowed, status, _, _ := s.limiter.allowWithCharge("audit:anon-read:" + ip)
	if !allowed {
		retryAfter := int(time.Until(status.ResetAt).Seconds())
		if retryAfter < 1 {
			retryAfter = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		writeError(w, http.StatusTooManyRequests, "rate_limit_exceeded", "anonymous audit polling rate limit exceeded")
		return status, false
	}
	return status, true
}

// auditFromOpenReviewHandler handles POST /v1/open/reviews/{job_id}/audit:
// the codebase audit section of the /review report, built from the pull
// request contents the open review job already admitted. Anonymous callers
// must present the id of a job recorded in the anon trial store; logged-in
// callers authenticate normally and use their monthly plan quota.
func (s *auditService) auditFromOpenReviewHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if s.openReviews == nil {
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit service is unavailable")
			return
		}
		openJobID := strings.TrimSpace(r.PathValue("job_id"))
		anonymousTrial := !auditRequestHasCredentials(r)
		var actor authenticatedAuditActor
		if anonymousTrial {
			store := s.trialStore()
			if openJobID == "" || store == nil || !store.isTrialJob(openJobID) {
				writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required (API key, bearer token, or dashboard session)")
				return
			}
			actor = anonAuditActorForRequest(r)
		} else {
			var ok bool
			actor, ok = s.authenticateAuditRequest(w, r)
			if !ok {
				return
			}
		}

		_, input, _, ok := s.openReviews.openSnapshot(openJobID)
		if !ok || len(input.contents) == 0 {
			writeError(w, http.StatusNotFound, "job_not_found", "open review job not found")
			return
		}
		wait := false
		req := auditSubmitRequest{
			Repository: input.repository,
			Ref:        input.commitSHA,
			Files:      append([]ReviewContentItem(nil), input.contents...),
			Wait:       &wait,
		}
		if err := validateAuditSubmitRequest(&req); err != nil {
			writeError(w, http.StatusUnprocessableEntity, "audit_source_invalid", redactSecretsInText(err.Error()))
			return
		}
		if !anonymousTrial {
			s.submitDecodedAudit(w, r, actor, req, nil)
			return
		}
		store := s.trialStore()
		s.submitDecodedAudit(w, r, actor, req, func(jobID string) {
			store.attachJob(jobID)
		})
	}
}
