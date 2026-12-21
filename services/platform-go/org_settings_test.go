package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestOrganizationSettingsUnauthenticated(t *testing.T) {
	mux, _ := newTestUserAccountMux(t, t.TempDir())

	rec := doJSONRequest(t, mux, http.MethodGet, "http://veriforge.local/v1/me/organization", nil, nil, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d, body = %s; want 401", rec.Code, rec.Body.String())
	}
	assertNoStoreHeader(t, rec)

	badCookie := &http.Cookie{Name: sessionCookieName, Value: "not-a-real-session-token"}
	badRec := doJSONRequest(t, mux, http.MethodGet, "http://veriforge.local/v1/me/organization", nil, badCookie, nil)
	if badRec.Code != http.StatusUnauthorized {
		t.Fatalf("invalid session status = %d, body = %s; want 401", badRec.Code, badRec.Body.String())
	}
	assertNoStoreHeader(t, badRec)
	if strings.Contains(badRec.Body.String(), "workspace") || strings.Contains(badRec.Body.String(), "members") {
		t.Fatalf("unauthenticated response leaked organization data: %s", badRec.Body.String())
	}
}

func TestOrganizationSettingsReturnsOnlyCallerData(t *testing.T) {
	dir := t.TempDir()
	mux, svc := newTestUserAccountMux(t, dir)

	signupRec := doJSONRequest(t, mux, http.MethodPost, "http://veriforge.local/v1/auth/signup", map[string]any{
		"email":        "alice@example.com",
		"password":     "correct-horse-battery",
		"display_name": "Alice Dev",
		"plan":         "pro",
	}, nil, map[string]string{"X-Forwarded-Proto": "https"})
	if signupRec.Code != http.StatusCreated {
		t.Fatalf("signup status = %d, body = %s; want 201", signupRec.Code, signupRec.Body.String())
	}
	aliceCookie := findSessionCookie(t, signupRec)
	var signupResp struct {
		User UserProfile `json:"user"`
	}
	if err := json.Unmarshal(signupRec.Body.Bytes(), &signupResp); err != nil {
		t.Fatalf("decode signup response: %v", err)
	}
	alice := signupResp.User

	// Second account with its own repository/review must never appear in Alice's response.
	bobRec := doJSONRequest(t, mux, http.MethodPost, "http://veriforge.local/v1/auth/signup", map[string]any{
		"email":    "bob@example.com",
		"password": "correct-horse-battery",
		"plan":     "free",
	}, nil, map[string]string{"X-Forwarded-Proto": "https"})
	if bobRec.Code != http.StatusCreated {
		t.Fatalf("bob signup status = %d, body = %s; want 201", bobRec.Code, bobRec.Body.String())
	}
	bobCookie := findSessionCookie(t, bobRec)
	bobRepoRec := doJSONRequest(t, mux, http.MethodPost, "http://veriforge.local/v1/me/repositories", map[string]any{
		"full_name":      "bob-private/secret-repo",
		"default_branch": "main",
		"auto_review":    false,
	}, bobCookie, nil)
	if bobRepoRec.Code != http.StatusCreated {
		t.Fatalf("bob add repo status = %d, body = %s; want 201", bobRepoRec.Code, bobRepoRec.Body.String())
	}

	repoRec := doJSONRequest(t, mux, http.MethodPost, "http://veriforge.local/v1/me/repositories", map[string]any{
		"full_name":      "acme/widgets",
		"default_branch": "main",
		"auto_review":    false,
	}, aliceCookie, nil)
	if repoRec.Code != http.StatusCreated {
		t.Fatalf("add repo status = %d, body = %s; want 201", repoRec.Code, repoRec.Body.String())
	}
	for _, review := range []map[string]any{
		{
			"job_id":              "job-1",
			"kind":                "pr",
			"repository":          "acme/widgets",
			"mode":                "review",
			"status":              "completed",
			"findings_count":      2,
			"high_critical_count": 0,
		},
		{
			"job_id":              "job-2",
			"kind":                "diff",
			"repository":          "acme/api",
			"mode":                "review",
			"status":              "running",
			"findings_count":      0,
			"high_critical_count": 0,
		},
	} {
		reviewRec := doJSONRequest(t, mux, http.MethodPost, "http://veriforge.local/v1/me/reviews", review, aliceCookie, nil)
		if reviewRec.Code != http.StatusOK {
			t.Fatalf("upsert review status = %d, body = %s; want 200", reviewRec.Code, reviewRec.Body.String())
		}
	}

	svc.store.setSessionOrganizations(aliceCookie.Value, []string{"Acme-Org", "beta-org", "   ", "Acme-org"}, true, githubInventory{
		Owners:       []string{"acme-org", "Gamma-Org", ""},
		Complete:     true,
		ScopeLimited: true,
	})

	rec := doJSONRequest(t, mux, http.MethodGet, "http://veriforge.local/v1/me/organization", nil, aliceCookie, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("organization status = %d, body = %s; want 200", rec.Code, rec.Body.String())
	}
	assertNoStoreHeader(t, rec)
	body := rec.Body.String()

	for _, forbidden := range []string{
		"password", "salt", "token_hash", "password_hash", "expires_at",
		"bob@example.com", "bob-private/secret-repo", "bob-private",
	} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("organization response leaked %q: %s", forbidden, body)
		}
	}

	var raw struct {
		Workspace     map[string]json.RawMessage `json:"workspace"`
		Members       json.RawMessage            `json:"members"`
		Organizations json.RawMessage            `json:"organizations"`
		AuditEvents   json.RawMessage            `json:"audit_events"`
		Unavailable   json.RawMessage            `json:"unavailable"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("decode raw response: %v", err)
	}
	for name, value := range map[string]json.RawMessage{
		"members":       raw.Members,
		"organizations": raw.Organizations,
		"audit_events":  raw.AuditEvents,
		"unavailable":   raw.Unavailable,
	} {
		if len(value) == 0 || strings.TrimSpace(string(value)) == "null" {
			t.Fatalf("%s must be a JSON array, got %s", name, string(value))
		}
	}

	var resp organizationSettingsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode organization response: %v", err)
	}

	if resp.Workspace.Slug != alice.WorkspaceSlug || resp.Workspace.Plan != "pro" || !resp.Workspace.CreatedAt.Equal(alice.CreatedAt) {
		t.Fatalf("unexpected workspace: %+v (user %+v)", resp.Workspace, alice)
	}
	if len(resp.Members) != 1 {
		t.Fatalf("members length = %d, want 1: %+v", len(resp.Members), resp.Members)
	}
	member := resp.Members[0]
	if member.ID != alice.ID || member.Email != "alice@example.com" || member.DisplayName != "Alice Dev" ||
		!member.JoinedAt.Equal(alice.CreatedAt) || member.Source != "account" ||
		member.GitHubLogin != "" || member.AvatarURL != "" {
		t.Fatalf("unexpected member: %+v", member)
	}
	if !strings.Contains(resp.MembersNote, "single member") || !strings.Contains(resp.MembersNote, "invites") {
		t.Fatalf("members_note is not honest about membership: %q", resp.MembersNote)
	}
	if !strings.Contains(resp.AuditNote, "not a complete audit log") {
		t.Fatalf("audit_note is not honest about audit coverage: %q", resp.AuditNote)
	}

	wantOrgs := []organizationSettingsOrganization{
		{Name: "Acme-Org", Kind: "github_organization"},
		{Name: "beta-org", Kind: "github_organization"},
		{Name: "Gamma-Org", Kind: "connected_owner"},
	}
	if len(resp.Organizations) != len(wantOrgs) {
		t.Fatalf("organizations = %+v, want %+v", resp.Organizations, wantOrgs)
	}
	for i, want := range wantOrgs {
		if resp.Organizations[i] != want {
			t.Fatalf("organization[%d] = %+v, want %+v", i, resp.Organizations[i], want)
		}
	}
	if !resp.OrganizationsComplete || !resp.OrganizationsScopeLimited {
		t.Fatalf("organizations flags = complete:%v scope_limited:%v, want true/true", resp.OrganizationsComplete, resp.OrganizationsScopeLimited)
	}

	typeCounts := map[string]int{}
	for i, event := range resp.AuditEvents {
		if event.Type == "" || event.At.IsZero() || event.Summary == "" {
			t.Fatalf("audit event[%d] missing fields: %+v", i, event)
		}
		typeCounts[event.Type]++
		if i > 0 && resp.AuditEvents[i-1].At.Before(event.At) {
			t.Fatalf("audit events not sorted newest first at %d: %+v before %+v", i, resp.AuditEvents[i-1], event)
		}
	}
	if typeCounts["account_created"] != 1 || typeCounts["session_started"] != 1 ||
		typeCounts["repository_added"] != 1 || typeCounts["review_recorded"] != 2 {
		t.Fatalf("unexpected audit event counts: %+v", typeCounts)
	}
	var sawCompleted, sawRunning bool
	for _, event := range resp.AuditEvents {
		if event.Type != "review_recorded" {
			continue
		}
		if strings.Contains(event.Summary, "acme/widgets") && strings.Contains(event.Summary, "completed") {
			sawCompleted = true
		}
		if strings.Contains(event.Summary, "acme/api") && strings.Contains(event.Summary, "running") {
			sawRunning = true
		}
	}
	if !sawCompleted || !sawRunning {
		t.Fatalf("review audit summaries missing repository/status: %+v", resp.AuditEvents)
	}
	session, ok := svc.store.getSessionRecord(aliceCookie.Value)
	if !ok {
		t.Fatal("expected session record for signed-in user")
	}
	for _, event := range resp.AuditEvents {
		if event.Type == "session_started" && !event.At.Equal(session.CreatedAt.UTC()) {
			t.Fatalf("session_started at = %v, want %v", event.At, session.CreatedAt.UTC())
		}
	}

	wantUnavailable := []struct{ id, label string }{
		{"roles", "Roles"},
		{"workspace_transfers", "Workspace transfers"},
		{"member_invites", "Member invites"},
	}
	if len(resp.Unavailable) != len(wantUnavailable) {
		t.Fatalf("unavailable = %+v, want %d entries", resp.Unavailable, len(wantUnavailable))
	}
	for i, want := range wantUnavailable {
		got := resp.Unavailable[i]
		if got.ID != want.id || got.Label != want.label || strings.TrimSpace(got.Reason) == "" {
			t.Fatalf("unavailable[%d] = %+v, want id=%q label=%q with reason", i, got, want.id, want.label)
		}
	}

	// Second user has no organization/inventory data: arrays must stay empty, not null.
	bobOrgRec := doJSONRequest(t, mux, http.MethodGet, "http://veriforge.local/v1/me/organization", nil, bobCookie, nil)
	if bobOrgRec.Code != http.StatusOK {
		t.Fatalf("bob organization status = %d, body = %s; want 200", bobOrgRec.Code, bobOrgRec.Body.String())
	}
	if strings.Contains(bobOrgRec.Body.String(), "alice@example.com") || strings.Contains(bobOrgRec.Body.String(), "acme/widgets") {
		t.Fatalf("bob response leaked alice data: %s", bobOrgRec.Body.String())
	}
	var bobResp organizationSettingsResponse
	if err := json.Unmarshal(bobOrgRec.Body.Bytes(), &bobResp); err != nil {
		t.Fatalf("decode bob response: %v", err)
	}
	if len(bobResp.Members) != 1 || bobResp.Members[0].Email != "bob@example.com" {
		t.Fatalf("unexpected bob members: %+v", bobResp.Members)
	}
	if bobResp.Organizations == nil || len(bobResp.Organizations) != 0 {
		t.Fatalf("bob organizations = %#v, want empty non-nil slice", bobResp.Organizations)
	}
	if bobResp.OrganizationsComplete || bobResp.OrganizationsScopeLimited {
		t.Fatalf("bob organization flags = complete:%v scope_limited:%v, want false/false", bobResp.OrganizationsComplete, bobResp.OrganizationsScopeLimited)
	}
	if strings.Contains(bobOrgRec.Body.String(), `"organizations":null`) {
		t.Fatalf("bob organizations serialized as null: %s", bobOrgRec.Body.String())
	}
}

func TestOrganizationSettingsAuditEventsCappedAndSorted(t *testing.T) {
	base := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	repos := []UserRepositoryRecord{
		{FullName: "acme/one", AddedAt: base.Add(1 * time.Minute)},
		{FullName: "acme/two", AddedAt: base.Add(2 * time.Minute)},
		{FullName: "acme/three", AddedAt: base.Add(3 * time.Minute)},
	}
	reviews := make([]UserReviewRecord, 0, 60)
	for i := 0; i < 60; i++ {
		status := "completed"
		if i%2 == 1 {
			status = "failed"
		}
		reviews = append(reviews, UserReviewRecord{
			JobID:      fmt.Sprintf("job-%02d", i),
			Repository: fmt.Sprintf("acme/repo-%02d", i),
			Status:     status,
			RecordedAt: base.Add(time.Duration(10+i) * time.Minute),
		})
	}
	events := buildOrganizationAuditEvents(base, userSessionRecord{CreatedAt: base.Add(30 * time.Second)}, true, repos, reviews)
	if len(events) != orgSettingsAuditEventLimit {
		t.Fatalf("audit events length = %d, want %d", len(events), orgSettingsAuditEventLimit)
	}
	for i := 1; i < len(events); i++ {
		if events[i-1].At.Before(events[i].At) {
			t.Fatalf("events not sorted newest first at %d: %+v before %+v", i, events[i-1], events[i])
		}
	}
	first := events[0]
	if first.Type != "review_recorded" || !strings.Contains(first.Summary, "acme/repo-59") || !strings.Contains(first.Summary, "failed") {
		t.Fatalf("newest event = %+v, want review for acme/repo-59 failed", first)
	}
	last := events[len(events)-1]
	if last.Type != "review_recorded" || !strings.Contains(last.Summary, "acme/repo-10") {
		t.Fatalf("oldest kept event = %+v, want review for acme/repo-10", last)
	}
	for _, event := range events {
		if event.Type == "account_created" || event.Type == "session_started" || event.Type == "repository_added" {
			t.Fatalf("older event %+v should have been dropped by cap", event)
		}
	}
}

func TestMergeOrganizationSettingsReportsTruncation(t *testing.T) {
	names := make([]string, 0, orgSettingsOrganizationLimit+2)
	for i := 0; i < orgSettingsOrganizationLimit+1; i++ {
		names = append(names, fmt.Sprintf("org-%03d", i))
	}
	merged, truncated := mergeOrganizationSettings(names, []string{"ORG-000"})
	if len(merged) != orgSettingsOrganizationLimit {
		t.Fatalf("merged len = %d, want %d", len(merged), orgSettingsOrganizationLimit)
	}
	if !truncated {
		t.Fatal("truncated = false, want true when a distinct name is dropped")
	}
	merged, truncated = mergeOrganizationSettings([]string{"acme"}, []string{"ACME"})
	if len(merged) != 1 || truncated {
		t.Fatalf("dedupe merged = %v truncated = %v, want one entry, not truncated", merged, truncated)
	}
}
