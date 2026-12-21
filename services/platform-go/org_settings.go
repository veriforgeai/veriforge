package main

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
)

const (
	orgSettingsAuditEventLimit   = 50
	orgSettingsOrganizationLimit = 100
	orgSettingsOrganizationChars = 100
	orgSettingsSummaryChars      = 240
)

type organizationSettingsWorkspace struct {
	Slug      string    `json:"slug"`
	Plan      string    `json:"plan"`
	CreatedAt time.Time `json:"created_at"`
}

type organizationSettingsMember struct {
	ID          string    `json:"id"`
	Email       string    `json:"email"`
	DisplayName string    `json:"display_name"`
	GitHubLogin string    `json:"github_login,omitempty"`
	AvatarURL   string    `json:"avatar_url,omitempty"`
	JoinedAt    time.Time `json:"joined_at"`
	Source      string    `json:"source"`
}

type organizationSettingsOrganization struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
}

type organizationSettingsAuditEvent struct {
	Type    string    `json:"type"`
	At      time.Time `json:"at"`
	Summary string    `json:"summary"`
}

type organizationSettingsUnavailable struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Reason string `json:"reason"`
}

type organizationSettingsResponse struct {
	Workspace                 organizationSettingsWorkspace      `json:"workspace"`
	Members                   []organizationSettingsMember       `json:"members"`
	MembersNote               string                             `json:"members_note"`
	Organizations             []organizationSettingsOrganization `json:"organizations"`
	OrganizationsComplete     bool                               `json:"organizations_complete"`
	OrganizationsScopeLimited bool                               `json:"organizations_scope_limited"`
	AuditEvents               []organizationSettingsAuditEvent   `json:"audit_events"`
	AuditNote                 string                             `json:"audit_note"`
	Unavailable               []organizationSettingsUnavailable  `json:"unavailable"`
}

func (svc *userAccountService) handleGetOrganizationSettings(w http.ResponseWriter, r *http.Request) {
	user, ok := svc.requireSession(w, r)
	if !ok {
		return
	}
	dashboard, err := svc.store.getDashboard(user.ID)
	if err != nil {
		writeUserError(w, http.StatusInternalServerError, "failed to load organization settings")
		return
	}
	profile := dashboard.User
	if profile.ID == "" || profile.ID != user.ID {
		profile = user
	}
	session, hasSession := svc.store.getSessionRecord(readSessionToken(r))
	if hasSession && (session.UserID == "" || session.UserID != user.ID) {
		session = userSessionRecord{}
		hasSession = false
	}

	var githubOrganizations, inventoryOwners []string
	organizationsComplete := false
	organizationsScopeLimited := false
	if hasSession {
		githubOrganizations = session.GitHubOrganizations
		if session.Inventory != nil {
			inventoryOwners = session.Inventory.Owners
			organizationsScopeLimited = session.Inventory.ScopeLimited
		}
		organizationsComplete = session.OrganizationsLoaded && session.Inventory != nil && session.Inventory.Complete
	}

	organizations, organizationsTruncated := mergeOrganizationSettings(githubOrganizations, inventoryOwners)
	if organizationsTruncated {
		organizationsComplete = false
	}

	member := organizationSettingsMember{
		ID:          profile.ID,
		Email:       profile.Email,
		DisplayName: profile.DisplayName,
		GitHubLogin: strings.TrimSpace(profile.GitHubLogin),
		AvatarURL:   strings.TrimSpace(profile.AvatarURL),
		JoinedAt:    profile.CreatedAt,
		Source:      "account",
	}

	response := organizationSettingsResponse{
		Workspace: organizationSettingsWorkspace{
			Slug:      profile.WorkspaceSlug,
			Plan:      profile.Plan,
			CreatedAt: profile.CreatedAt,
		},
		Members:                   []organizationSettingsMember{member},
		MembersNote:               "This workspace has a single member on record — the signed-in account. Member invites are not available yet.",
		Organizations:             organizations,
		OrganizationsComplete:     organizationsComplete,
		OrganizationsScopeLimited: organizationsScopeLimited,
		AuditEvents:               buildOrganizationAuditEvents(profile.CreatedAt, session, hasSession, dashboard.Repositories, dashboard.Reviews),
		AuditNote:                 "This activity is derived from recorded account timestamps (account creation, the current session, added repositories and recorded reviews). It is not a complete audit log.",
		Unavailable: []organizationSettingsUnavailable{
			{
				ID:     "roles",
				Label:  "Roles",
				Reason: "Role-based access is not available yet; this workspace has no role records.",
			},
			{
				ID:     "workspace_transfers",
				Label:  "Workspace transfers",
				Reason: "Workspace ownership transfer is not available yet.",
			},
			{
				ID:     "member_invites",
				Label:  "Member invites",
				Reason: "Inviting additional members is not available yet.",
			},
		},
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *userAccountStore) getSessionRecord(rawToken string) (userSessionRecord, bool) {
	if strings.TrimSpace(rawToken) == "" {
		return userSessionRecord{}, false
	}
	tokenHash := sha256HexString(rawToken)
	s.mu.RLock()
	defer s.mu.RUnlock()
	session, ok := s.sessions[tokenHash]
	if !ok {
		return userSessionRecord{}, false
	}
	cloned := session
	cloned.GitHubOrganizations = append([]string(nil), session.GitHubOrganizations...)
	if session.Inventory != nil {
		inventory := *session.Inventory
		inventory.Owners = append([]string(nil), session.Inventory.Owners...)
		inventory.Repositories = append([]githubInventoryRepo(nil), session.Inventory.Repositories...)
		cloned.Inventory = &inventory
	}
	return cloned, true
}

// mergeOrganizationSettings dedupes organization and connected-owner names,
// capping the list. The second result reports whether a distinct name was
// dropped by the cap, so callers do not claim the list is complete.
func mergeOrganizationSettings(githubOrganizations, inventoryOwners []string) ([]organizationSettingsOrganization, bool) {
	out := make([]organizationSettingsOrganization, 0, orgSettingsOrganizationLimit)
	seen := make(map[string]struct{}, orgSettingsOrganizationLimit)
	truncated := false
	add := func(names []string, kind string) {
		for _, raw := range names {
			name := truncateOrganizationText(strings.TrimSpace(raw), orgSettingsOrganizationChars)
			if name == "" {
				continue
			}
			key := strings.ToLower(name)
			if _, exists := seen[key]; exists {
				continue
			}
			if len(out) >= orgSettingsOrganizationLimit {
				truncated = true
				continue
			}
			seen[key] = struct{}{}
			out = append(out, organizationSettingsOrganization{Name: name, Kind: kind})
		}
	}
	add(githubOrganizations, "github_organization")
	add(inventoryOwners, "connected_owner")
	return out, truncated
}

func buildOrganizationAuditEvents(
	accountCreatedAt time.Time,
	session userSessionRecord,
	hasSession bool,
	repositories []UserRepositoryRecord,
	reviews []UserReviewRecord,
) []organizationSettingsAuditEvent {
	events := make([]organizationSettingsAuditEvent, 0, len(repositories)+len(reviews)+2)
	if !accountCreatedAt.IsZero() {
		events = append(events, organizationSettingsAuditEvent{
			Type:    "account_created",
			At:      accountCreatedAt.UTC(),
			Summary: "Account created",
		})
	}
	if hasSession && !session.CreatedAt.IsZero() {
		events = append(events, organizationSettingsAuditEvent{
			Type:    "session_started",
			At:      session.CreatedAt.UTC(),
			Summary: "Current session started",
		})
	}
	for _, repo := range repositories {
		if repo.AddedAt.IsZero() {
			continue
		}
		summary := "Repository added"
		if name := truncateOrganizationText(strings.TrimSpace(repo.FullName), orgSettingsOrganizationChars); name != "" {
			summary = "Repository added: " + name
		}
		events = append(events, organizationSettingsAuditEvent{
			Type:    "repository_added",
			At:      repo.AddedAt.UTC(),
			Summary: summary,
		})
	}
	for _, review := range reviews {
		if review.RecordedAt.IsZero() {
			continue
		}
		repository := strings.TrimSpace(review.Repository)
		if repository == "" {
			repository = "unknown repository"
		}
		status := strings.TrimSpace(review.Status)
		if status == "" {
			status = "unknown status"
		}
		summary := truncateOrganizationText(
			fmt.Sprintf("Review recorded for %s — status: %s", repository, status),
			orgSettingsSummaryChars,
		)
		events = append(events, organizationSettingsAuditEvent{
			Type:    "review_recorded",
			At:      review.RecordedAt.UTC(),
			Summary: summary,
		})
	}
	sort.SliceStable(events, func(i, j int) bool {
		if events[i].At.Equal(events[j].At) {
			if events[i].Type == events[j].Type {
				return events[i].Summary < events[j].Summary
			}
			return events[i].Type < events[j].Type
		}
		return events[i].At.After(events[j].At)
	})
	if len(events) > orgSettingsAuditEventLimit {
		events = events[:orgSettingsAuditEventLimit]
	}
	return events
}

func truncateOrganizationText(raw string, maxRunes int) string {
	runes := []rune(raw)
	if len(runes) <= maxRunes {
		return raw
	}
	return strings.TrimSpace(string(runes[:maxRunes]))
}
