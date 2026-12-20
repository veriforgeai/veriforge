package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

type githubInventoryRepo struct {
	FullName      string `json:"full_name"`
	DefaultBranch string `json:"default_branch"`
	Private       bool   `json:"private"`
}

type githubInventory struct {
	Repositories []githubInventoryRepo `json:"repositories"`
	Owners       []string              `json:"owners"`
	Complete     bool                  `json:"complete"`
	ScopeLimited bool                  `json:"scope_limited,omitempty"`
}

type githubOwner struct {
	Login string `json:"login"`
	Type  string `json:"type"`
}

// A GitHub App user authorization can list installations for this user.
// An OAuth App grant cannot, and a service installation token isn't a substitute.
func (g *githubOAuthService) installationOwners(ctx context.Context, token string) ([]string, bool) {
	var owners []string
	complete := true
	for page := 1; page <= 100; page++ {
		endpoint := fmt.Sprintf("%s/user/installations?per_page=100&page=%d", g.cfg.apiBaseURL(), page)
		var result struct {
			Installations []struct {
				Account     githubOwner `json:"account"`
				SuspendedAt *string     `json:"suspended_at"`
			} `json:"installations"`
		}
		headers, err := g.discoveryPage(ctx, token, endpoint, &result)
		if err != nil || result.Installations == nil {
			return owners, false
		}
		if githubPartialResults(headers) {
			complete = false
		}
		for _, install := range result.Installations {
			if install.SuspendedAt == nil && install.Account.Type == "Organization" {
				if name, ok := validateGitHubOwnerParam(install.Account.Login); ok {
					owners = append(owners, name)
				}
			}
		}
		if len(result.Installations) < 100 {
			return owners, complete
		}
	}
	return owners, false
}

func (g *githubOAuthService) discoveryPage(ctx context.Context, token, endpoint string, data any) (http.Header, error) {
	req, err := newGitHubAPIRequest(ctx, http.MethodGet, endpoint, "application/vnd.github+json", token, nil)
	if err != nil {
		return nil, err
	}
	resp, err := g.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("github discovery returned status %d", resp.StatusCode)
	}
	body, err := readBoundedHTTPBody(resp.Body, githubReposMaxBodyBytes)
	if err != nil {
		return nil, err
	}
	return resp.Header, json.Unmarshal(body, data)
}

func githubPartialResults(headers http.Header) bool {
	return strings.Contains(headers.Get("X-GitHub-SSO"), "partial-results")
}

// Use only the signing-in user's grant. Never use the service's GitHub token
// for discovery, or retain the OAuth token, source or repository descriptions.
func (svc *userAccountService) fetchInventory(ctx context.Context, token string) githubInventory {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	var result githubInventory
	complete := true
	owners := make(map[string]bool)
	seen := make(map[string]bool)
	if svc.githubOAuth.cfg.isGitHubApp() {
		installCtx, stop := context.WithTimeout(ctx, 3*time.Second)
		result.Owners, complete = svc.githubOAuth.installationOwners(installCtx, token)
		stop()
		for _, name := range result.Owners {
			owners[strings.ToLower(name)] = true
		}
	}
	for page := 1; page <= 100; page++ {
		endpoint := fmt.Sprintf("%s/user/repos?visibility=all&affiliation=owner,collaborator,organization_member&sort=full_name&direction=asc&per_page=100&page=%d", svc.githubOAuth.cfg.apiBaseURL(), page)
		var entries []struct {
			githubInventoryRepo
			Owner githubOwner `json:"owner"`
		}
		headers, err := svc.githubOAuth.discoveryPage(ctx, token, endpoint, &entries)
		if err != nil || entries == nil {
			return result
		}
		if githubPartialResults(headers) {
			complete = false
		}
		if _, present := headers[http.CanonicalHeaderKey("X-OAuth-Scopes")]; present && !svc.githubOAuth.cfg.isGitHubApp() {
			scopes := "," + strings.ReplaceAll(headers.Get("X-OAuth-Scopes"), " ", "") + ","
			if !strings.Contains(scopes, ",repo,") {
				complete = false
				result.ScopeLimited = true
			}
		}
		for _, entry := range entries {
			name, ok := validateGitHubOwnerParam(entry.Owner.Login)
			fullName, err := validateRepositoryFullName(entry.FullName)
			if err != nil || !ok || !strings.EqualFold(strings.SplitN(fullName, "/", 2)[0], name) {
				complete = false
				continue
			}
			entry.FullName = fullName
			key := strings.ToLower(entry.FullName)
			if seen[key] {
				continue
			}
			seen[key] = true
			result.Repositories = append(result.Repositories, entry.githubInventoryRepo)
			if !owners[strings.ToLower(name)] {
				owners[strings.ToLower(name)] = true
				result.Owners = append(result.Owners, name)
			}
		}
		if len(entries) < 100 {
			result.Complete = complete
			return result
		}
	}
	return result
}

func (svc *userAccountService) handleGitHubInventory(w http.ResponseWriter, r *http.Request) {
	user, ok := svc.requireSession(w, r)
	if !ok {
		return
	}
	svc.store.mu.RLock()
	inventory := svc.store.sessions[sha256HexString(readSessionToken(r))].Inventory
	svc.store.mu.RUnlock()
	repos := []githubInventoryRepo{}
	if inventory != nil {
		owner := strings.TrimSpace(r.URL.Query().Get("owner"))
		for _, repo := range inventory.Repositories {
			if owner == "" || strings.EqualFold(strings.SplitN(repo.FullName, "/", 2)[0], owner) {
				repos = append(repos, repo)
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user_id": user.ID, "repositories": repos, "complete": inventory != nil && inventory.Complete,
		"scope_limited": inventory != nil && inventory.ScopeLimited,
	})
}
