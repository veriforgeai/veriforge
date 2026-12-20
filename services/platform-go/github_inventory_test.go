package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestGitHubInventoryPagination(t *testing.T) {
	for _, tc := range []struct {
		name       string
		scopes     string
		partialSSO bool
		limited    bool
		wantCount  int
		complete   bool
	}{
		{"all pages", "read:org, repo", false, false, 101, true},
		{"SSO still reads the next page", "repo", true, false, 101, false},
		{"public only", "public_repo", false, false, 101, false},
		{"preserve first page on rate limit", "repo", false, true, 100, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/user/repos" || r.URL.Query().Get("affiliation") != "owner,collaborator,organization_member" ||
					r.Header.Get("Authorization") != "Bearer user-grant" {
					t.Errorf("unexpected discovery request: %s", r.URL.Path)
					w.WriteHeader(http.StatusForbidden)
					return
				}
				w.Header().Set("X-OAuth-Scopes", tc.scopes)
				switch r.URL.Query().Get("page") {
				case "1":
					if tc.partialSSO {
						w.Header().Set("X-GitHub-SSO", "partial-results; organizations=1")
					}
					entries := make([]map[string]any, 100)
					for i := range entries {
						entries[i] = map[string]any{"full_name": fmt.Sprintf("company/r%d", i), "owner": githubOwner{Login: "company", Type: "Organization"}}
					}
					_ = json.NewEncoder(w).Encode(entries)
				case "2":
					if tc.limited {
						w.WriteHeader(http.StatusTooManyRequests)
						return
					}
					_, _ = w.Write([]byte(`[{"full_name":"Company/R1","owner":{"login":"company","type":"Organization"}},{"full_name":"other/contributed","owner":{"login":"other","type":"User"}}]`))
				default:
					t.Error("queried beyond last page")
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer server.Close()
			svc := userAccountService{githubOAuth: newGitHubOAuthService(githubOAuthConfig{APIBaseURL: server.URL, ClientID: "OvTest"})}
			got := svc.fetchInventory(t.Context(), "user-grant")
			if len(got.Repositories) != tc.wantCount || len(got.Owners) == 0 || got.Owners[0] != "company" || got.Complete != tc.complete {
				t.Fatalf("repos=%d owners=%v complete=%v", len(got.Repositories), got.Owners, got.Complete)
			}
			if !tc.limited && (len(got.Owners) != 2 || got.Owners[1] != "other") {
				t.Fatal("missing personal collaborator owner")
			}
		})
	}
}

func TestGitHubAppUserInstallations(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer user-grant" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/user/installations":
			_, _ = w.Write([]byte(`{"installations":[{"account":{"type":"Organization","login":"empty-org"}},{"account":{"type":"Organization","login":"disabled"},"suspended_at":"2026-01-01"}]}`))
		case "/user/repos":
			_, _ = w.Write([]byte(`[]`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	svc := userAccountService{githubOAuth: newGitHubOAuthService(githubOAuthConfig{APIBaseURL: server.URL, ClientID: "IvTest"})}
	got := svc.fetchInventory(t.Context(), "user-grant")
	if !got.Complete || len(got.Owners) != 1 || got.Owners[0] != "empty-org" || len(got.Repositories) != 0 {
		t.Fatal("expected only active, user-accessible installation owners")
	}
}

func TestGitHubAppOwnerInstallationStatusSupportsOrganizations(t *testing.T) {
	key := generateTestRSAKey(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.Header.Get("Authorization")) <= len("Bearer ") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/users/ada/installation":
			w.WriteHeader(http.StatusNotFound)
		case "/orgs/acme/installation":
			_, _ = w.Write([]byte(`{"id":7}`))
		case "/users/ghost/installation", "/orgs/ghost/installation":
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	svc := newGitHubAppService(nil, githubAppConfig{AppID: "123456", PrivateKey: key, APIBase: server.URL})
	if installed, known := svc.ownerInstallationStatus(t.Context(), "acme"); !installed || !known {
		t.Fatalf("expected org installation to be found, got installed=%v known=%v", installed, known)
	}
	if installed, known := svc.ownerInstallationStatus(t.Context(), "ghost"); installed || !known {
		t.Fatalf("expected missing installation to be known false, got installed=%v known=%v", installed, known)
	}
}

func TestGitHubAppInstallationStatusChecksRepositoryAccessAndSuspension(t *testing.T) {
	key := generateTestRSAKey(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.Header.Get("Authorization")) <= len("Bearer ") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/users/acme/installation":
			_, _ = w.Write([]byte(`{"id":7}`))
		case "/repos/acme/connected/installation":
			_, _ = w.Write([]byte(`{"id":7}`))
		case "/repos/acme/excluded/installation":
			w.WriteHeader(http.StatusNotFound)
		case "/repos/acme/suspended/installation":
			_, _ = w.Write([]byte(`{"id":7,"suspended_at":"2026-12-01T00:00:00Z"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	svc := newGitHubAppService(nil, githubAppConfig{AppID: "123456", PrivateKey: key, APIBase: server.URL})
	if installed, known := svc.repositoryInstallationStatus(t.Context(), "acme/connected"); !installed || !known {
		t.Fatalf("expected selected repository installation, got installed=%v known=%v", installed, known)
	}
	if installed, known := svc.repositoryInstallationStatus(t.Context(), "acme/excluded"); installed || !known {
		t.Fatalf("expected excluded repository to be known not installed, got installed=%v known=%v", installed, known)
	}
	if installed, known := svc.repositoryInstallationStatus(t.Context(), "acme/suspended"); installed || !known {
		t.Fatalf("expected suspended repository installation to be known not installed, got installed=%v known=%v", installed, known)
	}
	repos := []UserRepositoryRecord{
		{FullName: "acme/connected", AutoReview: true},
		{FullName: "acme/excluded", AutoReview: true},
		{FullName: "acme/suspended", AutoReview: true},
	}
	accounts := userAccountService{githubApp: svc}
	accounts.annotateGitHubAppInstallation(t.Context(), repos)
	if repos[0].GitHubAppInstalled == nil || !*repos[0].GitHubAppInstalled {
		t.Fatal("expected connected repository to be annotated installed")
	}
	if repos[1].GitHubAppInstalled == nil || *repos[1].GitHubAppInstalled {
		t.Fatal("expected excluded repository to be annotated not installed")
	}
	if repos[2].GitHubAppInstalled == nil || *repos[2].GitHubAppInstalled {
		t.Fatal("expected suspended repository to be annotated not installed")
	}
}

func TestGitHubOAuthFetchOrganizationsPublicFallbackWithoutOrgScope(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/users/ada/orgs" {
			_, _ = w.Write([]byte(`[{"login":"public-org"}]`))
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer server.Close()
	svc := newGitHubOAuthService(githubOAuthConfig{APIBaseURL: server.URL, ClientID: "OvTest"})
	names, complete := svc.fetchOrganizations(t.Context(), "token", "ada")
	if complete || len(names) != 1 || names[0] != "public-org" {
		t.Fatalf("unexpected organizations=%v complete=%v", names, complete)
	}
}

func TestGitHubOAuthFetchOrganizationsKeepsPartialPublicOrgPages(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/users/ada/orgs" {
			page := r.URL.Query().Get("page")
			if page == "1" {
				entries := make([]map[string]string, 0, 100)
				for i := 1; i <= 100; i++ {
					entries = append(entries, map[string]string{"login": fmt.Sprintf("org-%03d", i)})
				}
				_ = json.NewEncoder(w).Encode(entries)
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer server.Close()
	svc := newGitHubOAuthService(githubOAuthConfig{APIBaseURL: server.URL, ClientID: "OvTest"})
	names, complete := svc.fetchOrganizations(t.Context(), "token", "ada")
	if complete || len(names) != 100 || names[0] != "org-001" || names[99] != "org-100" {
		t.Fatalf("expected first page kept with complete=false, got count=%d complete=%v", len(names), complete)
	}
}
