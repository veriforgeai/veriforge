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
