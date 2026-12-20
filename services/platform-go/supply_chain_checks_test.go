package main

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type fakeOSVQuerier struct {
	vulns map[string][]osvVulnRecord
	err   error
	calls int
}

func (f *fakeOSVQuerier) queryOSV(_ context.Context, ecosystem, pkg, version string) ([]osvVulnRecord, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	return f.vulns[ecosystem+"/"+pkg+"@"+version], nil
}

func titlesOf(findings []deterministicAuditFinding) []string {
	out := make([]string, 0, len(findings))
	for _, f := range findings {
		out = append(out, f.Title)
	}
	return out
}

func TestSupplyChainConfigSecrets(t *testing.T) {
	files := []ReviewContentItem{{Path: "config/app.yaml", Content: strings.Join([]string{
		"aws_key: AKIAQWERTYUIOPASDFGH",
		"api_key: \"sk_live_51H7examplevalue123456\"",
		"password: correcthorsebatterystaple",
	}, "\n")}}
	findings, _ := supplyChainFindings(context.Background(), files, nil, true)
	if len(findings) != 3 {
		t.Fatalf("expected 3 secret findings, got %d: %v", len(findings), titlesOf(findings))
	}
	for _, f := range findings {
		if f.Category != "security" || f.Line < 1 {
			t.Fatalf("bad finding: %+v", f)
		}
		// Audit evidence is persisted: it must never carry the secret value.
		for _, secret := range []string{"AKIAQWERTYUIOPASDFGH", "sk_live_51H7examplevalue123456", "correcthorsebatterystaple"} {
			if strings.Contains(f.Evidence, secret) || strings.Contains(f.Title, secret) {
				t.Fatalf("secret leaked into finding: %+v", f)
			}
		}
	}
}

func TestSupplyChainConfigSecretTraps(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "config/app.yaml", Content: strings.Join([]string{
			"api_key: ${API_KEY}",
			"token: {{ secrets.MY_TOKEN }}",
			"password: changeme-please-123456",
			"secret: your-secret-value-here",
			"# api_key: AKIAQWERTYUIOPASDFGH",
			"docs_example: AKIAIOSFODNN7EXAMPLE",
			"endpoint: https://example.com/health",
		}, "\n")},
		{Path: ".env.example", Content: "API_KEY=AKIAIOSFODNN7EXAMPLE\n"},
		{Path: "src/main.go", Content: "var k = \"AKIAIOSFODNN7EXAMPLE\"\n"},
	}
	findings, _ := supplyChainFindings(context.Background(), files, nil, true)
	if len(findings) != 0 {
		t.Fatalf("trap files must produce zero findings, got %v", titlesOf(findings))
	}
}

func TestSupplyChainWorkflowChecks(t *testing.T) {
	workflow := strings.Join([]string{
		"name: ci",
		"on:",
		"  pull_request_target:",
		"permissions: write-all",
		"jobs:",
		"  build:",
		"    permissions:",
		"      contents: write",
		"      id-token: write",
		"    steps:",
		"      - uses: actions/checkout@v4",
		"        with:",
		"          ref: ${{ github.event.pull_request.head.sha }}",
		"      - uses: actions/setup-go@0123456789abcdef0123456789abcdef01234567",
		"      - uses: ./.github/actions/local",
	}, "\n")
	files := []ReviewContentItem{{Path: ".github/workflows/ci.yml", Content: workflow}}
	findings, _ := supplyChainFindings(context.Background(), files, nil, true)
	joined := strings.Join(titlesOf(findings), "\n")
	for _, want := range []string{"write-all", "contents: write", "pull_request_target", "mutable ref"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q finding in:\n%s", want, joined)
		}
	}
	if len(findings) != 4 {
		t.Fatalf("expected exactly 4 findings (id-token, SHA pin, local action are traps), got %d:\n%s", len(findings), joined)
	}
}

func TestSupplyChainWorkflowTraps(t *testing.T) {
	workflow := strings.Join([]string{
		"name: ci",
		"on:",
		"  pull_request:",
		"permissions:",
		"  contents: read",
		"jobs:",
		"  build:",
		"    steps:",
		"      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567",
		"        with:",
		"          ref: ${{ github.event.pull_request.head.sha }}",
	}, "\n")
	// pull_request_target without head checkout is also safe.
	safeTarget := strings.Replace(workflow, "pull_request:", "pull_request_target:", 1)
	safeTarget = strings.Replace(safeTarget, "ref: ${{ github.event.pull_request.head.sha }}", "ref: main", 1)
	for name, content := range map[string]string{"pull_request": workflow, "target-no-head": safeTarget} {
		findings, _ := supplyChainFindings(context.Background(),
			[]ReviewContentItem{{Path: ".github/workflows/ci.yml", Content: content}}, nil, true)
		if len(findings) != 0 {
			t.Fatalf("%s trap must produce zero findings, got %v", name, titlesOf(findings))
		}
	}
}

func TestSupplyChainVulnerableDependencies(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "package.json", Content: "{\n  \"dependencies\": {\n    \"lodash\": \"4.17.20\",\n    \"left-pad\": \"^1.3.0\"\n  }\n}\n"},
		{Path: "requirements.txt", Content: "requests==2.19.0\nflask>=2.0\n"},
		{Path: "go.mod", Content: "module example.com/app\n\nrequire github.com/example/lib v1.2.3\n"},
	}
	fake := &fakeOSVQuerier{vulns: map[string][]osvVulnRecord{
		"npm/lodash@4.17.20":               {{ID: "GHSA-test-0001"}},
		"PyPI/requests@2.19.0":             {{ID: "GHSA-test-0002"}},
		"Go/github.com/example/lib@v1.2.3": {},
	}}
	findings, warnings := supplyChainFindings(context.Background(), files, fake, true)
	if len(findings) != 2 {
		t.Fatalf("expected 2 vulnerable-dependency findings, got %v (warnings %v)", titlesOf(findings), warnings)
	}
	if fake.calls != 3 {
		t.Fatalf("range deps must not be queried; expected 3 OSV calls, got %d", fake.calls)
	}
	for _, f := range findings {
		if f.Severity != "high" || !strings.Contains(f.Title, "GHSA-test-") {
			t.Fatalf("bad OSV finding: %+v", f)
		}
	}
}

func TestSupplyChainOSVFailureFailsOpen(t *testing.T) {
	files := []ReviewContentItem{{Path: "requirements.txt", Content: "requests==2.19.0\n"}}
	fake := &fakeOSVQuerier{err: errors.New("osv down")}
	findings, warnings := supplyChainFindings(context.Background(), files, fake, true)
	if len(findings) != 0 || len(warnings) != 1 {
		t.Fatalf("OSV failure must fail open with one warning, got findings=%v warnings=%v", titlesOf(findings), warnings)
	}
}

func TestSupplyChainReviewPathRedactsAfterCitation(t *testing.T) {
	contents := []ReviewContentItem{{Path: "config/app.yaml", Content: "password: correcthorsebatterystaple\n"}}
	merged, citations, err := applyDeterministicSupplyChainFindings(
		context.Background(), nil, citationStats{}, "open-test", contents, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(merged) != 1 || citations.Verified != 1 {
		t.Fatalf("expected 1 verified supply-chain finding, got %+v citations %+v", merged, citations)
	}
	if strings.Contains(merged[0].Evidence, "correcthorsebatterystaple") {
		t.Fatalf("published evidence must be redacted: %+v", merged[0])
	}
	// Audit jobs are excluded here; the audit pipeline adds them itself.
	merged, _, err = applyDeterministicSupplyChainFindings(
		context.Background(), nil, citationStats{}, auditJobPrefix+"test", contents, nil)
	if err != nil || len(merged) != 0 {
		t.Fatalf("audit job must be skipped, got %+v err %v", merged, err)
	}
}

func TestSupplyChainWorkflowEnvHeadRefTrap(t *testing.T) {
	workflow := "on:\n  pull_request_target:\njobs:\n  x:\n    env:\n      ref: ${{ github.head_ref }}\n    steps:\n      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567\n"
	findings, _ := supplyChainFindings(context.Background(),
		[]ReviewContentItem{{Path: ".github/workflows/ci.yml", Content: workflow}}, nil, true)
	if len(findings) != 0 {
		t.Fatalf("env head ref without head checkout must be clean, got %v", titlesOf(findings))
	}
}

func TestSupplyChainManifestDirectiveTraps(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "go.mod", Content: "module example.com/app\n\nrequire github.com/example/kept v1.0.0\n\nexclude github.com/example/excluded v1.2.3\n\nreplace github.com/example/replaced => github.com/example/fork v1.2.3\n"},
		{Path: "Cargo.toml", Content: "[dependencies]\nranged = \"1.2.3\"\nexact = \"=1.2.3\"\n"},
	}
	deps := parseManifestDependencies(files)
	if len(deps) != 2 {
		t.Fatalf("expected kept Go dep + exact Cargo dep only, got %+v", deps)
	}
}
