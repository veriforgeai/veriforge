package main

import (
	"strings"
	"testing"
)

const scopeTestDiff = `diff --git a/app.go b/app.go
--- a/app.go
+++ b/app.go
@@ -10,5 +10,6 @@ func main() {
 ctx10
-old11
+new11
+new12
 ctx13
 ctx14
diff --git a/new.go b/new.go
--- /dev/null
+++ b/new.go
@@ -0,0 +1,2 @@
+package x
+var y = 1
`

func TestChangedLinesFromDiffFiles(t *testing.T) {
	changed := changedLinesFromDiffFiles(parseUnifiedDiff(scopeTestDiff))
	if !changed["app.go"][11] || !changed["app.go"][12] {
		t.Fatalf("added lines 11,12 must be changed: %v", changed["app.go"])
	}
	for _, line := range []int{10, 13, 14} {
		if changed["app.go"][line] {
			t.Fatalf("context line %d must not be changed", line)
		}
	}
	if !changed["new.go"][1] || !changed["new.go"][2] {
		t.Fatalf("new file lines must be changed: %v", changed["new.go"])
	}
}

func TestClassifyFindingScope(t *testing.T) {
	changed := changedLinesFromDiffFiles(parseUnifiedDiff(scopeTestDiff))
	findings := []ReviewFinding{
		{Severity: "high", File: "app.go", Line: 13, Title: "pre-existing context bug"},
		{Severity: "high", File: "app.go", Line: 11, Title: "changed line bug"},
		{Severity: "low", File: "other.go", Line: 1, Title: "untouched file"},
		{Severity: "low", File: "app.go", Line: 0, Title: "no anchor"},
		{Severity: "medium", File: "new.go", Line: 2, Title: "new file bug"},
	}
	got := classifyFindingScope(changed, findings)
	if len(got) != 5 {
		t.Fatalf("no finding may be dropped, got %d", len(got))
	}
	// PR findings first, stable within groups.
	wantTitles := []string{"changed line bug", "new file bug", "pre-existing context bug", "untouched file", "no anchor"}
	wantScopes := []string{findingScopeChanged, findingScopeChanged, findingScopeAudit, findingScopeAudit, findingScopeAudit}
	for i := range wantTitles {
		if got[i].Title != wantTitles[i] || got[i].Scope != wantScopes[i] {
			t.Fatalf("finding %d = %q/%q, want %q/%q", i, got[i].Title, got[i].Scope, wantTitles[i], wantScopes[i])
		}
	}
	pr, hardening, audit := splitFindingsByScope(got)
	if len(pr) != 2 || len(hardening) != 0 || len(audit) != 3 {
		t.Fatalf("split = %d pr / %d audit, want 2/3", len(pr), len(audit))
	}
}

func TestClassifyFindingScopeWithoutDiff(t *testing.T) {
	findings := []ReviewFinding{{Severity: "high", File: "app.go", Line: 3, Title: "direct"}}
	got := classifyFindingScope(nil, findings)
	if got[0].Scope != "" {
		t.Fatalf("direct submission finding must stay unscoped, got %q", got[0].Scope)
	}
	pr, hardening, audit := splitFindingsByScope(got)
	if len(pr) != 1 || len(hardening) != 0 || len(audit) != 0 {
		t.Fatalf("unscoped finding must stay in PR group: %d/%d", len(pr), len(audit))
	}
}

func TestOpenResponseSplitsAuditFindings(t *testing.T) {
	input := openReviewInput{repository: "o/r", mode: "review"}
	result := ReviewResult{
		JobID:  "open-x",
		Status: StateCompleted,
		Findings: []ReviewFinding{
			{Severity: "high", File: "app.go", Line: 11, Title: "changed", Scope: findingScopeChanged},
			{Severity: "high", File: "app.go", Line: 99, Title: "old", Scope: findingScopeAudit},
			{Severity: "low", File: "app.go", Line: 12, Title: "pin it", Scope: findingScopeHardening},
		},
		ModelStatus: "reviewed",
	}
	resp := openResponseFor(input, result, openRateStatus{})
	if len(resp.Findings) != 1 || resp.Findings[0].Title != "changed" {
		t.Fatalf("findings must hold PR findings only: %+v", resp.Findings)
	}
	if len(resp.AuditFindings) != 1 || resp.AuditFindings[0].Title != "old" {
		t.Fatalf("audit_findings must hold pre-existing findings: %+v", resp.AuditFindings)
	}
	if len(resp.HardeningFindings) != 1 || resp.HardeningFindings[0].Title != "pin it" {
		t.Fatalf("hardening_findings must hold hardening suggestions: %+v", resp.HardeningFindings)
	}
}

func TestDeletionOnlyDiffScopesEverythingAudit(t *testing.T) {
	diff := "diff --git a/app.go b/app.go\n--- a/app.go\n+++ b/app.go\n@@ -10,3 +10,2 @@\n ctx10\n-old11\n ctx11\n"
	changed := changedLinesFromDiffFiles(parseUnifiedDiff(diff))
	if changed == nil {
		t.Fatal("deletion-only diff must return an empty non-nil set")
	}
	got := classifyFindingScope(changed, []ReviewFinding{{Severity: "high", File: "app.go", Line: 10, Title: "context"}})
	if got[0].Scope != findingScopeAudit {
		t.Fatalf("context finding on deletion-only diff must be audit, got %q", got[0].Scope)
	}
}

func TestChangedLinesPersistenceRoundTrip(t *testing.T) {
	changed := changedLinesFromDiffFiles(parseUnifiedDiff(scopeTestDiff))
	persisted, set := persistedChangedLines(changed)
	if !set {
		t.Fatal("diff set must persist as set")
	}
	restored := restoredChangedLines(persisted, set)
	if !restored["app.go"][11] || !restored["new.go"][2] || restored["app.go"][10] {
		t.Fatalf("restored set mismatch: %v", restored)
	}
	emptyPersisted, emptySet := persistedChangedLines(map[string]map[int]bool{})
	if !emptySet || restoredChangedLines(emptyPersisted, emptySet) == nil {
		t.Fatal("empty deletion-only set must round-trip as non-nil")
	}
	if _, noSet := persistedChangedLines(nil); noSet {
		t.Fatal("no-diff job must persist as unset")
	}
	if restoredChangedLines(nil, false) != nil {
		t.Fatal("unset must restore as nil")
	}
}

func TestLowHardeningDemotedFromPRScope(t *testing.T) {
	changed := changedLinesFromDiffFiles(parseUnifiedDiff(scopeTestDiff))
	findings := []ReviewFinding{
		{Severity: "low", File: "app.go", Line: 11, Title: "Mutable action ref @v4; pin to a SHA"},
		{Severity: "medium", File: "app.go", Line: 11, Title: "Mutable action ref allows supply-chain attack"},
		{Severity: "low", File: "app.go", Line: 12, Title: "Ignored error return lets refresh tokens survive reset", Evidence: `labels["hardening"] UseShellExecute`},
		{Severity: "info", File: "new.go", Line: 1, Title: "Unbounded executor queue hardening"},
	}
	got := classifyFindingScope(changed, findings)
	pr, hardening, audit := splitFindingsByScope(got)
	// Every low/info changed-line finding is hardening-scope; only the
	// medium finding counts against the PR.
	if len(pr) != 1 || len(hardening) != 3 || len(audit) != 0 {
		t.Fatalf("split = %d pr / %d hardening / %d audit, want 1/3/0: %+v", len(pr), len(hardening), len(audit), got)
	}
	for _, f := range pr {
		if f.Scope != findingScopeChanged {
			t.Fatalf("PR finding %q scope = %q", f.Title, f.Scope)
		}
	}
	for _, f := range hardening {
		if f.Scope != findingScopeHardening {
			t.Fatalf("hardening finding %q scope = %q", f.Title, f.Scope)
		}
	}
}

func TestDefensiveValidationNoiseDemotedAtLowOnly(t *testing.T) {
	changed := changedLinesFromDiffFiles(parseUnifiedDiff(scopeTestDiff))
	findings := []ReviewFinding{
		{Severity: "low", File: "app.go", Line: 11, Title: "State file truncated in place without atomic rename"},
		{Severity: "low", File: "app.go", Line: 12, Title: "Forged review crashes with KeyError instead of ValueError"},
		{Severity: "medium", File: "app.go", Line: 11, Title: "Unguarded division by zero on user input"},
		{Severity: "low", File: "app.go", Line: 12, Title: "UTF-8 BOM in CSV header breaks column lookup"},
	}
	got := classifyFindingScope(changed, findings)
	pr, hardening, audit := splitFindingsByScope(got)
	// Every low/info changed-line finding is hardening-scope; only the
	// medium finding counts against the PR.
	if len(pr) != 1 || len(hardening) != 3 || len(audit) != 0 {
		t.Fatalf("split = %d pr / %d hardening / %d audit, want 1/3/0: %+v", len(pr), len(hardening), len(audit), got)
	}
}

func TestCsvStrictDemotedAtAnySeverity(t *testing.T) {
	changed := changedLinesFromDiffFiles(parseUnifiedDiff(scopeTestDiff))
	findings := []ReviewFinding{
		{Severity: "medium", File: "app.go", Line: 11, Title: "csv reader is opened without strict mode, so unclosed-quote rows are silently swallowed"},
		{Severity: "medium", File: "app.go", Line: 11, Title: "Unguarded division by zero on user input"},
	}
	got := classifyFindingScope(changed, findings)
	pr, hardening, audit := splitFindingsByScope(got)
	if len(pr) != 1 || len(hardening) != 1 || len(audit) != 0 {
		t.Fatalf("split = %d pr / %d hardening / %d audit, want 1/1/0: %+v", len(pr), len(hardening), len(audit), got)
	}
	if !strings.Contains(hardening[0].Title, "csv reader") {
		t.Fatalf("hardening = %q, want the csv strict finding", hardening[0].Title)
	}
	if !strings.Contains(pr[0].Title, "division by zero") {
		t.Fatalf("pr = %q, want the division finding", pr[0].Title)
	}
}
