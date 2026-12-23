package main

import (
	"sort"
	"strings"
)

// Finding scope values. A pull-request review finding must anchor on a line
// the diff actually changed (an added line in the postimage). Findings on
// unchanged lines are pre-existing code the PR did not introduce: they are
// labelled audit findings and reported separately, never counted as PR
// review findings. Jobs without a diff (direct contents submissions) carry
// no changed-line set and their findings stay unscoped.
const (
	findingScopeChanged   = "changed"
	findingScopeHardening = "hardening"
	findingScopeAudit     = "audit"
)

// lowHardeningPatterns match the low-severity hardening class that diluted
// diff review in the 23 Dec 2026 external random-PR calibration: factually
// true but not bugs (mutable action refs, argument-interpolation advice,
// port-range validation, unbounded executor queues). Only low/info findings
// are demoted; a medium-or-higher finding with the same wording stays a PR
// finding, because at that severity the reviewer claims real impact.
var lowHardeningPatterns = []string{
	"mutable ref", "mutable action", "pin to a", "pin actions", "pinned to a sha",
	"unpinned", "argument interpolation", "argumentlist", "useshellexecute",
	"port range", "validate the port", "port validation",
	"unbounded queue", "unbounded threadpool", "unbounded executor",
	"atomic rename", "atomic write", "truncated in place",
	"instead of valueerror", "instead of a valueerror",
	"uncaught valueerror", "malformed --",
	"hardening",
}

func isLowHardeningFinding(finding ReviewFinding) bool {
	severity := strings.ToLower(strings.TrimSpace(finding.Severity))
	if severity != "low" && severity != "info" {
		return false
	}
	// Title only: evidence quotes source code, where a pattern word can
	// be an identifier or key rather than hardening advice.
	text := strings.ToLower(finding.Title)
	for _, pattern := range lowHardeningPatterns {
		if strings.Contains(text, pattern) {
			return true
		}
	}
	return false
}

// changedLinesFromDiffFiles returns, per new path, the set of postimage line
// numbers the diff added. Context and removed lines are not changed lines.
func changedLinesFromDiffFiles(files []diffFile) map[string]map[int]bool {
	changed := make(map[string]map[int]bool)
	for _, file := range files {
		if file.deleted || file.binary || file.newPath == "" || file.newPath == "/dev/null" {
			continue
		}
		for _, hunk := range file.hunks {
			lineNumber := hunk.newStart
			for _, line := range hunk.lines {
				switch {
				case strings.HasPrefix(line, "+"):
					if changed[file.newPath] == nil {
						changed[file.newPath] = make(map[int]bool)
					}
					changed[file.newPath][lineNumber] = true
					lineNumber++
				case strings.HasPrefix(line, "-"), strings.HasPrefix(line, "\\"):
					// Removed lines and no-newline markers have no
					// postimage line number.
				default:
					// Context line (including blank context emitted
					// without its leading space).
					lineNumber++
				}
			}
		}
	}
	// A supplied diff with no additions (deletion-only) returns an empty
	// non-nil set: every finding is then audit-scoped. Nil is reserved
	// for submissions that had no diff at all.
	return changed
}

// classifyFindingScope labels each finding changed or audit against the
// diff's added lines and returns PR findings first (stable within each
// group, so severity order is preserved). A nil changed set means the job
// had no diff: findings are returned unscoped and unreordered. A finding
// without a usable file/line anchor cannot prove it sits on a changed line,
// so it is audit-scoped rather than counted against the PR.
func classifyFindingScope(changed map[string]map[int]bool, findings []ReviewFinding) []ReviewFinding {
	if changed == nil || len(findings) == 0 {
		return findings
	}
	pr := make([]ReviewFinding, 0, len(findings))
	hardening := make([]ReviewFinding, 0)
	audit := make([]ReviewFinding, 0)
	for _, finding := range findings {
		switch {
		case finding.Line > 0 && changed[finding.File][finding.Line] && isLowHardeningFinding(finding):
			// On a changed line but low-severity hardening advice, not a
			// bug: labelled separately and never counted as a PR finding.
			finding.Scope = findingScopeHardening
			hardening = append(hardening, finding)
		case finding.Line > 0 && changed[finding.File][finding.Line]:
			finding.Scope = findingScopeChanged
			pr = append(pr, finding)
		default:
			finding.Scope = findingScopeAudit
			audit = append(audit, finding)
		}
	}
	return append(append(pr, hardening...), audit...)
}

// splitFindingsByScope partitions findings into PR review findings,
// low-severity hardening suggestions on changed lines, and pre-existing
// audit findings. Unscoped findings (legacy recordings, direct submissions)
// stay with the PR group so old results render unchanged.
func splitFindingsByScope(findings []ReviewFinding) (pr, hardening, audit []ReviewFinding) {
	pr = make([]ReviewFinding, 0, len(findings))
	hardening = make([]ReviewFinding, 0)
	audit = make([]ReviewFinding, 0)
	for _, finding := range findings {
		switch finding.Scope {
		case findingScopeAudit:
			audit = append(audit, finding)
		case findingScopeHardening:
			hardening = append(hardening, finding)
		default:
			pr = append(pr, finding)
		}
	}
	return pr, hardening, audit
}

// persistedChangedLines encodes the set for the lifecycle contents entry.
// The set flag distinguishes a deletion-only diff (empty set) from a job
// that had no diff (no set).
func persistedChangedLines(changed map[string]map[int]bool) (map[string][]int, bool) {
	if changed == nil {
		return nil, false
	}
	out := make(map[string][]int, len(changed))
	for path, lines := range changed {
		sorted := make([]int, 0, len(lines))
		for line := range lines {
			sorted = append(sorted, line)
		}
		sort.Ints(sorted)
		out[path] = sorted
	}
	return out, true
}

func restoredChangedLines(persisted map[string][]int, set bool) map[string]map[int]bool {
	if !set {
		return nil
	}
	out := make(map[string]map[int]bool, len(persisted))
	for path, lines := range persisted {
		restored := make(map[int]bool, len(lines))
		for _, line := range lines {
			if line > 0 {
				restored[line] = true
			}
		}
		out[path] = restored
	}
	return out
}

func cloneChangedLines(in map[string]map[int]bool) map[string]map[int]bool {
	if in == nil {
		return nil
	}
	out := make(map[string]map[int]bool, len(in))
	for path, lines := range in {
		copied := make(map[int]bool, len(lines))
		for line := range lines {
			copied[line] = true
		}
		out[path] = copied
	}
	return out
}
