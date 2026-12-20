package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Deterministic config / supply-chain checkers. These run alongside the
// model review in both the audit pipeline (findings stored with the audit
// record, evidence pre-redacted) and the review pipeline (evidence quotes
// the exact line for citation verification, then the citation path redacts
// before publication). No secret value is ever published: audit evidence is
// redacted here, review evidence is redacted by verifyFindingCitations.

const (
	maxSupplyChainFindings   = 100
	maxSupplyChainOSVQueries = 50
	supplyChainOSVTimeout    = 20 * time.Second
)

// osvQuerier is the slice of the existing OSV integration the dependency
// checker needs. advisoryDedupeService.queryOSV satisfies it.
type osvQuerier interface {
	queryOSV(ctx context.Context, ecosystem, pkg, version string) ([]osvVulnRecord, error)
}

func defaultSupplyChainOSVQuerier() osvQuerier {
	return newAdvisoryDedupeService(nil)
}

var (
	// Known leaked-secret shapes (high precision).
	secretShapeRes = []struct {
		label string
		re    *regexp.Regexp
	}{
		{"AWS access key ID", regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
		{"GitHub token", regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b`)},
		{"Slack token", regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`)},
		{"Google API key", regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
		{"private key block", regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----`)},
		{"Stripe secret key", regexp.MustCompile(`\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\b`)},
	}
	// Generic sensitive assignment in config: key = "value" / key: value.
	secretAssignRe = regexp.MustCompile(`(?i)\b(api[_-]?key|secret|token|password|passwd|private[_-]?key|access[_-]?key)["']?\s*[:=]\s*["']?([^\s"',}\]]{16,})`)
	// Values that are references or placeholders, never leaked secrets.
	secretValueTrapRe = regexp.MustCompile(`(?i)^(\$\{|\$[A-Za-z_]|\{\{|process\.env|os\.environ|getenv|env\(|secrets\.|vars\.|<|example|placeholder|changeme|change-me|your[-_]|xxx|redacted|dummy|sample|todo|none|null|true|false)`)
	workflowUsesRe    = regexp.MustCompile(`^\s*-?\s*uses:\s*["']?([^"'\s#]+)`)
	shaPinRe          = regexp.MustCompile(`^[0-9a-f]{40}$`)
	permissionsLineRe = regexp.MustCompile(`^(\s*)permissions:\s*(.*)$`)
	permissionEntryRe = regexp.MustCompile(`^\s*([a-z-]+):\s*(write|read|none)\s*(?:#.*)?$`)
	stepStartRe       = regexp.MustCompile(`^\s*-\s+(?:name|uses|run|id):`)
	headCheckoutRefRe = regexp.MustCompile(`(?i)ref:\s*["']?\$\{\{\s*github\.(?:event\.pull_request\.head\.(?:sha|ref)|head_ref)`)
)

func isConfigFile(p string) bool {
	lower := strings.ToLower(p)
	base := path.Base(lower)
	if strings.HasPrefix(base, ".env") && !strings.HasSuffix(base, ".example") && !strings.HasSuffix(base, ".sample") {
		return true
	}
	switch path.Ext(lower) {
	case ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".properties":
		return true
	case ".json":
		// JSON config only, not lockfiles or data fixtures.
		return !strings.Contains(base, "lock") && base != "package.json"
	}
	return strings.HasPrefix(base, "docker-compose")
}

func isWorkflowFile(p string) bool {
	lower := strings.ToLower(strings.ReplaceAll(p, "\\", "/"))
	return strings.Contains(lower, ".github/workflows/") &&
		(strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml"))
}

// supplyChainFindings runs every deterministic config/supply-chain checker
// over files. redactEvidence must be true when findings are persisted
// (audit records); review callers pass false so citation verification can
// match the exact line before its own redaction step. OSV lookup failures
// fail open with a warning, never a fabricated finding.
func supplyChainFindings(ctx context.Context, files []ReviewContentItem, querier osvQuerier, redactEvidence bool) ([]deterministicAuditFinding, []string) {
	findings := supplyChainLocalFindings(files, redactEvidence)
	osvFindings, warnings := supplyChainOSVFindings(ctx, files, querier, redactEvidence)
	findings = append(findings, osvFindings...)
	sortSupplyChainFindings(findings)
	if len(findings) > maxSupplyChainFindings {
		findings = findings[:maxSupplyChainFindings]
	}
	return findings, warnings
}

func sortSupplyChainFindings(findings []deterministicAuditFinding) {
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		return findings[i].Title < findings[j].Title
	})
}

func supplyChainCollector(redactEvidence bool) (*[]deterministicAuditFinding, func(deterministicAuditFinding)) {
	findings := &[]deterministicAuditFinding{}
	return findings, func(f deterministicAuditFinding) {
		if len(*findings) >= maxSupplyChainFindings {
			return
		}
		f.Category = "security"
		if f.Exposure == "" {
			f.Exposure = AuditExposureUnknown
		}
		f.Evidence = strings.TrimSpace(f.Evidence)
		if redactEvidence {
			f.Evidence = sanitizeSurfaceSnippet(f.Evidence)
			f.Title = redactSecretsInText(f.Title)
		}
		*findings = append(*findings, f)
	}
}

// supplyChainLocalFindings runs the network-free checkers (config secrets,
// workflow permissions/checkout/pinning). Safe to run synchronously before
// an audit job is queued.
func supplyChainLocalFindings(files []ReviewContentItem, redactEvidence bool) []deterministicAuditFinding {
	findings, add := supplyChainCollector(redactEvidence)
	for _, file := range files {
		lines := strings.Split(strings.ReplaceAll(file.Content, "\r\n", "\n"), "\n")
		if isConfigFile(file.Path) {
			checkConfigSecrets(file.Path, lines, add)
		}
		if isWorkflowFile(file.Path) {
			checkWorkflow(file.Path, lines, add)
		}
	}
	sortSupplyChainFindings(*findings)
	return *findings
}

// supplyChainOSVFindings checks exact-pinned manifest dependencies against
// OSV. Only package name and version leave the platform. Audit callers run
// this after durable queueing so non-waiting submissions return 202 without
// waiting on the network.
func supplyChainOSVFindings(ctx context.Context, files []ReviewContentItem, querier osvQuerier, redactEvidence bool) ([]deterministicAuditFinding, []string) {
	findings, add := supplyChainCollector(redactEvidence)
	var warnings []string
	deps := parseManifestDependencies(files)
	if len(deps) > 0 && querier != nil {
		if len(deps) > maxSupplyChainOSVQueries {
			warnings = append(warnings, fmt.Sprintf("supply-chain: OSV dependency check capped at %d of %d manifest dependencies", maxSupplyChainOSVQueries, len(deps)))
			deps = deps[:maxSupplyChainOSVQueries]
		}
		osvCtx, cancel := context.WithTimeout(ctx, supplyChainOSVTimeout)
		defer cancel()
		failed := 0
		for _, dep := range deps {
			vulns, err := querier.queryOSV(osvCtx, dep.ecosystem, dep.name, dep.version)
			if err != nil {
				failed++
				continue
			}
			for _, vuln := range vulns {
				add(deterministicAuditFinding{
					Severity: "high",
					File:     dep.file,
					Line:     dep.line,
					Title:    fmt.Sprintf("Vulnerable dependency %s@%s (%s)", dep.name, dep.version, vuln.ID),
					Evidence: dep.evidence,
				})
				break // one finding per dependency; advisory ID is the evidence anchor
			}
		}
		if failed > 0 {
			warnings = append(warnings, fmt.Sprintf("supply-chain: OSV lookup failed for %d dependencies; those were not checked", failed))
		}
	}

	sortSupplyChainFindings(*findings)
	return *findings, warnings
}

func checkConfigSecrets(file string, lines []string, add func(deterministicAuditFinding)) {
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
			continue
		}
		matched := false
		for _, shape := range secretShapeRes {
			// The canonical AWS documentation example key is not a leak.
			if shape.re.MatchString(line) && !strings.Contains(line, "AKIAIOSFODNN7EXAMPLE") {
				add(deterministicAuditFinding{
					Severity: "critical",
					File:     file,
					Line:     i + 1,
					Title:    "Leaked secret in config file (" + shape.label + ")",
					Evidence: line,
				})
				matched = true
				break
			}
		}
		if matched {
			continue
		}
		if m := secretAssignRe.FindStringSubmatch(line); m != nil {
			value := strings.Trim(m[2], `"'`)
			if secretValueTrapRe.MatchString(value) || strings.Contains(value, "${") || strings.Contains(value, "{{") {
				continue
			}
			add(deterministicAuditFinding{
				Severity: "high",
				File:     file,
				Line:     i + 1,
				Title:    "Hardcoded secret value in config file (" + strings.ToLower(m[1]) + ")",
				Evidence: line,
			})
		}
	}
}

func checkWorkflow(file string, lines []string, add func(deterministicAuditFinding)) {
	hasPRTarget := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "#") && strings.Contains(trimmed, "pull_request_target") {
			hasPRTarget = true
			break
		}
	}
	permIndent := -1
	// inCheckoutStep tracks whether the current step is an
	// actions/checkout step, so a head ref in an env: mapping (which
	// checks out nothing) is not reported as a head checkout.
	inCheckoutStep := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if stepStartRe.MatchString(line) {
			inCheckoutStep = strings.Contains(line, "actions/checkout")
		} else if m := workflowUsesRe.FindStringSubmatch(line); m != nil && strings.HasPrefix(m[1], "actions/checkout") {
			inCheckoutStep = true
		}

		// permissions: write-all / inline map / block entries.
		if m := permissionsLineRe.FindStringSubmatch(line); m != nil {
			rest := strings.TrimSpace(m[2])
			if idx := strings.Index(rest, "#"); idx >= 0 {
				rest = strings.TrimSpace(rest[:idx])
			}
			permIndent = indent
			if rest == "write-all" {
				add(deterministicAuditFinding{
					Severity: "high", File: file, Line: i + 1,
					Title:    "CI workflow grants write-all permissions",
					Evidence: line,
				})
				permIndent = -1
			} else if strings.HasPrefix(rest, "{") {
				for _, entry := range strings.Split(strings.Trim(rest, "{}"), ",") {
					if em := permissionEntryRe.FindStringSubmatch(strings.TrimSpace(entry)); em != nil && em[2] == "write" && em[1] != "id-token" {
						add(deterministicAuditFinding{
							Severity: "medium", File: file, Line: i + 1,
							Title:    "CI workflow grants " + em[1] + ": write permission",
							Evidence: line,
						})
					}
				}
				permIndent = -1
			} else if rest != "" {
				permIndent = -1 // e.g. read-all: safe
			}
			continue
		}
		if permIndent >= 0 {
			if indent <= permIndent {
				permIndent = -1
			} else if em := permissionEntryRe.FindStringSubmatch(line); em != nil && em[2] == "write" && em[1] != "id-token" {
				add(deterministicAuditFinding{
					Severity: "medium", File: file, Line: i + 1,
					Title:    "CI workflow grants " + em[1] + ": write permission",
					Evidence: line,
				})
				continue
			}
		}

		// pull_request_target + checkout of the PR head runs untrusted
		// code with a privileged token.
		if hasPRTarget && inCheckoutStep && headCheckoutRefRe.MatchString(line) {
			add(deterministicAuditFinding{
				Severity: "high", File: file, Line: i + 1,
				Title:    "pull_request_target workflow checks out the pull request head",
				Evidence: line,
			})
			continue
		}

		// Unpinned actions: anything not pinned to a full commit SHA can
		// be moved under the workflow. Local and docker actions are out
		// of scope.
		if m := workflowUsesRe.FindStringSubmatch(line); m != nil {
			uses := m[1]
			if strings.HasPrefix(uses, "./") || strings.HasPrefix(uses, "../") || strings.HasPrefix(uses, "docker://") {
				continue
			}
			at := strings.LastIndex(uses, "@")
			if at < 0 {
				add(deterministicAuditFinding{
					Severity: "medium", File: file, Line: i + 1,
					Title:    "CI action is not pinned to any ref (" + uses + ")",
					Evidence: line,
				})
			} else if ref := uses[at+1:]; !shaPinRe.MatchString(ref) {
				add(deterministicAuditFinding{
					Severity: "low", File: file, Line: i + 1,
					Title:    "CI action pinned to a mutable ref instead of a commit SHA (" + uses + ")",
					Evidence: line,
				})
			}
		}
	}
}

type manifestDependency struct {
	ecosystem string
	name      string
	version   string
	file      string
	line      int
	evidence  string
}

var (
	looseExactVersionRe = regexp.MustCompile(`^\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.-]+)?$`)
	exactVersionRe      = regexp.MustCompile(`^v?(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)$`)
	requirementsRe      = regexp.MustCompile(`^([A-Za-z0-9._-]+)==([0-9][^\s;]+)`)
	goRequireRe         = regexp.MustCompile(`^\s*(?:require\s+)?([a-z0-9./~-]+\.[a-z]{2,}[^\s]*)\s+(v\d+\.\d+\.\d+[^\s]*)`)
	cargoDepRe          = regexp.MustCompile(`^\s*([A-Za-z0-9_-]+)\s*=\s*(?:"([^"]+)"|\{[^}]*version\s*=\s*"([^"]+)")`)
	manifestLineFor     = func(lines []string, name, version string) (int, string) {
		for i, line := range lines {
			if strings.Contains(line, `"`+name+`"`) && strings.Contains(line, version) {
				return i + 1, line
			}
		}
		for i, line := range lines {
			if strings.Contains(line, `"`+name+`"`) {
				return i + 1, line
			}
		}
		return 1, name
	}
)

// parseManifestDependencies extracts exact-version dependencies from the
// manifests OSV can answer for: package.json (npm), requirements.txt
// (PyPI), go.mod (Go), Cargo.toml (crates.io), composer.json (Packagist).
// Ranges, wildcards, and path/git/workspace references are skipped: only a
// pinned version can be proven vulnerable.
func parseManifestDependencies(files []ReviewContentItem) []manifestDependency {
	var deps []manifestDependency
	seen := map[string]bool{}
	add := func(d manifestDependency) {
		key := d.ecosystem + "\x00" + d.name + "\x00" + d.version
		if d.name == "" || d.version == "" || seen[key] {
			return
		}
		seen[key] = true
		deps = append(deps, d)
	}
	for _, file := range files {
		base := strings.ToLower(path.Base(file.Path))
		lines := strings.Split(strings.ReplaceAll(file.Content, "\r\n", "\n"), "\n")
		switch base {
		case "package.json", "composer.json":
			var manifest struct {
				Dependencies    map[string]string `json:"dependencies"`
				DevDependencies map[string]string `json:"devDependencies"`
				Require         map[string]string `json:"require"`
				RequireDev      map[string]string `json:"require-dev"`
			}
			if json.Unmarshal([]byte(strings.TrimPrefix(file.Content, "\ufeff")), &manifest) != nil {
				continue
			}
			ecosystem := "npm"
			groups := []map[string]string{manifest.Dependencies, manifest.DevDependencies}
			if base == "composer.json" {
				ecosystem = "Packagist"
				groups = []map[string]string{manifest.Require, manifest.RequireDev}
			}
			for _, group := range groups {
				for name, raw := range group {
					if name == "php" || strings.HasPrefix(name, "ext-") {
						continue
					}
					m := exactVersionRe.FindStringSubmatch(strings.TrimSpace(raw))
					if m == nil {
						continue
					}
					line, evidence := manifestLineFor(lines, name, raw)
					add(manifestDependency{ecosystem: ecosystem, name: name, version: m[1], file: file.Path, line: line, evidence: evidence})
				}
			}
		case "requirements.txt":
			for i, line := range lines {
				if m := requirementsRe.FindStringSubmatch(strings.TrimSpace(line)); m != nil && looseExactVersionRe.MatchString(m[2]) {
					add(manifestDependency{ecosystem: "PyPI", name: m[1], version: m[2], file: file.Path, line: i + 1, evidence: line})
				}
			}
		case "go.mod":
			inRequireBlock := false
			for i, line := range lines {
				trimmed := strings.TrimSpace(line)
				switch {
				case trimmed == "require (":
					inRequireBlock = true
					continue
				case trimmed == ")":
					inRequireBlock = false
					continue
				case strings.HasPrefix(trimmed, "exclude") || strings.HasPrefix(trimmed, "replace") || strings.HasPrefix(trimmed, "retract"):
					continue
				}
				if !inRequireBlock && !strings.HasPrefix(trimmed, "require ") {
					continue
				}
				if m := goRequireRe.FindStringSubmatch(line); m != nil && strings.Contains(m[1], ".") {
					add(manifestDependency{ecosystem: "Go", name: m[1], version: m[2], file: file.Path, line: i + 1, evidence: line})
				}
			}
		case "cargo.toml":
			inDeps := false
			for i, line := range lines {
				trimmed := strings.TrimSpace(line)
				if strings.HasPrefix(trimmed, "[") {
					inDeps = trimmed == "[dependencies]" || trimmed == "[dev-dependencies]" || trimmed == "[build-dependencies]"
					continue
				}
				if !inDeps {
					continue
				}
				if m := cargoDepRe.FindStringSubmatch(line); m != nil {
					raw := m[2]
					if raw == "" {
						raw = m[3]
					}
					// Cargo "1.2.3" is a compatible range; only "=1.2.3"
					// is an exact pin that can be proven vulnerable.
					if vm := exactVersionRe.FindStringSubmatch(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "="))); strings.HasPrefix(strings.TrimSpace(raw), "=") && vm != nil {
						add(manifestDependency{ecosystem: "crates.io", name: m[1], version: vm[1], file: file.Path, line: i + 1, evidence: line})
					}
				}
			}
		}
	}
	sort.Slice(deps, func(i, j int) bool {
		if deps[i].file != deps[j].file {
			return deps[i].file < deps[j].file
		}
		return deps[i].name < deps[j].name
	})
	return deps
}

// applyDeterministicSupplyChainFindings merges supply-chain findings into a
// review outcome after citation verification, mirroring the structure path.
// Audit jobs are excluded: the audit pipeline adds these findings itself
// (with pre-redacted evidence) and double-reporting would duplicate them.
func applyDeterministicSupplyChainFindings(ctx context.Context, findings []ReviewFinding, citations citationStats, jobID string, contents, contextFiles []ReviewContentItem) ([]ReviewFinding, citationStats, error) {
	if strings.HasPrefix(jobID, auditJobPrefix) {
		return findings, citations, nil
	}
	files := append(append([]ReviewContentItem{}, contents...), contextFiles...)
	det, warnings := supplyChainFindings(ctx, files, defaultSupplyChainOSVQuerier(), false)
	for _, warning := range warnings {
		// Review results have no warnings channel; keep incomplete
		// checks visible in the platform log instead of silent.
		log.Printf("veriforge platform: %s", sanitizeForLog(warning))
	}
	if len(det) == 0 {
		return findings, citations, nil
	}
	detRaw := make([]ReviewFinding, 0, len(det))
	for _, f := range det {
		detRaw = append(detRaw, ReviewFinding{
			Severity: f.Severity,
			File:     f.File,
			Line:     f.Line,
			Title:    "Supply chain: " + f.Title,
			Evidence: f.Evidence,
		})
	}
	detVerified, _, err := verifyFindingCitations(ctx, detRaw, contents)
	if err != nil {
		return findings, citations, err
	}
	if len(detVerified) == 0 {
		return findings, citations, nil
	}
	keyOf := func(finding ReviewFinding) string {
		return fmt.Sprintf("%s\x00%d\x00%s", finding.File, finding.Line, normalizeChunkTitle(finding.Title))
	}
	seen := make(map[string]bool)
	for _, finding := range findings {
		seen[keyOf(finding)] = true
	}
	merged := append([]ReviewFinding{}, findings...)
	added := 0
	for _, finding := range detVerified {
		if seen[keyOf(finding)] {
			continue
		}
		seen[keyOf(finding)] = true
		merged = append(merged, finding)
		added++
	}
	citations.Verified += added
	return merged, citations, nil
}
