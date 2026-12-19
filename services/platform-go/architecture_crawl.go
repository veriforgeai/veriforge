package main

// Architecture crawl product findings: deterministic cross-artifact
// structure checks run by Veriforge itself on submitted projects, not
// only as CI tests on this repository. Four checkers compare claims
// across files in one submission:
//
//  1. Docs vs code: endpoint/page claims in submitted docs must resolve
//     to a route defined in the submitted code.
//  2. Example vs schema: documented JSON examples and mandatory-field
//     prose must agree with contract schemas in the submission.
//  3. Anchors and links: internal markdown links and anchors (and
//     dashboard-style /docs#anchor hrefs) must point at targets that
//     exist in the submission.
//  4. Claim vs evidence: measured/precision/benchmark claims with
//     numbers must point at a measurement artifact, and fixture
//     results must never be labeled as measured quality.
//
// No model is in the loop. Every checker is trap-clean by design: when
// the submitted file set cannot prove a defect (a partial review diff,
// a docs-only bundle with no route definitions, a schema that is not
// in the submission), the checker stays silent instead of guessing.
// completeBundle distinguishes a codebase-audit bundle (treated as the
// whole project, so absence is provable) from a review diff (partial,
// so only self-contained checks run). See docs/architecture-crawl.md.

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"html"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

// structureCategory is the audit finding category for every structure
// finding. The audit contract keeps category a free string; this value
// is documented in docs/audit-mode.md and docs/architecture-crawl.md.
const structureCategory = "architecture"

const maxStructureFindings = 100

type structureOptions struct {
	externalLinks   bool
	externalChecker *externalLinkChecker
	ctx             context.Context
}

type structureExternalCandidate struct {
	doc  string
	line int
	raw  string
	url  string
}

// structureExternalLinkFindings runs only the external link checker
// over a complete bundle, so audit queueing never waits on the
// network: non-waiting submissions check links after the job is
// durably queued and append the results to the stored record.
func structureExternalLinkFindings(files []ReviewContentItem, options structureOptions) ([]deterministicAuditFinding, []string) {
	if !options.externalLinks {
		return nil, nil
	}
	checker := &structureChecker{
		primary:        files,
		completeBundle: true,
		options:        options,
		byPath:         make(map[string]string),
		byLocation:     make(map[string]int),
	}
	for _, doc := range checker.primary {
		if !isStructureDocFile(doc.Path) || isStructureTestFile(doc.Path) {
			continue
		}
		var fenceChar byte
		fenceLen := 0
		for idx, raw := range structureLines(doc.Content) {
			isFence, nextChar, nextLen := structureFenceState(raw, fenceChar, fenceLen)
			fenceChar, fenceLen = nextChar, nextLen
			if isFence || fenceChar != 0 {
				continue
			}
			line := structureDoubleCodeRe.ReplaceAllString(raw, "")
			line = structureInlineCodeRe.ReplaceAllString(line, "")
			for _, target := range structureLinkTargets(line) {
				checker.collectExternalCandidate(doc, idx+1, raw, target)
			}
			for _, m := range structureAutolinkRe.FindAllStringSubmatch(line, -1) {
				checker.collectExternalCandidate(doc, idx+1, raw, m[1])
			}
			for _, m := range structureHrefRe.FindAllStringSubmatch(line, -1) {
				checker.collectExternalCandidate(doc, idx+1, raw, m[1])
			}
		}
	}
	checker.checkExternalLinks()
	return checker.findings, checker.warnings
}

type structureChecker struct {
	primary        []ReviewContentItem
	supporting     []ReviewContentItem
	completeBundle bool
	options        structureOptions
	byPath         map[string]string
	findings       []deterministicAuditFinding
	byLocation     map[string]int
	warnings       []string
	external       []structureExternalCandidate
}

// structureFindings runs the four structure checkers over a submission.
// Claims are read from primary files only; supporting files (review
// context files) can back a claim (routes, schemas, link targets) but
// never originate one, so every finding cites a primary file line.
func structureFindings(primary, supporting []ReviewContentItem, completeBundle bool) ([]deterministicAuditFinding, []string) {
	return structureFindingsWithOptions(primary, supporting, completeBundle, structureOptions{})
}

func structureFindingsWithOptions(primary, supporting []ReviewContentItem, completeBundle bool, options structureOptions) ([]deterministicAuditFinding, []string) {
	c := &structureChecker{
		primary:        primary,
		supporting:     supporting,
		completeBundle: completeBundle,
		options:        options,
		byPath:         make(map[string]string),
		byLocation:     make(map[string]int),
	}
	for _, item := range supporting {
		if _, exists := c.byPath[item.Path]; !exists {
			c.byPath[item.Path] = item.Content
		}
	}
	for _, item := range primary {
		c.byPath[item.Path] = item.Content
	}
	c.checkDocsVsCode()
	c.checkExampleVsSchema()
	c.checkAnchorsLinks()
	c.checkClaimVsEvidence()
	if len(c.findings) > maxStructureFindings {
		omitted := len(c.findings) - maxStructureFindings
		sort.Slice(c.findings, func(i, j int) bool {
			wi, wj := severityWeight(c.findings[i].Severity), severityWeight(c.findings[j].Severity)
			if wi != wj {
				return wi > wj
			}
			if c.findings[i].File != c.findings[j].File {
				return c.findings[i].File < c.findings[j].File
			}
			if c.findings[i].Line != c.findings[j].Line {
				return c.findings[i].Line < c.findings[j].Line
			}
			return c.findings[i].Title < c.findings[j].Title
		})
		c.findings = c.findings[:maxStructureFindings]
		c.warnings = append(c.warnings, fmt.Sprintf(
			"Structure findings capped at %d; %d lower-severity structure findings omitted.",
			maxStructureFindings, omitted))
	}
	sort.Slice(c.findings, func(i, j int) bool {
		if c.findings[i].File != c.findings[j].File {
			return c.findings[i].File < c.findings[j].File
		}
		if c.findings[i].Line != c.findings[j].Line {
			return c.findings[i].Line < c.findings[j].Line
		}
		return c.findings[i].Title < c.findings[j].Title
	})
	return c.findings, c.warnings
}

// emit records one structure finding, merging findings that share a
// file and line so downstream file:line:category dedupe in audit
// ranking can never swallow a distinct structure defect.
func (c *structureChecker) emit(severity, file string, line int, title, evidence string) {
	if line < 1 {
		line = 1
	}
	title = redactSecretsInText(strings.TrimSpace(title))
	evidence = redactSecretsInText(strings.TrimSpace(evidence))
	if title == "" || file == "" {
		return
	}
	key := file + "\x00" + strconv.Itoa(line)
	if idx, exists := c.byLocation[key]; exists {
		existing := &c.findings[idx]
		if !strings.Contains(existing.Title, title) {
			existing.Title += "; " + title
		}
		if severityWeight(severity) > severityWeight(existing.Severity) {
			existing.Severity = severity
		}
		return
	}
	c.byLocation[key] = len(c.findings)
	c.findings = append(c.findings, deterministicAuditFinding{
		Severity: severity,
		File:     file,
		Line:     line,
		Category: structureCategory,
		Exposure: AuditExposureUnknown,
		Title:    title,
		Evidence: evidence,
	})
}

func severityWeight(severity string) int {
	switch severity {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	case "info":
		return 1
	default:
		return 0
	}
}

func structureLines(content string) []string {
	content = strings.TrimPrefix(content, "\ufeff")
	lines := strings.Split(content, "\n")
	for i := range lines {
		lines[i] = strings.TrimSuffix(lines[i], "\r")
	}
	return lines
}

func isStructureDocFile(filePath string) bool {
	lower := strings.ToLower(filePath)
	base := path.Base(lower)
	if strings.HasPrefix(base, "readme") {
		return true
	}
	switch path.Ext(lower) {
	case ".md", ".markdown", ".mdx":
		return true
	}
	return false
}

// isStructureHistoricalDoc reports logs and changelogs whose entries
// describe the past; claim checkers skip them, anchor checks do not.
func isStructureHistoricalDoc(filePath string) bool {
	base := strings.ToLower(path.Base(filePath))
	switch base {
	case "runbook.md", "changelog.md", "history.md", "changes.md", "news.md":
		return true
	}
	return false
}

func isStructureTestFile(filePath string) bool {
	lower := strings.ToLower(filePath)
	base := path.Base(lower)
	if strings.HasSuffix(base, "_test.go") || strings.HasSuffix(base, ".test.ts") ||
		strings.HasSuffix(base, ".test.tsx") || strings.HasSuffix(base, ".test.js") ||
		strings.HasSuffix(base, ".spec.ts") || strings.HasSuffix(base, ".spec.js") {
		return true
	}
	if strings.HasPrefix(base, "test_") && strings.HasSuffix(base, ".py") {
		return true
	}
	for _, segment := range strings.Split(lower, "/") {
		if segment == "tests" || segment == "test" || segment == "__tests__" || segment == "fixtures" {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------
// Checker 1: docs vs code
// ---------------------------------------------------------------------

type structureRoute struct {
	method       string // "" means any method
	path         string // normalized
	wildcardTail bool   // final segment came from an unknown runtime value
	owner        string // receiver/router variable that registered it
	pos          int    // registration offset in its file
}

// structureDynamicRoute is a registration whose runtime prefix is
// unknown but whose literal suffix is known, for example
// prefix + "/users". A documented endpoint ending in that suffix
// could be backed by the registration, so it is skipped with a
// warning instead of reported; unrelated endpoints are still caught.
type structureDynamicRoute struct {
	method       string
	suffix       string
	owner        string
	mountPrefix  string // known mount the claim must sit under
	wildcardTail bool
	pos          int
}

var (
	structureGoMuxRouteRe     = regexp.MustCompile(`"(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) (/[^"]*)"`)
	structureGoRegistrationRe = regexp.MustCompile(`\bHandleFunc\s*\(|\.Handle\s*\(`)
	structureGoHandleRe       = regexp.MustCompile(`\.(HandleFunc|Handle|GET|POST|PUT|DELETE|PATCH|Get|Post|Put|Delete|Patch)\s*\(\s*"([^"]+)"`)
	structureRustAxumRe       = regexp.MustCompile(`\.route\(\s*"([^"]+)"\s*,\s*(get|post|put|patch|delete)?`)
	structureRustAttrRe       = regexp.MustCompile(`#\[(?:actix_web::)?(get|post|put|delete|patch)\s*\(\s*"([^"]+)"`)
	structurePyDecoratorRe    = regexp.MustCompile(`@\w+\.(route|get|post|put|delete|patch)\s*\(\s*['"]([^'"]+)['"]`)
	structurePyDjangoRe       = regexp.MustCompile(`\b(?:re_path|path)\s*\(\s*r?['"]([^'"]*)['"]`)
	structurePySelfPathRe     = regexp.MustCompile(`self\.path\s*(?:==|!=)\s*"([^"]+)"`)
	structureJSRouteRe        = regexp.MustCompile("\\b(?:app|router|server|fastify|api|hono)\\.(get|post|put|delete|patch|all)\\s*\\(\\s*['\"`]([^'\"`]+)['\"`]")
	structureJSSpaPathnameRe  = regexp.MustCompile(`pathname === '(/[^']*)'`)
	structureJSRouteElemRe    = regexp.MustCompile(`<Route[^>]*\bpath=["']([^"']+)["']`)
	structureJSRouteObjectRe  = regexp.MustCompile(`\bpath:\s*['"](/[^'"]*)['"]`)
	structureNginxRe          = regexp.MustCompile(`location\s+(?:=\s+|\^~\s+)?(/[^\s{]+)\s*\{`)
	structurePHPRouteRe       = regexp.MustCompile(`register_rest_route\s*\(\s*['"]([^'"]+)['"]\s*,\s*['"]([^'"]+)['"]`)
	structureLaravelRe        = regexp.MustCompile(`Route::(get|post|put|patch|delete|any)\s*\(\s*['"]([^'"]+)['"]`)

	structureClaimMethodRe = regexp.MustCompile(`\b(GET|POST|PUT|PATCH|DELETE)\s+(/[A-Za-z0-9_/{}/.*:\[\]-]+)`)
	structureClaimBareRe   = regexp.MustCompile("`(/[A-Za-z0-9_/{}/.*:\\[\\]-]+)`")
	structureClaimHrefRe   = regexp.MustCompile(`href\s*=\s*["'](/[A-Za-z0-9_/{}/.-]*)["']`)
	structureVersionOnlyRe = regexp.MustCompile(`^/v\d+$`)
	structureParamRe       = regexp.MustCompile(`\{[^}]+\}|:[A-Za-z_][A-Za-z0-9_]*|<[^>]+>|\[[^\]]+\]`)
)

var structureFilesystemRoots = map[string]bool{
	"tmp": true, "root": true, "etc": true, "usr": true, "var": true,
	"home": true, "opt": true, "dev": true, "proc": true, "sys": true,
	"run": true, "mnt": true, "media": true, "srv": true, "boot": true,
}

var structureAssetExtensions = map[string]bool{
	".md": true, ".markdown": true, ".json": true, ".png": true,
	".jpg": true, ".jpeg": true, ".gif": true, ".svg": true,
	".css": true, ".js": true, ".ts": true, ".ico": true,
	".txt": true, ".xml": true, ".pdf": true, ".zip": true,
	".woff": true, ".woff2": true, ".map": true, ".sock": true,
	".log": true, ".db": true, ".sqlite": true, ".pem": true, ".key": true,
}

// normalizeStructureCodePath normalizes a route from code without
// stripping literal punctuation the way prose claims are cleaned.
func normalizeStructureCodePath(raw string) string {
	raw = strings.Split(raw, "?")[0]
	raw = strings.Split(raw, "#")[0]
	raw = structureParamRe.ReplaceAllString(raw, "{}")
	if len(raw) > 1 {
		raw = strings.TrimRight(raw, "/")
	}
	if raw == "" {
		return "/"
	}
	return raw
}

func normalizeStructurePath(raw string) string {
	raw = strings.Split(raw, "?")[0]
	raw = strings.Split(raw, "#")[0]
	raw = strings.TrimRight(raw, ".,;:)")
	raw = structureParamRe.ReplaceAllString(raw, "{}")
	if len(raw) > 1 {
		raw = strings.TrimRight(raw, "/")
	}
	if raw == "" {
		return "/"
	}
	return raw
}

// structureSegmentPatternMatch matches a claim segment against a
// route segment containing {} placeholders, checking every literal
// fragment around each placeholder in order.
func structureSegmentPatternMatch(pattern, claim string) bool {
	if !strings.Contains(pattern, "{}") {
		return pattern == claim || pattern == "*"
	}
	fragments := strings.Split(pattern, "{}")
	rest := claim
	for i, fragment := range fragments {
		if fragment == "" {
			continue
		}
		if i == 0 {
			if !strings.HasPrefix(rest, fragment) {
				return false
			}
			rest = rest[len(fragment):]
			continue
		}
		if i == len(fragments)-1 {
			return strings.HasSuffix(rest, fragment) && len(rest) >= len(fragment)
		}
		idx := strings.Index(rest, fragment)
		if idx < 0 {
			return false
		}
		rest = rest[idx+len(fragment):]
	}
	return true
}

func structureSegmentsMatch(claim, route string) bool {
	claimParts := strings.FieldsFunc(claim, func(r rune) bool { return r == '/' })
	routeParts := strings.FieldsFunc(route, func(r rune) bool { return r == '/' })
	if strings.HasSuffix(claim, "/*") {
		prefix := claimParts[:len(claimParts)-1]
		if len(routeParts) <= len(prefix) {
			return false
		}
		for i, part := range prefix {
			if part == "{}" || part == "*" || structureSegmentPatternMatch(routeParts[i], part) {
				continue
			}
			return false
		}
		return true
	}
	if len(claimParts) != len(routeParts) {
		if len(claimParts) == 0 || !strings.HasSuffix(claimParts[len(claimParts)-1], "*") ||
			len(routeParts) < len(claimParts) {
			return false
		}
		// The glob segment still prefix-matches its route segment;
		// only deeper route segments are unconstrained.
		routeParts = routeParts[:len(claimParts)]
	}
	for i, part := range claimParts {
		if routeParts[i] == "{}" || routeParts[i] == "*" || part == "{}" || part == "*" || part == routeParts[i] {
			continue
		}
		if strings.HasSuffix(part, "*") && strings.HasPrefix(routeParts[i], strings.TrimSuffix(part, "*")) {
			continue
		}
		if structureSegmentPatternMatch(routeParts[i], part) {
			continue
		}
		return false
	}
	return true
}

// ---------------------------------------------------------------------
// Dynamic route expression resolution
//
// Route registrations are often built at runtime from same-file
// constants, concatenation, formatting, or interpolation. The helpers
// below evaluate those expressions deterministically without running
// any submitted code. A value that cannot be resolved becomes a {}
// segment; an unknown leading value becomes an unknown-prefix dynamic
// route carrying only its known literal suffix.
// ---------------------------------------------------------------------

type structureExprValue struct {
	value         string
	known         bool
	unknownPrefix bool
	wildcardTail  bool
}

// structureExprText renders a value for substitution into a larger
// expression, restoring the unknown-prefix marker.
func structureExprText(value structureExprValue) string {
	if value.unknownPrefix {
		return "{}" + value.value
	}
	return value.value
}

func structureBindings(ext, content string) map[string]string {
	patterns := map[string][]*regexp.Regexp{
		".go": {
			regexp.MustCompile("(?m)\\b(?:const|var)\\s+([A-Za-z_]\\w*)\\s*(?:string\\s*)?=\\s*([^;\\n]+)"),
			regexp.MustCompile("(?m)^\\s*([A-Za-z_]\\w*)\\s*=\\s*([^=\\s][^;\\n]*)"),
			regexp.MustCompile("(?m)^\\s*([A-Za-z_]\\w*)\\s*(?:string\\s*)?=\\s*(\"[^\"]*\"|`[^`]*`)\\s*$"),
			regexp.MustCompile("\\b([A-Za-z_]\\w*)\\s*:=\\s*([^;\\n]+)"),
		},
		".rs": {
			regexp.MustCompile("\\b(?:const|static)\\s+([A-Za-z_]\\w*)\\s*:\\s*[^=]+?=\\s*([^;\\n]+)"),
			regexp.MustCompile("(?m)^\\s*([A-Za-z_]\\w*)\\s*=\\s*([^=\\s][^;\\n]*)"),
			regexp.MustCompile("\\blet\\s+(?:mut\\s+)?([A-Za-z_]\\w*)\\s*(?::[^=]+)?=\\s*([^;\\n]+)"),
		},
		".py": {
			regexp.MustCompile("(?m)^[ \\t]*([A-Za-z_]\\w*)\\s*=\\s*(.+)$"),
		},
		".js": {
			regexp.MustCompile("\\b(?:const|let|var)\\s+([A-Za-z_$][\\w$]*)\\s*=\\s*([^;\\n]+)"),
			regexp.MustCompile("(?m)^\\s*([A-Za-z_$][\\w$]*)\\s*=\\s*([^=\\s][^;\\n]*)"),
		},
		".php": {
			regexp.MustCompile("\\bconst\\s+([A-Za-z_]\\w*)\\s*=\\s*([^;\\n]+)"),
			regexp.MustCompile("\\bdefine\\s*\\(\\s*['\"]([A-Za-z_]\\w*)['\"]\\s*,\\s*([^)\\n]+)\\)"),
			regexp.MustCompile("\\$([A-Za-z_]\\w*)\\s*=\\s*([^;\\n]+)"),
		},
	}
	if ext == ".jsx" || ext == ".ts" || ext == ".tsx" || ext == ".mjs" || ext == ".cjs" {
		ext = ".js"
	}
	bindings := make(map[string]string)
	ambiguous := make(map[string]bool)
	for _, re := range patterns[ext] {
		for _, m := range re.FindAllStringSubmatch(content, -1) {
			name := m[1]
			expr := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(m[2]), ","))
			if ambiguous[name] {
				continue
			}
			if existing, ok := bindings[name]; ok && existing != expr {
				// Reassigned or branch-dependent bindings cannot be
				// resolved deterministically; treat them as unknown.
				delete(bindings, name)
				ambiguous[name] = true
				continue
			}
			bindings[name] = expr
		}
	}
	return bindings
}

// structureSplitTopLevel splits expr on separator bytes that sit at
// nesting depth zero, outside string and template literals.
func structureSplitTopLevel(expr string, separators string) []string {
	var parts []string
	depth := 0
	var quote byte
	start := 0
	for i := 0; i < len(expr); i++ {
		ch := expr[i]
		if quote != 0 {
			if ch == '\\' && quote != '`' {
				i++
				continue
			}
			if ch == quote {
				quote = 0
			}
			continue
		}
		switch ch {
		case '\'', '"', '`':
			quote = ch
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		default:
			if depth == 0 && strings.IndexByte(separators, ch) >= 0 {
				if ch == '.' {
					// PHP concatenation only: not ->, ::, or decimals.
					if i+1 < len(expr) && (expr[i+1] >= '0' && expr[i+1] <= '9') {
						continue
					}
					if i > 0 && (expr[i-1] == '-' || expr[i-1] == ':') {
						continue
					}
				}
				if ch == '+' && i+1 < len(expr) && expr[i+1] == '+' {
					continue
				}
				parts = append(parts, expr[start:i])
				start = i + 1
			}
		}
	}
	parts = append(parts, expr[start:])
	return parts
}

// structureCallArgs parses the argument list whose opening parenthesis
// is at openIdx, returning top-level comma-separated arguments.
func structureCallArgs(content string, openIdx int) []string {
	if openIdx < 0 || openIdx >= len(content) || content[openIdx] != '(' {
		return nil
	}
	depth := 0
	var quote byte
	for i := openIdx; i < len(content); i++ {
		ch := content[i]
		if quote != 0 {
			if ch == '\\' && quote != '`' {
				i++
				continue
			}
			if ch == quote {
				quote = 0
			}
			continue
		}
		switch ch {
		case '\'', '"', '`':
			quote = ch
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				inner := content[openIdx+1 : i]
				if strings.TrimSpace(inner) == "" {
					return nil
				}
				args := structureSplitTopLevel(inner, ",")
				// A trailing comma does not create an empty argument;
				// an explicitly quoted empty string is preserved.
				if len(args) > 1 && strings.TrimSpace(args[len(args)-1]) == "" {
					args = args[:len(args)-1]
				}
				return args
			}
		}
	}
	return nil
}

// structureCallEnd returns the index just past the closing
// parenthesis of the call whose opening parenthesis is at openIdx.
func structureCallEnd(content string, openIdx int) int {
	depth := 0
	var quote byte
	for i := openIdx; i < len(content); i++ {
		ch := content[i]
		if quote != 0 {
			if ch == '\\' && quote != '`' {
				i++
				continue
			}
			if ch == quote {
				quote = 0
			}
			continue
		}
		switch ch {
		case '\'', '"', '`':
			quote = ch
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return len(content)
}

func structureUnescape(raw string) string {
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		if raw[i] == '\\' && i+1 < len(raw) {
			i++
			if (raw[i] == 'x' || raw[i] == 'u' || raw[i] == 'U') && i+1 < len(raw) {
				width := map[byte]int{'x': 2, 'u': 4, 'U': 8}[raw[i]]
				if i+width < len(raw)+1 && i+1+width <= len(raw) {
					if code, err := strconv.ParseInt(raw[i+1:i+1+width], 16, 32); err == nil {
						b.WriteRune(rune(code))
						i += width
						continue
					}
				}
			}
			switch raw[i] {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'r':
				b.WriteByte('\r')
			default:
				b.WriteByte(raw[i])
			}
			continue
		}
		b.WriteByte(raw[i])
	}
	return b.String()
}

var (
	structureJSInterpRe  = regexp.MustCompile(`\$\{([^}]*)\}`)
	structurePHPInterpRe = regexp.MustCompile(`\{\$[^}]*\}|\$\{[^}]*\}|\$([A-Za-z_]\w*)(?:\[[^\]]*\]|->[A-Za-z_]\w*)?`)
	structurePyInterpRe  = regexp.MustCompile(`\{([^{}]*)\}`)
	structureIdentRe     = regexp.MustCompile(`^\$?([A-Za-z_]\w*)(?:(?:::|\.|->)([A-Za-z_]\w*))*$`)
)

// structureLiteralValue evaluates a quoted literal, resolving simple
// interpolation of same-file bindings and marking the rest unknown.
func structureLiteralValue(expr, ext string, bindings map[string]string, depth int) (structureExprValue, bool) {
	trimmed := strings.TrimSpace(expr)
	prefix := ""
	rest := trimmed
	for len(rest) > 0 && strings.IndexByte("fFrRbB", rest[0]) >= 0 && len(rest) > 1 &&
		(rest[1] == '\'' || rest[1] == '"' || (len(rest) > 2 && strings.IndexByte("fFrRbB", rest[1]) >= 0)) {
		prefix += strings.ToLower(rest[:1])
		rest = rest[1:]
		if len(prefix) > 2 {
			break
		}
	}
	if len(rest) < 2 {
		return structureExprValue{}, false
	}
	quote := rest[0]
	if quote != '\'' && quote != '"' && quote != '`' {
		return structureExprValue{}, false
	}
	if rest[len(rest)-1] != quote {
		return structureExprValue{}, false
	}
	inner := rest[1 : len(rest)-1]
	known := true
	lookup := func(name string) string {
		name = strings.TrimSpace(name)
		if v, ok := bindings[name]; ok && depth < 8 {
			evaluated := structureEvalExpr(v, ext, bindings, depth+1)
			if evaluated.known {
				return evaluated.value
			}
			known = false
			return structureExprText(evaluated)
		}
		known = false
		return "{}"
	}
	switch {
	case ext == ".php" && quote == '"':
		inner = structurePHPInterpRe.ReplaceAllStringFunc(inner, func(match string) string {
			m := structurePHPInterpRe.FindStringSubmatch(match)
			for _, group := range m[1:] {
				if group != "" {
					return lookup(group)
				}
			}
			return "{}"
		})
	case (ext == ".js" || ext == ".jsx" || ext == ".ts" || ext == ".tsx" || ext == ".mjs" || ext == ".cjs") && quote == '`':
		inner = structureJSInterpRe.ReplaceAllStringFunc(inner, func(match string) string {
			m := structureJSInterpRe.FindStringSubmatch(match)
			return lookup(m[1])
		})
	case ext == ".py" && strings.Contains(prefix, "f"):
		inner = strings.ReplaceAll(inner, "{{", "\x00")
		inner = strings.ReplaceAll(inner, "}}", "\x01")
		inner = structurePyInterpRe.ReplaceAllStringFunc(inner, func(match string) string {
			m := structurePyInterpRe.FindStringSubmatch(match)
			name := strings.TrimSpace(strings.Split(strings.Split(m[1], "!")[0], ":")[0])
			return lookup(name)
		})
		inner = strings.ReplaceAll(inner, "\x00", "{")
		inner = strings.ReplaceAll(inner, "\x01", "}")
	}
	interpolated := !known
	value := structureUnescape(inner)
	if ext == ".go" && (quote == '"' || quote == '`') {
		if unquoted, err := strconv.Unquote(rest); err == nil {
			value = unquoted
		} else {
			known = false
			value = "{}"
		}
	}
	result := structureExprValue{value: value, known: known && !strings.Contains(value, "{}")}
	if interpolated && strings.HasPrefix(value, "{}/") {
		result.unknownPrefix = true
		result.value = strings.TrimPrefix(value, "{}")
		result.known = false
	}
	if strings.HasSuffix(value, "{}") {
		result.wildcardTail = true
	}
	return result, true
}

var (
	structureFormatCallRe = regexp.MustCompile(`^(?:fmt\.|std::)?(Sprintf|sprintf|format!|concat!)\s*\(`)
	structureJoinCallRe   = regexp.MustCompile(`^(?:path|filepath|os\.path)\.Join\s*\(|^(?:path|filepath)\.join\s*\(|^os\.path\.join\s*\(`)
	structureVerbRe       = regexp.MustCompile(`%(\[[0-9]+\])?[#0\- +]*[0-9]*(?:\.[0-9]+)?[a-zA-Z%]`)
	structureBraceRe      = regexp.MustCompile(`\{([A-Za-z_]\w*|[0-9]*)\}`)
)

// structureEvalExpr evaluates a route expression deterministically.
func structureEvalExpr(expr, ext string, bindings map[string]string, depth int) structureExprValue {
	unknown := structureExprValue{value: "{}", known: false, wildcardTail: true}
	if depth > 8 {
		return unknown
	}
	expr = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(expr), ","))
	expr = strings.TrimPrefix(expr, "&")
	expr = strings.TrimPrefix(expr, "*")
	for _, suffix := range []string{".as_str()", ".to_string()", ".to_owned()", ".clone()"} {
		expr = strings.TrimSuffix(expr, suffix)
	}
	if strings.HasPrefix(expr, "(") && strings.HasSuffix(expr, ")") {
		// Strip only when the opening parenthesis closes at the very
		// end, so (a) + (b) stays a concatenation.
		depthParen := 0
		var quote byte
		closesAtEnd := false
	parenScan:
		for i := 0; i < len(expr); i++ {
			ch := expr[i]
			if quote != 0 {
				if ch == '\\' && quote != '`' {
					i++
					continue
				}
				if ch == quote {
					quote = 0
				}
				continue
			}
			switch ch {
			case '\'', '"', '`':
				quote = ch
			case '(':
				depthParen++
			case ')':
				depthParen--
				if depthParen == 0 {
					closesAtEnd = i == len(expr)-1
					break parenScan
				}
			}
		}
		if closesAtEnd {
			return structureEvalExpr(expr[1:len(expr)-1], ext, bindings, depth+1)
		}
	}
	// Concatenation: + everywhere, . in PHP.
	separators := "+"
	if ext == ".php" {
		separators = "."
	}
	if parts := structureSplitTopLevel(expr, separators); len(parts) > 1 {
		result := structureExprValue{known: true}
		for _, part := range parts {
			value := structureEvalExpr(part, ext, bindings, depth+1)
			if !value.known {
				result.known = false
			}
			if value.unknownPrefix {
				value.value = "{}" + value.value
			}
			result.value += value.value
			result.wildcardTail = value.wildcardTail
		}
		// Leading unknown values make the prefix unknown; the known
		// literal suffix after them is preserved.
		if strings.HasPrefix(result.value, "{}") {
			rest := result.value
			for strings.HasPrefix(rest, "{}") {
				rest = rest[2:]
			}
			if rest != "" {
				result.unknownPrefix = true
				result.value = rest
				result.known = false
			}
		}
		if result.value == "" {
			result.value = "{}"
		}
		result.wildcardTail = result.wildcardTail || strings.HasSuffix(result.value, "{}")
		return result
	}
	// Formatting and joining calls.
	if m := structureFormatCallRe.FindStringSubmatchIndex(expr); m != nil {
		openIdx := strings.Index(expr, "(")
		args := structureCallArgs(expr, openIdx)
		if len(args) == 0 {
			return unknown
		}
		kind := expr[m[2]:m[3]]
		if kind == "concat!" {
			result := structureExprValue{known: true}
			for _, arg := range args {
				value := structureEvalExpr(arg, ext, bindings, depth+1)
				if !value.known {
					result.known = false
				}
				result.value += structureExprText(value)
				result.wildcardTail = value.wildcardTail
			}
			if strings.HasPrefix(result.value, "{}/") {
				result.unknownPrefix = true
				result.value = strings.TrimPrefix(result.value, "{}")
				result.known = false
			}
			return result
		}
		format := structureEvalExpr(args[0], ext, bindings, depth+1)
		if format.unknownPrefix {
			// The leading placeholder is a format argument, not an
			// unknown prefix yet; substitution below decides.
			format.value = "{}" + format.value
			format.unknownPrefix = false
		}
		argValues := make([]structureExprValue, 0, len(args)-1)
		named := make(map[string]structureExprValue)
		for _, arg := range args[1:] {
			if name, valueExpr, ok := strings.Cut(arg, "="); ok && structureIdentRe.MatchString(strings.TrimSpace(name)) &&
				!strings.Contains(arg, "==") {
				named[strings.TrimSpace(name)] = structureEvalExpr(valueExpr, ext, bindings, depth+1)
				continue
			}
			argValues = append(argValues, structureEvalExpr(arg, ext, bindings, depth+1))
		}
		known := true
		next := 0
		value := format.value
		if kind != "format!" {
			value = structureVerbRe.ReplaceAllStringFunc(value, func(match string) string {
				if match == "%%" {
					return "%"
				}
				argIndex := next
				if m := regexp.MustCompile(`^%\[([0-9]+)\]`).FindStringSubmatch(match); m != nil {
					if explicit, err := strconv.Atoi(m[1]); err == nil {
						argIndex = explicit - 1
					}
				}
				if argIndex < 0 || argIndex >= len(argValues) {
					known = false
					return "{}"
				}
				arg := argValues[argIndex]
				next = argIndex + 1
				if !arg.known {
					known = false
				}
				text := structureExprText(arg)
				if prec := regexp.MustCompile(`\.([0-9]+)s$`).FindStringSubmatch(match); prec != nil && arg.known {
					if width, err := strconv.Atoi(prec[1]); err == nil && len(text) > width {
						text = text[:width]
					}
				}
				return text
			})
		}
		next = 0
		if kind == "format!" {
			value = structureBraceRe.ReplaceAllStringFunc(value, func(match string) string {
				inner := structureBraceRe.FindStringSubmatch(match)[1]
				if inner == "" {
					if next >= len(argValues) {
						known = false
						return "{}"
					}
					arg := argValues[next]
					next++
					if !arg.known {
						known = false
					}
					return structureExprText(arg)
				}
				if arg, ok := named[inner]; ok {
					if !arg.known {
						known = false
					}
					return structureExprText(arg)
				}
				if idx, err := strconv.Atoi(inner); err == nil && idx >= 0 && idx < len(argValues) {
					if !argValues[idx].known {
						known = false
					}
					return structureExprText(argValues[idx])
				}
				// A named placeholder may reference a same-file binding.
				if bound, ok := bindings[inner]; ok {
					arg := structureEvalExpr(bound, ext, bindings, depth+1)
					if arg.known {
						return arg.value
					}
				}
				known = false
				return "{}"
			})
		}
		result := structureExprValue{value: value, known: known && !strings.Contains(value, "{}")}
		if strings.HasPrefix(value, "{}/") {
			result.unknownPrefix = true
			result.value = strings.TrimPrefix(value, "{}")
			result.known = false
		}
		result.wildcardTail = strings.HasSuffix(result.value, "{}")
		return result
	}
	if structureJoinCallRe.MatchString(expr) {
		args := structureCallArgs(expr, strings.Index(expr, "("))
		result := structureExprValue{known: true}
		for _, arg := range args {
			value := structureEvalExpr(arg, ext, bindings, depth+1)
			if !value.known {
				result.known = false
			}
			if result.value == "" {
				result.value = structureExprText(value)
			} else {
				if ext == ".py" && strings.HasPrefix(value.value, "/") {
					// POSIX os.path.join: an absolute component replaces
					// everything before it.
					result.value = value.value
				} else {
					result.value = strings.TrimSuffix(result.value, "/") + "/" + strings.TrimPrefix(structureExprText(value), "/")
				}
			}
			result.wildcardTail = value.wildcardTail
		}
		if result.known && ext == ".go" {
			result.value = path.Join(result.value)
		}
		return result
	}
	// Python "...".format(...) and JS String.raw`...`.
	if idx := strings.LastIndex(expr, ".format("); idx > 0 {
		base := structureEvalExpr(expr[:idx], ext, bindings, depth+1)
		// An unknown runtime prefix stays separate: only the format
		// fields in the known suffix are substituted.
		if base.value != "" && base.value != "{}" {
			args := structureCallArgs(expr, idx+len(".format"))
			var positional []string
			namedArgs := make(map[string]string)
			for _, arg := range args {
				if name, valueExpr, ok := strings.Cut(arg, "="); ok &&
					structureIdentRe.MatchString(strings.TrimSpace(name)) && !strings.Contains(arg, "==") {
					namedArgs[strings.TrimSpace(name)] = valueExpr
					continue
				}
				positional = append(positional, arg)
			}
			known := true
			next := 0
			value := structureBraceRe.ReplaceAllStringFunc(base.value, func(match string) string {
				inner := structureBraceRe.FindStringSubmatch(match)[1]
				var argExpr string
				switch {
				case inner == "":
					if next >= len(positional) {
						known = false
						return "{}"
					}
					argExpr = positional[next]
					next++
				case namedArgs[inner] != "":
					argExpr = namedArgs[inner]
				default:
					if pos, err := strconv.Atoi(inner); err == nil && pos >= 0 && pos < len(positional) {
						argExpr = positional[pos]
					} else {
						known = false
						return "{}"
					}
				}
				arg := structureEvalExpr(argExpr, ext, bindings, depth+1)
				if !arg.known {
					known = false
				}
				return structureExprText(arg)
			})
			result := structureExprValue{value: value, known: known && !strings.Contains(value, "{}"),
				wildcardTail: strings.HasSuffix(value, "{}"), unknownPrefix: base.unknownPrefix}
			if result.unknownPrefix {
				result.known = false
			}
			if strings.HasPrefix(value, "{}/") {
				result.unknownPrefix = true
				result.value = strings.TrimPrefix(value, "{}")
				result.known = false
			}
			return result
		}
	}
	if ext == ".rs" && strings.HasPrefix(expr, "r") {
		rest := expr[1:]
		hashes := 0
		for hashes < len(rest) && rest[hashes] == '#' {
			hashes++
		}
		if hashes > 0 && hashes < len(rest) && rest[hashes] == '"' {
			closing := `"` + strings.Repeat("#", hashes)
			if strings.HasSuffix(rest, closing) && len(rest) > hashes+1+len(closing) {
				return structureExprValue{value: rest[hashes+1 : len(rest)-len(closing)], known: true}
			}
		}
	}
	expr = strings.TrimPrefix(expr, "String.raw")
	if value, ok := structureLiteralValue(expr, ext, bindings, depth); ok {
		return value
	}
	if m := structureIdentRe.FindStringSubmatch(expr); m != nil {
		name := m[1]
		if m[2] != "" {
			name = m[2]
		}
		if bound, ok := bindings[name]; ok {
			return structureEvalExpr(bound, ext, bindings, depth+1)
		}
		return unknown
	}
	// Type conversions around a resolvable inner expression.
	for _, wrapper := range []string{"string(", "str(", "String("} {
		if strings.HasPrefix(expr, wrapper) && strings.HasSuffix(expr, ")") {
			return structureEvalExpr(expr[len(wrapper):len(expr)-1], ext, bindings, depth+1)
		}
	}
	return unknown
}

var (
	structureGoDynamicRe   = regexp.MustCompile(`(?:\.(HandleFunc|Handle|GET|POST|PUT|DELETE|PATCH|Get|Post|Put|Delete|Patch)|\b(HandleFunc))\s*\(`)
	structureRustDynamicRe = regexp.MustCompile(`\.route\s*\(`)
	structureRustMethodRe  = regexp.MustCompile(`\b(get|post|put|patch|delete)\s*\(`)
	structurePyDynamicRe   = regexp.MustCompile(`@([A-Za-z_]\w*)\.(route|get|post|put|delete|patch)\s*\(|\b(add_url_rule|path|re_path)\s*\(`)
	structureJSDynamicRe   = regexp.MustCompile(`\b([A-Za-z_$][\w$]*)\.(get|post|put|delete|patch|all)\s*\(`)
	structurePHPDynamicRe  = regexp.MustCompile(`Route::(get|post|put|patch|delete|any)\s*\(|register_rest_route\s*\(`)
	structurePrefixCallRes = []*regexp.Regexp{
		regexp.MustCompile(`\.nest\s*\(`),
		regexp.MustCompile(`\bAPIRouter\s*\(`),
		regexp.MustCompile(`\binclude_router\s*\(`),
		regexp.MustCompile(`\bregister_blueprint\s*\(`),
		regexp.MustCompile(`\bBlueprint\s*\(`),
		regexp.MustCompile(`\b(?:app|server|fastify|api)\.use\s*\(`),
		regexp.MustCompile(`Route::prefix\s*\(`),
	}
	structurePrefixArgRe = regexp.MustCompile(`(?:prefix|url_prefix)\s*[:=]\s*([^,}\)\n]+)`)
	structureJSURLArgRe  = regexp.MustCompile(`\burl\s*:\s*([^,}\n]+)`)
)

type structureRouterPrefix struct {
	prefix    string
	suffix    string // known suffix of an unknown prefix expression
	unknown   bool
	root      bool   // explicit "/" mount: a zero-length known prefix
	own       bool   // router constructor prefix, composed inside mounts
	override  bool   // Flask registration prefix overrides the blueprint default
	owner     string // router variable the prefix mounts; "" when unknown
	spanStart int    // enclosing group/nest/register span, when scoped
	spanEnd   int
}

// structureRouterPrefixes returns same-file router prefixes with the
// router variable each one mounts, so a prefix applies only to that
// router's routes and never to direct app routes in the same file.
func structureRouterPrefixes(ext, content string, bindings map[string]string, spans [][2]int) []structureRouterPrefix {
	var prefixes []structureRouterPrefix
	seen := make(map[structureRouterPrefix]bool)
	addOverride := func(expr, owner string, own, override bool, spanStart, spanEnd int) {
		value := structureEvalExpr(expr, ext, bindings, 0)
		entry := structureRouterPrefix{owner: owner, own: own, override: override, spanStart: spanStart, spanEnd: spanEnd}
		if value.known && value.value == "/" {
			entry.root = true
		} else if value.known && value.value != "" {
			prefix := value.value
			if !strings.HasPrefix(prefix, "/") {
				prefix = "/" + prefix
			}
			entry.prefix = strings.TrimSuffix(prefix, "/")
		} else if !value.known {
			entry.unknown = true
			if value.unknownPrefix {
				entry.suffix = value.value
			}
		} else {
			return
		}
		if !seen[entry] {
			seen[entry] = true
			prefixes = append(prefixes, entry)
		}
	}
	add := func(expr, owner string, own bool, spanStart, spanEnd int) {
		addOverride(expr, owner, own, false, spanStart, spanEnd)
	}
	identOf := func(expr string) string {
		expr = strings.TrimSpace(expr)
		if structureIdentRe.MatchString(expr) {
			parts := strings.FieldsFunc(expr, func(r rune) bool { return r == '.' || r == ':' || r == '-' || r == '>' })
			return parts[len(parts)-1]
		}
		return ""
	}
	type openerSpec struct {
		re    *regexp.Regexp
		owner func(args []string, match []int) string
		first bool // prefix is the first argument
		own   bool // constructor prefix composed inside mounts
		use   bool // Express-style mount: needs path + router arguments
		nest  bool // scoped to routes inside the call span
		group bool // Laravel group: scoped to the group closure span
	}
	specs := []openerSpec{
		{regexp.MustCompile(`\.nest\s*\(`), func([]string, []int) string { return "" }, true, false, false, true, false},
		{regexp.MustCompile(`([A-Za-z_]\w*)\s*=\s*APIRouter\s*\(`), func(_ []string, m []int) string {
			return content[m[2]:m[3]]
		}, false, true, false, false, false},
		{regexp.MustCompile(`\bAPIRouter\s*\(`), func([]string, []int) string { return "" }, false, true, false, false, false},
		{regexp.MustCompile(`\binclude_router\s*\(`), func(args []string, _ []int) string {
			if len(args) > 0 {
				return identOf(args[0])
			}
			return ""
		}, false, false, false, false, false},
		{regexp.MustCompile(`\bregister_blueprint\s*\(`), func(args []string, _ []int) string {
			if len(args) > 0 {
				return identOf(args[0])
			}
			return ""
		}, false, false, false, false, false},
		{regexp.MustCompile(`([A-Za-z_]\w*)\s*=\s*Blueprint\s*\(`), func(_ []string, m []int) string {
			return content[m[2]:m[3]]
		}, false, true, false, false, false},
		{regexp.MustCompile(`\b(?:app|server|fastify|api)\.use\s*\(`), func(args []string, _ []int) string {
			if len(args) > 1 {
				return identOf(args[1])
			}
			return ""
		}, true, false, false, false, false},
		{regexp.MustCompile(`Route::prefix\s*\(`), func([]string, []int) string { return "Route" }, true, false, false, false, true},
	}
	for _, spec := range specs {
		for _, loc := range spec.re.FindAllStringSubmatchIndex(content, -1) {
			if structureInsideString(spans, loc[0]) {
				continue
			}
			args := structureCallArgs(content, loc[1]-1)
			if len(args) == 0 {
				continue
			}
			opener := content[loc[0]:loc[1]]
			if strings.Contains(opener, ".use") && len(args) < 2 {
				continue // middleware or bare router, not a mount
			}
			owner := spec.owner(args, loc)
			spanStart, spanEnd := 0, 0
			if strings.Contains(opener, ".nest") {
				if len(args) > 1 {
					if named := identOf(args[1]); named != "" {
						owner = named // previously declared router
					} else {
						spanStart, spanEnd = loc[0], structureCallEnd(content, loc[1]-1)
					}
				}
			}
			if strings.Contains(opener, "Route::prefix") {
				// Walk the call chain to ->group(...) through any
				// intervening chained calls; stop at statement end.
				end := structureCallEnd(content, loc[1]-1)
				rest := content[end:]
				chainRe := regexp.MustCompile(`^\s*->([A-Za-z_]\w*)\s*\(`)
				offset := 0
				for {
					m := chainRe.FindStringSubmatchIndex(rest[offset:])
					if m == nil {
						break
					}
					callEnd := structureCallEnd(rest, offset+m[1]-1)
					if rest[offset+m[2]:offset+m[3]] == "group" {
						spanStart = end + offset
						spanEnd = end + callEnd
						break
					}
					offset = callEnd
				}
				if spanEnd == 0 {
					spanStart = loc[0]
					spanEnd = end + offset
					if semi := strings.Index(content[spanEnd:], ";"); semi >= 0 {
						spanEnd += semi
					}
				}
			}
			keywordValue := ""
			for _, arg := range args {
				trimmed := strings.TrimSpace(arg)
				for _, key := range []string{"prefix", "url_prefix"} {
					if strings.HasPrefix(trimmed, key) {
						rest := strings.TrimSpace(trimmed[len(key):])
						if strings.HasPrefix(rest, "=") || strings.HasPrefix(rest, ":") {
							keywordValue = strings.TrimSpace(rest[1:])
						}
					}
				}
			}
			if keywordValue != "" {
				addOverride(keywordValue, owner, spec.own, strings.Contains(opener, "register_blueprint"), spanStart, spanEnd)
				continue
			}
			if spec.first {
				add(args[0], owner, spec.own, spanStart, spanEnd)
			}
		}
	}
	if ext == ".php" {
		for _, loc := range regexp.MustCompile(`Route::group\s*\(`).FindAllStringIndex(content, -1) {
			args := structureCallArgs(content, loc[1]-1)
			if len(args) == 0 {
				continue
			}
			if m := regexp.MustCompile(`['"]prefix['"]\s*=>\s*([^,\]\)\n]+)`).FindStringSubmatch(args[0]); m != nil {
				add(m[1], "Route", false, loc[0], structureCallEnd(content, loc[1]-1))
			}
		}
	}
	if ext == ".js" || ext == ".ts" || ext == ".tsx" || ext == ".mjs" || ext == ".cjs" {
		for _, loc := range regexp.MustCompile(`\.register\s*\(`).FindAllStringIndex(content, -1) {
			args := structureCallArgs(content, loc[1]-1)
			if len(args) < 2 {
				continue
			}
			owner := ""
			spanStart, spanEnd := loc[0], structureCallEnd(content, loc[1]-1)
			if named := identOf(args[0]); named != "" {
				// Same-file named plugin: use its first parameter and
				// declaration body span.
				declRe := regexp.MustCompile(`(?:function\s+` + regexp.QuoteMeta(named) + `\s*\(\s*([A-Za-z_$][\w$]*)|(?:const|let|var)\s+` + regexp.QuoteMeta(named) + `\s*=\s*(?:async\s*)?\(?\s*([A-Za-z_$][\w$]*))`)
				if m := declRe.FindStringSubmatchIndex(content); m != nil {
					for _, group := range []int{2, 4} {
						if m[group] >= 0 {
							owner = content[m[group]:m[group+1]]
						}
					}
					if brace := strings.Index(content[m[1]:], "{"); brace >= 0 {
						spanStart = m[0]
						spanEnd = structureCallEnd(content, m[1]+brace)
					}
				}
			} else if m := regexp.MustCompile(`(?:function\s*\*?\s*(?:[A-Za-z_$][\w$]*)?\s*\(\s*|\(\s*)([A-Za-z_$][\w$]*)`).FindStringSubmatch(args[0]); m != nil {
				owner = m[1]
			}
			for _, entry := range structureSplitTopLevel(strings.Trim(strings.TrimSpace(args[1]), "{}"), ",") {
				key, valueExpr, ok := strings.Cut(entry, ":")
				if ok && strings.TrimSpace(key) == "prefix" {
					add(valueExpr, owner, false, spanStart, spanEnd)
				}
			}
		}
	}
	return prefixes
}

// structureMaskComments blanks comment text (preserving offsets and
// newlines) so commented-out registrations never collect as live
// routes. String and template literals are preserved.
func structureMaskComments(ext, content string) string {
	out := []byte(content)
	lineMarkers := []string{"//"}
	switch ext {
	case ".py", ".conf":
		lineMarkers = []string{"#"}
	case ".php":
		lineMarkers = []string{"//", "#"}
	}
	block := ext != ".py"
	i := 0
	for i < len(content) {
		ch := content[i]
		// String literals: copy through untouched.
		if ch == '\'' && ext == ".rs" && i+2 < len(content) &&
			((content[i+1] >= 'a' && content[i+1] <= 'z') || content[i+1] == '_') && content[i+2] != '\'' {
			i++ // Rust lifetime, not a char literal
			continue
		}
		if ch == '\'' || ch == '"' || ch == '`' {
			quote := ch
			// Python triple-quoted strings.
			if ext == ".py" && i+2 < len(content) && content[i+1] == quote && content[i+2] == quote {
				end := strings.Index(content[i+3:], strings.Repeat(string(quote), 3))
				if end < 0 {
					return string(out)
				}
				i += 3 + end + 3
				continue
			}
			i++
			for i < len(content) {
				if content[i] == '\\' && quote != '`' {
					i += 2
					continue
				}
				if content[i] == quote {
					i++
					break
				}
				if content[i] == '\n' && quote != '`' {
					break
				}
				i++
			}
			continue
		}
		if block && ch == '/' && i+1 < len(content) && content[i+1] == '*' {
			stop := len(content)
			if ext == ".rs" {
				// Rust block comments nest.
				depth := 0
				for j := i; j+1 < len(content); j++ {
					if content[j] == '/' && content[j+1] == '*' {
						depth++
						j++
					} else if content[j] == '*' && content[j+1] == '/' {
						depth--
						j++
						if depth == 0 {
							stop = j + 1
							break
						}
					}
				}
			} else if end := strings.Index(content[i+2:], "*/"); end >= 0 {
				stop = i + 2 + end + 2
			}
			for ; i < stop; i++ {
				if out[i] != '\n' {
					out[i] = ' '
				}
			}
			continue
		}
		matched := false
		for _, marker := range lineMarkers {
			if strings.HasPrefix(content[i:], marker) {
				if marker == "#" && ext == ".php" && i+1 < len(content) && content[i+1] == '[' {
					continue // PHP attribute, not a comment
				}
				for i < len(content) && content[i] != '\n' {
					out[i] = ' '
					i++
				}
				matched = true
				break
			}
		}
		if matched {
			continue
		}
		i++
	}
	return string(out)
}

// structureStringSpans returns byte spans of string/template
// literals so text registration scans can ignore matches that start
// inside a literal while still evaluating genuine call arguments.
func structureStringSpans(ext, content string) [][2]int {
	var spans [][2]int
	i := 0
	for i < len(content) {
		ch := content[i]
		if ch == '\'' && ext == ".rs" && i+2 < len(content) &&
			((content[i+1] >= 'a' && content[i+1] <= 'z') || content[i+1] == '_') && content[i+2] != '\'' {
			i++
			continue
		}
		if ch != '\'' && ch != '"' && ch != '`' {
			i++
			continue
		}
		quote := ch
		start := i
		if ext == ".py" && i+2 < len(content) && content[i+1] == quote && content[i+2] == quote {
			end := strings.Index(content[i+3:], strings.Repeat(string(quote), 3))
			if end < 0 {
				spans = append(spans, [2]int{start, len(content)})
				break
			}
			i += 3 + end + 3
			spans = append(spans, [2]int{start, i})
			continue
		}
		i++
		for i < len(content) {
			if content[i] == '\\' && quote != '`' {
				i += 2
				continue
			}
			if content[i] == quote {
				i++
				break
			}
			if content[i] == '\n' && quote != '`' {
				break
			}
			i++
		}
		spans = append(spans, [2]int{start, i})
	}
	return spans
}

func structureInsideString(spans [][2]int, pos int) bool {
	for _, span := range spans {
		if pos > span[0] && pos < span[1] {
			return true
		}
		if span[0] > pos {
			break
		}
	}
	return false
}

// structureGoASTRoutes extracts Go registrations and bindings from
// the AST so calls inside comments and string literals never count.
// It returns false when the file does not parse, leaving the caller
// to fall back to masked-text extraction.
func structureGoASTRoutes(content string, add func(method, owner string, value structureExprValue)) bool {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "routes.go", content, 0)
	if err != nil {
		return false
	}
	tokFile := fset.File(file.Pos())
	source := func(node ast.Node) string {
		start := tokFile.Offset(node.Pos())
		end := tokFile.Offset(node.End())
		if start < 0 || end > len(content) || start > end {
			return ""
		}
		return content[start:end]
	}
	type bindingEvent struct {
		pos         int
		name        string
		expr        string
		pkg         bool // package-level declaration or write
		isConst     bool
		scopeStart  int // enclosing function body span for locals
		scopeEnd    int
		conditional bool // write inside a nested block
		appendOp    bool // += write
	}
	var events []bindingEvent
	type funcScope struct{ start, end int }
	var scopes []funcScope
	directStmts := make(map[ast.Stmt]bool)
	ast.Inspect(file, func(node ast.Node) bool {
		var body *ast.BlockStmt
		switch fn := node.(type) {
		case *ast.FuncDecl:
			body = fn.Body
		case *ast.FuncLit:
			body = fn.Body
		}
		if body != nil {
			scopes = append(scopes, funcScope{tokFile.Offset(body.Pos()), tokFile.Offset(body.End())})
			for _, stmt := range body.List {
				directStmts[stmt] = true
			}
		}
		return true
	})
	scopeAt := func(pos int) (int, int) {
		start, end := 0, 0
		for _, scope := range scopes {
			if pos >= scope.start && pos <= scope.end && (end == 0 || scope.end-scope.start < end-start) {
				start, end = scope.start, scope.end
			}
		}
		return start, end
	}
	packageSpecs := make(map[*ast.ValueSpec]bool)
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || (gen.Tok != token.CONST && gen.Tok != token.VAR) {
			continue
		}
		var previous []ast.Expr
		for _, spec := range gen.Specs {
			valueSpec, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			packageSpecs[valueSpec] = true
			values := valueSpec.Values
			if len(values) == 0 && gen.Tok == token.CONST {
				values = previous // grouped const inherits the expression list
			}
			if len(valueSpec.Values) > 0 {
				previous = valueSpec.Values
			}
			for idx, name := range valueSpec.Names {
				expr := `""` // var p string: the zero value
				if len(values) > 0 && idx >= len(values) {
					expr = "__unknown__" // multi-result initializer
				} else if idx < len(values) {
					expr = source(values[idx])
				}
				events = append(events, bindingEvent{pos: tokFile.Offset(valueSpec.Pos()), name: name.Name, expr: expr, pkg: true, isConst: gen.Tok == token.CONST})
			}
		}
	}
	handledSpecs := make(map[*ast.ValueSpec]bool)
	ast.Inspect(file, func(node ast.Node) bool {
		switch decl := node.(type) {
		case *ast.GenDecl:
			if decl.Tok != token.CONST && decl.Tok != token.VAR {
				return true
			}
			var previous []ast.Expr
			for _, spec := range decl.Specs {
				valueSpec, ok := spec.(*ast.ValueSpec)
				if !ok || packageSpecs[valueSpec] {
					continue
				}
				handledSpecs[valueSpec] = true
				values := valueSpec.Values
				if len(values) == 0 && decl.Tok == token.CONST {
					values = previous
				}
				if len(valueSpec.Values) > 0 {
					previous = valueSpec.Values
				}
				for idx, name := range valueSpec.Names {
					expr := `""`
					if len(values) > 0 && idx >= len(values) {
						expr = "__unknown__"
					} else if idx < len(values) {
						expr = source(values[idx])
					}
					scopeStart, scopeEnd := scopeAt(tokFile.Offset(valueSpec.Pos()))
					events = append(events, bindingEvent{pos: tokFile.Offset(valueSpec.Pos()), name: name.Name, expr: expr, isConst: decl.Tok == token.CONST, scopeStart: scopeStart, scopeEnd: scopeEnd})
				}
			}
		case *ast.ValueSpec:
			if packageSpecs[decl] || handledSpecs[decl] {
				return true
			}
			for idx, name := range decl.Names {
				expr := `""`
				if len(decl.Values) > 0 && idx >= len(decl.Values) {
					expr = "__unknown__"
				} else if idx < len(decl.Values) {
					expr = source(decl.Values[idx])
				}
				scopeStart, scopeEnd := scopeAt(tokFile.Offset(decl.Pos()))
				events = append(events, bindingEvent{pos: tokFile.Offset(decl.Pos()), name: name.Name, expr: expr, scopeStart: scopeStart, scopeEnd: scopeEnd})
			}
		case *ast.AssignStmt:
			for idx, lhs := range decl.Lhs {
				if ident, ok := lhs.(*ast.Ident); ok && idx < len(decl.Rhs) {
					scopeStart, scopeEnd := scopeAt(tokFile.Offset(decl.Pos()))
					events = append(events, bindingEvent{pos: tokFile.Offset(decl.Pos()), name: ident.Name, expr: source(decl.Rhs[idx]), scopeStart: scopeStart, scopeEnd: scopeEnd, conditional: !directStmts[decl], appendOp: decl.Tok == token.ADD_ASSIGN})
				}
			}
		}
		return true
	})
	// Package variables with conflicting writes anywhere in the file
	// cannot be resolved by source order: execution order across
	// functions is unknown. Package constants are always visible.
	packageWrites := make(map[string]map[string]bool)
	for _, event := range events {
		if event.pkg && !event.isConst {
			if packageWrites[event.name] == nil {
				packageWrites[event.name] = make(map[string]bool)
			}
			packageWrites[event.name][event.expr] = true
		}
	}
	// Local writes to a package variable also conflict.
	packageNames := make(map[string]bool)
	for name := range packageWrites {
		packageNames[name] = true
	}
	for _, event := range events {
		if !event.pkg && packageNames[event.name] {
			packageWrites[event.name][event.expr] = true
		}
	}
	bindingsAt := func(pos int) map[string]string {
		bindings := make(map[string]string)
		// Package constants and single-write package variables first;
		// locals in scope shadow them below.
		for _, event := range events {
			if event.isConst && event.pkg {
				bindings[event.name] = event.expr
			} else if event.pkg && len(packageWrites[event.name]) == 1 {
				bindings[event.name] = event.expr
			}
		}
		// Resolve an expression against the bindings in effect at a
		// write, so copied values do not change with later writes.
		resolve := func(expr string, current map[string]string) string {
			return regexp.MustCompile(`\b([A-Za-z_]\w*)\b`).ReplaceAllStringFunc(expr, func(name string) string {
				if bound, ok := current[name]; ok {
					return "(" + bound + ")"
				}
				return name
			})
		}
		// Locals whose scope contains the call, in source order;
		// straight-line writes win, conditional conflicting writes
		// become unknown.
		var locals []bindingEvent
		for _, event := range events {
			if event.pkg || event.pos >= pos {
				continue
			}
			if event.scopeEnd > 0 && (pos < event.scopeStart || pos > event.scopeEnd) {
				continue
			}
			locals = append(locals, event)
		}
		sort.Slice(locals, func(i, j int) bool { return locals[i].pos < locals[j].pos })
		ambiguous := make(map[string]bool)
		for _, event := range locals {
			if ambiguous[event.name] {
				continue
			}
			expr := event.expr
			if event.appendOp {
				if previous, ok := bindings[event.name]; ok {
					expr = "(" + previous + ") + (" + resolve(expr, bindings) + ")"
				} else {
					expr = "__unknown__"
				}
			} else {
				expr = resolve(expr, bindings)
			}
			if event.conditional {
				if existing, ok := bindings[event.name]; ok && existing != expr {
					delete(bindings, event.name)
					ambiguous[event.name] = true
					continue
				}
			}
			bindings[event.name] = expr
		}
		return bindings
	}
	dotImportHTTP := false
	for _, imp := range file.Imports {
		if imp.Name != nil && imp.Name.Name == "." && imp.Path.Value == `"net/http"` {
			dotImportHTTP = true
		}
	}
	verbs := map[string]bool{"HandleFunc": true, "Handle": true,
		"GET": true, "POST": true, "PUT": true, "DELETE": true, "PATCH": true,
		"Get": true, "Post": true, "Put": true, "Delete": true, "Patch": true}
	ast.Inspect(file, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		name, owner := "", ""
		switch fun := call.Fun.(type) {
		case *ast.SelectorExpr:
			name = fun.Sel.Name
			if ident, ok := fun.X.(*ast.Ident); ok {
				owner = ident.Name
			}
		case *ast.Ident:
			if fun.Name == "HandleFunc" || (fun.Name == "Handle" && dotImportHTTP) {
				name = fun.Name
			}
		}
		if !verbs[name] {
			return true
		}
		method := ""
		switch strings.ToUpper(name) {
		case "GET", "POST", "PUT", "DELETE", "PATCH":
			method = strings.ToUpper(name)
		}
		add(method, owner, structureEvalExpr(source(call.Args[0]), ".go", bindingsAt(tokFile.Offset(call.Pos())), 0))
		return true
	})
	return true
}

func (c *structureChecker) collectRoutes() ([]structureRoute, int, []structureDynamicRoute) {
	seen := make(map[structureRoute]bool)
	var routes []structureRoute
	var dynamics []structureDynamicRoute
	dynamicSeen := make(map[structureDynamicRoute]bool)
	routeFiles := 0
	all := append(append([]ReviewContentItem{}, c.primary...), c.supporting...)
	for _, item := range all {
		if isStructureDocFile(item.Path) || isStructureTestFile(item.Path) {
			continue
		}
		ext := strings.ToLower(path.Ext(item.Path))
		content := structureMaskComments(ext, item.Content)
		stringSpans := structureStringSpans(ext, content)
		bindings := structureBindings(ext, content)
		var fileRoutes []structureRoute
		var fileDynamics []structureDynamicRoute
		routePos := 0
		_ = stringSpans
		fileSeen := make(map[structureRoute]bool)
		addValueOwner := func(method, owner string, value structureExprValue) {
			if routePos > 0 && ext != ".go" && structureInsideString(stringSpans, routePos) {
				return // registration text inside a string literal
			}
			raw := strings.TrimSpace(value.value)
			// Go 1.22 patterns carry the method inside the string.
			if fields := strings.Fields(raw); len(fields) == 2 {
				switch fields[0] {
				case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
					method = fields[0]
					raw = fields[1]
				}
			}
			if strings.HasPrefix(raw, "{}/") {
				value.unknownPrefix = true
				raw = strings.TrimPrefix(raw, "{}")
			}
			if value.unknownPrefix {
				suffix := raw
				if !strings.HasPrefix(suffix, "/") {
					suffix = "/" + suffix
				}
				suffix = normalizeStructureCodePath(suffix)
				// A suffix needs a literal segment to prove a
				// documented endpoint could be covered.
				literal := false
				for _, segment := range strings.FieldsFunc(suffix, func(r rune) bool { return r == '/' }) {
					if segment != "{}" && segment != "*" {
						literal = true
					}
				}
				if literal {
					fileDynamics = append(fileDynamics, structureDynamicRoute{
						method: strings.ToUpper(method), suffix: suffix, owner: owner,
						wildcardTail: value.wildcardTail, pos: routePos})
				}
				return
			}
			if raw == "" || raw == "{}" {
				return
			}
			if !strings.HasPrefix(raw, "/") {
				raw = "/" + raw
			}
			route := structureRoute{method: strings.ToUpper(method),
				path: normalizeStructureCodePath(raw), wildcardTail: value.wildcardTail, owner: owner, pos: routePos}
			if route.path == "" || fileSeen[route] {
				return
			}
			fileSeen[route] = true
			fileRoutes = append(fileRoutes, route)
		}
		addValue := func(method string, value structureExprValue) {
			addValueOwner(method, "", value)
		}
		// Literal extractors route through addValue so dedupe and
		// normalization stay shared.
		addLiteral := func(method, raw string) {
			addValue(method, structureExprValue{value: raw, known: true})
		}
		switch ext {
		case ".go":
			if !structureGoASTRoutes(content, func(method, owner string, value structureExprValue) {
				addValueOwner(method, owner, value)
			}) {
				if structureGoRegistrationRe.MatchString(content) {
					for _, m := range structureGoMuxRouteRe.FindAllStringSubmatch(content, -1) {
						addLiteral(m[1], m[2])
					}
				}
				for _, loc := range structureGoDynamicRe.FindAllStringSubmatchIndex(content, -1) {
					verb := ""
					if loc[2] >= 0 {
						verb = content[loc[2]:loc[3]]
					}
					args := structureCallArgs(content, loc[1]-1)
					if len(args) == 0 {
						continue
					}
					method := ""
					switch strings.ToUpper(verb) {
					case "GET", "POST", "PUT", "DELETE", "PATCH":
						method = strings.ToUpper(verb)
					}
					addValue(method, structureEvalExpr(args[0], ext, bindings, 0))
				}
			}
		case ".rs":
			for _, loc := range structureRustDynamicRe.FindAllStringIndex(content, -1) {
				routePos = loc[0]
				r_owner := ""
				statementStart := strings.LastIndex(content[:loc[0]], ";") + 1
				statement := content[statementStart:loc[0]]
				if m := regexp.MustCompile(`\blet\s+(?:mut\s+)?([A-Za-z_]\w*)\s*(?::[^=]+)?=`).FindStringSubmatch(statement); m != nil {
					r_owner = m[1]
				} else if m := regexp.MustCompile(`([A-Za-z_]\w*)\s*$`).FindStringSubmatch(statement); m != nil {
					r_owner = m[1]
				}
				args := structureCallArgs(content, loc[1]-1)
				if len(args) == 0 {
					continue
				}
				methods := []string{""}
				if len(args) > 1 {
					// Read verbs from the method-router chain only,
					// skipping handler arguments.
					var explicit []string
					rest := strings.TrimSpace(args[1])
					verbRe := regexp.MustCompile(`^(?:\.\s*)?(?:[A-Za-z_]\w*::)*(get|post|put|patch|delete|head|options)\s*\(`)
					for {
						m := verbRe.FindStringSubmatchIndex(rest)
						if m == nil {
							// Continue past non-verb chained calls such
							// as .layer(...) after a verb was read.
							if len(explicit) > 0 {
								if chain := regexp.MustCompile(`^\.\s*[A-Za-z_]\w*\s*\(`).FindStringIndex(rest); chain != nil {
									rest = strings.TrimSpace(rest[structureCallEnd(rest, chain[1]-1):])
									continue
								}
							}
							break
						}
						explicit = append(explicit, rest[m[2]:m[3]])
						rest = strings.TrimSpace(rest[structureCallEnd(rest, m[1]-1):])
					}
					if len(explicit) > 0 {
						methods = explicit
					}
				}
				value := structureEvalExpr(args[0], ext, bindings, 0)
				for _, method := range methods {
					addValueOwner(method, r_owner, value)
				}
			}
			for _, m := range structureRustAttrRe.FindAllStringSubmatch(content, -1) {
				addLiteral(m[1], m[2])
			}
			for _, loc := range regexp.MustCompile(`#\[(?:actix_web::)?(get|post|put|delete|patch)\s*\(`).FindAllStringSubmatchIndex(content, -1) {
				args := structureCallArgs(content, loc[1]-1)
				if len(args) > 0 {
					addValue(content[loc[2]:loc[3]], structureEvalExpr(args[0], ext, bindings, 0))
				}
			}
		case ".py":
			for _, loc := range structurePyDynamicRe.FindAllStringSubmatchIndex(content, -1) {
				routePos = loc[0]
				args := structureCallArgs(content, loc[1]-1)
				if len(args) == 0 {
					continue
				}
				owner, verb := "", ""
				if loc[2] >= 0 {
					owner = content[loc[2]:loc[3]]
					verb = content[loc[4]:loc[5]]
				} else if loc[6] >= 0 {
					verb = content[loc[6]:loc[7]]
				}
				value := structureEvalExpr(args[0], ext, bindings, 0)
				if verb == "re_path" && strings.ContainsAny(value.value, "^$()") {
					continue // regex route, not a literal path
				}
				methods := []string{verb}
				if verb == "route" || verb == "path" || verb == "re_path" || verb == "add_url_rule" {
					methods = []string{""}
					if len(args) > 1 {
						if m := regexp.MustCompile(`(?i)methods\s*=\s*[\[({]([^\])}]*)[\])}]`).FindStringSubmatch(strings.Join(args[1:], ",")); m != nil {
							var explicit []string
							for _, verbMatch := range regexp.MustCompile(`(?i)['"](get|post|put|patch|delete|head|options)['"]`).FindAllStringSubmatch(m[1], -1) {
								explicit = append(explicit, verbMatch[1])
							}
							if len(explicit) > 0 {
								methods = explicit
							}
						}
					}
				}
				for _, method := range methods {
					addValueOwner(method, owner, value)
				}
			}
			for _, m := range structurePySelfPathRe.FindAllStringSubmatch(content, -1) {
				addLiteral("", m[1])
			}
		case ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs":
			for _, loc := range structureJSDynamicRe.FindAllStringSubmatchIndex(content, -1) {
				routePos = loc[0]
				receiver := content[loc[2]:loc[3]]
				lowerReceiver := strings.ToLower(receiver)
				_ = lowerReceiver // non-router receivers are filtered by mount ownership below
				args := structureCallArgs(content, loc[1]-1)
				if len(args) == 0 {
					continue
				}
				method := content[loc[4]:loc[5]]
				if method == "all" {
					method = ""
				}
				addValueOwner(method, receiver, structureEvalExpr(args[0], ext, bindings, 0))
			}
			// Fastify-style route objects: method and url come from
			// the same registration object's top-level properties.
			// Express-style chains read their chained method calls.
			for _, loc := range regexp.MustCompile(`\b([A-Za-z_$][\w$]*)\.route\s*\(`).FindAllStringSubmatchIndex(content, -1) {
				routePos = loc[0]
				args := structureCallArgs(content, loc[1]-1)
				if len(args) == 0 {
					continue
				}
				owner := content[loc[2]:loc[3]]
				object := strings.TrimSpace(args[0])
				if !strings.HasPrefix(object, "{") {
					value := structureEvalExpr(object, ext, bindings, 0)
					// Only consecutive chained method calls register;
					// skip each call's balanced arguments.
					rest := content[structureCallEnd(content, loc[1]-1):]
					var methods []string
					chainRe := regexp.MustCompile(`^\s*\.(get|post|put|patch|delete|head|options|all)\s*\(`)
					for {
						m := chainRe.FindStringSubmatchIndex(rest)
						if m == nil {
							break
						}
						method := rest[m[2]:m[3]]
						if method == "all" {
							method = ""
						}
						methods = append(methods, method)
						rest = rest[structureCallEnd(rest, m[1]-1):]
					}
					if len(methods) == 0 {
						continue // bare .route(path) registers nothing yet
					}
					for _, method := range methods {
						addValueOwner(method, owner, value)
					}
					continue
				}
				var urlExpr, methodExpr string
				for _, entry := range structureSplitTopLevel(strings.TrimSuffix(strings.TrimPrefix(object, "{"), "}"), ",") {
					key, valueExpr, ok := strings.Cut(entry, ":")
					if !ok {
						continue
					}
					switch strings.Trim(strings.TrimSpace(key), `'"`) {
					case "url", "path":
						urlExpr = valueExpr
					case "method":
						methodExpr = valueExpr
					}
				}
				if urlExpr == "" {
					continue
				}
				value := structureEvalExpr(urlExpr, ext, bindings, 0)
				methods := []string{""}
				if methodExpr != "" {
					var explicit []string
					evaluated := structureEvalExpr(strings.TrimSpace(methodExpr), ext, bindings, 0)
					candidates := []string{evaluated.value}
					if strings.HasPrefix(strings.TrimSpace(methodExpr), "[") {
						candidates = nil
						for _, entry := range structureSplitTopLevel(strings.Trim(strings.TrimSpace(methodExpr), "[]"), ",") {
							candidates = append(candidates, structureEvalExpr(entry, ext, bindings, 0).value)
						}
					}
					for _, candidate := range candidates {
						switch strings.ToLower(strings.TrimSpace(candidate)) {
						case "get", "post", "put", "patch", "delete", "head", "options":
							explicit = append(explicit, strings.ToLower(strings.TrimSpace(candidate)))
						}
					}
					if len(explicit) > 0 {
						methods = explicit
					} else {
						continue // explicit method we cannot read: do not widen
					}
				}
				for _, method := range methods {
					addValueOwner(method, owner, value)
				}
			}
			for _, m := range structureJSSpaPathnameRe.FindAllStringSubmatch(content, -1) {
				addLiteral("", m[1])
			}
			for _, m := range structureJSRouteElemRe.FindAllStringSubmatch(content, -1) {
				addLiteral("", m[1])
			}
			for _, m := range structureJSRouteObjectRe.FindAllStringSubmatch(content, -1) {
				addLiteral("", m[1])
			}
			if route := structureFileBasedRoute(item.Path); route != "" {
				addLiteral("", route)
			}
		case ".php":
			for _, loc := range structurePHPDynamicRe.FindAllStringSubmatchIndex(content, -1) {
				routePos = loc[0]
				args := structureCallArgs(content, loc[1]-1)
				if len(args) == 0 {
					continue
				}
				opener := content[loc[0]:loc[1]]
				if strings.HasPrefix(opener, "register_rest_route") {
					if len(args) < 2 {
						continue
					}
					ns := structureEvalExpr(args[0], ext, bindings, 0)
					route := structureEvalExpr(args[1], ext, bindings, 0)
					combined := structureExprValue{known: ns.known && route.known,
						value:        "/wp-json/" + strings.Trim(structureExprText(ns), "/") + "/" + strings.Trim(structureExprText(route), "/"),
						wildcardTail: route.wildcardTail}
					addValue("", combined)
					continue
				}
				method := ""
				if loc[2] >= 0 {
					method = content[loc[2]:loc[3]]
					if method == "any" {
						method = ""
					}
				}
				addValueOwner(method, "Route", structureEvalExpr(args[0], ext, bindings, 0))
			}
		case ".conf":
			for _, m := range structureNginxRe.FindAllStringSubmatch(content, -1) {
				if strings.HasPrefix(m[1], "@") {
					continue
				}
				addLiteral("", m[1])
			}
		}
		// Same-file router prefixes apply only to the mounted
		// router's routes: direct app routes stay unprefixed, mounted
		// routes move to their public prefixed path (the router-relative
		// path is not itself public), and the mount point alone is not
		// an endpoint. A router constructor prefix composes inside
		// each mount prefix. Group/nest/register prefixes apply only
		// inside their span. A prefix whose owner is unknown applies
		// only when the file has a single route owner.
		if len(fileRoutes) > 0 || len(fileDynamics) > 0 {
			prefixes := structureRouterPrefixes(ext, content, bindings, stringSpans)
			// Drop JS registrations on receivers that are neither
			// router-like nor a mounted plugin receiver.
			if ext == ".js" || ext == ".jsx" || ext == ".ts" || ext == ".tsx" || ext == ".mjs" || ext == ".cjs" {
				mounted := make(map[string]bool)
				for _, prefix := range prefixes {
					mounted[prefix.owner] = true
				}
				routerLike := func(owner string) bool {
					if owner != "" && regexp.MustCompile(`\b`+regexp.QuoteMeta(owner)+`\s*=\s*(?:express\s*\(|express\.Router\s*\(|fastify\s*\(|Router\s*\(|createServer\s*\()`).MatchString(content) {
						return true
					}
					lower := strings.ToLower(owner)
					for _, marker := range []string{"router", "app", "server", "fastify", "api", "hono", "instance"} {
						if strings.Contains(lower, marker) {
							return true
						}
					}
					return owner == "" || mounted[owner]
				}
				var filtered []structureRoute
				for _, route := range fileRoutes {
					if routerLike(route.owner) {
						filtered = append(filtered, route)
					}
				}
				fileRoutes = filtered
				var filteredDyn []structureDynamicRoute
				for _, dynamic := range fileDynamics {
					if routerLike(dynamic.owner) {
						filteredDyn = append(filteredDyn, dynamic)
					}
				}
				fileDynamics = filteredDyn
			}
			owners := make(map[string]bool)
			for _, route := range fileRoutes {
				owners[route.owner] = true
			}
			for _, dynamic := range fileDynamics {
				owners[dynamic.owner] = true
			}
			applies := func(prefix structureRouterPrefix, owner string, pos int) bool {
				if prefix.spanEnd > 0 && (pos < prefix.spanStart || pos > prefix.spanEnd) {
					return false
				}
				if prefix.owner != "" {
					return prefix.owner == owner
				}
				return len(owners) <= 1
			}
			type composition struct {
				known        []string
				unknownMount []string
				unknownOwn   []string
				hasUnknown   bool
			}
			compose := func(owner string, pos int) composition {
				var ownKnown []string
				var mountKnown, overrideKnown []string
				var unknownOwnSuffixes, unknownMountSuffixes []string
				var spanChain []structureRouterPrefix
				for _, prefix := range prefixes {
					if !applies(prefix, owner, pos) {
						continue
					}
					if prefix.spanEnd > 0 && !prefix.own {
						spanChain = append(spanChain, prefix)
						continue
					}
					switch {
					case prefix.unknown && prefix.own:
						unknownOwnSuffixes = append(unknownOwnSuffixes, prefix.suffix)
					case prefix.unknown:
						unknownMountSuffixes = append(unknownMountSuffixes, prefix.suffix)
					case prefix.own:
						ownKnown = append(ownKnown, prefix.prefix)
					case prefix.override:
						overrideKnown = append(overrideKnown, prefix.prefix)
					default:
						mountKnown = append(mountKnown, prefix.prefix)
					}
				}
				// Enclosing group/nest/register spans compose
				// outermost to innermost, not as alternatives.
				sort.Slice(spanChain, func(i, j int) bool {
					return spanChain[i].spanStart < spanChain[j].spanStart
				})
				chainKnown := ""
				chainUnknown := false
				for _, prefix := range spanChain {
					if prefix.unknown {
						chainUnknown = true
						unknownMountSuffixes = append(unknownMountSuffixes, chainKnown+prefix.suffix)
						chainKnown = ""
					} else {
						chainKnown += prefix.prefix
					}
				}
				_ = chainUnknown
				if len(unknownOwnSuffixes) > 0 {
					ownKnown = nil
				} else if len(ownKnown) == 0 {
					ownKnown = []string{""}
				}
				var result composition
				result.hasUnknown = len(unknownOwnSuffixes) > 0 || len(unknownMountSuffixes) > 0
				mounts := mountKnown
				if len(mounts) == 0 && len(overrideKnown) == 0 && !result.hasUnknown {
					mounts = []string{""}
				}
				for _, mount := range mounts {
					for _, own := range ownKnown {
						result.known = append(result.known, mount+chainKnown+own)
					}
				}
				// Flask registration prefix overrides the blueprint
				// default instead of composing with it.
				for _, mount := range overrideKnown {
					result.known = append(result.known, mount+chainKnown)
				}
				for _, suffix := range unknownMountSuffixes {
					if len(unknownOwnSuffixes) > 0 {
						for _, ownSuffix := range unknownOwnSuffixes {
							result.unknownMount = append(result.unknownMount, suffix+"/{}"+ownSuffix)
						}
						continue
					}
					for _, own := range ownKnown {
						result.unknownMount = append(result.unknownMount, suffix+chainKnown+own)
					}
				}
				for _, suffix := range unknownOwnSuffixes {
					if len(mountKnown) == 0 && len(overrideKnown) == 0 {
						result.unknownOwn = append(result.unknownOwn, "\x00"+suffix)
					}
					for _, mount := range append(append([]string{}, mountKnown...), overrideKnown...) {
						result.unknownOwn = append(result.unknownOwn, mount+chainKnown+"\x00"+suffix)
					}
				}
				return result
			}
			var kept []structureRoute
			keptSeen := make(map[structureRoute]bool)
			keep := func(route structureRoute) {
				if !keptSeen[route] {
					keptSeen[route] = true
					kept = append(kept, route)
				}
			}
			var dynamics []structureDynamicRoute
			addDynamic := func(dynamic structureDynamicRoute) {
				literal := false
				for _, segment := range strings.FieldsFunc(dynamic.suffix, func(r rune) bool { return r == '/' }) {
					if segment != "{}" && segment != "*" {
						literal = true
					}
				}
				if literal {
					dynamics = append(dynamics, dynamic)
				}
			}
			for _, route := range fileRoutes {
				comp := compose(route.owner, route.pos)
				if len(comp.known) == 0 && !comp.hasUnknown {
					keep(route)
					continue
				}
				for _, prefix := range comp.known {
					mounted := route
					mounted.path = normalizeStructureCodePath(prefix + route.path)
					keep(mounted)
				}
				for _, suffix := range comp.unknownMount {
					addDynamic(structureDynamicRoute{method: route.method,
						suffix: normalizeStructureCodePath(suffix + route.path), owner: route.owner,
						wildcardTail: route.wildcardTail, pos: route.pos})
				}
				for _, mountSuffix := range comp.unknownOwn {
					mount, suffix, _ := strings.Cut(mountSuffix, "\x00")
					addDynamic(structureDynamicRoute{method: route.method,
						suffix: normalizeStructureCodePath(suffix + route.path), owner: route.owner, mountPrefix: normalizeStructureCodePath(mount),
						wildcardTail: route.wildcardTail, pos: route.pos})
				}
			}
			fileRoutes = kept
			// Dynamic router-relative routes keep their mount
			// constraint: a known mount bounds where the unknown
			// prefix can sit.
			for _, dynamic := range fileDynamics {
				comp := compose(dynamic.owner, dynamic.pos)
				if len(comp.known) == 0 && !comp.hasUnknown {
					addDynamic(dynamic)
					continue
				}
				for _, prefix := range comp.known {
					if prefix == "" {
						addDynamic(dynamic)
					} else {
						constrainedDynamic := dynamic
						constrainedDynamic.mountPrefix = normalizeStructureCodePath(prefix)
						addDynamic(constrainedDynamic)
					}
				}
				for _, suffix := range comp.unknownMount {
					unconstrained := dynamic
					unconstrained.suffix = normalizeStructureCodePath(suffix + "/{}" + dynamic.suffix)
					unconstrained.mountPrefix = ""
					addDynamic(unconstrained)
				}
				for _, mountSuffix := range comp.unknownOwn {
					mount, suffix, _ := strings.Cut(mountSuffix, "\x00")
					constrainedDynamic := dynamic
					constrainedDynamic.suffix = normalizeStructureCodePath(suffix + "/{}" + dynamic.suffix)
					constrainedDynamic.mountPrefix = normalizeStructureCodePath(mount)
					addDynamic(constrainedDynamic)
				}
			}
			fileDynamics = dynamics
		}
		if len(fileRoutes) > 0 || len(fileDynamics) > 0 {
			routeFiles++
		}
		for _, route := range fileRoutes {
			if !seen[route] {
				seen[route] = true
				routes = append(routes, route)
			}
		}
		for _, dynamic := range fileDynamics {
			if !dynamicSeen[dynamic] {
				dynamicSeen[dynamic] = true
				dynamics = append(dynamics, dynamic)
			}
		}
	}
	root := structureRoute{path: "/"}
	if !seen[root] {
		routes = append(routes, root)
	}
	return routes, routeFiles, dynamics
}

// structureFileBasedRoute derives a Next.js-style file route, or ""
// when the file is not a page/route entry. Dynamic segments become {}.
func structureFileBasedRoute(filePath string) string {
	parts := strings.Split(strings.Trim(filePath, "/"), "/")
	base := parts[len(parts)-1]
	stem := strings.TrimSuffix(base, path.Ext(base))
	for i, part := range parts {
		if part == "app" && (stem == "page" || stem == "route") && i < len(parts)-1 {
			var segments []string
			for _, segment := range parts[i+1 : len(parts)-1] {
				if strings.HasPrefix(segment, "(") && strings.HasSuffix(segment, ")") {
					continue // route group, not a public segment
				}
				segments = append(segments, segment)
			}
			return "/" + strings.Join(segments, "/")
		}
		if part == "pages" && i < len(parts)-1 {
			segments := append([]string{}, parts[i+1:len(parts)-1]...)
			if stem != "index" {
				segments = append(segments, stem)
			}
			return "/" + strings.Join(segments, "/")
		}
	}
	return ""
}

func structureClaimResolves(method, claim string, routes []structureRoute) bool {
	if structureClaimResolvesNormalized(method, normalizeStructurePath(claim), routes) {
		return true
	}
	// Exact claims keep literal punctuation a route may carry.
	return structureClaimResolvesNormalized(method, normalizeStructureCodePath(claim), routes)
}

func structureClaimResolvesNormalized(method, normalized string, routes []structureRoute) bool {
	for _, route := range routes {
		if method != "" && route.method != "" && route.method != method {
			continue
		}
		if structureSegmentsMatch(normalized, route.path) {
			return true
		}
		if route.wildcardTail {
			claimParts := strings.FieldsFunc(normalized, func(r rune) bool { return r == '/' })
			routeParts := strings.FieldsFunc(route.path, func(r rune) bool { return r == '/' })
			// The unknown final value may itself contain slashes, so
			// any claim under the known prefix whose tail carries the
			// literal fragments around the placeholder resolves.
			if len(routeParts) > 0 && len(claimParts) >= len(routeParts) {
				matched := true
				for i := 0; i < len(routeParts)-1; i++ {
					if !structureSegmentPatternMatch(routeParts[i], claimParts[i]) {
						matched = false
						break
					}
				}
				if matched {
					tailPattern := routeParts[len(routeParts)-1]
					tailClaim := strings.Join(claimParts[len(routeParts)-1:], "/")
					if structureSegmentPatternMatch(tailPattern, tailClaim) {
						return true
					}
				}
			}
		}
	}
	return false
}

// structureClaimCoveredByDynamic reports whether an unknown-prefix
// registration could back the claim: the claim must end with the
// registration's known literal suffix and carry at least one prefix
// segment of its own.
func structureClaimCoveredByDynamic(method, claim string, dynamics []structureDynamicRoute) bool {
	if structureClaimCoveredByDynamicNormalized(method, normalizeStructurePath(claim), dynamics) {
		return true
	}
	return structureClaimCoveredByDynamicNormalized(method, normalizeStructureCodePath(claim), dynamics)
}

func structureClaimCoveredByDynamicNormalized(method, normalized string, dynamics []structureDynamicRoute) bool {
	claimParts := strings.FieldsFunc(normalized, func(r rune) bool { return r == '/' })
	for _, dynamic := range dynamics {
		if dynamic.suffix != "" && !strings.HasPrefix(dynamic.suffix, "/") &&
			(method == "" || dynamic.method == "" || dynamic.method == method) &&
			strings.HasSuffix(normalized, dynamic.suffix) && len(normalized) > len(dynamic.suffix) {
			return true
		}
	}
	for _, dynamic := range dynamics {
		if method != "" && dynamic.method != "" && dynamic.method != method {
			continue
		}
		parts := claimParts
		if dynamic.mountPrefix != "" {
			mountParts := strings.FieldsFunc(dynamic.mountPrefix, func(r rune) bool { return r == '/' })
			if len(parts) < len(mountParts) {
				continue
			}
			matched := true
			for i, part := range mountParts {
				if !structureSegmentPatternMatch(part, parts[i]) {
					matched = false
					break
				}
			}
			if !matched {
				continue
			}
			parts = parts[len(mountParts):]
		}
		suffixParts := strings.FieldsFunc(dynamic.suffix, func(r rune) bool { return r == '/' })
		if len(suffixParts) == 0 {
			continue
		}
		if dynamic.wildcardTail {
			// The final unknown value may span segments; the known
			// suffix before it must appear in order.
			if len(parts) < len(suffixParts) {
				continue
			}
			for start := 0; start+len(suffixParts)-1 < len(parts); start++ {
				matched := true
				for i := 0; i < len(suffixParts)-1; i++ {
					if !structureSegmentPatternMatch(suffixParts[i], parts[start+i]) {
						matched = false
						break
					}
				}
				if matched && structureSegmentPatternMatch(suffixParts[len(suffixParts)-1],
					strings.Join(parts[start+len(suffixParts)-1:], "/")) {
					return true
				}
			}
			continue
		}
		// The runtime prefix may be empty, so a claim equal to the
		// known suffix can also be covered.
		if len(parts) < len(suffixParts) {
			continue
		}
		tail := parts[len(parts)-len(suffixParts):]
		matched := true
		for i, part := range suffixParts {
			if !structureSegmentPatternMatch(part, tail[i]) {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

// structureClaimSkippable reports claims that are not route claims at
// all: filesystem paths, API version prefixes, asset files, and
// placeholders. Keeping these silent is what makes the checker
// trap-clean on real documentation.
func structureClaimSkippable(claim string) bool {
	normalized := normalizeStructurePath(claim)
	if structureVersionOnlyRe.MatchString(normalized) {
		return true
	}
	parts := strings.FieldsFunc(normalized, func(r rune) bool { return r == '/' })
	if len(parts) == 0 {
		return true
	}
	if structureFilesystemRoots[parts[0]] {
		return true
	}
	if structureAssetExtensions[strings.ToLower(path.Ext(normalized))] {
		return true
	}
	if strings.Contains(normalized, "...") || strings.Contains(normalized, "**") {
		return true
	}
	return false
}

var structureExternalProviders = []string{
	"github", "gitlab", "bitbucket", "stripe", "openai", "anthropic",
	"slack", "discord", "telegram", "cloudflare", "aws", "amazon",
	"google", "microsoft", "azure", "supabase", "vercel", "netlify",
	"docker", "kubernetes", "osv.dev", "npm", "pypi", "twilio",
	"sendgrid", "mailgun", "sentry", "datadog", "linear", "notion",
	"airtable", "firebase", "auth0", "okta", "paypal", "coinbase",
	"binance", "solana", "ethereum", "polygon", "stellar", "monad",
}

// structureExternalAPIClaim reports whether a claim line names a
// third-party provider, making the endpoint that provider's API
// rather than a route this project must define.
func structureExternalAPIClaim(lowerLine string) bool {
	for _, provider := range structureExternalProviders {
		if strings.Contains(lowerLine, provider) {
			return true
		}
	}
	return false
}

// structureClaimInRouteNamespace reports whether the claim's first
// path segment appears among collected route first segments.
func structureClaimInRouteNamespace(claim string, routes []structureRoute) bool {
	parts := strings.FieldsFunc(normalizeStructurePath(claim), func(r rune) bool { return r == '/' })
	if len(parts) == 0 {
		return false
	}
	for _, route := range routes {
		routeParts := strings.FieldsFunc(route.path, func(r rune) bool { return r == '/' })
		if len(routeParts) > 0 && routeParts[0] == parts[0] {
			return true
		}
	}
	return false
}

func (c *structureChecker) checkDocsVsCode() {
	if !c.completeBundle {
		// A review diff cannot prove a route is absent from the
		// project; only a complete audit bundle can.
		return
	}
	var docs []ReviewContentItem
	for _, item := range c.primary {
		if isStructureDocFile(item.Path) && !isStructureTestFile(item.Path) && !isStructureHistoricalDoc(item.Path) {
			docs = append(docs, item)
		}
	}
	if len(docs) == 0 {
		return
	}
	routes, routeFiles, dynamics := c.collectRoutes()
	// A bundle with no route-defining files (docs-only submission)
	// cannot prove absence. A project defining only the root route
	// still counts: routeFiles tracks definition files, not the
	// deduplicated route count.
	if routeFiles == 0 {
		c.warnings = append(c.warnings,
			"Structure check docs-vs-code skipped: the submitted bundle contains documentation but no route definitions to check endpoint claims against.")
		return
	}
	skippedDynamic := 0
	routePaths := make(map[string]bool)
	for _, route := range routes {
		routePaths[route.path] = true
	}
	for _, doc := range docs {
		seenClaims := make(map[string]bool)
		for idx, line := range structureLines(doc.Content) {
			type claim struct{ method, path string }
			var claims []claim
			for _, m := range structureClaimMethodRe.FindAllStringSubmatch(line, -1) {
				claims = append(claims, claim{m[1], m[2]})
			}
			for _, m := range structureClaimBareRe.FindAllStringSubmatch(line, -1) {
				claims = append(claims, claim{"", m[1]})
			}
			for _, m := range structureClaimHrefRe.FindAllStringSubmatch(line, -1) {
				claims = append(claims, claim{"", m[1]})
			}
			lowerLine := strings.ToLower(line)
			for _, cl := range claims {
				claimPath := cl.path
				label0 := claimPath
				if cl.method != "" {
					label0 = cl.method + " " + claimPath
				}
				if !strings.Contains(line, "`"+label0+"`") && !strings.Contains(line, "`"+claimPath+"`") {
					claimPath = strings.TrimRight(claimPath, ".,;:)") // sentence punctuation
				}
				if structureClaimSkippable(claimPath) {
					continue
				}
				// A claim naming a third-party provider is that
				// provider's API, not a route this project defines —
				// unless the path sits inside this project's own
				// route namespace (a local webhook receiver).
				if structureExternalAPIClaim(lowerLine) &&
					!structureClaimInRouteNamespace(claimPath, routes) {
					continue
				}
				// Intentional negative example, not a claim:
				// "relative bases such as `/api` are not supported".
				if strings.Contains(lowerLine, "such as") &&
					(strings.Contains(lowerLine, "not supported") || strings.Contains(lowerLine, "does not exist") ||
						strings.Contains(lowerLine, "not reported") || strings.Contains(lowerLine, "not flagged")) {
					continue
				}
				// Route suffix shorthand after a full route on the
				// same line: "`POST /v1/admin/token/rotate`, `/revoke`".
				if cl.method == "" && !strings.Contains(strings.TrimPrefix(claimPath, "/"), "/") {
					shorthand := false
					for _, full := range structureClaimMethodRe.FindAllStringSubmatch(line, -1) {
						parent := full[2][:strings.LastIndex(full[2], "/")]
						if routePaths[normalizeStructurePath(parent+claimPath)] {
							shorthand = true
						}
					}
					if shorthand {
						continue
					}
				}
				key := cl.method + " " + normalizeStructurePath(claimPath)
				if seenClaims[key] {
					continue
				}
				seenClaims[key] = true
				if structureClaimResolves(cl.method, claimPath, routes) {
					continue
				}
				if structureClaimCoveredByDynamic(cl.method, claimPath, dynamics) {
					skippedDynamic++
					continue
				}
				label := claimPath
				if cl.method != "" {
					label = cl.method + " " + claimPath
				}
				c.emit("medium", doc.Path, idx+1,
					fmt.Sprintf("Documented endpoint %s does not exist in the submitted code (checked against %d routes from %d submitted files)", label, len(routes)-1, routeFiles),
					line)
			}
		}
	}
	if len(dynamics) > 0 {
		c.warnings = append(c.warnings, fmt.Sprintf(
			"Structure check docs-vs-code: %d dynamic route registration(s) use an unknown runtime prefix and could not be fully resolved; %d documented endpoint(s) matching their known suffix were skipped rather than reported.",
			len(dynamics), skippedDynamic))
	}
}

// ---------------------------------------------------------------------
// Checker 3: anchors and links
// ---------------------------------------------------------------------

var (
	structureFenceRe          = regexp.MustCompile("^\\s{0,3}(?:[-*+]\\s+|\\d+[.)]\\s+|>\\s*)?(`{3,}|~{3,})(.*)$")
	structureATXRe            = regexp.MustCompile(`^\s{0,3}(?:>\s*)?#{1,6}\s+(.*?)\s*#*\s*$`)
	structureSetextRe         = regexp.MustCompile(`^\s{0,3}(?:>\s*)?(=+|-+)\s*$`)
	structureSchemeRe         = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*:`)
	structureHrefRe           = regexp.MustCompile("href\\s*[:=]\\s*['\"`]([^'\"`]+)['\"`]")
	structureIDAttrRe         = regexp.MustCompile(`\bid\s*[:=]\s*['"]([a-z0-9-]+)['"]`)
	structureIDAssignRe       = regexp.MustCompile(`\.id\s*=\s*'([a-z0-9-]+)'`)
	structureInlineCodeRe     = regexp.MustCompile("`[^`]*`")
	structureDoubleCodeRe     = regexp.MustCompile("``[^`]*``")
	structureMDLinkLabelRe    = regexp.MustCompile(`\[([^\]]+)\]\([^)]*\)`)
	structureExplicitAnchorRe = regexp.MustCompile(`<a\s+[^>]*(?:name|id)\s*=\s*["']([^"']+)["']`)
	structureAutolinkRe       = regexp.MustCompile(`<(https?://[^>\s]+)>`)
)

func structureSlugify(heading string) string {
	heading = structureMDLinkLabelRe.ReplaceAllString(heading, "$1")
	// Code spans keep their literal text (underscores included);
	// emphasis markup outside code spans is removed, while intra-word
	// underscores (snake_case) stay literal like GitHub slugs.
	stripEmphasis := func(text string) string {
		runes := []rune(text)
		var out []rune
		for i, r := range runes {
			if r == '*' || r == '~' {
				continue
			}
			if r == '_' {
				prevWord := i > 0 && (unicode.IsLetter(runes[i-1]) || unicode.IsDigit(runes[i-1]))
				nextWord := i+1 < len(runes) && (unicode.IsLetter(runes[i+1]) || unicode.IsDigit(runes[i+1]))
				if !(prevWord && nextWord) {
					continue
				}
			}
			out = append(out, r)
		}
		return string(out)
	}
	var rendered strings.Builder
	rest := heading
	for {
		start := strings.Index(rest, "`")
		if start < 0 {
			rendered.WriteString(stripEmphasis(rest))
			break
		}
		rendered.WriteString(stripEmphasis(rest[:start]))
		end := strings.Index(rest[start+1:], "`")
		if end < 0 {
			rendered.WriteString(rest[start+1:])
			break
		}
		rendered.WriteString(rest[start+1 : start+1+end])
		rest = rest[start+1+end+1:]
	}
	lowered := strings.ToLower(strings.TrimSpace(rendered.String()))
	var slug strings.Builder
	for _, r := range lowered {
		switch {
		case r == ' ':
			slug.WriteRune('-')
		case r == '-' || r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r):
			slug.WriteRune(r)
		}
	}
	return slug.String()
}

// structureFenceState tracks fenced code blocks by marker char and
// length, mirroring the CI checker: a closing fence needs the same
// char, at least the opening length, and no info string.
func structureFenceState(line string, stateChar byte, stateLen int) (bool, byte, int) {
	m := structureFenceRe.FindStringSubmatch(line)
	if m == nil {
		return false, stateChar, stateLen
	}
	marker, rest := m[1], m[2]
	if stateChar == 0 {
		return true, marker[0], len(marker)
	}
	if marker[0] == stateChar && len(marker) >= stateLen && strings.TrimSpace(rest) == "" {
		return true, 0, 0
	}
	return false, stateChar, stateLen
}

func structureHeadingSlugs(content string) map[string]bool {
	slugs := make(map[string]bool)
	nextSuffix := make(map[string]int)
	var fenceChar byte
	fenceLen := 0
	previous := ""
	for _, raw := range structureLines(content) {
		isFence, nextChar, nextLen := structureFenceState(raw, fenceChar, fenceLen)
		fenceChar, fenceLen = nextChar, nextLen
		if isFence || fenceChar != 0 {
			previous = ""
			continue
		}
		for _, m := range structureExplicitAnchorRe.FindAllStringSubmatch(raw, -1) {
			slugs[m[1]] = true
		}
		heading := ""
		if m := structureATXRe.FindStringSubmatch(raw); m != nil {
			heading = m[1]
		} else if structureSetextRe.MatchString(raw) && strings.TrimSpace(previous) != "" {
			heading = strings.TrimSpace(previous)
		}
		previous = raw
		if heading == "" {
			continue
		}
		base := structureSlugify(heading)
		slug := base
		if slugs[slug] {
			suffix := nextSuffix[base]
			if suffix < 1 {
				suffix = 1
			}
			for {
				slug = base + "-" + strconv.Itoa(suffix)
				suffix++
				if !slugs[slug] {
					break
				}
			}
			nextSuffix[base] = suffix
		}
		slugs[slug] = true
	}
	// Explicit HTML anchors (<a name="setup">, <a id="setup">) were
	// collected during the fence-aware scan above; they resolve on
	// GitHub without a heading and never affect heading numbering.
	return slugs
}

// structureLinkTargets extracts markdown link destinations from one
// line, balancing parentheses in the destination.
func structureLinkTargets(line string) []string {
	var targets []string
	for i := 0; i < len(line); i++ {
		if line[i] != ']' || i+1 >= len(line) || line[i+1] != '(' {
			continue
		}
		j := i + 2
		for j < len(line) && (line[j] == ' ' || line[j] == '\t') {
			j++
		}
		if j < len(line) && line[j] == '<' {
			if end := strings.Index(line[j:], ">"); end >= 0 {
				targets = append(targets, line[j+1:j+end])
			}
			continue
		}
		depth, start := 0, j
		for j < len(line) {
			switch line[j] {
			case '(':
				depth++
			case ')':
				if depth == 0 {
					goto done
				}
				depth--
			case ' ', '\t':
				if depth == 0 {
					goto done
				}
			}
			j++
		}
	done:
		if j > start {
			targets = append(targets, line[start:j])
		}
		i = j
	}
	return targets
}

func (c *structureChecker) checkAnchorsLinks() {
	slugCache := make(map[string]map[string]bool)
	slugsFor := func(filePath, content string) map[string]bool {
		if slugs, ok := slugCache[filePath]; ok {
			return slugs
		}
		slugs := structureHeadingSlugs(content)
		slugCache[filePath] = slugs
		return slugs
	}
	for _, doc := range c.primary {
		if !isStructureDocFile(doc.Path) || isStructureTestFile(doc.Path) {
			continue
		}
		var fenceChar byte
		fenceLen := 0
		for idx, raw := range structureLines(doc.Content) {
			isFence, nextChar, nextLen := structureFenceState(raw, fenceChar, fenceLen)
			fenceChar, fenceLen = nextChar, nextLen
			if isFence || fenceChar != 0 {
				continue // links in fenced code are literal text
			}
			line := structureDoubleCodeRe.ReplaceAllString(raw, "")
			line = structureInlineCodeRe.ReplaceAllString(line, "")
			for _, target := range structureLinkTargets(line) {
				c.collectExternalCandidate(doc, idx+1, raw, target)
				c.checkLinkTarget(doc, idx+1, raw, target, slugsFor)
			}
			for _, m := range structureAutolinkRe.FindAllStringSubmatch(line, -1) {
				c.collectExternalCandidate(doc, idx+1, raw, m[1])
			}
			for _, m := range structureHrefRe.FindAllStringSubmatch(line, -1) {
				c.collectExternalCandidate(doc, idx+1, raw, m[1])
			}
		}
	}
	c.checkDashboardAnchors()
	c.checkExternalLinks()
}

func (c *structureChecker) checkLinkTarget(doc ReviewContentItem, lineNo int, rawLine, target string, slugsFor func(string, string) map[string]bool) {
	if structureSchemeRe.MatchString(target) || strings.HasPrefix(target, "//") {
		return // external link, not checked
	}
	if target == "..." || target == ".." || strings.Contains(target, "${") {
		return // illustrative placeholder or dynamic template
	}
	pathPart, anchor, _ := strings.Cut(target, "#")
	if unescaped, err := url.PathUnescape(pathPart); err == nil {
		pathPart = unescaped
	}
	if unescaped, err := url.PathUnescape(anchor); err == nil {
		anchor = unescaped
	}
	if pathPart == "" {
		if anchor != "" && !slugsFor(doc.Path, doc.Content)[anchor] {
			c.emit("low", doc.Path, lineNo,
				fmt.Sprintf("Broken internal anchor #%s: no heading in %s produces that anchor", anchor, doc.Path),
				rawLine)
		}
		return
	}
	var resolved string
	if strings.HasPrefix(pathPart, "/") {
		resolved = path.Clean(strings.TrimPrefix(pathPart, "/"))
	} else {
		resolved = path.Clean(path.Join(path.Dir(doc.Path), pathPart))
	}
	if resolved == ".." || strings.HasPrefix(resolved, "../") {
		if c.completeBundle {
			c.emit("low", doc.Path, lineNo,
				fmt.Sprintf("Internal link target %s escapes the submitted bundle", target),
				rawLine)
		}
		return
	}
	if resolved == "." {
		return // link to the bundle root directory
	}
	targetContent, exists := c.byPath[resolved]
	if !exists {
		// Extensionless and directory links resolve the way GitHub
		// renders them: target.md, or any file under target/.
		if content, ok := c.byPath[resolved+".md"]; ok {
			resolved, targetContent, exists = resolved+".md", content, true
		} else {
			for submitted := range c.byPath {
				if strings.HasPrefix(submitted, resolved+"/") {
					exists = true // directory link
					break
				}
			}
		}
	}
	if !exists {
		if c.completeBundle {
			c.emit("low", doc.Path, lineNo,
				fmt.Sprintf("Internal link target %s does not exist in the submitted bundle", target),
				rawLine)
		}
		return
	}
	if anchor != "" && exists && isStructureDocFile(resolved) {
		if !slugsFor(resolved, targetContent)[anchor] {
			c.emit("low", doc.Path, lineNo,
				fmt.Sprintf("Broken internal anchor #%s: no heading in %s produces that anchor", anchor, resolved),
				rawLine)
		}
	}
}

// checkDashboardAnchors ports the CI card-anchor check: hrefs to
// /docs#anchor or #anchor in submitted dashboard-style code must name
// an id the submitted code defines. Only a complete bundle can prove
// the id is absent.
func (c *structureChecker) checkDashboardAnchors() {
	if !c.completeBundle {
		return
	}
	idsByFile := make(map[string]map[string]bool)
	docsIDs := make(map[string]bool)
	all := append(append([]ReviewContentItem{}, c.primary...), c.supporting...)
	for _, item := range all {
		ext := strings.ToLower(path.Ext(item.Path))
		if ext != ".ts" && ext != ".tsx" && ext != ".js" && ext != ".jsx" && ext != ".html" {
			continue
		}
		if isStructureTestFile(item.Path) {
			continue
		}
		ids := make(map[string]bool)
		for _, m := range structureIDAttrRe.FindAllStringSubmatch(item.Content, -1) {
			ids[m[1]] = true
		}
		for _, m := range structureIDAssignRe.FindAllStringSubmatch(item.Content, -1) {
			ids[m[1]] = true
		}
		if len(ids) == 0 {
			continue
		}
		idsByFile[item.Path] = ids
		if strings.Contains(strings.ToLower(path.Base(item.Path)), "docs") ||
			structureFileBasedRoute(item.Path) == "/docs" ||
			strings.Contains("/"+strings.ToLower(item.Path)+"/", "/docs/") {
			for id := range ids {
				docsIDs[id] = true
			}
		}
	}
	if len(idsByFile) == 0 {
		return
	}
	for _, item := range c.primary {
		ext := strings.ToLower(path.Ext(item.Path))
		if ext != ".ts" && ext != ".tsx" && ext != ".js" && ext != ".jsx" && ext != ".html" {
			continue
		}
		if isStructureTestFile(item.Path) {
			continue
		}
		for idx, line := range structureLines(item.Content) {
			for _, m := range structureHrefRe.FindAllStringSubmatch(line, -1) {
				href := m[1]
				if !strings.Contains(href, "#") || strings.Contains(href, "${") {
					continue
				}
				page, anchor, _ := strings.Cut(href, "#")
				page = strings.TrimSuffix(page, "/")
				var validIDs map[string]bool
				switch page {
				case "/docs", "docs", "./docs":
					// Only ids defined by docs-page files can prove a
					// /docs anchor; with none submitted, stay silent.
					if len(docsIDs) == 0 {
						continue
					}
					validIDs = docsIDs
				case "":
					// A bare #anchor targets the rendered page, whose
					// ids may live in imported components; any
					// submitted id can prove it.
					validIDs = make(map[string]bool)
					for _, fileIDs := range idsByFile {
						for id := range fileIDs {
							validIDs[id] = true
						}
					}
				default:
					continue // anchors on other pages are owned by those pages
				}
				if anchor != "" && !validIDs[anchor] {
					c.emit("low", item.Path, idx+1,
						fmt.Sprintf("Broken internal anchor #%s: no submitted code defines that id", anchor),
						line)
				}
			}
		}
	}
}

// ---------------------------------------------------------------------
// External link checking (audit opt-in only)
//
// External links are fetched only when the audit caller opts in (or
// the operator enables it); the default is off and review diffs never
// fetch. The checker is bounded (link cap, concurrency, per-request
// and total timeouts, redirect and body caps, result cache) and
// SSRF-hardened: http/https only, no URL credentials, default ports
// only, DNS answers must all be public addresses, and connections
// are pinned to the validated addresses so DNS rebinding cannot
// redirect a fetch to a private or metadata address. Only a
// definitive 404/410 is reported broken; 403/429/5xx, timeouts, and
// DNS/TLS failures are inconclusive and never reported as broken.
// ---------------------------------------------------------------------

type externalLinkStatus int

const (
	externalLinkOK externalLinkStatus = iota
	externalLinkBroken
	externalLinkInconclusive
)

type externalLinkCacheEntry struct {
	status  externalLinkStatus
	code    int
	expires time.Time
}

type externalLinkChecker struct {
	lookup      func(ctx context.Context, host string) ([]net.IP, error)
	dial        func(ctx context.Context, network, addr string) (net.Conn, error)
	now         func() time.Time
	maxLinks    int
	concurrency int
	perHost     int
	timeout     time.Duration
	ttl         time.Duration
	mu          sync.Mutex
	cache       map[string]externalLinkCacheEntry
}

var structureExternalChecker = newExternalLinkChecker()

func newExternalLinkChecker() *externalLinkChecker {
	checker := &externalLinkChecker{
		now:         time.Now,
		maxLinks:    50,
		concurrency: 5,
		perHost:     2,
		timeout:     5 * time.Second,
		ttl:         10 * time.Minute,
		cache:       make(map[string]externalLinkCacheEntry),
	}
	checker.lookup = func(ctx context.Context, host string) ([]net.IP, error) {
		return net.DefaultResolver.LookupIP(ctx, "ip", host)
	}
	checker.dial = checker.dialPinned
	return checker
}

var structureBlockedCIDRs = func() []*net.IPNet {
	var nets []*net.IPNet
	for _, cidr := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
		"192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
		"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
		"224.0.0.0/4", "240.0.0.0/4",
		"::1/128", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64",
		"2001::/32", "2001:db8::/32", "2002::/16", "fc00::/7",
		"fe80::/10", "ff00::/8",
	} {
		if _, network, err := net.ParseCIDR(cidr); err == nil {
			nets = append(nets, network)
		}
	}
	return nets
}()

func structurePublicIP(ip net.IP) bool {
	if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() ||
		ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	for _, network := range structureBlockedCIDRs {
		if network.Contains(ip) {
			return false
		}
	}
	return true
}

// dialPinned resolves the host, requires every answer to be a public
// address, and dials a validated address directly. The HTTP
// transport still verifies TLS against the original hostname.
func (checker *externalLinkChecker) dialPinned(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	var ips []net.IP
	if literal := net.ParseIP(host); literal != nil {
		ips = []net.IP{literal}
	} else {
		ips, err = checker.lookup(ctx, host)
		if err != nil {
			return nil, err
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no addresses for host")
	}
	for _, ip := range ips {
		if !structurePublicIP(ip) {
			return nil, fmt.Errorf("host resolves to a non-public address")
		}
	}
	dialer := &net.Dialer{Timeout: checker.timeout}
	var lastErr error
	for _, ip := range ips {
		conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	return nil, lastErr
}

func structureExternalURLAllowed(raw string) (*url.URL, bool) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Hostname() == "" || parsed.User != nil {
		return nil, false
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, false
	}
	if port := parsed.Port(); port != "" &&
		!((parsed.Scheme == "http" && port == "80") || (parsed.Scheme == "https" && port == "443")) {
		return nil, false
	}
	host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") ||
		strings.HasSuffix(host, ".test") || strings.HasSuffix(host, ".invalid") ||
		strings.HasSuffix(host, ".example") || host == "example.com" ||
		host == "example.org" || host == "example.net" ||
		strings.HasSuffix(host, ".example.com") || strings.HasSuffix(host, ".example.org") ||
		strings.HasSuffix(host, ".example.net") {
		return nil, false // illustrative or non-public name, never fetched
	}
	if literal := net.ParseIP(host); literal != nil && !structurePublicIP(literal) {
		return nil, false
	}
	return parsed, true
}

func (c *structureChecker) collectExternalCandidate(doc ReviewContentItem, line int, raw, target string) {
	if !c.options.externalLinks || !c.completeBundle {
		return
	}
	target = html.UnescapeString(strings.TrimSpace(target))
	if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
		return
	}
	if _, ok := structureExternalURLAllowed(target); !ok {
		return
	}
	c.external = append(c.external, structureExternalCandidate{
		doc: doc.Path, line: line, raw: raw, url: target})
}

func (checker *externalLinkChecker) client() *http.Client {
	transport := &http.Transport{
		Proxy:                  nil,
		DialContext:            checker.dial,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
		DisableKeepAlives:      true,
		ResponseHeaderTimeout:  checker.timeout,
		TLSHandshakeTimeout:    checker.timeout,
		MaxResponseHeaderBytes: 64 << 10,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   checker.timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			req.Header.Del("Referer")
			if len(via) >= 5 {
				return fmt.Errorf("too many redirects")
			}
			if _, ok := structureExternalURLAllowed(req.URL.String()); !ok {
				return fmt.Errorf("redirect to a disallowed URL")
			}
			return nil
		},
	}
}

func (checker *externalLinkChecker) checkOne(ctx context.Context, raw string) (externalLinkStatus, int) {
	checker.mu.Lock()
	if entry, ok := checker.cache[raw]; ok && checker.now().Before(entry.expires) {
		checker.mu.Unlock()
		return entry.status, entry.code
	}
	checker.mu.Unlock()
	status, code := checker.fetch(ctx, raw)
	if status != externalLinkInconclusive {
		checker.mu.Lock()
		if len(checker.cache) >= 512 {
			checker.cache = make(map[string]externalLinkCacheEntry)
		}
		checker.cache[strings.Clone(raw)] = externalLinkCacheEntry{
			status: status, code: code, expires: checker.now().Add(checker.ttl)}
		checker.mu.Unlock()
	}
	return status, code
}

func (checker *externalLinkChecker) fetch(ctx context.Context, raw string) (externalLinkStatus, int) {
	client := checker.client()
	do := func(method string) (int, error) {
		reqCtx, cancel := context.WithTimeout(ctx, checker.timeout)
		defer cancel()
		req, err := http.NewRequestWithContext(reqCtx, method, raw, nil)
		if err != nil {
			return 0, err
		}
		req.Header.Set("User-Agent", "Veriforge structure link check")
		if method == http.MethodGet {
			req.Header.Set("Range", "bytes=0-0")
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, err
		}
		defer resp.Body.Close()
		_, _ = io.CopyN(io.Discard, resp.Body, 64<<10)
		return resp.StatusCode, nil
	}
	code, err := do(http.MethodHead)
	if err != nil {
		return externalLinkInconclusive, 0
	}
	// HEAD is unreliable on some servers; confirm definitive-looking
	// and unsupported answers with a bounded GET before judging.
	if code == http.StatusNotFound || code == http.StatusGone ||
		code == http.StatusMethodNotAllowed || code == http.StatusNotImplemented {
		getCode, getErr := do(http.MethodGet)
		if getErr != nil {
			return externalLinkInconclusive, 0
		}
		code = getCode
	}
	switch {
	case code >= 200 && code < 400:
		return externalLinkOK, code
	case code == http.StatusNotFound || code == http.StatusGone:
		return externalLinkBroken, code
	default:
		// 401/403/429/5xx and anything else prove nothing about the
		// link target's existence.
		return externalLinkInconclusive, code
	}
}

func (c *structureChecker) checkExternalLinks() {
	if !c.options.externalLinks || !c.completeBundle || len(c.external) == 0 {
		return
	}
	checker := c.options.externalChecker
	if checker == nil {
		checker = structureExternalChecker
	}
	ctx := c.options.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	// Dedupe by URL, keep the first citing location.
	seen := make(map[string]bool)
	var candidates []structureExternalCandidate
	for _, candidate := range c.external {
		if seen[candidate.url] {
			continue
		}
		seen[candidate.url] = true
		candidates = append(candidates, candidate)
	}
	if len(candidates) > checker.maxLinks {
		c.warnings = append(c.warnings, fmt.Sprintf(
			"Structure check external links capped at %d; %d external link(s) not checked.",
			checker.maxLinks, len(candidates)-checker.maxLinks))
		candidates = candidates[:checker.maxLinks]
	}
	type result struct {
		status externalLinkStatus
		code   int
	}
	results := make([]result, len(candidates))
	semaphore := make(chan struct{}, checker.concurrency)
	hostSemaphores := make(map[string]chan struct{})
	var hostMu sync.Mutex
	hostSemaphore := func(host string) chan struct{} {
		hostMu.Lock()
		defer hostMu.Unlock()
		if hostSemaphores[host] == nil {
			hostSemaphores[host] = make(chan struct{}, checker.perHost)
		}
		return hostSemaphores[host]
	}
	var wg sync.WaitGroup
	for i, candidate := range candidates {
		wg.Add(1)
		go func(i int, candidate structureExternalCandidate) {
			defer wg.Done()
			parsed, _ := url.Parse(candidate.url)
			hostSem := hostSemaphore(parsed.Hostname())
			select {
			case semaphore <- struct{}{}:
				defer func() { <-semaphore }()
			case <-ctx.Done():
				results[i] = result{externalLinkInconclusive, 0}
				return
			}
			select {
			case hostSem <- struct{}{}:
				defer func() { <-hostSem }()
			case <-ctx.Done():
				results[i] = result{externalLinkInconclusive, 0}
				return
			}
			status, code := checker.checkOne(ctx, candidate.url)
			results[i] = result{status, code}
		}(i, candidate)
	}
	wg.Wait()
	inconclusive := 0
	for i, candidate := range candidates {
		switch results[i].status {
		case externalLinkBroken:
			c.emit("low", candidate.doc, candidate.line,
				fmt.Sprintf("Broken external link %s returned HTTP %d", candidate.url, results[i].code),
				candidate.raw)
		case externalLinkInconclusive:
			inconclusive++
		}
	}
	if inconclusive > 0 {
		c.warnings = append(c.warnings, fmt.Sprintf(
			"Structure check external links: %d link(s) could not be verified (blocked, rate-limited, unreachable, or timed out) and were not reported as broken.",
			inconclusive))
	}
}

// ---------------------------------------------------------------------
// Checker 2: example vs schema
// ---------------------------------------------------------------------

type structureSchemaNode struct {
	file     string
	label    string
	props    map[string]bool
	types    map[string]string
	required map[string]bool
	optional map[string]bool
	closed   bool // additionalProperties: false
}

var (
	structureMandatoryRe    = regexp.MustCompile(`(?i)\b(?:each|every|all)\s+findings?\s+(?:carries|carry|has|have|includes|include|shows|show|contains|contain)\b([^.\n]*)`)
	structureExampleIntroRe = regexp.MustCompile(`(?i)\bfindings?\s+(?:show|shows|display|displays|list|lists)\b([^:\n]*)`)
	structureNegatedRe      = regexp.MustCompile(`(?i)\b(not|never|no)\s*$`)
)

var structureQualifiers = []string{"optional", "when ", "if ", "may ", "might ", "provided"}

// structureSchemaSource reports whether a file can carry contract
// schemas: JSON Schema files, contract/OpenAPI JSON, and OpenAPI
// YAML. Arbitrary JSON (package manifests, fixtures) is excluded
// unless it is clearly schema-shaped.
func structureSchemaSource(path string) bool {
	lower := strings.ToLower(path)
	base := lower
	if idx := strings.LastIndex(lower, "/"); idx >= 0 {
		base = lower[idx+1:]
	}
	switch {
	case strings.HasSuffix(lower, ".schema.json"):
		return true
	case strings.HasSuffix(lower, ".json"):
		return strings.Contains(lower, "contract") ||
			strings.Contains(base, "openapi") || strings.Contains(base, "swagger") ||
			strings.HasSuffix(base, "-schema.json") || strings.HasSuffix(base, "_schema.json")
	case strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".yml"):
		return strings.Contains(base, "openapi") || strings.Contains(base, "swagger") ||
			strings.Contains(lower, "contract")
	}
	return false
}

// structureResolveLocalRef resolves a same-document JSON Pointer
// reference ("#/components/schemas/Widget"). External references
// are never fetched and resolve to nil.
func structureResolveLocalRef(root any, ref string) any {
	if !strings.HasPrefix(ref, "#/") {
		return nil
	}
	current := root
	for _, part := range strings.Split(ref[2:], "/") {
		part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
		obj, ok := current.(map[string]any)
		if !ok {
			return nil
		}
		current, ok = obj[part]
		if !ok {
			return nil
		}
	}
	return current
}

// structureSchemaNodeFrom builds one schema node from an object,
// merging local $ref and allOf composition (bounded, cycle-safe).
// Only confident shape facts are recorded: property names, simple
// declared types, required fields, and closed-object markers.
func structureSchemaNodeFrom(file, label string, obj map[string]any, root any, depth int, seen map[string]bool, budget *int) (structureSchemaNode, bool) {
	node := structureSchemaNode{
		file:     file,
		label:    label,
		props:    make(map[string]bool),
		types:    make(map[string]string),
		required: make(map[string]bool),
		optional: make(map[string]bool),
	}
	if depth > 8 || *budget <= 0 {
		return node, false
	}
	*budget--
	var closedSets []map[string]bool
	merge := func(other map[string]any, nextDepth int) {
		sub, ok := structureSchemaNodeFrom(file, label, other, root, nextDepth, seen, budget)
		if !ok {
			return
		}
		for name := range sub.props {
			node.props[name] = true
		}
		for name, typeName := range sub.types {
			node.types[name] = typeName
		}
		for name := range sub.required {
			node.required[name] = true
		}
		if sub.closed {
			closedSets = append(closedSets, sub.props)
		}
	}
	if ref, ok := obj["$ref"].(string); ok && !seen[ref] {
		seen[ref] = true
		if target, ok := structureResolveLocalRef(root, ref).(map[string]any); ok {
			merge(target, depth+1)
		}
		delete(seen, ref)
	}
	if allOf, ok := obj["allOf"].([]any); ok {
		for _, entry := range allOf {
			if entryObj, ok := entry.(map[string]any); ok {
				merge(entryObj, depth+1)
			}
		}
	}
	if propsRaw, ok := obj["properties"].(map[string]any); ok {
		for name, propRaw := range propsRaw {
			node.props[name] = true
			prop, ok := propRaw.(map[string]any)
			if !ok {
				continue
			}
			if typeName, ok := prop["type"].(string); ok {
				node.types[name] = typeName
			} else if ref, ok := prop["$ref"].(string); ok {
				for hops := 0; hops < 8; hops++ {
					target, ok := structureResolveLocalRef(root, ref).(map[string]any)
					if !ok {
						break
					}
					if typeName, ok := target["type"].(string); ok {
						node.types[name] = typeName
						break
					}
					if _, hasProps := target["properties"]; hasProps {
						node.types[name] = "object"
						break
					}
					nextRef, ok := target["$ref"].(string)
					if !ok {
						break
					}
					ref = nextRef
				}
			}
		}
	}
	if requiredRaw, ok := obj["required"].([]any); ok {
		for _, entry := range requiredRaw {
			if name, ok := entry.(string); ok {
				node.required[name] = true
			}
		}
	}
	ownClosed := false
	if additional, ok := obj["additionalProperties"].(bool); ok && !additional {
		ownClosed = true
	}
	// A closed branch permits only its own declared properties;
	// the merged node is closed only when one closed set covers
	// every merged property.
	if ownClosed {
		closedSets = append(closedSets, node.props)
	}
	for _, set := range closedSets {
		covers := true
		for name := range node.props {
			if !set[name] {
				covers = false
				break
			}
		}
		if covers && len(set) > 0 {
			node.closed = true
		}
	}
	if len(node.props) == 0 && len(node.required) == 0 && !node.closed {
		return node, false
	}
	for name := range node.props {
		if !node.required[name] {
			node.optional[name] = true
		}
	}
	return node, true
}

// structureParseYAMLSubset parses the bounded YAML subset used by
// OpenAPI documents: indentation maps, dash lists, plain/quoted
// scalars, and simple flow lists. Anchors, tags, multiline block
// scalars, and complex flow mappings are unsupported and make the
// affected subtree unparseable rather than guessed.
func structureParseYAMLSubset(content string) (any, bool) {
	type yamlLine struct {
		indent int
		text   string
	}
	var lines []yamlLine
	for _, raw := range strings.Split(content, "\n") {
		raw = strings.TrimSuffix(raw, "\r")
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || trimmed == "---" {
			continue
		}
		indent := len(raw) - len(strings.TrimLeft(raw, " "))
		if strings.ContainsRune(raw[:len(raw)-len(strings.TrimLeft(raw, " \t"))], '\t') {
			return nil, false
		}
		lines = append(lines, yamlLine{indent, trimmed})
	}
	if len(lines) == 0 {
		return nil, false
	}
	var scalar func(text string) any
	scalar = func(text string) any {
		text = strings.TrimSpace(text)
		// Strip a trailing comment on plain scalars.
		if !strings.HasPrefix(text, "\"") && !strings.HasPrefix(text, "'") {
			if idx := strings.Index(text, " #"); idx >= 0 {
				text = strings.TrimSpace(text[:idx])
			}
		}
		if len(text) >= 2 && text[0] == '"' && text[len(text)-1] == '"' {
			if unquoted, err := strconv.Unquote(text); err == nil {
				return unquoted
			}
			return text[1 : len(text)-1]
		}
		if len(text) >= 2 && text[0] == '\'' && text[len(text)-1] == '\'' {
			return strings.ReplaceAll(text[1:len(text)-1], "''", "'")
		}
		switch text {
		case "true", "True":
			return true
		case "false", "False":
			return false
		case "null", "~", "":
			return nil
		}
		if strings.HasPrefix(text, "[") && strings.HasSuffix(text, "]") {
			inner := strings.TrimSpace(text[1 : len(text)-1])
			if inner == "" {
				return []any{}
			}
			var items []any
			for _, part := range strings.Split(inner, ",") {
				items = append(items, scalar(part))
			}
			return items
		}
		if number, err := strconv.ParseFloat(text, 64); err == nil {
			return number
		}
		return text
	}
	var parse func(pos *int, indent int) any
	parse = func(pos *int, indent int) any {
		if *pos >= len(lines) || lines[*pos].indent < indent {
			return nil
		}
		if strings.HasPrefix(lines[*pos].text, "- ") || lines[*pos].text == "-" {
			var list []any
			for *pos < len(lines) && lines[*pos].indent == indent &&
				(strings.HasPrefix(lines[*pos].text, "- ") || lines[*pos].text == "-") {
				rest := strings.TrimSpace(strings.TrimPrefix(lines[*pos].text, "-"))
				if rest == "" {
					(*pos)++
					list = append(list, parse(pos, indent+1))
					continue
				}
				if !strings.Contains(rest, ": ") && !strings.HasSuffix(rest, ":") {
					(*pos)++
					list = append(list, scalar(rest))
					continue
				}
				// Inline first key of a mapping item: rewrite as a
				// virtual line at the item content indent.
				lines[*pos] = yamlLine{indent + 2, rest}
				list = append(list, parse(pos, indent+2))
			}
			return list
		}
		obj := make(map[string]any)
		for *pos < len(lines) && lines[*pos].indent == indent {
			text := lines[*pos].text
			key, value, found := strings.Cut(text, ":")
			if !found {
				(*pos)++
				continue
			}
			key = strings.TrimSpace(key)
			if unquoted, ok := scalar(key).(string); ok {
				key = unquoted
			}
			value = strings.TrimSpace(value)
			(*pos)++
			if value == "" {
				if *pos < len(lines) && lines[*pos].indent > indent {
					obj[key] = parse(pos, lines[*pos].indent)
				} else {
					obj[key] = nil
				}
			} else if value == "|" || value == ">" || strings.HasPrefix(value, "&") || strings.HasPrefix(value, "*") {
				obj[key] = nil // unsupported construct, not guessed
				for *pos < len(lines) && lines[*pos].indent > indent {
					(*pos)++
				}
			} else {
				obj[key] = scalar(value)
			}
		}
		return obj
	}
	pos := 0
	root := parse(&pos, lines[0].indent)
	return root, root != nil
}

func (c *structureChecker) collectSchemas() []structureSchemaNode {
	var nodes []structureSchemaNode
	all := append(append([]ReviewContentItem{}, c.primary...), c.supporting...)
	for _, item := range all {
		if !structureSchemaSource(item.Path) {
			continue
		}
		lower := strings.ToLower(item.Path)
		var root any
		if strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".yml") {
			parsed, ok := structureParseYAMLSubset(strings.TrimPrefix(item.Content, "\ufeff"))
			if !ok {
				continue
			}
			root = parsed
			// YAML is only trusted as an OpenAPI/Swagger document.
			obj, isObj := root.(map[string]any)
			if !isObj {
				continue
			}
			if _, hasOpenAPI := obj["openapi"]; !hasOpenAPI {
				if _, hasSwagger := obj["swagger"]; !hasSwagger {
					continue
				}
			}
		} else if err := json.Unmarshal([]byte(strings.TrimPrefix(item.Content, "\ufeff")), &root); err != nil {
			continue
		}
		schemaBudget := 4096 // per-document expansion bound
		var walk func(node any, label string, depth int)
		walk = func(node any, label string, depth int) {
			if depth > 24 {
				return
			}
			if list, ok := node.([]any); ok {
				for _, entry := range list {
					walk(entry, label, depth+1)
				}
				return
			}
			obj, ok := node.(map[string]any)
			if !ok {
				return
			}
			if schemaNode, isSchema := structureSchemaNodeFrom(item.Path, label, obj, root, 0, make(map[string]bool), &schemaBudget); isSchema && len(schemaNode.props) > 0 {
				nodes = append(nodes, schemaNode)
			}
			keys := make([]string, 0, len(obj))
			for key := range obj {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				// Example payloads and enum/default values are
				// instances, not schemas.
				if key == "example" || key == "examples" || key == "enum" || key == "default" {
					continue
				}
				childLabel := key
				if label != "" {
					childLabel = label + "." + key
				}
				walk(obj[key], childLabel, depth+1)
			}
		}
		walk(root, "", 0)
	}
	return nodes
}

func (c *structureChecker) checkExampleVsSchema() {
	schemas := c.collectSchemas()
	if len(schemas) == 0 {
		return // no contract in the submission, nothing to prove against
	}
	var findingSchema *structureSchemaNode
	for i := range schemas {
		if !strings.HasSuffix(schemas[i].label, "findings.items") {
			continue
		}
		if findingSchema == nil {
			merged := schemas[i]
			merged.optional = make(map[string]bool)
			for field := range schemas[i].optional {
				merged.optional[field] = true
			}
			findingSchema = &merged
			continue
		}
		for field := range findingSchema.optional {
			if !schemas[i].optional[field] || schemas[i].required[field] {
				delete(findingSchema.optional, field)
			}
		}
	}
	for _, doc := range c.primary {
		if !isStructureDocFile(doc.Path) || isStructureTestFile(doc.Path) || isStructureHistoricalDoc(doc.Path) {
			continue
		}
		lines := structureLines(doc.Content)
		if findingSchema != nil {
			for idx, line := range lines {
				// Prose wraps: a qualifier on the next line ("plus
				// file, / line, and evidence when provided") belongs
				// to the same clause. Join one continuation line so
				// wrapped honest wording stays clean, while the
				// finding still cites the starting line.
				if strings.TrimSpace(line) == "" {
					continue
				}
				joined := line
				for next := idx + 1; next < len(lines) && next <= idx+2; next++ {
					continuation := strings.TrimSpace(lines[next])
					if continuation == "" || strings.HasPrefix(continuation, "#") {
						break
					}
					joined += " " + continuation
				}
				for _, m := range structureMandatoryRe.FindAllStringSubmatchIndex(joined, -1) {
					if m[0] >= len(line) {
						continue // starts on a continuation line; its own iteration reports it
					}
					before := joined[:m[0]]
					if runes := []rune(before); len(runes) > 16 {
						before = string(runes[len(runes)-16:])
					}
					if structureNegatedRe.MatchString(before) {
						continue
					}
					c.checkOptionalPresentedMandatory(doc, idx+1, line, joined[m[2]:m[3]], findingSchema)
				}
				for _, m := range structureExampleIntroRe.FindAllStringSubmatchIndex(joined, -1) {
					if m[0] >= len(line) {
						continue
					}
					c.checkOptionalPresentedMandatory(doc, idx+1, line, joined[m[2]:m[3]], findingSchema)
				}
			}
		}
		c.checkJSONExamples(doc, lines, schemas)
	}
}

func (c *structureChecker) checkOptionalPresentedMandatory(doc ReviewContentItem, lineNo int, line, clause string, schema *structureSchemaNode) {
	lowered := strings.ToLower(clause)
	var presented []string
	fields := make([]string, 0, len(schema.optional))
	for field := range schema.optional {
		fields = append(fields, field)
	}
	sort.Strings(fields)
	for _, field := range fields {
		fieldRe := regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(field) + `\b`)
		loc := fieldRe.FindStringIndex(lowered)
		if loc == nil {
			continue
		}
		before := lowered[:loc[0]]
		qualified := false
		for _, qualifier := range structureQualifiers {
			if strings.Contains(before, qualifier) {
				qualified = true
			}
		}
		after := lowered[loc[1]:]
		if strings.Contains(after, "when ") || strings.Contains(after, "if provided") {
			qualified = true
		}
		if !qualified {
			presented = append(presented, field)
		}
	}
	if len(presented) > 0 {
		c.emit("medium", doc.Path, lineNo,
			fmt.Sprintf("Optional finding fields %s presented as always present, but %s marks them optional", strings.Join(presented, ", "), schema.file),
			line)
	}
}

func structureSameSchemaShape(a, b structureSchemaNode) bool {
	if len(a.props) != len(b.props) || len(a.required) != len(b.required) || a.closed != b.closed {
		return false
	}
	for field := range a.props {
		if !b.props[field] {
			return false
		}
	}
	for field := range a.required {
		if !b.required[field] {
			return false
		}
	}
	if len(a.types) != len(b.types) {
		return false
	}
	for field, typeName := range a.types {
		if b.types[field] != typeName {
			return false
		}
	}
	return true
}

func structureJSONTypeMatches(typeName string, value any) bool {
	switch typeName {
	case "string":
		_, ok := value.(string)
		return ok
	case "boolean":
		_, ok := value.(bool)
		return ok
	case "integer":
		number, ok := value.(float64)
		return ok && number == math.Trunc(number)
	case "number":
		_, ok := value.(float64)
		return ok
	case "array":
		_, ok := value.([]any)
		return ok
	case "object":
		_, ok := value.(map[string]any)
		return ok
	case "null":
		return value == nil
	default:
		return true
	}
}

func (c *structureChecker) checkJSONExamples(doc ReviewContentItem, lines []string, schemas []structureSchemaNode) {
	var fenceChar byte
	fenceLen := 0
	blockStart := -1
	var block []string
	flush := func() {
		if blockStart < 0 {
			return
		}
		c.validateJSONExample(doc, lines, blockStart, block, schemas)
		blockStart = -1
		block = nil
	}
	for idx, raw := range lines {
		isFence, nextChar, nextLen := structureFenceState(raw, fenceChar, fenceLen)
		if isFence && fenceChar == 0 {
			// Opening fence: only ```json blocks are examples.
			if m := structureFenceRe.FindStringSubmatch(raw); m != nil &&
				strings.HasPrefix(strings.TrimSpace(m[2]), "json") {
				blockStart = idx
				block = nil
			}
			fenceChar, fenceLen = nextChar, nextLen
			continue
		}
		if isFence {
			flush()
			fenceChar, fenceLen = nextChar, nextLen
			continue
		}
		fenceChar, fenceLen = nextChar, nextLen
		if blockStart >= 0 && fenceChar != 0 {
			block = append(block, raw)
		}
	}
	flush()
}

func (c *structureChecker) validateJSONExample(doc ReviewContentItem, lines []string, fenceLine int, block []string, schemas []structureSchemaNode) {
	var value any
	if err := json.Unmarshal([]byte(strings.Join(block, "\n")), &value); err != nil {
		return // illustrative fragments are not output examples
	}
	root, ok := value.(map[string]any)
	if !ok {
		return
	}
	examples := []map[string]any{root}
	if findingsRaw, ok := root["findings"].([]any); ok {
		_, hasJobID := root["job_id"]
		_, hasStatus := root["status"]
		for _, entry := range findingsRaw {
			finding, ok := entry.(map[string]any)
			if !ok {
				continue
			}
			looksLikeReview := hasJobID || hasStatus
			for _, marker := range []string{"title", "validated", "evidence"} {
				if _, present := finding[marker]; present {
					looksLikeReview = true
				}
			}
			if looksLikeReview {
				examples = append(examples, finding)
			}
		}
	}
	for _, example := range examples {
		if len(example) == 0 {
			continue
		}
		// The example is checked only against the schema it clearly
		// instances: at least two known fields and a majority of its
		// fields known. Other endpoints document their own shape and
		// stay silent.
		var best *structureSchemaNode
		bestOverlap := 0
		tied := false
		for i := range schemas {
			overlap := 0
			for key := range example {
				if schemas[i].props[key] {
					overlap++
				}
			}
			if overlap > bestOverlap {
				bestOverlap = overlap
				best = &schemas[i]
				tied = false
			} else if overlap == bestOverlap && overlap > 0 && best != nil &&
				!structureSameSchemaShape(*best, schemas[i]) {
				// Equal matches with different contracts cannot be
				// resolved by file order; stay silent.
				tied = true
			}
		}
		if tied {
			continue
		}
		minOverlap := 3
		if best != nil && strings.HasSuffix(best.label, "findings.items") {
			minOverlap = 2
		}
		if best == nil || bestOverlap < minOverlap || bestOverlap*5 < len(example)*3 {
			continue
		}
		var unknown, missing, mistyped []string
		for key, value := range example {
			if !best.props[key] {
				if best.closed {
					unknown = append(unknown, key)
				}
				continue
			}
			if typeName, ok := best.types[key]; ok && !structureJSONTypeMatches(typeName, value) {
				mistyped = append(mistyped, key+" ("+typeName+")")
			}
		}
		presentRequired := 0
		for field := range best.required {
			if _, present := example[field]; present {
				presentRequired++
			} else {
				missing = append(missing, field)
			}
		}
		if presentRequired*2 < len(best.required) {
			// Abbreviated partial example: absence proves nothing.
			missing = nil
		}
		sort.Strings(unknown)
		sort.Strings(missing)
		sort.Strings(mistyped)
		if len(unknown) == 0 && len(missing) == 0 && len(mistyped) == 0 {
			continue
		}
		lineNo := fenceLine + 1
		evidence := lines[fenceLine]
		for _, field := range append(append([]string{}, unknown...), missing...) {
			for offset, blockLine := range block {
				if strings.Contains(blockLine, strconv.Quote(field)) {
					lineNo = fenceLine + 2 + offset
					evidence = blockLine
					break
				}
			}
			if lineNo != fenceLine+1 {
				break
			}
		}
		var problems []string
		if len(unknown) > 0 {
			problems = append(problems, "fields outside the contract: "+strings.Join(unknown, ", "))
		}
		if len(mistyped) > 0 {
			problems = append(problems, "fields with the wrong type: "+strings.Join(mistyped, ", "))
		}
		if len(missing) > 0 {
			problems = append(problems, "omits required fields: "+strings.Join(missing, ", "))
		}
		c.emit("medium", doc.Path, lineNo,
			fmt.Sprintf("Documented JSON example disagrees with %s (%s)", best.file, strings.Join(problems, "; ")),
			evidence)
	}
}

// ---------------------------------------------------------------------
// Checker 4: claim vs evidence
// ---------------------------------------------------------------------

var (
	structureClaimWordRe       = regexp.MustCompile(`(?i)\b(measured|measurements?|precision|benchmarks?|recall)\b`)
	structureClaimNumberRe     = regexp.MustCompile(`\d+(?:\.\d+)?\s*(?:%|percent|ms|milliseconds?|seconds?|s\b)|\d+\s*/\s*\d+|\b\d+\s+(?:out\s+of|of)\s+\d+\b|\b0\.\d+\b`)
	structureArtifactRe        = regexp.MustCompile(`(?i)(RESULT-[\w.-]+\.md|eval-[\w.-]+\.md|[\w.-]*eval-results\.json)`)
	structureFixtureSourceRe   = regexp.MustCompile(`(?i)\b(planted|synthetic|fixture|trap set|clean traps)\b`)
	structureMeasuredQualityRe = regexp.MustCompile(`(?i)\bmeasured\b[^.]{0,40}\b(precision|recall)\b|\b(precision|recall)\b[^.]{0,40}\bmeasured\b`)
	structureFixtureCountsRe   = regexp.MustCompile(`(?i)(planted|traps?)\b[^.]{0,60}\d+\s*/\s*\d+|\d+\s*/\s*\d+[^.]{0,60}\b(planted|traps?)\b`)
	structureFixtureLabelRe    = regexp.MustCompile(`(?i)\bfixture\b[^.]{0,40}\d+\s*/\s*\d+`)
	structureNegatedMeasuredRe = regexp.MustCompile(`(?i)\b(never|not|no)\b[^.]{0,50}\bmeasured\b`)
	structureEvidenceLinkRe    = regexp.MustCompile(`\[[^\]]*\]\([^)]+\)|https?://\S+`)
	structurePRRefRe           = regexp.MustCompile(`PR #\d+`)
	structureBacktickPathRe    = regexp.MustCompile("`([A-Za-z0-9_./-]+\\.(?:md|json|txt|csv))`")
)

func (c *structureChecker) paragraphHasEvidence(flat string) bool {
	if structurePRRefRe.MatchString(flat) {
		return true
	}
	for _, link := range structureEvidenceLinkRe.FindAllString(flat, -1) {
		lower := strings.ToLower(link)
		for _, marker := range []string{"eval", "result", "benchmark", "measured", "report", "precision", "recall"} {
			if strings.Contains(lower, marker) {
				return true
			}
		}
	}
	for _, m := range structureBacktickPathRe.FindAllStringSubmatch(flat, -1) {
		if _, exists := c.byPath[m[1]]; exists {
			return true
		}
		if !c.completeBundle {
			// A partial submission cannot prove the artifact file is
			// absent; naming it counts as the pointer.
			return true
		}
	}
	for _, artifact := range structureArtifactRe.FindAllString(flat, -1) {
		if _, exists := c.byPath[artifact]; exists {
			return true
		}
		if _, exists := c.byPath["docs/"+artifact]; exists {
			return true
		}
		if !c.completeBundle {
			return true
		}
	}
	return false
}

// structureClaimSegments splits a paragraph into claim segments:
// sentences and bold bullet items are separate claims, so a design
// term in one bullet cannot marry numbers in another.
func structureClaimSegments(flat string) []string {
	var segments []string
	for _, sentence := range strings.Split(flat, ". ") {
		for {
			idx := strings.Index(sentence, " - **")
			if idx < 0 {
				segments = append(segments, sentence)
				break
			}
			segments = append(segments, sentence[:idx])
			sentence = sentence[idx+3:]
		}
	}
	return segments
}

func (c *structureChecker) checkClaimVsEvidence() {
	for _, doc := range c.primary {
		if !isStructureDocFile(doc.Path) || isStructureTestFile(doc.Path) || isStructureHistoricalDoc(doc.Path) {
			continue
		}
		base := path.Base(doc.Path)
		if strings.HasPrefix(base, "eval-") || strings.HasPrefix(base, "RESULT-") {
			continue // measurement artifacts themselves are the evidence
		}
		lines := structureLines(doc.Content)
		// Paragraphs with their starting line, fenced code excluded.
		type paragraph struct {
			start int
			lines []string
		}
		var paragraphs []paragraph
		var current *paragraph
		var fenceChar byte
		fenceLen := 0
		for idx, raw := range lines {
			isFence, nextChar, nextLen := structureFenceState(raw, fenceChar, fenceLen)
			fenceChar, fenceLen = nextChar, nextLen
			if isFence || fenceChar != 0 || strings.TrimSpace(raw) == "" {
				current = nil
				continue
			}
			if current == nil {
				paragraphs = append(paragraphs, paragraph{start: idx})
				current = &paragraphs[len(paragraphs)-1]
			}
			current.lines = append(current.lines, raw)
		}
		for _, para := range paragraphs {
			flat := strings.Join(strings.Fields(strings.Join(para.lines, " ")), " ")
			for _, segment := range structureClaimSegments(flat) {
				segment = strings.TrimSpace(segment)
				if segment == "" {
					continue
				}
				lineNo, evidence := para.start+1, para.lines[0]
				// Locate the segment's first words for an exact quote.
				words := strings.Fields(segment)
				if len(words) > 4 {
					words = words[:4]
				}
				probe := strings.Join(words, " ")
				for offset, paraLine := range para.lines {
					if strings.Contains(strings.Join(strings.Fields(paraLine), " "), strings.Join(strings.Fields(probe), " ")) {
						lineNo, evidence = para.start+offset+1, paraLine
						break
					}
				}
				fixtureLabeled := strings.Contains(strings.ToLower(segment), "fixture results") ||
					structureFixtureLabelRe.MatchString(segment)
				negated := structureNegatedMeasuredRe.MatchString(segment) ||
					(strings.Contains(strings.ToLower(segment), "\"measured") &&
						strings.Contains(strings.ToLower(segment), "caught"))
				if !negated && structureFixtureSourceRe.MatchString(segment) &&
					structureMeasuredQualityRe.MatchString(segment) {
					c.emit("medium", doc.Path, lineNo,
						"Fixture results labeled as measured quality: planted or synthetic results must be labeled fixture, not measured precision or recall",
						evidence)
					continue
				}
				if structureFixtureCountsRe.MatchString(segment) && !fixtureLabeled {
					c.emit("medium", doc.Path, lineNo,
						"Planted or trap results not labeled fixture: fixture counts must carry a fixture label",
						evidence)
					continue
				}
				if !structureClaimWordRe.MatchString(segment) || !structureClaimNumberRe.MatchString(segment) {
					continue
				}
				if fixtureLabeled || negated {
					continue
				}
				if !c.paragraphHasEvidence(flat) {
					c.emit("medium", doc.Path, lineNo,
						"Measured, precision, or benchmark claim with numbers has no evidence pointer to a measurement artifact in the same paragraph",
						evidence)
				}
			}
		}
	}
}

// structureReviewFindings converts structure findings to review
// findings. Review results carry no category field, so the title
// names the structure defect; evidence quotes the exact claim line so
// citation verification can machine-check it like any other finding.
// A review diff is partial, so only self-contained checks run here;
// absence-based checks need the complete audit bundle.
func structureReviewFindings(primary, supporting []ReviewContentItem) []ReviewFinding {
	det, _ := structureFindings(primary, supporting, false)
	out := make([]ReviewFinding, 0, len(det))
	for _, finding := range det {
		out = append(out, ReviewFinding{
			Severity: finding.Severity,
			File:     finding.File,
			Line:     finding.Line,
			Title:    "Structure: " + finding.Title,
			Evidence: finding.Evidence,
		})
	}
	return out
}

// applyDeterministicStructureFindings merges structure findings into a
// review outcome after citation verification, mirroring the
// deterministic CSS path. Audit jobs are excluded: the audit pipeline
// adds structure findings itself with the architecture category, and
// double-reporting through the review pipeline would duplicate them.
func applyDeterministicStructureFindings(ctx context.Context, findings []ReviewFinding, citations citationStats, jobID string, contents, contextFiles []ReviewContentItem) ([]ReviewFinding, citationStats, error) {
	if strings.HasPrefix(jobID, auditJobPrefix) {
		return findings, citations, nil
	}
	detRaw := structureReviewFindings(contents, contextFiles)
	if len(detRaw) == 0 {
		return findings, citations, nil
	}
	// Evidence quotes the exact submitted line by construction; verify
	// through the same citation path as model findings so an
	// unverifiable quote is dropped, never published. A cancellation
	// error propagates like the deterministic CSS path: the job must
	// fail instead of completing with silently dropped findings.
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
