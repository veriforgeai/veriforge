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
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// structureCategory is the audit finding category for every structure
// finding. The audit contract keeps category a free string; this value
// is documented in docs/audit-mode.md and docs/architecture-crawl.md.
const structureCategory = "architecture"

const maxStructureFindings = 100

type structureChecker struct {
	primary        []ReviewContentItem
	supporting     []ReviewContentItem
	completeBundle bool
	byPath         map[string]string
	findings       []deterministicAuditFinding
	byLocation     map[string]int
	warnings       []string
}

// structureFindings runs the four structure checkers over a submission.
// Claims are read from primary files only; supporting files (review
// context files) can back a claim (routes, schemas, link targets) but
// never originate one, so every finding cites a primary file line.
func structureFindings(primary, supporting []ReviewContentItem, completeBundle bool) ([]deterministicAuditFinding, []string) {
	c := &structureChecker{
		primary:        primary,
		supporting:     supporting,
		completeBundle: completeBundle,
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
	method string // "" means any method
	path   string // normalized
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

func structureSegmentsMatch(claim, route string) bool {
	claimParts := strings.FieldsFunc(claim, func(r rune) bool { return r == '/' })
	routeParts := strings.FieldsFunc(route, func(r rune) bool { return r == '/' })
	if strings.HasSuffix(claim, "/*") {
		prefix := claimParts[:len(claimParts)-1]
		if len(routeParts) <= len(prefix) {
			return false
		}
		for i, part := range prefix {
			if routeParts[i] == "{}" || routeParts[i] == "*" || part == "{}" || part == "*" || part == routeParts[i] {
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
		return false
	}
	return true
}

func (c *structureChecker) collectRoutes() ([]structureRoute, int) {
	seen := make(map[structureRoute]bool)
	var routes []structureRoute
	routeFiles := 0
	add := func(method, raw string) {
		if !strings.HasPrefix(raw, "/") {
			raw = "/" + raw
		}
		route := structureRoute{method: strings.ToUpper(method), path: normalizeStructurePath(raw)}
		if route.path == "" || seen[route] {
			return
		}
		seen[route] = true
		routes = append(routes, route)
	}
	all := append(append([]ReviewContentItem{}, c.primary...), c.supporting...)
	for _, item := range all {
		if isStructureDocFile(item.Path) || isStructureTestFile(item.Path) {
			continue
		}
		ext := strings.ToLower(path.Ext(item.Path))
		before := len(routes)
		content := item.Content
		switch ext {
		case ".go":
			if structureGoRegistrationRe.MatchString(content) {
				for _, m := range structureGoMuxRouteRe.FindAllStringSubmatch(content, -1) {
					add(m[1], m[2])
				}
			}
			for _, m := range structureGoHandleRe.FindAllStringSubmatch(content, -1) {
				if !strings.HasPrefix(m[2], "/") {
					continue
				}
				method := ""
				switch strings.ToUpper(m[1]) {
				case "GET", "POST", "PUT", "DELETE", "PATCH":
					method = strings.ToUpper(m[1])
				}
				add(method, m[2])
			}
		case ".rs":
			for _, m := range structureRustAxumRe.FindAllStringSubmatch(content, -1) {
				add(m[2], m[1])
			}
			for _, m := range structureRustAttrRe.FindAllStringSubmatch(content, -1) {
				add(m[1], m[2])
			}
		case ".py":
			for _, m := range structurePyDecoratorRe.FindAllStringSubmatch(content, -1) {
				method := m[1]
				if method == "route" {
					method = ""
				}
				add(method, m[2])
			}
			for _, m := range structurePyDjangoRe.FindAllStringSubmatch(content, -1) {
				if strings.ContainsAny(m[1], "^$()") {
					continue // regex route, not a literal path
				}
				add("", m[1])
			}
			for _, m := range structurePySelfPathRe.FindAllStringSubmatch(content, -1) {
				add("", m[1])
			}
		case ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs":
			for _, m := range structureJSRouteRe.FindAllStringSubmatch(content, -1) {
				method := m[1]
				if method == "all" {
					method = ""
				}
				add(method, m[2])
			}
			for _, m := range structureJSSpaPathnameRe.FindAllStringSubmatch(content, -1) {
				add("", m[1])
			}
			for _, m := range structureJSRouteElemRe.FindAllStringSubmatch(content, -1) {
				add("", m[1])
			}
			for _, m := range structureJSRouteObjectRe.FindAllStringSubmatch(content, -1) {
				add("", m[1])
			}
			if route := structureFileBasedRoute(item.Path); route != "" {
				add("", route)
			}
		case ".php":
			for _, m := range structurePHPRouteRe.FindAllStringSubmatch(content, -1) {
				add("", "/wp-json/"+strings.Trim(m[1], "/")+"/"+strings.Trim(m[2], "/"))
			}
			for _, m := range structureLaravelRe.FindAllStringSubmatch(content, -1) {
				method := m[1]
				if method == "any" {
					method = ""
				}
				add(method, m[2])
			}
		case ".conf":
			for _, m := range structureNginxRe.FindAllStringSubmatch(content, -1) {
				if strings.HasPrefix(m[1], "@") {
					continue
				}
				add("", m[1])
			}
		}
		if len(routes) > before {
			routeFiles++
		}
	}
	add("", "/")
	return routes, routeFiles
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
	normalized := normalizeStructurePath(claim)
	for _, route := range routes {
		if method != "" && route.method != "" && route.method != method {
			continue
		}
		if structureSegmentsMatch(normalized, route.path) {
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
	routes, routeFiles := c.collectRoutes()
	// A bundle with no route-defining files (docs-only submission)
	// cannot prove absence. A project defining only the root route
	// still counts: routeFiles tracks definition files, not the
	// deduplicated route count.
	if routeFiles == 0 {
		c.warnings = append(c.warnings,
			"Structure check docs-vs-code skipped: the submitted bundle contains documentation but no route definitions to check endpoint claims against.")
		return
	}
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
				claimPath := strings.TrimRight(cl.path, ".,;:)")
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
				c.checkLinkTarget(doc, idx+1, raw, target, slugsFor)
			}
		}
	}
	c.checkDashboardAnchors()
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

func (c *structureChecker) collectSchemas() []structureSchemaNode {
	var nodes []structureSchemaNode
	all := append(append([]ReviewContentItem{}, c.primary...), c.supporting...)
	for _, item := range all {
		lower := strings.ToLower(item.Path)
		if !strings.HasSuffix(lower, ".schema.json") {
			continue
		}
		var root any
		if err := json.Unmarshal([]byte(strings.TrimPrefix(item.Content, "\ufeff")), &root); err != nil {
			continue
		}
		var walk func(node any, label string)
		walk = func(node any, label string) {
			if list, ok := node.([]any); ok {
				for _, entry := range list {
					walk(entry, label)
				}
				return
			}
			obj, ok := node.(map[string]any)
			if !ok {
				return
			}
			if propsRaw, ok := obj["properties"].(map[string]any); ok && len(propsRaw) > 0 {
				nodeInfo := structureSchemaNode{
					file:     item.Path,
					label:    label,
					props:    make(map[string]bool),
					types:    make(map[string]string),
					required: make(map[string]bool),
					optional: make(map[string]bool),
				}
				if additional, ok := obj["additionalProperties"].(bool); ok && !additional {
					nodeInfo.closed = true
				}
				for name, propRaw := range propsRaw {
					nodeInfo.props[name] = true
					if prop, ok := propRaw.(map[string]any); ok {
						if typeName, ok := prop["type"].(string); ok {
							nodeInfo.types[name] = typeName
						}
					}
				}
				if requiredRaw, ok := obj["required"].([]any); ok {
					for _, entry := range requiredRaw {
						if name, ok := entry.(string); ok {
							nodeInfo.required[name] = true
						}
					}
				}
				for name := range nodeInfo.props {
					if !nodeInfo.required[name] {
						nodeInfo.optional[name] = true
					}
				}
				nodes = append(nodes, nodeInfo)
			}
			keys := make([]string, 0, len(obj))
			for key := range obj {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				childLabel := key
				if label != "" {
					childLabel = label + "." + key
				}
				walk(obj[key], childLabel)
			}
		}
		walk(root, "")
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
