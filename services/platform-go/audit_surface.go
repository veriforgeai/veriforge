package main

import (
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// Audit exposure levels ordered from highest to lowest risk:
// unauthenticated > authenticated > admin (> unknown).
const (
	AuditExposureUnauthenticated = "unauthenticated"
	AuditExposureAuthenticated   = "authenticated"
	AuditExposureAdmin           = "admin"
	AuditExposureUnknown         = "unknown"
)

// AuditSurfaceEntry describes one deterministically discovered entry point,
// route, handler, shortcode, or auth flow in an audited codebase.
type AuditSurfaceEntry struct {
	Kind             string   `json:"kind"`
	Ecosystem        string   `json:"ecosystem"`
	File             string   `json:"file"`
	Line             int      `json:"line"`
	Symbol           string   `json:"symbol"`
	Handler          string   `json:"handler,omitempty"`
	Exposure         string   `json:"exposure"`
	CapabilityChecks []string `json:"capability_checks,omitempty"`
	NonceChecks      []string `json:"nonce_checks,omitempty"`
	AuthGuards       []string `json:"auth_guards,omitempty"`
	MissingGuards    []string `json:"missing_guards,omitempty"`
	EvidenceSnippet  string   `json:"evidence_snippet"`
}

// AuditAccessControlHit records a single capability check, nonce check, or
// auth guard found in the codebase.
type AuditAccessControlHit struct {
	Kind       string `json:"kind"`
	File       string `json:"file"`
	Line       int    `json:"line"`
	Expression string `json:"expression"`
}

// AuditAccessControl summarizes the access-control checks discovered across
// the audited bundle.
type AuditAccessControl struct {
	CapabilityChecks []AuditAccessControlHit `json:"capability_checks"`
	NonceChecks      []AuditAccessControlHit `json:"nonce_checks"`
	AuthGuards       []AuditAccessControlHit `json:"auth_guards"`
}

// AuditSurfaceSummary aggregates counts over the deterministic surface map.
type AuditSurfaceSummary struct {
	TotalEntryPoints     int `json:"total_entry_points"`
	UnauthenticatedCount int `json:"unauthenticated_count"`
	AuthenticatedCount   int `json:"authenticated_count"`
	AdminCount           int `json:"admin_count"`
	UnknownExposureCount int `json:"unknown_exposure_count"`
	UnguardedEntryPoints int `json:"unguarded_entry_points"`
	CapabilityCheckCount int `json:"capability_check_count"`
	NonceCheckCount      int `json:"nonce_check_count"`
	AuthGuardCount       int `json:"auth_guard_count"`
}

// AuditSurfaceMap is the deterministic first-stage map of a codebase's attack
// surface before and alongside AI review.
type AuditSurfaceMap struct {
	EcosystemsDetected []string            `json:"ecosystems_detected"`
	FilesScanned       int                 `json:"files_scanned"`
	EntryPoints        []AuditSurfaceEntry `json:"entry_points"`
	AccessControl      AuditAccessControl  `json:"access_control"`
	Summary            AuditSurfaceSummary `json:"summary"`
}

// deterministicAuditFinding is a high-confidence finding emitted by the
// deterministic audit pass with an exact verified line snippet.
type deterministicAuditFinding struct {
	Severity     string
	File         string
	Line         int
	Category     string
	Exposure     string
	Title        string
	Evidence     string
	SurfaceEntry string
}

const (
	maxSurfaceEntryPoints       = 250
	maxAccessControlHitsPerKind = 250
	maxIndexedPHPFunctions      = 2000
	maxSurfaceSnippetChars      = 240
	maxAuditDiffContextChars    = 16384
	maxResolvedPHPStringBytes   = 512
	maxOuterParenWrappers       = 8
)

var (
	// WordPress / PHP entry points and access control patterns.
	wpHookCallStartRe          = regexp.MustCompile(`(?i)\b(?:add_action|add_filter)\s*\(`)
	phpDefineCallStartRe       = regexp.MustCompile(`(?i)\bdefine\s*\(`)
	phpConstDeclRe             = regexp.MustCompile(`(?i)^\s*(?:(?:public|protected|private)\s+)?const\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$`)
	phpClassDeclRe             = regexp.MustCompile(`(?i)\b(?:class|trait|interface|enum)\s+([A-Za-z_][A-Za-z0-9_]*)\b`)
	phpVarAssignRe             = regexp.MustCompile(`^\s*(\$[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$`)
	phpHeredocStartRe          = regexp.MustCompile(`<<<[ \t]*(?:'([A-Za-z_\x80-\xff][A-Za-z0-9_\x80-\xff]*)'|"([A-Za-z_\x80-\xff][A-Za-z0-9_\x80-\xff]*)"|([A-Za-z_\x80-\xff][A-Za-z0-9_\x80-\xff]*))[ \t]*\r?$`)
	wpRegisterRestRouteStartRe = regexp.MustCompile(`(?i)\bregister_rest_route\s*\(`)
	wpRegisterRestRouteRe      = regexp.MustCompile(`(?i)\bregister_rest_route\s*\(\s*([^,\)]+)\s*,\s*([^,\)]+)`)
	wpAddShortcodeStartRe      = regexp.MustCompile(`(?i)\badd_shortcode\s*\(`)
	wpAddShortcodeRe           = regexp.MustCompile(`(?i)\badd_shortcode\s*\(\s*['"]([A-Za-z0-9_.:-]+)['"]\s*,\s*(.+)$`)
	wpCapabilityCheckRe        = regexp.MustCompile(`\b(current_user_can|user_can|is_super_admin)\s*\(([^)]{0,120})\)`)
	wpNonceCheckRe             = regexp.MustCompile(`\b(wp_verify_nonce|check_ajax_referer|check_admin_referer)\s*\(([^)]{0,160})\)`)
	wpAuthFlowRe               = regexp.MustCompile(`\b(wp_authenticate|wp_set_auth_cookie|wp_signon|is_user_logged_in)\s*\(`)
	wpIsAdminCheckRe           = regexp.MustCompile(`\bis_admin\s*\(\s*\)`)
	wpPermissionCallbackRe     = regexp.MustCompile(`['"]permission_callback['"]\s*=>\s*([^\n]+)`)
	wpRestCallbackRe           = regexp.MustCompile(`['"]callback['"]\s*=>\s*([^\n]+)`)
	wpRestMutatingMethodRe     = regexp.MustCompile(`(?i)(?:WP_REST_Server::(?:CREATABLE|EDITABLE|DELETABLE|ALLMETHODS)|['"](?:POST|PUT|PATCH|DELETE)['"])`)
	phpFunctionDefRe           = regexp.MustCompile(`(?i)\bfunction\s+&?\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
	phpCallbackStringRe        = regexp.MustCompile(`['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*(?:\]|$|\))`)
	phpSuperglobalRe           = regexp.MustCompile(`\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b`)
	phpWPStateChangeRe         = regexp.MustCompile(`\b(update_option|delete_option|add_option|wp_delete_post|wp_insert_post|wp_update_post|wp_delete_user|wp_insert_user|wp_update_user|update_user_meta|delete_user_meta|file_put_contents|unlink)\s*\(|\$wpdb->(?:query|delete|update|insert|replace)\s*\(`)

	// Conservative PHP dangerous sinks (high-signal only).
	phpWpdbSQLSinkRe     = regexp.MustCompile(`\$wpdb->(?:query|get_results|get_var|get_row|get_col)\s*\(`)
	phpWpdbPrepareRe     = regexp.MustCompile(`\$wpdb->prepare\s*\(`)
	phpVarInterpRe       = regexp.MustCompile(`(?:\$[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]+\])?|\$_(?:GET|POST|REQUEST|COOKIE))`)
	phpExecSinkRe        = regexp.MustCompile(`\b(?:exec|shell_exec|system|passthru|popen|proc_open)\s*\(`)
	phpShellEscapeRe     = regexp.MustCompile(`\b(?:escapeshellarg|escapeshellcmd)\s*\(`)
	phpUnserializeSinkRe = regexp.MustCompile(`\bunserialize\s*\(`)
	phpAllowedClassesRe  = regexp.MustCompile(`['"]allowed_classes['"]\s*=>\s*false`)
	phpEvalSinkRe        = regexp.MustCompile(`\beval\s*\(`)
	phpFileIncludeSinkRe = regexp.MustCompile(`\b(?:include|include_once|require|require_once)\s*\(?[^;]*\$_(?:GET|POST|REQUEST|COOKIE)`)
	phpFileWriteSinkRe   = regexp.MustCompile(`\b(?:file_get_contents|readfile|file_put_contents|unlink)\s*\([^;]*\$_(?:GET|POST|REQUEST|COOKIE)`)
	phpPathSafeRe        = regexp.MustCompile(`\b(?:basename|realpath|sanitize_file_name)\s*\(`)
	phpEchoSuperglobalRe = regexp.MustCompile(`\b(?:echo|print)\b[^;]*\$_(?:GET|POST|REQUEST)\b`)
	phpEscapeOutputRe    = regexp.MustCompile(`\b(?:esc_html|esc_attr|esc_url|esc_textarea|esc_js|wp_kses|wp_kses_post|htmlspecialchars|htmlentities|intval|absint|floatval|sanitize_text_field|wp_json_encode|json_encode)\s*\(`)

	// Go HTTP routes and auth guards.
	goRouteRe     = regexp.MustCompile(`\.(?:HandleFunc|Handle|GET|POST|PUT|DELETE|PATCH|Get|Post|Put|Delete|Patch)\s*\(\s*"([^"]+)"`)
	goAuthGuardRe = regexp.MustCompile(`\b(Authenticate|Authorize|RequireAuth|requireAuth|requireAuthorization|requireSession|authenticatePersonalAPIKey|VerifyToken|CheckPermission)\s*\(`)

	// TypeScript / JavaScript HTTP routes and auth guards.
	jsRouteRe       = regexp.MustCompile(`\b(?:app|router|server|fastify|api|hono)\.(get|post|put|delete|patch|all)\s*\(\s*['"\x60]([^'"\x60]+)['"\x60]`)
	jsNextHandlerRe = regexp.MustCompile(`\bexport\s+(?:async\s+)?function\s+(GET|POST|PUT|DELETE|PATCH)\s*\(`)
	jsAuthGuardRe   = regexp.MustCompile(`\b(requireAuth|authenticate|verifyToken|verifyJWT|getSession|getServerSession|isAdmin|hasRole|checkPermission|authMiddleware)\b`)

	// Python HTTP routes and auth guards.
	pyRouteDecoratorRe = regexp.MustCompile(`^\s*@(?:[A-Za-z_][A-Za-z0-9_]*)\.(route|get|post|put|delete|patch)\s*\(\s*['"]([^'"]+)['"]`)
	pyDjangoPathRe     = regexp.MustCompile(`\b(?:re_path|path)\s*\(\s*r?['"]([^'"]+)['"]\s*,\s*([A-Za-z0-9_.]+)`)
	pyAuthGuardRe      = regexp.MustCompile(`@(?:login_required|permission_required|user_passes_test|admin_required|auth_required)|Depends\s*\([^)]*(?:user|auth|admin|perm)[^)]*\)|\b(?:is_authenticated|is_staff|is_superuser|require_auth|verify_token)\b`)

	// Rust HTTP routes and auth guards.
	rustAttrRouteRe = regexp.MustCompile(`^\s*#\[(?:actix_web::)?(get|post|put|delete|patch)\s*\(\s*"([^"]+)"`)
	rustAxumRouteRe = regexp.MustCompile(`\.(?:route|service)\s*\(\s*"([^"]+)"`)
	rustAuthGuardRe = regexp.MustCompile(`\b(AuthUser|AdminUser|AuthenticatedUser|Claims|require_auth|verify_token|Bearer|check_permission)\b`)

	// Admin capability names in WordPress.
	wpAdminCapsRe   = regexp.MustCompile(`(?i)\b(manage_options|activate_plugins|edit_plugins|install_plugins|delete_plugins|manage_network|update_core|delete_users|create_users|edit_themes|install_themes|administrator|is_super_admin)\b`)
	phpReturnTrueRe = regexp.MustCompile(`(?i)\breturn\s+true\b`)
)

type phpFunctionInfo struct {
	name           string
	file           string
	startLine      int
	endLine        int
	capChecks      []string
	nonceChecks    []string
	hasAuthFlow    bool
	hasIsAdmin     bool
	hasAdminCap    bool
	hasStateChange bool
	hasReturnTrue  bool
}

func auditEcosystemForFile(path, content string) string {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".php", ".phtml", ".inc":
		if looksLikeWordPressPHP(content) {
			return "wordpress"
		}
		return "php"
	case ".go":
		return "go"
	case ".ts", ".tsx", ".mts", ".cts":
		return "typescript"
	case ".js", ".jsx", ".mjs", ".cjs":
		return "javascript"
	case ".py":
		return "python"
	case ".rs":
		return "rust"
	default:
		return ""
	}
}

func looksLikeWordPressPHP(content string) bool {
	for _, marker := range []string{
		"wp_ajax_", "register_rest_route", "add_action(", "add_filter(", "add_shortcode(",
		"current_user_can(", "wp_verify_nonce(", "check_ajax_referer(", "admin_post_",
		"Plugin Name:", "$wpdb", "ABSPATH",
	} {
		if strings.Contains(content, marker) {
			return true
		}
	}
	return false
}

func truncateUTF8Runes(s string, maxRunes int, ellipsis string) string {
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	ellRunes := utf8.RuneCountInString(ellipsis)
	keep := maxRunes - ellRunes
	if keep < 0 {
		keep = 0
	}
	count := 0
	for idx := range s {
		if count == keep {
			return s[:idx] + ellipsis
		}
		count++
	}
	return s
}

func sanitizeSurfaceSnippet(line string) string {
	trimmed := strings.TrimSpace(line)
	redacted := redactSecretsInText(trimmed)
	return truncateUTF8Runes(redacted, maxSurfaceSnippetChars, "...")
}

func extractPHPHandlerName(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	// Strip trailing priority/accepted_args and closing call syntax on the line.
	if idx := strings.Index(s, ");"); idx != -1 {
		s = s[:idx]
	}
	// Match array($this, 'handler') or [$this, 'handler'] or [MyClass::class, 'handler'] or 'handler'
	matches := phpCallbackStringRe.FindAllStringSubmatch(s, -1)
	if len(matches) > 0 {
		return matches[len(matches)-1][1]
	}
	s = strings.Trim(s, "'\"()[] ,;")
	if strings.Contains(s, "::") {
		parts := strings.Split(s, "::")
		return strings.TrimSpace(parts[len(parts)-1])
	}
	return ""
}

func isPHPIdentStartByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_' || b >= 0x80
}

func isPHPIdentByte(b byte) bool {
	return isPHPIdentStartByte(b) || (b >= '0' && b <= '9')
}

// matchPHPOpenTag checks if s[i:] starts a PHP open tag (<?php, <?=, or short
// <? not followed by xml). Returns tag byte length if matched.
func matchPHPOpenTag(s string, i int) int {
	if i+1 >= len(s) || s[i] != '<' || s[i+1] != '?' {
		return 0
	}
	if i+2 < len(s) && s[i+2] == '=' {
		return 3
	}
	if i+5 <= len(s) && strings.EqualFold(s[i:i+5], "<?php") {
		if i+5 == len(s) || s[i+5] == ' ' || s[i+5] == '\t' || s[i+5] == '\r' || s[i+5] == '\n' {
			return 5
		}
	}
	// Reject XML processing instructions (<?xml ... ?>).
	if i+5 <= len(s) && strings.EqualFold(s[i:i+5], "<?xml") {
		return 0
	}
	return 2
}

// matchPHPHeredocEnd checks whether line closes an active heredoc/nowdoc with
// label (supporting PHP 7.3+ leading indentation and PHP identifier boundaries).
func matchPHPHeredocEnd(line, label string) (rest string, closed bool) {
	trimmedLeft := strings.TrimLeft(line, " \t")
	if !strings.HasPrefix(trimmedLeft, label) {
		return "", false
	}
	after := trimmedLeft[len(label):]
	if after == "" {
		return "", true
	}
	if isPHPIdentByte(after[0]) {
		return "", false
	}
	return after, true
}

// lexPHPLines produces two line-aligned, byte-aligned views of PHP source:
//   - bareLines: executable PHP only (HTML outside <?php...?>, comments,
//     heredoc/nowdoc bodies, and quoted string interiors replaced with spaces).
//   - activeLines: comments, HTML outside PHP tags, and heredoc/nowdoc bodies
//     replaced with spaces, while quoted string literals remain intact for
//     argument/interpolation inspection.
//
// Because bareLines[i] and activeLines[i] share exact byte indices, a call or
// declaration matched in bareLines[i] at offset idx is guaranteed to start in
// executable PHP (never inside a quoted string, comment, HTML, or heredoc) and
// its arguments can be read directly from activeLines[i][idx:].
func lexPHPLines(lines []string) (bareLines []string, activeLines []string) {
	bareLines = make([]string, len(lines))
	activeLines = make([]string, len(lines))

	hasOpenTag := false
	for _, l := range lines {
		if strings.Contains(l, "<?") {
			hasOpenTag = true
			break
		}
	}
	inPHP := !hasOpenTag
	inBlock := false
	var quote byte
	heredocLabel := ""

	for lineIdx, rawLine := range lines {
		var bare strings.Builder
		var active strings.Builder
		bare.Grow(len(rawLine))
		active.Grow(len(rawLine))

		line := rawLine
		startPos := 0
		if heredocLabel != "" {
			if rest, closed := matchPHPHeredocEnd(line, heredocLabel); closed {
				prefixLen := len(line) - len(rest)
				for k := 0; k < prefixLen; k++ {
					bare.WriteByte(' ')
					active.WriteByte(' ')
				}
				heredocLabel = ""
				startPos = prefixLen
			} else {
				bareLines[lineIdx] = ""
				activeLines[lineIdx] = ""
				continue
			}
		}

		escaped := false
		for i := startPos; i < len(line); i++ {
			if !inPHP {
				if tagLen := matchPHPOpenTag(line, i); tagLen > 0 {
					for k := 0; k < tagLen; k++ {
						bare.WriteByte(' ')
						active.WriteByte(' ')
					}
					inPHP = true
					i += tagLen - 1
					continue
				}
				bare.WriteByte(' ')
				active.WriteByte(' ')
				continue
			}

			ch := line[i]
			if inBlock {
				if ch == '*' && i+1 < len(line) && line[i+1] == '/' {
					inBlock = false
					bare.WriteString("  ")
					active.WriteString("  ")
					i++
					continue
				}
				bare.WriteByte(' ')
				active.WriteByte(' ')
				continue
			}

			if quote != 0 {
				bare.WriteByte(' ')
				active.WriteByte(ch)
				if escaped {
					escaped = false
					continue
				}
				if ch == '\\' {
					escaped = true
					continue
				}
				if ch == quote {
					quote = 0
				}
				continue
			}

			// PHP close tag ?> outside strings/comments/heredocs.
			if ch == '?' && i+1 < len(line) && line[i+1] == '>' {
				inPHP = false
				bare.WriteString("  ")
				active.WriteString("  ")
				i++
				continue
			}

			// Single-line comments (terminated by ?> or end of line). Do not treat PHP 8 #[...] attributes as comments.
			if (ch == '/' && i+1 < len(line) && line[i+1] == '/') || (ch == '#' && !(i+1 < len(line) && line[i+1] == '[')) {
				closeRel := strings.Index(line[i:], "?>")
				if closeRel != -1 {
					for k := 0; k < closeRel+2; k++ {
						bare.WriteByte(' ')
						active.WriteByte(' ')
					}
					inPHP = false
					i += closeRel + 1
					continue
				}
				for k := i; k < len(line); k++ {
					bare.WriteByte(' ')
					active.WriteByte(' ')
				}
				break
			}

			// Block comment opener.
			if ch == '/' && i+1 < len(line) && line[i+1] == '*' {
				inBlock = true
				bare.WriteString("  ")
				active.WriteString("  ")
				i++
				continue
			}

			// Heredoc / nowdoc opener.
			if ch == '<' && i+2 < len(line) && line[i+1] == '<' && line[i+2] == '<' {
				if m := phpHeredocStartRe.FindStringSubmatch(line[i:]); m != nil {
					lbl := m[1]
					if lbl == "" {
						lbl = m[2]
					}
					if lbl == "" {
						lbl = m[3]
					}
					heredocLabel = lbl
					for k := i; k < len(line); k++ {
						bare.WriteByte(' ')
						active.WriteByte(' ')
					}
					break
				}
			}

			// Quoted string opener.
			if ch == '\'' || ch == '"' {
				quote = ch
				bare.WriteByte(' ')
				active.WriteByte(ch)
				continue
			}

			bare.WriteByte(ch)
			active.WriteByte(ch)
		}

		bareLines[lineIdx] = bare.String()
		activeLines[lineIdx] = active.String()
	}

	return bareLines, activeLines
}

var wpKnownHookPrefixes = []string{
	"wp_ajax_nopriv_",
	"wp_ajax_",
	"admin_post_nopriv_",
	"admin_post_",
}

// isDirectPHPFunctionCall verifies the token at matchStart is not preceded by
// '$', '->', or '::' (so variable calls, method calls, and static calls are
// rejected as direct WordPress global hook/define calls).
func isDirectPHPFunctionCall(bare string, matchStart int) bool {
	j := matchStart - 1
	for j >= 0 && (bare[j] == ' ' || bare[j] == '\t') {
		j--
	}
	if j < 0 {
		return true
	}
	if bare[j] == '$' {
		return false
	}
	if j >= 1 && ((bare[j-1] == '-' && bare[j] == '>') || (bare[j-1] == ':' && bare[j] == ':')) {
		return false
	}
	return true
}

// splitPHPTopLevel splits expr on sepByte only at paren/bracket depth 0 and
// outside single/double-quoted strings.
func splitPHPTopLevel(expr string, sepByte byte) []string {
	var parts []string
	depthParen := 0
	depthBracket := 0
	var quote byte
	escaped := false
	start := 0
	for i := 0; i < len(expr); i++ {
		ch := expr[i]
		if quote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == quote {
				quote = 0
			}
			continue
		}
		switch ch {
		case '\'', '"':
			quote = ch
		case '(':
			depthParen++
		case ')':
			if depthParen > 0 {
				depthParen--
			}
		case '[':
			depthBracket++
		case ']':
			if depthBracket > 0 {
				depthBracket--
			}
		default:
			if ch == sepByte && depthParen == 0 && depthBracket == 0 {
				parts = append(parts, strings.TrimSpace(expr[start:i]))
				start = i + 1
			}
		}
	}
	parts = append(parts, strings.TrimSpace(expr[start:]))
	return parts
}

// extractBalancedCallInner extracts everything inside a PHP call starting
// immediately after the opening '(' up to its matching ')', spanning up to
// maxLines lines from activeLines[startLine] so multiline registrations work.
func extractBalancedCallInner(activeLines []string, startLine, afterOpenOffset, maxLines int) (string, bool) {
	endLine := startLine + maxLines
	if endLine > len(activeLines) {
		endLine = len(activeLines)
	}
	var b strings.Builder
	if afterOpenOffset <= len(activeLines[startLine]) {
		b.WriteString(activeLines[startLine][afterOpenOffset:])
	}
	for k := startLine + 1; k < endLine; k++ {
		b.WriteByte('\n')
		b.WriteString(activeLines[k])
	}
	raw := b.String()
	depth := 1
	var quote byte
	escaped := false
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if quote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == quote {
				quote = 0
			}
			continue
		}
		switch ch {
		case '\'', '"':
			quote = ch
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return raw[:i], true
			}
		}
	}
	return "", false
}

// extractFirstPHPCallArg splits the arguments of a call starting right after
// '(' into (firstArg, remainingAfterFirstComma, ok).
func extractFirstPHPCallArg(afterOpenParen string) (firstArg string, rest string, ok bool) {
	depthParen := 0
	depthBracket := 0
	var quote byte
	escaped := false
	for i := 0; i < len(afterOpenParen); i++ {
		ch := afterOpenParen[i]
		if quote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == quote {
				quote = 0
			}
			continue
		}
		switch ch {
		case '\'', '"':
			quote = ch
		case '(':
			depthParen++
		case ')':
			if depthParen == 0 && depthBracket == 0 {
				return "", "", false
			}
			if depthParen > 0 {
				depthParen--
			}
		case '[':
			depthBracket++
		case ']':
			if depthBracket > 0 {
				depthBracket--
			}
		case ',':
			if depthParen == 0 && depthBracket == 0 {
				return strings.TrimSpace(afterOpenParen[:i]), strings.TrimSpace(afterOpenParen[i+1:]), true
			}
		}
	}
	return "", "", false
}

type resolvedPHPString struct {
	text      string
	isDynamic bool
	known     bool
}

func appendWithBudget(b *strings.Builder, s string, budget *int) bool {
	if len(s) > *budget {
		*budget = 0
		return false
	}
	*budget -= len(s)
	b.WriteString(s)
	return true
}

func appendByteWithBudget(b *strings.Builder, ch byte, budget *int) bool {
	if *budget < 1 {
		return false
	}
	*budget--
	b.WriteByte(ch)
	return true
}

func hexVal(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
}

func resolvePHPDoubleQuoted(inner string, vars, consts map[string]string, currentClass string, budget *int) resolvedPHPString {
	var b strings.Builder
	dynamic := false
	for i := 0; i < len(inner); i++ {
		ch := inner[i]
		if ch == '\\' && i+1 < len(inner) {
			next := inner[i+1]
			switch next {
			case 'n':
				if !appendByteWithBudget(&b, '\n', budget) {
					return resolvedPHPString{isDynamic: true, known: false}
				}
				i++
			case 'r':
				if !appendByteWithBudget(&b, '\r', budget) {
					return resolvedPHPString{isDynamic: true, known: false}
				}
				i++
			case 't':
				if !appendByteWithBudget(&b, '\t', budget) {
					return resolvedPHPString{isDynamic: true, known: false}
				}
				i++
			case 'v':
				if !appendByteWithBudget(&b, '\v', budget) {
					return resolvedPHPString{isDynamic: true, known: false}
				}
				i++
			case 'e':
				if !appendByteWithBudget(&b, 0x1b, budget) {
					return resolvedPHPString{isDynamic: true, known: false}
				}
				i++
			case 'f':
				if !appendByteWithBudget(&b, '\f', budget) {
					return resolvedPHPString{isDynamic: true, known: false}
				}
				i++
			case '\\', '$', '"':
				if !appendByteWithBudget(&b, next, budget) {
					return resolvedPHPString{isDynamic: true, known: false}
				}
				i++
			case 'x':
				if i+2 < len(inner) {
					if hi, ok := hexVal(inner[i+2]); ok {
						val := hi
						consumed := 2
						if i+3 < len(inner) {
							if lo, ok2 := hexVal(inner[i+3]); ok2 {
								val = (hi << 4) | lo
								consumed = 3
							}
						}
						if !appendByteWithBudget(&b, val, budget) {
							return resolvedPHPString{isDynamic: true, known: false}
						}
						i += consumed
						continue
					}
				}
				if !appendWithBudget(&b, `\x`, budget) {
					return resolvedPHPString{isDynamic: true, known: false}
				}
				i++
			default:
				if next >= '0' && next <= '7' {
					val := int(next - '0')
					consumed := 1
					for k := 2; k <= 3 && i+k < len(inner); k++ {
						d := inner[i+k]
						if d < '0' || d > '7' {
							break
						}
						nextVal := val*8 + int(d-'0')
						if nextVal > 255 {
							break
						}
						val = nextVal
						consumed = k
					}
					if !appendByteWithBudget(&b, byte(val), budget) {
						return resolvedPHPString{isDynamic: true, known: false}
					}
					i += consumed
					continue
				}
				// Unrecognized escape: PHP preserves the backslash literally.
				if !appendByteWithBudget(&b, '\\', budget) || !appendByteWithBudget(&b, next, budget) {
					return resolvedPHPString{isDynamic: true, known: false}
				}
				i++
			}
			continue
		}
		// {$var} interpolation
		if ch == '{' && i+1 < len(inner) && inner[i+1] == '$' {
			end := strings.IndexByte(inner[i+1:], '}')
			if end != -1 {
				varExpr := inner[i+1 : i+1+end]
				if val, ok := vars[varExpr]; ok {
					if !appendWithBudget(&b, val, budget) {
						return resolvedPHPString{isDynamic: true, known: false}
					}
					if strings.Contains(val, "{dynamic}") {
						dynamic = true
					}
				} else {
					if !appendWithBudget(&b, "{dynamic}", budget) {
						return resolvedPHPString{isDynamic: true, known: false}
					}
					dynamic = true
				}
				i = i + 1 + end
				continue
			}
		}
		// ${var} interpolation
		if ch == '$' && i+1 < len(inner) && inner[i+1] == '{' {
			end := strings.IndexByte(inner[i+2:], '}')
			if end != -1 {
				varName := "$" + inner[i+2:i+2+end]
				if val, ok := vars[varName]; ok {
					if !appendWithBudget(&b, val, budget) {
						return resolvedPHPString{isDynamic: true, known: false}
					}
					if strings.Contains(val, "{dynamic}") {
						dynamic = true
					}
				} else {
					if !appendWithBudget(&b, "{dynamic}", budget) {
						return resolvedPHPString{isDynamic: true, known: false}
					}
					dynamic = true
				}
				i = i + 2 + end
				continue
			}
		}
		// $var interpolation
		if ch == '$' && i+1 < len(inner) && isPHPIdentStartByte(inner[i+1]) {
			j := i + 1
			for j < len(inner) && isPHPIdentByte(inner[j]) {
				j++
			}
			varName := inner[i:j]
			if (j+1 < len(inner) && inner[j] == '-' && inner[j+1] == '>') || (j < len(inner) && inner[j] == '[') {
				if !appendWithBudget(&b, "{dynamic}", budget) {
					return resolvedPHPString{isDynamic: true, known: false}
				}
				dynamic = true
				for j < len(inner) && (isPHPIdentByte(inner[j]) || inner[j] == '-' || inner[j] == '>' || inner[j] == '[' || inner[j] == ']' || inner[j] == '\'' || inner[j] == '"') {
					j++
				}
				i = j - 1
				continue
			}
			if val, ok := vars[varName]; ok {
				if !appendWithBudget(&b, val, budget) {
					return resolvedPHPString{isDynamic: true, known: false}
				}
				if strings.Contains(val, "{dynamic}") {
					dynamic = true
				}
			} else {
				if !appendWithBudget(&b, "{dynamic}", budget) {
					return resolvedPHPString{isDynamic: true, known: false}
				}
				dynamic = true
			}
			i = j - 1
			continue
		}
		if !appendByteWithBudget(&b, ch, budget) {
			return resolvedPHPString{isDynamic: true, known: false}
		}
	}
	return resolvedPHPString{text: b.String(), isDynamic: dynamic, known: true}
}

// Match any sprintf conversion directive so unsupported formatted directives
// (precision/width/padding/non-%s conversions like %.8s) are detected and
// marked unresolved instead of silently inserting unformatted raw text.
var (
	phpSprintfDirectiveRe = regexp.MustCompile(`%%|%(?:[1-9][0-9]*\$)?[+-]?(?:0|'.)?-?[0-9]*(?:\.[0-9]+)?[bcdeEfFgGhHosuxX]`)
	phpSprintfPlainStrRe  = regexp.MustCompile(`^%(?:([1-9][0-9]*)\$)?s$`)
)

func resolvePHPStringExpr(expr string, vars, consts map[string]string, currentClass string, depth int, budget *int) resolvedPHPString {
	if depth > 6 || *budget <= 0 {
		return resolvedPHPString{isDynamic: true, known: false}
	}
	s := strings.TrimSpace(expr)
	if s == "" {
		return resolvedPHPString{known: false}
	}
	// Strip at most maxOuterParenWrappers balanced outer parentheses (avoids quadratic rescan).
	wrappers := 0
	for strings.HasPrefix(s, "(") && strings.HasSuffix(s, ")") {
		if wrappers >= maxOuterParenWrappers {
			return resolvedPHPString{isDynamic: true, known: false}
		}
		if !isBalancedOuterParens(s) {
			break
		}
		s = strings.TrimSpace(s[1 : len(s)-1])
		wrappers++
	}

	// Concatenation: a . b . c
	concatParts := splitPHPTopLevel(s, '.')
	if len(concatParts) > 1 {
		var b strings.Builder
		anyKnownPrefix := false
		dynamic := false
		for idx, part := range concatParts {
			res := resolvePHPStringExpr(part, vars, consts, currentClass, depth+1, budget)
			if !res.known {
				if idx == 0 {
					return resolvedPHPString{isDynamic: true, known: false}
				}
				if !appendWithBudget(&b, "{dynamic}", budget) {
					return resolvedPHPString{isDynamic: true, known: false}
				}
				dynamic = true
				continue
			}
			if idx == 0 {
				anyKnownPrefix = true
			}
			if !appendWithBudget(&b, res.text, budget) {
				return resolvedPHPString{isDynamic: true, known: false}
			}
			if res.isDynamic {
				dynamic = true
			}
		}
		if !anyKnownPrefix {
			return resolvedPHPString{isDynamic: true, known: false}
		}
		return resolvedPHPString{text: collapseDynamicMarkers(b.String()), isDynamic: dynamic, known: true}
	}

	// Single-quoted literal
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' && isSingleClosedPHPString(s, '\'') {
		raw := s[1 : len(s)-1]
		raw = strings.ReplaceAll(raw, `\'`, `'`)
		raw = strings.ReplaceAll(raw, `\\`, `\`)
		if len(raw) > *budget {
			*budget = 0
			return resolvedPHPString{isDynamic: true, known: false}
		}
		*budget -= len(raw)
		return resolvedPHPString{text: raw, isDynamic: false, known: true}
	}

	// Double-quoted literal / interpolated string
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' && isSingleClosedPHPString(s, '"') {
		res := resolvePHPDoubleQuoted(s[1:len(s)-1], vars, consts, currentClass, budget)
		if !res.known {
			return res
		}
		res.text = collapseDynamicMarkers(res.text)
		return res
	}

	// sprintf(format, arg1, ...)
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "sprintf") && strings.HasSuffix(s, ")") {
		openIdx := strings.IndexByte(s, '(')
		if openIdx != -1 && strings.TrimSpace(lower[:openIdx]) == "sprintf" {
			args := splitPHPTopLevel(s[openIdx+1:len(s)-1], ',')
			if len(args) >= 1 {
				fmtRes := resolvePHPStringExpr(args[0], vars, consts, currentClass, depth+1, budget)
				if !fmtRes.known {
					return resolvedPHPString{isDynamic: true, known: false}
				}
				dynamic := fmtRes.isDynamic
				unsupported := false
				argIdx := 1
				var out strings.Builder
				last := 0
				for _, loc := range phpSprintfDirectiveRe.FindAllStringIndex(fmtRes.text, -1) {
					if !appendWithBudget(&out, fmtRes.text[last:loc[0]], budget) {
						return resolvedPHPString{isDynamic: true, known: false}
					}
					last = loc[1]
					tok := fmtRes.text[loc[0]:loc[1]]
					if tok == "%%" {
						if !appendByteWithBudget(&out, '%', budget) {
							return resolvedPHPString{isDynamic: true, known: false}
						}
						continue
					}
					pm := phpSprintfPlainStrRe.FindStringSubmatch(tok)
					if pm == nil {
						// Unsupported width/precision/padding/non-%s directive: fail closed.
						unsupported = true
						break
					}
					useIdx := argIdx
					if pm[1] != "" {
						var pos int
						if _, err := fmt.Sscanf(pm[1], "%d", &pos); err == nil && pos >= 1 {
							useIdx = pos
						}
					} else {
						argIdx++
					}
					if useIdx < len(args) {
						argRes := resolvePHPStringExpr(args[useIdx], vars, consts, currentClass, depth+1, budget)
						if argRes.known {
							if !appendWithBudget(&out, argRes.text, budget) {
								return resolvedPHPString{isDynamic: true, known: false}
							}
							if argRes.isDynamic {
								dynamic = true
							}
							continue
						}
					}
					dynamic = true
					if !appendWithBudget(&out, "{dynamic}", budget) {
						return resolvedPHPString{isDynamic: true, known: false}
					}
				}
				if unsupported {
					return resolvedPHPString{isDynamic: true, known: false}
				}
				if !appendWithBudget(&out, fmtRes.text[last:], budget) {
					return resolvedPHPString{isDynamic: true, known: false}
				}
				return resolvedPHPString{text: collapseDynamicMarkers(out.String()), isDynamic: dynamic, known: true}
			}
		}
	}

	// Local/file variable defined earlier in the same scope
	if strings.HasPrefix(s, "$") && isValidPHPVarName(s) {
		if val, ok := vars[s]; ok {
			if len(val) > *budget {
				*budget = 0
				return resolvedPHPString{isDynamic: true, known: false}
			}
			*budget -= len(val)
			return resolvedPHPString{
				text:      val,
				isDynamic: strings.Contains(val, "{dynamic}"),
				known:     true,
			}
		}
		return resolvedPHPString{isDynamic: true, known: false}
	}

	// Same-file constant: bare global constant OR class-qualified Class::CONST / self::CONST.
	if idx := strings.LastIndex(s, "::"); idx != -1 {
		qualifier := strings.TrimSpace(s[:idx])
		name := strings.TrimSpace(s[idx+2:])
		if !isValidPHPConstName(name) {
			return resolvedPHPString{isDynamic: true, known: false}
		}
		lowerQual := strings.ToLower(qualifier)
		className := qualifier
		if lowerQual == "self" || lowerQual == "static" {
			if currentClass == "" {
				return resolvedPHPString{isDynamic: true, known: false}
			}
			className = currentClass
		} else {
			className = strings.TrimPrefix(className, `\`)
		}
		if val, ok := consts[strings.ToLower(className)+"::"+name]; ok {
			if len(val) > *budget {
				*budget = 0
				return resolvedPHPString{isDynamic: true, known: false}
			}
			*budget -= len(val)
			return resolvedPHPString{
				text:      val,
				isDynamic: strings.Contains(val, "{dynamic}"),
				known:     true,
			}
		}
		return resolvedPHPString{isDynamic: true, known: false}
	}
	if isValidPHPConstName(s) {
		if val, ok := consts[s]; ok {
			if len(val) > *budget {
				*budget = 0
				return resolvedPHPString{isDynamic: true, known: false}
			}
			*budget -= len(val)
			return resolvedPHPString{
				text:      val,
				isDynamic: strings.Contains(val, "{dynamic}"),
				known:     true,
			}
		}
	}

	return resolvedPHPString{isDynamic: true, known: false}
}

func isBalancedOuterParens(s string) bool {
	if len(s) < 2 || s[0] != '(' || s[len(s)-1] != ')' {
		return false
	}
	depth := 0
	var quote byte
	escaped := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
		} else if ch == '(' {
			depth++
		} else if ch == ')' {
			depth--
			if depth == 0 && i < len(s)-1 {
				return false
			}
		}
	}
	return depth == 0
}

func isSingleClosedPHPString(s string, q byte) bool {
	escaped := false
	for i := 1; i < len(s)-1; i++ {
		ch := s[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' {
			escaped = true
			continue
		}
		if ch == q {
			return false
		}
	}
	return !escaped
}

func isValidPHPVarName(s string) bool {
	if len(s) < 2 || s[0] != '$' {
		return false
	}
	if !isPHPIdentStartByte(s[1]) {
		return false
	}
	for i := 2; i < len(s); i++ {
		if !isPHPIdentByte(s[i]) {
			return false
		}
	}
	return true
}

func isValidPHPConstName(s string) bool {
	if len(s) == 0 || !isPHPIdentStartByte(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !isPHPIdentByte(s[i]) {
			return false
		}
	}
	return true
}

func collapseDynamicMarkers(s string) string {
	for strings.Contains(s, "{dynamic}{dynamic}") {
		s = strings.ReplaceAll(s, "{dynamic}{dynamic}", "{dynamic}")
	}
	return s
}

func matchKnownWPHookPrefix(resolved string) (prefix, suffix string, ok bool) {
	for _, p := range wpKnownHookPrefixes {
		if strings.HasPrefix(resolved, p) {
			rest := resolved[len(p):]
			if rest == "" {
				return "", "", false
			}
			return p, rest, true
		}
	}
	return "", "", false
}

type wpHookRegistration struct {
	prefix  string
	suffix  string
	handler string
}

// resolveWPHookRegistrations inspects all direct add_action(...)/add_filter(...)
// calls starting in executable PHP on lineIdx (including calls whose arguments
// span multiple lines) and returns every statically-prefix-known WP hook.
func resolveWPHookRegistrations(
	bareLines, activeLines []string,
	lineIdx int,
	vars, consts map[string]string,
	currentClass string,
) []wpHookRegistration {
	bare := bareLines[lineIdx]
	locs := wpHookCallStartRe.FindAllStringIndex(bare, -1)
	if len(locs) == 0 {
		return nil
	}
	var out []wpHookRegistration
	for _, loc := range locs {
		if !isDirectPHPFunctionCall(bare, loc[0]) {
			continue
		}
		inner, ok := extractBalancedCallInner(activeLines, lineIdx, loc[1], 12)
		if !ok {
			// Fallback to same-line slice if call is truncated/unclosed.
			if loc[1] <= len(activeLines[lineIdx]) {
				inner = activeLines[lineIdx][loc[1]:]
			} else {
				continue
			}
		}
		arg1, rest, hasArg := extractFirstPHPCallArg(inner)
		if !hasArg {
			continue
		}
		budget := maxResolvedPHPStringBytes
		res := resolvePHPStringExpr(arg1, vars, consts, currentClass, 0, &budget)
		if !res.known {
			continue
		}
		p, suf, matched := matchKnownWPHookPrefix(res.text)
		if !matched {
			continue
		}
		out = append(out, wpHookRegistration{
			prefix:  p,
			suffix:  suf,
			handler: extractPHPHandlerName(rest),
		})
	}
	return out
}

// trackPHPSameFileSymbols updates literal constant and scoped variable maps
// from top-level statements on one lexed PHP line. Supports multiple statements
// per line, balanced define() value arguments, empty literal bindings, and
// class-qualified constants.
func trackPHPSameFileSymbols(
	bareLines, activeLines []string,
	lineIdx int,
	vars, consts map[string]string,
	currentClass string,
	allowVarTrack bool,
) {
	bareLine := bareLines[lineIdx]
	activeLine := activeLines[lineIdx]
	// Track balanced define('CONST', expr) calls starting in executable PHP (including multiline define()).
	for _, loc := range phpDefineCallStartRe.FindAllStringIndex(bareLine, -1) {
		if !isDirectPHPFunctionCall(bareLine, loc[0]) {
			continue
		}
		inner, ok := extractBalancedCallInner(activeLines, lineIdx, loc[1], 6)
		if !ok {
			continue
		}
		nameArg, valRest, hasComma := extractFirstPHPCallArg(inner)
		if !hasComma {
			continue
		}
		// Strip optional 3rd define() argument if present.
		valArg := valRest
		if v, _, hasThird := extractFirstPHPCallArg(valRest); hasThird {
			valArg = v
		}
		nameBudget := maxResolvedPHPStringBytes
		nameRes := resolvePHPStringExpr(nameArg, vars, consts, currentClass, 0, &nameBudget)
		if !nameRes.known || nameRes.isDynamic || !isValidPHPConstName(nameRes.text) {
			continue
		}
		valBudget := maxResolvedPHPStringBytes
		valRes := resolvePHPStringExpr(valArg, vars, consts, currentClass, 0, &valBudget)
		if valRes.known {
			consts[nameRes.text] = valRes.text
		}
	}

	// Track const declarations and simple $var = expr assignments across top-level ';' statements.
	stmts := splitPHPTopLevel(activeLine, ';')
	for _, stmt := range stmts {
		trimmed := strings.TrimSpace(stmt)
		if trimmed == "" {
			continue
		}
		if m := phpConstDeclRe.FindStringSubmatch(trimmed); m != nil {
			valBudget := maxResolvedPHPStringBytes
			if res := resolvePHPStringExpr(m[2], vars, consts, currentClass, 0, &valBudget); res.known {
				key := m[1]
				if currentClass != "" {
					key = strings.ToLower(currentClass) + "::" + m[1]
				}
				consts[key] = res.text
			}
			continue
		}
		if allowVarTrack {
			if m := phpVarAssignRe.FindStringSubmatch(trimmed); m != nil {
				varName := m[1]
				valBudget := maxResolvedPHPStringBytes
				if res := resolvePHPStringExpr(m[2], vars, consts, currentClass, 0, &valBudget); res.known {
					vars[varName] = res.text
				} else {
					// Clear stale literal value when variable is reassigned dynamically.
					delete(vars, varName)
				}
			}
		}
	}
}

func indexPHPFunctions(files []ReviewContentItem) map[string][]phpFunctionInfo {
	index := make(map[string][]phpFunctionInfo)
	indexedTotal := 0
	for _, f := range files {
		if indexedTotal >= maxIndexedPHPFunctions {
			break
		}
		ext := strings.ToLower(filepath.Ext(f.Path))
		if ext != ".php" && ext != ".phtml" && ext != ".inc" {
			continue
		}
		rawLines := strings.Split(f.Content, "\n")
		bareLines, activeLines := lexPHPLines(rawLines)
		for i := 0; i < len(bareLines) && indexedTotal < maxIndexedPHPFunctions; i++ {
			m := phpFunctionDefRe.FindStringSubmatch(bareLines[i])
			if m == nil {
				continue
			}
			name := m[1]
			start := i
			end := i
			depth := 0
			sawBrace := false
			limit := i + 160
			if limit > len(bareLines) {
				limit = len(bareLines)
			}
			var info phpFunctionInfo
			info.name = name
			info.file = f.Path
			info.startLine = start + 1
			capSeen := make(map[string]bool)
			nonceSeen := make(map[string]bool)
			for j := i; j < limit; j++ {
				bareCode := bareLines[j]
				activeCode := activeLines[j]
				for _, ch := range bareCode {
					if ch == '{' {
						depth++
						sawBrace = true
					} else if ch == '}' {
						depth--
					}
				}
				if strings.TrimSpace(bareCode) != "" {
					if len(info.capChecks) < 5 {
						for _, loc := range wpCapabilityCheckRe.FindAllStringIndex(bareCode, -1) {
							if hit := wpCapabilityCheckRe.FindString(activeCode[loc[0]:]); hit != "" {
								cleaned := sanitizeSurfaceSnippet(hit)
								if cleaned != "" && !capSeen[cleaned] && len(info.capChecks) < 5 {
									capSeen[cleaned] = true
									info.capChecks = append(info.capChecks, cleaned)
								}
							}
						}
					}
					if len(info.nonceChecks) < 5 {
						for _, loc := range wpNonceCheckRe.FindAllStringIndex(bareCode, -1) {
							if hit := wpNonceCheckRe.FindString(activeCode[loc[0]:]); hit != "" {
								cleaned := sanitizeSurfaceSnippet(hit)
								if cleaned != "" && !nonceSeen[cleaned] && len(info.nonceChecks) < 5 {
									nonceSeen[cleaned] = true
									info.nonceChecks = append(info.nonceChecks, cleaned)
								}
							}
						}
					}
					if !info.hasAuthFlow && wpAuthFlowRe.MatchString(bareCode) {
						info.hasAuthFlow = true
					}
					if !info.hasIsAdmin && wpIsAdminCheckRe.MatchString(bareCode) {
						info.hasIsAdmin = true
					}
					if !info.hasAdminCap && wpAdminCapsRe.MatchString(activeCode) {
						info.hasAdminCap = true
					}
					if !info.hasStateChange && phpWPStateChangeRe.MatchString(bareCode) {
						info.hasStateChange = true
					}
					if !info.hasReturnTrue && phpReturnTrueRe.MatchString(bareCode) {
						info.hasReturnTrue = true
					}
				}
				end = j
				if sawBrace && depth <= 0 {
					break
				}
			}
			info.endLine = end + 1
			index[strings.ToLower(name)] = append(index[strings.ToLower(name)], info)
			indexedTotal++
		}
	}
	return index
}

func findPHPFunction(index map[string][]phpFunctionInfo, name, preferFile string) (phpFunctionInfo, bool) {
	if name == "" {
		return phpFunctionInfo{}, false
	}
	list := index[strings.ToLower(name)]
	if len(list) == 0 {
		return phpFunctionInfo{}, false
	}
	for _, fn := range list {
		if fn.file == preferFile {
			return fn, true
		}
	}
	return list[0], true
}

func extractUniqueMatches(re *regexp.Regexp, text string, limit int) []string {
	matches := re.FindAllString(text, -1)
	if len(matches) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(matches))
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		cleaned := sanitizeSurfaceSnippet(m)
		if cleaned == "" || seen[cleaned] {
			continue
		}
		seen[cleaned] = true
		out = append(out, cleaned)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

func cleanQuotedArg(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.Trim(s, "'\" ")
	return truncateUTF8Runes(s, 120, "")
}

// extractPermissionCallbackExpr extracts the permission_callback value from a
// register_rest_route block, including multi-line anonymous closures and arrow
// functions with multiple parameters.
func extractPermissionCallbackExpr(block string) (string, bool) {
	loc := wpPermissionCallbackRe.FindStringSubmatchIndex(block)
	if loc == nil {
		return "", false
	}
	valStart := loc[2]
	rest := block[valStart:]
	trimmedRest := strings.TrimLeft(rest, " \t\r\n")
	lowerTrimmed := strings.ToLower(trimmedRest)
	if strings.HasPrefix(lowerTrimmed, "function") || strings.HasPrefix(lowerTrimmed, "fn(") || strings.HasPrefix(lowerTrimmed, "fn ") {
		braceDepth := 0
		parenDepth := 0
		sawBrace := false
		for i, ch := range rest {
			switch ch {
			case '(':
				parenDepth++
			case ')':
				if parenDepth > 0 {
					parenDepth--
				}
			case '{':
				braceDepth++
				sawBrace = true
			case '}':
				braceDepth--
				if sawBrace && braceDepth <= 0 {
					return strings.TrimSpace(rest[:i+1]), true
				}
			case ',':
				if !sawBrace && parenDepth == 0 && i > 0 {
					return strings.TrimSpace(rest[:i]), true
				}
			}
		}
		return strings.TrimSpace(rest), true
	}
	return strings.TrimSpace(block[loc[2]:loc[3]]), true
}

// extractBalancedCallBlock slices lines[startIdx:end] up to the closing ')'
// that matches the first '(' of the call, so nested ');' inside closures do
// not prematurely truncate register_rest_route blocks.
func extractBalancedCallBlock(lines []string, startIdx, maxLines int) string {
	end := startIdx + maxLines
	if end > len(lines) {
		end = len(lines)
	}
	raw := strings.Join(lines[startIdx:end], "\n")
	openIdx := strings.IndexByte(raw, '(')
	if openIdx == -1 {
		return raw
	}
	depth := 0
	var quote byte
	escaped := false
	for i := openIdx; i < len(raw); i++ {
		ch := raw[i]
		if quote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == quote {
				quote = 0
			}
			continue
		}
		switch ch {
		case '\'', '"':
			quote = ch
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return raw[:i+1]
			}
		}
	}
	return raw
}

func classifyExposureFromText(defaultExposure, text string, capChecks, authGuards []string) string {
	if wpAdminCapsRe.MatchString(text) {
		return AuditExposureAdmin
	}
	for _, c := range capChecks {
		if wpAdminCapsRe.MatchString(c) {
			return AuditExposureAdmin
		}
	}
	lower := strings.ToLower(text)
	if strings.Contains(lower, "isadmin") || strings.Contains(lower, "admin_required") || strings.Contains(lower, "adminuser") || strings.Contains(lower, "is_superuser") || strings.Contains(lower, "is_staff") || strings.Contains(lower, "roleowner") || strings.Contains(lower, "roleadmin") {
		return AuditExposureAdmin
	}
	if len(capChecks) > 0 || len(authGuards) > 0 {
		if defaultExposure == AuditExposureUnauthenticated {
			return AuditExposureAuthenticated
		}
		return defaultExposure
	}
	return defaultExposure
}

// buildAuditSurfaceMap deterministically maps entry points, auth flows,
// AJAX/REST endpoints, and access-control checks across the bundle.
func buildAuditSurfaceMap(files []ReviewContentItem, requestedEcosystem string) (AuditSurfaceMap, []deterministicAuditFinding) {
	ecosystems := make(map[string]bool)
	if req := strings.ToLower(strings.TrimSpace(requestedEcosystem)); req != "" && req != "auto" && req != "generic" {
		ecosystems[req] = true
	}

	phpFuncs := indexPHPFunctions(files)

	surface := AuditSurfaceMap{
		EcosystemsDetected: []string{},
		FilesScanned:       len(files),
		EntryPoints:        []AuditSurfaceEntry{},
		AccessControl: AuditAccessControl{
			CapabilityChecks: []AuditAccessControlHit{},
			NonceChecks:      []AuditAccessControlHit{},
			AuthGuards:       []AuditAccessControlHit{},
		},
	}
	var detFindings []deterministicAuditFinding
	seenDet := make(map[string]bool)

	addDet := func(f deterministicAuditFinding) {
		if len(detFindings) >= maxAuditFindingsPerResult {
			return
		}
		key := fmt.Sprintf("%s:%d:%s", f.File, f.Line, strings.ToLower(f.Title))
		if seenDet[key] {
			return
		}
		seenDet[key] = true
		f.Title = redactSecretsInText(f.Title)
		f.Evidence = sanitizeSurfaceSnippet(f.Evidence)
		detFindings = append(detFindings, f)
	}

	addEntry := func(e AuditSurfaceEntry) {
		if len(surface.EntryPoints) >= maxSurfaceEntryPoints {
			return
		}
		e.EvidenceSnippet = sanitizeSurfaceSnippet(e.EvidenceSnippet)
		surface.EntryPoints = append(surface.EntryPoints, e)
	}

	addCap := func(file string, line int, expr string) {
		if len(surface.AccessControl.CapabilityChecks) >= maxAccessControlHitsPerKind {
			return
		}
		surface.AccessControl.CapabilityChecks = append(surface.AccessControl.CapabilityChecks, AuditAccessControlHit{
			Kind:       "capability_check",
			File:       file,
			Line:       line,
			Expression: sanitizeSurfaceSnippet(expr),
		})
	}

	addNonce := func(file string, line int, expr string) {
		if len(surface.AccessControl.NonceChecks) >= maxAccessControlHitsPerKind {
			return
		}
		surface.AccessControl.NonceChecks = append(surface.AccessControl.NonceChecks, AuditAccessControlHit{
			Kind:       "nonce_check",
			File:       file,
			Line:       line,
			Expression: sanitizeSurfaceSnippet(expr),
		})
	}

	addGuard := func(kind, file string, line int, expr string) {
		if len(surface.AccessControl.AuthGuards) >= maxAccessControlHitsPerKind {
			return
		}
		surface.AccessControl.AuthGuards = append(surface.AccessControl.AuthGuards, AuditAccessControlHit{
			Kind:       kind,
			File:       file,
			Line:       line,
			Expression: sanitizeSurfaceSnippet(expr),
		})
	}

	// Track per-file highest exposure from entry points so line-level sinks can
	// inherit exposure accurately.
	fileExposure := make(map[string]string)
	setFileExposure := func(path, exp string) {
		if exp == "" {
			return
		}
		cur, exists := fileExposure[path]
		if !exists || auditExposureWeight(exp) > auditExposureWeight(cur) {
			fileExposure[path] = exp
		}
	}

	for _, f := range files {
		eco := auditEcosystemForFile(f.Path, f.Content)
		if eco != "" {
			ecosystems[eco] = true
		}
		lines := strings.Split(f.Content, "\n")

		switch eco {
		case "wordpress", "php":
			bareLines, activeLines := lexPHPLines(lines)
			fileVars := make(map[string]string)
			consts := make(map[string]string)
			braceDepth := 0
			currentClass := ""
			classDepth := -1
			pendingClass := ""
			type funcScope struct {
				depth int
				vars  map[string]string
			}
			var funcStack []funcScope
			pendingFunc := false

			for i, line := range lines {
				lineNo := i + 1
				bareCode := bareLines[i]
				activeCode := activeLines[i]
				if strings.TrimSpace(bareCode) == "" {
					continue
				}

				// Detect class/function headers before evaluating statements on this line.
				if cm := phpClassDeclRe.FindStringSubmatch(bareCode); cm != nil {
					pendingClass = cm[1]
				}
				if phpFunctionDefRe.MatchString(bareCode) {
					pendingFunc = true
				}

				activeVars := fileVars
				if len(funcStack) > 0 {
					activeVars = funcStack[len(funcStack)-1].vars
				}
				// Track file-scope variables at depth 0, or function/closure-local
				// variables inside a scope stack without polluting outer scopes.
				trackPHPSameFileSymbols(bareLines, activeLines, i, activeVars, consts, currentClass, true)

				// Access control checks (must start in executable PHP, never inside quoted strings).
				if loc := wpCapabilityCheckRe.FindStringIndex(bareCode); loc != nil {
					if m := wpCapabilityCheckRe.FindString(activeCode[loc[0]:]); m != "" {
						addCap(f.Path, lineNo, m)
					}
				}
				if loc := wpNonceCheckRe.FindStringIndex(bareCode); loc != nil {
					if m := wpNonceCheckRe.FindString(activeCode[loc[0]:]); m != "" {
						addNonce(f.Path, lineNo, m)
					}
				}
				if wpAuthFlowRe.MatchString(bareCode) {
					addGuard("wp_auth_flow", f.Path, lineNo, strings.TrimSpace(line))
				}

				// wp_ajax_ / wp_ajax_nopriv_ / admin_post_ / admin_post_nopriv_
				// (static, multiline, and statically-prefix-known dynamic hooks).
				for _, reg := range resolveWPHookRegistrations(bareLines, activeLines, i, activeVars, consts, currentClass) {
					prefix := reg.prefix
					action := reg.suffix
					handler := reg.handler
					kind := strings.TrimSuffix(prefix, "_")
					exposure := AuditExposureAuthenticated
					if strings.HasSuffix(kind, "nopriv") {
						exposure = AuditExposureUnauthenticated
					}
					var capChecks, nonceChecks, authGuards, missingGuards []string
					var fnInfo phpFunctionInfo
					hasFn := false
					if fn, ok := findPHPFunction(phpFuncs, handler, f.Path); ok {
						fnInfo = fn
						hasFn = true
						capChecks = append([]string(nil), fn.capChecks...)
						nonceChecks = append([]string(nil), fn.nonceChecks...)
						if fn.hasAuthFlow {
							authGuards = append(authGuards, "wp_auth_flow")
						}
						if len(nonceChecks) == 0 {
							missingGuards = append(missingGuards, "missing_nonce_check")
						}
						if !strings.HasSuffix(kind, "nopriv") && len(capChecks) == 0 {
							missingGuards = append(missingGuards, "missing_capability_check")
						}
						if fn.hasIsAdmin && len(capChecks) == 0 {
							missingGuards = append(missingGuards, "is_admin_is_not_authorization")
						}
						if !strings.HasSuffix(kind, "nopriv") {
							if fn.hasAdminCap {
								exposure = AuditExposureAdmin
							} else if len(capChecks) > 0 || len(authGuards) > 0 {
								exposure = AuditExposureAuthenticated
							}
						}
					}
					setFileExposure(f.Path, exposure)
					if hasFn {
						setFileExposure(fnInfo.file, exposure)
					}
					addEntry(AuditSurfaceEntry{
						Kind:             kind,
						Ecosystem:        "wordpress",
						File:             f.Path,
						Line:             lineNo,
						Symbol:           prefix + action,
						Handler:          handler,
						Exposure:         exposure,
						CapabilityChecks: capChecks,
						NonceChecks:      nonceChecks,
						AuthGuards:       authGuards,
						MissingGuards:    missingGuards,
						EvidenceSnippet:  line,
					})
					// Emit deterministic finding if handler performs state-changing
					// operations without capability/nonce guards.
					if hasFn && fnInfo.hasStateChange && len(nonceChecks) == 0 && len(capChecks) == 0 {
						sev := "high"
						if exposure == AuditExposureUnauthenticated {
							sev = "critical"
						}
						addDet(deterministicAuditFinding{
							Severity:     sev,
							File:         f.Path,
							Line:         lineNo,
							Category:     "security",
							Exposure:     exposure,
							Title:        fmt.Sprintf("WordPress %s handler '%s' performs state-changing operations without capability or nonce check", kind, action),
							Evidence:     line,
							SurfaceEntry: prefix + action,
						})
					}
				}

				// register_rest_route (must start in executable PHP).
				for _, loc := range wpRegisterRestRouteStartRe.FindAllStringIndex(bareCode, -1) {
					if !isDirectPHPFunctionCall(bareCode, loc[0]) {
						continue
					}
					if m := wpRegisterRestRouteRe.FindStringSubmatch(activeCode[loc[0]:]); m != nil {
						ns := cleanQuotedArg(m[1])
						route := cleanQuotedArg(m[2])
						symbol := strings.TrimRight(ns, "/") + "/" + strings.TrimLeft(route, "/")
						block := extractBalancedCallBlock(activeLines, i, 45)
						handler := ""
						if cb := wpRestCallbackRe.FindStringSubmatch(block); cb != nil {
							handler = extractPHPHandlerName(cb[1])
						}
						var capChecks, nonceChecks, authGuards, missingGuards []string
						exposure := AuditExposureUnknown
						permExpr, hasPerm := extractPermissionCallbackExpr(block)
						if !hasPerm {
							exposure = AuditExposureUnauthenticated
							missingGuards = append(missingGuards, "missing_rest_permission_callback")
						} else {
							authGuards = append(authGuards, sanitizeSurfaceSnippet("permission_callback => "+permExpr))
							lowerPerm := strings.ToLower(permExpr)
							if wpCapabilityCheckRe.MatchString(permExpr) {
								capChecks = extractUniqueMatches(wpCapabilityCheckRe, permExpr, 5)
								exposure = classifyExposureFromText(AuditExposureAuthenticated, permExpr, capChecks, authGuards)
							} else if wpAuthFlowRe.MatchString(permExpr) {
								exposure = AuditExposureAuthenticated
							} else if strings.Contains(lowerPerm, "__return_true") || strings.Contains(lowerPerm, "return true") {
								exposure = AuditExposureUnauthenticated
								missingGuards = append(missingGuards, "permissive_rest_permission_callback")
							} else {
								permFnName := extractPHPHandlerName(permExpr)
								if pfn, ok := findPHPFunction(phpFuncs, permFnName, f.Path); ok {
									capChecks = append([]string(nil), pfn.capChecks...)
									nonceChecks = append([]string(nil), pfn.nonceChecks...)
									if pfn.hasAdminCap {
										exposure = AuditExposureAdmin
									} else if len(capChecks) > 0 || pfn.hasAuthFlow {
										exposure = AuditExposureAuthenticated
									} else if pfn.hasReturnTrue {
										exposure = AuditExposureUnauthenticated
										missingGuards = append(missingGuards, "permissive_rest_permission_callback")
									} else {
										exposure = AuditExposureAuthenticated
									}
								} else {
									exposure = AuditExposureAuthenticated
								}
							}
						}
						if fn, ok := findPHPFunction(phpFuncs, handler, f.Path); ok {
							capChecks = appendUniqueStrings(capChecks, fn.capChecks)
							nonceChecks = appendUniqueStrings(nonceChecks, fn.nonceChecks)
							setFileExposure(fn.file, exposure)
						}
						setFileExposure(f.Path, exposure)
						addEntry(AuditSurfaceEntry{
							Kind:             "wp_rest_route",
							Ecosystem:        "wordpress",
							File:             f.Path,
							Line:             lineNo,
							Symbol:           symbol,
							Handler:          handler,
							Exposure:         exposure,
							CapabilityChecks: capChecks,
							NonceChecks:      nonceChecks,
							AuthGuards:       authGuards,
							MissingGuards:    missingGuards,
							EvidenceSnippet:  line,
						})
						if exposure == AuditExposureUnauthenticated && wpRestMutatingMethodRe.MatchString(block) && len(capChecks) == 0 {
							addDet(deterministicAuditFinding{
								Severity:     "high",
								File:         f.Path,
								Line:         lineNo,
								Category:     "security",
								Exposure:     AuditExposureUnauthenticated,
								Title:        fmt.Sprintf("Mutating WordPress REST route '%s' allows unauthenticated access without capability check", symbol),
								Evidence:     line,
								SurfaceEntry: symbol,
							})
						}
					}
				}

				// add_shortcode (must start in executable PHP).
				for _, loc := range wpAddShortcodeStartRe.FindAllStringIndex(bareCode, -1) {
					if !isDirectPHPFunctionCall(bareCode, loc[0]) {
						continue
					}
					if m := wpAddShortcodeRe.FindStringSubmatch(activeCode[loc[0]:]); m != nil {
						tag := m[1]
						handler := extractPHPHandlerName(m[2])
						var capChecks, nonceChecks []string
						if fn, ok := findPHPFunction(phpFuncs, handler, f.Path); ok {
							capChecks = append([]string(nil), fn.capChecks...)
							nonceChecks = append([]string(nil), fn.nonceChecks...)
							setFileExposure(fn.file, AuditExposureUnauthenticated)
						}
						setFileExposure(f.Path, AuditExposureUnauthenticated)
						addEntry(AuditSurfaceEntry{
							Kind:             "wp_shortcode",
							Ecosystem:        "wordpress",
							File:             f.Path,
							Line:             lineNo,
							Symbol:           tag,
							Handler:          handler,
							Exposure:         AuditExposureUnauthenticated,
							CapabilityChecks: capChecks,
							NonceChecks:      nonceChecks,
							EvidenceSnippet:  line,
						})
					}
				}

				// Update brace depth and class/function scopes after processing line.
				for _, ch := range bareCode {
					if ch == '{' {
						braceDepth++
						if pendingClass != "" {
							currentClass = pendingClass
							classDepth = braceDepth
							pendingClass = ""
						}
						if pendingFunc {
							funcStack = append(funcStack, funcScope{
								depth: braceDepth,
								vars:  make(map[string]string),
							})
							pendingFunc = false
						}
					} else if ch == '}' {
						if len(funcStack) > 0 && braceDepth == funcStack[len(funcStack)-1].depth {
							funcStack = funcStack[:len(funcStack)-1]
						}
						if currentClass != "" && braceDepth == classDepth {
							currentClass = ""
							classDepth = -1
						}
						if braceDepth > 0 {
							braceDepth--
						}
					}
				}
			}

		case "go":
			for i, line := range lines {
				lineNo := i + 1
				trimmed := strings.TrimSpace(line)
				if strings.HasPrefix(trimmed, "//") {
					continue
				}
				if m := goAuthGuardRe.FindString(line); m != "" {
					addGuard("go_auth_guard", f.Path, lineNo, trimmed)
				}
				if m := goRouteRe.FindStringSubmatch(line); m != nil {
					route := m[1]
					win := routeWindow(lines, i, 12, goRouteRe)
					guards := extractUniqueMatches(goAuthGuardRe, win, 5)
					exp := classifyExposureFromText(AuditExposureUnauthenticated, win, nil, guards)
					if len(guards) == 0 && (strings.Contains(route, "/admin") || strings.Contains(route, "/internal")) {
						exp = AuditExposureAdmin
					}
					setFileExposure(f.Path, exp)
					addEntry(AuditSurfaceEntry{
						Kind:            "http_route",
						Ecosystem:       "go",
						File:            f.Path,
						Line:            lineNo,
						Symbol:          route,
						Exposure:        exp,
						AuthGuards:      guards,
						EvidenceSnippet: line,
					})
				}
			}

		case "typescript", "javascript":
			for i, line := range lines {
				lineNo := i + 1
				trimmed := strings.TrimSpace(line)
				if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "*") {
					continue
				}
				if m := jsAuthGuardRe.FindString(line); m != "" {
					addGuard("js_auth_guard", f.Path, lineNo, trimmed)
				}
				if m := jsRouteRe.FindStringSubmatch(line); m != nil {
					method := strings.ToUpper(m[1])
					route := m[2]
					win := routeWindow(lines, i, 12, jsRouteRe)
					guards := extractUniqueMatches(jsAuthGuardRe, win, 5)
					exp := classifyExposureFromText(AuditExposureUnauthenticated, win, nil, guards)
					setFileExposure(f.Path, exp)
					addEntry(AuditSurfaceEntry{
						Kind:            "http_route",
						Ecosystem:       eco,
						File:            f.Path,
						Line:            lineNo,
						Symbol:          method + " " + route,
						Exposure:        exp,
						AuthGuards:      guards,
						EvidenceSnippet: line,
					})
				} else if m := jsNextHandlerRe.FindStringSubmatch(line); m != nil {
					method := m[1]
					win := routeWindow(lines, i, 20, jsNextHandlerRe)
					guards := extractUniqueMatches(jsAuthGuardRe, win, 5)
					exp := classifyExposureFromText(AuditExposureUnauthenticated, win, nil, guards)
					setFileExposure(f.Path, exp)
					addEntry(AuditSurfaceEntry{
						Kind:            "http_route",
						Ecosystem:       eco,
						File:            f.Path,
						Line:            lineNo,
						Symbol:          method + " " + f.Path,
						Exposure:        exp,
						AuthGuards:      guards,
						EvidenceSnippet: line,
					})
				}
			}

		case "python":
			for i, line := range lines {
				lineNo := i + 1
				trimmed := strings.TrimSpace(line)
				if strings.HasPrefix(trimmed, "#") {
					continue
				}
				if m := pyAuthGuardRe.FindString(line); m != "" {
					addGuard("py_auth_guard", f.Path, lineNo, trimmed)
				}
				if m := pyRouteDecoratorRe.FindStringSubmatch(line); m != nil {
					method := strings.ToUpper(m[1])
					route := m[2]
					win := routeWindow(lines, i, 12, pyRouteDecoratorRe)
					guards := extractUniqueMatches(pyAuthGuardRe, win, 5)
					exp := classifyExposureFromText(AuditExposureUnauthenticated, win, nil, guards)
					setFileExposure(f.Path, exp)
					addEntry(AuditSurfaceEntry{
						Kind:            "http_route",
						Ecosystem:       "python",
						File:            f.Path,
						Line:            lineNo,
						Symbol:          method + " " + route,
						Exposure:        exp,
						AuthGuards:      guards,
						EvidenceSnippet: line,
					})
				} else if m := pyDjangoPathRe.FindStringSubmatch(line); m != nil {
					route := m[1]
					handler := m[2]
					win := routeWindow(lines, i, 6, pyDjangoPathRe)
					guards := extractUniqueMatches(pyAuthGuardRe, win, 5)
					exp := classifyExposureFromText(AuditExposureUnauthenticated, win, nil, guards)
					setFileExposure(f.Path, exp)
					addEntry(AuditSurfaceEntry{
						Kind:            "http_route",
						Ecosystem:       "python",
						File:            f.Path,
						Line:            lineNo,
						Symbol:          route,
						Handler:         handler,
						Exposure:        exp,
						AuthGuards:      guards,
						EvidenceSnippet: line,
					})
				}
			}

		case "rust":
			for i, line := range lines {
				lineNo := i + 1
				trimmed := strings.TrimSpace(line)
				if strings.HasPrefix(trimmed, "//") {
					continue
				}
				if m := rustAuthGuardRe.FindString(line); m != "" {
					addGuard("rust_auth_guard", f.Path, lineNo, trimmed)
				}
				if m := rustAttrRouteRe.FindStringSubmatch(line); m != nil {
					method := strings.ToUpper(m[1])
					route := m[2]
					win := routeWindow(lines, i, 12, rustAttrRouteRe)
					guards := extractUniqueMatches(rustAuthGuardRe, win, 5)
					exp := classifyExposureFromText(AuditExposureUnauthenticated, win, nil, guards)
					setFileExposure(f.Path, exp)
					addEntry(AuditSurfaceEntry{
						Kind:            "http_route",
						Ecosystem:       "rust",
						File:            f.Path,
						Line:            lineNo,
						Symbol:          method + " " + route,
						Exposure:        exp,
						AuthGuards:      guards,
						EvidenceSnippet: line,
					})
				} else if m := rustAxumRouteRe.FindStringSubmatch(line); m != nil {
					route := m[1]
					win := routeWindow(lines, i, 12, rustAxumRouteRe)
					guards := extractUniqueMatches(rustAuthGuardRe, win, 5)
					exp := classifyExposureFromText(AuditExposureUnauthenticated, win, nil, guards)
					setFileExposure(f.Path, exp)
					addEntry(AuditSurfaceEntry{
						Kind:            "http_route",
						Ecosystem:       "rust",
						File:            f.Path,
						Line:            lineNo,
						Symbol:          route,
						Exposure:        exp,
						AuthGuards:      guards,
						EvidenceSnippet: line,
					})
				}
			}
		}
	}

	// Second pass: conservative line-level PHP security sink scan AFTER all
	// files' entry points have been indexed so cross-file handler registrations
	// propagate their exposure level accurately.
	for _, f := range files {
		eco := auditEcosystemForFile(f.Path, f.Content)
		if eco != "wordpress" && eco != "php" {
			continue
		}
		exp := fileExposure[f.Path]
		if exp == "" {
			exp = AuditExposureUnknown
		}
		lines := strings.Split(f.Content, "\n")
		bareLines, activeLines := lexPHPLines(lines)
		for i, line := range lines {
			lineNo := i + 1
			bareCode := bareLines[i]
			activeCode := activeLines[i]
			if strings.TrimSpace(bareCode) == "" {
				continue
			}
			// 1. Direct $wpdb query with interpolated variable/superglobal and no $wpdb->prepare
			if phpWpdbSQLSinkRe.MatchString(bareCode) && !phpWpdbPrepareRe.MatchString(bareCode) && phpVarInterpRe.MatchString(activeCode) {
				if phpSuperglobalRe.MatchString(activeCode) || (strings.Contains(activeCode, "\"") && strings.Contains(activeCode, "$")) || (strings.Contains(activeCode, ".") && strings.Contains(activeCode, "$")) {
					addDet(deterministicAuditFinding{
						Severity: "critical",
						File:     f.Path,
						Line:     lineNo,
						Category: "security",
						Exposure: exp,
						Title:    "Unparameterized WordPress $wpdb SQL query interpolates dynamic input without $wpdb->prepare()",
						Evidence: line,
					})
				}
			}
			// 2. Command execution with user superglobal and no shell escaping
			if phpExecSinkRe.MatchString(bareCode) && phpSuperglobalRe.MatchString(activeCode) && !phpShellEscapeRe.MatchString(bareCode) {
				addDet(deterministicAuditFinding{
					Severity: "critical",
					File:     f.Path,
					Line:     lineNo,
					Category: "security",
					Exposure: exp,
					Title:    "OS command execution passes unsanitized request input directly to shell sink",
					Evidence: line,
				})
			}
			// 3. Unsafe PHP unserialize on request input without allowed_classes => false
			if phpUnserializeSinkRe.MatchString(bareCode) && phpSuperglobalRe.MatchString(activeCode) && !phpAllowedClassesRe.MatchString(activeCode) {
				addDet(deterministicAuditFinding{
					Severity: "critical",
					File:     f.Path,
					Line:     lineNo,
					Category: "security",
					Exposure: exp,
					Title:    "Unsafe PHP unserialize() on untrusted request input enables object injection",
					Evidence: line,
				})
			}
			// 4. eval() on request input
			if phpEvalSinkRe.MatchString(bareCode) && phpSuperglobalRe.MatchString(activeCode) {
				addDet(deterministicAuditFinding{
					Severity: "critical",
					File:     f.Path,
					Line:     lineNo,
					Category: "security",
					Exposure: exp,
					Title:    "Dynamic eval() executes untrusted request input",
					Evidence: line,
				})
			}
			// 5. Dynamic file inclusion or file write/delete with superglobal without path containment
			if (phpFileIncludeSinkRe.MatchString(activeCode) && (strings.Contains(bareCode, "include") || strings.Contains(bareCode, "require"))) || (phpFileWriteSinkRe.MatchString(activeCode) && (strings.Contains(bareCode, "file_get_contents") || strings.Contains(bareCode, "readfile") || strings.Contains(bareCode, "file_put_contents") || strings.Contains(bareCode, "unlink"))) {
				if !phpPathSafeRe.MatchString(bareCode) {
					addDet(deterministicAuditFinding{
						Severity: "high",
						File:     f.Path,
						Line:     lineNo,
						Category: "security",
						Exposure: exp,
						Title:    "File operation uses untrusted request path without basename/realpath containment",
						Evidence: line,
					})
				}
			}
			// 6. Direct echo/print of request superglobal without output escaping
			if phpEchoSuperglobalRe.MatchString(activeCode) && (strings.Contains(bareCode, "echo") || strings.Contains(bareCode, "print")) && !phpEscapeOutputRe.MatchString(bareCode) {
				addDet(deterministicAuditFinding{
					Severity: "high",
					File:     f.Path,
					Line:     lineNo,
					Category: "security",
					Exposure: exp,
					Title:    "Reflected XSS: unescaped request input written directly to HTTP output",
					Evidence: line,
				})
			}
		}
	}

	// Deterministic sort of ecosystems and entry points (highest exposure first).
	for eco := range ecosystems {
		surface.EcosystemsDetected = append(surface.EcosystemsDetected, eco)
	}
	sort.Strings(surface.EcosystemsDetected)

	sort.Slice(surface.EntryPoints, func(i, j int) bool {
		wi := auditExposureWeight(surface.EntryPoints[i].Exposure)
		wj := auditExposureWeight(surface.EntryPoints[j].Exposure)
		if wi != wj {
			return wi > wj
		}
		if surface.EntryPoints[i].File != surface.EntryPoints[j].File {
			return surface.EntryPoints[i].File < surface.EntryPoints[j].File
		}
		if surface.EntryPoints[i].Line != surface.EntryPoints[j].Line {
			return surface.EntryPoints[i].Line < surface.EntryPoints[j].Line
		}
		return surface.EntryPoints[i].Symbol < surface.EntryPoints[j].Symbol
	})

	// Compute summary counts.
	summary := AuditSurfaceSummary{
		TotalEntryPoints:     len(surface.EntryPoints),
		CapabilityCheckCount: len(surface.AccessControl.CapabilityChecks),
		NonceCheckCount:      len(surface.AccessControl.NonceChecks),
		AuthGuardCount:       len(surface.AccessControl.AuthGuards),
	}
	for _, ep := range surface.EntryPoints {
		switch ep.Exposure {
		case AuditExposureUnauthenticated:
			summary.UnauthenticatedCount++
		case AuditExposureAuthenticated:
			summary.AuthenticatedCount++
		case AuditExposureAdmin:
			summary.AdminCount++
		default:
			summary.UnknownExposureCount++
		}
		if len(ep.MissingGuards) > 0 {
			summary.UnguardedEntryPoints++
		}
	}
	surface.Summary = summary

	return surface, detFindings
}

// routeWindow captures the lines belonging to one route declaration and its
// immediate handler body, stopping before the next route declaration or blank
// separator line so adjacent routes do not inherit each other's auth guards.
func routeWindow(lines []string, idx, maxForward int, routeRe *regexp.Regexp) string {
	end := idx + 1
	limit := idx + maxForward
	if limit > len(lines) {
		limit = len(lines)
	}
	for j := idx + 1; j < limit; j++ {
		if strings.TrimSpace(lines[j]) == "" {
			break
		}
		if routeRe != nil && routeRe.MatchString(lines[j]) {
			break
		}
		end = j + 1
	}
	return strings.Join(lines[idx:end], "\n")
}

func appendUniqueStrings(dst, extra []string) []string {
	if len(extra) == 0 {
		return dst
	}
	seen := make(map[string]bool, len(dst))
	for _, s := range dst {
		seen[s] = true
	}
	for _, s := range extra {
		if !seen[s] {
			seen[s] = true
			dst = append(dst, s)
		}
	}
	return dst
}

// auditExposureWeight implements unauthenticated > authenticated > admin.
func auditExposureWeight(exposure string) int {
	switch exposure {
	case AuditExposureUnauthenticated:
		return 3
	case AuditExposureAuthenticated:
		return 2
	case AuditExposureAdmin:
		return 1
	case "":
		return 0
	default:
		return 1
	}
}

func auditSeverityWeight(severity string) int {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	default:
		return 1
	}
}

// formatAuditSurfaceContext renders a compact, redacted attack-surface map
// passed to the review pipeline via DiffContext so the model focuses on real
// entry points, exposure levels, and missing authorization/nonce guards.
func formatAuditSurfaceContext(surface AuditSurfaceMap) string {
	var b strings.Builder
	b.WriteString("FULL CODEBASE AUDIT MODE (whole repository/bundle scan, not a diff).\n")
	if len(surface.EcosystemsDetected) > 0 {
		b.WriteString("Ecosystems detected: " + strings.Join(surface.EcosystemsDetected, ", ") + "\n")
	}
	fmt.Fprintf(&b, "Surface summary: %d entry points (%d unauthenticated, %d authenticated, %d admin, %d unguarded); %d capability checks, %d nonce checks, %d auth guards.\n",
		surface.Summary.TotalEntryPoints,
		surface.Summary.UnauthenticatedCount,
		surface.Summary.AuthenticatedCount,
		surface.Summary.AdminCount,
		surface.Summary.UnguardedEntryPoints,
		surface.Summary.CapabilityCheckCount,
		surface.Summary.NonceCheckCount,
		surface.Summary.AuthGuardCount,
	)
	if len(surface.EntryPoints) > 0 {
		b.WriteString("Mapped entry points (ordered by exposure):\n")
		for _, ep := range surface.EntryPoints {
			line := fmt.Sprintf("- [%s][%s] %s:%d %s", ep.Exposure, ep.Kind, ep.File, ep.Line, ep.Symbol)
			if ep.Handler != "" {
				line += " -> " + ep.Handler
			}
			if len(ep.MissingGuards) > 0 {
				line += " MISSING(" + strings.Join(ep.MissingGuards, ",") + ")"
			}
			if len(ep.CapabilityChecks) > 0 {
				line += " caps(" + strings.Join(ep.CapabilityChecks, "; ") + ")"
			}
			if len(ep.NonceChecks) > 0 {
				line += " nonces(" + strings.Join(ep.NonceChecks, "; ") + ")"
			}
			line += "\n"
			if b.Len()+len(line) > maxAuditDiffContextChars-256 {
				b.WriteString("- ... (additional entry points omitted for context budget)\n")
				break
			}
			b.WriteString(line)
		}
	}
	return redactSecretsInText(b.String())
}
