package main

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestBuildAuditSurfaceMapWordPressCoverage(t *testing.T) {
	wpPlugin := `<?php
/*
 * Plugin Name: Sample Audit Fixture
 */
add_action('wp_ajax_nopriv_export_data', 'sample_export_handler');
add_action('wp_ajax_save_settings', array($this, 'sample_save_settings'));
add_action('admin_post_nopriv_public_form', 'sample_public_form');
add_action('admin_post_delete_item', 'sample_delete_item');
add_shortcode('sample_widget', 'sample_widget_shortcode');

add_action('rest_api_init', function() {
    register_rest_route('sample/v1', '/wipe', array(
        'methods' => 'POST',
        'callback' => 'sample_rest_wipe',
        'permission_callback' => '__return_true',
    ));
    register_rest_route('sample/v1', '/admin-config', array(
        'methods' => 'POST',
        'callback' => 'sample_rest_admin',
        'permission_callback' => function() { return current_user_can('manage_options'); },
    ));
});

function sample_export_handler() {
    global $wpdb;
    $id = $_POST['id'];
    $wpdb->query("DELETE FROM {$wpdb->prefix}items WHERE id = " . $_POST['id']);
}

function sample_save_settings() {
    check_ajax_referer('sample_nonce', 'nonce');
    if (!current_user_can('manage_options')) {
        wp_die('Forbidden');
    }
    update_option('sample_opt', sanitize_text_field($_POST['val']));
}

function sample_public_form() {
    echo $_GET['msg'];
}

function sample_delete_item() {
    if (!wp_verify_nonce($_POST['_wpnonce'], 'del_item')) {
        wp_die('Bad nonce');
    }
    if (!current_user_can('edit_posts')) {
        wp_die('No cap');
    }
    wp_delete_post(intval($_POST['post_id']));
}

function sample_widget_shortcode($atts) {
    return '<div>ok</div>';
}
`
	surface, detFindings := buildAuditSurfaceMap([]ReviewContentItem{
		{Path: "sample-plugin.php", Content: wpPlugin},
	}, "wordpress")

	if len(surface.EcosystemsDetected) == 0 || surface.EcosystemsDetected[0] != "wordpress" {
		t.Fatalf("expected wordpress ecosystem detected, got %v", surface.EcosystemsDetected)
	}
	if surface.FilesScanned != 1 {
		t.Fatalf("expected 1 file scanned, got %d", surface.FilesScanned)
	}

	bySymbol := make(map[string]AuditSurfaceEntry)
	for _, ep := range surface.EntryPoints {
		bySymbol[ep.Symbol] = ep
	}

	// Verify all required WP surfaces are mapped with accurate exposure levels.
	wantExposure := map[string]struct {
		kind     string
		exposure string
	}{
		"wp_ajax_nopriv_export_data":    {kind: "wp_ajax_nopriv", exposure: AuditExposureUnauthenticated},
		"wp_ajax_save_settings":         {kind: "wp_ajax", exposure: AuditExposureAdmin},
		"admin_post_nopriv_public_form": {kind: "admin_post_nopriv", exposure: AuditExposureUnauthenticated},
		"admin_post_delete_item":        {kind: "admin_post", exposure: AuditExposureAuthenticated},
		"sample_widget":                 {kind: "wp_shortcode", exposure: AuditExposureUnauthenticated},
		"sample/v1/wipe":                {kind: "wp_rest_route", exposure: AuditExposureUnauthenticated},
		"sample/v1/admin-config":        {kind: "wp_rest_route", exposure: AuditExposureAdmin},
	}
	for sym, want := range wantExposure {
		got, ok := bySymbol[sym]
		if !ok {
			t.Fatalf("missing expected surface entry %q (got keys: %v)", sym, bySymbol)
		}
		if got.Kind != want.kind {
			t.Errorf("entry %q: kind=%q, want %q", sym, got.Kind, want.kind)
		}
		if got.Exposure != want.exposure {
			t.Errorf("entry %q: exposure=%q, want %q", sym, got.Exposure, want.exposure)
		}
	}

	// Verify capability and nonce checks were indexed.
	if surface.Summary.CapabilityCheckCount < 3 {
		t.Fatalf("expected >= 3 capability checks, got %d", surface.Summary.CapabilityCheckCount)
	}
	if surface.Summary.NonceCheckCount < 2 {
		t.Fatalf("expected >= 2 nonce checks, got %d", surface.Summary.NonceCheckCount)
	}

	// Verify guarded handler sample_save_settings has no missing guards.
	if len(bySymbol["wp_ajax_save_settings"].MissingGuards) != 0 {
		t.Errorf("expected guarded wp_ajax_save_settings to have 0 missing guards, got %v", bySymbol["wp_ajax_save_settings"].MissingGuards)
	}
	// Verify unguarded handler wp_ajax_nopriv_export_data flags missing nonce.
	if len(bySymbol["wp_ajax_nopriv_export_data"].MissingGuards) == 0 {
		t.Errorf("expected wp_ajax_nopriv_export_data to flag missing guards")
	}
	// Verify permissive REST route flags permissive_rest_permission_callback.
	if !containsString(bySymbol["sample/v1/wipe"].MissingGuards, "permissive_rest_permission_callback") {
		t.Errorf("expected permissive_rest_permission_callback on sample/v1/wipe, got %v", bySymbol["sample/v1/wipe"].MissingGuards)
	}

	// Verify deterministic findings caught the unparameterized SQLi, reflected XSS, and permissive mutating REST route.
	var sawSQLi, sawXSS, sawRest bool
	for _, f := range detFindings {
		lower := strings.ToLower(f.Title)
		if strings.Contains(lower, "sql") {
			sawSQLi = true
		}
		if strings.Contains(lower, "xss") {
			sawXSS = true
		}
		if strings.Contains(lower, "rest route") {
			sawRest = true
		}
	}
	if !sawSQLi || !sawXSS || !sawRest {
		t.Fatalf("expected SQLi=%v XSS=%v REST=%v deterministic findings, got %+v", sawSQLi, sawXSS, sawRest, detFindings)
	}
}

func TestBuildAuditSurfaceMapCleanTrapZeroDeterministicFindings(t *testing.T) {
	cleanWP := `<?php
/* Plugin Name: Clean Guarded Plugin */
add_action('wp_ajax_save_note', 'clean_save_note');
add_action('rest_api_init', function() {
    register_rest_route('clean/v1', '/note', array(
        'methods' => 'POST',
        'callback' => 'clean_rest_note',
        'permission_callback' => function() { return current_user_can('manage_options'); },
    ));
});

function clean_save_note() {
    check_ajax_referer('clean_note_nonce', 'nonce');
    if (!current_user_can('manage_options')) {
        wp_send_json_error('forbidden', 403);
    }
    global $wpdb;
    $id = absint($_POST['id']);
    $row = $wpdb->get_row($wpdb->prepare("SELECT * FROM {$wpdb->prefix}notes WHERE id = %d", $id));
    echo esc_html($row->title);
}
`
	surface, detFindings := buildAuditSurfaceMap([]ReviewContentItem{
		{Path: "clean.php", Content: cleanWP},
	}, "wordpress")
	if surface.Summary.TotalEntryPoints != 2 {
		t.Fatalf("expected 2 entry points, got %d", surface.Summary.TotalEntryPoints)
	}
	if len(detFindings) != 0 {
		t.Fatalf("expected 0 deterministic findings on clean guarded plugin, got %+v", detFindings)
	}
}

func TestBuildAuditSurfaceMapGenericLanguages(t *testing.T) {
	files := []ReviewContentItem{
		{
			Path: "server.go",
			Content: `package main
func routes(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/public/ping", handlePing)
	mux.HandleFunc("DELETE /v1/admin/users", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := auth.Authenticate(r); !ok { return }
	})
}`,
		},
		{
			Path: "app.ts",
			Content: `import express from 'express'
app.get('/health', (_req, res) => res.send('ok'))
app.post('/api/items', requireAuth, (req, res) => res.json({ ok: true }))
`,
		},
		{
			Path: "views.py",
			Content: `@app.post("/webhook")
def webhook():
    return {"ok": True}

@router.delete("/admin/purge")
@admin_required
def purge():
    return {"ok": True}
`,
		},
		{
			Path: "routes.rs",
			Content: `#[get("/public/status")]
async fn status() -> &'static str { "ok" }

#[post("/account/keys")]
async fn create_key(user: AuthUser) -> &'static str { "ok" }
`,
		},
	}

	surface, _ := buildAuditSurfaceMap(files, "auto")
	if len(surface.EcosystemsDetected) != 4 {
		t.Fatalf("expected 4 ecosystems (go, python, rust, typescript), got %v", surface.EcosystemsDetected)
	}
	if surface.Summary.TotalEntryPoints < 8 {
		t.Fatalf("expected at least 8 entry points across Go/TS/Python/Rust, got %d (%+v)", surface.Summary.TotalEntryPoints, surface.EntryPoints)
	}
	if surface.Summary.UnauthenticatedCount == 0 || surface.Summary.AuthenticatedCount == 0 || surface.Summary.AdminCount == 0 {
		t.Fatalf("expected mix of unauthenticated/authenticated/admin exposures, got %+v", surface.Summary)
	}
}

func TestBuildAuditSurfaceMapMultilinePermissionClosureAdminAndUTF8(t *testing.T) {
	php := `<?php
/* Plugin Name: Multiline Closure Check */
add_action('rest_api_init', function() {
    register_rest_route('secure/v1', '/settings', array(
        'methods' => 'POST',
        'callback' => 'secure_save',
        'permission_callback' => function() {
            if (!current_user_can('manage_options')) {
                return false;
            }
            return true;
        },
    ));
});
function secure_save() {
    echo $_GET['x']; // ` + strings.Repeat("🚀", 260) + `
}
`
	surface, det := buildAuditSurfaceMap([]ReviewContentItem{
		{Path: "secure.php", Content: php},
	}, "wordpress")
	if len(surface.EntryPoints) != 1 {
		t.Fatalf("expected 1 entry point, got %d", len(surface.EntryPoints))
	}
	ep := surface.EntryPoints[0]
	if ep.Exposure != AuditExposureAdmin {
		t.Fatalf("expected admin exposure for multiline capability closure, got %q (missing=%v)", ep.Exposure, ep.MissingGuards)
	}
	if len(ep.MissingGuards) != 0 {
		t.Fatalf("expected no missing guards, got %v", ep.MissingGuards)
	}
	if len(det) != 1 {
		t.Fatalf("expected 1 deterministic XSS finding, got %d: %+v", len(det), det)
	}
	if det[0].Exposure != AuditExposureAdmin {
		t.Fatalf("expected admin exposure inherited on file sink, got %q", det[0].Exposure)
	}
	if !strings.HasSuffix(det[0].Evidence, "...") || !utf8.ValidString(det[0].Evidence) {
		t.Fatalf("expected long UTF-8 snippet to be truncated cleanly with valid UTF-8 and ellipsis, got %q", det[0].Evidence)
	}
}

func TestBuildAuditSurfaceMapDynamicHooksAndSameFileSymbols(t *testing.T) {
	php := `<?php
/* Plugin Name: Dynamic Hooks Fixture */
define('NOPRIV_PREFIX', 'wp_ajax_nopriv_');
const ADMIN_POST_PREFIX = 'admin_post_';
$static_slug = 'sync_now';
$dynamic_hook = 'wp_ajax_nopriv_' . $runtime_action;

add_action('wp_ajax_nopriv_' . $action, 'dyn_nopriv_handler');
add_action("admin_post_" . $slug, 'dyn_admin_post_handler');
add_action(sprintf('admin_post_nopriv_%s', $op), 'dyn_sprintf_handler');
add_filter("wp_ajax_{$tab}", 'dyn_interp_handler');
add_action(NOPRIV_PREFIX . $static_slug, 'const_concat_handler');
add_action(ADMIN_POST_PREFIX . $unknown_slug, 'const_dynamic_handler');
add_action($dynamic_hook, 'var_dynamic_handler');
$static_slug = $_GET['override'];
add_action($static_slug . '_after_reassign', 'should_not_match');
add_action($completely_unknown . '_export', 'also_unknown');

function dyn_nopriv_handler() {
    global $wpdb;
    $wpdb->query("DELETE FROM {$wpdb->prefix}jobs WHERE id = " . $_POST['id']);
}

function dyn_admin_post_handler() {
    if (!current_user_can('manage_options')) {
        wp_die('no');
    }
    check_admin_referer('dyn_admin');
}

function dyn_sprintf_handler() {
    echo esc_html('ok');
}

function dyn_interp_handler() {
    check_ajax_referer('tab_nonce');
}

function const_concat_handler() {
    echo esc_html('ok');
}

function const_dynamic_handler() {
    echo esc_html('ok');
}

function var_dynamic_handler() {
    echo esc_html('ok');
}
`
	surface, det := buildAuditSurfaceMap([]ReviewContentItem{
		{Path: "dynamic.php", Content: php},
	}, "wordpress")

	if len(surface.EntryPoints) != 7 {
		t.Fatalf("expected 7 resolved dynamic/symbol entry points (excluding unknown prefixes), got %d: %+v", len(surface.EntryPoints), surface.EntryPoints)
	}

	byHandler := make(map[string]AuditSurfaceEntry)
	for _, ep := range surface.EntryPoints {
		byHandler[ep.Handler] = ep
	}

	checks := []struct {
		handler  string
		symbol   string
		kind     string
		exposure string
	}{
		{"dyn_nopriv_handler", "wp_ajax_nopriv_{dynamic}", "wp_ajax_nopriv", AuditExposureUnauthenticated},
		{"dyn_admin_post_handler", "admin_post_{dynamic}", "admin_post", AuditExposureAdmin},
		{"dyn_sprintf_handler", "admin_post_nopriv_{dynamic}", "admin_post_nopriv", AuditExposureUnauthenticated},
		{"dyn_interp_handler", "wp_ajax_{dynamic}", "wp_ajax", AuditExposureAuthenticated},
		{"const_concat_handler", "wp_ajax_nopriv_sync_now", "wp_ajax_nopriv", AuditExposureUnauthenticated},
		{"const_dynamic_handler", "admin_post_{dynamic}", "admin_post", AuditExposureAuthenticated},
		{"var_dynamic_handler", "wp_ajax_nopriv_{dynamic}", "wp_ajax_nopriv", AuditExposureUnauthenticated},
	}
	for _, tc := range checks {
		got, ok := byHandler[tc.handler]
		if !ok {
			t.Fatalf("missing entry point for handler %q (got %+v)", tc.handler, surface.EntryPoints)
		}
		if got.Symbol != tc.symbol || got.Kind != tc.kind || got.Exposure != tc.exposure {
			t.Errorf("handler %q: got symbol=%q kind=%q exposure=%q; want symbol=%q kind=%q exposure=%q",
				tc.handler, got.Symbol, got.Kind, got.Exposure, tc.symbol, tc.kind, tc.exposure)
		}
	}

	// Verify unguarded state-changing dynamic nopriv handler produces a critical finding
	// specifically for the dyn_nopriv_handler registration line and dynamic surface entry.
	dynEp := byHandler["dyn_nopriv_handler"]
	sawDynCritical := false
	for _, f := range det {
		if f.Severity == "critical" && f.Exposure == AuditExposureUnauthenticated && f.Line == dynEp.Line && f.SurfaceEntry == "wp_ajax_nopriv_{dynamic}" {
			sawDynCritical = true
			break
		}
	}
	if !sawDynCritical {
		t.Fatalf("expected critical unauthenticated finding at line %d with SurfaceEntry=wp_ajax_nopriv_{dynamic}, got %+v", dynEp.Line, det)
	}
}

func TestBuildAuditSurfaceMapHeredocAndNowdocIgnoredWithExactLineNumbers(t *testing.T) {
	lines := []string{
		"<?php", // 1
		"/* Plugin Name: Heredoc Nowdoc Fixture */", // 2
		"$doc = <<<EOT", // 3
		"add_action('wp_ajax_nopriv_fake_heredoc', 'fake_cb');",                                // 4
		"register_rest_route('fake/v1', '/wipe', ['permission_callback' => '__return_true']);", // 5
		"$wpdb->query(\"DELETE FROM t WHERE id = \" . $_POST['id']);",                          // 6
		"echo $_GET['xss'];", // 7
		"EOT;",               // 8
		"",                   // 9
		"echo <<<'NOWDOC'",   // 10
		"add_action('wp_ajax_nopriv_fake_nowdoc', 'fake_nowdoc_cb');", // 11
		"eval($_POST['code']);", // 12
		"    NOWDOC;",           // 13 (PHP 7.3+ indented closing marker)
		"",                      // 14
		"add_action('wp_ajax_nopriv_' . $slug, 'real_after_heredoc');",    // 15 (exact line 15)
		"function real_after_heredoc() {",                                 // 16
		"    $template = <<<\"HTML\"",                                     // 17
		"    } current_user_can('manage_options'); wp_verify_nonce('x');", // 18 (must not spoof guards or close function)
		"    HTML;",         // 19
		"    global $wpdb;", // 20
		"    $wpdb->query(\"DELETE FROM x WHERE id = \" . $_POST['id']);", // 21 (exact line 21)
		"}", // 22
	}
	php := strings.Join(lines, "\n")

	surface, det := buildAuditSurfaceMap([]ReviewContentItem{
		{Path: "heredoc.php", Content: php},
	}, "wordpress")

	if len(surface.EntryPoints) != 1 {
		t.Fatalf("expected exactly 1 real entry point (ignoring heredoc/nowdoc), got %d: %+v", len(surface.EntryPoints), surface.EntryPoints)
	}
	ep := surface.EntryPoints[0]
	if ep.Symbol != "wp_ajax_nopriv_{dynamic}" || ep.Handler != "real_after_heredoc" || ep.Line != 15 || ep.Exposure != AuditExposureUnauthenticated {
		t.Fatalf("unexpected entry point after heredoc: %+v", ep)
	}
	if len(ep.CapabilityChecks) != 0 || len(ep.NonceChecks) != 0 {
		t.Fatalf("heredoc inside function spoofed access-control guards: caps=%v nonces=%v", ep.CapabilityChecks, ep.NonceChecks)
	}
	if surface.Summary.CapabilityCheckCount != 0 || surface.Summary.NonceCheckCount != 0 {
		t.Fatalf("heredoc produced false access-control hits: %+v", surface.Summary)
	}

	// Verify no deterministic sinks came from heredoc/nowdoc lines (lines 4..12)
	// and that the real SQLi sink is mapped at exact line 21.
	sawLine21 := false
	for _, f := range det {
		if f.Line >= 3 && f.Line <= 13 {
			t.Fatalf("heredoc/nowdoc line %d produced false finding: %+v", f.Line, f)
		}
		if f.Line == 21 && strings.Contains(strings.ToLower(f.Title), "sql") {
			sawLine21 = true
		}
	}
	if !sawLine21 {
		t.Fatalf("expected real SQLi sink after heredoc at exact line 21, got %+v", det)
	}
}

func TestBuildAuditSurfaceMapLexicalEdgeCases(t *testing.T) {
	php := `<div>User's note: don't break PHP quote state!</div>
<?php
/* Plugin Name: Lexical Edge Cases */
$empty = '';
$file_prefix = 'wp_ajax_nopriv_';
define('DEF_SPRINTF', sprintf('wp_ajax_nopriv_%s', 'from_define'));

function helper_scope() {
    $file_prefix = 'unrelated_local_';
    return $file_prefix;
}

class ClassA {
    const HOOK = 'wp_ajax_nopriv_class_a';
}
class ClassB {
    const HOOK = 'admin_post_class_b';
    public function register() {
        add_action(self::HOOK, 'class_b_handler');
    }
}

add_action('init', 'boot'); add_action('wp_ajax_nopriv_second_on_line', 'second_handler');
add_action(
    'wp_ajax_nopriv_' . $multiline_slug,
    'multiline_handler'
);
add_action($empty . 'wp_ajax_nopriv_after_empty', 'after_empty_handler');
add_action($file_prefix . $after_func, 'file_scope_handler');
add_action(DEF_SPRINTF, 'define_handler');
add_action(ClassA::HOOK, 'class_a_handler');
add_action(sprintf('%s', 'wp_ajax_nopriv_' . $inner_dyn), 'sprintf_dyn_handler');
add_action("wp_ajax_nopriv_${brace_var}", 'dollar_brace_handler');

// Must NOT match: method call, precision-formatted sprintf, or quoted string.
$obj->add_action('wp_ajax_nopriv_method_call', 'not_global');
add_action(sprintf('%.8s%s', 'wp_ajax_nopriv_', 'ping'), 'precision_truncated');
$str = "add_action('wp_ajax_nopriv_in_string', 'fake_string_cb'); current_user_can('manage_options');";

$mixed = <<<EOT
EOTé
add_action('wp_ajax_nopriv_after_non_ascii_false_end', 'still_in_heredoc');
EOT;
`
	surface, _ := buildAuditSurfaceMap([]ReviewContentItem{
		{Path: "edge.php", Content: php},
	}, "wordpress")

	byHandler := make(map[string]AuditSurfaceEntry)
	for _, ep := range surface.EntryPoints {
		byHandler[ep.Handler] = ep
	}

	want := map[string]struct {
		symbol   string
		exposure string
	}{
		"class_b_handler":      {"admin_post_class_b", AuditExposureAuthenticated},
		"second_handler":       {"wp_ajax_nopriv_second_on_line", AuditExposureUnauthenticated},
		"multiline_handler":    {"wp_ajax_nopriv_{dynamic}", AuditExposureUnauthenticated},
		"after_empty_handler":  {"wp_ajax_nopriv_after_empty", AuditExposureUnauthenticated},
		"file_scope_handler":   {"wp_ajax_nopriv_{dynamic}", AuditExposureUnauthenticated},
		"define_handler":       {"wp_ajax_nopriv_from_define", AuditExposureUnauthenticated},
		"class_a_handler":      {"wp_ajax_nopriv_class_a", AuditExposureUnauthenticated},
		"sprintf_dyn_handler":  {"wp_ajax_nopriv_{dynamic}", AuditExposureUnauthenticated},
		"dollar_brace_handler": {"wp_ajax_nopriv_{dynamic}", AuditExposureUnauthenticated},
	}

	if len(surface.EntryPoints) != len(want) {
		t.Fatalf("expected %d entry points, got %d: %+v", len(want), len(surface.EntryPoints), surface.EntryPoints)
	}
	for handler, w := range want {
		got, ok := byHandler[handler]
		if !ok {
			t.Fatalf("missing handler %q (got %+v)", handler, surface.EntryPoints)
		}
		if got.Symbol != w.symbol || got.Exposure != w.exposure {
			t.Errorf("handler %q: got (%q, %q), want (%q, %q)", handler, got.Symbol, got.Exposure, w.symbol, w.exposure)
		}
	}
	if surface.Summary.CapabilityCheckCount != 0 {
		t.Fatalf("quoted string spoofed capability check: %+v", surface.AccessControl.CapabilityChecks)
	}
}
