package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func structureTitles(findings []deterministicAuditFinding) string {
	var titles []string
	for _, finding := range findings {
		titles = append(titles, finding.Title)
	}
	return strings.Join(titles, "\n")
}

func TestStructureDocsVsCodeCatchesMissingEndpointAndPage(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\nBind a workspace with `POST /v1/workspace/bind`, then open `/workspace-bind`.\n"},
		{Path: "main.go", Content: "package main\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"POST /v1/open/reviews\", nil)\n\tmux.HandleFunc(\"GET /workspace\", nil)\n}\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	// Both claims sit on one line, so they merge into one finding that
	// names both defects.
	if len(findings) != 1 {
		t.Fatalf("expected 1 merged structure finding, got %d: %s", len(findings), structureTitles(findings))
	}
	for _, finding := range findings {
		if finding.Category != structureCategory || finding.Severity != "medium" || finding.File != "README.md" || finding.Line != 3 {
			t.Fatalf("unexpected finding shape: %+v", finding)
		}
	}
	if !strings.Contains(structureTitles(findings), "POST /v1/workspace/bind") ||
		!strings.Contains(structureTitles(findings), "/workspace-bind") {
		t.Fatalf("findings must name the missing claims: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodeFixedCopyAndTrapsStayClean(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\n" +
			"Submit with `POST /v1/open/reviews`, then open `/workspace`.\n" +
			"Poll `GET /v1/audits/{job_id}` or `GET /v1/audits/audit-0123456789abcdef01234567`.\n" +
			"Rotate with `POST /v1/admin/token/rotate`, `/revoke`.\n" +
			"Relative bases such as `/api` are not supported. State lives in `/tmp/demo`.\n" +
			"See [the guide](docs/guide.md) and `docs/guide.md`.\n"},
		{Path: "docs/guide.md", Content: "# Guide\n"},
		{Path: "main.go", Content: "package main\n\nfunc routes(mux *http.ServeMux) {\n" +
			"\tmux.HandleFunc(\"POST /v1/open/reviews\", nil)\n" +
			"\tmux.HandleFunc(\"GET /workspace\", nil)\n" +
			"\tmux.HandleFunc(\"GET /v1/audits/{job_id}\", nil)\n" +
			"\tmux.HandleFunc(\"POST /v1/admin/token/rotate\", nil)\n" +
			"\tmux.HandleFunc(\"POST /v1/admin/token/revoke\", nil)\n}\n"},
	}
	findings, warnings := structureFindings(files, nil, true)
	if len(findings) != 0 {
		t.Fatalf("fixed copy and traps must stay clean, got: %s", structureTitles(findings))
	}
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
}

func TestStructureDocsVsCodeDocsOnlyAndPartialStaySilent(t *testing.T) {
	docsOnly := []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\nCall `POST /v1/workspace/bind`.\n"},
	}
	findings, warnings := structureFindings(docsOnly, nil, true)
	if len(findings) != 0 {
		t.Fatalf("docs-only bundle cannot prove absence, got: %s", structureTitles(findings))
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "docs-vs-code skipped") {
		t.Fatalf("docs-only skip must be documented in warnings, got %v", warnings)
	}

	partial := []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\nCall `POST /v1/workspace/bind`.\n"},
		{Path: "main.go", Content: "package main\n\nfunc routes(mux *http.ServeMux) { mux.HandleFunc(\"GET /workspace\", nil) }\n"},
	}
	findings, _ = structureFindings(partial, nil, false)
	if len(findings) != 0 {
		t.Fatalf("partial review diff cannot prove absence, got: %s", structureTitles(findings))
	}
}

const structureFindingSchema = `{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "required": ["job_id", "status", "findings"],
  "properties": {
    "job_id": {"type": "string"},
    "status": {"type": "string"},
    "findings": {
      "type": "array",
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["severity", "title", "validated"],
        "properties": {
          "severity": {"type": "string"},
          "title": {"type": "string"},
          "validated": {"type": "boolean"},
          "file": {"type": "string"},
          "line": {"type": "integer"},
          "evidence": {"type": "string"}
        }
      }
    }
  }
}`

func TestStructureExampleVsSchemaCatchesOptionalPresentedMandatory(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\nEach finding carries file, line, and evidence.\n"},
		{Path: "contracts/review-result.schema.json", Content: structureFindingSchema},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %s", len(findings), structureTitles(findings))
	}
	if !strings.Contains(findings[0].Title, "evidence, file, line") ||
		!strings.Contains(findings[0].Title, "contracts/review-result.schema.json") {
		t.Fatalf("finding must name fields and schema: %s", findings[0].Title)
	}
	if findings[0].Line != 3 || findings[0].Category != structureCategory {
		t.Fatalf("unexpected finding: %+v", findings[0])
	}
}

func TestStructureExampleVsSchemaQualifiedAndNegatedStayClean(t *testing.T) {
	for _, prose := range []string{
		"Each finding carries severity and title, plus file, line, and evidence when the result provides them.",
		"Not every finding has file, line, and evidence.",
		"Findings show file and line when provided.",
	} {
		files := []ReviewContentItem{
			{Path: "README.md", Content: "# Demo\n\n" + prose + "\n"},
			{Path: "contracts/review-result.schema.json", Content: structureFindingSchema},
		}
		findings, _ := structureFindings(files, nil, true)
		if len(findings) != 0 {
			t.Fatalf("qualified prose %q must stay clean, got: %s", prose, structureTitles(findings))
		}
	}
	// Without the schema in the submission there is nothing to prove against.
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\nEach finding carries file, line, and evidence.\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 0 {
		t.Fatalf("no schema in submission must stay silent, got: %s", structureTitles(findings))
	}
}

func TestStructureExampleVsSchemaJSONExampleDisagreement(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "docs/api.md", Content: "# API\n\n```json\n{\n  \"job_id\": \"x\",\n  \"status\": \"completed\",\n  \"findings\": [{\"severity\": \"high\", \"title\": \"Bug\", \"confidence\": 0.9}]\n}\n```\n"},
		{Path: "contracts/review-result.schema.json", Content: structureFindingSchema},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %s", len(findings), structureTitles(findings))
	}
	if !strings.Contains(findings[0].Title, "confidence") || !strings.Contains(findings[0].Title, "validated") {
		t.Fatalf("finding must name unknown and missing fields: %s", findings[0].Title)
	}
}

func TestStructureExampleVsSchemaOtherEndpointShapeStaysClean(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "docs/api.md", Content: "# API\n\n```json\n{\"findings\": [{\"path\": \"a.php\", \"rule\": \"sqli\", \"severity\": \"high\", \"message\": \"bad\"}]}\n```\n\n" +
			"```json\n{\"job_id\": \"x\", \"status\": \"completed\", \"findings\": [{\"severity\": \"high\", \"title\": \"Bug\", \"validated\": true, \"file\": \"a.go\", \"line\": 3}]}\n```\n"},
		{Path: "contracts/review-result.schema.json", Content: structureFindingSchema},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 0 {
		t.Fatalf("other-endpoint and valid examples must stay clean, got: %s", structureTitles(findings))
	}
}

func TestStructureAnchorsLinksCatchesBrokenAnchorAndMissingFile(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\n## Setup\n\nSee [install](#instal) and [guide](docs/missing.md) and [setup](#setup).\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 {
		t.Fatalf("expected 1 merged finding, got %d: %s", len(findings), structureTitles(findings))
	}
	if !strings.Contains(structureTitles(findings), "#instal") ||
		!strings.Contains(structureTitles(findings), "docs/missing.md") {
		t.Fatalf("findings must name broken targets: %s", structureTitles(findings))
	}
	for _, finding := range findings {
		if finding.Severity != "low" || finding.Category != structureCategory {
			t.Fatalf("unexpected finding: %+v", finding)
		}
	}
}

func TestStructureAnchorsLinksTrapsStayClean(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\n## Setup\n\n## Setup\n\n" +
			"See [first](#setup), [second](#setup-1), [guide](docs/guide.md#usage), [ext](https://example.com/x#y).\n\n" +
			"```md\n[example](#not-real) and [gone](docs/gone.md)\n```\n\n" +
			"Inline `[example](#also-not-real)` is literal.\n"},
		{Path: "docs/guide.md", Content: "# Guide\n\n## Usage\n\nText.\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 0 {
		t.Fatalf("valid anchors, duplicate suffixes, and code examples must stay clean, got: %s", structureTitles(findings))
	}

	// Partial review: a link target outside the diff cannot be proven
	// missing, but a broken same-file anchor still can.
	partial := []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\n## Setup\n\nSee [guide](docs/guide.md) and [bad](#nope).\n"},
	}
	findings, _ = structureFindings(partial, nil, false)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "#nope") {
		t.Fatalf("partial review must catch only the self-contained anchor, got: %s", structureTitles(findings))
	}
}

func TestStructureDashboardCardAnchor(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "src/landing.ts", Content: "export const cards = [\n  { href: '/docs#audit-mode', label: 'Audit' },\n  { href: '/docs#missing-section', label: 'Gone' },\n];\n"},
		{Path: "src/docs.ts", Content: "export const sections = [{ id: 'audit-mode', title: 'Audit' }];\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "#missing-section") {
		t.Fatalf("expected broken card anchor finding, got: %s", structureTitles(findings))
	}
	fixed := []ReviewContentItem{
		{Path: "src/landing.ts", Content: "export const cards = [{ href: '/docs#audit-mode' }];\n"},
		{Path: "src/docs.ts", Content: "export const sections = [{ id: 'audit-mode' }];\n"},
	}
	findings, _ = structureFindings(fixed, nil, true)
	if len(findings) != 0 {
		t.Fatalf("valid card anchor must stay clean, got: %s", structureTitles(findings))
	}
}

func TestStructureClaimVsEvidenceCatchesFixtureAsMeasured(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\nOur planted-bug fixture set shows measured precision of 92% across 46/50 cases.\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "Fixture results labeled as measured") {
		t.Fatalf("expected fixture-as-measured finding, got: %s", structureTitles(findings))
	}
}

func TestStructureClaimVsEvidenceTrapsStayClean(t *testing.T) {
	for _, prose := range []string{
		"Fixture results: the planted set caught 46/50 cases.",
		"Precision-first rules keep noise down.",
		"Measured precision is 92% in the [eval report](docs/eval-2026-12-20.md).",
		"Fixture results are never dressed up as measured precision.",
	} {
		files := []ReviewContentItem{
			{Path: "README.md", Content: "# Demo\n\n" + prose + "\n"},
			{Path: "docs/eval-2026-12-20.md", Content: "# Eval\n\nMeasured precision 92%.\n"},
		}
		findings, _ := structureFindings(files, nil, true)
		if len(findings) != 0 {
			t.Fatalf("trap %q must stay clean, got: %s", prose, structureTitles(findings))
		}
	}
}

func TestStructureClaimVsEvidenceMeasuredWithoutPointer(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\nBenchmark recall reached 88% last week.\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "no evidence pointer") {
		t.Fatalf("expected missing-evidence finding, got: %s", structureTitles(findings))
	}
	// Naming an artifact that is not in a complete bundle is not evidence.
	files = []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\nMeasured precision is 92%, see `RESULT-missing.md`.\n"},
	}
	findings, _ = structureFindings(files, nil, true)
	if len(findings) != 1 {
		t.Fatalf("missing artifact must not count as evidence, got: %s", structureTitles(findings))
	}
}

func TestStructureAuditEndToEndEmitsArchitectureFinding(t *testing.T) {
	handler, _, worker, _ := newAuditTestHandler(t, false)
	waitFalse := false
	payload, _ := json.Marshal(auditSubmitRequest{
		Repository: "wp/test-plugin",
		Ref:        "1.0.0",
		Files: []ReviewContentItem{
			{Path: "README.md", Content: "# Demo\n\nBind with `POST /v1/workspace/bind`.\n\nSee [setup](#instal).\n\n## Setup\n"},
			{Path: "main.go", Content: "package main\n\nfunc routes(mux *http.ServeMux) { mux.HandleFunc(\"GET /workspace\", nil) }\n"},
		},
		Wait: &waitFalse,
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/audits", bytes.NewReader(payload))
	req.Header.Set("Authorization", "Bearer owner-audit-token")
	req.Header.Set("X-Veriforge-Tenant", "tenant-a")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d: %s", rec.Code, rec.Body.String())
	}
	var submitted AuditResult
	if err := json.Unmarshal(rec.Body.Bytes(), &submitted); err != nil {
		t.Fatalf("decode submit: %v", err)
	}
	if !worker.processOnce(t.Context()) {
		t.Fatal("expected worker to process audit job")
	}
	pollReq := httptest.NewRequest(http.MethodGet, "/v1/audits/"+submitted.JobID, nil)
	pollReq.Header.Set("Authorization", "Bearer owner-audit-token")
	pollReq.Header.Set("X-Veriforge-Tenant", "tenant-a")
	pollRec := httptest.NewRecorder()
	handler.ServeHTTP(pollRec, pollReq)
	if pollRec.Code != http.StatusOK {
		t.Fatalf("expected 200 poll, got %d: %s", pollRec.Code, pollRec.Body.String())
	}
	var result AuditResult
	if err := json.Unmarshal(pollRec.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode poll: %v", err)
	}
	if result.Status != StateCompleted {
		t.Fatalf("expected completed audit, got %s", result.Status)
	}
	var architecture []AuditFinding
	for _, finding := range result.Findings {
		if finding.Category == structureCategory {
			architecture = append(architecture, finding)
		}
	}
	if len(architecture) != 2 {
		t.Fatalf("expected 2 architecture findings in audit result, got %d: %+v", len(architecture), result.Findings)
	}
	for _, finding := range architecture {
		if finding.Source != "deterministic" || !finding.Validated || !finding.CitationVerified {
			t.Fatalf("structure finding must be deterministic and validated: %+v", finding)
		}
	}
}

func TestStructureAuditCleanTrapEmitsNoArchitectureFinding(t *testing.T) {
	handler, _, worker, _ := newAuditTestHandler(t, false)
	waitFalse := false
	payload, _ := json.Marshal(auditSubmitRequest{
		Repository: "wp/test-plugin",
		Ref:        "1.0.0",
		Files: []ReviewContentItem{
			{Path: "README.md", Content: "# Demo\n\nOpen `/workspace`. See [setup](#setup).\n\n## Setup\n\nFixture results: planted set caught 46/50.\n"},
			{Path: "main.go", Content: "package main\n\nfunc routes(mux *http.ServeMux) { mux.HandleFunc(\"GET /workspace\", nil) }\n"},
		},
		Wait: &waitFalse,
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/audits", bytes.NewReader(payload))
	req.Header.Set("Authorization", "Bearer owner-audit-token")
	req.Header.Set("X-Veriforge-Tenant", "tenant-a")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d: %s", rec.Code, rec.Body.String())
	}
	var submitted AuditResult
	if err := json.Unmarshal(rec.Body.Bytes(), &submitted); err != nil {
		t.Fatalf("decode submit: %v", err)
	}
	if !worker.processOnce(t.Context()) {
		t.Fatal("expected worker to process audit job")
	}
	pollReq := httptest.NewRequest(http.MethodGet, "/v1/audits/"+submitted.JobID, nil)
	pollReq.Header.Set("Authorization", "Bearer owner-audit-token")
	pollReq.Header.Set("X-Veriforge-Tenant", "tenant-a")
	pollRec := httptest.NewRecorder()
	handler.ServeHTTP(pollRec, pollReq)
	if pollRec.Code != http.StatusOK {
		t.Fatalf("expected 200 poll, got %d: %s", pollRec.Code, pollRec.Body.String())
	}
	var result AuditResult
	if err := json.Unmarshal(pollRec.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode poll: %v", err)
	}
	if result.Status != StateCompleted {
		t.Fatalf("expected completed audit, got %s", result.Status)
	}
	for _, finding := range result.Findings {
		if finding.Category == structureCategory {
			t.Fatalf("clean trap audit must have zero architecture findings, got %+v", finding)
		}
	}
}

func TestStructureSelfCheckTrapsStayClean(t *testing.T) {
	// Traps reconstructed from running the product checker over this
	// repository: external provider APIs, socket paths, glob claims,
	// wildcard patterns, negative examples, historical logs, scan
	// finding shapes, abbreviated examples, and weak schema matches.
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\n" +
			"Mint a GitHub token via `POST /app/installations/{id}/access_tokens`.\n" +
			"Broker socket at `/run/demo/runner.sock`.\n" +
			"These commands call the `/v1/audits*` endpoints.\n" +
			"An unauthenticated endpoint (`permitAll` on `/**`) is flagged. " +
			"Narrow public paths such as `/health` are not reported.\n\n" +
			"```json\n{\"findings\":[{\"severity\":\"high\",\"line\":7,\"message\":\"path traversal\"}]}\n```\n\n" +
			"```json\n{\"job_id\":\"x\",\"status\":\"queued\",\"rate_limit\":{\"limit\":30}}\n```\n\n" +
			"```json\n{\"language\":\"python\",\"entrypoint\":\"main.py\",\"files\":[]}\n```\n"},
		{Path: "RUNBOOK.md", Content: "# Runbook\n\n2026-01-01 — planted traps 46/50, GET /v1/removed-endpoint was live then.\n"},
		{Path: "contracts/review-result.schema.json", Content: structureFindingSchema},
		{Path: "contracts/poc-prove-request.schema.json", Content: `{"type":"object","required":["language","files"],"properties":{"language":{"type":"string"},"files":{"type":"array"},"finding_id":{"type":"string"}}}`},
		{Path: "main.go", Content: "package main\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"POST /v1/audits\", nil)\n\tmux.HandleFunc(\"GET /v1/audits/{job_id}\", nil)\n}\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 0 {
		t.Fatalf("self-check traps must stay clean, got: %s", structureTitles(findings))
	}
}

func TestStructureReviewFindingsRegressions(t *testing.T) {
	// Glob claim must not resolve against an unrelated deeper route.
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\nThese commands call the `/v1/audits*` endpoints.\n"},
		{Path: "main.go", Content: "package main\n\nfunc routes(mux *http.ServeMux) { mux.HandleFunc(\"GET /v1/reviews/{job_id}/extra\", nil) }\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 {
		t.Fatalf("glob claim against unrelated routes must be reported, got: %s", structureTitles(findings))
	}
	// Root directory link, BOM schema, and camelCase optional field.
	files = []ReviewContentItem{
		{Path: "docs/guide.md", Content: "# Guide\n\nBack to [root](.) and [parent](../).\n\nEach finding carries citationVerified.\n"},
		{Path: "contracts/review-result.schema.json", Content: "\ufeff" + `{"type":"object","required":["findings"],"properties":{"findings":{"type":"array","items":{"type":"object","required":["severity","title","validated"],"properties":{"severity":{"type":"string"},"title":{"type":"string"},"validated":{"type":"boolean"},"citationVerified":{"type":"boolean"}}}}}}`},
	}
	findings, _ = structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "citationVerified") {
		t.Fatalf("expected only the camelCase optional-field finding, got: %s", structureTitles(findings))
	}
}

func TestStructureTandemReviewRegressions(t *testing.T) {
	// Local webhook route mentioning a provider stays checked.
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\nReceive GitHub events at `POST /v1/webhooks/github`.\n"},
		{Path: "main.go", Content: "package main\n\nfunc routes(mux *http.ServeMux) { mux.HandleFunc(\"POST /v1/reviews\", nil) }\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 {
		t.Fatalf("missing local webhook route must be reported, got: %s", structureTitles(findings))
	}

	// Root-only project still checks claims; route groups resolve.
	files = []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\nOpen `/pricing`. Health at `GET /health`.\n"},
		{Path: "src/app/(marketing)/pricing/page.tsx", Content: "export default function Page() { return null; }\n"},
		{Path: "server.js", Content: "app.all('/', handler);\n"},
	}
	findings, warnings := structureFindings(files, nil, true)
	if len(warnings) != 0 || len(findings) != 1 || !strings.Contains(findings[0].Title, "/health") {
		t.Fatalf("expected only the missing /health claim, got findings=%s warnings=%v", structureTitles(findings), warnings)
	}

	// Explicit HTML anchor resolves without a heading.
	files = []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\n<a name=\"setup\"></a>\n\nSee [setup](#setup).\n"},
	}
	findings, _ = structureFindings(files, nil, true)
	if len(findings) != 0 {
		t.Fatalf("explicit anchor must resolve, got: %s", structureTitles(findings))
	}

	// An unrelated link is not measurement evidence.
	files = []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\nMeasured precision was 92%. See [Installation](install.md).\n"},
		{Path: "install.md", Content: "# Install\n"},
	}
	findings, _ = structureFindings(files, nil, true)
	if len(findings) != 1 {
		t.Fatalf("unrelated link must not satisfy evidence, got: %s", structureTitles(findings))
	}

	// Open schema allows extra fields; wrong types are reported.
	files = []ReviewContentItem{
		{Path: "docs/api.md", Content: "# API\n\n```json\n{\"job_id\":\"x\",\"status\":\"completed\",\"findings\":[{\"severity\":\"high\",\"title\":\"Bug\",\"validated\":\"true\",\"confidence\":0.9}]}\n```\n"},
		{Path: "contracts/review-result.schema.json", Content: strings.Replace(structureFindingSchema, `"additionalProperties": false,`, ``, 1)},
	}
	findings, _ = structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "validated (boolean)") ||
		strings.Contains(findings[0].Title, "confidence") {
		t.Fatalf("expected only the mistyped field finding, got: %s", structureTitles(findings))
	}

	// Equal schema matches with different contracts stay silent.
	files = []ReviewContentItem{
		{Path: "docs/api.md", Content: "# API\n\n```json\n{\"id\":\"1\",\"name\":\"x\",\"kind\":\"y\"}\n```\n"},
		{Path: "contracts/a.schema.json", Content: `{"type":"object","required":["id","name","kind","status"],"properties":{"id":{"type":"string"},"name":{"type":"string"},"kind":{"type":"string"},"status":{"type":"string"}}}`},
		{Path: "contracts/b.schema.json", Content: `{"type":"object","required":["id","name","kind"],"properties":{"id":{"type":"string"},"name":{"type":"string"},"kind":{"type":"string"}}}`},
	}
	findings, _ = structureFindings(files, nil, true)
	if len(findings) != 0 {
		t.Fatalf("tied schema matches must stay silent, got: %s", structureTitles(findings))
	}
}

func TestStructureReviewFindingsPartialChecks(t *testing.T) {
	contents := []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\n## Setup\n\nSee [install](#instal). Each finding carries file, line, and evidence.\n\nOur planted fixture shows measured precision of 92%.\n"},
		{Path: "contracts/review-result.schema.json", Content: structureFindingSchema},
	}
	findings, citations, err := applyDeterministicStructureFindings(
		t.Context(), nil, citationStats{}, "open-test", contents, nil)
	if err != nil {
		t.Fatalf("apply structure findings: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected 2 review structure findings (same-line defects merge), got %d: %+v", len(findings), findings)
	}
	for _, finding := range findings {
		if !strings.HasPrefix(finding.Title, "Structure: ") {
			t.Fatalf("review structure title must be prefixed: %s", finding.Title)
		}
		if !finding.Validated || !finding.CitationVerified {
			t.Fatalf("review structure finding must be citation-verified: %+v", finding)
		}
	}
	if citations.Verified != 2 {
		t.Fatalf("expected 2 verified citations, got %+v", citations)
	}
}

func TestStructureReviewCleanTrapAndAuditExclusion(t *testing.T) {
	clean := []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\n## Setup\n\nSee [setup](#setup). Fixture results: planted set caught 46/50.\n"},
	}
	findings, _, err := applyDeterministicStructureFindings(
		t.Context(), nil, citationStats{}, "open-test", clean, nil)
	if err != nil {
		t.Fatalf("apply structure findings: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("clean review trap must stay silent, got %+v", findings)
	}

	// Audit jobs get structure findings from the audit pipeline with
	// the architecture category; the review path must not duplicate.
	defect := []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\nSee [install](#instal).\n"},
	}
	findings, _, err = applyDeterministicStructureFindings(
		t.Context(), nil, citationStats{}, "audit-0123456789abcdef01234567", defect, nil)
	if len(findings) != 0 {
		t.Fatalf("audit jobs must be excluded from review structure findings, got %+v", findings)
	}
	// The same defect in a review diff is reported.
	findings, _, err = applyDeterministicStructureFindings(
		t.Context(), nil, citationStats{}, "open-test", defect, nil)
	if len(findings) != 1 {
		t.Fatalf("review diff defect must be reported, got %+v", findings)
	}
}

func TestStructureWrappedQualifiedProseStaysClean(t *testing.T) {
	// Live E2E trap: the qualifier wraps onto the next line.
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\nEach finding carries severity and title, plus file,\nline, and evidence when the result provides them.\n"},
		{Path: "contracts/review-result.schema.json", Content: structureFindingSchema},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 0 {
		t.Fatalf("wrapped qualified prose must stay clean, got: %s", structureTitles(findings))
	}
	// Wrapped mandatory prose without a qualifier is still caught.
	files[0].Content = "# Demo\n\nEach finding carries file,\nline, and evidence.\n"
	findings, _ = structureFindings(files, nil, true)
	if len(findings) != 1 {
		t.Fatalf("wrapped mandatory prose must be caught, got: %s", structureTitles(findings))
	}
}
