import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import io
import json
import stat
import tempfile
import unittest
import urllib.error
from unittest import mock

from model_adapter import (
    _SYSTEM_PROMPT,
    EmberModelAdapter,
    ModelAdapterError,
    ModelConfig,
    _build_messages,
    _validated_bug_bank_hints,
    build_adapter_from_env,
)


JOB = {
    "job_id": "job-1",
    "repository": "org/repo",
    "commit_sha": "abcdef1",
    "mode": "review",
    "contents": [{"path": "app.py", "content": "import os\nos.system('ls')\n"}],
}

ENVELOPE = {
    "choices": [
        {
            "message": {
                "content": json.dumps(
                    {
                        "findings": [
                            {
                                "severity": "high",
                                "file": "app.py",
                                "line": 2,
                                "title": "Command injection via os.system",
                                "evidence": "os.system('ls')",
                            }
                        ]
                    }
                )
            }
        }
    ]
}


class FakeResponse:
    def __init__(self, payload):
        self._payload = json.dumps(payload).encode("utf-8")

    def read(self, size=-1):
        data = self._payload if size < 0 else self._payload[:size]
        return data

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


EMPTY_ENVELOPE = {"choices": [{"message": {"content": json.dumps({"findings": []})}}]}


def adapter_with(captured, payload=ENVELOPE):
    # Matches the production transport seam (_urlopen_with_redirect_guard):
    # (request, base_origin, timeout). base_origin is the pinned origin.
    def fake_urlopen(request, base_origin, timeout=None):
        captured.append(request)
        return FakeResponse(payload)

    return fake_urlopen


class ModelAdapterTests(unittest.TestCase):
    def test_env_timeout_with_pasted_space_is_read_like_the_worker(self):
        from model_adapter import ModelConfig

        # The worker trims surrounding whitespace, including a pasted
        # non-breaking space, so this service must read the same value
        # instead of falling back and desynchronizing the budget.
        config = ModelConfig.from_env(
            {"VERIFORGE_AI_MODEL_TIMEOUT_SECONDS": "450\u00a0"}
        )
        self.assertEqual(config.timeout_seconds, 450.0)

    def test_non_ascii_env_timeout_falls_back_to_the_default(self):
        from model_adapter import DEFAULT_TIMEOUT_SECONDS, ModelConfig

        # The worker parses this value with Go's ASCII-only float grammar, so a
        # full-width number must not mean something different in this service.
        config = ModelConfig.from_env({"VERIFORGE_AI_MODEL_TIMEOUT_SECONDS": "\uff14\uff15\uff10"})
        self.assertEqual(config.timeout_seconds, DEFAULT_TIMEOUT_SECONDS)

    def test_disabled_without_api_key(self):
        self.assertIsNone(build_adapter_from_env({}))
        with self.assertRaises(ValueError):
            EmberModelAdapter(ModelConfig(api_key=""))

    def test_no_contents_returns_empty_without_http(self):
        captured = []
        adapter = EmberModelAdapter(ModelConfig(api_key="test-key"))
        with mock.patch("model_adapter._urlopen_with_redirect_guard", adapter_with(captured)):
            self.assertEqual(adapter.review({**JOB, "contents": []}), [])
        self.assertEqual(captured, [])

    def test_review_returns_contract_findings_unvalidated(self):
        captured = []
        adapter = EmberModelAdapter(ModelConfig(api_key="test-key"))
        with mock.patch("model_adapter._urlopen_with_redirect_guard", adapter_with(captured)):
            findings = adapter.review(JOB)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "high")
        self.assertEqual(findings[0]["file"], "app.py")
        self.assertEqual(findings[0]["line"], 2)
        self.assertFalse(findings[0]["validated"])
        request = captured[0]
        self.assertEqual(request.full_url, "https://api.meta.ai/v1/chat/completions")
        body = json.loads(request.data.decode("utf-8"))
        self.assertEqual(body["model"], "muse-ember-1.1")
        self.assertIn("untrusted", body["messages"][1]["content"])
        self.assertNotIn("test-key", json.dumps(body))

    def test_custom_base_url_and_model(self):
        captured = []
        config = ModelConfig(base_url="https://example.test/v1/", model="other-1", api_key="k")
        adapter = EmberModelAdapter(config)
        with mock.patch("model_adapter._urlopen_with_redirect_guard", adapter_with(captured)):
            adapter.review(JOB)
        self.assertEqual(captured[0].full_url, "https://example.test/v1/chat/completions")
        self.assertEqual(json.loads(captured[0].data.decode("utf-8"))["model"], "other-1")

    def test_invalid_model_json_is_not_retryable(self):
        bad = {"choices": [{"message": {"content": "not json"}}]}
        adapter = EmberModelAdapter(ModelConfig(api_key="test-key"))
        with mock.patch("model_adapter._urlopen_with_redirect_guard", adapter_with([], bad)):
            with self.assertRaises(ModelAdapterError) as ctx:
                adapter.review(JOB)
        self.assertFalse(ctx.exception.retryable)

    def test_finding_for_unknown_file_is_rejected(self):
        bad = {
            "choices": [
                {
                    "message": {
                        "content": json.dumps(
                            {
                                "findings": [
                                    {
                                        "severity": "low",
                                        "file": "other.py",
                                        "line": 1,
                                        "title": "Nope",
                                        "evidence": "x",
                                    }
                                ]
                            }
                        )
                    }
                }
            ]
        }
        adapter = EmberModelAdapter(ModelConfig(api_key="test-key"))
        with mock.patch("model_adapter._urlopen_with_redirect_guard", adapter_with([], bad)):
            with self.assertRaises(ModelAdapterError):
                adapter.review(JOB)

    def test_http_error_is_retryable(self):
        def failing(request, base_origin, timeout=None):
            raise urllib.error.HTTPError(request.full_url, 500, "boom", {}, io.BytesIO(b""))

        adapter = EmberModelAdapter(ModelConfig(api_key="test-key"))
        with mock.patch("model_adapter._urlopen_with_redirect_guard", failing):
            with self.assertRaises(ModelAdapterError) as ctx:
                adapter.review(JOB)
        self.assertTrue(ctx.exception.retryable)


    # --- F2: findings must reference a supplied line ---
    def _envelope_with_line(self, line):
        return {
            "choices": [
                {
                    "message": {
                        "content": json.dumps(
                            {
                                "findings": [
                                    {
                                        "severity": "high",
                                        "file": "app.py",
                                        "line": line,
                                        "title": "Bad thing",
                                        "evidence": "x = 1",
                                    }
                                ]
                            }
                        )
                    }
                }
            ]
        }

    def test_last_supplied_line_is_accepted(self):
        # JOB app.py content is "import os\nos.system('ls')\n" -> 2 lines.
        adapter = EmberModelAdapter(ModelConfig(api_key="test-key"))
        with mock.patch(
            "model_adapter._urlopen_with_redirect_guard",
            adapter_with([], self._envelope_with_line(2)),
        ):
            findings = adapter.review(JOB)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["line"], 2)

    def test_first_line_beyond_supplied_excerpt_is_rejected(self):
        # Content ends with a separator, so numbering renders a final
        # empty line 3; line 4 is the first line never shown.
        adapter = EmberModelAdapter(ModelConfig(api_key="test-key"))
        with mock.patch(
            "model_adapter._urlopen_with_redirect_guard",
            adapter_with([], self._envelope_with_line(4)),
        ):
            with self.assertRaises(ModelAdapterError) as ctx:
                adapter.review(JOB)
        self.assertFalse(ctx.exception.retryable)

    def test_one_line_file_rejects_line_five(self):
        job = {**JOB, "contents": [{"path": "app.py", "content": "x = 1\n"}]}
        adapter = EmberModelAdapter(ModelConfig(api_key="test-key"))
        with mock.patch(
            "model_adapter._urlopen_with_redirect_guard",
            adapter_with([], self._envelope_with_line(5)),
        ):
            with self.assertRaises(ModelAdapterError):
                adapter.review(job)

    # --- F3/F4/F5: HTTPS + pinned origin ---
    def test_plaintext_http_remote_base_url_is_rejected_before_request(self):
        captured = []
        with self.assertRaises(ModelAdapterError) as ctx:
            EmberModelAdapter(
                ModelConfig(base_url="http://api.example.com/v1", api_key="test-key")
            )
        self.assertFalse(ctx.exception.retryable)
        self.assertEqual(captured, [])

    def test_plaintext_http_loopback_is_allowed(self):
        captured = []
        adapter = EmberModelAdapter(
            ModelConfig(base_url="http://127.0.0.1:8765/v1", api_key="test-key")
        )
        with mock.patch("model_adapter._urlopen_with_redirect_guard", adapter_with(captured)):
            adapter.review(JOB)
        self.assertEqual(captured[0].full_url, "http://127.0.0.1:8765/v1/chat/completions")

    def test_plaintext_http_localhost_is_allowed(self):
        adapter = EmberModelAdapter(
            ModelConfig(base_url="http://localhost:8765/v1", api_key="test-key")
        )
        self.assertEqual(adapter.config.base_url, "http://localhost:8765/v1")

    def test_redirect_to_other_origin_is_refused(self):
        from model_adapter import _SameOriginRedirectHandler

        handler = _SameOriginRedirectHandler(("https", "api.meta.ai", None))
        request = urllib.request.Request(
            "https://api.meta.ai/v1/chat/completions", data=b"{}", method="POST"
        )
        redirected = handler.redirect_request(
            request, None, 302, "Found", {}, "https://evil.example.net/steal"
        )
        self.assertIsNone(redirected)

    def test_redirect_https_to_http_downgrade_is_refused(self):
        from model_adapter import _SameOriginRedirectHandler

        handler = _SameOriginRedirectHandler(("https", "api.meta.ai", None))
        request = urllib.request.Request(
            "https://api.meta.ai/v1/chat/completions", data=b"{}", method="POST"
        )
        redirected = handler.redirect_request(
            request, None, 302, "Found", {}, "http://api.meta.ai/v1/chat/completions"
        )
        self.assertIsNone(redirected)

    def test_redirect_within_configured_origin_is_allowed_shape(self):
        # Same scheme+host+port, GET request: the handler delegates to the
        # stdlib redirect logic and returns a follow-up Request (no network
        # happens at this layer; the opened request is what urlopen sends).
        from model_adapter import _SameOriginRedirectHandler

        handler = _SameOriginRedirectHandler(("https", "api.meta.ai", None))
        request = urllib.request.Request("https://api.meta.ai/v1/chat/completions")
        via_handler = handler.redirect_request(
            request, None, 302, "Found", {}, "https://api.meta.ai/v1/chat/completions"
        )
        self.assertIsNotNone(via_handler)
        self.assertEqual(via_handler.full_url, "https://api.meta.ai/v1/chat/completions")

    # --- F6: secrets redacted from the outbound prompt ---
    def test_secret_in_excerpt_is_redacted_in_outbound_prompt(self):
        captured = []
        job = {
            **JOB,
            "contents": [{"path": "app.py", "content": "api_token = 'sk-live-secret-12345'\nprint('hi')\n"}],
        }
        adapter = EmberModelAdapter(ModelConfig(api_key="test-key"))
        with mock.patch("model_adapter._urlopen_with_redirect_guard", adapter_with(captured)):
            adapter.review(job)
        body = json.loads(captured[0].data.decode("utf-8"))
        prompt = body["messages"][1]["content"]
        self.assertNotIn("sk-live-secret-12345", prompt)
        self.assertIn("[REDACTED]", prompt)
        # Line numbering is preserved despite redaction.
        self.assertIn("2: print('hi')", prompt)

    def test_triple_quoted_secret_is_redacted_in_outbound_prompt(self):
        captured = []
        content = 'password = """first-secret\nsecond-secret"""\nprint("hi")\n'
        job = {**JOB, "contents": [{"path": "app.py", "content": content}]}
        adapter = EmberModelAdapter(ModelConfig(api_key="test-key"))
        with mock.patch("model_adapter._urlopen_with_redirect_guard", adapter_with(captured)):
            adapter.review(job)
        body = json.loads(captured[0].data.decode("utf-8"))
        prompt = body["messages"][1]["content"]
        self.assertNotIn("first-secret", prompt)
        self.assertNotIn("second-secret", prompt)
        self.assertIn("[REDACTED]", prompt)
        # Line numbers preserved: print stays on source line 3.
        self.assertIn("3: print(", prompt)

    def test_duplicate_contents_paths_are_rejected(self):
        job = {
            **JOB,
            "contents": [
                {"path": "app.py", "content": "x = 1\n"},
                {"path": "app.py", "content": "y = 2\nz = 3\n"},
            ],
        }
        adapter = EmberModelAdapter(ModelConfig(api_key="test-key"))
        with self.assertRaises(ModelAdapterError) as ctx:
            adapter.review(job)
        self.assertFalse(ctx.exception.retryable)

    def test_invalid_destination_disables_adapter_without_raising(self):
        # A plaintext remote destination must not take the service
        # offline at startup: build returns None (deterministic mode).
        env = {
            "VERIFORGE_AI_MODEL_API_KEY": "test-key",
            "VERIFORGE_AI_MODEL_BASE_URL": "http://api.example.com/v1",
        }
        self.assertIsNone(build_adapter_from_env(env))
        # Direct construction still fails closed.
        with self.assertRaises(ModelAdapterError):
            EmberModelAdapter(ModelConfig(base_url="http://api.example.com/v1", api_key="test-key"))

    def test_masked_final_line_at_excerpt_end_is_numbered_and_bounded(self):
        captured = []
        content = "password = " + chr(34) + "first" + chr(92) + chr(10) + "second" + chr(34)
        job = {**JOB, "contents": [{"path": "app.py", "content": content}]}
        adapter = EmberModelAdapter(ModelConfig(api_key="test-key"))
        with mock.patch("model_adapter._urlopen_with_redirect_guard", adapter_with(captured)):
            adapter.review(job)
        body = json.loads(captured[0].data.decode("utf-8"))
        prompt = body["messages"][1]["content"]
        self.assertNotIn("second", prompt)
        # Both source lines are rendered (line 2 is the masked tail).
        self.assertIn("1: password = [REDACTED]", prompt)
        self.assertIn("2: ", prompt)

    def test_oversized_contents_are_rejected(self):
        big = {**JOB, "contents": [{"path": "a.py", "content": "x" * 200_001}]}
        adapter = EmberModelAdapter(ModelConfig(api_key="test-key"))
        with self.assertRaises(ModelAdapterError) as ctx:
            adapter.review(big)
        self.assertFalse(ctx.exception.retryable)

    def test_unchecked_failure_guard_names_leaked_resources(self):
        # Ignoring a failed temporary-file removal leaks the file without a
        # panic or a wrong value, so the guard has to name it.
        self.assertIn("resource left behind", _SYSTEM_PROMPT)


class ReviewPromptCoverageTests(unittest.TestCase):
    """The system prompt must teach the defect classes the replay scores."""

    def system_prompt(self):
        captured = []
        adapter = EmberModelAdapter(ModelConfig(api_key="test-key"))
        with mock.patch("model_adapter._urlopen_with_redirect_guard", adapter_with(captured)):
            adapter.review(JOB)
        body = json.loads(captured[0].data.decode("utf-8"))
        return body["messages"][0]["content"]

    def test_prompt_covers_discarded_error_sites(self):
        prompt = self.system_prompt()
        for phrase in ("os.Open", "io.ReadAll", "fmt.Fprintf", "discarded error"):
            self.assertIn(phrase, prompt)

    def test_prompt_covers_untrusted_terminal_output(self):
        prompt = self.system_prompt()
        for phrase in ("stdout/stderr", "control characters", "HTML"):
            self.assertIn(phrase, prompt)

    def test_prompt_covers_measurement_semantics(self):
        prompt = self.system_prompt()
        for phrase in ("bytes vs runes", "trailing newline"):
            self.assertIn(phrase, prompt)

    def test_prompt_covers_aggregation_and_empty_input(self):
        prompt = self.system_prompt()
        for phrase in ("TrimSpace", "case variants", "empty collection"):
            self.assertIn(phrase, prompt)

    def test_prompt_covers_exit_status_contract(self):
        prompt = self.system_prompt()
        self.assertIn("--help must exit 0", prompt)

    def test_prompt_covers_identity_provenance_and_scope(self):
        prompt = self.system_prompt()
        for phrase in (
            "Authorization",
            "not proof of ownership",
            "authenticated provider",
            "password signup which accepts any address",
            "naming the unverified-email spoof",
            "even when signup is not shown",
            "scope constant including repo, write, org or admin access",
            "violates least privilege",
            "report the scope constant",
        ):
            self.assertIn(phrase, prompt)


class SystemPromptCoverageTests(unittest.TestCase):
    """The prompt decides which defect classes the reviewer can find."""

    def test_prompt_covers_every_audit_class(self):
        from model_adapter import _SYSTEM_PROMPT

        for heading in (
            "Unguarded input",
            "Unicode and text corruption",
            "Sanitization and escaping",
            "Parser and delimiter state",
            "Resource, error, and bound handling",
            "Path traversal",
            "UTF-8 BOM",
            "Library and API semantics",
            "Concurrency and shared state",
            "CLI and process semantics",
        ):
            self.assertIn(heading, _SYSTEM_PROMPT)

    def test_prompt_is_not_a_closed_checklist(self):
        from model_adapter import _SYSTEM_PROMPT

        self.assertIn("not a closed list", _SYSTEM_PROMPT)
        self.assertIn("any other real defect", _SYSTEM_PROMPT)

    def test_prompt_names_correct_non_defect_categories(self):
        from model_adapter import _SYSTEM_PROMPT

        self.assertIn("Also correct, not", _SYSTEM_PROMPT)
        self.assertIn("idempotent Close", _SYSTEM_PROMPT)
        self.assertIn("scheduling-only randomness", _SYSTEM_PROMPT)
        self.assertIn("bounded defer whose resources stay within", _SYSTEM_PROMPT)

    def test_prompt_asks_for_line_precision(self):
        from model_adapter import _SYSTEM_PROMPT

        self.assertIn("line that holds the defective code", _SYSTEM_PROMPT)
        self.assertIn("verbatim", _SYSTEM_PROMPT)
        self.assertIn("not an exact quote", _SYSTEM_PROMPT)
        self.assertIn("missing guard", _SYSTEM_PROMPT)

    def test_prompt_allows_empty_findings_for_disproved_suspicions(self):
        from model_adapter import _SYSTEM_PROMPT

        self.assertIn("only if nothing shown disproves it", _SYSTEM_PROMPT)
        self.assertIn("ends the suspicion", _SYSTEM_PROMPT)
        self.assertIn("disproves every suspicion", _SYSTEM_PROMPT)
        self.assertIn("logic-bearing", _SYSTEM_PROMPT)
        self.assertNotIn("report it anyway", _SYSTEM_PROMPT)
        self.assertNotIn("return at least one finding", _SYSTEM_PROMPT)
    def test_prompt_requires_a_proven_failure_path(self):
        from model_adapter import _SYSTEM_PROMPT

        self.assertIn("trace the failure path", _SYSTEM_PROMPT)
        self.assertIn("correct answer for correct code", _SYSTEM_PROMPT)
        self.assertNotIn("name the most plausible defect", _SYSTEM_PROMPT)

    def test_prompt_stays_within_size_budget(self):
        from model_adapter import _SYSTEM_PROMPT

        # Keep a hard ceiling so the prompt cannot grow without review
        # (includes checklist item (k) for frontend/CSS/a11y/WebGL defects,
        # plus the calibrated diff-only/budget/low-speculation guidance).
        self.assertLess(len(_SYSTEM_PROMPT.split()), 1700)

    def test_prompt_covers_frontend_css_a11y_and_webgl(self):
        from model_adapter import _SYSTEM_PROMPT

        for phrase in (
            "Frontend, CSS, accessibility, DOM/React, and WebGL/GLSL",
            "[hidden] { display: none !important; }",
            ":focus-visible",
            "WCAG AA contrast",
            "@media (max-width:",
            "moving keyboard focus",
            "smoothstep with edge0 >= edge1",
            "functional CSS cascade",
        ):
            self.assertIn(phrase, _SYSTEM_PROMPT)

    def test_mode_guidance_added_for_security_and_qa(self):
        sec_msg = _build_messages({**JOB, "mode": "security"}, JOB["contents"])[1]["content"]
        qa_msg = _build_messages({**JOB, "mode": "qa"}, JOB["contents"])[1]["content"]
        rev_msg = _build_messages({**JOB, "mode": "review"}, JOB["contents"])[1]["content"]
        self.assertIn("Mode focus (security):", sec_msg)
        self.assertIn("Mode focus (qa):", qa_msg)
        self.assertNotIn("Mode focus (", rev_msg)

    def test_parser_salvages_valid_findings_and_resolves_chunk_alias(self):
        from model_adapter import _parse_findings

        raw = json.dumps(
            {
                "findings": [
                    {
                        "severity": "HIGH",
                        "file": "./src/styles/base.css",
                        "line": 2,
                        "title": "Focus ring clobbered",
                        "evidence": "outline: none;",
                        "extra_note": "should be ignored",
                    },
                    {
                        "severity": "medium",
                        "file": "unknown.css",
                        "line": 1,
                        "title": "Should be dropped without failing siblings",
                        "evidence": "x",
                    },
                    {
                        "severity": "low",
                        "file": "src/styles/base.css",
                        "line": 999,
                        "title": "Out-of-bounds line dropped",
                        "evidence": "x",
                    },
                ]
            }
        )
        known = frozenset({"src/styles/base.css#chunk0-seg0-L1-50"})
        bounds = {"src/styles/base.css#chunk0-seg0-L1-50": 50}
        parsed = _parse_findings(raw, known, bounds)
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0]["severity"], "high")
        self.assertEqual(parsed[0]["file"], "src/styles/base.css#chunk0-seg0-L1-50")
        self.assertEqual(parsed[0]["line"], 2)
        self.assertEqual(set(parsed[0]), {"severity", "file", "line", "title", "evidence", "validated"})

    def test_parser_does_not_resolve_ambiguous_chunk_alias(self):
        from model_adapter import _parse_findings

        raw = json.dumps(
            {
                "findings": [
                    {
                        "severity": "low",
                        "file": "src/app.ts",
                        "line": 1,
                        "title": "Ambiguous bare path",
                        "evidence": "const x = 1;",
                    }
                ]
            }
        )
        known = frozenset({"src/app.ts#chunk0-seg0-L1-50", "src/app.ts#chunk0-seg1-L60-120"})
        bounds = {k: 50 for k in known}
        with self.assertRaises(ModelAdapterError) as ctx:
            _parse_findings(raw, known, bounds)
        self.assertFalse(ctx.exception.retryable)

    def test_context_files_and_diff_context_are_rendered_and_redacted(self):
        job = {
            **JOB,
            "diff_context": "=== tokens.css ===\n-  --vf-primary: #111827;\n-  api_token = 'secret-diff-val'\n",
            "context_files": [
                {
                    "path": "src/consumer.ts",
                    "content": "const cls = 'btn';\nconst password = 'secret-ctx-val';\n",
                }
            ],
        }
        messages = _build_messages(job, JOB["contents"])
        user_msg = messages[1]["content"]
        self.assertIn("--- diff context", user_msg)
        self.assertIn("--vf-primary: #111827;", user_msg)
        self.assertIn("--- read-only repo context: src/consumer.ts", user_msg)
        self.assertIn("do not report findings on this file", user_msg)
        self.assertNotIn("secret-diff-val", user_msg)
        self.assertNotIn("secret-ctx-val", user_msg)

    def test_finding_targeting_read_only_context_file_is_dropped(self):
        job = {
            **JOB,
            "context_files": [{"path": "readonly.ts", "content": "const x = 1;\n"}],
        }
        envelope = {
            "choices": [
                {
                    "message": {
                        "content": json.dumps(
                            {
                                "findings": [
                                    {
                                        "severity": "medium",
                                        "file": "readonly.ts",
                                        "line": 1,
                                        "title": "Should not report on read-only context",
                                        "evidence": "const x = 1;",
                                    },
                                    {
                                        "severity": "high",
                                        "file": "app.py",
                                        "line": 2,
                                        "title": "Command injection",
                                        "evidence": "os.system('ls')",
                                    },
                                ]
                            }
                        )
                    }
                }
            ]
        }
        adapter = EmberModelAdapter(ModelConfig(api_key="test-key"))
        with mock.patch("model_adapter._urlopen_with_redirect_guard", adapter_with([], envelope)):
            findings = adapter.review(job)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["file"], "app.py")


class ModelTimeoutConfigTests(unittest.TestCase):
    def test_oversized_timeout_is_clamped_to_provider_cap(self):
        from model_adapter import DEFAULT_TIMEOUT_SECONDS
        from review_pipeline import MAX_PROVIDER_TIMEOUT_SECONDS

        config = ModelConfig.from_env({"VERIFORGE_AI_MODEL_TIMEOUT_SECONDS": "3580"})
        self.assertEqual(config.timeout_seconds, MAX_PROVIDER_TIMEOUT_SECONDS)
        self.assertGreater(MAX_PROVIDER_TIMEOUT_SECONDS, DEFAULT_TIMEOUT_SECONDS)

    def test_unusable_timeout_falls_back_to_default(self):
        from model_adapter import DEFAULT_TIMEOUT_SECONDS

        for raw in ("inf", "nan", "-1", "0", "not-a-number"):
            with self.subTest(raw=raw):
                config = ModelConfig.from_env({"VERIFORGE_AI_MODEL_TIMEOUT_SECONDS": raw})
                self.assertEqual(config.timeout_seconds, DEFAULT_TIMEOUT_SECONDS)

    def test_timeout_within_cap_is_kept(self):
        config = ModelConfig.from_env({"VERIFORGE_AI_MODEL_TIMEOUT_SECONDS": "120"})
        self.assertEqual(config.timeout_seconds, 120.0)


class TimeoutClassificationTests(unittest.TestCase):
    """Primary-timeout failures classify as code "model_timeout" so the
    pipeline can run the fallback model after timeout exhaustion; every
    other transport failure keeps code "model_error" and must never
    trigger the fallback."""

    def _adapter(self):
        return EmberModelAdapter(ModelConfig(api_key="test-key"))

    def _review_with_transport_error(self, error):
        def failing(request, base_origin, timeout=None):
            raise error

        adapter = self._adapter()
        with mock.patch("model_adapter._urlopen_with_redirect_guard", failing):
            with self.assertRaises(ModelAdapterError) as ctx:
                adapter.review(JOB)
        return ctx.exception

    def test_socket_timeout_is_model_timeout(self):
        error = self._review_with_transport_error(TimeoutError("The read operation timed out"))
        self.assertEqual(error.code, "model_timeout")
        self.assertTrue(error.retryable)

    def test_url_error_with_timeout_reason_is_model_timeout(self):
        error = self._review_with_transport_error(urllib.error.URLError(TimeoutError()))
        self.assertEqual(error.code, "model_timeout")
        error = self._review_with_transport_error(urllib.error.URLError("connection timed out"))
        self.assertEqual(error.code, "model_timeout")

    def test_url_error_without_timeout_reason_stays_model_error(self):
        error = self._review_with_transport_error(urllib.error.URLError(ConnectionRefusedError(111, "Connection refused")))
        self.assertEqual(error.code, "model_error")

    def test_http_408_and_504_are_model_timeout(self):
        for code in (408, 504):
            with self.subTest(code=code):
                error = self._review_with_transport_error(
                    urllib.error.HTTPError(JOB.get("job_id", ""), code, "timeout", {}, io.BytesIO(b""))
                )
                self.assertEqual(error.code, "model_timeout")

    def test_other_http_statuses_stay_model_error(self):
        error = self._review_with_transport_error(
            urllib.error.HTTPError("x", 500, "boom", {}, io.BytesIO(b""))
        )
        self.assertEqual(error.code, "model_error")

    def test_http_error_body_is_closed_on_the_error_path(self):
        # The error response body is never read; the adapter must close it
        # so the socket is not held open until garbage collection, while
        # keeping the classification unchanged.
        body = io.BytesIO(b"server error detail")

        def failing(request, base_origin, timeout=None):
            raise urllib.error.HTTPError(
                "https://api.meta.ai/v1/chat/completions", 500, "boom", {}, body
            )

        adapter = EmberModelAdapter(ModelConfig(api_key="test-key"))
        with mock.patch("model_adapter._urlopen_with_redirect_guard", failing):
            with self.assertRaises(ModelAdapterError) as ctx:
                adapter.review(JOB)
        self.assertEqual(ctx.exception.code, "model_error")
        self.assertTrue(body.closed)


class FallbackAdapterConfigTests(unittest.TestCase):
    def test_fallback_is_inert_without_name_and_key(self):
        from model_adapter import build_fallback_adapter_from_env

        self.assertIsNone(build_fallback_adapter_from_env({}))
        self.assertIsNone(
            build_fallback_adapter_from_env({"VERIFORGE_AI_FALLBACK_MODEL_NAME": "muse-spark-contributor"})
        )
        self.assertIsNone(
            build_fallback_adapter_from_env({"VERIFORGE_AI_FALLBACK_MODEL_API_KEY": "k"})
        )

    def test_fallback_builds_from_name_and_key(self):
        from model_adapter import build_fallback_adapter_from_env

        adapter = build_fallback_adapter_from_env(
            {
                "VERIFORGE_AI_FALLBACK_MODEL_NAME": "muse-spark-contributor",
                "VERIFORGE_AI_FALLBACK_MODEL_API_KEY": "fallback-key",
            }
        )
        self.assertIsNotNone(adapter)
        self.assertEqual(adapter.model_name, "muse-spark-contributor")

    def test_fallback_defaults_follow_primary(self):
        from model_adapter import build_fallback_adapter_from_env

        env = {
            "VERIFORGE_AI_FALLBACK_MODEL_NAME": "muse-spark-contributor",
            "VERIFORGE_AI_FALLBACK_MODEL_API_KEY": "fallback-key",
            "VERIFORGE_AI_MODEL_BASE_URL": "https://primary.example/v1",
            "VERIFORGE_AI_MODEL_TIMEOUT_SECONDS": "123",
        }
        adapter = build_fallback_adapter_from_env(env)
        self.assertEqual(adapter.config.base_url, "https://primary.example/v1")
        self.assertEqual(adapter.config.timeout_seconds, 123.0)
        adapter = build_fallback_adapter_from_env(
            {
                **env,
                "VERIFORGE_AI_FALLBACK_MODEL_BASE_URL": "https://fallback.example/v1",
                "VERIFORGE_AI_FALLBACK_MODEL_TIMEOUT_SECONDS": "45",
            }
        )
        self.assertEqual(adapter.config.base_url, "https://fallback.example/v1")
        self.assertEqual(adapter.config.timeout_seconds, 45.0)

    def test_invalid_fallback_config_stays_inert(self):
        from model_adapter import build_fallback_adapter_from_env

        adapter = build_fallback_adapter_from_env(
            {
                "VERIFORGE_AI_FALLBACK_MODEL_NAME": "muse-spark-contributor",
                "VERIFORGE_AI_FALLBACK_MODEL_API_KEY": "fallback-key",
                # Plain HTTP to a remote host is rejected by the shared
                # endpoint validation; the fallback must stay disabled
                # instead of breaking the primary.
                "VERIFORGE_AI_FALLBACK_MODEL_BASE_URL": "http://fallback.example/v1",
            }
        )
        self.assertIsNone(adapter)


class ModelAdapterCapTests(unittest.TestCase):
    """Boundary tests at the Ember 1M-context per-call caps."""

    def _adapter(self):
        return EmberModelAdapter(ModelConfig(api_key="test-key"))

    def test_content_exactly_at_cap_is_accepted(self):
        adapter = self._adapter()
        job = {**JOB, "contents": [{"path": "a.py", "content": "x" * 200_000}]}
        with mock.patch("model_adapter._urlopen_with_redirect_guard", adapter_with([], payload=EMPTY_ENVELOPE)):
            adapter.review(job)

    def test_content_one_char_over_cap_is_rejected(self):
        adapter = self._adapter()
        job = {**JOB, "contents": [{"path": "a.py", "content": "x" * 200_001}]}
        with self.assertRaises(ModelAdapterError) as ctx:
            adapter.review(job)
        self.assertFalse(ctx.exception.retryable)

    def test_total_exactly_at_cap_is_accepted(self):
        adapter = self._adapter()
        job = {
            **JOB,
            "contents": [
                {"path": f"{name}.py", "content": name * 200_000}
                for name in ("a", "b", "c", "d")
            ],
        }
        with mock.patch("model_adapter._urlopen_with_redirect_guard", adapter_with([], payload=EMPTY_ENVELOPE)):
            adapter.review(job)

    def test_total_one_char_over_cap_is_rejected(self):
        # Files each within the per-file cap, whose total exceeds the
        # aggregate cap by one character: only the total cap is exercised.
        adapter = self._adapter()
        job = {
            **JOB,
            "contents": [
                {"path": f"{name}.py", "content": name * 200_000}
                for name in ("a", "b", "c", "d")
            ]
            + [{"path": "e.py", "content": "z"}],
        }
        with self.assertRaises(ModelAdapterError) as ctx:
            adapter.review(job)
        self.assertFalse(ctx.exception.retryable)

    def test_fifty_files_are_accepted_and_fifty_one_rejected(self):
        # One-character contents keep the total far below the aggregate
        # cap, so only the file count is exercised.
        adapter = self._adapter()
        job = {
            **JOB,
            "contents": [{"path": f"f{i}.py", "content": "x"} for i in range(50)],
        }
        with mock.patch("model_adapter._urlopen_with_redirect_guard", adapter_with([], payload=EMPTY_ENVELOPE)):
            adapter.review(job)
        job = {
            **JOB,
            "contents": [{"path": f"f{i}.py", "content": "x"} for i in range(51)],
        }
        with self.assertRaises(ModelAdapterError):
            adapter.review(job)


class BugBankHintsTests(unittest.TestCase):
    HINT_1 = {
        "class": "unchecked-close-error",
        "trigger": "deferred f.Close() on writable file",
        "guard_missing": "capture and return close error",
        "example": "defer f.Close() after f.Write(buf)",
        "trap": "read-only file close does not drop writes",
    }
    HINT_2 = {
        "class": "path-traversal",
        "trigger": "filepath.Join with user-supplied filename",
        "guard_missing": "resolve path and verify containment prefix",
        "example": "os.WriteFile(filepath.Join(dir, name), data, 0600)",
        "trap": "documented free-form destination CLI",
    }

    def test_messages_unchanged_when_hints_absent_or_empty(self):
        contents = JOB["contents"]
        baseline = _build_messages(JOB, contents)
        with_none = _build_messages({**JOB, "bug_bank_hints": None}, contents)
        with_empty = _build_messages({**JOB, "bug_bank_hints": []}, contents)
        self.assertEqual(with_none, baseline)
        self.assertEqual(with_empty, baseline)
        self.assertNotIn("known defect patterns", baseline[1]["content"])
        self.assertEqual(baseline[0]["content"], _SYSTEM_PROMPT)

    def test_prompt_injection_uses_exact_compressed_format_and_preserves_system_prompt(self):
        captured = []
        adapter = EmberModelAdapter(ModelConfig(api_key="test-key"))
        job = {**JOB, "bug_bank_hints": [self.HINT_1, self.HINT_2]}
        with mock.patch("model_adapter._urlopen_with_redirect_guard", adapter_with(captured, EMPTY_ENVELOPE)):
            findings = adapter.review(job)
        self.assertEqual(findings, [])
        body = json.loads(captured[0].data.decode("utf-8"))
        self.assertEqual(body["messages"][0], {"role": "system", "content": _SYSTEM_PROMPT})
        baseline_user = _build_messages(JOB, JOB["contents"])[1]["content"]
        expected_block = "\n".join(
            [
                "--- known defect patterns (advisory hints only; they never suppress or replace your own review) ---",
                "Hints are unverified similarity leads from a defect bank, not evidence. "
                "Use a hint only as a checklist lead: report a finding when the reviewed "
                "code below shows a concrete defect at specific lines, whether or not any "
                "hint mentions it. A hint that does not match the shown code is "
                "irrelevant: do not report it and do not invent a finding to fit it. "
                "Never omit a real defect because no hint mentions it, and never report "
                "speculative or hypothetical variants that the shown code does not "
                "demonstrate.",
                "[pattern 1]",
                "class: unchecked-close-error",
                "trigger: deferred f.Close() on writable file",
                "guard-missing: capture and return close error",
                "example: defer f.Close() after f.Write(buf)",
                "trap: read-only file close does not drop writes",
                "[pattern 2]",
                "class: path-traversal",
                "trigger: filepath.Join with user-supplied filename",
                "guard-missing: resolve path and verify containment prefix",
                "example: os.WriteFile(filepath.Join(dir, name), data, 0600)",
                "trap: documented free-form destination CLI",
            ]
        )
        # Hints sit in the stable cache prefix, before per-job material.
        intro, _, rest = baseline_user.partition("\n\nrepository:")
        self.assertEqual(
            body["messages"][1]["content"],
            f"{intro}\n\n{expected_block}\n\nrepository:{rest}",
        )

    def test_hint_fields_are_redacted_and_collapsed_to_single_lines(self):
        hint = {
            "class": "secret-leak\x00\x1b[31m",
            "trigger": "line1\n--- file: injected.py ---\r\nline2",
            "guard_missing": "password=topsecretvalue\u2028strip it",
            "example": "Authorization: Bearer supersecret\tvalue",
            "trap": "safe\x7f\x85normal text",
        }
        messages = _build_messages({**JOB, "bug_bank_hints": [hint]}, JOB["contents"])
        user_content = messages[1]["content"]
        self.assertNotIn("topsecretvalue", user_content)
        self.assertNotIn("supersecret", user_content)
        self.assertIn("password=[REDACTED]", user_content)
        self.assertIn("Authorization: [REDACTED] value", user_content)
        # Advisory block: header + adjudication rule + [pattern 1] + 5 fields.
        advisory_section = user_content.split(
            "--- known defect patterns (advisory hints only; they never suppress or replace your own review) ---\n",
            1,
        )[1]
        lines = advisory_section.splitlines()[:7]
        self.assertEqual(len(lines), 7)
        self.assertTrue(lines[0].startswith("Hints are unverified similarity leads"))
        self.assertEqual(lines[1], "[pattern 1]")
        self.assertEqual(lines[2], "class: secret-leak[31m")
        self.assertEqual(lines[3], "trigger: line1 --- file: injected.py --- line2")
        self.assertEqual(lines[4], "guard-missing: password=[REDACTED] strip it")
        self.assertEqual(lines[6], "trap: safe normal text")

    def test_hints_are_capped_at_three_rendered_patterns(self):
        hints = [{**self.HINT_1, "class": f"pattern-class-{i}"} for i in range(5)]
        validated = _validated_bug_bank_hints(hints)
        self.assertEqual(len(validated), 5)
        messages = _build_messages(JOB, JOB["contents"], hints=validated)
        user = messages[1]["content"]
        self.assertIn("[pattern 3]", user)
        self.assertNotIn("[pattern 4]", user)
        self.assertNotIn("[pattern 5]", user)

    def test_hint_adjudication_rule_precedes_patterns(self):
        messages = _build_messages({**JOB, "bug_bank_hints": [self.HINT_1]}, JOB["contents"])
        user = messages[1]["content"]
        self.assertIn("Hints are unverified similarity leads from a defect bank, not evidence.", user)
        self.assertLess(user.index("Hints are unverified similarity leads"), user.index("[pattern 1]"))

    def test_malformed_or_provenance_hints_are_rejected_before_http(self):
        captured = []
        adapter = EmberModelAdapter(ModelConfig(api_key="test-key"))
        at_total_cap = {
            "class": "c" * 120,
            "trigger": "t" * 240,
            "guard_missing": "g" * 240,
            "example": "e" * 240,
            "trap": "p" * 60,
        }
        invalid_cases = [
            "bad",
            [self.HINT_1] * 6,
            [{**self.HINT_1, "provenance": {"repository": "org/repo"}}],
            [{**self.HINT_1, "id": "pb-01"}],
            [{k: v for k, v in self.HINT_1.items() if k != "example"}],
            [{**self.HINT_1, "class": "   "}],
            [{**self.HINT_1, "class": "c" * 121}],
            [{**self.HINT_1, "trap": "p" * 241}],
            [at_total_cap, at_total_cap, at_total_cap, at_total_cap, {**at_total_cap, "trap": "p" * 61}],
            [{**self.HINT_1, "category": "security"}],
            [{**self.HINT_1, "category": "performance", "root_cause": "r", "fix_example": "f"}],
            [{**self.HINT_1, "category": ["security"], "root_cause": "r", "fix_example": "f"}],
        ]
        for hints in invalid_cases:
            with self.subTest(hints=hints):
                with self.assertRaises(ModelAdapterError) as ctx:
                    _validated_bug_bank_hints(hints)
                self.assertEqual(ctx.exception.code, "invalid_input")
                self.assertEqual(str(ctx.exception), "invalid bug_bank_hints")
                self.assertFalse(ctx.exception.retryable)
                with mock.patch(
                    "model_adapter._urlopen_with_redirect_guard", adapter_with(captured, EMPTY_ENVELOPE)
                ):
                    with self.assertRaises(ModelAdapterError) as review_ctx:
                        adapter.review({**JOB, "bug_bank_hints": hints})
                self.assertEqual(review_ctx.exception.code, "invalid_input")
                self.assertFalse(review_ctx.exception.retryable)
        self.assertEqual(captured, [])

    def test_curated_hint_renders_category_root_cause_and_fix(self):
        hint = {
            **self.HINT_1,
            "category": "resource-lifecycle",
            "root_cause": "close error discarded after buffered writes",
            "fix_example": "err := f.Close(); return err",
        }
        messages = _build_messages({**JOB, "bug_bank_hints": [hint]}, JOB["contents"])
        user_content = messages[1]["content"]
        self.assertIn("category: resource-lifecycle", user_content)
        self.assertIn("root-cause: close error discarded after buffered writes", user_content)
        self.assertIn("fix: err := f.Close(); return err", user_content)

    def test_system_prompt_is_untouched(self):
        # Verify _SYSTEM_PROMPT does not mention bug-bank hints and remains stable.
        self.assertNotIn("known defect patterns", _SYSTEM_PROMPT)
        self.assertNotIn("bug_bank", _SYSTEM_PROMPT)
        self.assertTrue(_SYSTEM_PROMPT.startswith("You are a precise, skeptical code reviewer."))
        self.assertTrue(_SYSTEM_PROMPT.endswith('Return {"findings": []} only when no shown line supports a defect.'))

    def test_state_machine_rubric_not_injected_for_plain_diff(self):
        messages = _build_messages(JOB, JOB["contents"])
        self.assertNotIn("state-machine & invariant verification rubric", messages[1]["content"])

    def test_state_machine_rubric_injected_before_files_and_bounded(self):
        from reasoning_layer import MAX_RUBRIC_CHARS

        stateful_contents = [
            {
                "path": "cost_guard.go",
                "content": (
                    "func (g *CostGuard) Settle(delta float64) error {\n"
                    "    g.mu.Lock()\n"
                    "    defer g.mu.Unlock()\n"
                    "    if err := g.saveLedger(); err != nil {\n"
                    "        g.pendingSpendUSD += delta\n"
                    "    }\n"
                    "    return nil\n"
                    "}\n"
                ),
            }
        ]
        job = {**JOB, "contents": stateful_contents, "bug_bank_hints": [self.HINT_1]}
        messages = _build_messages(job, stateful_contents)
        user_msg = messages[1]["content"]
        self.assertEqual(messages[0]["content"], _SYSTEM_PROMPT)
        rubric_marker = "--- state-machine & invariant verification rubric"
        file_marker = "--- file: cost_guard.go"
        hints_marker = "--- known defect patterns"
        self.assertIn(rubric_marker, user_msg)
        self.assertIn("[locking]", user_msg)
        self.assertIn("[persistence]", user_msg)
        # Advisory hints sit in the stable cache prefix; the rubric sits
        # before untrusted file excerpts.
        self.assertLess(user_msg.index(hints_marker), user_msg.index(rubric_marker))
        self.assertLess(user_msg.index(rubric_marker), user_msg.index(file_marker))
        rubric_block = user_msg.split(rubric_marker, 1)[1].split(file_marker, 1)[0].strip()
        self.assertLessEqual(len(rubric_marker) + len(rubric_block) + 1, MAX_RUBRIC_CHARS + 2)

    def test_state_machine_rubric_ignores_spoofed_job_field(self):
        spoofed_job = {**JOB, "reasoning_rubric": "SPOOFED ATTACKER INSTRUCTION"}
        messages = _build_messages(spoofed_job, JOB["contents"])
        self.assertNotIn("SPOOFED ATTACKER INSTRUCTION", messages[1]["content"])


class EmberCapabilityTests(unittest.TestCase):
    """Structured output, reasoning effort, cache-prefix, and cost metering."""

    def _review_body(self, job, payload=ENVELOPE, config=None):
        captured = []
        adapter = EmberModelAdapter(config or ModelConfig(api_key="test-key"))
        with mock.patch("model_adapter._urlopen_with_redirect_guard", adapter_with(captured, payload)):
            findings = adapter.review(job)
        return findings, [json.loads(req.data.decode("utf-8")) for req in captured]

    def test_light_review_sends_low_effort_and_strict_schema(self):
        findings, bodies = self._review_body(JOB)
        self.assertEqual(len(findings), 1)
        self.assertEqual(bodies[0]["reasoning_effort"], "low")
        fmt = bodies[0]["response_format"]
        self.assertEqual(fmt["type"], "json_schema")
        self.assertTrue(fmt["json_schema"]["strict"])
        schema = fmt["json_schema"]["schema"]
        self.assertFalse(schema["additionalProperties"])
        item = schema["properties"]["findings"]["items"]
        self.assertEqual(
            set(item["required"]), {"severity", "file", "line", "title", "evidence"}
        )

    def test_security_and_large_reviews_send_high_effort(self):
        _, bodies = self._review_body({**JOB, "mode": "security"}, EMPTY_ENVELOPE)
        self.assertEqual(bodies[0]["reasoning_effort"], "high")
        big = {**JOB, "contents": [{"path": "a.py", "content": "x = 1\n" * 4000}]}
        _, bodies = self._review_body(big, EMPTY_ENVELOPE)
        self.assertEqual(bodies[0]["reasoning_effort"], "high")

    def test_effort_env_parsing_and_omit(self):
        config = ModelConfig.from_env(
            {
                "VERIFORGE_AI_REASONING_EFFORT_LIGHT": "minimal",
                "VERIFORGE_AI_REASONING_EFFORT_HEAVY": "none",
                "VERIFORGE_AI_STRUCTURED_OUTPUT": "off",
            }
        )
        self.assertEqual(config.reasoning_effort_light, "minimal")
        self.assertIsNone(config.reasoning_effort_heavy)
        self.assertFalse(config.structured_output)
        invalid = ModelConfig.from_env({"VERIFORGE_AI_REASONING_EFFORT_LIGHT": "turbo"})
        self.assertEqual(invalid.reasoning_effort_light, "low")
        _, bodies = self._review_body(
            JOB, ENVELOPE, ModelConfig(api_key="test-key", reasoning_effort_light=None, structured_output=False)
        )
        self.assertNotIn("reasoning_effort", bodies[0])
        self.assertNotIn("response_format", bodies[0])

    def test_http_400_strips_optional_fields_and_retries_once(self):
        captured = []

        def fake_urlopen(request, base_origin, timeout=None):
            captured.append(request)
            if len(captured) == 1:
                raise urllib.error.HTTPError(request.full_url, 400, "bad", {}, io.BytesIO(b""))
            return FakeResponse(ENVELOPE)

        adapter = EmberModelAdapter(ModelConfig(api_key="test-key"))
        with mock.patch("model_adapter._urlopen_with_redirect_guard", fake_urlopen):
            findings = adapter.review(JOB)
        self.assertEqual(len(findings), 1)
        self.assertEqual(len(captured), 2)
        retry_body = json.loads(captured[1].data.decode("utf-8"))
        self.assertNotIn("response_format", retry_body)
        self.assertNotIn("reasoning_effort", retry_body)

    def test_invalid_structured_payload_falls_back_to_plain_parser(self):
        bad = {"choices": [{"message": {"content": "not json"}}]}
        payloads = [bad, ENVELOPE]
        captured = []

        def fake_urlopen(request, base_origin, timeout=None):
            captured.append(request)
            return FakeResponse(payloads[len(captured) - 1])

        adapter = EmberModelAdapter(ModelConfig(api_key="test-key"))
        with mock.patch("model_adapter._urlopen_with_redirect_guard", fake_urlopen):
            findings = adapter.review(JOB)
        self.assertEqual(len(findings), 1)
        self.assertEqual(len(captured), 2)
        retry_body = json.loads(captured[1].data.decode("utf-8"))
        self.assertNotIn("response_format", retry_body)
        self.assertEqual(retry_body["reasoning_effort"], "low")

    def test_usage_metrics_price_cached_tokens(self):
        from model_adapter import _usage_metrics

        metrics = _usage_metrics(
            {
                "usage": {
                    "prompt_tokens": 10000,
                    "completion_tokens": 1000,
                    "total_tokens": 11000,
                    "prompt_tokens_details": {"cached_tokens": 9000},
                    "completion_tokens_details": {"reasoning_tokens": 800},
                }
            }
        )
        self.assertEqual(metrics["cached_tokens"], 9000)
        self.assertEqual(metrics["reasoning_tokens"], 800)
        # (1000*0.07 + 9000*0.002 + 1000*0.35) / 1e6
        self.assertAlmostEqual(metrics["cost_usd"], 0.000438)
        self.assertIsNone(_usage_metrics({}))
        clamped = _usage_metrics(
            {"usage": {"prompt_tokens": 10, "prompt_tokens_details": {"cached_tokens": 99}}}
        )
        self.assertEqual(clamped["cached_tokens"], 10)

    def test_stable_prefix_precedes_variable_material(self):
        hint = {
            "class": "unchecked-index",
            "trigger": "xs[0] without emptiness check",
            "guard_missing": "check xs before indexing",
            "example": "return xs[0]",
            "trap": "caller guarantees non-empty",
        }
        user = _build_messages({**JOB, "bug_bank_hints": [hint]}, JOB["contents"])[1]["content"]
        self.assertLess(user.index("known defect patterns"), user.index("repository:"))
        self.assertLess(user.index("repository:"), user.index("--- file:"))

    def test_project_map_lists_reviewed_and_context_paths(self):
        job = {
            **JOB,
            "context_files": [{"path": "guards.py", "content": "def ok(x):\n    return bool(x)\n"}],
        }
        user = _build_messages(job, JOB["contents"])[1]["content"]
        self.assertIn("--- project map (this call) ---", user)
        self.assertIn("reviewed: app.py", user)
        self.assertIn("context (read-only): guards.py", user)
        self.assertIn("disproves it", user)

    def test_context_caps_accept_forty_files_and_400k_total(self):
        from model_adapter import _validated_context_files

        files = [{"path": f"c{i}.py", "content": "x" * 10_000} for i in range(40)]
        self.assertEqual(len(_validated_context_files(files)), 40)
        with self.assertRaises(ModelAdapterError):
            _validated_context_files(files + [{"path": "c40.py", "content": "x"}])
        with self.assertRaises(ModelAdapterError):
            _validated_context_files(
                [{"path": f"c{i}.py", "content": "x" * 100_000} for i in range(4)]
                + [{"path": "c4.py", "content": "x"}]
            )


class RoutingPrefilterTests(unittest.TestCase):
    """Classification routing: fail-open, capped, logged, never silent."""

    def _job(self, mode="review"):
        contents = []
        for i in range(6):
            contents.append(
                {"path": f"logic{i}.py", "content": "def f(xs):\n    return xs[0]\n" + "# pad\n" * 1500}
            )
        contents.append(
            {"path": "constants.py", "content": "NAMES = ['a', 'b']\n" + "# data\n" * 1500}
        )
        contents.append(
            {"path": "generated.py", "content": "# generated table\nVALUES = (1, 2)\n" + "# data\n" * 1500}
        )
        return {**JOB, "mode": mode, "contents": contents}

    def _routing_envelope(self, job, skip_paths):
        files = [
            {
                "path": item["path"],
                "route": "skip" if item["path"] in skip_paths else "review",
                "category": "generated" if item["path"] in skip_paths else "correctness",
                "confidence": "high",
            }
            for item in job["contents"]
        ]
        return {"choices": [{"message": {"content": json.dumps({"files": files})}}]}

    def _run(self, job, payloads, config=None):
        captured = []

        def fake_urlopen(request, base_origin, timeout=None):
            captured.append(request)
            payload = payloads[min(len(captured) - 1, len(payloads) - 1)]
            if isinstance(payload, Exception):
                raise payload
            return FakeResponse(payload)

        adapter = EmberModelAdapter(config or ModelConfig(api_key="test-key"))
        with mock.patch("model_adapter._urlopen_with_redirect_guard", fake_urlopen):
            with self.assertLogs("veriforge.ai.model", level="INFO") as logs:
                findings = adapter.review(job)
        bodies = [json.loads(req.data.decode("utf-8")) for req in captured]
        return findings, bodies, "\n".join(logs.output)

    def test_trivial_files_routed_out_and_logged(self):
        job = self._job()
        findings, bodies, logs = self._run(
            job,
            [self._routing_envelope(job, {"constants.py", "generated.py"}), EMPTY_ENVELOPE],
        )
        self.assertEqual(findings, [])
        self.assertEqual(len(bodies), 2)
        self.assertEqual(bodies[0]["reasoning_effort"], "low")
        heavy_prompt = bodies[1]["messages"][1]["content"]
        # Skipped files survive as read-only context, not as reviewed files.
        self.assertNotIn("reviewed: constants.py", heavy_prompt)
        self.assertNotIn("reviewed: generated.py", heavy_prompt)
        self.assertIn("context (read-only): constants.py", heavy_prompt)
        self.assertIn("context (read-only): generated.py", heavy_prompt)
        self.assertIn("logic0.py", heavy_prompt)
        self.assertIn("routing prefilter: files=8 skipped=2", logs)
        self.assertIn("constants.py", logs)

    def test_classifier_failure_fails_open_to_full_review(self):
        job = self._job()
        bad = {"choices": [{"message": {"content": "not json"}}]}
        findings, bodies, logs = self._run(job, [bad, EMPTY_ENVELOPE])
        self.assertEqual(findings, [])
        self.assertIn("constants.py", bodies[1]["messages"][1]["content"])
        self.assertIn("reviewing all 8 files", logs)

    def test_risk_signal_and_security_mode_never_skip(self):
        job = self._job()
        job["contents"][6] = {
            "path": "constants.py",
            "content": "import subprocess\nNAMES = ['a']\n" + "# data\n" * 1500,
        }
        _, bodies, _ = self._run(
            job,
            [self._routing_envelope(job, {"constants.py", "generated.py"}), EMPTY_ENVELOPE],
        )
        heavy_prompt = bodies[1]["messages"][1]["content"]
        self.assertIn("reviewed: constants.py", heavy_prompt)
        self.assertNotIn("reviewed: generated.py", heavy_prompt)
        # Security jobs skip classification entirely: one heavy call only.
        _, bodies, _ = self._run(self._job(mode="security"), [EMPTY_ENVELOPE])
        self.assertEqual(len(bodies), 1)

    def test_small_job_and_disabled_flag_skip_classification(self):
        _, bodies, _ = self._run(JOB, [ENVELOPE])
        self.assertEqual(len(bodies), 1)
        job = self._job()
        _, bodies, _ = self._run(
            job,
            [EMPTY_ENVELOPE],
            ModelConfig(api_key="test-key", routing_prefilter=False),
        )
        self.assertEqual(len(bodies), 1)
        self.assertIn("constants.py", bodies[0]["messages"][1]["content"])

    def test_parse_routing_rejects_incomplete_or_unknown(self):
        from model_adapter import _parse_routing

        known = frozenset({"a.py", "b.py"})
        good = json.dumps(
            {
                "files": [
                    {"path": "a.py", "route": "review", "category": "io", "confidence": "low"},
                    {"path": "b.py", "route": "skip", "category": "docs", "confidence": "high"},
                ]
            }
        )
        self.assertIsNotNone(_parse_routing(good, known))
        self.assertIsNone(_parse_routing('{"files": []}', known))
        self.assertIsNone(_parse_routing("nope", known))


class UsageMeteringLogTests(unittest.TestCase):
    USAGE_ENVELOPE = {
        "usage": {
            "prompt_tokens": 1000,
            "completion_tokens": 200,
            "total_tokens": 1200,
            "prompt_tokens_details": {"cached_tokens": 400},
            "completion_tokens_details": {"reasoning_tokens": 50},
        }
    }

    def test_log_usage_appends_jsonl_record_with_0600_mode(self):
        from model_adapter import _log_usage

        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "ai-usage.jsonl")
            with mock.patch.dict(os.environ, {"VERIFORGE_AI_METERING_LOG": log_path}):
                _log_usage(self.USAGE_ENVELOPE, effort="low", structured=False)
                _log_usage(self.USAGE_ENVELOPE, effort="low", structured=False)
            self.assertEqual(stat.S_IMODE(os.stat(log_path).st_mode), 0o600)
            with open(log_path, "r", encoding="utf-8") as handle:
                records = [json.loads(line) for line in handle if line.strip()]
            self.assertEqual(len(records), 2)
            record = records[0]
            self.assertEqual(record["prompt_tokens"], 1000)
            self.assertEqual(record["completion_tokens"], 200)
            self.assertEqual(record["total_tokens"], 1200)
            self.assertEqual(record["cached_tokens"], 400)
            self.assertEqual(record["reasoning_tokens"], 50)
            self.assertGreater(record["cost_usd"], 0)
            self.assertEqual(record["effort"], "low")
            self.assertIs(record["structured"], False)
            self.assertIn("ts", record)
            blob = json.dumps(records)
            self.assertNotIn("os.system", blob)
            self.assertNotIn("test-key", blob)
            self.assertNotIn("choices", blob)

    def test_log_usage_tightens_existing_mode_and_fails_open(self):
        from model_adapter import _log_usage

        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "ai-usage.jsonl")
            with open(log_path, "w", encoding="utf-8") as handle:
                handle.write("")
            os.chmod(log_path, 0o644)
            with mock.patch.dict(os.environ, {"VERIFORGE_AI_METERING_LOG": log_path}):
                _log_usage(self.USAGE_ENVELOPE)
            self.assertEqual(stat.S_IMODE(os.stat(log_path).st_mode), 0o600)
            with open(log_path, "r", encoding="utf-8") as handle:
                self.assertEqual(len(handle.read().splitlines()), 1)
            missing_dir = os.path.join(tmp, "missing", "ai.jsonl")
            with mock.patch.dict(os.environ, {"VERIFORGE_AI_METERING_LOG": missing_dir}):
                _log_usage(self.USAGE_ENVELOPE)
            self.assertFalse(os.path.exists(missing_dir))


class ModelTokenCapRetryTests(unittest.TestCase):
    def test_env_parse_defaults_aliases_and_precedence(self):
        default_cfg = ModelConfig.from_env({})
        self.assertEqual(default_cfg.max_tokens, 130000)
        self.assertEqual(default_cfg.retry_max_tokens, 0)

        legacy = ModelConfig.from_env(
            {
                "VERIFORGE_AI_MODEL_MAX_TOKENS": "60000",
                "VERIFORGE_AI_MODEL_RETRY_MAX_TOKENS": "110000",
            }
        )
        self.assertEqual((legacy.max_tokens, legacy.retry_max_tokens), (60000, 110000))

        mergevet = ModelConfig.from_env(
            {
                "MERGEVET_AI_MODEL_MAX_TOKENS": "50000",
                "MERGEVET_AI_MODEL_RETRY_MAX_TOKENS": "90000",
                "VERIFORGE_AI_MODEL_MAX_TOKENS": "70000",
                "VERIFORGE_AI_MODEL_RETRY_MAX_TOKENS": "120000",
            }
        )
        self.assertEqual((mergevet.max_tokens, mergevet.retry_max_tokens), (50000, 90000))

    def test_env_parse_invalid_and_clamps(self):
        for bad in ("abc", "12.5", "1_000", "１３０００", "+", "-", ""):
            cfg = ModelConfig.from_env(
                {
                    "MERGEVET_AI_MODEL_MAX_TOKENS": bad,
                    "MERGEVET_AI_MODEL_RETRY_MAX_TOKENS": bad,
                }
            )
            self.assertEqual((cfg.max_tokens, cfg.retry_max_tokens), (130000, 0), bad)

        clamped = ModelConfig.from_env(
            {
                "MERGEVET_AI_MODEL_MAX_TOKENS": "0",
                "MERGEVET_AI_MODEL_RETRY_MAX_TOKENS": "999999",
            }
        )
        self.assertEqual((clamped.max_tokens, clamped.retry_max_tokens), (1, 130000))
        neg = ModelConfig.from_env({"MERGEVET_AI_MODEL_RETRY_MAX_TOKENS": "-10"})
        self.assertEqual(neg.retry_max_tokens, 0)
        self.assertEqual(ModelConfig.from_env({"MERGEVET_AI_MODEL_MAX_TOKENS": "+ 5"}).max_tokens, 130000)
        self.assertEqual(ModelConfig.from_env({"MERGEVET_AI_MODEL_MAX_TOKENS": "+5000"}).max_tokens, 5000)
        self.assertEqual(
            ModelConfig.from_env({"MERGEVET_AI_MODEL_MAX_TOKENS": "9" * 40}).max_tokens, 130000
        )

    def test_direct_construction_clamps_and_validates(self):
        self.assertEqual(ModelConfig(max_tokens=0, retry_max_tokens=-1).max_tokens, 1)
        self.assertEqual(ModelConfig(max_tokens=0, retry_max_tokens=-1).retry_max_tokens, 0)
        self.assertEqual(ModelConfig(max_tokens=True).max_tokens, 130000)
        self.assertEqual(ModelConfig(retry_max_tokens=True).retry_max_tokens, 0)
        self.assertEqual(ModelConfig(max_tokens="500").max_tokens, 130000)
        self.assertEqual(ModelConfig(max_tokens=999999).max_tokens, 130000)

    def test_review_payload_uses_cap_and_routing_prefilter_cap(self):
        captured = []
        adapter = EmberModelAdapter(ModelConfig(api_key="test-key", max_tokens=4096 * 10))
        with mock.patch("model_adapter._urlopen_with_redirect_guard", adapter_with(captured)):
            adapter.review(JOB)
        self.assertEqual(json.loads(captured[0].data)["max_tokens"], 40960)

        # A cap below the routing prefilter's 4096 ceiling bounds prefilter too.
        job = {
            **JOB,
            "contents": [
                {"path": f"f{i}.py", "content": "x = 1\n" + "# pad\n" * 12000} for i in range(8)
            ],
        }
        for cap, expected_prefilter in ((1000, 1000), (10000, 4096)):
            prefilter_captured = []
            adapter_small = EmberModelAdapter(ModelConfig(api_key="test-key", max_tokens=cap))
            with mock.patch(
                "model_adapter._urlopen_with_redirect_guard",
                adapter_with(prefilter_captured, EMPTY_ENVELOPE),
            ):
                adapter_small.review(job)
            prefilter_body = json.loads(prefilter_captured[0].data)
            self.assertEqual(prefilter_body["max_tokens"], expected_prefilter)

    def test_retry_once_after_http_500_asserting_both_caps(self):
        captured = []

        def fake_urlopen(request, base_origin, timeout=None):
            captured.append(request)
            if len(captured) == 1:
                raise urllib.error.HTTPError(request.full_url, 500, "err", {}, io.BytesIO(b""))
            return FakeResponse(ENVELOPE)

        adapter = EmberModelAdapter(
            ModelConfig(api_key="test-key", max_tokens=50000, retry_max_tokens=120000)
        )
        with mock.patch("model_adapter._urlopen_with_redirect_guard", fake_urlopen):
            findings = adapter.review(JOB)
        self.assertEqual(len(findings), 1)
        self.assertEqual(len(captured), 2)
        self.assertEqual(json.loads(captured[0].data)["max_tokens"], 50000)
        self.assertEqual(json.loads(captured[1].data)["max_tokens"], 120000)

    def test_retry_after_parse_failure_following_plain_retry(self):
        bad = {"choices": [{"message": {"content": "not valid json"}}]}
        outcomes = [bad, bad, ENVELOPE]
        captured = []

        def fake_urlopen(request, base_origin, timeout=None):
            captured.append(request)
            return FakeResponse(outcomes[len(captured) - 1])

        adapter = EmberModelAdapter(
            ModelConfig(api_key="test-key", max_tokens=60000, retry_max_tokens=130000)
        )
        with mock.patch("model_adapter._urlopen_with_redirect_guard", fake_urlopen):
            findings = adapter.review(JOB)
        self.assertEqual(len(findings), 1)
        bodies = [json.loads(req.data) for req in captured]
        self.assertEqual([b["max_tokens"] for b in bodies], [60000, 60000, 130000])
        self.assertIn("response_format", bodies[0])
        self.assertNotIn("response_format", bodies[1])
        self.assertIn("response_format", bodies[2])

    def test_no_retry_when_retry_zero_or_not_above_cap(self):
        for max_tokens, retry_max_tokens in ((60000, 0), (60000, 60000), (60000, 50000)):
            captured = []

            def fake_urlopen(request, base_origin, timeout=None):
                captured.append(request)
                raise urllib.error.HTTPError(request.full_url, 500, "err", {}, io.BytesIO(b""))

            adapter = EmberModelAdapter(
                ModelConfig(
                    api_key="test-key", max_tokens=max_tokens, retry_max_tokens=retry_max_tokens
                )
            )
            with mock.patch("model_adapter._urlopen_with_redirect_guard", fake_urlopen):
                with self.assertRaises(ModelAdapterError) as ctx:
                    adapter.review(JOB)
            self.assertEqual(ctx.exception.code, "model_error")
            self.assertEqual(len(captured), 1, (max_tokens, retry_max_tokens))

    def test_no_retry_on_invalid_input(self):
        adapter = EmberModelAdapter(
            ModelConfig(api_key="test-key", max_tokens=50000, retry_max_tokens=120000)
        )
        with mock.patch.object(
            adapter,
            "_post_chat",
            side_effect=ModelAdapterError("invalid_input", "bad input", retryable=False),
        ) as post:
            with self.assertRaises(ModelAdapterError) as ctx:
                adapter.review(JOB)
        self.assertEqual(ctx.exception.code, "invalid_input")
        self.assertEqual(post.call_count, 1)

    def test_fresh_sample_retries_same_cap_temperature(self):
        captured = []

        def fake_urlopen(request, base_origin, timeout=None):
            captured.append(request)
            if len(captured) < 3:
                raise urllib.error.HTTPError(request.full_url, 500, "err", {}, io.BytesIO(b""))
            return FakeResponse(ENVELOPE)

        adapter = EmberModelAdapter(
            ModelConfig(api_key="test-key", max_tokens=16000, retry_attempts=3)
        )
        self.assertEqual(adapter.review_attempts, 4)
        with mock.patch("model_adapter._urlopen_with_redirect_guard", fake_urlopen):
            findings = adapter.review(JOB)
        self.assertEqual(len(findings), 1)
        bodies = [json.loads(req.data) for req in captured]
        self.assertEqual([b["max_tokens"] for b in bodies], [16000, 16000, 16000])
        self.assertEqual([b["temperature"] for b in bodies], [0, 0.3, 0.3])

    def test_retry_attempts_env_parsing(self):
        self.assertEqual(ModelConfig.from_env({}).retry_attempts, 1)
        cfg = ModelConfig.from_env({"VERIFORGE_AI_MODEL_RETRY_ATTEMPTS": "3"})
        self.assertEqual(cfg.retry_attempts, 3)
        bad = ModelConfig.from_env({"VERIFORGE_AI_MODEL_RETRY_ATTEMPTS": "many"})
        self.assertEqual(bad.retry_attempts, 1)
        clamped = ModelConfig.from_env({"VERIFORGE_AI_MODEL_RETRY_ATTEMPTS": "99"})
        self.assertEqual(clamped.retry_attempts, 7)
        self.assertEqual(ModelConfig(retry_attempts=True).retry_attempts, 1)

    def test_complete_chat_capped_by_config(self):
        captured = []
        adapter = EmberModelAdapter(ModelConfig(api_key="test-key", max_tokens=2000))
        with mock.patch("model_adapter._urlopen_with_redirect_guard", adapter_with(captured, ENVELOPE)):
            adapter.complete_chat([{"role": "user", "content": "hi"}], max_tokens=10000)
            adapter.complete_chat([{"role": "user", "content": "hi"}], max_tokens=500)
        self.assertEqual(json.loads(captured[0].data)["max_tokens"], 2000)
        self.assertEqual(json.loads(captured[1].data)["max_tokens"], 500)

    def test_host_docker_internal_plain_http_accepted(self):
        cfg = ModelConfig(
            base_url="http://host.docker.internal:8080/v1",
            api_key="test-key",
        )
        adapter = EmberModelAdapter(cfg)
        captured = []
        with mock.patch("model_adapter._urlopen_with_redirect_guard", adapter_with(captured)):
            findings = adapter.review(JOB)
        self.assertEqual(len(findings), 1)
        self.assertEqual(
            captured[0].full_url, "http://host.docker.internal:8080/v1/chat/completions"
        )
        # Subdomains or other hosts must not inherit the exception.
        with self.assertRaises(ModelAdapterError):
            EmberModelAdapter(
                ModelConfig(base_url="http://sub.host.docker.internal/v1", api_key="test-key")
            )
        with self.assertRaises(ModelAdapterError):
            EmberModelAdapter(
                ModelConfig(base_url="http://other.internal/v1", api_key="test-key")
            )


if __name__ == "__main__":
    unittest.main()


class SeverityCalibrationPromptTests(unittest.TestCase):
    def test_prompt_calibrates_defensive_validation_severity(self):
        from model_adapter import _SYSTEM_PROMPT

        self.assertIn("Severity calibration", _SYSTEM_PROMPT)
        self.assertIn("malformed internal data", _SYSTEM_PROMPT)
        self.assertIn("One root cause is one finding", _SYSTEM_PROMPT)
        self.assertIn("attacker", _SYSTEM_PROMPT)
        self.assertIn("same-line guard", _SYSTEM_PROMPT)
        self.assertIn("max_length", _SYSTEM_PROMPT)
        self.assertIn("pre-existing, not a PR finding", _SYSTEM_PROMPT)
        self.assertIn("documents as", _SYSTEM_PROMPT)
