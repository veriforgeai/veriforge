import json
import time
import unittest
from unittest import mock

from caller_context import (
    GitHubPublicFetcher,
    _NoRedirectHandler,
    _rank_siblings,
    _safe_relative_path,
    _safe_repo_split,
    attach_caller_context,
    fetch_related_context,
)
from guard_postfinder import merge_guard_findings

COMMIT = "a" * 40
REPO = "veriforgeai/veriforge"


class FakeFetcher:
    def __init__(self, listing=None, files=None, fail=False):
        self.listing = listing if listing is not None else []
        self.files = files or {}
        self.fail = fail
        self.list_calls = 0
        self.file_calls = []

    def list_directory(self, repository, commit, directory):
        self.list_calls += 1
        if self.fail:
            raise RuntimeError("listing down")
        return self.listing

    def fetch_file(self, repository, commit, path):
        self.file_calls.append(path)
        if self.fail:
            raise RuntimeError("raw down")
        return self.files.get(path)


class FakeResponse:
    def __init__(self, data, status=200):
        self._data = data
        self.status = status

    def read(self, limit=-1):
        if limit is not None and limit >= 0:
            return self._data[:limit]
        return self._data

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class CapturingOpener:
    def __init__(self, data, status=200):
        self.data = data
        self.status = status
        self.requests = []

    def open(self, request, timeout=None):
        self.requests.append((request, timeout))
        return FakeResponse(self.data, status=self.status)


class ChunkedResponse(FakeResponse):
    def __init__(self, data, advance=None, chunk_size=4, status=200):
        super().__init__(data, status=status)
        self._pos = 0
        self._advance = advance
        self._chunk_size = chunk_size
        self.read1_calls = 0

    def read1(self, limit=-1):
        self.read1_calls += 1
        if self._advance:
            self._advance()
        size = self._chunk_size
        if limit is not None and limit >= 0:
            size = min(size, limit)
        chunk = self._data[self._pos:self._pos + size]
        self._pos += len(chunk)
        return chunk


class SingleResponseOpener:
    def __init__(self, response):
        self.response = response
        self.requests = []

    def open(self, request, timeout=None):
        self.requests.append((request, timeout))
        return self.response


def _listing(*entries):
    return [{"path": path, "type": "file", "size": size} for path, size in entries]


class CallerContextRankingTests(unittest.TestCase):
    def test_entry_caller_wins_and_tests_other_dirs_and_large_files_are_excluded(self):
        listing = _listing(
            ("services/platform-go/persistence.go", 48_000),
            ("services/platform-go/persistence_test.go", 4_000),
            ("services/platform-go/github_oauth.go", 25_000),
            ("services/platform-go/main.go", 56_000),
            ("services/platform-go/huge.go", 900_000),
            ("services/other/main.go", 1_000),
        )
        ranked = _rank_siblings(
            listing,
            "services/platform-go/persistence.go",
            ["func isPublicOpenReviewRecord() bool { return true }"],
        )
        self.assertEqual(ranked[0], "services/platform-go/main.go")
        self.assertNotIn("services/platform-go/persistence.go", ranked)
        self.assertNotIn("services/platform-go/persistence_test.go", ranked)
        self.assertNotIn("services/other/main.go", ranked)
        self.assertNotIn("services/platform-go/huge.go", ranked)

    def test_symbol_overlap_ranks_sibling_without_entry_name(self):
        listing = _listing(
            ("pkg/store.go", 100),
            ("pkg/open_review.go", 100),
            ("pkg/unrelated.go", 100),
        )
        ranked = _rank_siblings(
            listing,
            "pkg/store.go",
            ["func isPublicOpenReviewRecord() bool { return true }"],
        )
        self.assertEqual(ranked, ["pkg/open_review.go"])

    def test_path_and_repository_validation(self):
        self.assertEqual(_safe_repo_split(REPO), ("veriforgeai", "veriforge"))
        self.assertIsNone(_safe_repo_split("../etc/passwd"))
        self.assertIsNone(_safe_repo_split("owner/repo/extra"))
        self.assertIsNone(_safe_repo_split("owner"))
        self.assertEqual(_safe_relative_path("pkg/main.go"), "pkg/main.go")
        self.assertIsNone(_safe_relative_path("../main.go"))
        self.assertIsNone(_safe_relative_path("/etc/passwd"))
        self.assertIsNone(_safe_relative_path("pkg\\main.go"))


class CallerContextAttachTests(unittest.TestCase):
    def _job(self, path="services/platform-go/persistence.go"):
        return {
            "job_id": "job-1",
            "repository": REPO,
            "commit_sha": COMMIT,
            "mode": "review",
            "contents": [
                {
                    "path": path,
                    "content": "func isPublicOpenReviewRecord() bool { return true }\n",
                }
            ],
        }

    def test_attaches_bounded_sibling_context(self):
        fetcher = FakeFetcher(
            listing=_listing(
                ("services/platform-go/persistence.go", 100),
                ("services/platform-go/main.go", 200),
                ("services/platform-go/open_review.go", 200),
                ("services/platform-go/third.go", 200),
            ),
            files={
                "services/platform-go/main.go": "package main\nfunc main() {}\n",
                "services/platform-go/open_review.go": "package main\nfunc openReview() {}\n",
                "services/platform-go/third.go": "package main\n",
            },
        )
        job = attach_caller_context(self._job(), fetcher=fetcher)
        paths = [item["path"] for item in job["context_files"]]
        self.assertEqual(
            sorted(paths),
            ["services/platform-go/main.go", "services/platform-go/open_review.go"],
        )
        by_path = {item["path"]: item["content"] for item in job["context_files"]}
        self.assertEqual(by_path["services/platform-go/main.go"], "package main\nfunc main() {}\n")
        self.assertEqual(self._job().get("context_files"), None)

    def test_same_directory_reviewed_files_list_once(self):
        fetcher = FakeFetcher(
            listing=_listing(("services/platform-go/main.go", 200)),
            files={"services/platform-go/main.go": "package main\n"},
        )
        job = self._job()
        job["contents"].append(
            {
                "path": "services/platform-go/other.go",
                "content": "func other() {}\n",
            }
        )
        result = attach_caller_context(job, fetcher=fetcher)
        self.assertEqual(fetcher.list_calls, 1)
        self.assertEqual(
            [item["path"] for item in result["context_files"]],
            ["services/platform-go/main.go"],
        )

    def test_other_reviewed_paths_are_not_attached_as_context(self):
        fetcher = FakeFetcher(
            listing=_listing(
                ("services/platform-go/main.go", 200),
                ("services/platform-go/open_review.go", 200),
            ),
            files={
                "services/platform-go/main.go": "package main\n",
                "services/platform-go/open_review.go": "package main\nfunc openReview() {}\n",
            },
        )
        job = self._job()
        job["contents"].append(
            {
                "path": "services/platform-go/open_review.go",
                "content": "func isPublicOpenReviewRecord() bool { return true }\n",
            }
        )
        result = attach_caller_context(job, fetcher=fetcher)
        self.assertEqual(
            [item["path"] for item in result["context_files"]],
            ["services/platform-go/main.go"],
        )

    def test_existing_context_files_are_not_replaced(self):
        job = self._job()
        job["context_files"] = [{"path": "services/platform-go/custom.go", "content": "package main\n"}]
        fetcher = FakeFetcher()
        result = attach_caller_context(job, fetcher=fetcher)
        self.assertEqual(fetcher.list_calls, 0)
        self.assertEqual(result["context_files"], job["context_files"])

    def test_disabled_env_skips_retrieval(self):
        fetcher = FakeFetcher(fail=True)
        result = attach_caller_context(self._job(), fetcher=fetcher, environ={"VERIFORGE_AI_CALLER_CONTEXT": "0"})
        self.assertEqual(fetcher.list_calls, 0)
        self.assertNotIn("context_files", result)

    def test_invalid_commit_or_repository_skips_retrieval(self):
        fetcher = FakeFetcher(fail=True)
        for job in (
            {**self._job(), "commit_sha": "abcdef1"},
            {**self._job(), "repository": "not a repo"},
            {**self._job(), "contents": [{"path": "README.md", "content": "hello"}]},
            {**self._job(), "contents": [{"path": "../escape.go", "content": "package main"}]},
        ):
            result = attach_caller_context(job, fetcher=fetcher)
            self.assertNotIn("context_files", result)
        self.assertEqual(fetcher.list_calls, 0)

    def test_fetch_failure_is_fail_open(self):
        result = attach_caller_context(self._job(), fetcher=FakeFetcher(fail=True))
        self.assertNotIn("context_files", result)
        self.assertEqual(result["job_id"], "job-1")

    def test_total_char_budget_is_bounded(self):
        fetcher = FakeFetcher(
            listing=_listing(("services/platform-go/main.go", 200_000)),
            files={"services/platform-go/main.go": "x" * 90_000 + "y" * 90_000},
        )
        result = attach_caller_context(self._job(), fetcher=fetcher)
        total = sum(len(item["content"]) for item in result["context_files"])
        self.assertLessEqual(total, 100_000)

    def test_fetch_related_context_uses_injected_fetcher_directly(self):
        fetcher = FakeFetcher(
            listing=_listing(("services/platform-go/main.go", 10)),
            files={"services/platform-go/main.go": "package main\n"},
        )
        context = fetch_related_context(self._job(), fetcher=fetcher)
        self.assertEqual([item["path"] for item in context], ["services/platform-go/main.go"])
        self.assertEqual(fetcher.file_calls, ["services/platform-go/main.go"])

    def test_root_level_reviewed_file_gets_root_sibling_context(self):
        fetcher = FakeFetcher(
            listing=_listing(("store.go", 100), ("main.go", 200)),
            files={"main.go": "package main\n"},
        )
        result = attach_caller_context(self._job(path="store.go"), fetcher=fetcher)
        self.assertEqual([item["path"] for item in result["context_files"]], ["main.go"])


class GitHubPublicFetcherTests(unittest.TestCase):
    def _fetcher(self, payload):
        fetcher = GitHubPublicFetcher(timeout_seconds=2.0, deadline=time.monotonic() + 5.0)
        opener = CapturingOpener(payload)
        fetcher._opener = opener
        return fetcher, opener

    def test_listing_and_raw_fetch_use_public_hosts_without_auth_and_cache(self):
        listing = json.dumps(
            [
                {"path": "pkg/main.go", "type": "file", "size": 10},
                {"path": "pkg/persistence.go", "type": "file", "size": 10},
            ]
        ).encode()
        fetcher, opener = self._fetcher(listing)
        first = fetcher.list_directory(REPO, COMMIT, "pkg")
        second = fetcher.list_directory(REPO, COMMIT, "pkg")
        self.assertEqual(first, second)
        self.assertEqual(len(opener.requests), 1)
        request, timeout = opener.requests[0]
        self.assertEqual(
            request.full_url,
            f"https://api.github.com/repos/{REPO}/contents/pkg?ref={COMMIT}",
        )
        self.assertIsNone(request.get_header("Authorization"))
        self.assertLessEqual(timeout, 2.0)

    def test_fetch_file_uses_raw_host_and_omits_auth(self):
        fetcher, opener = self._fetcher(b"package pkg\n")
        self.assertEqual(fetcher.fetch_file(REPO, COMMIT, "pkg/main.go"), "package pkg\n")
        request, _timeout = opener.requests[0]
        self.assertEqual(
            request.full_url,
            f"https://raw.githubusercontent.com/{REPO}/{COMMIT}/pkg/main.go",
        )
        self.assertIsNone(request.get_header("Authorization"))

    def test_redirects_are_refused(self):
        handler = _NoRedirectHandler()
        self.assertIsNone(handler.redirect_request(None, None, 302, "Found", {}, "https://evil.example/x"))

    def test_invalid_json_listing_returns_empty(self):
        fetcher, _opener = self._fetcher(b"not json")
        self.assertEqual(fetcher.list_directory(REPO, COMMIT, "pkg"), [])

    def test_any_2xx_status_is_accepted_and_non_2xx_is_refused(self):
        for status in (200, 201, 204):
            fetcher = GitHubPublicFetcher(timeout_seconds=2.0, deadline=time.monotonic() + 5.0)
            fetcher._opener = CapturingOpener(b"package pkg\n", status=status)
            path = f"pkg/ok_{status}.go"
            self.assertEqual(fetcher.fetch_file(REPO, COMMIT, path), "package pkg\n")
            self.assertEqual(len(fetcher._opener.requests), 1)
        for status in (199, 302, 404, 500):
            fetcher = GitHubPublicFetcher(timeout_seconds=2.0, deadline=time.monotonic() + 5.0)
            fetcher._opener = CapturingOpener(b"package pkg\n", status=status)
            path = f"pkg/refused_{status}.go"
            self.assertIsNone(fetcher.fetch_file(REPO, COMMIT, path))
            self.assertEqual(len(fetcher._opener.requests), 1)

    def test_root_directory_listing_has_no_trailing_slash(self):
        fetcher, opener = self._fetcher(b"[]")
        self.assertEqual(fetcher.list_directory(REPO, COMMIT, ""), [])
        request, _timeout = opener.requests[0]
        self.assertEqual(
            request.full_url,
            f"https://api.github.com/repos/{REPO}/contents?ref={COMMIT}",
        )

    def test_chunked_read_reassembles_and_rejects_oversized(self):
        fetcher = GitHubPublicFetcher(timeout_seconds=2.0, deadline=time.monotonic() + 5.0)
        fetcher._opener = SingleResponseOpener(ChunkedResponse(b"package pkg\n"))
        self.assertEqual(fetcher.fetch_file(REPO, COMMIT, "pkg/chunked.go"), "package pkg\n")
        fetcher = GitHubPublicFetcher(timeout_seconds=2.0, deadline=time.monotonic() + 5.0)
        fetcher._opener = SingleResponseOpener(ChunkedResponse(b"x" * 256_001, chunk_size=65_536))
        self.assertIsNone(fetcher.fetch_file(REPO, COMMIT, "pkg/huge.go"))

    def test_deadline_is_enforced_between_chunked_reads(self):
        clock = [1000.0]
        fetcher = GitHubPublicFetcher(timeout_seconds=2.0, deadline=1000.5)

        def advance():
            clock[0] += 0.2

        response = ChunkedResponse(b"package pkg\n", advance=advance)
        fetcher._opener = SingleResponseOpener(response)
        with mock.patch("caller_context.time.monotonic", side_effect=lambda: clock[0]):
            self.assertIsNone(fetcher.fetch_file(REPO, COMMIT, "pkg/slow.go"))
        self.assertLess(response.read1_calls, 5)


GUARD_CONTEXT = [
    {
        "path": "services/platform-go/main.go",
        "content": (
            "package main\n\n"
            "type Orchestrator struct {\n"
            "\topenArchiveAcked        func(jobID string, admissionID uint64) bool\n"
            "\tother                   func() time.Time\n"
            "}\n\n"
            "func (o *Orchestrator) restartable(r *reviewRecord) bool {\n"
            "\treturn o.openArchiveAcked == nil || o.openArchiveAcked(r.job.JobID, r.admissionID)\n"
            "}\n"
        ),
    }
]

EVICT_HEAD = (
    "package main\n\n"
    "func (o *Orchestrator) pruneLocked() bool {\n"
    "\tpruned := false\n"
    "\tfor id, r := range o.jobs {\n"
)


class GuardPostfinderTests(unittest.TestCase):
    def _job(self, content, context=GUARD_CONTEXT, path="services/platform-go/persistence.go"):
        return {
            "job_id": "job-guard",
            "contents": [{"path": path, "content": content}],
            "context_files": context,
        }

    def test_missing_archive_guard_emits_finding_at_selection_line(self):
        buggy = (
            EVICT_HEAD
            + "\t\tif r.waitPins == 0 && !r.durabilityPending && o.evictableMemoryRecord(r) {\n"
            + "\t\t\tpruned = true\n"
            + "\t\t\to.removeRecordLocked(id, r)\n"
            + "\t\t}\n"
            + "\t}\n"
            + "\treturn pruned\n"
            + "}\n"
        )
        merged = merge_guard_findings(self._job(buggy), [])
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["file"], "services/platform-go/persistence.go")
        self.assertEqual(merged[0]["line"], 6)
        self.assertIn("openArchiveAcked", merged[0]["title"])
        self.assertRegex(merged[0]["title"], r"(?i)archive.*acknowledg")
        self.assertFalse(merged[0]["validated"])

    def test_file_that_references_guard_is_not_flagged(self):
        guarded = (
            EVICT_HEAD
            + "\t\tif r.waitPins == 0 && !o.archiveProtectedLocked(id, r) {\n"
            + "\t\t\to.removeRecordLocked(id, r)\n"
            + "\t\t}\n"
            + "\t}\n"
            + "\treturn pruned\n"
            + "}\n\n"
            + "func (o *Orchestrator) archiveProtectedLocked(id string, r *reviewRecord) bool {\n"
            + "\treturn o.openArchiveAcked != nil && !o.openArchiveAcked(r.job.JobID, r.admissionID)\n"
            + "}\n"
        )
        self.assertEqual(merge_guard_findings(self._job(guarded), []), [])

    def test_no_context_means_no_finding(self):
        buggy = EVICT_HEAD + "\t\tif !r.durabilityPending {\n\t\t\to.removeRecordLocked(id, r)\n\t\t}\n\t}\n}\n"
        self.assertEqual(merge_guard_findings(self._job(buggy, context=[]), []), [])

    def test_uncalled_bool_field_is_not_a_guard(self):
        context = [
            {
                "path": "services/platform-go/main.go",
                "content": "package main\ntype Orchestrator struct {\n\tarchiveHook func() bool\n}\n",
            }
        ]
        buggy = EVICT_HEAD + "\t\tif !r.durabilityPending {\n\t\t\to.removeRecordLocked(id, r)\n\t\t}\n\t}\n}\n"
        self.assertEqual(merge_guard_findings(self._job(buggy, context=context), []), [])

    def test_guard_from_other_directory_is_ignored(self):
        buggy = EVICT_HEAD + "\t\tif !r.durabilityPending {\n\t\t\to.removeRecordLocked(id, r)\n\t\t}\n\t}\n}\n"
        context = [
            {
                "path": "other/main.go",
                "content": (
                    "package other\n"
                    "type Orchestrator struct {\n"
                    "\topenArchiveAcked func() bool\n"
                    "}\n"
                    "func (o *Orchestrator) ok() bool { return o.openArchiveAcked() }\n"
                ),
            }
        ]
        self.assertEqual(merge_guard_findings(self._job(buggy, context=context), []), [])

    def test_existing_mechanism_claim_prevents_duplicate(self):
        buggy = EVICT_HEAD + "\t\tif !r.durabilityPending {\n\t\t\to.removeRecordLocked(id, r)\n\t\t}\n\t}\n}\n"
        existing = [
            {
                "file": "services/platform-go/persistence.go",
                "line": 6,
                "title": "Eviction deletes terminal public record before archive acknowledgement",
                "severity": "high",
                "evidence": "x",
                "validated": True,
            }
        ]
        merged = merge_guard_findings(self._job(buggy), existing)
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["line"], 6)

    def test_mechanism_claim_in_another_function_does_not_suppress(self):
        buggy = EVICT_HEAD + "\t\tif !r.durabilityPending {\n\t\t\to.removeRecordLocked(id, r)\n\t\t}\n\t}\n}\n"
        existing = [
            {
                "file": "services/platform-go/persistence.go",
                "line": 99,
                "title": "Startup prune in load deletes terminal records before archive recovery",
                "severity": "high",
                "evidence": "x",
                "validated": True,
            }
        ]
        merged = merge_guard_findings(self._job(buggy), existing)
        self.assertEqual(len(merged), 2)
        self.assertEqual(merged[0]["line"], 99)
        self.assertEqual(merged[1]["line"], 6)

    def test_unrelated_finding_on_same_line_is_not_deduplicated(self):
        buggy = (
            EVICT_HEAD
            + "\t\tif r.waitPins == 0 && !r.durabilityPending && o.evictableMemoryRecord(r) {\n"
            + "\t\t\tpruned = true\n"
            + "\t\t\to.removeRecordLocked(id, r)\n"
            + "\t\t}\n"
            + "\t}\n"
            + "\treturn pruned\n"
            + "}\n"
        )
        existing = [
            {
                "file": "services/platform-go/persistence.go",
                "line": 6,
                "title": "Unused variable in eviction loop",
                "severity": "low",
                "evidence": "x",
                "validated": False,
            }
        ]
        merged = merge_guard_findings(self._job(buggy), existing)
        self.assertEqual(len(merged), 2)
        self.assertEqual(merged[0]["title"], "Unused variable in eviction loop")
        self.assertIn("openArchiveAcked", merged[1]["title"])

    def test_context_defined_delegate_helper_suppresses_finding(self):
        buggy = (
            EVICT_HEAD
            + "\t\tif r.waitPins == 0 && !r.durabilityPending && o.evictableMemoryRecord(r) {\n"
            + "\t\t\tpruned = true\n"
            + "\t\t\to.removeRecordLocked(id, r)\n"
            + "\t\t}\n"
            + "\t}\n"
            + "\treturn pruned\n"
            + "}\n"
        )
        context = [
            {
                "path": "services/platform-go/main.go",
                "content": (
                    GUARD_CONTEXT[0]["content"]
                    + "\nfunc (o *Orchestrator) evictableMemoryRecord(r *reviewRecord) bool {\n"
                    + "\treturn o.openArchiveAcked != nil && o.openArchiveAcked(r.job.JobID, r.admissionID)\n"
                    + "}\n"
                ),
            }
        ]
        self.assertEqual(merge_guard_findings(self._job(buggy, context=context), []), [])

    def test_referenced_guard_does_not_hide_another_omitted_guard(self):
        buggy = (
            EVICT_HEAD
            + "\t\tif r.waitPins == 0 && !r.durabilityPending {\n"
            + "\t\t\tpruned = true\n"
            + "\t\t\to.removeRecordLocked(id, r)\n"
            + "\t\t}\n"
            + "\t}\n"
            + "\treturn pruned\n"
            + "}\n\n"
            + "func (o *Orchestrator) status() bool {\n"
            + "\treturn o.openArchiveAcked == nil\n"
            + "}\n"
        )
        context = [
            {
                "path": "services/platform-go/main.go",
                "content": (
                    GUARD_CONTEXT[0]["content"].replace(
                        "openArchiveAcked        func(jobID string, admissionID uint64) bool",
                        "openArchiveAcked        func(jobID string, admissionID uint64) bool\n"
                        "\tdurabilityLocked        func(jobID string) bool",
                    )
                    + "\nfunc (o *Orchestrator) poll() bool {\n"
                    + "\treturn o.openArchiveAcked(\"j\", 1) || o.durabilityLocked(\"j\")\n"
                    + "}\n"
                ),
            }
        ]
        merged = merge_guard_findings(self._job(buggy, context=context), [])
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["line"], 6)
        self.assertIn("durabilityLocked", merged[0]["title"])

    def test_guard_name_in_comment_or_string_does_not_count_as_enforced(self):
        buggy = (
            EVICT_HEAD
            + "\t\t// openArchiveAcked is checked by the caller\n"
            + "\t\tmsg := \"openArchiveAcked\"\n"
            + "\t\t_ = msg\n"
            + "\t\tif r.waitPins == 0 && !r.durabilityPending {\n"
            + "\t\t\tpruned = true\n"
            + "\t\t\to.removeRecordLocked(id, r)\n"
            + "\t\t}\n"
            + "\t}\n"
            + "\treturn pruned\n"
            + "}\n"
        )
        merged = merge_guard_findings(self._job(buggy), [])
        self.assertEqual(len(merged), 1)
        self.assertIn("openArchiveAcked", merged[0]["title"])

    def test_eviction_function_enforcing_one_guard_still_reports_another(self):
        buggy = (
            EVICT_HEAD
            + "\t\tif r.waitPins == 0 && !r.durabilityPending {\n"
            + "\t\t\tif o.openArchiveAcked != nil && o.openArchiveAcked(r.job.JobID, r.admissionID) {\n"
            + "\t\t\t\tcontinue\n"
            + "\t\t\t}\n"
            + "\t\t\tpruned = true\n"
            + "\t\t\to.removeRecordLocked(id, r)\n"
            + "\t\t}\n"
            + "\t}\n"
            + "\treturn pruned\n"
            + "}\n"
        )
        context = [
            {
                "path": "services/platform-go/main.go",
                "content": (
                    GUARD_CONTEXT[0]["content"].replace(
                        "openArchiveAcked        func(jobID string, admissionID uint64) bool",
                        "openArchiveAcked        func(jobID string, admissionID uint64) bool\n"
                        "\tdurabilityLocked        func(jobID string) bool",
                    )
                    + "\nfunc (o *Orchestrator) poll() bool {\n"
                    + "\treturn o.openArchiveAcked(\"j\", 1) || o.durabilityLocked(\"j\")\n"
                    + "}\n"
                ),
            }
        ]
        merged = merge_guard_findings(self._job(buggy, context=context), [])
        self.assertEqual(len(merged), 1)
        self.assertIn("durabilityLocked", merged[0]["title"])

    def test_delegated_helper_scan_stops_at_method_boundaries(self):
        buggy = (
            EVICT_HEAD
            + "\t\tif r.waitPins == 0 && !r.durabilityPending && cloneMetadata(r) {\n"
            + "\t\t\tpruned = true\n"
            + "\t\t\to.removeRecordLocked(id, r)\n"
            + "\t\t}\n"
            + "\t}\n"
            + "\treturn pruned\n"
            + "}\n"
        )
        context = [
            {
                "path": "services/platform-go/main.go",
                "content": (
                    GUARD_CONTEXT[0]["content"]
                    + "\nfunc cloneMetadata(r *reviewRecord) bool {\n"
                    + "\treturn r.waitPins == 0\n"
                    + "}\n\n"
                    + "func (o *Orchestrator) submitLocked(r *reviewRecord) bool {\n"
                    + "\treturn o.openArchiveAcked == nil || o.openArchiveAcked(r.job.JobID, r.admissionID)\n"
                    + "}\n"
                ),
            }
        ]
        merged = merge_guard_findings(self._job(buggy, context=context), [])
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["line"], 6)

    def test_callback_field_that_is_not_a_guard_is_ignored(self):
        context = [
            {
                "path": "services/platform-go/main.go",
                "content": (
                    "package main\n\n"
                    "type Metrics struct {\n"
                    "\tcallback func() bool\n"
                    "}\n\n"
                    "func (m *Metrics) ready() bool {\n"
                    "\treturn m.callback == nil || m.callback()\n"
                    "}\n"
                ),
            }
        ]
        buggy = EVICT_HEAD + "\t\tif !r.durabilityPending {\n\t\t\to.removeRecordLocked(id, r)\n\t\t}\n\t}\n}\n"
        self.assertEqual(merge_guard_findings(self._job(buggy, context=context), []), [])

    def test_unrelated_method_referencing_guard_does_not_hide_unguarded_eviction(self):
        buggy = (
            EVICT_HEAD
            + "\t\tif !r.durabilityPending {\n"
            + "\t\t\to.removeRecordLocked(id, r)\n"
            + "\t\t}\n"
            + "\t}\n"
            + "\treturn pruned\n"
            + "}\n\n"
            + "func (o *Orchestrator) status() bool {\n"
            + "\treturn o.openArchiveAcked != nil && o.openArchiveAcked(\"j\", 1)\n"
            + "}\n"
        )
        merged = merge_guard_findings(self._job(buggy), [])
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["line"], 6)
        self.assertIn("openArchiveAcked", merged[0]["title"])

    def test_same_file_helper_enforcing_guard_suppresses_finding(self):
        guarded = (
            EVICT_HEAD
            + "\t\tif !o.archiveProtectedLocked(id, r) {\n"
            + "\t\t\to.removeRecordLocked(id, r)\n"
            + "\t\t}\n"
            + "\t}\n"
            + "\treturn pruned\n"
            + "}\n\n"
            + "func (o *Orchestrator) archiveProtectedLocked(id string, r *reviewRecord) bool {\n"
            + "\treturn o.openArchiveAcked == nil || o.openArchiveAcked(r.job.JobID, r.admissionID)\n"
            + "}\n"
        )
        self.assertEqual(merge_guard_findings(self._job(guarded), []), [])

    def test_string_literal_in_context_helper_does_not_make_it_enforcing(self):
        buggy = (
            EVICT_HEAD
            + "\t\tif r.waitPins == 0 && !r.durabilityPending && canEvict(r) {\n"
            + "\t\t\tpruned = true\n"
            + "\t\t\to.removeRecordLocked(id, r)\n"
            + "\t\t}\n"
            + "\t}\n"
            + "\treturn pruned\n"
            + "}\n"
        )
        context = [
            {
                "path": "services/platform-go/main.go",
                "content": (
                    GUARD_CONTEXT[0]["content"]
                    + "\nfunc canEvict(r *reviewRecord) bool {\n"
                    + "\t_ = \"openArchiveAcked\"\n"
                    + "\treturn !r.durabilityPending\n"
                    + "}\n"
                ),
            }
        ]
        merged = merge_guard_findings(self._job(buggy, context=context), [])
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["line"], 6)

    def test_raw_string_guard_declaration_is_ignored(self):
        context = [
            {
                "path": "services/platform-go/main.go",
                "content": (
                    "package main\n\n"
                    "var docs = `\n"
                    "type Orchestrator struct {\n"
                    "\topenArchiveAcked func(jobID string) bool\n"
                    "}\n\n"
                    "func (o *Orchestrator) probe() bool {\n"
                    "\treturn o.openArchiveAcked(\"j\")\n"
                    "}\n"
                    "`\n"
                ),
            }
        ]
        buggy = EVICT_HEAD + "\t\tif !r.durabilityPending {\n\t\t\to.removeRecordLocked(id, r)\n\t\t}\n\t}\n}\n"
        self.assertEqual(merge_guard_findings(self._job(buggy, context=context), []), [])

    def test_helper_chain_enforces_guard(self):
        context = [
            {
                "path": "services/platform-go/main.go",
                "content": (
                    GUARD_CONTEXT[0]["content"]
                    + "\nfunc canEvict(o *Orchestrator, r *reviewRecord) bool {\n"
                    + "\treturn r.waitPins == 0 && o.restartable(r)\n"
                    + "}\n"
                ),
            }
        ]
        guarded = (
            EVICT_HEAD
            + "\t\tif r.waitPins == 0 && !r.durabilityPending && canEvict(o, r) {\n"
            + "\t\t\tpruned = true\n"
            + "\t\t\to.removeRecordLocked(id, r)\n"
            + "\t\t}\n"
            + "\t}\n"
            + "\treturn pruned\n"
            + "}\n"
        )
        self.assertEqual(merge_guard_findings(self._job(guarded, context=context), []), [])

    def test_same_guard_name_in_two_directories_matches_reviewed_package(self):
        main_go = GUARD_CONTEXT[0]["content"]
        context = [
            {"path": "services/platform-go/alpha/main.go", "content": main_go},
            {"path": "services/platform-go/beta/main.go", "content": main_go},
        ]
        buggy = EVICT_HEAD + "\t\tif !r.durabilityPending {\n\t\t\to.removeRecordLocked(id, r)\n\t\t}\n\t}\n}\n"
        merged = merge_guard_findings(
            self._job(buggy, path="services/platform-go/beta/persistence.go", context=context), []
        )
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["line"], 6)


if __name__ == "__main__":
    unittest.main()
