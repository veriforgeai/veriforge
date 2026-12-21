"""Command-line wiring for the benchmark harness.

Entry point: ``python -m bench_harness <command>`` (run from
``tools/benchmark-harness`` or with that directory on ``PYTHONPATH``).

Exit codes: 0 success, 1 error, 2 invalid input (manifest/freeze),
3 execution refused (adapters not implemented in this scaffolding).
"""

import argparse
import math
import os
import stat
import sys
import tempfile
from typing import Any, Optional

from . import adjudication, daily, freeze, metering, report as report_mod, runner
from .manifest import (
    render_control_placeholders,
    validate_manifest_file,
)
from .metering import USAGE_KINDS
from .pricing import Prices
from .report import render_cost_report_json, render_cost_report_markdown

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_INVALID = 2
EXIT_NOT_IMPLEMENTED = 3
EXIT_PENDING = 4


def build_parser() -> argparse.ArgumentParser:
    """Build the argparse parser with all subcommands."""
    parser = argparse.ArgumentParser(
        prog="bench_harness",
        description="Benchmark and measurement harness scaffolding",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_freeze = sub.add_parser(
        "freeze", help="capture a freeze-point JSON snapshot"
    )
    p_freeze.add_argument(
        "--model", required=True,
        help="model under test; never read from the environment",
    )
    p_freeze.add_argument(
        "--flag", action="append", default=[], metavar="NAME",
        help="record an additional flag name as set/unset (repeatable)",
    )
    p_freeze.add_argument("--bank-stats-file", help="local bank-stats JSON file")
    p_freeze.add_argument("--bank-stats-url", help="bank-stats HTTP endpoint")
    p_freeze.add_argument(
        "--bank-stats-timeout", type=float, default=5.0,
        help="timeout in seconds for --bank-stats-url (default: 5)",
    )
    p_freeze.add_argument(
        "--git-repo", default=None,
        help="path to the git repository to capture (default: cwd)",
    )
    p_freeze.add_argument("--output", help="write the freeze JSON to PATH (default: stdout)")
    p_freeze.set_defaults(func=cmd_freeze)

    p_cost = sub.add_parser("cost-report", help="build a cost report from metering/usage inputs")
    p_cost.add_argument("--metering-jsonl", help="platform metering JSONL file")
    p_cost.add_argument("--usage-log", help="provider usage log file")
    p_cost.add_argument("--usage-jsonl", help="normalized usage JSONL file")
    p_cost.add_argument(
        "--usage-log-kind", choices=list(USAGE_KINDS),
        help="assign this kind to usage-log records (default: unknown)",
    )
    p_cost.add_argument("--price-input", type=float, help="override input price (USD per million tokens)")
    p_cost.add_argument("--price-cached-input", type=float, help="override cached input price")
    p_cost.add_argument("--price-output", type=float, help="override output price")
    p_cost.add_argument("--format", choices=("markdown", "json"), default="markdown")
    p_cost.set_defaults(func=cmd_cost_report)

    p_manifest = sub.add_parser("validate-manifest", help="validate a sample manifest")
    p_manifest.add_argument("--manifest", required=True)
    p_manifest.set_defaults(func=cmd_validate_manifest)

    p_run = sub.add_parser("run", help="dry-run (or guarded execution of) a benchmark plan")
    p_run.add_argument("--manifest", required=True)
    p_run.add_argument("--freeze", required=True)
    p_run.add_argument(
        "--execute-benchmark", action="store_true",
        help="attempt execution; refuses as unimplemented in this scaffolding",
    )
    p_run.set_defaults(func=cmd_run)

    p_sheet = sub.add_parser("adjudication-sheet", help="render a blind adjudication sheet")
    p_sheet.add_argument("--manifest", required=True)
    p_sheet.add_argument("--results", help="per-system, per-sample findings JSON")
    p_sheet.add_argument(
        "--key-output", required=False,
        help="path for the anonymization key file (required with --results)",
    )
    p_sheet.add_argument(
        "--seed", type=int, default=None,
        help="pin the anonymization seed for reproducible tests; default: "
        "fresh private seed recorded only in the key file",
    )
    p_sheet.add_argument("--output", help="write the sheet to PATH (default: stdout)")
    p_sheet.set_defaults(func=cmd_adjudication_sheet)

    p_daily = sub.add_parser(
        "daily-run",
        help="run the frozen sample in bank-ON mode (hints delivered) for one UTC date",
    )
    p_daily.add_argument(
        "--date", default=None,
        help="UTC date YYYY-MM-DD (default: today's UTC date)",
    )
    p_daily.add_argument(
        "--sample-dir", default=None,
        help=f"sample directory outside the repo (default: ${daily.SAMPLE_DIR_ENV} or {daily.DEFAULT_SAMPLE_DIR})",
    )
    p_daily.add_argument(
        "--results-dir", default=None,
        help=f"results directory outside the repo (default: ${daily.RESULTS_DIR_ENV} or {daily.DEFAULT_RESULTS_DIR})",
    )
    p_daily.add_argument(
        "--analyze-url", default=None,
        help=f"local analyze endpoint (default: ${daily.ANALYZE_URL_ENV} or {daily.DEFAULT_ANALYZE_URL})",
    )
    p_daily.add_argument(
        "--hints-cmd", default=None,
        help=f"production retrieval CLI binary invoked as '<cmd> bugbank-hints --input FILE' (default: ${daily.HINTS_CMD_ENV})",
    )
    p_daily.add_argument(
        "--hints-timeout", type=float, default=300.0,
        help="timeout in seconds for the hints command (default: 300)",
    )
    p_daily.add_argument(
        "--timeout", type=float, default=180.0,
        help="timeout in seconds per analyze request (default: 180)",
    )
    p_daily.add_argument("--bank-stats-file", help="local bank-stats JSON file for the freeze")
    p_daily.add_argument(
        "--bank-stats-url", default=None,
        help=f"bank-stats endpoint for the freeze (default: ${daily.BANK_STATS_URL_ENV} or {daily.DEFAULT_BANK_STATS_URL})",
    )
    p_daily.add_argument(
        "--bank-stats-timeout", type=float, default=15.0,
        help="timeout in seconds for --bank-stats-url (default: 15)",
    )
    p_daily.add_argument(
        "--metering-log", default=None,
        help=f"ai usage JSONL file to attribute cost (default: ${daily.METERING_LOG_ENV})",
    )
    p_daily.add_argument("--commit", default=None, help="freeze commit SHA (default: git HEAD)")
    p_daily.add_argument("--git-repo", default=None, help="repository for git HEAD (default: cwd)")
    p_daily.add_argument("--config-label", default="default", help="public-safe config label for the freeze")
    p_daily.add_argument("--taxonomy", help="taxonomy JSON mapping case_id -> class")
    p_daily.add_argument("--adjudication", help="adjudication JSON for extra findings")
    p_daily.add_argument(
        "--publish-dir", default=None,
        help=f"directory for the committed aggregate copy (default: ${daily.PUBLISH_DIR_ENV})",
    )
    p_daily.add_argument(
        "--replace-same-date", action="store_true",
        help="atomically replace an existing published result for the same date",
    )
    p_daily.set_defaults(func=cmd_daily_run)

    p_finalize = sub.add_parser(
        "daily-finalize",
        help="apply taxonomy/adjudication and publish a complete daily run artifact",
    )
    p_finalize.add_argument("--run", required=True, help="daily-run artifact JSON path")
    p_finalize.add_argument("--taxonomy", help="taxonomy JSON mapping case_id -> class")
    p_finalize.add_argument("--adjudication", help="adjudication JSON for extra findings")
    p_finalize.add_argument(
        "--results-dir", default=None,
        help=f"results directory outside the repo (default: ${daily.RESULTS_DIR_ENV} or {daily.DEFAULT_RESULTS_DIR})",
    )
    p_finalize.add_argument(
        "--publish-dir", default=None,
        help=f"directory for the committed aggregate copy (default: ${daily.PUBLISH_DIR_ENV})",
    )
    p_finalize.add_argument(
        "--replace-same-date", action="store_true",
        help="atomically replace an existing published result for the same date",
    )
    p_finalize.set_defaults(func=cmd_daily_finalize)
    return parser


def cmd_freeze(args: argparse.Namespace) -> int:
    """Handle the freeze command."""
    # Validate the invocation before touching the network or any file,
    # so an invalid invocation never does bank-stats work.
    if not args.model:
        raise ValueError("model must be provided explicitly via --model")
    timeout = args.bank_stats_timeout
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError(
            f"--bank-stats-timeout must be a finite positive number of "
            f"seconds, got {timeout!r}"
        )
    bank_stats = None
    if args.bank_stats_file:
        bank_stats = freeze.load_bank_stats_file(args.bank_stats_file)
    elif args.bank_stats_url:
        bank_stats = freeze.load_bank_stats_url(args.bank_stats_url, args.bank_stats_timeout)
    doc = freeze.build_freeze(
        args.model,
        repo_path=args.git_repo,
        extra_flags=args.flag,
        bank_stats=bank_stats,
    )
    text = freeze.render_freeze(doc)
    if args.output:
        # Staged temp file plus one rename, so a failure can never
        # leave a truncated freeze file behind.
        _atomic_write_all([(args.output, text)])
    else:
        sys.stdout.write(text)
    return EXIT_OK


def _build_prices(args: argparse.Namespace) -> Prices:
    prices = Prices()
    if args.price_input is not None:
        prices = Prices(
            input_usd_per_mtok=args.price_input,
            cached_input_usd_per_mtok=prices.cached_input_usd_per_mtok,
            output_usd_per_mtok=prices.output_usd_per_mtok,
        )
    if args.price_cached_input is not None:
        prices = Prices(
            input_usd_per_mtok=prices.input_usd_per_mtok,
            cached_input_usd_per_mtok=args.price_cached_input,
            output_usd_per_mtok=prices.output_usd_per_mtok,
        )
    if args.price_output is not None:
        prices = Prices(
            input_usd_per_mtok=prices.input_usd_per_mtok,
            cached_input_usd_per_mtok=prices.cached_input_usd_per_mtok,
            output_usd_per_mtok=args.price_output,
        )
    return prices.validated()


def cmd_cost_report(args: argparse.Namespace) -> int:
    """Handle the cost-report command."""
    prices = _build_prices(args)
    metering_records = []
    metering_sources: list[dict] = []
    metering_malformed = 0
    metering_truncated = False
    if args.metering_jsonl:
        lines, truncated = metering.read_lines(args.metering_jsonl)
        parsed = metering.parse_metering_lines(lines)
        metering_records = parsed.records
        metering_malformed = parsed.malformed_count
        metering_truncated = truncated
        metering_sources.append({"path": args.metering_jsonl, "origin": "explicit --metering-jsonl"})
    else:
        discovered, origin = metering.discover_metering_path()
        if discovered:
            lines, truncated = metering.read_lines(discovered)
            parsed = metering.parse_metering_lines(lines)
            metering_records = parsed.records
            metering_malformed = parsed.malformed_count
            metering_truncated = truncated
            metering_sources.append({"path": discovered, "origin": origin})

    usage_records = []
    usage_malformed = 0
    usage_clamped = 0
    usage_truncated = False
    if args.usage_log:
        lines, truncated = metering.read_lines(args.usage_log)
        parsed = metering.parse_usage_log_lines(lines, prices)
        kind = args.usage_log_kind or "unknown"
        for record in parsed.records:
            record.kind = kind
        usage_records.extend(parsed.records)
        usage_malformed += parsed.malformed_count
        usage_clamped += parsed.clamped_count
        usage_truncated = usage_truncated or truncated
    if args.usage_jsonl:
        lines, truncated = metering.read_lines(args.usage_jsonl)
        parsed = metering.parse_usage_jsonl_lines(lines, prices)
        usage_records.extend(parsed.records)
        usage_malformed += parsed.malformed_count
        usage_clamped += parsed.clamped_count
        usage_truncated = usage_truncated or truncated

    cost_report = report_mod.build_cost_report(
        metering_records=metering_records,
        metering_sources=metering_sources,
        metering_malformed_count=metering_malformed,
        metering_input_truncated=metering_truncated,
        usage_records=usage_records,
        usage_malformed_count=usage_malformed,
        usage_clamped_count=usage_clamped,
        usage_input_truncated=usage_truncated,
    )
    if args.format == "json":
        sys.stdout.write(render_cost_report_json(cost_report))
    else:
        sys.stdout.write(render_cost_report_markdown(cost_report))
    return EXIT_OK


def cmd_validate_manifest(args: argparse.Namespace) -> int:
    """Handle the validate-manifest command."""
    validation = validate_manifest_file(args.manifest)
    status = "valid" if validation.valid else "invalid"
    # The manifest path is caller-supplied; it is rendered single-line
    # so a hostile path can never forge output lines.
    print(f"manifest {render_control_placeholders(args.manifest)}: {status}")
    counts = validation.counts
    for group in sorted(counts):
        # Count keys are manifest values (languages are free-form), so
        # each key is rendered single-line before it reaches stdout.
        rendered = ", ".join(
            f"{render_control_placeholders(key)}: {counts[group][key]}"
            for key in sorted(counts[group])
        )
        print(f"count by {group}: {{{rendered}}}")
    for error in validation.errors:
        print(f"error at {error['path']}: {error['message']}", file=sys.stderr)
    return EXIT_OK if validation.valid else EXIT_INVALID


def cmd_run(args: argparse.Namespace) -> int:
    """Handle the run command (dry-run by default)."""
    try:
        manifest, _, plan = runner.prepare_run(args.manifest, args.freeze)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return EXIT_INVALID
    print(plan)
    if not args.execute_benchmark:
        print(runner.REFUSAL_NO_FLAG)
        return EXIT_OK
    try:
        runner.run_benchmark(manifest)
    except runner.AdapterNotImplementedError as exc:
        print(exc, file=sys.stderr)
        print(runner.REFUSAL_NOT_IMPLEMENTED, file=sys.stderr)
        return EXIT_NOT_IMPLEMENTED
    return EXIT_OK


def _atomic_write_all(outputs: list[tuple[str, str]]) -> None:
    """Write every (path, text) output via a temp file and one rename.

    All outputs are staged in full (each temp file lives next to its
    destination) before any destination is touched, and the
    destinations are replaced by atomic renames only after every
    staging write succeeded. A failure at any point before the renames
    therefore leaves every pre-existing output untouched.

    Rename order is the list order, so the caller puts the output that
    must never be silently lost last: for the adjudication sheet that
    is the key file, the only record of a blind mapping. If a rename
    fails after earlier ones succeeded, a single-line error names the
    outputs already updated and the outputs left untouched, whose
    previous content is therefore intact — a half-finished run can
    never silently destroy a pre-existing key file.
    """
    for path, _ in outputs:
        if os.path.isdir(path):
            raise ValueError(
                f"output path is a directory: {render_control_placeholders(path)}"
            )
    staged: list[str] = []
    try:
        for path, text in outputs:
            fd, tmp_path = tempfile.mkstemp(
                dir=os.path.dirname(os.path.abspath(path)),
                prefix=".bench-harness-tmp-",
            )
            staged.append(tmp_path)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(text)
        replaced: list[str] = []
        for (path, _), tmp_path in zip(outputs, staged):
            try:
                os.replace(tmp_path, path)
            except OSError as exc:
                untouched = [p for p, _ in outputs if p not in replaced]
                raise ValueError(
                    f"cannot write output {render_control_placeholders(path)}: "
                    f"{render_control_placeholders(exc)}; outputs already "
                    f"updated: {render_control_placeholders(replaced)}; "
                    "outputs not written (previous content intact): "
                    f"{render_control_placeholders(untouched)}"
                ) from exc
            replaced.append(path)
    finally:
        for tmp_path in staged:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _stdout_key_conflict(key_path: str) -> bool:
    """True when stdout is a regular file and key_path names it.

    When the sheet goes to stdout redirected into a file (for
    example ``--key-output sheet.json > sheet.md``), committing the
    key with an atomic rename would silently replace the file stdout
    is writing into — the sheet would be lost. The destination is
    identified by device and inode (so a symlink to it is caught
    too), not by path text. Anything that is not a regular-file
    stdout (a pipe, a terminal, an in-memory capture) cannot
    collide, and a key path that does not exist yet cannot be the
    already-open stdout file.
    """
    try:
        stdout_stat = os.fstat(sys.stdout.fileno())
    except (AttributeError, OSError, ValueError):
        # No fileno (in-memory capture, detached stdout) or none of
        # the caller's business: only a real regular file can match.
        return False
    if not stat.S_ISREG(stdout_stat.st_mode):
        return False
    try:
        key_stat = os.stat(key_path)
    except OSError:
        return False
    return (stdout_stat.st_dev, stdout_stat.st_ino) == (
        key_stat.st_dev,
        key_stat.st_ino,
    )


def cmd_adjudication_sheet(args: argparse.Namespace) -> int:
    """Handle the adjudication-sheet command."""
    if args.results and not args.key_output:
        print(
            "--key-output is required when --results is given",
            file=sys.stderr,
        )
        return EXIT_ERROR
    if args.output and args.key_output:
        same = os.path.realpath(args.output) == os.path.realpath(args.key_output)
        if not same and os.path.exists(args.output) and os.path.exists(args.key_output):
            # Two existing paths can still be hard links to one inode.
            try:
                same = os.path.samefile(args.output, args.key_output)
            except OSError:
                same = False
        if same:
            print(
                "--output and --key-output must not resolve to the same "
                "path: the key file reveals system identities and must "
                "stay separate from the sheet",
                file=sys.stderr,
            )
            return EXIT_ERROR
    if not args.output and args.key_output and _stdout_key_conflict(args.key_output):
        # The sheet goes to stdout, so the key commit must never
        # target the file stdout is redirected into: it would
        # overwrite the very sheet this run is writing.
        print(
            "--key-output must not name the file stdout is redirected "
            "to: committing the key there would overwrite the sheet "
            "written to stdout",
            file=sys.stderr,
        )
        return EXIT_ERROR
    manifest = adjudication.load_manifest(args.manifest)
    results = None
    if args.results:
        results = adjudication.load_results(args.results, manifest)
    # A pinned seed keeps runs reproducible; otherwise a fresh private
    # seed keeps the mapping unguessable. The seed is recorded only in
    # the key file and is never printed or written into the sheet.
    seed = args.seed
    if seed is None:
        seed = adjudication.generate_seed()
        if not args.key_output:
            print(
                "warning: no --key-output given; the anonymization "
                "mapping of this sheet cannot be recovered (pass "
                "--seed to make it reproducible)",
                file=sys.stderr,
            )
    sheet, mapping = adjudication.build_sheet(manifest, results, seed)
    # Both outputs are generated in full in memory first, and the key
    # file is committed only after the sheet is durably delivered.
    # When the sheet goes to a file, both are staged and renamed
    # atomically (the key rename last), so a failure partway never
    # destroys a pre-existing key file — the only record of a blind
    # mapping. When the sheet goes to stdout, it is written and
    # flushed first and the key file is committed only afterwards: a
    # failed stdout write (for example a broken pipe) leaves the old
    # key file byte-identical, so a new key is never paired with an
    # undelivered sheet.
    if not args.output and args.key_output:
        key_text = adjudication.render_key_file(mapping, seed)
        sys.stdout.write(sheet)
        sys.stdout.flush()
        _atomic_write_all([(args.key_output, key_text)])
        return EXIT_OK
    outputs: list[tuple[str, str]] = []
    if args.output:
        outputs.append((args.output, sheet))
    if args.key_output:
        outputs.append(
            (args.key_output, adjudication.render_key_file(mapping, seed))
        )
    _atomic_write_all(outputs)
    if not args.output:
        sys.stdout.write(sheet)
    return EXIT_OK


def _load_json_file(path: str) -> Any:
    import json

    with open(path, "r", encoding="utf-8-sig") as handle:
        return json.load(handle)


def cmd_daily_run(args: argparse.Namespace) -> int:
    """Handle the daily-run command (bank ON only, fail-closed publish)."""
    sample_dir = args.sample_dir or os.environ.get(daily.SAMPLE_DIR_ENV) or daily.DEFAULT_SAMPLE_DIR
    results_dir = args.results_dir or os.environ.get(daily.RESULTS_DIR_ENV) or daily.DEFAULT_RESULTS_DIR
    analyze_url = args.analyze_url or os.environ.get(daily.ANALYZE_URL_ENV) or daily.DEFAULT_ANALYZE_URL
    hints_cmd = args.hints_cmd or os.environ.get(daily.HINTS_CMD_ENV)
    publish_dir = args.publish_dir or os.environ.get(daily.PUBLISH_DIR_ENV)
    metering_log = args.metering_log or os.environ.get(daily.METERING_LOG_ENV)
    commit = args.commit or daily.resolve_git_commit(args.git_repo or os.getcwd())
    if args.bank_stats_file:
        bank_stats = freeze.load_bank_stats_file(args.bank_stats_file)
    else:
        url = args.bank_stats_url or os.environ.get(daily.BANK_STATS_URL_ENV) or daily.DEFAULT_BANK_STATS_URL
        bank_stats = daily.fetch_bank_stats(url, timeout=args.bank_stats_timeout)
    bank_totals = daily._extract_bank_totals(bank_stats)
    taxonomy_map = _load_json_file(args.taxonomy) if args.taxonomy else None
    adjudication_map = _load_json_file(args.adjudication) if args.adjudication else None
    adapter = daily.HttpAnalyzeAdapter(analyze_url, timeout=args.timeout)
    if hints_cmd:
        hint_provider = daily.CommandHintProvider(hints_cmd, timeout=args.hints_timeout)
    else:
        hint_provider = daily.UnavailableHintProvider(
            "no production retrieval hints command configured (--hints-cmd / BENCH_DAILY_HINTS_CMD)"
        )

    def progress(message: str) -> None:
        print(message, file=sys.stderr)

    outcome = daily.run_daily(
        sample_dir=sample_dir,
        results_dir=results_dir,
        date=args.date,
        commit=commit,
        analyze_adapter=adapter,
        hint_provider=hint_provider,
        bank_totals=bank_totals,
        config_label=args.config_label,
        metering_log=metering_log,
        taxonomy_map=taxonomy_map,
        adjudication_map=adjudication_map,
        publish_dir=publish_dir,
        replace_same_date=args.replace_same_date,
        on_progress=progress,
    )
    artifact = outcome["artifact"]
    for mode in daily.RUN_MODES:
        summary = artifact["modes"][mode]["score"]["summary"]
        print(
            f"{mode.upper()}: recall {summary['recall']['label']} "
            f"trap_fp_strict {summary['trap_fp_strict']['label']} "
            f"trap_fp_mechanism_targeted {summary['trap_fp_mechanism_targeted']['label']} "
            f"findings {summary['total_findings']} errored {summary['errored']} "
            f"cost {summary['cost']['status']}"
        )
    print(f"run artifact: {outcome['artifact_path']}")
    print(f"publish_status: {outcome['publish_status']}")
    if outcome.get("publish_error"):
        print(f"publish_error: {outcome['publish_error']}")
    if outcome["published"]:
        finalized = outcome["finalized"]
        targets = [finalized["results_path"], finalized["report_path"]]
        if finalized.get("publish_path"):
            targets.append(finalized["publish_path"])
        print("published: " + " ".join(targets))
        return EXIT_OK
    if outcome["publish_status"] == "pending_taxonomy":
        print(
            "not published yet: write a taxonomy JSON and run "
            f"'daily-finalize --run {outcome['artifact_path']} --taxonomy <file>'"
        )
        return EXIT_PENDING
    if outcome["publish_status"] == "refused":
        return EXIT_ERROR
    return EXIT_ERROR


def cmd_daily_finalize(args: argparse.Namespace) -> int:
    """Handle the daily-finalize command (publish a complete run artifact)."""
    import json

    results_dir = args.results_dir or os.environ.get(daily.RESULTS_DIR_ENV) or daily.DEFAULT_RESULTS_DIR
    publish_dir = args.publish_dir or os.environ.get(daily.PUBLISH_DIR_ENV)
    with open(args.run, "r", encoding="utf-8-sig") as handle:
        artifact = json.load(handle)
    taxonomy_map = _load_json_file(args.taxonomy) if args.taxonomy else None
    adjudication_map = _load_json_file(args.adjudication) if args.adjudication else None
    finalized = daily.finalize_run(
        artifact,
        taxonomy_map=taxonomy_map,
        adjudication_map=adjudication_map,
        results_dir=results_dir,
        publish_dir=publish_dir,
        replace_same_date=args.replace_same_date,
    )
    targets = [finalized["results_path"], finalized["report_path"]]
    if finalized.get("publish_path"):
        targets.append(finalized["publish_path"])
    print("published: " + " ".join(targets))
    return EXIT_OK


def main(argv: Optional[list[str]] = None) -> int:
    """Run the CLI with the given argv (defaults to sys.argv[1:])."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (ValueError, OSError, RuntimeError) as exc:
        # Final backstop: an error message can embed caller-supplied
        # values (paths, ids), so it is rendered single-line with
        # visible placeholders before it reaches stderr.
        print(f"error: {render_control_placeholders(exc)}", file=sys.stderr)
        return EXIT_ERROR
