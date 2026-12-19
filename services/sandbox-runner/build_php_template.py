#!/usr/bin/env python3
"""Build the minimal Veriforge E2B PHP sandbox template (`veriforge-php`).

Reads `E2B_API_KEY` strictly from the environment (never hardcoded or printed).
Installs `php-cli` and `php-sqlite3` on top of the E2B base image with
`--no-install-recommends` so WordPress/PHP PoC harnesses execute directly with
a real `php` binary inside network-disabled E2B sandboxes.
"""

from __future__ import annotations

import argparse
import os
import sys

DEFAULT_TEMPLATE_NAME = "veriforge-php"
DEFAULT_PHP_PACKAGES = ("php-cli", "php-sqlite3")


def build_template_definition() -> object:
    """Construct the E2B Template builder for the minimal PHP runtime."""
    from e2b import Template

    return (
        Template()
        .from_base_image()
        .apt_install(list(DEFAULT_PHP_PACKAGES), no_install_recommends=True)
        .run_cmd("php -v")
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build Veriforge E2B PHP template")
    parser.add_argument(
        "--name",
        default=os.getenv("VERIFORGE_E2B_PHP_TEMPLATE", DEFAULT_TEMPLATE_NAME).strip()
        or DEFAULT_TEMPLATE_NAME,
        help=f"E2B template alias/name (default: {DEFAULT_TEMPLATE_NAME})",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="After build, spin up an offline sandbox and verify `php -v` and sqlite3",
    )
    args = parser.parse_args(argv)

    api_key = os.getenv("E2B_API_KEY", "").strip()
    if not api_key:
        print("ERROR: E2B_API_KEY environment variable is required", file=sys.stderr)
        return 2

    from e2b import Sandbox, Template

    template = build_template_definition()
    print(f"Building E2B template {args.name!r} with packages {list(DEFAULT_PHP_PACKAGES)}...", flush=True)
    info = Template.build(
        template,
        args.name,
        api_key=api_key,
        on_build_logs=lambda entry: print(f"[e2b-build] {entry.message}", flush=True),
    )
    print(f"Built template alias={info.alias!r} template_id={info.template_id!r} build_id={info.build_id!r}", flush=True)

    if args.verify:
        sbx = Sandbox.create(
            template=args.name,
            timeout=60,
            allow_internet_access=False,
            api_key=api_key,
            metadata={"app": "veriforge-php-verify"},
        )
        try:
            res = sbx.commands.run("php -v && php -r 'echo extension_loaded(\"sqlite3\") ? \"SQLITE3_OK\\n\" : \"SQLITE3_MISSING\\n\";'", timeout=10)
            print(f"Verify exit={res.exit_code}\n{res.stdout}", flush=True)
            if res.exit_code != 0 or "PHP " not in (res.stdout or "") or "SQLITE3_OK" not in (res.stdout or ""):
                print(f"Verify failed stderr: {res.stderr}", file=sys.stderr)
                return 1
        finally:
            sbx.kill()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
