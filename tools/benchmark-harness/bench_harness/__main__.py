"""Module entry point: ``python -m bench_harness <command>``."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
