"""Benchmark and measurement harness scaffolding.

This package is scaffolding only: it captures freeze points, parses
metering and provider usage logs, validates sample manifests, renders a
blind adjudication sheet, and provides a held-out-safe runner that never
reads sample content. Real system adapters are intentionally not
implemented.
"""

__version__ = "0.1.0"
