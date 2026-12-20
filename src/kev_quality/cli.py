"""Command-line interface.

Usage:
    python -m kev_quality.cli fetch [--data-dir data]
    python -m kev_quality.cli audit [--input data/<snapshot>.json]
                                    [--out-dir reports]
"""

from __future__ import annotations

import argparse
import sys
from datetime import date
from pathlib import Path

from .loader import fetch_catalog, load_catalog
from .report import build_report, write_reports

DEFAULT_DATA_DIR = Path("data")
DEFAULT_OUT_DIR = Path("reports")


def _latest_snapshot(data_dir: Path) -> Path | None:
    snapshots = sorted(data_dir.glob("known_exploited_vulnerabilities_*.json"))
    return snapshots[-1] if snapshots else None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="kev-quality",
        description="Audit the data quality of CISA's KEV catalog.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    fetch_parser = subparsers.add_parser(
        "fetch", help="Download the current KEV catalog into data/"
    )
    fetch_parser.add_argument("--data-dir", type=Path, default=DEFAULT_DATA_DIR)

    audit_parser = subparsers.add_parser(
        "audit", help="Run the audit and write reports/report.md + report.json"
    )
    audit_parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Catalog JSON to audit (default: newest snapshot in data/)",
    )
    audit_parser.add_argument("--data-dir", type=Path, default=DEFAULT_DATA_DIR)
    audit_parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    audit_parser.add_argument(
        "--today",
        type=date.fromisoformat,
        default=None,
        help="Override 'today' (YYYY-MM-DD) for reproducible reports",
    )

    args = parser.parse_args(argv)

    if args.command == "fetch":
        path = fetch_catalog(args.data_dir)
        print(f"Saved catalog snapshot to {path}")
        return 0

    input_path = args.input or _latest_snapshot(args.data_dir)
    if input_path is None:
        print(
            f"No snapshot found in {args.data_dir}/ — run the fetch command first.",
            file=sys.stderr,
        )
        return 1

    catalog = load_catalog(input_path)
    report = build_report(catalog, today=args.today)
    markdown_path, json_path = write_reports(report, args.out_dir)

    failed = [c for c in report["checks"] if c["status"] == "fail"]
    warned = [c for c in report["checks"] if c["status"] == "warn"]
    print(
        f"Audited {report['entries_audited']} entries from {input_path}: "
        f"{len(report['checks'])} checks, {len(failed)} failed, "
        f"{len(warned)} with warnings."
    )
    print(f"Wrote {markdown_path} and {json_path}")
    # Exit non-zero when a hard check fails, so the audit can gate a
    # CI or cron run. Warnings (overdue entries, missing CWEs) do not
    # fail the run: the real catalog always has some of both.
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
