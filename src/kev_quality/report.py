"""Rendering the audit as Markdown (for humans) and JSON (for tools)."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

from .analysis import summarise
from .checks import CheckResult, run_all_checks


def build_report(catalog: dict, today: date | None = None) -> dict:
    """Run checks + analysis over a catalog and bundle the results."""
    today = today or date.today()
    entries = catalog["vulnerabilities"]
    checks = run_all_checks(entries, today)
    return {
        "generated_on": today.isoformat(),
        "catalog_title": catalog.get("title"),
        "catalog_version": catalog.get("catalogVersion"),
        "catalog_date_released": catalog.get("dateReleased"),
        "catalog_count_field": catalog.get("count"),
        "entries_audited": len(entries),
        "checks": [check.to_dict() for check in checks],
        "analysis": summarise(entries, today),
    }


def _status_label(status: str) -> str:
    return {"pass": "✅ pass", "warn": "⚠️ warn", "fail": "❌ fail"}[status]


def render_markdown(report: dict) -> str:
    analysis = report["analysis"]
    lines = [
        "# KEV Data-Quality Report",
        "",
        f"- Generated: {report['generated_on']}",
        f"- Catalog: {report['catalog_title']}",
        f"- Catalog version: {report['catalog_version']} "
        f"(released {report['catalog_date_released']})",
        f"- Entries audited: {report['entries_audited']}",
        "",
        "## Checks",
        "",
        "| Check | Status | Checked | Failed |",
        "|---|---|---:|---:|",
    ]
    for check in report["checks"]:
        lines.append(
            f"| {check['name']} | {_status_label(check['status'])} "
            f"| {check['checked']} | {check['failed']} |"
        )

    lines += ["", "### Findings in detail", ""]
    for check in report["checks"]:
        lines.append(f"**{check['name']}** — {check['description']}.")
        if check["failed"]:
            lines.append(
                f"{check['failed']} of {check['checked']} entries flagged. Examples:"
            )
            lines += [f"- `{example}`" for example in check["examples"]]
        else:
            lines.append("No problems found.")
        lines.append("")

    lines += [
        "## Catalog at a glance",
        "",
        f"- Distinct vendors: {analysis['distinct_vendors']}",
        f"- Overdue entries: {analysis['overdue_entries']} "
        f"({analysis['overdue_percent']}%)",
        f"- Known ransomware use: {analysis['ransomware_known']} "
        f"({analysis['ransomware_known_percent']}%)",
        f"- Median remediation window: "
        f"{analysis['median_remediation_window_days']} days",
        "",
        "### Top vendors",
        "",
        "| Vendor | Entries |",
        "|---|---:|",
    ]
    lines += [f"| {vendor} | {count} |" for vendor, count in analysis["top_vendors"]]
    lines += ["", "### Most common CWEs", "", "| CWE | Entries |", "|---|---:|"]
    lines += [f"| {cwe} | {count} |" for cwe, count in analysis["top_cwes"]]
    lines += ["", "### Additions by year", "", "| Year | Entries added |", "|---|---:|"]
    lines += [
        f"| {year} | {count} |" for year, count in analysis["additions_by_year"]
    ]
    lines.append("")
    return "\n".join(lines)


def write_reports(report: dict, out_dir: str | Path) -> tuple[Path, Path]:
    """Write report.md and report.json into ``out_dir``."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    markdown_path = out_dir / "report.md"
    json_path = out_dir / "report.json"
    markdown_path.write_text(render_markdown(report), encoding="utf-8")
    json_path.write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return markdown_path, json_path
