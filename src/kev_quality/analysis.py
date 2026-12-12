"""Small descriptive analysis of the catalog, computed from real data."""

from __future__ import annotations

import statistics
from collections import Counter
from datetime import date


def _parse_date(value: object) -> date | None:
    if not isinstance(value, str):
        return None
    try:
        return date.fromisoformat(value)
    except ValueError:
        return None


def summarise(entries: list[dict], today: date | None = None) -> dict:
    """Return headline numbers: size, vendors, CWEs, overdue share."""
    today = today or date.today()
    total = len(entries)

    vendors = Counter(entry.get("vendorProject", "") for entry in entries)
    cwes = Counter(cwe for entry in entries for cwe in entry.get("cwes") or [])
    by_year = Counter(
        added.year
        for entry in entries
        if (added := _parse_date(entry.get("dateAdded"))) is not None
    )

    overdue = sum(
        1
        for entry in entries
        if (due := _parse_date(entry.get("dueDate"))) is not None and due < today
    )
    ransomware_known = sum(
        1
        for entry in entries
        if entry.get("knownRansomwareCampaignUse") == "Known"
    )
    windows = [
        (due - added).days
        for entry in entries
        if (added := _parse_date(entry.get("dateAdded"))) is not None
        and (due := _parse_date(entry.get("dueDate"))) is not None
    ]

    return {
        "total_entries": total,
        "distinct_vendors": len(vendors),
        "top_vendors": vendors.most_common(10),
        "top_cwes": cwes.most_common(10),
        "additions_by_year": sorted(by_year.items()),
        "overdue_entries": overdue,
        "overdue_percent": round(100 * overdue / total, 1) if total else 0.0,
        "ransomware_known": ransomware_known,
        "ransomware_known_percent": (
            round(100 * ransomware_known / total, 1) if total else 0.0
        ),
        "median_remediation_window_days": (
            statistics.median(windows) if windows else None
        ),
    }
