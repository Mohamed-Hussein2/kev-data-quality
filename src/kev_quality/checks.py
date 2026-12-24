"""Data-quality checks for KEV catalog entries.

Every check takes the list of vulnerability dicts (plus ``today`` where
dates matter) and returns a :class:`CheckResult`. A check never raises
on bad data — bad data is exactly what it is looking for, so problems
are counted and a few examples are kept for the report.
"""

from __future__ import annotations

import re
import statistics
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import date

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
CWE_RE = re.compile(r"^CWE-\d+$")

# Fields every entry is expected to carry with a non-empty value.
# ``cwes`` is deliberately not in this list: CISA leaves it empty for
# some entries, which gets its own check below instead of drowning
# this one.
REQUIRED_FIELDS = [
    "cveID",
    "vendorProject",
    "product",
    "vulnerabilityName",
    "dateAdded",
    "shortDescription",
    "requiredAction",
    "dueDate",
    "knownRansomwareCampaignUse",
    "notes",
]

RANSOMWARE_VALUES = {"Known", "Unknown"}
MAX_EXAMPLES = 5


@dataclass
class CheckResult:
    """Outcome of one check: counts plus a handful of examples."""

    name: str
    description: str
    checked: int
    failed: int
    examples: list[str] = field(default_factory=list)
    # "warn" is for findings that are worth knowing but are not
    # necessarily data errors (e.g. entries past their due date).
    severity: str = "fail"

    @property
    def passed(self) -> int:
        return self.checked - self.failed

    @property
    def status(self) -> str:
        if self.failed == 0:
            return "pass"
        return self.severity

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "description": self.description,
            "status": self.status,
            "checked": self.checked,
            "passed": self.passed,
            "failed": self.failed,
            "examples": self.examples,
        }


def _parse_date(value: object) -> date | None:
    if not isinstance(value, str):
        return None
    try:
        return date.fromisoformat(value)
    except ValueError:
        return None


def _result(
    name, description, checked, failures, severity="fail", failed_count=None
) -> CheckResult:
    # ``failed`` counts entries with at least one problem, not problems:
    # one entry can have two bad dates, and counting problems would make
    # ``passed`` (checked - failed) go negative. Checks whose example
    # messages are not one-per-entry pass their entry count explicitly.
    return CheckResult(
        name=name,
        description=description,
        checked=checked,
        failed=len(failures) if failed_count is None else failed_count,
        examples=failures[:MAX_EXAMPLES],
        severity=severity,
    )


def check_required_fields(entries: list[dict]) -> CheckResult:
    """Every entry has all required fields, present and non-empty."""
    failures = []
    for entry in entries:
        missing = [
            name
            for name in REQUIRED_FIELDS
            if entry.get(name) is None
            or (isinstance(entry.get(name), str) and not entry[name].strip())
        ]
        if missing:
            failures.append(
                f"{entry.get('cveID', '<no cveID>')}: missing {', '.join(missing)}"
            )
    return _result(
        "required_fields",
        "Required fields are present and non-empty",
        len(entries),
        failures,
    )


def check_duplicate_cve_ids(entries: list[dict]) -> CheckResult:
    """No CVE ID appears more than once in the catalog."""
    counts = Counter(entry.get("cveID") for entry in entries)
    failures = [
        f"{cve_id} appears {count} times"
        for cve_id, count in counts.most_common()
        if cve_id and count > 1
    ]
    # Every entry sharing a duplicated ID is flagged, not just the ID.
    flagged = sum(count for cve_id, count in counts.items() if cve_id and count > 1)
    return _result(
        "duplicate_cve_ids",
        "CVE IDs are unique",
        len(entries),
        failures,
        failed_count=flagged,
    )


def check_cve_id_format(entries: list[dict]) -> CheckResult:
    """CVE IDs match the CVE-YYYY-NNNN pattern."""
    failures = [
        f"Malformed CVE ID: {entry.get('cveID')!r}"
        for entry in entries
        if not CVE_RE.match(str(entry.get("cveID", "")))
    ]
    return _result(
        "cve_id_format",
        "CVE IDs match CVE-YYYY-NNNN format",
        len(entries),
        failures,
    )


def check_valid_dates(entries: list[dict]) -> CheckResult:
    """dateAdded and dueDate are parseable ISO dates."""
    failures = []
    for entry in entries:
        bad = [
            f"{field_name}={entry.get(field_name)!r}"
            for field_name in ("dateAdded", "dueDate")
            if _parse_date(entry.get(field_name)) is None
        ]
        if bad:
            failures.append(
                f"{entry.get('cveID')}: invalid ISO date(s): {', '.join(bad)}"
            )
    return _result(
        "valid_dates",
        "dateAdded and dueDate are valid ISO dates",
        len(entries),
        failures,
    )


def check_future_date_added(entries: list[dict], today: date) -> CheckResult:
    """No entry claims to have been added in the future."""
    failures = []
    for entry in entries:
        added = _parse_date(entry.get("dateAdded"))
        if added and added > today:
            failures.append(
                f"{entry.get('cveID')}: dateAdded {added} is after {today}"
            )
    return _result(
        "future_date_added",
        "No dateAdded lies in the future",
        len(entries),
        failures,
    )


def check_due_date_after_added(entries: list[dict]) -> CheckResult:
    """dueDate is never earlier than dateAdded, and the window is sane."""
    failures = []
    for entry in entries:
        added = _parse_date(entry.get("dateAdded"))
        due = _parse_date(entry.get("dueDate"))
        if not (added and due):
            continue  # unparseable dates are reported by valid_dates
        window = (due - added).days
        if window < 0:
            failures.append(
                f"{entry.get('cveID')}: dueDate {due} is before dateAdded {added}"
            )
        elif window > 365:
            failures.append(
                f"{entry.get('cveID')}: remediation window is {window} days"
            )
    return _result(
        "due_date_logic",
        "dueDate is on/after dateAdded with a window of at most 365 days",
        len(entries),
        failures,
    )


def check_overdue_entries(entries: list[dict], today: date) -> CheckResult:
    """Entries whose dueDate has passed.

    This is expected for an old catalog — federal agencies were meant
    to remediate by then — so it is a warning, not a data error. It is
    still the single most useful number for prioritisation.
    """
    failures = []
    for entry in entries:
        due = _parse_date(entry.get("dueDate"))
        if due and due < today:
            failures.append(f"{entry.get('cveID')}: due {due}")
    return _result(
        "overdue_entries",
        "Entries past their dueDate (informational)",
        len(entries),
        failures,
        severity="warn",
    )


def check_ransomware_values(entries: list[dict]) -> CheckResult:
    """knownRansomwareCampaignUse only uses CISA's documented values."""
    failures = [
        f"{entry.get('cveID')}: knownRansomwareCampaignUse="
        f"{entry.get('knownRansomwareCampaignUse')!r}"
        for entry in entries
        if entry.get("knownRansomwareCampaignUse") not in RANSOMWARE_VALUES
    ]
    return _result(
        "ransomware_values",
        "knownRansomwareCampaignUse is 'Known' or 'Unknown'",
        len(entries),
        failures,
    )


def check_cwe_format(entries: list[dict]) -> CheckResult:
    """Every listed CWE matches CWE-NNN format."""
    failures = []
    for entry in entries:
        bad = [
            cwe for cwe in entry.get("cwes") or [] if not CWE_RE.match(str(cwe))
        ]
        if bad:
            failures.append(f"{entry.get('cveID')}: malformed CWE(s) {bad!r}")
    return _result(
        "cwe_format",
        "CWE identifiers match CWE-NNN format",
        len(entries),
        failures,
    )


def check_missing_cwes(entries: list[dict]) -> CheckResult:
    """Entries with no CWE classification at all (warning)."""
    failures = [
        f"{entry.get('cveID')}: no CWE listed"
        for entry in entries
        if not entry.get("cwes")
    ]
    return _result(
        "missing_cwes",
        "Entries carry at least one CWE (informational)",
        len(entries),
        failures,
        severity="warn",
    )


def check_vendor_product_consistency(entries: list[dict]) -> CheckResult:
    """Vendor/product names are spelled consistently.

    Catches the same vendor appearing under different capitalisation or
    with stray whitespace, which silently breaks grouping by vendor in
    any downstream analysis.
    """
    failures = []
    flagged: set[int] = set()
    variants: dict[str, set[str]] = defaultdict(set)
    variant_entries: dict[str, list[int]] = defaultdict(list)
    for index, entry in enumerate(entries):
        vendor = entry.get("vendorProject") or ""
        variants[vendor.strip().lower()].add(vendor)
        variant_entries[vendor.strip().lower()].append(index)
        stray = [
            f"{field_name}={entry[field_name]!r}"
            for field_name in ("vendorProject", "product")
            if isinstance(entry.get(field_name), str)
            and entry[field_name] != entry[field_name].strip()
        ]
        if stray:
            flagged.add(index)
            failures.append(
                f"{entry.get('cveID')}: stray whitespace in {', '.join(stray)}"
            )
    for key, spellings in variants.items():
        if len(spellings) > 1:
            # Every entry under any spelling is affected by the split.
            flagged.update(variant_entries[key])
            failures.append(f"Vendor spelled multiple ways: {sorted(spellings)}")
    return _result(
        "vendor_product_consistency",
        "Vendor/product names have consistent spelling and no stray whitespace",
        len(entries),
        failures,
        failed_count=len(flagged),
    )


def check_notes_have_references(entries: list[dict]) -> CheckResult:
    """Notes contain at least one reference URL."""
    failures = [
        f"{entry.get('cveID')}: notes contain no URL"
        for entry in entries
        if "http" not in str(entry.get("notes", ""))
    ]
    return _result(
        "notes_references",
        "Notes include at least one reference URL",
        len(entries),
        failures,
    )


def check_addition_anomalies(entries: list[dict]) -> CheckResult:
    """Flag unusual addition patterns.

    Two signals: a calendar year whose additions are a statistical
    outlier versus the other years, and entries whose CVE year is
    later than the year they were added (impossible if both are
    correct).
    """
    failures = []
    flagged: set[int] = set()
    by_year = Counter(
        added.year
        for entry in entries
        if (added := _parse_date(entry.get("dateAdded"))) is not None
    )
    if len(by_year) >= 4:
        counts = list(by_year.values())
        mean = statistics.mean(counts)
        stdev = statistics.pstdev(counts)
        for year, count in sorted(by_year.items()):
            if stdev and count > mean + 2 * stdev:
                flagged.update(
                    index
                    for index, entry in enumerate(entries)
                    if (added := _parse_date(entry.get("dateAdded"))) is not None
                    and added.year == year
                )
                failures.append(
                    f"{year}: {count} additions, well above the yearly "
                    f"mean of {mean:.0f}"
                )
    for index, entry in enumerate(entries):
        cve_id = str(entry.get("cveID", ""))
        added = _parse_date(entry.get("dateAdded"))
        if CVE_RE.match(cve_id) and added:
            cve_year = int(cve_id.split("-")[1])
            if cve_year > added.year:
                flagged.add(index)
                failures.append(
                    f"{cve_id}: CVE year {cve_year} is after dateAdded {added}"
                )
    return _result(
        "addition_anomalies",
        "No outlier addition years or impossible CVE-year/dateAdded pairs",
        len(entries),
        failures,
        severity="warn",
        failed_count=len(flagged),
    )


def run_all_checks(entries: list[dict], today: date | None = None) -> list[CheckResult]:
    """Run every check and return the results in a stable order."""
    today = today or date.today()
    return [
        check_required_fields(entries),
        check_duplicate_cve_ids(entries),
        check_cve_id_format(entries),
        check_valid_dates(entries),
        check_future_date_added(entries, today),
        check_due_date_after_added(entries),
        check_overdue_entries(entries, today),
        check_ransomware_values(entries),
        check_cwe_format(entries),
        check_missing_cwes(entries),
        check_vendor_product_consistency(entries),
        check_notes_have_references(entries),
        check_addition_anomalies(entries),
    ]
