"""Tests for the KEV checks, using small hand-made fixtures (no network)."""

from datetime import date

from kev_quality.analysis import summarise
from kev_quality.checks import (
    check_addition_anomalies,
    check_cwe_format,
    check_due_date_after_added,
    check_duplicate_cve_ids,
    check_future_date_added,
    check_missing_cwes,
    check_overdue_entries,
    check_ransomware_values,
    check_required_fields,
    check_valid_dates,
    check_vendor_product_consistency,
    run_all_checks,
)

TODAY = date(2026, 12, 12)


def make_entry(**overrides):
    entry = {
        "cveID": "CVE-2024-12345",
        "vendorProject": "ExampleSoft",
        "product": "ExampleServer",
        "vulnerabilityName": "ExampleServer Remote Code Execution Vulnerability",
        "dateAdded": "2024-06-01",
        "shortDescription": "ExampleServer allows remote code execution.",
        "requiredAction": "Apply vendor mitigations.",
        "dueDate": "2024-06-22",
        "knownRansomwareCampaignUse": "Unknown",
        "notes": "See https://example.com/advisory for details.",
        "cwes": ["CWE-78"],
    }
    entry.update(overrides)
    return entry


def test_clean_entry_passes_everything():
    results = run_all_checks([make_entry()], today=date(2024, 6, 10))
    assert all(result.status == "pass" for result in results)


def test_missing_required_field_is_flagged():
    entry = make_entry()
    del entry["dueDate"]
    result = check_required_fields([entry])
    assert result.status == "fail"
    assert result.failed == 1
    assert "dueDate" in result.examples[0]


def test_empty_string_counts_as_missing():
    result = check_required_fields([make_entry(product="  ")])
    assert result.failed == 1


def test_duplicate_cve_ids_are_flagged():
    entries = [make_entry(), make_entry(), make_entry(cveID="CVE-2024-99999")]
    result = check_duplicate_cve_ids(entries)
    # Both entries sharing the ID are flagged, not just the ID itself.
    assert (result.failed, result.passed) == (2, 1)
    assert "CVE-2024-12345" in result.examples[0]


def test_invalid_dates_are_flagged():
    result = check_valid_dates([make_entry(dateAdded="June 1, 2024")])
    assert result.failed == 1


def test_future_date_added_is_flagged():
    result = check_future_date_added(
        [make_entry(dateAdded="2027-01-01", dueDate="2027-01-22")], TODAY
    )
    assert result.failed == 1


def test_due_date_before_added_is_flagged():
    result = check_due_date_after_added(
        [make_entry(dateAdded="2024-06-22", dueDate="2024-06-01")]
    )
    assert result.failed == 1


def test_overdue_entries_warn_not_fail():
    result = check_overdue_entries([make_entry()], TODAY)
    assert result.status == "warn"
    assert result.failed == 1


def test_unexpected_ransomware_value_is_flagged():
    result = check_ransomware_values(
        [make_entry(knownRansomwareCampaignUse="Maybe")]
    )
    assert result.failed == 1


def test_malformed_cwe_is_flagged():
    result = check_cwe_format([make_entry(cwes=["CWE-78", "command injection"])])
    assert result.failed == 1


def test_missing_cwes_warn():
    result = check_missing_cwes([make_entry(cwes=[])])
    assert result.status == "warn"
    assert result.failed == 1


def test_vendor_spelling_variants_are_flagged():
    entries = [
        make_entry(),
        make_entry(cveID="CVE-2024-22222", vendorProject="examplesoft"),
    ]
    result = check_vendor_product_consistency(entries)
    # Both spellings' entries are affected by the split.
    assert (result.failed, result.passed) == (2, 0)


def test_failed_counts_entries_not_problems():
    # One entry with two bad dates is one failed entry, so "passed"
    # can never go negative in the report.
    entry = make_entry(dateAdded="bad", dueDate="also bad")
    result = check_valid_dates([entry])
    assert (result.checked, result.failed, result.passed) == (1, 1, 0)
    assert "dateAdded" in result.examples[0]
    assert "dueDate" in result.examples[0]


def test_two_malformed_cwes_count_as_one_failed_entry():
    result = check_cwe_format([make_entry(cwes=["nope", "also nope"])])
    assert (result.failed, result.passed) == (1, 0)


def test_stray_whitespace_in_both_names_counts_once():
    entry = make_entry(vendorProject=" ExampleSoft ", product=" ExampleServer ")
    result = check_vendor_product_consistency([entry])
    assert (result.failed, result.passed) == (1, 0)


def test_impossible_cve_year_is_flagged():
    entry = make_entry(cveID="CVE-2027-12345", dateAdded="2026-06-01")
    result = check_addition_anomalies([entry])
    assert result.failed == 1


def test_summarise_counts():
    entries = [
        make_entry(),
        make_entry(
            cveID="CVE-2025-11111",
            dateAdded="2025-01-10",
            dueDate="2027-01-31",
            knownRansomwareCampaignUse="Known",
            cwes=["CWE-78", "CWE-20"],
        ),
    ]
    summary = summarise(entries, today=TODAY)
    assert summary["total_entries"] == 2
    assert summary["overdue_entries"] == 1
    assert summary["overdue_percent"] == 50.0
    assert summary["ransomware_known"] == 1
    assert summary["top_vendors"][0] == ("ExampleSoft", 2)
    assert summary["top_cwes"][0] == ("CWE-78", 2)
    assert summary["additions_by_year"] == [(2024, 1), (2025, 1)]
