"""Tests for the CLI exit code: hard failures fail, warnings don't."""

import json

from kev_quality.cli import main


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


def run_audit(tmp_path, entries):
    catalog_path = tmp_path / "catalog.json"
    catalog_path.write_text(
        json.dumps({"vulnerabilities": entries}), encoding="utf-8"
    )
    return main(
        [
            "audit",
            "--input",
            str(catalog_path),
            "--out-dir",
            str(tmp_path / "reports"),
            "--today",
            "2024-06-10",
        ]
    )


def test_clean_catalog_exits_zero(tmp_path):
    assert run_audit(tmp_path, [make_entry()]) == 0
    assert (tmp_path / "reports" / "report.json").exists()


def test_hard_failure_exits_nonzero(tmp_path):
    # The same CVE ID twice fails the duplicate_cve_ids hard check.
    assert run_audit(tmp_path, [make_entry(), make_entry()]) == 1


def test_warnings_only_still_exits_zero(tmp_path):
    # No CWE is a warning, not a hard failure, so the run passes.
    assert run_audit(tmp_path, [make_entry(cwes=[])]) == 0
