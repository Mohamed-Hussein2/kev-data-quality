# KEV Data-Quality Report

- Generated: 2026-12-12
- Catalog: CISA Catalog of Known Exploited Vulnerabilities
- Catalog version: 2026.12.11 (released 2026-12-11T20:18:40.5654Z)
- Entries audited: 1826

## Checks

| Check | Status | Checked | Failed |
|---|---|---:|---:|
| required_fields | ✅ pass | 1826 | 0 |
| duplicate_cve_ids | ✅ pass | 1826 | 0 |
| cve_id_format | ✅ pass | 1826 | 0 |
| valid_dates | ✅ pass | 1826 | 0 |
| future_date_added | ✅ pass | 1826 | 0 |
| due_date_logic | ✅ pass | 1826 | 0 |
| overdue_entries | ⚠️ warn | 1826 | 1813 |
| ransomware_values | ✅ pass | 1826 | 0 |
| cwe_format | ✅ pass | 1826 | 0 |
| missing_cwes | ⚠️ warn | 1826 | 175 |
| vendor_product_consistency | ✅ pass | 1826 | 0 |
| notes_references | ✅ pass | 1826 | 0 |
| addition_anomalies | ✅ pass | 1826 | 0 |

### Findings in detail

**required_fields** — Required fields are present and non-empty.
No problems found.

**duplicate_cve_ids** — CVE IDs are unique.
No problems found.

**cve_id_format** — CVE IDs match CVE-YYYY-NNNN format.
No problems found.

**valid_dates** — dateAdded and dueDate are valid ISO dates.
No problems found.

**future_date_added** — No dateAdded lies in the future.
No problems found.

**due_date_logic** — dueDate is on/after dateAdded with a window of at most 365 days.
No problems found.

**overdue_entries** — Entries past their dueDate (informational).
1813 of 1826 entries flagged. Examples:
- `CVE-2026-145693: due 2026-12-10`
- `CVE-2026-139934: due 2026-12-07`
- `CVE-2026-80325: due 2026-12-07`
- `CVE-2026-80326: due 2026-12-07`
- `CVE-2026-61500: due 2026-12-03`

**ransomware_values** — knownRansomwareCampaignUse is 'Known' or 'Unknown'.
No problems found.

**cwe_format** — CWE identifiers match CWE-NNN format.
No problems found.

**missing_cwes** — Entries carry at least one CWE (informational).
175 of 1826 entries flagged. Examples:
- `CVE-2026-53362: no CWE listed`
- `CVE-2015-3246: no CWE listed`
- `CVE-2015-5287: no CWE listed`
- `CVE-2019-1068: no CWE listed`
- `CVE-2024-21182: no CWE listed`

**vendor_product_consistency** — Vendor/product names have consistent spelling and no stray whitespace.
No problems found.

**notes_references** — Notes include at least one reference URL.
No problems found.

**addition_anomalies** — No outlier addition years or impossible CVE-year/dateAdded pairs.
No problems found.

## Catalog at a glance

- Distinct vendors: 305
- Overdue entries: 1813 (99.3%)
- Known ransomware use: 364 (19.9%)
- Median remediation window: 21.0 days

### Top vendors

| Vendor | Entries |
|---|---:|
| Microsoft | 395 |
| Cisco | 105 |
| Apple | 96 |
| Adobe | 83 |
| Google | 77 |
| Oracle | 46 |
| Apache | 43 |
| Ivanti | 38 |
| Fortinet | 33 |
| Linux | 33 |

### Most common CWEs

| CWE | Entries |
|---|---:|
| CWE-20 | 121 |
| CWE-78 | 117 |
| CWE-787 | 106 |
| CWE-416 | 96 |
| CWE-119 | 88 |
| CWE-22 | 83 |
| CWE-94 | 75 |
| CWE-502 | 74 |
| CWE-287 | 52 |
| CWE-306 | 43 |

### Additions by year

| Year | Entries added |
|---|---:|
| 2021 | 311 |
| 2022 | 555 |
| 2023 | 187 |
| 2024 | 186 |
| 2025 | 245 |
| 2026 | 342 |
