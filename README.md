# kev-data-quality

A small audit tool for CISA's [Known Exploited Vulnerabilities (KEV)](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalog.

## Why I built this

I'm a computer science graduate (cybersecurity track) building a portfolio at the
intersection of data analysis and security. KEV is one of the datasets I keep
coming back to: it's the list of vulnerabilities that are *actually being
exploited*, and a lot of patch-prioritisation work starts from it.

That only works if the data is trustworthy. Before I built anything on top of
the catalog, I wanted to answer a basic question: how clean is it, really?
Are there duplicate CVE IDs? Broken dates? Entries with no CWE? So I wrote
this tool to check, and ran it on the real catalog.

## What it checks

| Check | What it looks for |
|---|---|
| `required_fields` | Required fields present and non-empty |
| `duplicate_cve_ids` | The same CVE ID appearing more than once |
| `cve_id_format` | IDs matching the `CVE-YYYY-NNNN` pattern |
| `valid_dates` | `dateAdded` / `dueDate` parseable as ISO dates |
| `future_date_added` | Entries supposedly added in the future |
| `due_date_logic` | `dueDate` before `dateAdded`, or windows over 365 days |
| `overdue_entries` | Entries past their due date (warning, not an error) |
| `ransomware_values` | `knownRansomwareCampaignUse` outside `Known`/`Unknown` |
| `cwe_format` | CWE IDs matching the `CWE-NNN` pattern |
| `missing_cwes` | Entries with no CWE classification (warning) |
| `vendor_product_consistency` | Same vendor spelled different ways, stray whitespace |
| `notes_references` | Notes with no reference URL |
| `addition_anomalies` | Outlier addition years, CVE year after `dateAdded` |

Each check reports how many entries it examined, how many failed (entries
with at least one problem, so one entry with two bad dates counts once),
and a few examples. The audit writes both a Markdown report (for reading) and a JSON
report (for feeding into something else).

## Findings from the current catalog

Snapshot taken 12 December 2026, catalog version 2026.12.11,
**1,826 entries** across **305 vendors**. Full output is in
[`reports/report.md`](reports/report.md).

- **The catalog is structurally clean.** All 11 hard checks passed: no
  duplicates, no malformed CVE or CWE IDs, no broken or future dates, no
  due dates before addition dates, no inconsistent vendor spellings. For a
  dataset maintained by hand across many sources, that's genuinely good.
- **175 entries (9.6%) have no CWE.** This is the one real gap I found. If
  you're grouping exploited vulnerabilities by weakness type — which is
  exactly what I wanted to do — about one entry in ten silently drops out.
- **1,813 entries (99.3%) are past their due date.** That sounds alarming
  until you think about it: the due date is the deadline CISA set for federal
  agencies, and the catalog keeps growing, so almost everything in it is
  "overdue" by construction. Only 13 entries were still inside their window.
  It's a good reminder that "overdue" here doesn't mean "unpatched everywhere".
- **Microsoft dominates:** 395 entries, 21.6% of the whole catalog. Cisco
  (105) and Apple (96) are a distant second and third.
- **Most common weakness:** CWE-20 (improper input validation, 121 entries),
  followed by CWE-78 (OS command injection, 117) and CWE-787 (out-of-bounds
  write, 106). Memory-safety and injection bugs are still the main story.
- **364 entries (19.9%) have known ransomware use.**
- **Additions by year:** 2021: 311, 2022: 555, 2023: 187, 2024: 186,
  2025: 245, 2026: 342 (and the year isn't over). The 2022 spike is the
  catalog's initial backfill catching up, not a sudden explosion of exploits.
- **Median remediation window is 21 days** from `dateAdded` to `dueDate`.

## How to run

Python 3.10+, no third-party dependencies for the tool itself.

```bash
# Download a fresh snapshot into data/
python scripts/fetch_kev.py

# Run the audit on the newest snapshot in data/
PYTHONPATH=src python -m kev_quality.cli audit

# Or audit a specific file
PYTHONPATH=src python -m kev_quality.cli audit --input data/known_exploited_vulnerabilities_2026-12-12.json
```

Reports land in `reports/report.md` and `reports/report.json`.

The audit exits with code `1` if any hard check fails, and `0` otherwise,
so it can gate a CI or scheduled run. Warnings (overdue entries, missing
CWEs) don't affect the exit code — the real catalog always has some.

## Tests

```bash
pip install pytest
python -m pytest
```

21 tests, all using small hand-made fixtures — no network needed.

## Project layout

```
data/       dated snapshots of the catalog (one included)
reports/    generated audit reports
scripts/    fetch_kev.py — refresh the snapshot
src/kev_quality/
  loader.py    download + load the catalog
  checks.py    the 13 data-quality checks
  analysis.py  headline numbers (vendors, CWEs, overdue share)
  report.py    Markdown/JSON report rendering
  cli.py       command-line entry point
tests/      pytest suite
```

## Limitations

- This checks the catalog's *internal consistency*, not whether CISA's
  entries are correct against the real world. A well-formatted but wrong
  date would pass.
- "Overdue" is measured against CISA's federal due dates, which don't apply
  to everyone who uses the catalog.
- Vendor grouping is by the exact `vendorProject` string. The consistency
  check catches spelling variants, but related names (e.g. a vendor and its
  subsidiary) still count separately.
- One snapshot is a point in time. Comparing snapshots over time — how
  entries change, whether CWEs get filled in later — is the obvious next
  step, and the dated filenames in `data/` are there to make that possible.

## Author

Mohamed Hussein — [github.com/Mohamed-Hussein2](https://github.com/Mohamed-Hussein2)

## License

MIT — see [LICENSE](LICENSE). The KEV catalog data itself is published by
CISA; the snapshot in `data/` is included so the report is reproducible.
