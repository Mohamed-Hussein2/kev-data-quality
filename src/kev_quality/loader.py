"""Loading and fetching the KEV catalog.

The catalog is a single JSON document published by CISA. Keeping the
download separate from the audit means checks can run offline against a
dated snapshot, which also makes results reproducible.
"""

from __future__ import annotations

import json
import urllib.parse
import urllib.request
from datetime import date
from pathlib import Path

KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)


def load_catalog(path: str | Path) -> dict:
    """Read a KEV JSON file and return the parsed document.

    Raises ValueError if the file does not look like a KEV catalog, so a
    wrong file fails loudly instead of producing an empty report.
    """
    with open(path, encoding="utf-8") as handle:
        catalog = json.load(handle)
    if not isinstance(catalog.get("vulnerabilities"), list):
        raise ValueError(f"{path} does not contain a 'vulnerabilities' list")
    return catalog


def fetch_catalog(
    destination_dir: str | Path, today: date | None = None, url: str = KEV_URL
) -> Path:
    """Download the current KEV catalog into ``destination_dir``.

    The file is named with the fetch date so snapshots from different
    days can sit side by side and be compared later. Only https URLs
    are fetched, so the catalog cannot be swapped in transit.
    """
    if urllib.parse.urlparse(url).scheme != "https":
        raise ValueError(f"Refusing to fetch catalog over non-https URL: {url}")
    today = today or date.today()
    destination_dir = Path(destination_dir)
    destination_dir.mkdir(parents=True, exist_ok=True)
    destination = destination_dir / f"known_exploited_vulnerabilities_{today:%Y-%m-%d}.json"

    request = urllib.request.Request(
        url, headers={"User-Agent": "kev-data-quality/0.1.0"}
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        payload = response.read()

    # Parse before writing: never overwrite a good snapshot with an
    # error page that happened to return HTTP 200.
    catalog = json.loads(payload)
    if not isinstance(catalog.get("vulnerabilities"), list):
        raise ValueError("Downloaded document is not a KEV catalog")

    destination.write_bytes(payload)
    return destination
