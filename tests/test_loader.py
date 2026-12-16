import pytest

from kev_quality.loader import fetch_catalog


def test_fetch_catalog_refuses_non_https_url(tmp_path):
    with pytest.raises(ValueError, match="non-https"):
        fetch_catalog(tmp_path, url="http://example.com/kev.json")
    # Nothing is downloaded or written for a refused URL.
    assert list(tmp_path.iterdir()) == []
