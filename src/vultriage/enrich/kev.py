"""CISA KEV enrichment.

The CISA Known Exploited Vulnerabilities catalog lists CVEs with confirmed
in-the-wild exploitation. A KEV hit is the strongest "drop everything" signal we
have, so it dominates prioritization. The catalog is a single JSON file; we cache
it locally with a TTL to avoid re-downloading on every run.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import httpx

from ._retry import RetryConfig, get_with_retry

KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
_DEFAULT_TTL = 24 * 3600  # refresh at most once a day


def _cache_path(cache_dir: Path | None) -> Path | None:
    if cache_dir is None:
        return None
    return cache_dir / "cisa_kev.json"


def fetch_kev(
    client: httpx.Client | None = None,
    cache_dir: Path | None = None,
    ttl: int = _DEFAULT_TTL,
    timeout: float = 30.0,
    retry: RetryConfig | None = None,
) -> dict[str, str]:
    """Return a mapping of ``CVE-id -> dueDate`` for all KEV entries.

    Uses an on-disk cache under ``cache_dir`` when provided and fresh. Transient
    download failures are retried with backoff.
    """
    cache = _cache_path(cache_dir)
    if cache and cache.exists() and (time.time() - cache.stat().st_mtime) < ttl:
        raw = json.loads(cache.read_text())
        return _index(raw)

    owns_client = client is None
    client = client or httpx.Client(timeout=timeout)
    try:
        resp = get_with_retry(client, KEV_URL, config=retry)
        raw = resp.json()
    finally:
        if owns_client:
            client.close()

    if cache:
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_text(json.dumps(raw))
    return _index(raw)


def _index(raw: dict) -> dict[str, str]:
    return {
        entry["cveID"].upper(): entry.get("dueDate", "")
        for entry in raw.get("vulnerabilities", [])
        if entry.get("cveID")
    }
