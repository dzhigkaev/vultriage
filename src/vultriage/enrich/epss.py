"""EPSS enrichment via the FIRST.org API.

EPSS (Exploit Prediction Scoring System) gives a 0-1 probability that a CVE will
be exploited in the wild in the next 30 days. It's the single best signal for
"is this actually worth fixing now." The API is free and needs no key.
"""

from __future__ import annotations

from dataclasses import dataclass

import httpx

from ._retry import RetryConfig, get_with_retry

EPSS_API_URL = "https://api.first.org/data/v1/epss"
_BATCH_SIZE = 100  # keep query string well under URL length limits


@dataclass(frozen=True)
class EpssScore:
    score: float
    percentile: float


def fetch_epss(
    cve_ids: list[str],
    client: httpx.Client | None = None,
    timeout: float = 30.0,
    retry: RetryConfig | None = None,
) -> dict[str, EpssScore]:
    """Look up EPSS scores for the given CVE ids.

    Unknown or non-CVE ids are simply absent from the result. Transient network/
    HTTP failures are retried with backoff; fatal errors propagate to the caller,
    which decides whether to continue offline.
    """
    cves = sorted({c for c in cve_ids if c.upper().startswith("CVE-")})
    if not cves:
        return {}

    owns_client = client is None
    client = client or httpx.Client(timeout=timeout)
    results: dict[str, EpssScore] = {}
    try:
        for start in range(0, len(cves), _BATCH_SIZE):
            batch = cves[start : start + _BATCH_SIZE]
            resp = get_with_retry(
                client, EPSS_API_URL, params={"cve": ",".join(batch)}, config=retry
            )
            for row in resp.json().get("data", []):
                cve = row.get("cve")
                if not cve:
                    continue
                results[cve.upper()] = EpssScore(
                    score=float(row.get("epss", 0.0)),
                    percentile=float(row.get("percentile", 0.0)),
                )
    finally:
        if owns_client:
            client.close()
    return results
