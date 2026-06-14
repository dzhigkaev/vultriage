"""Finding enrichment: attach EPSS scores and CISA KEV status.

``enrich_findings`` is the high-level entry point used by the CLI. The actual
mutation is done by the pure :func:`apply_enrichment`, which takes already-fetched
data so it can be tested without any network access.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import httpx

from vultriage.models import Finding

from .epss import EpssScore, fetch_epss
from .kev import fetch_kev

__all__ = ["EnrichmentResult", "EpssScore", "apply_enrichment", "enrich_findings"]


@dataclass
class EnrichmentResult:
    findings: list[Finding]
    epss_count: int
    kev_count: int
    error: str | None = None


def apply_enrichment(
    findings: list[Finding],
    epss: dict[str, EpssScore],
    kev: dict[str, str],
) -> tuple[int, int]:
    """Mutate findings in place with EPSS/KEV data. Returns (epss_hits, kev_hits)."""
    epss_hits = 0
    kev_hits = 0
    for finding in findings:
        cve = finding.cve_id.upper()
        if (score := epss.get(cve)) is not None:
            finding.epss_score = score.score
            finding.epss_percentile = score.percentile
            epss_hits += 1
        if cve in kev:
            finding.is_kev = True
            finding.kev_due_date = kev[cve] or None
            kev_hits += 1
    return epss_hits, kev_hits


def enrich_findings(
    findings: list[Finding],
    offline: bool = False,
    cache_dir: Path | None = None,
    client: httpx.Client | None = None,
) -> EnrichmentResult:
    """Fetch EPSS + KEV and apply them to findings.

    In offline mode (or on network failure) findings are returned unmodified with
    an ``error`` describing why enrichment was skipped, so the CLI can warn but
    still produce a (severity-only) report.
    """
    if offline:
        return EnrichmentResult(findings, 0, 0, error="offline mode")

    cve_ids = [f.cve_id for f in findings]
    try:
        epss = fetch_epss(cve_ids, client=client)
        kev = fetch_kev(client=client, cache_dir=cache_dir)
    except (httpx.HTTPError, ValueError, KeyError) as exc:
        return EnrichmentResult(findings, 0, 0, error=str(exc))

    epss_hits, kev_hits = apply_enrichment(findings, epss, kev)
    return EnrichmentResult(findings, epss_hits, kev_hits)
