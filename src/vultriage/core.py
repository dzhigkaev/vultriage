"""The triage pipeline, usable as a library.

    parse -> filter -> dedupe -> enrich -> prioritize

This is what the CLI calls, and what you'd import to embed vultriage in your own
tooling.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from vultriage.dedupe import deduplicate
from vultriage.enrich import EnrichmentResult, enrich_findings
from vultriage.models import Finding, Severity
from vultriage.parsers import parse
from vultriage.prioritize import prioritize


@dataclass
class TriageReport:
    findings: list[Finding]
    deduped_removed: int
    enrichment: EnrichmentResult

    @property
    def total(self) -> int:
        return len(self.findings)


def triage(
    data: Any,
    source: str | None = None,
    offline: bool = False,
    min_severity: Severity = Severity.UNKNOWN,
    cache_dir: Path | None = None,
    client: httpx.Client | None = None,
) -> TriageReport:
    """Run the full triage pipeline on parsed scanner JSON."""
    findings: list[Finding] = parse(data, source)

    if min_severity > Severity.UNKNOWN:
        findings = [f for f in findings if f.severity >= min_severity]

    deduped = deduplicate(findings)
    enrichment = enrich_findings(
        deduped.findings, offline=offline, cache_dir=cache_dir, client=client
    )
    ranked = prioritize(enrichment.findings)
    return TriageReport(
        findings=ranked,
        deduped_removed=deduped.removed,
        enrichment=enrichment,
    )
