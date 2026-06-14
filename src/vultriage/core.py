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
from vultriage.suppressions import SuppressionSet


@dataclass
class TriageReport:
    findings: list[Finding]
    deduped_removed: int
    enrichment: EnrichmentResult
    suppressed: int = 0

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
    suppressions: SuppressionSet | None = None,
) -> TriageReport:
    """Run the full triage pipeline on parsed scanner JSON.

    Pipeline: parse → min-severity filter → dedupe → suppress → enrich → prioritize.
    Suppressions run before enrichment so we don't waste lookups on silenced CVEs.
    """
    findings: list[Finding] = parse(data, source)

    if min_severity > Severity.UNKNOWN:
        findings = [f for f in findings if f.severity >= min_severity]

    deduped = deduplicate(findings)

    kept = deduped.findings
    suppressed_count = 0
    if suppressions:
        result = suppressions.apply(kept)
        kept = result.kept
        suppressed_count = result.suppressed_count

    enrichment = enrich_findings(kept, offline=offline, cache_dir=cache_dir, client=client)
    ranked = prioritize(enrichment.findings)
    return TriageReport(
        findings=ranked,
        deduped_removed=deduped.removed,
        enrichment=enrichment,
        suppressed=suppressed_count,
    )
