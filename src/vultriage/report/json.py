"""JSON report renderer (machine-readable, stable shape for tooling)."""

from __future__ import annotations

import json

from vultriage.models import Finding
from vultriage.prioritize import assign_priority


def finding_to_dict(finding: Finding) -> dict:
    return {
        "priority": assign_priority(finding).label,
        "cve_id": finding.cve_id,
        "severity": finding.severity.label,
        "package": finding.package_name,
        "version": finding.package_version,
        "fix_version": finding.fix_version,
        "fix_available": finding.fix_available,
        "remediation": finding.remediation,
        "target": finding.target,
        "image_digest": finding.image_digest,
        "cvss": finding.normalized_cvss,
        "cvss_is_fallback": finding.cvss_is_fallback,
        "epss": finding.epss_score,
        "epss_percentile": finding.epss_percentile,
        "kev": finding.is_kev,
        "kev_due_date": finding.kev_due_date,
        "title": finding.title,
        "url": finding.primary_url,
        "sources": sorted(finding.sources),
    }


def render_json(findings: list[Finding]) -> str:
    payload = {
        "summary": _summary(findings),
        "findings": [finding_to_dict(f) for f in findings],
    }
    return json.dumps(payload, indent=2)


def _summary(findings: list[Finding]) -> dict:
    by_priority: dict[str, int] = {}
    for finding in findings:
        label = assign_priority(finding).label
        by_priority[label] = by_priority.get(label, 0) + 1
    return {
        "total": len(findings),
        "kev": sum(1 for f in findings if f.is_kev),
        "by_priority": by_priority,
    }
