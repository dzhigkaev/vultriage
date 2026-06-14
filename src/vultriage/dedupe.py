"""Deduplicate findings by composite key.

Scanners frequently report the same CVE/package multiple times (across vendors,
layers, or when you merge Trivy + Grype output). We collapse them to one finding
per (target, CVE, package, version), keeping the strongest signal from each.
"""

from __future__ import annotations

from dataclasses import dataclass

from vultriage.models import Finding


@dataclass
class DedupeResult:
    findings: list[Finding]
    removed: int

    @property
    def kept(self) -> int:
        return len(self.findings)


def deduplicate(findings: list[Finding]) -> DedupeResult:
    merged: dict[tuple[str, str, str, str], Finding] = {}
    for finding in findings:
        key = finding.composite_key
        existing = merged.get(key)
        merged[key] = existing.merged_with(finding) if existing else finding
    removed = len(findings) - len(merged)
    return DedupeResult(findings=list(merged.values()), removed=removed)
