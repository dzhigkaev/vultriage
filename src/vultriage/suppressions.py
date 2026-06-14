"""Vulnerability suppressions (accepted-risk / false-positive handling).

A suppression silences a CVE (optionally only for a specific package), with a
required reason and an optional expiry date. Expired suppressions are ignored, so
risk acceptances can't silently live forever.

File format (``.vultriage-ignore.yaml``)::

    suppressions:
      - cve: CVE-2021-44228
        reason: "Not reachable; log4j not used at runtime"
        expires: 2026-12-31
      - cve: CVE-2020-0001
        package: zlib
        reason: "Accepted risk, tracked in JIRA-1234"
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any

from vultriage.models import Finding


@dataclass(frozen=True)
class Suppression:
    cve: str
    reason: str = ""
    package: str | None = None
    expires: date | None = None

    def is_expired(self, today: date) -> bool:
        return self.expires is not None and self.expires < today

    def matches(self, finding: Finding, today: date) -> bool:
        if self.is_expired(today):
            return False
        if finding.cve_id.upper() != self.cve.upper():
            return False
        return self.package is None or finding.package_name == self.package


@dataclass
class SuppressionResult:
    kept: list[Finding]
    suppressed: list[Finding]

    @property
    def suppressed_count(self) -> int:
        return len(self.suppressed)


@dataclass
class SuppressionSet:
    suppressions: list[Suppression] = field(default_factory=list)

    def __bool__(self) -> bool:
        return bool(self.suppressions)

    def expired(self, today: date | None = None) -> list[Suppression]:
        today = today or date.today()
        return [s for s in self.suppressions if s.is_expired(today)]

    def apply(self, findings: list[Finding], today: date | None = None) -> SuppressionResult:
        today = today or date.today()
        kept: list[Finding] = []
        suppressed: list[Finding] = []
        for finding in findings:
            if any(s.matches(finding, today) for s in self.suppressions):
                suppressed.append(finding)
            else:
                kept.append(finding)
        return SuppressionResult(kept=kept, suppressed=suppressed)

    @classmethod
    def from_cves(cls, cves: list[str], reason: str = "ignored via --ignore") -> SuppressionSet:
        return cls([Suppression(cve=c, reason=reason) for c in cves])

    @classmethod
    def from_file(cls, path: Path) -> SuppressionSet:
        import yaml  # local import keeps PyYAML out of the import path unless used

        raw = yaml.safe_load(path.read_text()) or {}
        items = raw.get("suppressions", []) if isinstance(raw, dict) else []
        return cls([_parse_entry(item) for item in items])

    def merged(self, other: SuppressionSet) -> SuppressionSet:
        return SuppressionSet(self.suppressions + other.suppressions)


def _parse_entry(item: dict[str, Any]) -> Suppression:
    if not item.get("cve"):
        raise ValueError(f"suppression entry missing required 'cve': {item!r}")
    return Suppression(
        cve=str(item["cve"]),
        reason=str(item.get("reason", "")),
        package=item.get("package"),
        expires=_parse_date(item.get("expires")),
    )


def _parse_date(value: Any) -> date | None:
    if value is None:
        return None
    if isinstance(value, date):
        return value
    return date.fromisoformat(str(value))
