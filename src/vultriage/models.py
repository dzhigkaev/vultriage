"""Core data model for vultriage.

A single normalized :class:`Finding` represents one vulnerability affecting one
package in one scan target, regardless of which scanner produced it. Everything
downstream (dedupe, enrichment, prioritization, reporting) operates on these.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from enum import IntEnum


class Severity(IntEnum):
    """Severity ordered so that higher value == more severe.

    Using ``IntEnum`` lets us sort and compare directly.
    """

    UNKNOWN = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def from_string(cls, value: str | None) -> Severity:
        if not value:
            return cls.UNKNOWN
        normalized = value.strip().upper()
        aliases = {
            "CRIT": cls.CRITICAL,
            "HIGH": cls.HIGH,
            "IMPORTANT": cls.HIGH,
            "MODERATE": cls.MEDIUM,
            "MED": cls.MEDIUM,
            "LOW": cls.LOW,
            "NEGLIGIBLE": cls.LOW,
            "INFO": cls.LOW,
            "INFORMATIONAL": cls.LOW,
            "NONE": cls.UNKNOWN,
        }
        try:
            return cls[normalized]
        except KeyError:
            return aliases.get(normalized, cls.UNKNOWN)

    @classmethod
    def from_cvss(cls, score: float | None) -> Severity:
        if score is None:
            return cls.UNKNOWN
        if score >= 9.0:
            return cls.CRITICAL
        if score >= 7.0:
            return cls.HIGH
        if score >= 4.0:
            return cls.MEDIUM
        if score > 0.0:
            return cls.LOW
        return cls.UNKNOWN

    @property
    def label(self) -> str:
        return self.name


class Priority(IntEnum):
    """Triage priority bucket. P0 is the most urgent (act now)."""

    P3 = 3
    P2 = 2
    P1 = 1
    P0 = 0

    @property
    def label(self) -> str:
        return self.name


@dataclass
class Finding:
    """One vulnerability affecting one package in one target."""

    cve_id: str
    package_name: str
    package_version: str
    severity: Severity = Severity.UNKNOWN
    target: str = ""
    image_digest: str | None = None
    package_type: str | None = None
    title: str | None = None
    primary_url: str | None = None
    fix_version: str | None = None
    cvss_v3_score: float | None = None
    cvss_v2_score: float | None = None
    sources: set[str] = field(default_factory=set)

    # --- enrichment (populated later) ---
    epss_score: float | None = None
    epss_percentile: float | None = None
    is_kev: bool = False
    kev_due_date: str | None = None

    @property
    def fix_available(self) -> bool:
        return bool(self.fix_version)

    @property
    def normalized_cvss(self) -> float | None:
        """CVSS v3 preferred, v2 fallback, clamped to the valid [0, 10] range."""
        score = self.cvss_v3_score if self.cvss_v3_score is not None else self.cvss_v2_score
        return clamp_cvss(score)

    @property
    def cvss_is_fallback(self) -> bool:
        """True when the normalized score comes from CVSS v2 (no v3 available)."""
        return self.cvss_v3_score is None and self.cvss_v2_score is not None

    @property
    def remediation(self) -> str | None:
        """Human-readable upgrade hint, when a fix is available."""
        if not self.fix_version:
            return None
        return f"Upgrade {self.package_name} {self.package_version} → {self.fix_version}"

    @property
    def composite_key(self) -> tuple[str, str, str, str]:
        """Identity used for deduplication across scanners.

        Prefers the immutable image digest when known so the same image scanned
        under different tags/targets collapses correctly; falls back to ``target``.
        """
        scope = self.image_digest or self.target
        return (scope, self.cve_id, self.package_name, self.package_version)

    def merged_with(self, other: Finding) -> Finding:
        """Combine two findings that share a composite key.

        Keeps the strongest signal from each (max severity/CVSS, any fix,
        union of sources).
        """
        return replace(
            self,
            severity=max(self.severity, other.severity),
            title=self.title or other.title,
            primary_url=self.primary_url or other.primary_url,
            package_type=self.package_type or other.package_type,
            fix_version=self.fix_version or other.fix_version,
            cvss_v3_score=_max_opt(self.cvss_v3_score, other.cvss_v3_score),
            cvss_v2_score=_max_opt(self.cvss_v2_score, other.cvss_v2_score),
            image_digest=self.image_digest or other.image_digest,
            sources=self.sources | other.sources,
        )


def _max_opt(a: float | None, b: float | None) -> float | None:
    values = [v for v in (a, b) if v is not None]
    return max(values) if values else None


def clamp_cvss(score: float | None) -> float | None:
    """Clamp a CVSS score into the valid [0.0, 10.0] range (None passes through)."""
    if score is None:
        return None
    return max(0.0, min(10.0, score))
