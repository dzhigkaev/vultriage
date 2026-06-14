"""Parser for Trivy JSON output (``trivy image --format json``)."""

from __future__ import annotations

from typing import Any

from vultriage.models import Finding, Severity


def _best_cvss(cvss: dict[str, Any] | None) -> tuple[float | None, float | None]:
    """Extract the highest available CVSS v3 and v2 base scores across vendors."""
    if not isinstance(cvss, dict):
        return None, None
    v3: list[float] = []
    v2: list[float] = []
    for vendor in cvss.values():
        if not isinstance(vendor, dict):
            continue
        if (s := vendor.get("V3Score")) is not None:
            v3.append(float(s))
        if (s := vendor.get("V2Score")) is not None:
            v2.append(float(s))
    return (max(v3) if v3 else None), (max(v2) if v2 else None)


def parse(data: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    artifact = data.get("ArtifactName", "")
    for result in data.get("Results") or []:
        target = result.get("Target") or artifact
        full_target = f"{artifact}:{target}" if artifact and target != artifact else target
        for vuln in result.get("Vulnerabilities") or []:
            v3, v2 = _best_cvss(vuln.get("CVSS"))
            severity = Severity.from_string(vuln.get("Severity"))
            if severity is Severity.UNKNOWN:
                severity = Severity.from_cvss(v3 or v2)
            findings.append(
                Finding(
                    cve_id=vuln.get("VulnerabilityID", ""),
                    package_name=vuln.get("PkgName", ""),
                    package_version=vuln.get("InstalledVersion", ""),
                    severity=severity,
                    target=full_target,
                    package_type=result.get("Type"),
                    title=vuln.get("Title"),
                    primary_url=vuln.get("PrimaryURL"),
                    fix_version=vuln.get("FixedVersion") or None,
                    cvss_v3_score=v3,
                    cvss_v2_score=v2,
                    sources={"trivy"},
                )
            )
    return findings
