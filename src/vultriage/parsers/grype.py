"""Parser for Grype JSON output (``grype -o json``)."""

from __future__ import annotations

from typing import Any

from vultriage.models import Finding, Severity


def _best_cvss(cvss_list: list[dict[str, Any]] | None) -> tuple[float | None, float | None]:
    """Pull highest v3 and v2 base scores from Grype's cvss array."""
    if not cvss_list:
        return None, None
    v3: list[float] = []
    v2: list[float] = []
    for entry in cvss_list:
        version = str(entry.get("version", ""))
        base = (entry.get("metrics") or {}).get("baseScore")
        if base is None:
            continue
        if version.startswith("3"):
            v3.append(float(base))
        elif version.startswith("2"):
            v2.append(float(base))
    return (max(v3) if v3 else None), (max(v2) if v2 else None)


def _fix_version(fix: dict[str, Any] | None) -> str | None:
    if not fix:
        return None
    versions = fix.get("versions") or []
    return versions[0] if versions else None


def parse(data: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    target = ""
    source = data.get("source") or {}
    src_target = source.get("target")
    if isinstance(src_target, dict):
        names = src_target.get("userInput") or src_target.get("imageID")
        target = str(names) if names else ""
    elif isinstance(src_target, str):
        target = src_target

    for match in data.get("matches") or []:
        vuln = match.get("vulnerability") or {}
        artifact = match.get("artifact") or {}
        # Prefer the related NVD record's CVSS if the primary lacks scores.
        cvss = vuln.get("cvss") or []
        if not cvss:
            for related in match.get("relatedVulnerabilities") or []:
                if related.get("cvss"):
                    cvss = related["cvss"]
                    break
        v3, v2 = _best_cvss(cvss)
        severity = Severity.from_string(vuln.get("severity"))
        if severity is Severity.UNKNOWN:
            severity = Severity.from_cvss(v3 or v2)
        findings.append(
            Finding(
                cve_id=vuln.get("id", ""),
                package_name=artifact.get("name", ""),
                package_version=artifact.get("version", ""),
                severity=severity,
                target=target,
                package_type=artifact.get("type"),
                title=vuln.get("description"),
                primary_url=vuln.get("dataSource"),
                fix_version=_fix_version(vuln.get("fix")),
                cvss_v3_score=v3,
                cvss_v2_score=v2,
                sources={"grype"},
            )
        )
    return findings
