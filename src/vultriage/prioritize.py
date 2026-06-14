"""Prioritization: rank findings by *exploitability*, not just severity.

A CRITICAL with no known exploitation often matters less than a HIGH that's on
CISA KEV or has a high EPSS. The bucket rules below are intentionally simple and
explainable so users trust the ordering:

    P0  actively exploited (KEV) or likely exploited soon (EPSS >= 0.5)
    P1  CRITICAL severity, CVSS >= 9.0, or EPSS >= 0.10
    P2  HIGH severity or CVSS >= 7.0
    P3  everything else
"""

from __future__ import annotations

from vultriage.models import Finding, Priority, Severity

EPSS_P0_THRESHOLD = 0.5
EPSS_P1_THRESHOLD = 0.1


def assign_priority(finding: Finding) -> Priority:
    epss = finding.epss_score or 0.0
    cvss = finding.normalized_cvss or 0.0

    if finding.is_kev or epss >= EPSS_P0_THRESHOLD:
        return Priority.P0
    if finding.severity is Severity.CRITICAL or cvss >= 9.0 or epss >= EPSS_P1_THRESHOLD:
        return Priority.P1
    if finding.severity is Severity.HIGH or cvss >= 7.0:
        return Priority.P2
    return Priority.P3


def _sort_key(finding: Finding) -> tuple:
    """Most urgent first. KEV outranks everything, then EPSS, then CVSS/severity."""
    return (
        assign_priority(finding).value,  # P0=0 sorts first
        not finding.is_kev,              # KEV (False) before non-KEV
        -(finding.epss_score or 0.0),
        -(finding.normalized_cvss or 0.0),
        -int(finding.severity),
        finding.cve_id,
    )


def prioritize(findings: list[Finding]) -> list[Finding]:
    """Return findings sorted most-urgent first."""
    return sorted(findings, key=_sort_key)
