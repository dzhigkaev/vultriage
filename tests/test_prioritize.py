from __future__ import annotations

from vultriage.models import Finding, Priority, Severity
from vultriage.prioritize import assign_priority, prioritize


def test_kev_is_p0_even_if_low_severity():
    f = Finding("CVE-1", "p", "1", severity=Severity.LOW, is_kev=True)
    assert assign_priority(f) is Priority.P0


def test_high_epss_is_p0():
    f = Finding("CVE-1", "p", "1", severity=Severity.MEDIUM, epss_score=0.6)
    assert assign_priority(f) is Priority.P0


def test_critical_is_p1_without_exploit_signal():
    f = Finding("CVE-1", "p", "1", severity=Severity.CRITICAL)
    assert assign_priority(f) is Priority.P1


def test_high_is_p2():
    f = Finding("CVE-1", "p", "1", severity=Severity.HIGH)
    assert assign_priority(f) is Priority.P2


def test_low_is_p3():
    f = Finding("CVE-1", "p", "1", severity=Severity.LOW)
    assert assign_priority(f) is Priority.P3


def test_kev_finding_outranks_higher_cvss():
    kev = Finding("CVE-KEV", "p", "1", severity=Severity.MEDIUM, cvss_v3_score=5.0, is_kev=True)
    crit = Finding("CVE-CRIT", "p", "1", severity=Severity.CRITICAL, cvss_v3_score=9.9)
    ordered = prioritize([crit, kev])
    assert ordered[0].cve_id == "CVE-KEV"


def test_ordering_by_epss_within_bucket():
    a = Finding("CVE-A", "p", "1", severity=Severity.CRITICAL, epss_score=0.2)
    b = Finding("CVE-B", "p", "1", severity=Severity.CRITICAL, epss_score=0.4)
    ordered = prioritize([a, b])
    assert [f.cve_id for f in ordered] == ["CVE-B", "CVE-A"]
