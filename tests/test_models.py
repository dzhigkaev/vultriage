from __future__ import annotations

from vultriage.models import Finding, Severity


def test_severity_from_string_aliases():
    assert Severity.from_string("Critical") is Severity.CRITICAL
    assert Severity.from_string("important") is Severity.HIGH
    assert Severity.from_string("moderate") is Severity.MEDIUM
    assert Severity.from_string("negligible") is Severity.LOW
    assert Severity.from_string("bogus") is Severity.UNKNOWN
    assert Severity.from_string(None) is Severity.UNKNOWN


def test_severity_ordering():
    assert Severity.CRITICAL > Severity.HIGH > Severity.MEDIUM > Severity.LOW


def test_severity_from_cvss_boundaries():
    assert Severity.from_cvss(9.0) is Severity.CRITICAL
    assert Severity.from_cvss(7.0) is Severity.HIGH
    assert Severity.from_cvss(4.0) is Severity.MEDIUM
    assert Severity.from_cvss(0.1) is Severity.LOW
    assert Severity.from_cvss(0.0) is Severity.UNKNOWN
    assert Severity.from_cvss(None) is Severity.UNKNOWN


def test_normalized_cvss_prefers_v3():
    f = Finding("CVE-1", "pkg", "1.0", cvss_v3_score=8.0, cvss_v2_score=9.0)
    assert f.normalized_cvss == 8.0
    f2 = Finding("CVE-1", "pkg", "1.0", cvss_v2_score=9.0)
    assert f2.normalized_cvss == 9.0


def test_fix_available():
    assert Finding("CVE-1", "p", "1", fix_version="2").fix_available is True
    assert Finding("CVE-1", "p", "1").fix_available is False


def test_merge_keeps_strongest_signal():
    a = Finding("CVE-1", "p", "1", severity=Severity.HIGH, sources={"trivy"})
    b = Finding(
        "CVE-1", "p", "1", severity=Severity.CRITICAL,
        fix_version="2", cvss_v3_score=9.8, sources={"grype"},
    )
    merged = a.merged_with(b)
    assert merged.severity is Severity.CRITICAL
    assert merged.fix_version == "2"
    assert merged.cvss_v3_score == 9.8
    assert merged.sources == {"trivy", "grype"}
