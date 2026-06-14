from __future__ import annotations

from vultriage.dedupe import deduplicate
from vultriage.models import Finding, Severity


def test_deduplicate_collapses_same_key():
    findings = [
        Finding("CVE-1", "log4j", "2.14.1", severity=Severity.HIGH, sources={"trivy"}),
        Finding("CVE-1", "log4j", "2.14.1", severity=Severity.CRITICAL, sources={"grype"}),
        Finding("CVE-2", "curl", "7.74", severity=Severity.MEDIUM, sources={"trivy"}),
    ]
    result = deduplicate(findings)
    assert result.kept == 2
    assert result.removed == 1
    log4j = next(f for f in result.findings if f.cve_id == "CVE-1")
    assert log4j.severity is Severity.CRITICAL
    assert log4j.sources == {"trivy", "grype"}


def test_deduplicate_distinguishes_by_target():
    findings = [
        Finding("CVE-1", "log4j", "2.14.1", target="image-a"),
        Finding("CVE-1", "log4j", "2.14.1", target="image-b"),
    ]
    result = deduplicate(findings)
    assert result.kept == 2
    assert result.removed == 0


def test_deduplicate_empty():
    result = deduplicate([])
    assert result.kept == 0
    assert result.removed == 0
