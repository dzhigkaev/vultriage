from __future__ import annotations

import pytest

from vultriage.models import Finding, Severity
from vultriage.policy import evaluate, parse_condition


def test_parse_kev_condition():
    cond = parse_condition("kev")
    assert cond.matches(Finding("CVE-1", "p", "1", is_kev=True))
    assert not cond.matches(Finding("CVE-1", "p", "1"))


def test_parse_severity_condition():
    cond = parse_condition("severity:HIGH")
    assert cond.matches(Finding("CVE-1", "p", "1", severity=Severity.CRITICAL))
    assert cond.matches(Finding("CVE-1", "p", "1", severity=Severity.HIGH))
    assert not cond.matches(Finding("CVE-1", "p", "1", severity=Severity.MEDIUM))


def test_parse_cvss_and_epss_conditions():
    cvss = parse_condition("cvss:9.0")
    assert cvss.matches(Finding("CVE-1", "p", "1", cvss_v3_score=9.8))
    assert not cvss.matches(Finding("CVE-1", "p", "1", cvss_v3_score=7.0))

    epss = parse_condition("epss:0.5")
    assert epss.matches(Finding("CVE-1", "p", "1", epss_score=0.6))
    assert not epss.matches(Finding("CVE-1", "p", "1", epss_score=0.4))


def test_parse_unknown_condition_raises():
    with pytest.raises(ValueError, match="Unknown policy condition"):
        parse_condition("frobnicate:7")


def test_evaluate_counts_one_violation_per_finding():
    findings = [
        Finding("CVE-1", "p", "1", severity=Severity.CRITICAL, is_kev=True),
        Finding("CVE-2", "p", "1", severity=Severity.LOW),
    ]
    conditions = [parse_condition("kev"), parse_condition("severity:CRITICAL")]
    violations = evaluate(findings, conditions)
    assert len(violations) == 1
    assert violations[0].finding.cve_id == "CVE-1"
