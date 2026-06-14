from __future__ import annotations

import pytest

from vultriage.models import Severity
from vultriage.parsers import UnknownFormatError, detect_format, parse


def test_detect_format(trivy_data, grype_data, sarif_data):
    assert detect_format(trivy_data) == "trivy"
    assert detect_format(grype_data) == "grype"
    assert detect_format(sarif_data) == "sarif"


def test_detect_format_unknown():
    with pytest.raises(UnknownFormatError):
        detect_format({"nope": True})


def test_parse_trivy(trivy_data):
    findings = parse(trivy_data)
    assert len(findings) == 4  # includes the duplicate log4j (dedupe happens later)
    log4j = next(f for f in findings if f.cve_id == "CVE-2021-44228")
    assert log4j.severity is Severity.CRITICAL
    assert log4j.package_name == "log4j"
    assert log4j.fix_version == "2.15.0"
    assert log4j.cvss_v3_score == 10.0  # max across nvd/redhat vendors
    assert log4j.cvss_v2_score == 9.3
    assert log4j.sources == {"trivy"}


def test_parse_grype(grype_data):
    findings = parse(grype_data)
    assert len(findings) == 2
    log4j = next(f for f in findings if f.cve_id == "CVE-2021-44228")
    assert log4j.severity is Severity.CRITICAL
    assert log4j.fix_version == "2.15.0"
    assert log4j.cvss_v3_score == 10.0
    assert log4j.sources == {"grype"}


def test_parse_sarif(sarif_data):
    findings = parse(sarif_data)
    assert len(findings) == 2
    log4j = next(f for f in findings if f.cve_id == "CVE-2021-44228")
    assert log4j.severity is Severity.CRITICAL  # security-severity 10.0
    assert log4j.package_name == "log4j"
    assert log4j.primary_url is not None


def test_parse_force_source(trivy_data):
    findings = parse(trivy_data, source="trivy")
    assert findings
