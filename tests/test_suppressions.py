from __future__ import annotations

import json
from datetime import date, timedelta
from pathlib import Path

import pytest
from click.testing import CliRunner

from vultriage.cli import cli
from vultriage.core import triage
from vultriage.models import Finding
from vultriage.suppressions import Suppression, SuppressionSet

FIXTURES = Path(__file__).parent / "fixtures"
TRIVY = str(FIXTURES / "trivy_sample.json")


def _f(cve: str, pkg: str = "zlib") -> Finding:
    return Finding(cve, pkg, "1.0")


def test_from_cves_suppresses():
    ss = SuppressionSet.from_cves(["CVE-2021-1"])
    r = ss.apply([_f("CVE-2021-1"), _f("CVE-2021-2")])
    assert r.suppressed_count == 1
    assert [x.cve_id for x in r.kept] == ["CVE-2021-2"]


def test_match_is_case_insensitive():
    r = SuppressionSet.from_cves(["cve-2021-1"]).apply([_f("CVE-2021-1")])
    assert r.suppressed_count == 1


def test_package_scoped_suppression():
    ss = SuppressionSet([Suppression("CVE-1", package="zlib")])
    r = ss.apply([_f("CVE-1", "zlib"), _f("CVE-1", "openssl")])
    assert r.suppressed_count == 1
    assert r.kept[0].package_name == "openssl"


def test_expired_suppression_not_applied():
    past = date.today() - timedelta(days=1)
    ss = SuppressionSet([Suppression("CVE-1", expires=past)])
    assert ss.apply([_f("CVE-1")]).suppressed_count == 0
    assert ss.expired()  # surfaced so the CLI can warn


def test_future_expiry_applies():
    future = date.today() + timedelta(days=1)
    ss = SuppressionSet([Suppression("CVE-1", expires=future)])
    assert ss.apply([_f("CVE-1")]).suppressed_count == 1


def test_from_file(tmp_path):
    p = tmp_path / "ig.yaml"
    p.write_text(
        "suppressions:\n"
        "  - cve: CVE-2021-44228\n"
        "    reason: not reachable\n"
        "    expires: 2999-01-01\n"
        "  - cve: CVE-2020-1\n"
        "    package: zlib\n"
        "    reason: accepted\n"
    )
    ss = SuppressionSet.from_file(p)
    assert len(ss.suppressions) == 2
    r = ss.apply([_f("CVE-2021-44228", "log4j"), _f("CVE-2020-1", "zlib"), _f("CVE-2020-1", "x")])
    assert r.suppressed_count == 2


def test_from_file_missing_cve_raises(tmp_path):
    p = tmp_path / "ig.yaml"
    p.write_text("suppressions:\n  - reason: no cve here\n")
    with pytest.raises(ValueError, match="missing required 'cve'"):
        SuppressionSet.from_file(p)


def test_triage_applies_suppressions(trivy_data):
    ss = SuppressionSet.from_cves(["CVE-2021-44228"])
    report = triage(trivy_data, offline=True, suppressions=ss)
    assert report.suppressed == 1
    assert all(f.cve_id != "CVE-2021-44228" for f in report.findings)


def test_cli_ignore_flag():
    result = CliRunner().invoke(
        cli, ["triage", TRIVY, "--offline", "--ignore", "CVE-2021-44228", "-f", "json"]
    )
    assert result.exit_code == 0
    payload = json.loads(result.output[result.output.index("{") : result.output.rindex("}") + 1])
    assert payload["summary"]["total"] == 2
    assert all(f["cve_id"] != "CVE-2021-44228" for f in payload["findings"])


def test_cli_ignore_file(tmp_path):
    ig = tmp_path / "ignore.yaml"
    ig.write_text("suppressions:\n  - cve: CVE-2021-44228\n    reason: fp\n")
    result = CliRunner().invoke(
        cli, ["triage", TRIVY, "--offline", "--ignore-file", str(ig), "-f", "json"]
    )
    assert result.exit_code == 0
    payload = json.loads(result.output[result.output.index("{") : result.output.rindex("}") + 1])
    assert all(f["cve_id"] != "CVE-2021-44228" for f in payload["findings"])


def test_cli_missing_ignore_file_errors():
    result = CliRunner().invoke(
        cli, ["triage", TRIVY, "--offline", "--ignore-file", "/nope/missing.yaml"]
    )
    assert result.exit_code == 2
