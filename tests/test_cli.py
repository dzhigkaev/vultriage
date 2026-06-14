from __future__ import annotations

import json
from pathlib import Path

from click.testing import CliRunner

from vultriage.cli import cli

FIXTURES = Path(__file__).parent / "fixtures"
TRIVY = str(FIXTURES / "trivy_sample.json")


def test_cli_version():
    result = CliRunner().invoke(cli, ["--version"])
    assert result.exit_code == 0
    assert "vultriage" in result.output


def test_cli_table_offline():
    result = CliRunner().invoke(cli, ["triage", TRIVY, "--offline"])
    assert result.exit_code == 0
    # Table layout is width-dependent; assert on stable text, not exact cells.
    assert "prioritized findings" in result.output
    assert "on CISA KEV" in result.output


def test_cli_json_offline():
    result = CliRunner().invoke(cli, ["triage", TRIVY, "--offline", "-f", "json"])
    assert result.exit_code == 0
    payload = json.loads(result.output)
    assert payload["summary"]["total"] == 3
    assert payload["findings"][0]["cve_id"] == "CVE-2021-44228"


def test_cli_requires_input():
    result = CliRunner().invoke(cli, ["triage"])
    assert result.exit_code != 0
    assert "INPUT_FILE" in result.output or "stdin" in result.output


def test_cli_fail_on_severity_exits_1():
    result = CliRunner().invoke(
        cli, ["triage", TRIVY, "--offline", "--fail-on", "severity:CRITICAL"]
    )
    assert result.exit_code == 1
    assert "policy" in result.output


def test_cli_fail_on_no_match_exits_0():
    result = CliRunner().invoke(
        cli, ["triage", TRIVY, "--offline", "--min-severity", "CRITICAL",
              "--fail-on", "epss:0.9"]
    )
    assert result.exit_code == 0


def test_cli_bad_condition_exits_2():
    result = CliRunner().invoke(cli, ["triage", TRIVY, "--offline", "--fail-on", "bogus:1"])
    assert result.exit_code == 2


def test_cli_stdin():
    data = (FIXTURES / "grype_sample.json").read_text()
    result = CliRunner().invoke(cli, ["triage", "-", "--offline"], input=data)
    assert result.exit_code == 0
    assert "CVE-2021-44228" in result.output


def test_cli_output_file_json(tmp_path):
    out = tmp_path / "report.json"
    result = CliRunner().invoke(
        cli, ["triage", TRIVY, "--offline", "-f", "json", "-o", str(out)]
    )
    assert result.exit_code == 0
    assert out.exists()
    assert json.loads(out.read_text())["summary"]["total"] == 3
