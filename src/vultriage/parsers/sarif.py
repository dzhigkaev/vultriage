"""Best-effort parser for SARIF 2.1.0 output.

SARIF is generic, so package/version detail varies by producer. We extract the
CVE id, severity, and any package coordinates we can find. Fields we can't map
are left empty rather than guessed.
"""

from __future__ import annotations

import re
from typing import Any

from vultriage.models import Finding, Severity

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)

_SARIF_LEVEL_TO_SEVERITY = {
    "error": Severity.HIGH,
    "warning": Severity.MEDIUM,
    "note": Severity.LOW,
    "none": Severity.UNKNOWN,
}


def _rules_index(run: dict[str, Any]) -> dict[str, dict[str, Any]]:
    driver = (run.get("tool") or {}).get("driver") or {}
    return {rule.get("id", ""): rule for rule in driver.get("rules") or []}


def _severity_from_rule(rule: dict[str, Any]) -> Severity:
    props = rule.get("properties") or {}
    for key in ("security-severity", "cvssScore", "severity"):
        val = props.get(key)
        if val is None:
            continue
        try:
            return Severity.from_cvss(float(val))
        except (TypeError, ValueError):
            return Severity.from_string(str(val))
    return Severity.UNKNOWN


def parse(data: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    for run in data.get("runs") or []:
        rules = _rules_index(run)
        for res in run.get("results") or []:
            rule_id = res.get("ruleId", "")
            rule = rules.get(rule_id, {})
            message = (res.get("message") or {}).get("text", "")
            cve_match = _CVE_RE.search(rule_id) or _CVE_RE.search(message)
            if not cve_match:
                continue
            severity = _severity_from_rule(rule)
            if severity is Severity.UNKNOWN:
                severity = _SARIF_LEVEL_TO_SEVERITY.get(res.get("level", ""), Severity.UNKNOWN)
            props = res.get("properties") or {}
            findings.append(
                Finding(
                    cve_id=cve_match.group(0).upper(),
                    package_name=props.get("package", "") or props.get("name", ""),
                    package_version=props.get("version", ""),
                    severity=severity,
                    target=props.get("target", ""),
                    title=(rule.get("shortDescription") or {}).get("text") or message or None,
                    primary_url=rule.get("helpUri"),
                    sources={"sarif"},
                )
            )
    return findings
