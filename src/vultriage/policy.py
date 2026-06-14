"""Policy gating for CI.

A policy is a set of conditions; any finding matching any condition is a
violation. If there are violations, the CLI exits non-zero so a pipeline fails.
Conditions are parsed from simple ``key:value`` strings (``--fail-on``):

    severity:CRITICAL   any finding at or above this severity
    cvss:9.0            normalized CVSS >= 9.0
    epss:0.5            EPSS score >= 0.5
    kev                 any finding on CISA KEV
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from vultriage.models import Finding, Severity


@dataclass
class Condition:
    label: str
    predicate: Callable[[Finding], bool]

    def matches(self, finding: Finding) -> bool:
        return self.predicate(finding)


@dataclass
class Violation:
    condition: str
    finding: Finding


def parse_condition(spec: str) -> Condition:
    """Parse one ``--fail-on`` token into a Condition."""
    spec = spec.strip()
    key, _, raw = spec.partition(":")
    key = key.lower()

    if key == "kev":
        return Condition("kev", lambda f: f.is_kev)
    if key == "severity":
        threshold = Severity.from_string(raw)
        return Condition(f"severity>={threshold.label}", lambda f: f.severity >= threshold)
    if key == "cvss":
        value = float(raw)
        return Condition(f"cvss>={value}", lambda f: (f.normalized_cvss or 0.0) >= value)
    if key == "epss":
        value = float(raw)
        return Condition(f"epss>={value}", lambda f: (f.epss_score or 0.0) >= value)
    raise ValueError(f"Unknown policy condition: {spec!r}")


def evaluate(findings: list[Finding], conditions: list[Condition]) -> list[Violation]:
    violations: list[Violation] = []
    for finding in findings:
        for condition in conditions:
            if condition.matches(finding):
                violations.append(Violation(condition.label, finding))
                break  # one violation per finding is enough to fail
    return violations
