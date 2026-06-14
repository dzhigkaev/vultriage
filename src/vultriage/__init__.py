"""vultriage — triage container vulnerability scanner output.

Public API:

    >>> import json
    >>> from vultriage import triage
    >>> report = triage(json.load(open("trivy.json")), offline=True)
    >>> report.findings[0].cve_id  # most urgent first
"""

from __future__ import annotations

from vultriage.core import TriageReport, triage
from vultriage.models import Finding, Priority, Severity
from vultriage.suppressions import Suppression, SuppressionSet

__version__ = "0.2.0"

__all__ = [
    "Finding",
    "Priority",
    "Severity",
    "Suppression",
    "SuppressionSet",
    "TriageReport",
    "__version__",
    "triage",
]
