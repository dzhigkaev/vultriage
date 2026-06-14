"""Scanner output parsers with format autodetection.

Each parser turns a scanner's native JSON into a list of normalized
:class:`~vultriage.models.Finding` objects. ``parse`` sniffs the structure and
dispatches to the right one so callers don't need to know the source.
"""

from __future__ import annotations

from typing import Any

from vultriage.models import Finding

from . import grype, sarif, trivy


class UnknownFormatError(ValueError):
    """Raised when the input JSON matches no known scanner format."""


def detect_format(data: Any) -> str:
    """Return the scanner name for a parsed JSON document."""
    if isinstance(data, dict):
        if "Results" in data or "SchemaVersion" in data:
            return "trivy"
        if "matches" in data and "descriptor" in data:
            return "grype"
        if "runs" in data and ("$schema" in data or "version" in data):
            return "sarif"
    raise UnknownFormatError(
        "Could not detect scanner format (expected Trivy, Grype, or SARIF JSON)."
    )


_PARSERS = {
    "trivy": trivy.parse,
    "grype": grype.parse,
    "sarif": sarif.parse,
}


def parse(data: Any, source: str | None = None) -> list[Finding]:
    """Parse scanner JSON into findings.

    Args:
        data: Parsed JSON (dict).
        source: Force a parser ("trivy"/"grype"/"sarif"). Autodetect if None.
    """
    fmt = source or detect_format(data)
    if fmt not in _PARSERS:
        raise UnknownFormatError(f"Unsupported scanner format: {fmt!r}")
    return _PARSERS[fmt](data)
