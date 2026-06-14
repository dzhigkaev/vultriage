"""Optional convenience: run Trivy directly when its binary is available.

vultriage is scanner-agnostic and ingest-first. This module is purely a
shortcut so ``vultriage triage --image nginx:latest`` works without a separate
``trivy`` invocation. If Trivy isn't installed, we raise a clear error.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from typing import Any


class TrivyNotFoundError(RuntimeError):
    """Raised when the Trivy binary cannot be located."""


class TrivyRunError(RuntimeError):
    """Raised when a Trivy scan fails."""


def trivy_available(path: str = "trivy") -> bool:
    return shutil.which(path) is not None


def run_trivy(image: str, trivy_path: str = "trivy", timeout: int = 300) -> dict[str, Any]:
    """Scan ``image`` with Trivy and return parsed JSON."""
    binary = shutil.which(trivy_path)
    if binary is None:
        raise TrivyNotFoundError(
            f"Trivy binary {trivy_path!r} not found on PATH. "
            "Install Trivy or pass a scan JSON file instead."
        )
    cmd = [binary, "image", "--quiet", "--format", "json", image]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=True,
        )
    except subprocess.CalledProcessError as exc:
        raise TrivyRunError(f"Trivy scan failed: {exc.stderr.strip()}") from exc
    except subprocess.TimeoutExpired as exc:
        raise TrivyRunError(f"Trivy scan timed out after {timeout}s") from exc

    return json.loads(proc.stdout)
