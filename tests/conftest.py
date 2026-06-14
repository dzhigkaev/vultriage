"""Shared test fixtures."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


def load_fixture(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text())


@pytest.fixture
def trivy_data() -> dict:
    return load_fixture("trivy_sample.json")


@pytest.fixture
def grype_data() -> dict:
    return load_fixture("grype_sample.json")


@pytest.fixture
def sarif_data() -> dict:
    return load_fixture("sarif_sample.json")
