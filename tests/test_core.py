from __future__ import annotations

from vultriage.core import triage
from vultriage.models import Severity


def test_triage_pipeline_offline(trivy_data):
    report = triage(trivy_data, offline=True)
    # 4 parsed - 1 duplicate log4j = 3 unique findings
    assert report.total == 3
    assert report.deduped_removed == 1
    assert report.enrichment.error == "offline mode"
    # CRITICAL log4j should rank first (P1 without exploit data beats HIGH/LOW)
    assert report.findings[0].cve_id == "CVE-2021-44228"


def test_triage_min_severity_filter(trivy_data):
    report = triage(trivy_data, offline=True, min_severity=Severity.HIGH)
    # LOW zlib dropped; log4j (x2 -> 1) + openssl HIGH remain
    assert report.total == 2
    assert all(f.severity >= Severity.HIGH for f in report.findings)


def test_triage_applies_enrichment(trivy_data, monkeypatch):
    from vultriage.enrich.epss import EpssScore

    fake_epss = {"CVE-2019-9999": EpssScore(0.8, 0.95)}
    fake_kev = {"CVE-2019-9999": "2022-01-01"}
    monkeypatch.setattr("vultriage.enrich.fetch_epss", lambda *a, **k: fake_epss)
    monkeypatch.setattr("vultriage.enrich.fetch_kev", lambda *a, **k: fake_kev)

    report = triage(trivy_data, offline=False)
    # CVE-2019-9999 is now KEV + high EPSS -> jumps to P0, ranks first
    assert report.findings[0].cve_id == "CVE-2019-9999"
    assert report.findings[0].is_kev is True
