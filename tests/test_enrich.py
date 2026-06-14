from __future__ import annotations

import httpx

from vultriage.enrich import apply_enrichment, enrich_findings
from vultriage.enrich.epss import EpssScore, fetch_epss
from vultriage.enrich.kev import fetch_kev
from vultriage.models import Finding


def test_apply_enrichment_pure():
    findings = [
        Finding("CVE-2021-44228", "log4j", "2.14.1"),
        Finding("CVE-2019-9999", "openssl", "1.1.1"),
    ]
    epss = {"CVE-2021-44228": EpssScore(0.97, 0.99)}
    kev = {"CVE-2021-44228": "2021-12-24"}
    epss_hits, kev_hits = apply_enrichment(findings, epss, kev)
    assert epss_hits == 1
    assert kev_hits == 1
    assert findings[0].epss_score == 0.97
    assert findings[0].is_kev is True
    assert findings[0].kev_due_date == "2021-12-24"
    assert findings[1].epss_score is None
    assert findings[1].is_kev is False


def test_enrich_offline_skips_network():
    findings = [Finding("CVE-1", "p", "1")]
    result = enrich_findings(findings, offline=True)
    assert result.error == "offline mode"
    assert findings[0].epss_score is None


def test_enrich_handles_network_error(monkeypatch):
    def boom(*args, **kwargs):
        raise httpx.ConnectError("no network")

    monkeypatch.setattr("vultriage.enrich.fetch_epss", boom)
    result = enrich_findings([Finding("CVE-1", "p", "1")], offline=False)
    assert result.error is not None
    assert result.epss_count == 0


def test_fetch_epss_with_mock_transport():
    def handler(request: httpx.Request) -> httpx.Response:
        assert "CVE-2021-44228" in request.url.params["cve"]
        return httpx.Response(
            200,
            json={"data": [{"cve": "CVE-2021-44228", "epss": "0.97", "percentile": "0.99"}]},
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    result = fetch_epss(["CVE-2021-44228", "not-a-cve"], client=client)
    assert result["CVE-2021-44228"].score == 0.97


def test_fetch_epss_empty_returns_empty():
    assert fetch_epss([]) == {}
    assert fetch_epss(["not-a-cve"]) == {}


def test_fetch_kev_uses_cache(tmp_path):
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(
            200,
            json={"vulnerabilities": [{"cveID": "CVE-2021-44228", "dueDate": "2021-12-24"}]},
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    first = fetch_kev(client=client, cache_dir=tmp_path)
    assert first["CVE-2021-44228"] == "2021-12-24"
    # Second call should read the cache, not hit the transport again.
    second = fetch_kev(client=client, cache_dir=tmp_path)
    assert second == first
    assert calls["n"] == 1
