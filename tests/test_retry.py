from __future__ import annotations

import httpx
import pytest

from vultriage.enrich._retry import RetryConfig, get_with_retry
from vultriage.enrich.epss import fetch_epss

_FAST = RetryConfig(max_retries=3, base_delay=0.0, jitter=0.0)


def _client(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_retries_transient_then_succeeds():
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(503)
        return httpx.Response(
            200,
            json={"data": [{"cve": "CVE-2021-44228", "epss": "0.9", "percentile": "0.95"}]},
        )

    res = fetch_epss(["CVE-2021-44228"], client=_client(handler), retry=_FAST)
    assert calls["n"] == 2
    assert res["CVE-2021-44228"].score == 0.9


def test_fatal_status_not_retried():
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(400)

    with pytest.raises(httpx.HTTPStatusError):
        fetch_epss(["CVE-1"], client=_client(handler), retry=_FAST)
    assert calls["n"] == 1  # 4xx is fatal — no retry


def test_gives_up_after_max_retries():
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(503)

    with pytest.raises(httpx.HTTPStatusError):
        get_with_retry(_client(handler), "https://example.com", config=_FAST)
    assert calls["n"] == _FAST.max_retries + 1  # initial try + retries


def test_honors_retry_after_header():
    slept: list[float] = []
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(429, headers={"Retry-After": "7"})
        return httpx.Response(200, json={})

    get_with_retry(
        _client(handler),
        "https://example.com",
        config=RetryConfig(max_retries=2),
        sleep=slept.append,
    )
    assert slept == [7.0]


def test_transient_network_error_retried():
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] == 1:
            raise httpx.ConnectError("reset")
        return httpx.Response(200, json={})

    get_with_retry(_client(handler), "https://example.com", config=_FAST)
    assert calls["n"] == 2
