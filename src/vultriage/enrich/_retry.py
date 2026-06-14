"""Resilient HTTP GET with error classification and exponential backoff.

Enrichment APIs (FIRST.org EPSS, CISA KEV) occasionally rate-limit (429) or blip
(5xx, connection resets). We retry only *transient* failures — saving the caller
from a spurious "enrichment skipped" on a one-off hiccup — while failing fast on
fatal ones (4xx auth/not-found). Honors ``Retry-After`` when present.
"""

from __future__ import annotations

import random
import time
from dataclasses import dataclass

import httpx

# Status codes worth retrying; everything else 4xx/5xx is treated as fatal.
_TRANSIENT_STATUS = frozenset({429, 500, 502, 503, 504})


@dataclass(frozen=True)
class RetryConfig:
    max_retries: int = 3
    base_delay: float = 0.5
    max_delay: float = 20.0
    jitter: float = 0.3


def _retry_after(resp: httpx.Response) -> float | None:
    value = resp.headers.get("Retry-After")
    if not value:
        return None
    try:
        return float(value)
    except ValueError:
        return None


def get_with_retry(
    client: httpx.Client,
    url: str,
    params: dict | None = None,
    config: RetryConfig | None = None,
    sleep: callable = time.sleep,
) -> httpx.Response:
    """GET ``url`` with retries on transient failures.

    Raises the last :class:`httpx.HTTPError` if all attempts fail, or immediately
    on a fatal (non-transient) HTTP status.
    """
    config = config or RetryConfig()
    delay = config.base_delay
    last_exc: Exception | None = None

    for attempt in range(config.max_retries + 1):
        try:
            resp = client.get(url, params=params)
            if resp.status_code in _TRANSIENT_STATUS:
                resp.raise_for_status()
            resp.raise_for_status()
            return resp
        except httpx.HTTPStatusError as exc:
            last_exc = exc
            if exc.response.status_code not in _TRANSIENT_STATUS:
                raise  # fatal — don't retry
            wait = _retry_after(exc.response)
        except httpx.TransportError as exc:  # connection reset, timeout, DNS, ...
            last_exc = exc
            wait = None

        if attempt >= config.max_retries:
            break
        if wait is None:
            wait = min(config.max_delay, delay)
            wait += wait * config.jitter * (2 * random.random() - 1)
            delay = min(config.max_delay, delay * 2)
        sleep(max(0.0, wait))

    assert last_exc is not None
    raise last_exc
