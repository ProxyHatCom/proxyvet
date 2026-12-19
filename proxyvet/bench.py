"""Many requests through one proxy: success rate, latency spread, and how often the exit IP changes."""

from __future__ import annotations

import asyncio
import time
from collections import Counter
from dataclasses import dataclass, field

from curl_cffi import CurlHttpVersion
from curl_cffi.requests import AsyncSession

from proxyvet.checks import ECHO_URL, IMPERSONATE, PROXY_STATUS_ERRORS, classify_exception
from proxyvet.proxy import Proxy


@dataclass
class BenchResult:
    proxy: str
    requests: int
    ok: int = 0
    failed: int = 0
    success_rate: float = 0.0
    latency_ms: dict[str, float] = field(default_factory=dict)
    unique_ips: int = 0
    rotation_rate: float = 0.0
    countries: dict[str, int] = field(default_factory=dict)
    errors: dict[str, int] = field(default_factory=dict)


def percentile(sorted_values: list[float], p: float) -> float:
    if not sorted_values:
        return 0.0
    k = (len(sorted_values) - 1) * p / 100
    lo = int(k)
    hi = min(lo + 1, len(sorted_values) - 1)
    return sorted_values[lo] + (k - lo) * (sorted_values[hi] - sorted_values[lo])


def rotation_rate(ips: list[str]) -> float:
    """How often the exit IP differed from the previous successful request: 0% sticky, 100% new every time.

    A pool of two IPs that alternate scores 100%, though it has only two IPs: read it with ``unique_ips``.
    """
    if len(ips) < 2:
        return 0.0
    changes = sum(1 for a, b in zip(ips[:-1], ips[1:], strict=True) if a != b)
    return round(changes / (len(ips) - 1) * 100, 1)


async def _probe(proxy: Proxy, url: str, timeout: float) -> tuple[float, str | None, str | None, str | None]:
    """One request on a new connection, so a rotating proxy can hand out a new IP."""
    t0 = time.monotonic()
    try:
        async with AsyncSession(proxy=proxy.url, impersonate=IMPERSONATE, timeout=timeout) as s:
            r = await s.get(url, http_version=CurlHttpVersion.V1_1)
            ms = (time.monotonic() - t0) * 1000
            if r.status_code != 200:
                return ms, None, None, PROXY_STATUS_ERRORS.get(r.status_code, f"http_{r.status_code}")
            body = r.json()
            if not isinstance(body, dict) or not isinstance(body.get("ip"), str):
                return ms, None, None, "bad_response"
            country = body.get("country")
            return ms, body["ip"], country[:80] if isinstance(country, str) else None, None
    except Exception as exc:
        return (time.monotonic() - t0) * 1000, None, None, classify_exception(exc)[0]


async def bench(
    proxy: Proxy,
    *,
    requests: int = 20,
    concurrency: int = 3,
    timeout: float = 15.0,
    url: str = ECHO_URL,
) -> BenchResult:
    sem = asyncio.Semaphore(max(1, concurrency))

    async def limited():
        async with sem:
            return await _probe(proxy, url, timeout)

    results = await asyncio.gather(*(limited() for _ in range(requests)))
    ok = [r for r in results if r[3] is None and r[1]]
    lat = sorted(r[0] for r in ok)
    ips = Counter(r[1] for r in ok)
    errors = Counter(r[3] or "bad_response" for r in results if not (r[3] is None and r[1]))
    out = BenchResult(proxy=str(proxy), requests=requests, ok=len(ok), failed=requests - len(ok))
    out.success_rate = round(len(ok) / requests * 100, 1) if requests else 0.0
    if lat:
        out.latency_ms = {
            "min": round(lat[0]),
            "avg": round(sum(lat) / len(lat)),
            "p50": round(percentile(lat, 50)),
            "p95": round(percentile(lat, 95)),
            "max": round(lat[-1]),
        }
    out.unique_ips = len(ips)
    out.rotation_rate = rotation_rate([r[1] for r in ok])  # gather keeps launch order
    out.countries = dict(Counter(r[2] or "?" for r in ok).most_common())
    out.errors = dict(errors.most_common())
    return out
