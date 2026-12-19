"""The per-proxy checks: is it alive, what IP does it show, does it hide you, which sites let it in."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import time
from dataclasses import dataclass, field
from typing import Any

from curl_cffi import CurlHttpVersion
from curl_cffi.requests import AsyncSession

from proxyvet.proxy import Proxy

# Our own echo: answers with the IP that reached it, its country and the headers that arrived.
ECHO_URL = "http://checker-api.proxyhat.com/check"
# Shows every header, and folds an X-Forwarded-For chain into "origin": the anonymity judge.
JUDGE_URL = "http://httpbin.org/get"
REAL_IP_URLS = ("https://api.ipify.org?format=json", "https://api6.ipify.org?format=json")

# Sites behind Cloudflare bot protection that answer a real browser. They drift: keep them overridable.
DEFAULT_SITES = ("https://discord.com/", "https://www.indeed.com/", "https://nowsecure.nl/")

IMPERSONATE = "chrome"

# Headers a proxy adds when it announces itself or forwards who you are.
PROXY_HEADERS = frozenset(
    {
        "via",
        "forwarded",
        "x-forwarded-for",
        "x-forwarded",
        "forwarded-for",
        "x-real-ip",
        "client-ip",
        "x-client-ip",
        "x-originating-ip",
        "x-remote-ip",
        "x-remote-addr",
        "x-proxy-id",
        "x-proxy-connection",
        "proxy-connection",
        "x-bluecoat-via",
        "x-cluster-client-ip",
        "proxy-authorization",
    }
)

_TUNNEL_RE = re.compile(r"CONNECT tunnel failed, response (\d{3})")
_CURL_CODE_RE = re.compile(r"curl: \((\d+)\)")

# What a gateway status means for the person running the check.
PROXY_STATUS_ERRORS = {
    401: "auth_failed",
    402: "no_balance",  # ProxyHat: the account has no traffic or money left; the proxy itself is fine
    403: "forbidden",
    407: "auth_failed",
    429: "rate_limited",
    502: "bad_gateway",
    503: "unavailable",  # ProxyHat: no exit for this targeting, or a pinned (-norotate) IP went offline
    504: "gateway_timeout",
}


@dataclass
class SiteResult:
    url: str
    verdict: str  # pass | challenge | blocked | denied | error
    status: int | None = None
    cloudflare: bool = False
    ms: int | None = None
    error: str | None = None


@dataclass
class CheckResult:
    proxy: str
    alive: bool = False
    error: str | None = None
    error_detail: str | None = None
    latency_ms: int | None = None
    exit_ip: str | None = None
    country: str | None = None  # ISO code from IP intel; None when intel is off or failed
    country_name: str | None = None  # as the echo named it
    expected_country: str | None = None
    country_match: bool | None = None
    city: str | None = None
    asn: str | None = None
    isp: str | None = None
    ip_type: str | None = None  # residential | datacenter | mobile | unknown
    flagged_proxy: bool | None = None
    anonymity: str | None = None  # elite | anonymous | transparent | unknown
    proxy_headers: dict[str, str] = field(default_factory=dict)
    leaks: list[str] = field(default_factory=list)
    blacklists: dict[str, Any] | None = None
    sites: list[SiteResult] = field(default_factory=list)
    google: dict[str, Any] | None = None


def classify_exception(exc: BaseException) -> tuple[str, str]:
    """Turn a curl error into a short code a person can act on, plus the raw message."""
    msg = str(exc)
    m = _TUNNEL_RE.search(msg)
    if m:
        status = int(m.group(1))
        return PROXY_STATUS_ERRORS.get(status, f"proxy_http_{status}"), msg
    if isinstance(exc, asyncio.TimeoutError):
        return "timeout", msg or "timed out"
    code = _CURL_CODE_RE.search(msg)
    n = int(code.group(1)) if code else None
    low = msg.lower()
    if n == 28 or "timed out" in low or "timeout" in type(exc).__name__.lower():
        return "timeout", msg
    if n == 97 or "socks" in low:
        if "auth" in low or "user/pass" in low or "username" in low or "rejected" in low:
            return "auth_failed", msg
        return "socks_error", msg
    if n == 5:
        return "proxy_dns", msg
    if n == 7:
        return "refused", msg
    if n == 6:
        return "dns_error", msg
    if n in (35, 60):
        return "tls_error", msg
    if n in (52, 55, 56):
        return "connection_dropped", msg
    return "error", msg


def assess_anonymity(
    headers: dict[str, str], origin: str | None, real_ips: set[str]
) -> tuple[str, dict[str, str], list[str]]:
    """Decide elite / anonymous / transparent from what a plain-HTTP judge saw.

    ``origin`` is the judge's view of the client: the connecting IP last, any X-Forwarded-For
    entries the proxy added before it. A real IP of yours anywhere in the answer is a leak.
    """
    # The judge answers through the proxy under test, so its JSON may be anything: keep strings only.
    headers = {str(k): v if isinstance(v, str) else json.dumps(v) for k, v in headers.items() if v is not None}
    origin = origin if isinstance(origin, str) else None
    found = {k.lower(): v for k, v in headers.items() if k.lower() in PROXY_HEADERS}
    chain = [p.strip() for p in (origin or "").split(",") if p.strip()]
    if len(chain) > 1:
        found.setdefault("x-forwarded-for", ", ".join(chain[:-1]))

    leaks: list[str] = []
    seen = " ".join([*headers.values(), *chain])
    if any(ip and _contains_ip(seen, ip) for ip in real_ips):
        leaks.append("real_ip")
    if "proxy-authorization" in found:
        leaks.append("proxy_credentials")
        found["proxy-authorization"] = "***"

    if "real_ip" in leaks:
        level = "transparent"
    elif found:
        level = "anonymous"
    else:
        level = "elite"
    return level, found, leaks


def _text(value: Any, limit: int = 80) -> str | None:
    """A short string from an answer the proxy could have rewritten, or None."""
    return value[:limit] if isinstance(value, str) and value else None


def _contains_ip(text: str, ip: str) -> bool:
    return re.search(rf"(?<![\w.:]){re.escape(ip)}(?![\w.:])", text) is not None


def classify_site(status: int, headers: dict[str, str], body: str) -> tuple[str, bool]:
    """pass / challenge / blocked / denied for one response, and whether Cloudflare served it."""
    h = {k.lower(): v for k, v in headers.items()}
    cloudflare = "cloudflare" in h.get("server", "").lower() or "cf-ray" in h
    if status in (403, 429, 503) and (
        h.get("cf-mitigated", "").lower() == "challenge"
        or "Just a moment..." in body
        or "cf-chl-" in body
        or "challenges.cloudflare.com" in body
    ):
        return "challenge", cloudflare
    if status == 403 and ("Attention Required" in body or "Sorry, you have been blocked" in body):
        return "blocked", cloudflare
    if 200 <= status < 400:
        return "pass", cloudflare
    return "denied", cloudflare


async def detect_real_ips(timeout: float = 10.0) -> set[str]:
    """Your own public IPs (v4 and, if you have one, v6), fetched without the proxy."""
    ips: set[str] = set()
    # trust_env=False: an HTTP(S)_PROXY in the environment would report that proxy's IP as yours.
    async with AsyncSession(timeout=timeout, trust_env=False) as s:
        results = await asyncio.gather(*(s.get(u) for u in REAL_IP_URLS), return_exceptions=True)
    for r in results:
        if isinstance(r, BaseException):
            continue
        try:
            ip = r.json().get("ip", "")
            if not isinstance(ip, str):
                continue
            ipaddress.ip_address(ip)
            ips.add(ip)
        except (ValueError, AttributeError, json.JSONDecodeError):
            continue
    return ips


async def echo_reachable(url: str = ECHO_URL, timeout: float = 10.0) -> bool:
    """Whether the echo answers without a proxy: tells "the echo is down" from "every proxy is dead"."""
    try:
        async with AsyncSession(timeout=timeout, trust_env=False) as s:
            r = await s.get(url, http_version=CurlHttpVersion.V1_1)
            return r.status_code == 200 and isinstance(r.json(), dict)
    except Exception:
        return False


async def check_proxy(
    proxy: Proxy,
    *,
    timeout: float = 15.0,
    real_ips: set[str] | None = None,
    anonymity: bool = True,
    sites: tuple[str, ...] = (),
    echo_url: str = ECHO_URL,
    judge_url: str = JUDGE_URL,
    expect_country: str | None = None,
) -> CheckResult:
    """Run the network checks for one proxy, one request after another (never parallel per proxy)."""
    res = CheckResult(proxy=str(proxy))
    expected = expect_country or proxy.expected_country
    res.expected_country = expected.upper() if expected else None
    if proxy.resolves_dns_locally:
        res.leaks.append("dns_local")

    async with AsyncSession(proxy=proxy.url, impersonate=IMPERSONATE, timeout=timeout) as s:
        # 1. Alive, latency, exit IP: one plain-HTTP request to our echo.
        t0 = time.monotonic()
        try:
            r = await s.get(echo_url, http_version=CurlHttpVersion.V1_1)
        except Exception as exc:  # curl raises many types; all mean "this proxy did not answer"
            res.error, res.error_detail = classify_exception(exc)
            res.latency_ms = int((time.monotonic() - t0) * 1000)
            return res
        res.latency_ms = int((time.monotonic() - t0) * 1000)
        if r.status_code != 200:
            res.error = PROXY_STATUS_ERRORS.get(r.status_code, f"http_{r.status_code}")
            res.error_detail = f"echo answered HTTP {r.status_code}"
            return res
        try:
            echo = r.json()
            if not isinstance(echo, dict) or not isinstance(echo.get("ip"), str):
                raise TypeError("not an echo answer")
            res.exit_ip = echo["ip"]
            ipaddress.ip_address(res.exit_ip)
        except (ValueError, KeyError, TypeError, json.JSONDecodeError):
            res.error = "bad_response"
            res.error_detail = "echo answer was not the expected JSON (a captive portal or a broken proxy?)"
            return res
        res.alive = True
        res.city = _text(echo.get("city"))
        res.country_name = _text(echo.get("country"))
        if real_ips and res.exit_ip in real_ips:
            res.leaks.append("no_ip_change")

        # 2. Anonymity on a judge that shows every header.
        if anonymity:
            try:
                j = await s.get(judge_url, http_version=CurlHttpVersion.V1_1)
                data = j.json() if j.status_code == 200 else None
            except Exception:
                data = None
            if isinstance(data, dict) and isinstance(data.get("headers"), dict):
                level, found, leaks = assess_anonymity(data["headers"], data.get("origin"), real_ips or set())
                res.anonymity, res.proxy_headers = level, found
                res.leaks.extend(x for x in leaks if x not in res.leaks)
            else:
                # The judge is down: our echo still shows what the proxy added, except X-Forwarded-For.
                eh = echo.get("headers")
                level, found, leaks = assess_anonymity(eh if isinstance(eh, dict) else {}, None, real_ips or set())
                res.anonymity = level if level != "elite" else "unknown"
                res.proxy_headers = found
                res.leaks.extend(x for x in leaks if x not in res.leaks)
            if "no_ip_change" in res.leaks:
                res.anonymity = "transparent"

        # 3. Sites behind bot protection.
        for url in sites:
            res.sites.append(await check_site(s, url))

    return res


async def check_site(session: AsyncSession, url: str) -> SiteResult:
    t0 = time.monotonic()
    try:
        r = await session.get(url, allow_redirects=True)
    except Exception as exc:
        code, _ = classify_exception(exc)
        return SiteResult(url=url, verdict="error", ms=int((time.monotonic() - t0) * 1000), error=code)
    verdict, cloudflare = classify_site(r.status_code, dict(r.headers), r.text[:300_000])
    return SiteResult(
        url=url,
        verdict=verdict,
        status=r.status_code,
        cloudflare=cloudflare,
        ms=int((time.monotonic() - t0) * 1000),
    )
