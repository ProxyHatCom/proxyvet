"""Does Google search answer through this proxy? Only a real browser can tell.

Without JavaScript Google now serves a "turn on JavaScript" page to everyone, so an HTTP client
learns nothing. A headless browser is refused almost always, whatever the IP; a headed Chrome
(on Linux: under Xvfb) is the honest measurement. The report always says which one ran.

Google treats an exit IP as all-or-nothing, so one search per exit is enough, and the useful
number is the share of fresh exits that get results: a property of the pool and the country.
"""

from __future__ import annotations

import os
import sys
import tempfile
import time
from typing import Any
from urllib.parse import quote_plus

from proxyvet.proxy import Proxy

TIMEZONES = {
    "US": "America/New_York",
    "CA": "America/Toronto",
    "GB": "Europe/London",
    "DE": "Europe/Berlin",
    "FR": "Europe/Paris",
    "ES": "Europe/Madrid",
    "IT": "Europe/Rome",
    "NL": "Europe/Amsterdam",
    "PL": "Europe/Warsaw",
    "BR": "America/Sao_Paulo",
    "MX": "America/Mexico_City",
    "IN": "Asia/Kolkata",
    "JP": "Asia/Tokyo",
    "AU": "Australia/Sydney",
    "TR": "Europe/Istanbul",
}

INSTALL_HINT = 'pip install "proxyvet[browser]" && patchright install chromium'


class BrowserMissing(RuntimeError):
    pass


def can_show_window() -> bool:
    if sys.platform.startswith("linux"):
        return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
    return True


def verdict(url: str, results: int, consent_seen: bool) -> str:
    if "/sorry/" in url:
        return "refused"
    if "consent.google" in url or (consent_seen and results == 0):
        return "consent"
    return "served" if results >= 5 else "empty"


async def google_check(
    proxy: Proxy,
    *,
    samples: int = 5,
    query: str = "weather",
    country: str | None = None,
    headed: bool | None = None,
    channel: str | None = None,
    timeout: float = 30.0,
    fresh_exits: bool = True,
) -> dict[str, Any]:
    try:
        from patchright.async_api import async_playwright
        from proxyhat.forwarder import acquire_local_proxy, release_local_proxy
    except ImportError as exc:
        raise BrowserMissing(f"the Google check needs a browser: {INSTALL_HINT}") from exc

    if proxy.scheme not in ("http", "socks5", "socks5h"):
        raise ValueError(f"the Google check supports http:// and socks5:// proxies, not {proxy.scheme}://")
    if headed is None:
        headed = can_show_window()
    cc = (country or proxy.expected_country or "US").upper()
    url = f"https://www.google.com/search?q={quote_plus(query)}&hl=en&gl={cc.lower()}"

    runs: list[dict[str, Any]] = []
    async with async_playwright() as pw:
        for _ in range(max(1, samples)):
            exit_proxy = proxy.with_fresh_session() if fresh_exits else proxy
            # Chromium must not answer the proxy's 407 itself: Google's HTTP/2 ACCEPT_CH frame
            # restarts the request and it hangs (microsoft/playwright#40194). A local forwarder
            # without a password adds the login on the way out.
            local = acquire_local_proxy(exit_proxy.server, exit_proxy.username, exit_proxy.password)
            t0 = time.monotonic()
            run: dict[str, Any] = {}
            try:
                with tempfile.TemporaryDirectory(prefix="proxyvet-") as profile:
                    ctx = await pw.chromium.launch_persistent_context(
                        profile,
                        channel=channel,
                        headless=not headed,
                        no_viewport=True,
                        proxy={"server": local},
                        locale="en-US",
                        timezone_id=TIMEZONES.get(cc),
                    )
                    try:
                        run = await _search(ctx, url, timeout)
                    finally:
                        await ctx.close()
            except Exception as exc:  # a launch or navigation failure is one failed sample
                run = {"verdict": "error", "error": f"{type(exc).__name__}: {str(exc)[:160]}"}
            finally:
                release_local_proxy(local)
            run["ms"] = int((time.monotonic() - t0) * 1000)
            runs.append(run)

    served = sum(1 for r in runs if r["verdict"] == "served")
    counts: dict[str, int] = {}
    for r in runs:
        counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
    return {
        "browser": f"{channel or 'chromium'} {'headed' if headed else 'headless'} (patchright)",
        "country": cc,
        "samples": len(runs),
        "served": served,
        "pass_rate": round(served / len(runs) * 100, 1),
        "verdicts": counts,
        "runs": runs,
        "note": _note(headed, channel),
    }


def _note(headed: bool, channel: str | None) -> str | None:
    if not headed:
        return "Google refuses headless browsers almost always; run headed for a real number"
    if channel != "chrome":
        return "bundled Chromium is refused more often than real Chrome: try --channel chrome"
    return None


async def _search(ctx, url: str, timeout: float) -> dict[str, Any]:
    page = ctx.pages[0] if ctx.pages else await ctx.new_page()
    await page.goto(url, wait_until="domcontentloaded", timeout=timeout * 1000)
    consent_seen = False
    if "consent.google" in page.url or await page.locator("button:has-text('Accept all')").count():
        consent_seen = True
        try:
            await page.locator("button:has-text('Accept all')").first.click(timeout=5000)
            await page.wait_for_load_state("domcontentloaded", timeout=timeout * 1000)
        except Exception:
            pass
    results = 0
    if "/sorry/" not in page.url:
        try:
            await page.wait_for_selector("#search a h3", timeout=8000)
        except Exception:
            pass
        results = await page.locator("#search a h3").count()
    return {"verdict": verdict(page.url, results, consent_seen), "results": results}
