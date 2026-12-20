# AGENTS.md — proxyvet

**What it does:** CLI that checks proxies: alive/latency/error, exit IP, country, ASN, IP type (residential/datacenter/mobile), anonymity (elite/anonymous/transparent), leaks, optional DNSBL, Cloudflare/bot-protection site checks, Google pass rate in a real browser; table or JSON. Replaces ProxyHatCom/ipvet and ProxyHatCom/socks5-bench. Python >= 3.10.

## Layout
- `proxyvet/proxy.py` — parse every pasted format; `str(proxy)` masks the password (and a lone username: API keys), `.url` carries it (client only, never print). Every error message goes through `_mask`.
- `proxyvet/checks.py` — one proxy, sequential requests (curl_cffi, Chrome impersonation): echo → judge → sites.
- `proxyvet/intel.py` — ip-api.com batch lookup, DNSBL. `bench.py` — load test. `google.py` — patchright + the proxyhat SDK forwarder.
- `proxyvet/cli.py` — click commands `check`, `bench`, `google`; `output.py` — rich tables and JSON.

## Develop
```bash
pip install -e ".[dev]"
ruff check . && ruff format --check .
python -m pytest -q           # offline, no network, no browser
```
Live checks: run the CLI against a real proxy by hand; never commit credentials or put them in tests.

## Traps
- Everything a proxy answers is untrusted: coerce types before use, `rich.markup.escape` before printing, and one proxy's exception must become `error="internal"`, never abort the run.
- Real-IP detection and the echo preflight use `trust_env=False` (an env proxy would fake the real IP); the ip-api session keeps it on purpose.
- Echo `checker-api.proxyhat.com/check` strips X-Forwarded-For and other infra headers, so anonymity is judged on `httpbin.org/get` (its `origin` folds the XFF chain). Plain-HTTP requests must use HTTP/1.1, or curl adds `Upgrade: h2c`.
- Google over plain HTTP always answers 200 with a JS-required page: the Google check is browser-only. Chromium must never answer the proxy's 407 itself (microsoft/playwright#40194 hangs on Google's HTTP/2) — always go through `proxyhat.forwarder.acquire_local_proxy`.
- ProxyHat gateway: one sticky `-sid-` holds ~5 parallel tunnels; per-proxy checks stay sequential, bench warns above 4. 402 = out of traffic, 503 with `-norotate` = pinned IP offline.
- ip-api free tier is non-commercial, HTTP only, 15 batches/min; `IPAPI_KEY` switches to Pro over HTTPS.
- Version lives in both `pyproject.toml` and `proxyvet/__init__.py`; bump both and CHANGELOG. Release = push tag `vX.Y.Z` (PyPI trusted publishing, environment `pypi`, no tokens in the repo).
- Library API (README "Use as a library"; guarded by `tests/test_public_api.py`): `checks.assess_anonymity`, `checks.classify_exception`, `checks.PROXY_STATUS_ERRORS`, `proxy.parse_proxy`, `proxy.Proxy`. free-proxy-list depends on them with `<0.2`: rename or reshape only in a minor bump, with a deprecated alias for one release. New error codes are fine.
