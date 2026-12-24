# proxyvet

[![PyPI](https://img.shields.io/pypi/v/proxyvet)](https://pypi.org/project/proxyvet/)
[![CI](https://github.com/ProxyHatCom/proxyvet/actions/workflows/ci.yml/badge.svg)](https://github.com/ProxyHatCom/proxyvet/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Check proxies from the terminal. For every proxy proxyvet tells you:

- whether it works, how fast, and why it failed (`auth_failed`, `no_balance`, `timeout`, `refused`…);
- the exit IP, country, city, ASN and ISP;
- the IP type: residential, datacenter or mobile;
- anonymity: elite, anonymous or transparent, and which headers gave it away;
- leaks: your real IP, proxy credentials forwarded upstream, DNS resolved on your side;
- DNS blacklist hits (optional);
- whether sites behind Cloudflare and other bot protection let it through (optional);
- whether Google serves real results in a real browser (optional).

Tables for people, `--json` / `--jsonl` for scripts. Works with HTTP, HTTPS, SOCKS4 and SOCKS5 proxies from any provider.

```
$ proxyvet check -f proxies.txt --cf
┏━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━┳━━━━━━━┳━━━━━━━━━━━━━┳━━━━━━━━━━━━┓
┃ Proxy                    ┃ Status      ┃ Latency ┃ Exit IP       ┃ Country ┃ Type        ┃ ASN / ISP            ┃ Anonymity ┃ Leaks ┃ discord.com ┃ indeed.com ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━╇━━━━━━━╇━━━━━━━━━━━━━╇━━━━━━━━━━━━┩
│ http://user-country-de:… │ OK          │  749 ms │ 88.70.100.163 │ DE      │ residential │ AS3209 Vodafone GmbH │ elite     │ none  │ pass        │ pass       │
│ socks5h://user-sid-x:…   │ OK          │ 1974 ms │ 174.21.51.154 │ US      │ residential │ AS209 CenturyLink    │ elite     │ none  │ pass        │ challenge  │
│ http://user:***@…        │ auth_failed │  203 ms │ -             │ -       │ -           │ -                    │ -         │ -     │ -           │ -          │
└──────────────────────────┴─────────────┴─────────┴───────────────┴─────────┴─────────────┴──────────────────────┴───────────┴───────┴─────────────┴────────────┘
2/3 alive · median latency 1974 ms · 2 residential · 2 elite · failed: 1 auth_failed
```

## Install

```bash
pipx install proxyvet            # or: pip install proxyvet
```

Python 3.10+. The HTTP engine is [curl_cffi](https://github.com/lexiforest/curl_cffi), which
sends a Chrome TLS fingerprint, so site checks see a browser-like client rather than a Python one.

For the Google check you also need a browser:

```bash
pipx install "proxyvet[browser]"     # adds patchright and the proxyhat SDK
patchright install chromium          # or: patchright install chrome (passes Google more often)
```

## Use

```bash
# one or many proxies, in any common format
proxyvet check http://user:pass@host:8080
proxyvet check socks5h://user:pass@host:1080 host:3128:user:pass 1.2.3.4:3128

# a list: one proxy per line, '#' comments allowed; '-' or a pipe reads stdin
proxyvet check -f proxies.txt
cat proxies.txt | proxyvet check --scheme socks5

# keep the working ones, exactly as you wrote them
proxyvet check -f proxies.txt --save-alive good.txt

# sites behind bot protection, DNS blacklists, a country you expect
proxyvet check -f proxies.txt --cf --site https://example.com/ --blacklists --expect-country de

# for scripts
proxyvet check -f proxies.txt --json > report.json
proxyvet check -f proxies.txt --jsonl | jq 'select(.alive) | .exit_ip'

# success rate, latency percentiles and how often the exit IP changes
proxyvet bench http://user:pass@host:8080 -n 50 -c 3

# how often Google serves real results through it (real browser)
proxyvet google http://user:pass@host:8080 --samples 10 --channel chrome
```

`proxyvet check` exits 1 if any proxy failed (use `--no-fail` to always exit 0), so it fits CI.
`python -m proxyvet` works too. Passwords are masked as `***` wherever proxyvet prints a proxy,
including the JSON report and error messages; a username without a password is masked too, since that
is usually an API key. Without a `scheme://` the password is taken literally (`:`, `@`, `?`, `#` are
fine); inside a URL percent-encode them, as in any URL. A short all-digit password in
`host:port:user:pass` or `user:pass:host:port` can read either way when the host is a name, not an
IP; write such a proxy as `scheme://user:pass@host:port`.

## What each check means

| Field | How it is measured |
|---|---|
| `alive`, `latency_ms`, `exit_ip` | One plain-HTTP request to an echo service (`checker-api.proxyhat.com`, or your own with `--echo-url`) through the proxy. Before the run proxyvet checks that the echo answers without a proxy and warns if not, so a down echo is not mistaken for dead proxies. |
| `error` | The proxy's own answer, translated: `auth_failed` (407), `no_balance` (402), `unavailable` (503), `rate_limited` (429), `timeout`, `refused`, `socks_error`, `proxy_dns`, `tls_error`, `connection_dropped`, `bad_response` (something answered, but not the echo: a captive portal or a broken proxy). |
| `country`, `asn`, `isp`, `ip_type`, `flagged_proxy` | [ip-api.com](https://ip-api.com/) batch lookup of the exit IPs; `country` is an ISO code. `country_name` and `city` come from the echo service. `ip_type` is `mobile` if the carrier is mobile, else `datacenter` if the network is a hosting one, else `residential`. `flagged_proxy` is ip-api's own proxy/VPN flag, shown separately: many residential IPs carry it. |
| `anonymity` | One plain-HTTP request to `httpbin.org/get`, which shows every header the proxy sent. `elite`: no proxy headers. `anonymous`: headers like `Via` or `X-Forwarded-For` that say a proxy is in use, but not your IP. `transparent`: your real IP is visible. |
| `leaks` | `real_ip`: your IP reached the site. `no_ip_change`: the exit IP is your own IP. `proxy_credentials`: the proxy forwarded your `Proxy-Authorization` upstream. `dns_local`: you used `socks5://` or `socks4://`, so hostnames are resolved on your machine, outside the proxy; use `socks5h://` or `socks4a://` to resolve through it. |
| `blacklists` | `--blacklists`: the exit IP in 10 DNS blacklists (IPv4 only): `checked`, `listed`, `hits` and `errors` (lists that did not answer or refused your resolver; they count neither as clean nor as listed, the table shows them as `+N?`). One hit is a signal, not proof. |
| `sites` | `--cf` / `--site`: `pass` (2xx/3xx), `challenge` (Cloudflare "Just a moment" / `cf-mitigated: challenge`), `blocked` (Cloudflare "Sorry, you have been blocked"), `denied` (any other refusal), `error` (no answer). `cloudflare` says whether Cloudflare served it. |
| `google` | `--google` (1 search per proxy) or `proxyvet google` (N searches): a real browser runs a search. `served` = real results, `refused` = Google's /sorry page, `consent` = a consent wall, `empty` = a page without results. |

Your real IP is learned at the start from `api.ipify.org` (v4 and v6), directly: `HTTP(S)_PROXY`
from the environment is ignored for it and for the echo check. The ip-api.com lookup does follow
those variables, so it works behind a corporate proxy.

`proxyvet bench` reports `unique_ips` and `rotation_rate`: the share of consecutive successful requests
whose exit IP differs from the one before (`IP changes` in the table). A sticky session scores 0%,
a per-request rotating gateway close to 100%.

## Honest notes

- **ip-api.com's free tier is for non-commercial use** and allows 15 batches of 100 IPs a minute;
  proxyvet waits when the limit is reached. For commercial use set `IPAPI_KEY` to an
  [ip-api Pro](https://members.ip-api.com/) key (it also switches the lookup to HTTPS).
  `--no-intel` skips the lookup; then only `country_name` from the echo is known, and
  `--expect-country` cannot be checked (proxyvet says so).
- **Google refuses headless browsers almost always.** A plain HTTP request is useless too:
  Google answers 200 with a page that needs JavaScript. The only meaningful test is a real,
  headed browser, ideally real Chrome (`--channel chrome`); on a server run it under Xvfb
  (`xvfb-run proxyvet google …`). Even then the pass rate swings by hour and by exit, so measure
  several samples and compare proxies in the same run. The report always says which browser ran.
- **Site verdicts drift.** Bot protection depends on the site's current settings, your TLS
  fingerprint and the exit IP's history. Treat `--cf` as a comparison between proxies, not as a
  promise about a site.
- **The checks send real traffic** through each proxy: a few kilobytes per proxy for `check`,
  more for `--cf` (whole pages) and the most for `--google` (a full browser page load per search).

## ProxyHat gateway users

proxyvet knows the [ProxyHat](https://proxyhat.com/?utm_source=github&utm_medium=referral&utm_campaign=proxyvet) username format:

- `user-country-us` sets the expected country: an exit elsewhere shows as `US≠DE` in red.
- `proxyvet google` gives every sample a fresh `-sid-`, so N samples are N different exits.
- One sticky session holds about 5 parallel tunnels. `bench -c` above 4 measures that limit,
  not the proxy, and proxyvet warns about it. Use different `-sid-` values for parallel work.
- `no_balance` (HTTP 402) means the account or sub-user is out of traffic, not that the proxy is dead.

## Use as a library

These names are the stable Python API. Within 0.x they change only in a minor release (0.1 → 0.2), and
the old name keeps working, with a deprecation warning, for one minor release. Pin `proxyvet>=0.1,<0.2`
to be safe. Everything else, including the CLI internals, may change in any release.

| Name | What it does |
|---|---|
| `proxyvet.proxy.parse_proxy(raw, default_scheme="http") -> Proxy` | Parses every format proxyvet reads; `Proxy.url` for curl, `str(proxy)` with the password masked. Raises `ValueError` without echoing the password. |
| `proxyvet.checks.classify_exception(exc) -> (code, message)` | Turns a curl_cffi error into a short code: `timeout`, `refused`, `auth_failed`, `socks_error`, `proxy_dns`, `dns_error`, `tls_error`, `connection_dropped`, a `PROXY_STATUS_ERRORS` value, `proxy_http_<status>` or `error`. New codes may be added in any release: treat an unknown one like `error`. |
| `proxyvet.checks.PROXY_STATUS_ERRORS` | HTTP status of a failed CONNECT → code. |
| `proxyvet.checks.assess_anonymity(headers, origin, real_ips) -> (level, found_headers, leaks)` | `elite` / `anonymous` / `transparent` from what a plain-HTTP judge (httpbin-style `/get`) saw. Use an `http://` judge: through an HTTPS tunnel the proxy cannot add headers, so every proxy looks elite. `real_ips` must hold your own IPv4 and IPv6. |

## Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
ruff check . && ruff format --check .
python -m pytest -q        # offline: no network, no browser
```

## License

MIT
