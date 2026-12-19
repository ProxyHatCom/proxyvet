"""proxyvet command line."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import click
from rich.console import Console

from proxyvet import __version__
from proxyvet.bench import bench as run_bench
from proxyvet.checks import DEFAULT_SITES, CheckResult, check_proxy, detect_real_ips
from proxyvet.intel import check_blacklists, lookup
from proxyvet.output import check_summary, check_table, dumps, print_bench, print_google, to_dict
from proxyvet.proxy import SCHEMES, Proxy, parse_proxy, read_proxy_lines

err = Console(stderr=True)
out = Console()

GATEWAY_TUNNELS_HINT = (
    "a ProxyHat sticky session holds about 5 parallel tunnels; above 4 you measure the limit, not the proxy"
)


def _load(raw: tuple[str, ...], file: str | None, scheme: str) -> list[tuple[str, Proxy]]:
    lines = list(raw)
    if file == "-" or (not raw and not file and not sys.stdin.isatty()):
        lines += sys.stdin.read().splitlines()
    elif file:
        lines += Path(file).read_text(encoding="utf-8").splitlines()
    proxies = []
    for line in read_proxy_lines(lines):
        try:
            proxies.append((line, parse_proxy(line, scheme)))
        except ValueError as exc:
            raise click.BadParameter(str(exc), param_hint="PROXY") from None
    if not proxies:
        raise click.UsageError("no proxies given: pass them as arguments, with -f FILE, or on stdin")
    return proxies


def _one(raw: str, scheme: str) -> Proxy:
    try:
        return parse_proxy(raw, scheme)
    except ValueError as exc:
        raise click.BadParameter(str(exc), param_hint="PROXY") from None


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(__version__, "-V", "--version", prog_name="proxyvet")
def main() -> None:
    """Check proxies: alive, anonymous, which ASN and IP type, leaks, and whether sites let them through."""


@main.command()
@click.argument("proxies", nargs=-1)
@click.option("-f", "--file", "file", metavar="FILE", help="One proxy per line; '-' reads stdin.")
@click.option(
    "--scheme",
    type=click.Choice(SCHEMES),
    default="http",
    show_default=True,
    help="Scheme for lines that do not name one.",
)
@click.option("-c", "--concurrency", default=10, show_default=True, help="Proxies checked at once.")
@click.option("--timeout", default=15.0, show_default=True, help="Seconds per request.")
@click.option("--no-anonymity", is_flag=True, help="Skip the header/anonymity check.")
@click.option("--no-intel", is_flag=True, help="Skip the ASN / IP-type lookup (ip-api.com).")
@click.option("--blacklists", is_flag=True, help="Look the exit IPs up in 10 DNS blacklists.")
@click.option("--cf", is_flag=True, help="Try sites behind bot protection (Cloudflare and others).")
@click.option("--site", "extra_sites", multiple=True, metavar="URL", help="A site to try; repeatable.")
@click.option("--google", is_flag=True, help="Run one real Google search per proxy in a browser (needs [browser]).")
@click.option("--headed/--headless", default=None, help="Window for --google (default: headed if a display exists).")
@click.option("--channel", default=None, help="Browser channel for --google, e.g. chrome.")
@click.option("--expect-country", metavar="XX", help="Flag exits outside this country (ISO code).")
@click.option("--json", "as_json", is_flag=True, help="Print a JSON array.")
@click.option("--jsonl", is_flag=True, help="Print one JSON object per line.")
@click.option("-o", "--output", metavar="FILE", help="Write the JSON report to FILE as well.")
@click.option("--save-alive", metavar="FILE", help="Write the working proxies, as given, to FILE.")
@click.option("--no-fail", is_flag=True, help="Exit 0 even when some proxies failed.")
def check(
    proxies,
    file,
    scheme,
    concurrency,
    timeout,
    no_anonymity,
    no_intel,
    blacklists,
    cf,
    extra_sites,
    google,
    headed,
    channel,
    expect_country,
    as_json,
    jsonl,
    output,
    save_alive,
    no_fail,
):
    """Check one or many proxies.

    \b
    proxyvet check http://user:pass@gate.proxyhat.com:8080
    proxyvet check -f proxies.txt --cf --json > report.json
    cat list.txt | proxyvet check --scheme socks5 --save-alive good.txt
    """
    items = _load(proxies, file, scheme)
    sites = tuple(dict.fromkeys((DEFAULT_SITES if cf else ()) + tuple(extra_sites)))
    machine = as_json or jsonl
    results = asyncio.run(
        _check_all(
            items,
            concurrency=concurrency,
            timeout=timeout,
            anonymity=not no_anonymity,
            intel=not no_intel,
            blacklists=blacklists,
            sites=sites,
            google=google,
            headed=headed,
            channel=channel,
            expect_country=expect_country,
            quiet=machine,
        )
    )

    if jsonl:
        for r in results:
            click.echo(json.dumps(to_dict(r), ensure_ascii=False))
    elif as_json:
        click.echo(dumps(results))
    else:
        out.print(check_table(results))
        out.print(check_summary(results))
    if output:
        Path(output).write_text(dumps(results) + "\n", encoding="utf-8")
    if save_alive:
        alive = [raw for (raw, _), r in zip(items, results, strict=True) if r.alive]
        Path(save_alive).write_text("".join(line + "\n" for line in alive), encoding="utf-8")
        if not machine:
            err.print(f"{len(alive)} working proxies written to {save_alive}")
    if not no_fail and any(not r.alive for r in results):
        sys.exit(1)


async def _check_all(
    items, *, concurrency, timeout, anonymity, intel, blacklists, sites, google, headed, channel, expect_country, quiet
) -> list[CheckResult]:
    real_ips = await detect_real_ips()
    if not real_ips and not quiet:
        err.print("[yellow]could not learn your own IP: the real-IP leak check is off for this run[/yellow]")

    sem = asyncio.Semaphore(max(1, concurrency))

    async def one(p: Proxy) -> CheckResult:
        async with sem:
            return await check_proxy(
                p, timeout=timeout, real_ips=real_ips, anonymity=anonymity, sites=sites, expect_country=expect_country
            )

    with err.status(f"checking {len(items)} proxies…") if not quiet else _null():
        results = list(await asyncio.gather(*(one(p) for _, p in items)))

        alive = [r for r in results if r.alive]
        if intel and alive:
            try:
                info = await lookup(sorted({r.exit_ip for r in alive}))
            except Exception as exc:  # a lookup failure must not lose the check results
                info = {}
                if not quiet:
                    name = exc.__class__.__name__
                    err.print(f"[yellow]IP lookup failed ({name}); ASN and IP type left empty[/yellow]")
            for r in alive:
                i = info.get(r.exit_ip)
                if not i:
                    continue
                r.country = i.country or r.country
                r.city = r.city or i.city
                r.asn, r.isp, r.ip_type, r.flagged_proxy = i.asn, i.isp, i.ip_type, i.flagged_proxy
        for r in alive:
            if r.expected_country and r.country and len(r.country) == 2:
                r.country_match = r.country.upper() == r.expected_country

        if blacklists and alive:
            bl = await asyncio.gather(*(check_blacklists(ip) for ip in sorted({r.exit_ip for r in alive})))
            by_ip = dict(zip(sorted({r.exit_ip for r in alive}), bl, strict=True))
            for r in alive:
                r.blacklists = by_ip.get(r.exit_ip)

        if google:
            from proxyvet.google import BrowserMissing, google_check

            for (_, p), r in zip(items, results, strict=True):
                if not r.alive:
                    continue
                try:
                    cc = r.country if r.country and len(r.country) == 2 else None
                    r.google = await google_check(
                        p, samples=1, country=cc, headed=headed, channel=channel, fresh_exits=False
                    )
                except BrowserMissing as exc:
                    raise click.ClickException(str(exc)) from None
                except ValueError as exc:
                    r.google = {"error": str(exc)}
    return results


class _null:
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


@main.command()
@click.argument("proxy")
@click.option("--scheme", type=click.Choice(SCHEMES), default="http", show_default=True)
@click.option("-n", "--requests", default=20, show_default=True, help="Requests to send.")
@click.option("-c", "--concurrency", default=3, show_default=True, help="Requests in flight at once.")
@click.option("--timeout", default=15.0, show_default=True, help="Seconds per request.")
@click.option("--url", default=None, help='Echo URL that answers {"ip": ...} (default: ProxyHat\'s).')
@click.option("--json", "as_json", is_flag=True, help="Print JSON.")
def bench(proxy, scheme, requests, concurrency, timeout, url, as_json):
    """Measure success rate, latency percentiles and IP rotation of one proxy."""
    p = _one(proxy, scheme)
    if concurrency > 4 and p.is_proxyhat and not as_json:
        err.print(f"[yellow]note:[/yellow] {GATEWAY_TUNNELS_HINT}")
    kwargs = {"url": url} if url else {}
    with err.status(f"{requests} requests, {concurrency} at a time…") if not as_json else _null():
        b = asyncio.run(run_bench(p, requests=requests, concurrency=concurrency, timeout=timeout, **kwargs))
    if as_json:
        click.echo(dumps(b))
    else:
        print_bench(out, b)
    if b.ok == 0:
        sys.exit(1)


@main.command()
@click.argument("proxy")
@click.option("--scheme", type=click.Choice(SCHEMES), default="http", show_default=True)
@click.option("--samples", default=5, show_default=True, help="Searches, each from a fresh exit when possible.")
@click.option("--query", default="weather", show_default=True)
@click.option("--country", metavar="XX", help="Country for locale/timezone (default: from the username).")
@click.option(
    "--headed/--headless", default=None, help="Default: headed if a display exists; headless is nearly always refused."
)
@click.option("--channel", default=None, help="Browser channel, e.g. chrome (real Chrome passes more often).")
@click.option("--timeout", default=30.0, show_default=True, help="Seconds per search.")
@click.option("--json", "as_json", is_flag=True, help="Print JSON.")
def google(proxy, scheme, samples, query, country, headed, channel, timeout, as_json):
    """How often Google serves real results through this proxy (real browser, needs proxyvet[browser]).

    For ProxyHat gateway users every sample gets a fresh session id, so N samples are N exits.
    """
    from proxyvet.google import BrowserMissing, google_check

    p = _one(proxy, scheme)
    try:
        with err.status(f"{samples} Google searches…") if not as_json else _null():
            g = asyncio.run(
                google_check(
                    p, samples=samples, query=query, country=country, headed=headed, channel=channel, timeout=timeout
                )
            )
    except BrowserMissing as exc:
        raise click.ClickException(str(exc)) from None
    except ValueError as exc:
        raise click.BadParameter(str(exc), param_hint="PROXY") from None
    if as_json:
        click.echo(dumps(g))
    else:
        print_google(out, str(p), g)


if __name__ == "__main__":
    main()
