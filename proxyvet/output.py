"""Tables for people, JSON for scripts."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import asdict, is_dataclass
from typing import Any

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from proxyvet.bench import BenchResult
from proxyvet.checks import CheckResult

STYLE = {
    "elite": "green",
    "anonymous": "yellow",
    "transparent": "red",
    "pass": "green",
    "challenge": "yellow",
    "blocked": "red",
    "denied": "red",
    "error": "red",
    "served": "green",
}


def to_dict(obj: Any) -> Any:
    return asdict(obj) if is_dataclass(obj) else obj


def dumps(obj: Any) -> str:
    if isinstance(obj, list):
        return json.dumps([to_dict(o) for o in obj], indent=2, ensure_ascii=False)
    return json.dumps(to_dict(obj), indent=2, ensure_ascii=False)


def _c(value: str | None, style_key: str | None = None) -> str:
    if value is None:
        return "[dim]-[/dim]"
    style = STYLE.get(style_key or value)
    return f"[{style}]{value}[/{style}]" if style else value


def _short(text: str, width: int) -> str:
    return text if len(text) <= width else text[: width - 1] + "…"


def check_table(results: list[CheckResult]) -> Table:
    show_bl = any(r.blacklists for r in results)
    sites = list(dict.fromkeys(s.url for r in results for s in r.sites))
    show_google = any(r.google for r in results)

    t = Table(title="Proxy check", show_lines=False)
    t.add_column("Proxy", overflow="fold", max_width=38)
    t.add_column("Status")
    t.add_column("Latency", justify="right")
    t.add_column("Exit IP")
    t.add_column("Country")
    t.add_column("Type")
    t.add_column("ASN / ISP", max_width=28, overflow="ellipsis")
    t.add_column("Anonymity")
    t.add_column("Leaks")
    if show_bl:
        t.add_column("DNSBL", justify="right")
    for url in sites:
        t.add_column(escape(_short(url.split("//", 1)[-1].strip("/").removeprefix("www."), 14)))
    if show_google:
        t.add_column("Google")

    for r in results:
        if not r.alive:
            status = f"[red]{r.error or 'dead'}[/red]"
        else:
            status = "[green]OK[/green]"
        country = escape(r.country or r.country_name) if (r.country or r.country_name) else None
        if country and r.country_match is False:
            country = f"[red]{country}≠{r.expected_country}[/red]"
        row = [
            escape(r.proxy),
            status,
            f"{r.latency_ms} ms" if r.latency_ms is not None else "-",
            escape(r.exit_ip or "-"),
            country or "-",
            r.ip_type or "-",
            escape(r.asn or r.isp or "-"),
            _c(r.anonymity),
            ", ".join(r.leaks) if r.leaks else ("[green]none[/green]" if r.alive else "-"),
        ]
        if show_bl:
            bl = r.blacklists
            if bl and bl.get("checked"):
                cell = f"{bl['listed']}/{bl['checked']}"
                row.append(cell + (f" [yellow]+{bl['errors']}?[/yellow]" if bl.get("errors") else ""))
            else:
                row.append("[yellow]?[/yellow]" if bl and bl.get("errors") else "-")
        by_url = {s.url: s for s in r.sites}
        for url in sites:
            s = by_url.get(url)
            row.append(_c(s.verdict) if s else "-")
        if show_google:
            g = r.google
            row.append(_c(g["runs"][0]["verdict"]) if g and g.get("runs") else "-")
        t.add_row(*row)
    return t


def check_summary(results: list[CheckResult]) -> str:
    alive = [r for r in results if r.alive]
    parts = [f"{len(alive)}/{len(results)} alive"]
    if alive:
        lat = sorted(r.latency_ms for r in alive if r.latency_ms is not None)
        if lat:
            parts.append(f"median latency {lat[len(lat) // 2]} ms")
        types = Counter(r.ip_type for r in alive if r.ip_type)
        if types:
            parts.append(", ".join(f"{n} {k}" for k, n in types.most_common()))
        anon = Counter(r.anonymity for r in alive if r.anonymity)
        if anon:
            parts.append(", ".join(f"{n} {k}" for k, n in anon.most_common()))
    errors = Counter(r.error for r in results if not r.alive)
    if errors:
        parts.append("failed: " + ", ".join(f"{n} {k}" for k, n in errors.most_common()))
    return " · ".join(parts)


def print_bench(console: Console, b: BenchResult) -> None:
    t = Table(title=f"Benchmark: {escape(b.proxy)}")
    for col in ("OK/Fail", "Success", "Min", "Avg", "P50", "P95", "Max", "Unique IPs", "IP changes"):
        t.add_column(col, justify="right")
    lat = b.latency_ms
    ms = [f"{lat[k]} ms" if lat else "-" for k in ("min", "avg", "p50", "p95", "max")]
    t.add_row(f"{b.ok}/{b.failed}", f"{b.success_rate}%", *ms, str(b.unique_ips), f"{b.rotation_rate}%")
    console.print(t)
    if b.countries:
        console.print("Countries: " + escape(", ".join(f"{k} {v}" for k, v in b.countries.items())))
    if b.errors:
        console.print("[red]Errors:[/red] " + ", ".join(f"{k} {v}" for k, v in b.errors.items()))


def print_google(console: Console, proxy: str, g: dict) -> None:
    console.print(f"Google through {escape(proxy)}")
    console.print(f"  browser: {escape(str(g['browser']))}, country {g['country']}")
    color = "green" if g["pass_rate"] >= 50 else "yellow" if g["pass_rate"] > 0 else "red"
    console.print(
        f"  served {g['served']}/{g['samples']} = [{color}]{g['pass_rate']}%[/{color}]   {escape(str(g['verdicts']))}"
    )
    if g.get("note"):
        console.print(f"  [yellow]note:[/yellow] {g['note']}")
