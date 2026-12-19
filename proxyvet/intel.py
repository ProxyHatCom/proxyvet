"""Who owns an exit IP and what kind of network it is (ip-api.com), plus DNS blacklists."""

from __future__ import annotations

import asyncio
import ipaddress
import os
import socket
from dataclasses import dataclass

from curl_cffi.requests import AsyncSession

FIELDS = "query,status,countryCode,city,isp,org,as,mobile,proxy,hosting"
FREE_BATCH = "http://ip-api.com/batch?fields=" + FIELDS
PRO_BATCH = "https://pro.ip-api.com/batch?fields=" + FIELDS + "&key={key}"
BATCH_SIZE = 100

BLACKLISTS: tuple[tuple[str, str], ...] = (
    ("Spamhaus ZEN", "zen.spamhaus.org"),
    ("Barracuda", "b.barracudacentral.org"),
    ("SpamCop", "bl.spamcop.net"),
    ("UCEProtect-1", "dnsbl-1.uceprotect.net"),
    ("DroneBL", "dnsbl.dronebl.org"),
    ("InterServer", "rbl.interserver.net"),
    ("PSBL", "psbl.surriel.com"),
    ("Mailspike", "bl.mailspike.net"),
    ("BlockList.de", "bl.blocklist.de"),
    ("S5H", "all.s5h.net"),
)


@dataclass
class IPIntel:
    ip: str
    country: str | None = None
    city: str | None = None
    asn: str | None = None
    isp: str | None = None
    ip_type: str = "unknown"
    flagged_proxy: bool | None = None


def ip_type(mobile: bool, hosting: bool) -> str:
    if mobile:
        return "mobile"
    if hosting:
        return "datacenter"
    return "residential"


def parse_ipapi(item: dict) -> IPIntel:
    ip = item.get("query", "")
    if item.get("status") != "success":
        return IPIntel(ip=ip)
    return IPIntel(
        ip=ip,
        country=item.get("countryCode") or None,
        city=item.get("city") or None,
        asn=item.get("as") or None,
        isp=item.get("isp") or item.get("org") or None,
        ip_type=ip_type(bool(item.get("mobile")), bool(item.get("hosting"))),
        flagged_proxy=bool(item.get("proxy")),
    )


async def lookup(ips: list[str], timeout: float = 15.0) -> dict[str, IPIntel]:
    """Batch-look-up exit IPs. Free tier: 15 batches of 100 a minute, non-commercial use only.

    Set ``IPAPI_KEY`` to use ip-api Pro (HTTPS, commercial use allowed).
    """
    key = os.environ.get("IPAPI_KEY")
    url = PRO_BATCH.format(key=key) if key else FREE_BATCH
    unique = list(dict.fromkeys(ip for ip in ips if ip))
    out: dict[str, IPIntel] = {}
    async with AsyncSession(timeout=timeout) as s:
        for i in range(0, len(unique), BATCH_SIZE):
            batch = unique[i : i + BATCH_SIZE]
            r = None
            try:
                r = await s.post(url, json=[{"query": ip} for ip in batch])
                if r.status_code == 429:
                    await asyncio.sleep(_ttl(r.headers) + 1)
                    r = await s.post(url, json=[{"query": ip} for ip in batch])
                data = r.json() if r.status_code == 200 else []
            except Exception:
                data = []
            for item in data if isinstance(data, list) else []:
                info = parse_ipapi(item)
                out[info.ip] = info
            if not key and r is not None and r.headers.get("X-Rl") == "0" and i + BATCH_SIZE < len(unique):
                await asyncio.sleep(_ttl(r.headers) + 1)
    return out


def _ttl(headers) -> int:
    try:
        return min(int(headers.get("X-Ttl", "60")), 60)
    except ValueError:
        return 60


# NXDOMAIN (and "no A record") is the only answer that means "not listed".
_NOT_LISTED = {socket.EAI_NONAME, getattr(socket, "EAI_NODATA", socket.EAI_NONAME)}


async def check_blacklists(ip: str, timeout: float = 5.0, slots: asyncio.Semaphore | None = None) -> dict:
    """Ask the DNSBLs about an IPv4 address. A single listing is a signal, not proof.

    ``checked`` counts the lists that answered; a list that timed out or failed goes to ``errors``.
    getaddrinfo runs in the default thread pool, so for many IPs share one ``slots`` semaphore:
    otherwise the last lookups time out while queued for a thread.
    """
    slots = slots or asyncio.Semaphore(len(BLACKLISTS))
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return {"checked": 0, "listed": 0, "errors": 0, "hits": [], "note": "not an IP"}
    if addr.version != 4:
        return {"checked": 0, "listed": 0, "errors": 0, "hits": [], "note": "IPv6 is not checked"}
    rev = ".".join(reversed(ip.split(".")))
    loop = asyncio.get_running_loop()

    async def one(name: str, zone: str) -> tuple[str, bool | None]:
        async with slots:
            try:
                infos = await asyncio.wait_for(loop.getaddrinfo(f"{rev}.{zone}", None, family=socket.AF_INET), timeout)
            except socket.gaierror as exc:
                return name, False if exc.errno in _NOT_LISTED else None
            except (OSError, asyncio.TimeoutError):
                return name, None
        # A real listing answers 127.0.0.x; 127.255.255.x is the list refusing a public resolver.
        addrs = [i[4][0] for i in infos]
        if any(a.startswith("127.0.0.") for a in addrs):
            return name, True
        return name, None if any(a.startswith("127.255.255.") for a in addrs) else False

    results = await asyncio.gather(*(one(n, z) for n, z in BLACKLISTS))
    hits = [n for n, listed in results if listed]
    errors = sum(1 for _, listed in results if listed is None)
    return {"checked": len(results) - errors, "listed": len(hits), "errors": errors, "hits": hits}
