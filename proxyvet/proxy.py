"""Parse proxy strings into one shape, and keep passwords out of everything we print."""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass, replace
from urllib.parse import quote, unquote, urlsplit

SCHEMES = ("http", "https", "socks4", "socks4a", "socks5", "socks5h")
DEFAULT_PORTS = {"http": 8080, "https": 443, "socks4": 1080, "socks4a": 1080, "socks5": 1080, "socks5h": 1080}

_COUNTRY_RE = re.compile(r"-country-([a-z]{2})(?:-|$)", re.I)
_SID_RE = re.compile(r"-sid-[^-]+")


@dataclass(frozen=True)
class Proxy:
    scheme: str
    host: str
    port: int
    username: str | None = None
    password: str | None = None

    @property
    def url(self) -> str:
        """Full URL with credentials, for the HTTP client only. Never print it."""
        auth = ""
        if self.username is not None:
            auth = quote(self.username, safe="")
            if self.password is not None:
                auth += ":" + quote(self.password, safe="")
            auth += "@"
        return f"{self.scheme}://{auth}{self._hostport}"

    @property
    def server(self) -> str:
        return f"{self.scheme}://{self._hostport}"

    @property
    def _hostport(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{host}:{self.port}"

    def __str__(self) -> str:
        """Safe to print: the password is masked, the username is kept (it carries targeting)."""
        auth = ""
        if self.username is not None:
            auth = self.username + (":***" if self.password is not None else "") + "@"
        return f"{self.scheme}://{auth}{self._hostport}"

    @property
    def resolves_dns_locally(self) -> bool:
        """socks5:// and socks4:// make the client resolve hostnames itself: the lookup skips the proxy."""
        return self.scheme in ("socks5", "socks4")

    @property
    def is_proxyhat(self) -> bool:
        return self.host.lower().endswith("proxyhat.com")

    @property
    def expected_country(self) -> str | None:
        """Country a ProxyHat gateway username asks for (``user-country-us``), else None."""
        if not self.is_proxyhat or not self.username:
            return None
        m = _COUNTRY_RE.search(self.username)
        return m.group(1).upper() if m else None

    def with_fresh_session(self) -> Proxy:
        """A new exit IP from a ProxyHat gateway: replace or add ``-sid-<random>``.

        Other providers get the same proxy back; rotating ones change the IP per connection anyway.
        """
        if not self.is_proxyhat or not self.username:
            return self
        sid = "pv" + secrets.token_hex(5)
        if _SID_RE.search(self.username):
            user = _SID_RE.sub(f"-sid-{sid}", self.username, count=1)
        else:
            user = f"{self.username}-sid-{sid}"
        return replace(self, username=user)


def parse_proxy(raw: str, default_scheme: str = "http") -> Proxy:
    """Accept the formats people paste.

    ``scheme://user:pass@host:port``, ``user:pass@host:port``, ``host:port:user:pass``, ``host:port``.
    """
    s = raw.strip()
    if not s:
        raise ValueError("empty proxy string")
    if default_scheme not in SCHEMES:
        raise ValueError(f"unknown scheme {default_scheme!r}")

    if "://" not in s:
        if "@" not in s and s.count(":") == 3:  # host:port:user:pass
            host, port, user, password = s.split(":")
            s = f"{default_scheme}://{quote(user, safe='')}:{quote(password, safe='')}@{host}:{port}"
        else:
            s = f"{default_scheme}://{s}"

    parts = urlsplit(s)
    scheme = parts.scheme.lower()
    if scheme == "socks":
        scheme = "socks5"
    if scheme not in SCHEMES:
        raise ValueError(f"unsupported scheme {parts.scheme!r} in {_mask(raw)}; use one of {', '.join(SCHEMES)}")
    try:
        port = parts.port
    except ValueError:
        raise ValueError(f"bad port in {_mask(raw)}") from None
    if not parts.hostname:
        raise ValueError(f"no host in {_mask(raw)}")
    return Proxy(
        scheme=scheme,
        host=parts.hostname,
        port=port or DEFAULT_PORTS[scheme],
        username=unquote(parts.username) if parts.username is not None else None,
        password=unquote(parts.password) if parts.password is not None else None,
    )


def read_proxy_lines(lines: list[str]) -> list[str]:
    """Drop blanks and ``#`` comments from a proxy list."""
    out = []
    for line in lines:
        line = line.strip()
        if line and not line.startswith("#"):
            out.append(line)
    return out


def _mask(raw: str) -> str:
    """Hide anything that may be a password inside a string we could not parse."""
    s = raw.strip()
    if "@" in s:
        head, _, tail = s.rpartition("@")
        if ":" in head:
            head = head.rsplit(":", 1)[0] + ":***"
        return f"{head}@{tail}"
    if "://" not in s and s.count(":") == 3:
        return ":".join(s.split(":")[:3]) + ":***"
    return s
