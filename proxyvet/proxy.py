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
# host:port:... where host is an IP or a dotted name: the provider "host:port:user:pass" format.
_HOST = r"(\[[0-9a-fA-F:.]+\]|\d{1,3}(?:\.\d{1,3}){3}|localhost|[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)"
_HOST_FIRST_RE = re.compile(rf"^{_HOST}:(\d{{1,5}}):(.+)$")
# single-label host (``myproxy:8080:user:pass``); with an ``@`` only if the part after it has no port
_LABEL_FIRST_RE = re.compile(r"^([A-Za-z0-9-]+):(\d{1,5}):(.+)$")
# user:pass:host:port, with an IP or dotted host at the end
_HOST_LAST_RE = re.compile(rf"^([^:@]+):(.+):{_HOST}:(\d{{1,5}})$")
# an IP:port at the end wins over a dotted "host" at the start: ``u.ser:12345:1.2.3.4:8080``
_IP_LAST_RE = re.compile(r"^([^:@\[]+):(.+):(\[[0-9a-fA-F:.]+\]|\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$")
_IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*$")
_AT_HOSTPORT_RE = re.compile(r"@(\[[0-9a-fA-F:.]+\]|[A-Za-z0-9.-]+):\d{1,5}/?$")


def _split_scheme(s: str) -> tuple[str | None, str]:
    """``(scheme, rest)`` if ``s`` starts with something that looks like a scheme, else ``(None, s)``.

    ``://`` inside a password (``host:port:user:a://b``) is not a scheme.
    """
    head, sep, rest = s.partition("://")
    if sep and _SCHEME_RE.match(head):
        return head, rest
    return None, s


def _host_first(rest: str) -> re.Match[str] | None:
    """Match ``host:port:user[:pass]`` unless the string reads as ``user:pass@host:port``."""
    m = _HOST_FIRST_RE.match(rest)
    if m:
        ip_last = "@" not in rest and _IP_LAST_RE.match(rest)
        return None if ip_last and not _IP_RE.match(m.group(1)) else m
    m = _LABEL_FIRST_RE.match(rest)
    if m and not _AT_HOSTPORT_RE.search(rest) and not ("@" not in rest and _HOST_LAST_RE.match(rest)):
        return m
    return None


_HOSTPORT_RE = re.compile(r"(\[[0-9a-fA-F:.]+\]|[A-Za-z0-9.-]+)(?::\d{1,5})?")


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
        """Safe to print: the password is masked; the username is kept (it carries targeting) unless
        there is no password, because then the username is usually an API key."""
        auth = ""
        if self.username is not None:
            auth = (self.username + ":***" if self.password else "***") + "@"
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
    Without a scheme the password is taken literally (``:``, ``@``, ``/``, ``?``, ``#`` all allowed);
    inside a ``scheme://`` URL it is percent-decoded, as in any URL.
    """
    s = raw.strip()
    if not s:
        raise ValueError("empty proxy string")
    if default_scheme not in SCHEMES:
        raise ValueError(f"unknown scheme {default_scheme!r}")

    found, rest = _split_scheme(s)
    scheme = (found or default_scheme).lower()
    if scheme == "socks":
        scheme = "socks5"
    if scheme not in SCHEMES:
        raise ValueError(f"unsupported scheme in {_mask(raw)}; use one of {', '.join(SCHEMES)}")

    user = password = None
    # provider formats are taken literally, even after a scheme; only a real URL is percent-decoded
    m = _host_first(rest)
    last = None if m or "@" in rest else _IP_LAST_RE.match(rest) or _HOST_LAST_RE.match(rest)
    decode = found is not None and not m
    if m:  # host:port:user[:pass]
        hostport = f"{m.group(1)}:{m.group(2)}"
        user, sep, pw = m.group(3).partition(":")
        password = pw if sep else None
    elif last:  # user:pass:host:port
        user, password, hostport = last.group(1), last.group(2), f"{last.group(3)}:{last.group(4)}"
    else:
        userinfo, at, hostport = rest.rpartition("@")
        if at:
            u, sep, pw = userinfo.partition(":")
            user, password = (unquote(u), unquote(pw) if sep else None) if decode else (u, pw if sep else None)
    if hostport.endswith("/"):
        hostport = hostport[:-1]

    parts = urlsplit(f"//{hostport}")
    if parts.path or parts.query or parts.fragment or "@" in hostport:
        raise ValueError(f"unexpected path or query in {_mask(raw)}")
    try:
        port = parts.port
    except ValueError:
        raise ValueError(f"bad port in {_mask(raw)}") from None
    if not parts.hostname:
        raise ValueError(f"no host in {_mask(raw)}")
    return Proxy(
        scheme=scheme, host=parts.hostname, port=port or DEFAULT_PORTS[scheme], username=user, password=password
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
    """A string we could not parse, with everything that may be a secret cut out.

    Only a leading ``scheme://``, ``host:port`` and the host part after the last ``@`` survive.
    """
    found, s = _split_scheme(raw.strip())
    prefix = f"{found}://" if found else ""
    m = _host_first(s)
    if m:
        return f"{prefix}{m.group(1)}:{m.group(2)}:***"
    last = None if "@" in s else _IP_LAST_RE.match(s) or _HOST_LAST_RE.match(s)
    if last:
        return f"{prefix}***:{last.group(3)}:{last.group(4)}"
    if "@" in s:
        tail = s.rpartition("@")[2]
        return prefix + ("***@" + tail if _HOSTPORT_RE.fullmatch(tail) else "***")
    fields = s.split(":")
    keep = fields[:1] + (fields[1:2] if len(fields) > 1 and fields[1].isdigit() else [])
    return prefix + ":".join(keep) + (":***" if len(fields) > len(keep) else "")
