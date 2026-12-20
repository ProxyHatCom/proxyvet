"""The names README "Use as a library" promises. Renaming or reshaping one of them is a minor bump
with a deprecated alias, never a silent change: if this test fails, read that section first."""

import inspect

from proxyvet import checks, proxy


def test_public_names_exist():
    assert callable(checks.assess_anonymity)
    assert callable(checks.classify_exception)
    assert isinstance(checks.PROXY_STATUS_ERRORS, dict)
    assert callable(proxy.parse_proxy)
    assert isinstance(proxy.Proxy, type)


def test_public_signatures():
    assert list(inspect.signature(checks.assess_anonymity).parameters) == ["headers", "origin", "real_ips"]
    assert list(inspect.signature(checks.classify_exception).parameters) == ["exc"]
    params = inspect.signature(proxy.parse_proxy).parameters
    assert list(params) == ["raw", "default_scheme"]
    assert params["default_scheme"].default == "http"


def test_public_return_shapes():
    level, found, leaks = checks.assess_anonymity({"Host": "httpbin.org"}, "203.0.113.7", {"198.51.100.1"})
    assert (level, found, leaks) == ("elite", {}, [])
    code, message = checks.classify_exception(TimeoutError("timed out"))
    assert isinstance(code, str) and isinstance(message, str)
    p = proxy.parse_proxy("user:secret@example.com:8080")
    assert "secret" not in str(p) and "secret" in p.url
