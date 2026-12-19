"""Offline tests: no network, no browser."""

import json

import pytest
from click.testing import CliRunner

from proxyvet import __version__
from proxyvet.bench import percentile, rotation_rate
from proxyvet.checks import CheckResult, SiteResult, assess_anonymity, classify_exception, classify_site
from proxyvet.cli import main
from proxyvet.google import verdict
from proxyvet.intel import ip_type, parse_ipapi
from proxyvet.output import check_summary, check_table, dumps
from proxyvet.proxy import _mask, parse_proxy, read_proxy_lines

# ---- parsing -------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw,scheme,host,port,user,password",
    [
        ("http://u:p@gate.proxyhat.com:8080", "http", "gate.proxyhat.com", 8080, "u", "p"),
        ("socks5://u:p@1.2.3.4:1080", "socks5", "1.2.3.4", 1080, "u", "p"),
        ("socks://u:p@1.2.3.4", "socks5", "1.2.3.4", 1080, "u", "p"),
        ("u:p@1.2.3.4:3128", "http", "1.2.3.4", 3128, "u", "p"),
        ("1.2.3.4:3128:u:p", "http", "1.2.3.4", 3128, "u", "p"),
        ("1.2.3.4:3128", "http", "1.2.3.4", 3128, None, None),
        ("http://u:p%40ss@h.example:80", "http", "h.example", 80, "u", "p@ss"),
        ("socks5h://[2001:db8::1]:1080", "socks5h", "2001:db8::1", 1080, None, None),
        # provider format with a password or login that has : or @ in it
        ("1.2.3.4:8080:user:hunter2:pw", "http", "1.2.3.4", 8080, "user", "hunter2:pw"),
        ("1.2.3.4:8080:me@mail.com:hunter2pw", "http", "1.2.3.4", 8080, "me@mail.com", "hunter2pw"),
        ("1.2.3.4:8080:user:pa@ss", "http", "1.2.3.4", 8080, "user", "pa@ss"),
        ("gate.proxyhat.com:8080:user-country-us:p", "http", "gate.proxyhat.com", 8080, "user-country-us", "p"),
        # without a scheme the password is literal, even with ? / # in it
        ("user:1234?x@h.example:80", "http", "h.example", 80, "user", "1234?x"),
        ("user:12/ab#c@h.example:8080", "http", "h.example", 8080, "user", "12/ab#c"),
        ("http://u:p@h.example:80/", "http", "h.example", 80, "u", "p"),
        ("myproxy:8080:user:p#w", "http", "myproxy", 8080, "user", "p#w"),
        ("myproxy:8080:user:S3c@r3t", "http", "myproxy", 8080, "user", "S3c@r3t"),
        ("1.2.3.4:8080:user:S3c://r3t", "http", "1.2.3.4", 8080, "user", "S3c://r3t"),
        ("socks5://1.2.3.4:8080:user:S3c@r3t", "socks5", "1.2.3.4", 8080, "user", "S3c@r3t"),
        ("http://gate.example.com:8080:user:p%40w", "http", "gate.example.com", 8080, "user", "p%40w"),
        ("user:12345:1.2.3.4:8080", "http", "1.2.3.4", 8080, "user", "12345"),
        ("u.ser:12345:1.2.3.4:8080", "http", "1.2.3.4", 8080, "u.ser", "12345"),
        ("u.ser:12345:[2001:db8::1]:8080", "http", "2001:db8::1", 8080, "u.ser", "12345"),
        ("1.2.3.4:8080:user:12345", "http", "1.2.3.4", 8080, "user", "12345"),
        ("user:pa:ss:gate.example.com:8080", "http", "gate.example.com", 8080, "user", "pa:ss"),
        ("user:1234@myproxy:8080", "http", "myproxy", 8080, "user", "1234"),
    ],
)
def test_parse_formats(raw, scheme, host, port, user, password):
    p = parse_proxy(raw)
    assert (p.scheme, p.host, p.port, p.username, p.password) == (scheme, host, port, user, password)


def test_default_scheme_applies_to_bare_lines():
    assert parse_proxy("1.2.3.4:1080", "socks5").scheme == "socks5"
    assert parse_proxy("1.2.3.4:1080:u:p", "socks5").url == "socks5://u:p@1.2.3.4:1080"


def test_password_never_in_str_but_in_url():
    p = parse_proxy("http://user-country-us:s3cret@gate.proxyhat.com:8080")
    assert "s3cret" not in str(p)
    assert str(p) == "http://user-country-us:***@gate.proxyhat.com:8080"
    assert "s3cret" in p.url
    assert p.server == "http://gate.proxyhat.com:8080"


def test_url_quotes_credentials():
    p = parse_proxy("http://u:p%3Aq%40r@h:1")
    assert p.password == "p:q@r"
    assert p.url == "http://u:p%3Aq%40r@h:1"


@pytest.mark.parametrize(
    "raw",
    [
        "ftp://u:p@h:1",
        "http://u:secretpw@h:notaport",
        "1.2.3.4:x:u:secretpw",
        "http://",
        "u:secretpw",
        "http://u:secretpw@h:80/path",
        "http://u:secretpw@h:80?x=1",
        "1.2.3.4:99999999:u:secretpw",
        "socks9://u:secretpw@h:1",
        "ftp://1.2.3.4:8080:user:secretpw",
    ],
)
def test_errors_do_not_echo_password(raw):
    with pytest.raises(ValueError) as e:
        parse_proxy(raw)
    assert "secretpw" not in str(e.value)


@pytest.mark.parametrize(
    "raw",
    [
        "1.2.3.4:8080:user:S3c://secretpw",
        "user:S3c://secretpw@1.2.3.4:8080",
        "socks5://1.2.3.4:8080:user:se@cretpw",
        "myproxy:8080:user:se@cretpw",
        "user:secretpw:1.2.3.4:8080",
        "http://user:secretpw@[2001:db8::1]:8080",
    ],
)
def test_str_never_shows_password(raw):
    p = parse_proxy(raw)
    assert p.password in ("S3c://secretpw", "se@cretpw", "secretpw")
    assert "secretpw" not in str(p) and "cretpw" not in str(p) and "cretpw" not in _mask(raw)


def test_mask():
    assert _mask("u:secret@h:1") == "***@h:1"
    assert _mask("1.2.3.4:1:u:secret") == "1.2.3.4:1:***"
    assert _mask("1.2.3.4:8080:me@mail.com:secret") == "1.2.3.4:8080:***"
    assert _mask("u:secret") == "u:***"
    assert _mask("http://u:secret@h:1/x") == "http://***"


def test_str_hides_username_without_password():
    assert str(parse_proxy("http://APIKEY@h.example:80")) == "http://***@h.example:80"
    assert str(parse_proxy("http://APIKEY:@h.example:80")) == "http://***@h.example:80"


def test_read_lines_skips_comments():
    assert read_proxy_lines(["# x", "", "  a:1 ", "b:2"]) == ["a:1", "b:2"]


def test_proxyhat_country_and_fresh_session():
    p = parse_proxy("http://user-country-de-sid-abc:pw@gate.proxyhat.com:8080")
    assert p.is_proxyhat and p.expected_country == "DE"
    f = p.with_fresh_session()
    assert f.username.startswith("user-country-de-sid-pv") and f.username != p.username
    assert f.with_fresh_session().username != f.username
    q = parse_proxy("http://user-country-us:pw@gate.proxyhat.com:8080").with_fresh_session()
    assert "-sid-pv" in q.username
    other = parse_proxy("http://user-country-us:pw@other.example:8080")
    assert other.expected_country is None and other.with_fresh_session() is other


def test_dns_local_only_for_plain_socks():
    assert parse_proxy("socks5://h:1").resolves_dns_locally
    assert not parse_proxy("socks5h://h:1").resolves_dns_locally
    assert not parse_proxy("http://h:1").resolves_dns_locally


# ---- errors --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "msg,code",
    [
        ("Failed to perform, curl: (56) CONNECT tunnel failed, response 407", "auth_failed"),
        ("curl: (56) CONNECT tunnel failed, response 402", "no_balance"),
        ("curl: (56) CONNECT tunnel failed, response 503", "unavailable"),
        ("curl: (56) CONNECT tunnel failed, response 418", "proxy_http_418"),
        ("curl: (28) Operation timed out after 15000 milliseconds", "timeout"),
        ("curl: (97) SOCKS5 server rejected user/pass", "auth_failed"),
        ("curl: (97) User was rejected by the SOCKS5 server (1 1).", "auth_failed"),
        ("curl: (97) SOCKS5 connect failed", "socks_error"),
        ("curl: (7) Failed to connect: Connection refused", "refused"),
        ("curl: (5) Could not resolve proxy: nope", "proxy_dns"),
        ("curl: (35) TLS handshake", "tls_error"),
        ("curl: (52) Empty reply from server", "connection_dropped"),
        ("something else", "error"),
    ],
)
def test_classify_exception(msg, code):
    assert classify_exception(RuntimeError(msg))[0] == code


# ---- anonymity -----------------------------------------------------------------------------------


def test_elite():
    level, found, leaks = assess_anonymity({"Host": "httpbin.org", "User-Agent": "x"}, "9.9.9.9", {"1.1.1.1"})
    assert (level, found, leaks) == ("elite", {}, [])


def test_anonymous_via_header():
    level, found, _ = assess_anonymity({"Via": "1.1 squid"}, "9.9.9.9", {"1.1.1.1"})
    assert level == "anonymous" and found == {"via": "1.1 squid"}


def test_xff_chain_in_origin_counts():
    level, found, leaks = assess_anonymity({}, "10.0.0.5, 9.9.9.9", {"1.1.1.1"})
    assert level == "anonymous" and found["x-forwarded-for"] == "10.0.0.5" and leaks == []


def test_transparent_when_real_ip_shows():
    level, _, leaks = assess_anonymity({}, "1.1.1.1, 9.9.9.9", {"1.1.1.1"})
    assert level == "transparent" and leaks == ["real_ip"]


def test_real_ip_match_is_exact():
    # 1.1.1.10 must not count as 1.1.1.1
    level, _, leaks = assess_anonymity({"X-Forwarded-For": "1.1.1.10"}, "9.9.9.9", {"1.1.1.1"})
    assert level == "anonymous" and leaks == []


def test_proxy_credentials_leak_is_masked():
    level, found, leaks = assess_anonymity({"Proxy-Authorization": "Basic dTpw"}, "9.9.9.9", set())
    assert "proxy_credentials" in leaks and found["proxy-authorization"] == "***"


# ---- sites ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "status,headers,body,expect",
    [
        (200, {"Server": "cloudflare"}, "<html>ok</html>", ("pass", True)),
        (403, {"cf-mitigated": "challenge", "cf-ray": "x"}, "", ("challenge", True)),
        (503, {"server": "cloudflare"}, "<title>Just a moment...</title>", ("challenge", True)),
        (403, {"server": "cloudflare"}, "Sorry, you have been blocked", ("blocked", True)),
        (403, {}, "go away", ("denied", False)),
        (301, {}, "", ("pass", False)),
        (500, {}, "", ("denied", False)),
    ],
)
def test_classify_site(status, headers, body, expect):
    assert classify_site(status, headers, body) == expect


# ---- intel ---------------------------------------------------------------------------------------


def test_ip_type_order():
    assert ip_type(True, True) == "mobile"
    assert ip_type(False, True) == "datacenter"
    assert ip_type(False, False) == "residential"


def test_parse_ipapi():
    i = parse_ipapi(
        {
            "query": "9.9.9.9",
            "status": "success",
            "countryCode": "US",
            "city": "X",
            "isp": "ISP",
            "as": "AS1 Foo",
            "mobile": False,
            "hosting": True,
            "proxy": True,
        }
    )
    assert (i.country, i.asn, i.ip_type, i.flagged_proxy) == ("US", "AS1 Foo", "datacenter", True)
    assert parse_ipapi({"query": "1.2.3.4", "status": "fail"}).ip_type == "unknown"


# ---- bench / google ------------------------------------------------------------------------------


def test_rotation_rate():
    assert rotation_rate(["a"] * 6) == 0.0
    assert rotation_rate(list("abcdefghi")) == 100.0
    assert rotation_rate(["a"]) == 0.0
    assert rotation_rate(["a", "b"] * 10) == 100.0  # two IPs that alternate still rotate every time
    assert rotation_rate(list("aabbc")) == 50.0


def test_hostile_judge_answer_does_not_crash():
    level, found, _ = assess_anonymity({"X-Evil": 1, "Via": ["x"]}, 5, {"1.1.1.1"})
    assert level == "anonymous" and found["via"] == '["x"]'


def test_table_escapes_markup_from_answers():
    from rich.console import Console

    r = CheckResult(proxy="http://h:1", alive=True, exit_ip="9.9.9.9", country_name="[/x]", asn="AS2 Foo [/Bar]")
    c = Console(record=True, width=200)
    c.print(check_table([r]))
    assert "[/Bar]" in c.export_text()


def test_percentile():
    assert percentile([], 50) == 0.0
    assert percentile([10], 95) == 10
    assert percentile([1, 2, 3, 4], 50) == 2.5
    assert percentile([1, 2, 3, 4, 5], 100) == 5


@pytest.mark.parametrize(
    "url,n,consent,expect",
    [
        ("https://www.google.com/sorry/index?continue=x", 0, False, "refused"),
        ("https://consent.google.com/ml", 0, True, "consent"),
        ("https://www.google.com/search?q=x", 0, True, "consent"),
        ("https://www.google.com/search?q=x", 8, True, "served"),
        ("https://www.google.com/search?q=x", 2, False, "empty"),
    ],
)
def test_google_verdict(url, n, consent, expect):
    assert verdict(url, n, consent) == expect


# ---- output / CLI --------------------------------------------------------------------------------


def _results():
    ok = CheckResult(
        proxy="http://u:***@h:1",
        alive=True,
        latency_ms=120,
        exit_ip="9.9.9.9",
        country="US",
        expected_country="DE",
        country_match=False,
        ip_type="residential",
        asn="AS1 Foo",
        anonymity="elite",
        sites=[SiteResult(url="https://discord.com/", verdict="pass")],
    )
    dead = CheckResult(proxy="http://h:2", error="timeout")
    return [ok, dead]


def test_table_and_summary_render():
    from rich.console import Console

    c = Console(record=True, width=200)
    c.print(check_table(_results()))
    text = c.export_text()
    assert "9.9.9.9" in text and "timeout" in text and "discord.com" in text
    assert check_summary(_results()).startswith("1/2 alive")


def test_json_roundtrip():
    data = json.loads(dumps(_results()))
    assert data[0]["sites"][0]["verdict"] == "pass" and data[1]["alive"] is False


def test_cli_version_and_help():
    r = CliRunner().invoke(main, ["--version"])
    assert r.exit_code == 0 and __version__ in r.output
    for cmd in ("check", "bench", "google"):
        assert CliRunner().invoke(main, [cmd, "--help"]).exit_code == 0


def test_cli_bad_proxy_masks_password():
    r = CliRunner().invoke(main, ["check", "ftp://u:topsecret@h:1"])
    assert r.exit_code != 0 and "topsecret" not in r.output


def test_cli_check_uses_results(monkeypatch, tmp_path):
    import proxyvet.cli as cli

    async def fake_real_ips():
        return {"1.1.1.1"}

    async def fake_check(p, **kw):
        alive = p.port == 1
        return CheckResult(
            proxy=str(p), alive=alive, exit_ip="9.9.9.9" if alive else None, error=None if alive else "timeout"
        )

    async def fake_lookup(ips):
        return {}

    async def fake_echo(url):
        return True

    monkeypatch.setattr(cli, "echo_reachable", fake_echo)
    monkeypatch.setattr(cli, "detect_real_ips", fake_real_ips)
    monkeypatch.setattr(cli, "check_proxy", fake_check)
    monkeypatch.setattr(cli, "lookup", fake_lookup)
    good = tmp_path / "good.txt"
    r = CliRunner().invoke(main, ["check", "u:pw@h:1", "h:2", "--json", "--save-alive", str(good)])
    assert r.exit_code == 1, r.output
    data = json.loads(r.output)
    assert [d["alive"] for d in data] == [True, False]
    assert good.read_text() == "u:pw@h:1\n"
    r = CliRunner().invoke(main, ["check", "h:1", "--jsonl", "--no-fail"])
    assert r.exit_code == 0 and json.loads(r.output.strip())["alive"] is True

    async def crashing_check(p, **kw):
        if p.port == 2:
            raise TypeError("hostile answer")
        return await fake_check(p, **kw)

    monkeypatch.setattr(cli, "check_proxy", crashing_check)
    r = CliRunner().invoke(main, ["check", "h:1", "h:2", "--json"])
    data = json.loads(r.output)
    assert r.exit_code == 1 and [d["error"] for d in data] == [None, "internal"]


def test_cli_rejects_bad_values(tmp_path):
    run = CliRunner().invoke
    assert run(main, ["check", "-f", str(tmp_path / "missing.txt")]).exit_code == 2
    assert run(main, ["check", "h:1", "--expect-country", "Germany"]).exit_code == 2
    assert run(main, ["check", "h:1", "-c", "0"]).exit_code == 2
    assert run(main, ["bench", "h:1", "-n", "-2"]).exit_code == 2
    r = run(main, ["check", "1.2.3.4:8080:me@mail.com:hunter2pw:"])
    assert "hunter2pw" not in r.output


async def test_blacklists_count_errors_apart(monkeypatch):
    import socket

    from proxyvet import intel

    async def fake_getaddrinfo(host, *a, **kw):
        if host.endswith("zen.spamhaus.org"):
            return [(0, 0, 0, "", ("127.255.255.254", 0))]
        if host.endswith("bl.spamcop.net"):
            raise OSError("network down")
        raise socket.gaierror(socket.EAI_NONAME, "nx")

    import asyncio

    monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", fake_getaddrinfo)
    out = await intel.check_blacklists("1.2.3.4")
    assert out["listed"] == 0 and out["errors"] >= 1 and out["checked"] + out["errors"] == len(intel.BLACKLISTS)
