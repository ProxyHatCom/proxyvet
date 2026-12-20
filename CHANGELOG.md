# Changelog

## Unreleased

- README: "Use as a library" lists the stable Python API and its compatibility promise.

## 0.1.0 — 2026-12-19

First release. Merges ipvet (IP reputation) and socks5-bench (proxy benchmark) into one checker.

- `proxyvet check`: alive, latency and a readable error per proxy; exit IP, country, city, ASN, ISP and IP type;
  anonymity level with the headers that gave it away; leaks (`real_ip`, `no_ip_change`, `proxy_credentials`,
  `dns_local`); optional DNS blacklists (`--blacklists`), bot-protection site checks (`--cf`, `--site`) and a
  Google search in a real browser (`--google`); table, `--json`, `--jsonl`, `-o`, `--save-alive`; exit code 1
  when a proxy failed.
- `proxyvet bench`: success rate, latency min/avg/p50/p95/max, unique IPs and how often the exit IP changes.
- `proxyvet google`: Google pass rate over N fresh exits in a headed or headless browser (`proxyvet[browser]`).
