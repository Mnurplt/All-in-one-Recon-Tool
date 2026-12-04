import asyncio
from io import StringIO
from typing import Any, Dict, List, Optional

import aiohttp
import dns.exception
import dns.resolver
import pytest
from rich.console import Console

import core.logger as logger_module
import modules.subdomain_scanner as subdomain_scanner
from core.config import ReconConfig
from modules.subdomain_scanner import (
    detect_wildcard,
    fetch_crtsh_subdomains,
    load_subdomain_wordlist,
    resolve_single_subdomain,
    run_subdomain_scan,
)


class FakeARecord:
    def __init__(self, ip: str):
        self._ip = ip

    def to_text(self) -> str:
        return self._ip


class FakeCNAMETarget:
    def __init__(self, target: str):
        self._target = target

    def to_text(self) -> str:
        return self._target


class FakeCNAMERecord:
    def __init__(self, target: str):
        self.target = FakeCNAMETarget(target)


class FakeAsyncResolver:
    def __init__(
        self,
        records: Optional[Dict[tuple[str, str], Any]] = None,
        default_exc: Optional[Exception] = None,
    ):
        self._records = records or {}
        self._default_exc = default_exc or dns.resolver.NXDOMAIN()
        self.queries: List[tuple[str, str]] = []

    async def resolve(self, qname: str, rdtype: str):
        self.queries.append((qname, rdtype))
        if (qname, rdtype) in self._records:
            value = self._records[(qname, rdtype)]
            if isinstance(value, Exception):
                raise value
            return value
        if ("*", rdtype) in self._records:
            value = self._records[("*", rdtype)]
            if isinstance(value, Exception):
                raise value
            return value
        raise self._default_exc


class FakeJsonResponse:
    def __init__(self, status: int, payload: Any):
        self.status = status
        self._payload = payload

    async def json(self, content_type=None):
        return self._payload

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False


class FakeCrtshSession:
    def __init__(self, response: FakeJsonResponse):
        self._response = response
        self.calls: List[dict[str, Any]] = []

    def get(self, url: str, headers=None, timeout=None):
        self.calls.append({"url": url, "headers": headers, "timeout": timeout})
        return self._response

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False


def test_detect_wildcard_returns_empty_set_on_nxdomain():
    resolver = FakeAsyncResolver(default_exc=dns.resolver.NXDOMAIN())
    result = asyncio.run(detect_wildcard("example.com", resolver))
    assert result == set()
    assert len(resolver.queries) == 1
    assert resolver.queries[0][1] == "A"
    assert resolver.queries[0][0].endswith(".example.com")


def test_detect_wildcard_returns_wildcard_ips():
    resolver = FakeAsyncResolver(
        records={("*", "A"): [FakeARecord("203.0.113.10"), FakeARecord("203.0.113.11")]}
    )
    result = asyncio.run(detect_wildcard("example.com", resolver))
    assert result == {"203.0.113.10", "203.0.113.11"}


def test_detect_wildcard_logs_warning_on_dns_exception(monkeypatch):
    warnings: List[str] = []
    monkeypatch.setattr(subdomain_scanner, "log_warn", warnings.append)

    resolver = FakeAsyncResolver(default_exc=dns.exception.Timeout())
    result = asyncio.run(detect_wildcard("example.com", resolver))

    assert result == set()
    assert len(warnings) == 1
    assert "Wildcard DNS test inconclusive" in warnings[0]
    assert "Timeout" in warnings[0]


def test_resolve_single_subdomain_returns_a_and_cname():
    resolver = FakeAsyncResolver(
        records={
            ("api.example.com", "CNAME"): [FakeCNAMERecord("edge.cdn.example.net.")],
            ("api.example.com", "A"): [FakeARecord("198.51.100.20"), FakeARecord("198.51.100.10")],
        }
    )

    result = asyncio.run(
        resolve_single_subdomain(
            subdomain="api.example.com",
            resolver=resolver,
            semaphore=asyncio.Semaphore(5),
            wildcard_ips=set(),
            source="DNS Brute-force",
        )
    )

    assert result is not None
    assert result.subdomain == "api.example.com"
    assert result.ips == ["198.51.100.10", "198.51.100.20"]
    assert result.cnames == ["edge.cdn.example.net"]
    assert result.source == "DNS Brute-force"


def test_resolve_single_subdomain_wildcard_filtering():
    wildcard_ips = {"203.0.113.55"}
    resolver = FakeAsyncResolver(
        records={
            ("guess.example.com", "A"): [FakeARecord("203.0.113.55")],
            ("cert.example.com", "A"): [FakeARecord("203.0.113.55")],
        }
    )

    # Brute-force candidate resolving exclusively to wildcard IP must be dropped
    brute_result = asyncio.run(
        resolve_single_subdomain(
            subdomain="guess.example.com",
            resolver=resolver,
            semaphore=asyncio.Semaphore(5),
            wildcard_ips=wildcard_ips,
            source="DNS Brute-force",
        )
    )
    assert brute_result is None

    # crt.sh candidate resolving to wildcard IP must be kept with annotation
    osint_result = asyncio.run(
        resolve_single_subdomain(
            subdomain="cert.example.com",
            resolver=resolver,
            semaphore=asyncio.Semaphore(5),
            wildcard_ips=wildcard_ips,
            source="crt.sh (OSINT)",
        )
    )
    assert osint_result is not None
    assert osint_result.subdomain == "cert.example.com"
    assert osint_result.ips == ["203.0.113.55"]
    assert osint_result.source == "crt.sh (OSINT) (Shares Wildcard IP)"


def test_load_subdomain_wordlist_strips_comments_blanks_and_falls_back(tmp_path, monkeypatch):
    wordlist = tmp_path / "subs.txt"
    wordlist.write_text("# comment line\n\n  API  \nwww\n   # indented comment\nDev\n", encoding="utf-8")

    loaded = load_subdomain_wordlist(wordlist)
    assert loaded == ["api", "www", "dev"]

    warnings: List[str] = []
    monkeypatch.setattr(subdomain_scanner, "log_warn", warnings.append)
    missing = tmp_path / "does_not_exist.txt"
    fallback = load_subdomain_wordlist(missing)

    assert "www" in fallback
    assert "api" in fallback
    assert len(warnings) == 1
    assert "Wordlist not found" in warnings[0]


@pytest.mark.parametrize(
    ("insecure", "expected_ssl"),
    [
        (True, False),
        (False, None),
    ],
)
def test_fetch_crtsh_subdomains_configures_connector_ssl_and_parses_entries(
    monkeypatch, insecure, expected_ssl
):
    captured_connector: List[dict[str, Any]] = []
    captured_session: List[dict[str, Any]] = []
    sentinel_connector = object()

    def fake_connector(**kwargs):
        captured_connector.append(kwargs)
        return sentinel_connector

    payload = [
        {"name_value": "*.api.example.com\nadmin.example.com"},
        {"name_value": "unrelated.other.org\nEXAMPLE.COM"},
    ]
    fake_session = FakeCrtshSession(FakeJsonResponse(200, payload))

    def fake_client_session(**kwargs):
        captured_session.append(kwargs)
        return fake_session

    monkeypatch.setattr(aiohttp, "TCPConnector", fake_connector)
    monkeypatch.setattr(aiohttp, "ClientSession", fake_client_session)

    discovered = asyncio.run(fetch_crtsh_subdomains("example.com", timeout=5.0, insecure=insecure))

    assert discovered == {"api.example.com", "admin.example.com", "example.com"}
    assert captured_connector == [{"ssl": expected_ssl}]
    assert captured_session == [{"connector": sentinel_connector}]


def test_run_subdomain_scan_end_to_end_with_mocked_resolver_and_crtsh(monkeypatch, tmp_path):
    wordlist = tmp_path / "subs.txt"
    wordlist.write_text("www\napi\nghost\n", encoding="utf-8")

    fake_resolver = FakeAsyncResolver(
        records={
            ("www.example.com", "A"): [FakeARecord("93.184.216.34")],
            ("api.example.com", "CNAME"): [FakeCNAMERecord("api-lb.example.net.")],
            ("api.example.com", "A"): [FakeARecord("198.51.100.5")],
            ("portal.example.com", "A"): [FakeARecord("198.51.100.9")],
        }
    )

    crtsh_calls: List[tuple[str, bool]] = []

    async def fake_fetch_crtsh(target: str, timeout: float = 8.0, insecure: bool = False):
        crtsh_calls.append((target, insecure))
        return {"api.example.com", "portal.example.com"}

    monkeypatch.setattr(
        subdomain_scanner,
        "create_async_resolver",
        lambda nameservers, timeout=2.0: fake_resolver,
    )
    monkeypatch.setattr(subdomain_scanner, "fetch_crtsh_subdomains", fake_fetch_crtsh)
    monkeypatch.setattr(subdomain_scanner, "console", Console(file=StringIO()))
    monkeypatch.setattr(logger_module, "console", Console(file=StringIO()))

    config = ReconConfig(
        target="example.com",
        subdomain_wordlist=wordlist,
        enable_crtsh=True,
        concurrency_limit=10,
    )
    config.insecure = True

    results = asyncio.run(run_subdomain_scan(config))

    assert crtsh_calls == [("example.com", True)]
    by_name = {item.subdomain: item for item in results}
    assert set(by_name.keys()) == {"api.example.com", "portal.example.com", "www.example.com"}
    assert by_name["api.example.com"].source == "Both (Passive + Brute)"
    assert by_name["api.example.com"].cnames == ["api-lb.example.net"]
    assert by_name["api.example.com"].ips == ["198.51.100.5"]
    assert by_name["portal.example.com"].source == "crt.sh (OSINT)"
    assert by_name["www.example.com"].source == "DNS Brute-force"
