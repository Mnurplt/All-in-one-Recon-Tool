import asyncio
from io import StringIO
from typing import Any, Callable, Optional

import aiohttp
import pytest
from rich.console import Console
from rich.text import Text

import core.logger as logger_module
import modules.vhost_scanner as vhost_scanner
from core.config import ReconConfig
from modules.vhost_scanner import (
    _format_host_header,
    fetch_baseline,
    probe_vhost,
    run_vhost_scan,
)


class FakeResponse:
    def __init__(self, status: int, body: str):
        self.status = status
        self._body = body

    async def text(self, errors: str = "ignore") -> str:
        return self._body

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False


class FakeErrorContext:
    def __init__(self, exc: Exception):
        self._exc = exc

    async def __aenter__(self):
        raise self._exc

    async def __aexit__(self, exc_type, exc, tb):
        return False


class FakeSession:
    def __init__(self, responder: Callable[[str, dict[str, str], aiohttp.ClientTimeout], Any]):
        self._responder = responder
        self.calls: list[dict[str, Any]] = []

    def get(
        self,
        url: str,
        headers: Optional[dict[str, str]] = None,
        timeout: Optional[aiohttp.ClientTimeout] = None,
        allow_redirects: bool = True,
    ):
        headers = headers or {}
        self.calls.append(
            {
                "url": url,
                "headers": dict(headers),
                "timeout": timeout,
                "allow_redirects": allow_redirects,
            }
        )
        result = self._responder(url, headers, timeout)
        if isinstance(result, Exception):
            return FakeErrorContext(result)
        return result

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False


@pytest.mark.parametrize(
    "exc",
    [
        aiohttp.ClientConnectionError("connection refused"),
        asyncio.TimeoutError(),
        ValueError("invalid url"),
    ],
)
def test_fetch_baseline_returns_none_on_errors(exc):
    session = FakeSession(lambda _url, _headers, _timeout: exc)

    result = asyncio.run(
        fetch_baseline(
            session=session,
            target="example.com",
            user_agent="TestAgent/1.0",
            timeout=7.5,
            base_url="http://example.com",
        )
    )

    assert result is None
    assert len(session.calls) == 1
    assert session.calls[0]["timeout"].total == 7.5


def test_run_vhost_scan_returns_empty_list_gracefully_on_baseline_error(
    monkeypatch, tmp_path
):
    wordlist = tmp_path / "vhosts.txt"
    wordlist.write_text("admin\ndev\n", encoding="utf-8")

    fake_session = FakeSession(
        lambda _url, _headers, _timeout: asyncio.TimeoutError()
    )
    errors: list[str] = []

    monkeypatch.setattr(aiohttp, "TCPConnector", lambda **kwargs: object())
    monkeypatch.setattr(aiohttp, "ClientSession", lambda **kwargs: fake_session)
    monkeypatch.setattr(vhost_scanner, "log_error", errors.append)
    monkeypatch.setattr(vhost_scanner, "log_status", lambda _msg: None)
    monkeypatch.setattr(vhost_scanner, "log_info", lambda _msg: None)

    config = ReconConfig(
        target="unreachable.example",
        timeout=9.25,
        vhost_wordlist=wordlist,
    )

    results = asyncio.run(run_vhost_scan(config))

    assert results == []
    assert len(errors) == 1
    assert "Failed to fetch baseline" in errors[0]
    assert len(fake_session.calls) == 1
    assert fake_session.calls[0]["timeout"].total == 9.25


def test_config_timeout_is_passed_to_fetch_baseline_and_probe(
    monkeypatch, tmp_path
):
    wordlist = tmp_path / "vhosts.txt"
    wordlist.write_text("admin\n", encoding="utf-8")

    def responder(_url: str, headers: dict[str, str], _timeout):
        if headers.get("Host") == "example.com":
            return FakeResponse(200, "Default landing page content")
        return FakeResponse(200, "Default landing page content")

    fake_session = FakeSession(responder)
    monkeypatch.setattr(aiohttp, "TCPConnector", lambda **kwargs: object())
    monkeypatch.setattr(aiohttp, "ClientSession", lambda **kwargs: fake_session)
    monkeypatch.setattr(vhost_scanner, "console", Console(file=StringIO()))
    monkeypatch.setattr(logger_module, "console", Console(file=StringIO()))

    config = ReconConfig(
        target="example.com",
        timeout=12.5,
        vhost_wordlist=wordlist,
    )

    results = asyncio.run(run_vhost_scan(config))

    assert results == []
    assert len(fake_session.calls) == 2
    assert all(call["timeout"].total == 12.5 for call in fake_session.calls)


def test_probe_vhost_similarity_threshold_filters_dynamic_bodies_and_flags_real_changes():
    baseline_body = (
        "<html><body><h1>Welcome to Example Corp</h1>"
        "<p>Main portal landing page for all visitors and customers.</p>"
        "<footer>Generated at 2026-01-01T10:00:00Z | req=aaaa1111</footer></body></html>"
    )
    dynamic_similar_body = (
        "<html><body><h1>Welcome to Example Corp</h1>"
        "<p>Main portal landing page for all visitors and customers.</p>"
        "<footer>Generated at 2026-01-01T10:00:05Z | req=bbbb2222</footer></body></html>"
    )
    distinct_body = (
        "<html><body><h1>Internal Admin Dashboard</h1>"
        "<form action='/login'><input name='user'/><input name='pass'/></form></body></html>"
    )

    responses = {
        "dynamic.example.com": FakeResponse(200, dynamic_similar_body),
        "admin.example.com": FakeResponse(200, distinct_body),
        "secret.example.com": FakeResponse(403, baseline_body),
        "missing.example.com": FakeResponse(404, "Not found"),
    }
    session = FakeSession(lambda _url, headers, _timeout: responses[headers["Host"]])
    baseline_len = len(baseline_body.encode("utf-8"))

    # Near-identical body (only timestamp/request ID changed) should be filtered out
    dynamic_result = asyncio.run(
        probe_vhost(
            session=session,
            target="example.com",
            candidate="dynamic",
            baseline_status=200,
            baseline_length=baseline_len,
            baseline_body=baseline_body,
            timeout=3.0,
            user_agent="TestAgent/1.0",
            similarity_threshold=0.95,
        )
    )
    assert dynamic_result is None

    # Genuinely different body with same status should be reported
    admin_result = asyncio.run(
        probe_vhost(
            session=session,
            target="example.com",
            candidate="admin",
            baseline_status=200,
            baseline_length=baseline_len,
            baseline_body=baseline_body,
            timeout=3.0,
            user_agent="TestAgent/1.0",
            similarity_threshold=0.95,
        )
    )
    assert admin_result is not None
    assert admin_result.host == "admin.example.com"
    assert admin_result.status_code == 200
    assert "similarity" in admin_result.note

    # Status change to a valid status code is always flagged even if body is identical
    secret_result = asyncio.run(
        probe_vhost(
            session=session,
            target="example.com",
            candidate="secret",
            baseline_status=200,
            baseline_length=baseline_len,
            baseline_body=baseline_body,
            timeout=3.0,
            user_agent="TestAgent/1.0",
            similarity_threshold=0.95,
        )
    )
    assert secret_result is not None
    assert secret_result.host == "secret.example.com"
    assert secret_result.status_code == 403
    assert secret_result.note == "status changed (200 -> 403)"

    # Status 404 is outside the valid status set and must be ignored
    missing_result = asyncio.run(
        probe_vhost(
            session=session,
            target="example.com",
            candidate="missing",
            baseline_status=200,
            baseline_length=baseline_len,
            baseline_body=baseline_body,
            timeout=3.0,
            user_agent="TestAgent/1.0",
            similarity_threshold=0.95,
        )
    )
    assert missing_result is None


@pytest.mark.parametrize(
    ("host", "base_url", "http_port", "expected"),
    [
        ("example.com", "http://example.com", None, "example.com"),
        ("example.com", "http://example.com:80", 80, "example.com"),
        ("example.com", "https://example.com:443", 443, "example.com"),
        ("example.com", "https://example.com:8443", 8443, "example.com:8443"),
        ("admin.example.com", "http://example.com:8080", 8080, "admin.example.com:8080"),
        ("admin.example.com", "https://example.com:80", 80, "admin.example.com:80"),
        ("admin.example.com", "http://example.com:443", 443, "admin.example.com:443"),
    ],
)
def test_format_host_header(host, base_url, http_port, expected):
    assert _format_host_header(host, base_url, http_port=http_port) == expected


def test_run_vhost_scan_supports_https_and_custom_port(monkeypatch, tmp_path):
    wordlist = tmp_path / "vhosts.txt"
    wordlist.write_text("admin\n", encoding="utf-8")

    def responder(url: str, headers: dict[str, str], _timeout):
        assert url == "https://secure.example:8443/"
        if headers["Host"] == "secure.example:8443":
            return FakeResponse(200, "Baseline HTTPS page")
        if headers["Host"] == "admin.secure.example:8443":
            return FakeResponse(401, "Unauthorized admin panel")
        raise AssertionError(f"Unexpected Host header: {headers['Host']}")

    fake_session = FakeSession(responder)
    monkeypatch.setattr(aiohttp, "TCPConnector", lambda **kwargs: object())
    monkeypatch.setattr(aiohttp, "ClientSession", lambda **kwargs: fake_session)
    monkeypatch.setattr(vhost_scanner, "console", Console(file=StringIO()))
    monkeypatch.setattr(logger_module, "console", Console(file=StringIO()))

    config = ReconConfig(
        target="secure.example",
        timeout=5.0,
        vhost_wordlist=wordlist,
    )
    # Simulate ReconConfig contract added by core-cli
    config.scheme = "https"
    config.http_port = 8443
    config.get_http_base_url = lambda: "https://secure.example:8443"

    results = asyncio.run(run_vhost_scan(config))

    assert len(results) == 1
    assert results[0].host == "admin.secure.example"
    assert results[0].status_code == 401
    assert results[0].note == "status changed (200 -> 401)"
    assert fake_session.calls[0]["url"] == "https://secure.example:8443/"
    assert fake_session.calls[0]["headers"]["Host"] == "secure.example:8443"
    assert fake_session.calls[1]["url"] == "https://secure.example:8443/"
    assert fake_session.calls[1]["headers"]["Host"] == "admin.secure.example:8443"


def test_run_vhost_scan_escapes_rich_markup_in_output(monkeypatch, tmp_path):
    wordlist = tmp_path / "vhosts.txt"
    wordlist.write_text("[bold red]evil[/bold red]\n", encoding="utf-8")

    def responder(_url: str, headers: dict[str, str], _timeout):
        if headers["Host"] == "example.com":
            return FakeResponse(200, "Default page")
        return FakeResponse(403, "Forbidden")

    output = StringIO()
    test_console = Console(file=output, force_terminal=True, color_system="truecolor", width=120)

    fake_session = FakeSession(responder)
    monkeypatch.setattr(aiohttp, "TCPConnector", lambda **kwargs: object())
    monkeypatch.setattr(aiohttp, "ClientSession", lambda **kwargs: fake_session)
    monkeypatch.setattr(vhost_scanner, "console", test_console)
    monkeypatch.setattr(logger_module, "console", test_console)

    config = ReconConfig(
        target="example.com",
        vhost_wordlist=wordlist,
    )

    results = asyncio.run(run_vhost_scan(config))

    assert len(results) == 1
    plain_output = Text.from_ansi(output.getvalue()).plain
    assert "[bold red]evil[/bold red].example.com" in plain_output


@pytest.mark.parametrize(
    ("insecure", "expected_ssl"),
    [
        (True, False),
        (False, None),
    ],
)
def test_run_vhost_scan_configures_connector_limit_and_ssl(
    monkeypatch, tmp_path, insecure, expected_ssl
):
    wordlist = tmp_path / "vhosts.txt"
    wordlist.write_text("admin\n", encoding="utf-8")

    captured_connector_kwargs: list[dict[str, Any]] = []
    captured_session_kwargs: list[dict[str, Any]] = []
    sentinel_connector = object()

    def fake_connector(**kwargs):
        captured_connector_kwargs.append(kwargs)
        return sentinel_connector

    def responder(_url: str, headers: dict[str, str], _timeout):
        if headers.get("Host") == "example.com":
            return FakeResponse(200, "Baseline page")
        return FakeResponse(200, "Baseline page")

    fake_session = FakeSession(responder)

    def fake_client_session(**kwargs):
        captured_session_kwargs.append(kwargs)
        return fake_session

    monkeypatch.setattr(aiohttp, "TCPConnector", fake_connector)
    monkeypatch.setattr(aiohttp, "ClientSession", fake_client_session)
    monkeypatch.setattr(vhost_scanner, "console", Console(file=StringIO()))
    monkeypatch.setattr(logger_module, "console", Console(file=StringIO()))

    config = ReconConfig(
        target="example.com",
        concurrency_limit=42,
        vhost_wordlist=wordlist,
    )
    config.insecure = insecure

    results = asyncio.run(run_vhost_scan(config))

    assert results == []
    assert captured_connector_kwargs == [{"limit": 42, "ssl": expected_ssl}]
    assert captured_session_kwargs == [{"connector": sentinel_connector}]


@pytest.mark.parametrize(
    "transient_exc",
    [
        aiohttp.ClientConnectionError("temporary reset"),
        asyncio.TimeoutError(),
    ],
)
def test_probe_vhost_retries_transient_error_and_succeeds(transient_exc):
    attempts = {"count": 0}

    def responder(_url: str, _headers: dict[str, str], _timeout):
        attempts["count"] += 1
        if attempts["count"] == 1:
            return transient_exc
        return FakeResponse(403, "Admin forbidden")

    session = FakeSession(responder)

    result = asyncio.run(
        probe_vhost(
            session=session,
            target="example.com",
            candidate="admin",
            baseline_status=200,
            baseline_length=10,
            baseline_body="Default ok",
            timeout=3.0,
            user_agent="TestAgent/1.0",
            max_retries=1,
        )
    )

    assert result is not None
    assert result.host == "admin.example.com"
    assert result.status_code == 403
    assert attempts["count"] == 2


def test_probe_vhost_does_not_retry_value_error_and_returns_none_when_retries_exhausted():
    value_error_calls = {"count": 0}

    def value_error_responder(_url, _headers, _timeout):
        value_error_calls["count"] += 1
        return ValueError("bad url")

    session = FakeSession(value_error_responder)
    result = asyncio.run(
        probe_vhost(
            session=session,
            target="example.com",
            candidate="admin",
            baseline_status=200,
            baseline_length=10,
            baseline_body="Default ok",
            timeout=3.0,
            user_agent="TestAgent/1.0",
            max_retries=2,
        )
    )
    assert result is None
    assert value_error_calls["count"] == 1

    timeout_calls = {"count": 0}

    def timeout_responder(_url, _headers, _timeout):
        timeout_calls["count"] += 1
        return asyncio.TimeoutError()

    timeout_session = FakeSession(timeout_responder)
    timeout_result = asyncio.run(
        probe_vhost(
            session=timeout_session,
            target="example.com",
            candidate="admin",
            baseline_status=200,
            baseline_length=10,
            baseline_body="Default ok",
            timeout=3.0,
            user_agent="TestAgent/1.0",
            max_retries=2,
        )
    )
    assert timeout_result is None
    assert timeout_calls["count"] == 3


def test_probe_vhost_request_delay_invokes_asyncio_sleep(monkeypatch):
    sleeps: list[float] = []

    async def fake_sleep(delay: float):
        sleeps.append(delay)

    monkeypatch.setattr(vhost_scanner.asyncio, "sleep", fake_sleep)

    session = FakeSession(lambda _url, _headers, _timeout: FakeResponse(403, "Forbidden"))

    result_delayed = asyncio.run(
        probe_vhost(
            session=session,
            target="example.com",
            candidate="admin",
            baseline_status=200,
            baseline_length=10,
            baseline_body="Default ok",
            timeout=3.0,
            user_agent="TestAgent/1.0",
            request_delay=0.25,
            max_retries=0,
        )
    )
    assert result_delayed is not None
    assert sleeps == [0.25]

    sleeps.clear()
    result_immediate = asyncio.run(
        probe_vhost(
            session=session,
            target="example.com",
            candidate="admin",
            baseline_status=200,
            baseline_length=10,
            baseline_body="Default ok",
            timeout=3.0,
            user_agent="TestAgent/1.0",
            request_delay=0.0,
            max_retries=0,
        )
    )
    assert result_immediate is not None
    assert sleeps == []


def test_run_vhost_scan_wires_request_delay_and_max_retries(monkeypatch, tmp_path):
    wordlist = tmp_path / "vhosts.txt"
    wordlist.write_text("admin\n", encoding="utf-8")

    sleeps: list[float] = []

    async def fake_sleep(delay: float):
        sleeps.append(delay)

    admin_attempts = {"count": 0}

    def responder(_url: str, headers: dict[str, str], _timeout):
        if headers.get("Host") == "example.com":
            return FakeResponse(200, "Default page")
        admin_attempts["count"] += 1
        if admin_attempts["count"] == 1:
            return aiohttp.ClientConnectionError("transient drop")
        return FakeResponse(401, "Unauthorized")

    fake_session = FakeSession(responder)
    monkeypatch.setattr(vhost_scanner.asyncio, "sleep", fake_sleep)
    monkeypatch.setattr(aiohttp, "TCPConnector", lambda **kwargs: object())
    monkeypatch.setattr(aiohttp, "ClientSession", lambda **kwargs: fake_session)
    monkeypatch.setattr(vhost_scanner, "console", Console(file=StringIO()))
    monkeypatch.setattr(logger_module, "console", Console(file=StringIO()))

    config = ReconConfig(
        target="example.com",
        vhost_wordlist=wordlist,
    )
    config.request_delay = 0.1
    config.max_retries = 1

    results = asyncio.run(run_vhost_scan(config))

    assert len(results) == 1
    assert results[0].host == "admin.example.com"
    assert results[0].status_code == 401
    assert admin_attempts["count"] == 2
    assert sleeps == [0.1, 0.1]
