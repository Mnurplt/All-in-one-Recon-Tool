import asyncio
from io import StringIO
from pathlib import Path
from typing import Dict, Tuple

import aiohttp
import pytest
from rich.console import Console
from rich.text import Text

import core.logger as logger_module
import modules.dir_scanner as dir_scanner
from core.config import ReconConfig
from modules.dir_scanner import (
    DirectoryResult,
    build_dir_candidates,
    fetch_soft404_baseline,
    probe_directory,
    run_dir_scan,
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


class FakeSession:
    def __init__(
        self,
        responses: Dict[str, Tuple[int, str]],
        raise_for: Dict[str, Exception] | None = None,
    ):
        self._responses = responses
        self._raise_for = raise_for or {}
        self.requested_urls: list[str] = []

    def get(self, url: str, **_kwargs):
        self.requested_urls.append(url)
        if url in self._raise_for:
            raise self._raise_for[url]
        status, body = self._responses.get(url, (404, "Not Found"))
        return FakeResponse(status, body)

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False


def test_build_dir_candidates_prevents_exponential_explosion():
    words = ["admin", "login", "api/v1"]
    extensions = ["", ".html", ".php", ".txt", ".json", ".bak"]

    candidates = build_dir_candidates(words, extensions)

    # 3 base words + 3 * 5 single-extension variants = 18 (not 3 * 2^5 = 96)
    assert len(candidates) == 18
    assert "admin.html" in candidates
    assert "api/v1.json" in candidates
    assert not any(c.endswith(".html.php") or c.endswith(".php.bak") for c in candidates)


def test_build_dir_candidates_skips_extensions_on_dotted_and_hidden_paths():
    words = [
        "robots.txt",
        "phpinfo.php",
        "sitemap.xml",
        ".env",
        ".git/HEAD",
        ".htaccess",
        "admin",
        "api/v1",
    ]
    extensions = ["", ".php", ".bak"]

    candidates = build_dir_candidates(words, extensions)

    for skipped in ("robots.txt", "phpinfo.php", "sitemap.xml", ".env", ".git/HEAD", ".htaccess"):
        assert skipped in candidates
        assert f"{skipped}.php" not in candidates
        assert f"{skipped}.bak" not in candidates

    assert "admin.php" in candidates
    assert "admin.bak" in candidates
    assert "api/v1.php" in candidates
    assert "api/v1.bak" in candidates


def test_build_dir_candidates_preserves_deduplication_and_strips_slashes():
    words = ["/admin/", "admin", "  admin  ", "admin.php", "", "///"]
    extensions = ["", ".php", ".html"]

    candidates = build_dir_candidates(words, extensions)

    assert candidates == ["admin", "admin.php", "admin.html"]


def test_probe_directory_supports_https_custom_port_and_extracts_title():
    session = FakeSession(
        {
            "https://host:8443/admin": (
                200,
                "<html><head><title>Admin &amp; Portal</title></head><body>Welcome</body></html>",
            )
        }
    )

    result = asyncio.run(
        probe_directory(
            session=session,
            base_url="https://host:8443/",
            candidate="/admin/",
            timeout=2.0,
            user_agent="TestAgent/1.0",
            extensions=[],
            status_codes={200, 403},
        )
    )

    assert session.requested_urls == ["https://host:8443/admin"]
    assert result == DirectoryResult(
        path="/admin",
        status_code=200,
        length=len("<html><head><title>Admin &amp; Portal</title></head><body>Welcome</body></html>".encode("utf-8")),
        title="Admin & Portal",
    )


def test_probe_directory_respects_status_codes():
    session = FakeSession(
        {
            "http://example.test/secret": (403, "Forbidden"),
            "http://example.test/moved": (301, "Moved Permanently"),
        }
    )

    allowed = asyncio.run(
        probe_directory(
            session=session,
            base_url="http://example.test",
            candidate="secret",
            timeout=2.0,
            user_agent="TestAgent/1.0",
            extensions=[],
            status_codes={200, 403},
        )
    )
    filtered = asyncio.run(
        probe_directory(
            session=session,
            base_url="http://example.test",
            candidate="moved",
            timeout=2.0,
            user_agent="TestAgent/1.0",
            extensions=[],
            status_codes={200, 403},
        )
    )

    assert allowed is not None
    assert allowed.status_code == 403
    assert allowed.path == "/secret"
    assert filtered is None


@pytest.mark.parametrize(
    "body",
    [
        "",
        "   ",
        "<html><title>404 Not Found</title><body>404 Not Found</body></html>",
        "<html><body>Sorry, Page Not Found</body></html>",
        "Apache/2.4 Server - File Not Found",
    ],
)
def test_probe_directory_filters_soft_404(body):
    session = FakeSession({"http://example.test/missing": (200, body)})

    result = asyncio.run(
        probe_directory(
            session=session,
            base_url="http://example.test",
            candidate="missing",
            timeout=2.0,
            user_agent="TestAgent/1.0",
            extensions=[],
        )
    )

    assert result is None


def test_probe_directory_handles_network_errors():
    session = FakeSession(
        responses={},
        raise_for={"http://example.test/timeout": asyncio.TimeoutError()},
    )

    result = asyncio.run(
        probe_directory(
            session=session,
            base_url="http://example.test",
            candidate="timeout",
            timeout=1.0,
            user_agent="TestAgent/1.0",
            extensions=[],
        )
    )

    assert result is None


def test_run_dir_scan_escapes_rich_markup_and_uses_base_url_and_status_codes(
    monkeypatch, tmp_path: Path
):
    wordlist = tmp_path / "dirs.txt"
    wordlist.write_text("[red]panel[/red]\nignored\n", encoding="utf-8")

    class CustomConfig(ReconConfig):
        def get_http_base_url(self) -> str:
            return "https://example.test:8443"

    config = CustomConfig(
        target="example.test",
        dir_wordlist=wordlist,
        extensions=[""],
        status_codes_to_show=[200],
        concurrency_limit=5,
    )

    fake_session = FakeSession(
        {
            "https://example.test:8443/[red]panel[/red]": (
                200,
                "<html><title>[bold red]Test[/bold red]</title><body>OK</body></html>",
            ),
            "https://example.test:8443/ignored": (403, "Forbidden"),
        }
    )

    output = StringIO()
    test_console = Console(file=output, force_terminal=True, color_system="truecolor", width=120)
    monkeypatch.setattr(logger_module, "console", test_console)
    monkeypatch.setattr(dir_scanner, "console", test_console)
    monkeypatch.setattr(aiohttp, "TCPConnector", lambda **kwargs: object())
    monkeypatch.setattr(aiohttp, "ClientSession", lambda **kwargs: fake_session)

    results = asyncio.run(run_dir_scan(config))

    assert len(results) == 1
    assert results[0].path == "/[red]panel[/red]"
    assert results[0].title == "[bold red]Test[/bold red]"
    baseline_urls = [
        url
        for url in fake_session.requested_urls
        if url.startswith("https://example.test:8443/wired-recon-404-")
    ]
    assert len(baseline_urls) == 1
    non_baseline_urls = set(fake_session.requested_urls) - set(baseline_urls)
    assert non_baseline_urls == {
        "https://example.test:8443/[red]panel[/red]",
        "https://example.test:8443/ignored",
    }

    plain_output = Text.from_ansi(output.getvalue()).plain
    assert "[bold red]Test[/bold red]" in plain_output
    assert "/[red]panel[/red]" in plain_output


def test_fetch_soft404_baseline_detects_soft404_and_ignores_404_or_errors():
    spa_html = "<html><head><title>SPA</title></head><body><div id='app'>Loading</div></body></html>"

    class DynamicSession(FakeSession):
        def __init__(self, default_response: Tuple[int, str], exc: Exception | None = None):
            super().__init__(responses={})
            self._default_response = default_response
            self._exc = exc

        def get(self, url: str, **_kwargs):
            self.requested_urls.append(url)
            if self._exc is not None:
                raise self._exc
            return FakeResponse(*self._default_response)

    spa_session = DynamicSession((200, f"  {spa_html}  "))
    baseline = asyncio.run(
        fetch_soft404_baseline(
            session=spa_session,
            base_url="https://spa.test/",
            timeout=2.0,
            user_agent="TestAgent/1.0",
        )
    )
    assert baseline == (200, spa_html)
    assert len(spa_session.requested_urls) == 1
    assert spa_session.requested_urls[0].startswith("https://spa.test/wired-recon-404-")

    not_found_session = DynamicSession((404, "Not Found"))
    assert (
        asyncio.run(
            fetch_soft404_baseline(
                session=not_found_session,
                base_url="https://spa.test",
                timeout=2.0,
                user_agent="TestAgent/1.0",
            )
        )
        is None
    )

    error_session = DynamicSession((200, spa_html), exc=aiohttp.ClientError("boom"))
    assert (
        asyncio.run(
            fetch_soft404_baseline(
                session=error_session,
                base_url="https://spa.test",
                timeout=2.0,
                user_agent="TestAgent/1.0",
            )
        )
        is None
    )


def test_probe_directory_filters_baseline_soft404_and_keeps_genuine_page():
    spa_shell = (
        "<html><head><title>My Single Page App</title></head>"
        "<body><div id='root'>Loading application bundle...</div>"
        "<script src='/static/app.js'></script></body></html>"
    )
    near_identical = (
        "<html><head><title>My Single Page App</title></head>"
        "<body><div id='root'>Loading application bundle...</div>"
        "<script src='/static/app.js?v=2'></script></body></html>"
    )
    genuine_admin = (
        "<html><head><title>Admin Dashboard</title></head>"
        "<body><h1>Administration</h1><form action='/admin/login'></form></body></html>"
    )

    session = FakeSession(
        {
            "https://spa.test/does-not-exist": (200, near_identical),
            "https://spa.test/admin": (200, genuine_admin),
        }
    )

    soft404_result = asyncio.run(
        probe_directory(
            session=session,
            base_url="https://spa.test",
            candidate="does-not-exist",
            timeout=2.0,
            user_agent="TestAgent/1.0",
            extensions=[],
            soft404_baseline=(200, spa_shell),
        )
    )
    genuine_result = asyncio.run(
        probe_directory(
            session=session,
            base_url="https://spa.test",
            candidate="admin",
            timeout=2.0,
            user_agent="TestAgent/1.0",
            extensions=[],
            soft404_baseline=(200, spa_shell),
        )
    )

    assert soft404_result is None
    assert genuine_result is not None
    assert genuine_result.path == "/admin"
    assert genuine_result.status_code == 200
    assert genuine_result.title == "Admin Dashboard"


def test_run_dir_scan_filters_spa_soft404_end_to_end(monkeypatch, tmp_path: Path):
    wordlist = tmp_path / "dirs.txt"
    wordlist.write_text("admin\nmissing\n", encoding="utf-8")

    spa_shell = (
        "<html><head><title>SPA Shell</title></head>"
        "<body><div id='root'>Client Router Fallback Content</div></body></html>"
    )
    genuine_admin = (
        "<html><head><title>Control Panel</title></head>"
        "<body><h1>Admin Users</h1><table><tr><td>root</td></tr></table></body></html>"
    )

    class SpaFakeSession(FakeSession):
        def get(self, url: str, **_kwargs):
            self.requested_urls.append(url)
            status, body = self._responses.get(url, (200, spa_shell))
            return FakeResponse(status, body)

    fake_session = SpaFakeSession({"http://spa.test/admin": (200, genuine_admin)})
    config = ReconConfig(
        target="spa.test",
        dir_wordlist=wordlist,
        extensions=[""],
        status_codes_to_show=[200],
        concurrency_limit=5,
    )

    test_console = Console(file=StringIO(), force_terminal=False, width=120)
    monkeypatch.setattr(logger_module, "console", test_console)
    monkeypatch.setattr(dir_scanner, "console", test_console)
    monkeypatch.setattr(aiohttp, "TCPConnector", lambda **kwargs: object())
    monkeypatch.setattr(aiohttp, "ClientSession", lambda **kwargs: fake_session)

    results = asyncio.run(run_dir_scan(config))

    assert [r.path for r in results] == ["/admin"]
    assert results[0].title == "Control Panel"


@pytest.mark.parametrize(
    ("insecure_flag", "expected_ssl", "limit"),
    [
        (True, False, 42),
        (False, None, 17),
    ],
)
def test_run_dir_scan_configures_tcp_connector_limit_and_ssl(
    monkeypatch, tmp_path: Path, insecure_flag, expected_ssl, limit
):
    wordlist = tmp_path / "dirs.txt"
    wordlist.write_text("health\n", encoding="utf-8")

    config = ReconConfig(
        target="tls.test",
        dir_wordlist=wordlist,
        extensions=[""],
        status_codes_to_show=[200],
        concurrency_limit=limit,
    )
    setattr(config, "insecure", insecure_flag)

    connector_calls = []
    session_calls = []
    fake_connector = object()
    fake_session = FakeSession({"http://tls.test/health": (200, "<html><title>OK</title><body>Healthy</body></html>")})

    def fake_tcp_connector(**kwargs):
        connector_calls.append(kwargs)
        return fake_connector

    def fake_client_session(**kwargs):
        session_calls.append(kwargs)
        return fake_session

    test_console = Console(file=StringIO(), force_terminal=False, width=120)
    monkeypatch.setattr(logger_module, "console", test_console)
    monkeypatch.setattr(dir_scanner, "console", test_console)
    monkeypatch.setattr(aiohttp, "TCPConnector", fake_tcp_connector)
    monkeypatch.setattr(aiohttp, "ClientSession", fake_client_session)

    results = asyncio.run(run_dir_scan(config))

    assert len(results) == 1
    assert connector_calls == [{"limit": limit, "ssl": expected_ssl}]
    assert session_calls == [{"connector": fake_connector}]


@pytest.mark.parametrize(
    "transient_error",
    [
        aiohttp.ClientError("temporary disconnect"),
        asyncio.TimeoutError(),
    ],
)
def test_probe_directory_retries_transient_error_and_succeeds(transient_error):
    class FlakySession:
        def __init__(self, fail_times: int):
            self._fail_times = fail_times
            self.attempts = 0

        def get(self, url: str, **_kwargs):
            self.attempts += 1
            if self.attempts <= self._fail_times:
                raise transient_error
            return FakeResponse(200, "<html><title>Recovered</title><body>OK</body></html>")

    flaky = FlakySession(fail_times=1)
    result = asyncio.run(
        probe_directory(
            session=flaky,
            base_url="http://example.test",
            candidate="admin",
            timeout=1.0,
            user_agent="TestAgent/1.0",
            extensions=[],
            max_retries=1,
        )
    )

    assert flaky.attempts == 2
    assert result is not None
    assert result.path == "/admin"
    assert result.title == "Recovered"

    no_retry = FlakySession(fail_times=1)
    no_retry_result = asyncio.run(
        probe_directory(
            session=no_retry,
            base_url="http://example.test",
            candidate="admin",
            timeout=1.0,
            user_agent="TestAgent/1.0",
            extensions=[],
            max_retries=0,
        )
    )

    assert no_retry.attempts == 1
    assert no_retry_result is None


def test_probe_directory_invokes_request_delay_sleep(monkeypatch):
    sleep_calls: list[float] = []

    async def fake_sleep(delay: float):
        sleep_calls.append(delay)

    monkeypatch.setattr(dir_scanner.asyncio, "sleep", fake_sleep)

    session = FakeSession(
        {"http://example.test/status": (200, "<html><title>Status</title><body>Up</body></html>")}
    )

    result = asyncio.run(
        probe_directory(
            session=session,
            base_url="http://example.test",
            candidate="status",
            timeout=2.0,
            user_agent="TestAgent/1.0",
            extensions=[],
            request_delay=0.25,
        )
    )
    assert result is not None
    assert sleep_calls == [0.25]

    sleep_calls.clear()
    result_no_delay = asyncio.run(
        probe_directory(
            session=session,
            base_url="http://example.test",
            candidate="status",
            timeout=2.0,
            user_agent="TestAgent/1.0",
            extensions=[],
            request_delay=0.0,
        )
    )
    assert result_no_delay is not None
    assert sleep_calls == []
