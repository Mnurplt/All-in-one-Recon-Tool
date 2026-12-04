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
    monkeypatch.setattr(aiohttp, "ClientSession", lambda: fake_session)

    results = asyncio.run(run_dir_scan(config))

    assert len(results) == 1
    assert results[0].path == "/[red]panel[/red]"
    assert results[0].title == "[bold red]Test[/bold red]"
    assert set(fake_session.requested_urls) == {
        "https://example.test:8443/[red]panel[/red]",
        "https://example.test:8443/ignored",
    }

    plain_output = Text.from_ansi(output.getvalue()).plain
    assert "[bold red]Test[/bold red]" in plain_output
    assert "/[red]panel[/red]" in plain_output
