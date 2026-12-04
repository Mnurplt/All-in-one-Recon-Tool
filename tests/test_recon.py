import asyncio
import subprocess
import sys
from io import StringIO
from pathlib import Path

import pytest
from rich.console import Console
from rich.text import Text

import recon
import core.logger as logger_module
from core.config import ReconConfig
from recon import _normalize_concurrency, parse_ports, parse_target


ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(
    ("specification", "expected"),
    [
        ("80,443,8080", [80, 443, 8080]),
        (" 80, 443,80 ", [80, 443]),
        ("65534-65535", [65534, 65535]),
        ("top20", [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 8080, 8443]),
    ],
)
def test_parse_ports_valid_values(specification, expected):
    assert parse_ports(specification) == expected


@pytest.mark.parametrize(
    "specification",
    [
        "",
        " ",
        ",",
        "80,,443",
        "0",
        "65536",
        "0-80",
        "80-65536",
        "443-80",
        "80-",
        "-80",
        "1-2-3",
        "https",
        "８０",
    ],
)
def test_parse_ports_rejects_invalid_values(specification):
    with pytest.raises(ValueError):
        parse_ports(specification)


@pytest.mark.parametrize(
    ("arguments", "expected_text"),
    [
        (["--help"], "usage: WIRED RECON (ワイヤード・リコン)"),
        (["--man"], "AUTHORIZED USE"),
        (["--version"], "WIRED RECON (ワイヤード・リコン) 1.0.0"),
    ],
)
def test_cli_information_options_need_no_target(arguments, expected_text):
    completed = subprocess.run(
        [sys.executable, str(ROOT / "recon.py"), *arguments],
        capture_output=True,
        encoding="utf-8",
        timeout=10,
        check=False,
    )
    assert completed.returncode == 0
    assert expected_text in completed.stdout


def test_banner_displays_original_wired_recon_layout(monkeypatch):
    output = StringIO()
    monkeypatch.setattr(logger_module, "_animate_startup_once", lambda: None)
    monkeypatch.setattr(
        logger_module,
        "console",
        Console(file=output, force_terminal=True, color_system="truecolor", width=60),
    )

    logger_module.print_banner()

    plain_lines = Text.from_ansi(output.getvalue()).plain.splitlines()
    title_line = next(i for i, line in enumerate(plain_lines) if "WIRED RECON" in line)
    katakana_line = next(
        i for i, line in enumerate(plain_lines) if "ワイヤード・リコン" in line
    )
    assert katakana_line == title_line + 1
    greeting_line = next(
        i for i, line in enumerate(plain_lines)
        if "PRESENT SCAN // PRESENT RECON" in line
    )
    assert title_line < katakana_line < greeting_line
    assert not any("o---o---o" in line for line in plain_lines)
    assert "38;2;199;228;242m" in output.getvalue()
    assert "38;2;195;202;232m" in output.getvalue()


def test_loggers_use_consistent_muted_rgb_palette(monkeypatch):
    output = StringIO()
    monkeypatch.setattr(
        logger_module,
        "console",
        Console(
            file=output,
            force_terminal=True,
            color_system="truecolor",
        ),
    )

    logger_module.log_info("info")
    logger_module.log_success("success")
    logger_module.log_warn("warning")
    logger_module.log_error("error")
    logger_module.log_status("ports")

    rendered = output.getvalue()
    for rgb in (
        "138;182;211",
        "131;189;147",
        "217;187;111",
        "217;130;139",
        "215;156;199",
    ):
        assert f"38;2;{rgb}m" in rendered


def test_startup_animation_only_runs_once_for_terminal_session(monkeypatch, tmp_path):
    marker = tmp_path / "session-marker"
    animation_calls = []
    monkeypatch.setattr(logger_module, "_startup_animation_marker", lambda: marker)
    monkeypatch.setattr(logger_module, "_animate_startup", lambda: animation_calls.append(True))
    monkeypatch.setattr(
        logger_module,
        "console",
        Console(file=StringIO(), force_terminal=True, width=60, height=12),
    )

    logger_module._animate_startup_once()
    logger_module._animate_startup_once()

    assert animation_calls == [True]
    assert marker.is_file()


def test_startup_marker_changes_between_terminal_sessions(monkeypatch, tmp_path):
    monkeypatch.setattr(logger_module.tempfile, "gettempdir", lambda: str(tmp_path))
    monkeypatch.setenv("WT_SESSION", "terminal-one")
    first_marker = logger_module._startup_animation_marker()
    monkeypatch.setenv("WT_SESSION", "terminal-two")

    assert logger_module._startup_animation_marker() != first_marker


def test_startup_animation_renders_falling_binary(monkeypatch):
    captured_frames = []

    class LiveCapture:
        def __init__(self, **kwargs):
            assert kwargs["screen"] is True

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def update(self, frame):
            captured_frames.append(frame.plain)

    monkeypatch.setattr(logger_module, "Live", LiveCapture)
    monkeypatch.setattr(logger_module.time, "sleep", lambda _: None)
    monkeypatch.setattr(
        logger_module,
        "console",
        Console(file=StringIO(), force_terminal=True, width=60, height=12),
    )

    logger_module._animate_startup()

    assert len(captured_frames) == 16
    assert all(len(frame.splitlines()) == 12 for frame in captured_frames)
    expected_width = logger_module.console.size.width
    assert all(
        len(line) == expected_width
        for frame in captured_frames
        for line in frame.splitlines()
    )
    assert all("0" in frame and "1" in frame for frame in captured_frames)
    assert captured_frames[0] != captured_frames[-1]


def test_target_is_required_when_stdin_is_non_interactive():
    completed = subprocess.run(
        [sys.executable, str(ROOT / "recon.py"), "--dirs"],
        input="",
        capture_output=True,
        encoding="utf-8",
        timeout=10,
        check=False,
    )
    assert completed.returncode == 2
    assert "Target input is unavailable" in completed.stderr


def test_cli_prompts_for_target_when_omitted(monkeypatch):
    async def offline_port_scan(config):
        assert config.target == "authorized.example"
        return []

    banner_calls = []
    monkeypatch.setattr(recon, "print_banner", lambda: banner_calls.append(True))
    monkeypatch.setattr(
        recon.console,
        "input",
        lambda _prompt: "authorized.example",
    )
    monkeypatch.setattr(recon, "run_port_scan", offline_port_scan)
    monkeypatch.setattr(sys, "argv", ["recon.py", "--ports", "1"])

    asyncio.run(recon.main_async())

    assert banner_calls == [True]


def test_concurrency_is_bounded_with_a_warning(monkeypatch):
    warnings = []
    monkeypatch.setattr("recon.log_warn", warnings.append)

    assert _normalize_concurrency(1000) == 1000
    assert _normalize_concurrency(1001) == 1000
    assert len(warnings) == 1
    assert "exceeds the limit of 1000" in warnings[0]


def test_concurrency_must_be_positive():
    with pytest.raises(ValueError, match="at least 1"):
        _normalize_concurrency(0)


@pytest.mark.parametrize(
    ("banner_arguments", "expected_banner_calls"),
    [
        ([], 1),
        (["--no-banner"], 0),
    ],
)
def test_cli_can_suppress_banner_without_scanning(
    monkeypatch, banner_arguments, expected_banner_calls
):
    async def offline_port_scan(_config):
        return []

    banner_calls = []
    monkeypatch.setattr(recon, "print_banner", lambda: banner_calls.append(True))
    monkeypatch.setattr(recon, "run_port_scan", offline_port_scan)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "recon.py",
            "-t",
            "authorized.example",
            "--ports",
            "1",
            *banner_arguments,
        ],
    )

    asyncio.run(recon.main_async())

    assert len(banner_calls) == expected_banner_calls


@pytest.mark.parametrize(
    ("output_name", "format_arguments", "expected_start"),
    [
        ("report.html", [], "<!doctype html>"),
        ("report.data", ["--format", "markdown"], "# Recon report"),
    ],
)
def test_cli_exports_collected_results_without_network(
    tmp_path, monkeypatch, output_name, format_arguments, expected_start
):
    async def offline_port_scan(config):
        return []

    output_path = tmp_path / output_name
    monkeypatch.setattr(recon, "run_port_scan", offline_port_scan)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "recon.py",
            "-t",
            "authorized.example",
            "--ports",
            "80",
            *format_arguments,
            "--output",
            str(output_path),
        ],
    )

    asyncio.run(recon.main_async())

    assert output_path.read_text(encoding="utf-8").startswith(expected_start)


@pytest.mark.parametrize(
    ("raw_target", "expected"),
    [
        ("example.com", ("example.com", "http", None)),
        ("https://example.com", ("example.com", "https", None)),
        ("http://example.com:8080/a/b", ("example.com", "http", 8080)),
        ("https://127.0.0.1:8443", ("127.0.0.1", "https", 8443)),
        ("example.com:8000", ("example.com", "http", 8000)),
        ("  HTTPS://Example.COM:8443/path?x=1  ", ("example.com", "https", 8443)),
    ],
)
def test_parse_target_valid_values(raw_target, expected):
    assert parse_target(raw_target) == expected


@pytest.mark.parametrize(
    "raw_target",
    [
        "",
        "   ",
        "http://",
        "https:///path",
        ":8080",
        "example.com:0",
        "example.com:65536",
        "example.com:abc",
        "http://example.com:-1",
        "ftp://example.com",
        "exam ple.com",
    ],
)
def test_parse_target_rejects_invalid_values(raw_target):
    with pytest.raises(ValueError):
        parse_target(raw_target)


@pytest.mark.parametrize(
    ("target", "scheme", "http_port", "expected_url"),
    [
        ("example.com", "http", None, "http://example.com"),
        ("example.com", "https", None, "https://example.com"),
        ("example.com", "http", 8080, "http://example.com:8080"),
        ("127.0.0.1", "https", 8443, "https://127.0.0.1:8443"),
    ],
)
def test_recon_config_get_http_base_url(target, scheme, http_port, expected_url):
    config = ReconConfig(target=target, scheme=scheme, http_port=http_port)
    assert config.get_http_base_url() == expected_url


def test_main_async_wires_parsed_target_into_config(monkeypatch):
    captured = {}

    async def offline_port_scan(config):
        captured["target"] = config.target
        captured["scheme"] = config.scheme
        captured["http_port"] = config.http_port
        captured["base_url"] = config.get_http_base_url()
        return []

    monkeypatch.setattr(recon, "run_port_scan", offline_port_scan)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "recon.py",
            "-t",
            "https://authorized.example:8443/app",
            "--ports",
            "80",
            "--no-banner",
        ],
    )

    asyncio.run(recon.main_async())

    assert captured == {
        "target": "authorized.example",
        "scheme": "https",
        "http_port": 8443,
        "base_url": "https://authorized.example:8443",
    }
