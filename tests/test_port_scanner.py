import asyncio
import socket
import ssl
from typing import List, Optional, Tuple
from unittest.mock import AsyncMock

import pytest

import modules.port_scanner as port_scanner
from core.config import DEFAULT_USER_AGENT
from modules.port_scanner import (
    PortScanResult,
    grab_banner,
    resolve_target,
    scan_single_port,
)


class FakeStreamReader:
    def __init__(self, chunks: Optional[List[bytes]] = None, raise_exc: Optional[Exception] = None):
        self._chunks = list(chunks or [])
        self._raise_exc = raise_exc

    async def read(self, _n: int = -1) -> bytes:
        if self._raise_exc is not None:
            raise self._raise_exc
        if self._chunks:
            return self._chunks.pop(0)
        return b""


class FakeStreamWriter:
    def __init__(self, peername: Optional[Tuple] = None):
        self.written = bytearray()
        self.closed = False
        self._peername = peername

    def write(self, data: bytes) -> None:
        self.written.extend(data)

    async def drain(self) -> None:
        return None

    def get_extra_info(self, name: str, default=None):
        if name == "peername":
            return self._peername
        return default

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        return None


# ---------------------------------------------------------------------------
# resolve_target tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("literal", ["127.0.0.1", "192.0.2.42", "::1", "2001:db8::1"])
def test_resolve_target_returns_ip_literals_directly(monkeypatch, literal):
    async def run():
        loop = asyncio.get_running_loop()
        mock_getaddrinfo = AsyncMock(side_effect=AssertionError("getaddrinfo should not be called for IP literals"))
        monkeypatch.setattr(loop, "getaddrinfo", mock_getaddrinfo)
        return await resolve_target(literal)

    assert asyncio.run(run()) == literal


def test_resolve_target_prefers_ipv4_over_ipv6(monkeypatch):
    captured = {}

    async def fake_getaddrinfo(host, port, *, family=0, **_kwargs):
        captured["host"] = host
        captured["port"] = port
        captured["family"] = family
        return [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::10", 0, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.51.100.10", 0)),
        ]

    async def run():
        loop = asyncio.get_running_loop()
        monkeypatch.setattr(loop, "getaddrinfo", fake_getaddrinfo)
        return await resolve_target("dualstack.example.com")

    assert asyncio.run(run()) == "198.51.100.10"
    assert captured == {"host": "dualstack.example.com", "port": None, "family": socket.AF_UNSPEC}


def test_resolve_target_falls_back_to_ipv6(monkeypatch):
    async def fake_getaddrinfo(host, port, *, family=0, **_kwargs):
        assert family == socket.AF_UNSPEC
        return [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::42", 0, 0, 0)),
        ]

    async def run():
        loop = asyncio.get_running_loop()
        monkeypatch.setattr(loop, "getaddrinfo", fake_getaddrinfo)
        return await resolve_target("ipv6only.example.com")

    assert asyncio.run(run()) == "2001:db8::42"


def test_resolve_target_returns_none_on_dns_failure(monkeypatch):
    async def fake_getaddrinfo(_host, _port, **_kwargs):
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")

    async def run():
        loop = asyncio.get_running_loop()
        monkeypatch.setattr(loop, "getaddrinfo", fake_getaddrinfo)
        return await resolve_target("nonexistent.invalid")

    assert asyncio.run(run()) is None


# ---------------------------------------------------------------------------
# grab_banner tests
# ---------------------------------------------------------------------------


def test_grab_banner_passive_ssh_banner():
    async def handle_client(_reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        writer.write(b"SSH-2.0-OpenSSH_9.6\r\n")
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    async def run():
        server = await asyncio.start_server(handle_client, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        async with server:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            try:
                return await grab_banner(reader, writer, port=22, timeout=0.5, target_host="ssh.example.com")
            finally:
                writer.close()
                await writer.wait_closed()

    assert asyncio.run(run()) == "SSH-2.0-OpenSSH_9.6"


def test_grab_banner_active_http_probe_with_host_header():
    received_request = bytearray()

    async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        data = await reader.read(1024)
        received_request.extend(data)
        writer.write(
            b"HTTP/1.1 200 OK\r\n"
            b"Server: nginx/1.25.3\r\n"
            b"Content-Type: text/html\r\n\r\n"
        )
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    async def run():
        server = await asyncio.start_server(handle_client, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        async with server:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            try:
                return await grab_banner(
                    reader,
                    writer,
                    port=80,
                    timeout=0.15,
                    target_host="example.com",
                    target_ip="127.0.0.1",
                )
            finally:
                writer.close()
                await writer.wait_closed()

    banner = asyncio.run(run())
    probe_text = received_request.decode("ascii")

    assert banner == "Server: nginx/1.25.3"
    assert probe_text.startswith("HEAD / HTTP/1.1\r\n")
    assert "Host: example.com\r\n" in probe_text
    assert f"User-Agent: {DEFAULT_USER_AGENT}\r\n" in probe_text
    assert "Connection: close\r\n" in probe_text


def test_grab_banner_active_http_probe_falls_back_to_status_line_and_brackets_ipv6():
    reader = FakeStreamReader(
        chunks=[
            b"",
            b"HTTP/1.1 301 Moved Permanently\r\nLocation: https://example.com/\r\n\r\n",
        ]
    )
    writer = FakeStreamWriter()

    banner = asyncio.run(
        grab_banner(
            reader,
            writer,
            port=80,
            timeout=0.2,
            target_host="2001:db8::1",
            target_ip="2001:db8::1",
        )
    )

    probe_text = writer.written.decode("ascii")
    assert banner == "HTTP/1.1 301 Moved Permanently"
    assert "Host: [2001:db8::1]\r\n" in probe_text


@pytest.mark.parametrize("tls_port", [443, 8443])
def test_grab_banner_tls_probe_uses_unverified_context_and_sni(monkeypatch, tls_port):
    captured = {}
    tls_writer = FakeStreamWriter()
    tls_reader = FakeStreamReader(
        chunks=[b"HTTP/1.1 200 OK\r\nServer: Cloudflare\r\nConnection: close\r\n\r\n"]
    )

    async def fake_open_connection(host, port, *, ssl=None, server_hostname=None, **_kwargs):
        captured["host"] = host
        captured["port"] = port
        captured["ssl"] = ssl
        captured["server_hostname"] = server_hostname
        return tls_reader, tls_writer

    monkeypatch.setattr(port_scanner.asyncio, "open_connection", fake_open_connection)

    passive_reader = FakeStreamReader(raise_exc=asyncio.TimeoutError())
    passive_writer = FakeStreamWriter()

    banner = asyncio.run(
        grab_banner(
            passive_reader,
            passive_writer,
            port=tls_port,
            timeout=0.2,
            target_host="secure.example.com",
            target_ip="198.51.100.20",
        )
    )

    assert banner == "Server: Cloudflare"
    assert captured["host"] == "198.51.100.20"
    assert captured["port"] == tls_port
    assert isinstance(captured["ssl"], ssl.SSLContext)
    assert captured["ssl"].check_hostname is False
    assert captured["ssl"].verify_mode == ssl.CERT_NONE
    assert captured["server_hostname"] == "secure.example.com"
    assert tls_writer.closed is True

    probe_text = tls_writer.written.decode("ascii")
    assert probe_text.startswith("HEAD / HTTP/1.1\r\n")
    assert "Host: secure.example.com\r\n" in probe_text
    assert f"User-Agent: {DEFAULT_USER_AGENT}\r\n" in probe_text
    assert "Connection: close\r\n" in probe_text


def test_grab_banner_tls_probe_omits_sni_for_ip_target(monkeypatch):
    captured = {}
    tls_writer = FakeStreamWriter()
    tls_reader = FakeStreamReader(chunks=[b"HTTP/1.1 204 No Content\r\n\r\n"])

    async def fake_open_connection(host, port, *, ssl=None, server_hostname=None, **_kwargs):
        captured["host"] = host
        captured["port"] = port
        captured["server_hostname"] = server_hostname
        return tls_reader, tls_writer

    monkeypatch.setattr(port_scanner.asyncio, "open_connection", fake_open_connection)

    passive_reader = FakeStreamReader(chunks=[b""])
    passive_writer = FakeStreamWriter()

    banner = asyncio.run(
        grab_banner(
            passive_reader,
            passive_writer,
            port=443,
            timeout=0.2,
            target_host="127.0.0.1",
            target_ip="127.0.0.1",
        )
    )

    assert banner == "HTTP/1.1 204 No Content"
    assert captured["server_hostname"] is None


@pytest.mark.parametrize(
    "exc",
    [
        ssl.SSLError("WRONG_VERSION_NUMBER"),
        OSError("Connection reset by peer"),
        asyncio.TimeoutError(),
    ],
)
def test_grab_banner_tls_probe_is_best_effort_on_errors(monkeypatch, exc):
    async def fake_open_connection(*_args, **_kwargs):
        raise exc

    monkeypatch.setattr(port_scanner.asyncio, "open_connection", fake_open_connection)

    passive_reader = FakeStreamReader(chunks=[b""])
    passive_writer = FakeStreamWriter()

    banner = asyncio.run(
        grab_banner(
            passive_reader,
            passive_writer,
            port=443,
            timeout=0.2,
            target_host="broken-tls.example.com",
            target_ip="198.51.100.99",
        )
    )

    assert banner == ""


# ---------------------------------------------------------------------------
# scan_single_port tests
# ---------------------------------------------------------------------------


def test_scan_single_port_open_local_server_passive_banner():
    async def handle_client(_reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        writer.write(b"SSH-2.0-OpenSSH_9.6\r\n")
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    async def run():
        server = await asyncio.start_server(handle_client, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        semaphore = asyncio.Semaphore(10)
        async with server:
            return await scan_single_port(
                target_ip="127.0.0.1",
                port=port,
                semaphore=semaphore,
                timeout=1.0,
                banner_timeout=0.5,
                target_host="local.test",
            )

    result = asyncio.run(run())
    assert isinstance(result, PortScanResult)
    assert result.state == "open"
    assert result.service == "SSH"
    assert result.banner == "SSH-2.0-OpenSSH_9.6"
    assert result.latency_ms >= 0.0


def test_scan_single_port_open_local_http_server_passes_target_host():
    received_request = bytearray()

    async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        data = await reader.read(1024)
        received_request.extend(data)
        writer.write(b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.58\r\n\r\n")
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    async def run():
        server = await asyncio.start_server(handle_client, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        semaphore = asyncio.Semaphore(10)
        async with server:
            return await scan_single_port(
                target_ip="127.0.0.1",
                port=port,
                semaphore=semaphore,
                timeout=1.0,
                banner_timeout=0.15,
                target_host="app.example.com",
            )

    result = asyncio.run(run())
    assert isinstance(result, PortScanResult)
    assert result.state == "open"
    assert result.service == "HTTP"
    assert result.banner == "Server: Apache/2.4.58"
    assert b"Host: app.example.com\r\n" in received_request


def test_scan_single_port_returns_none_for_closed_port():
    # Reserve an ephemeral port and close it immediately so nothing is listening.
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    closed_port = sock.getsockname()[1]
    sock.close()

    async def run():
        semaphore = asyncio.Semaphore(10)
        return await scan_single_port(
            target_ip="127.0.0.1",
            port=closed_port,
            semaphore=semaphore,
            timeout=0.5,
            banner_timeout=0.2,
        )

    assert asyncio.run(run()) is None


def test_scan_single_port_returns_none_on_timeout(monkeypatch):
    async def fake_open_connection(*_args, **_kwargs):
        raise asyncio.TimeoutError()

    monkeypatch.setattr(port_scanner.asyncio, "open_connection", fake_open_connection)

    async def run():
        semaphore = asyncio.Semaphore(10)
        return await scan_single_port(
            target_ip="198.51.100.1",
            port=80,
            semaphore=semaphore,
            timeout=0.1,
            banner_timeout=0.1,
        )

    assert asyncio.run(run()) is None
