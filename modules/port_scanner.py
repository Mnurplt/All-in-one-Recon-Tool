"""
Asynchronous TCP Port Scanner & Banner Grabber (L4 - Transport Layer).
Performs non-blocking TCP connect scans with active and passive service banner interrogation.
"""
import asyncio
import ipaddress
import socket
import ssl
import time
from dataclasses import dataclass
from typing import List, Optional

from rich.markup import escape
from rich.progress import (
    Progress,
    SpinnerColumn,
    BarColumn,
    TextColumn,
    TimeRemainingColumn,
)

from core.config import ReconConfig
from core.logger import console, log_info, log_success, log_warn, log_error, log_status, create_table


# Common well-known port to service name mapping
WELL_KNOWN_SERVICES = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    111: "RPCBind",
    135: "MSRPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    587: "SMTP-Submission",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "Oracle",
    1723: "PPTP",
    2049: "NFS",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8000: "HTTP-Alt",
    8080: "HTTP-Proxy",
    8443: "HTTPS-Alt",
    8888: "HTTP-Alt",
    9000: "SonarQube/PHP-FPM",
    9200: "Elasticsearch",
    27017: "MongoDB",
}


# Ports that should attempt an active TLS HTTP probe when passive banner grab is empty
TLS_PORTS = {443, 8443}


@dataclass
class PortScanResult:
    """Stores the scan result for a single port."""
    port: int
    state: str  # 'open', 'closed', 'filtered'
    service: str
    banner: str
    latency_ms: float


def _is_ip_address(value: Optional[str]) -> bool:
    """Returns True if value is a valid IPv4 or IPv6 literal."""
    if not value:
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _format_http_host(host: str) -> str:
    """Formats a host for an HTTP/1.1 Host header (bracketing IPv6 literals)."""
    try:
        ip = ipaddress.ip_address(host)
        if isinstance(ip, ipaddress.IPv6Address):
            return f"[{host}]"
    except ValueError:
        pass
    return host


def _build_http_probe(target_host: Optional[str]) -> bytes:
    """Builds an HTTP/1.1 HEAD probe with Host, User-Agent, and Connection headers."""
    host_header = _format_http_host(target_host) if target_host else "localhost"
    return (
        f"HEAD / HTTP/1.1\r\n"
        f"Host: {host_header}\r\n"
        f"User-Agent: WiredRecon/1.0\r\n"
        f"Connection: close\r\n"
        f"\r\n"
    ).encode("ascii", errors="replace")


def _extract_http_banner(data: bytes) -> str:
    """Extracts the Server header (preferred) or HTTP status line from raw response bytes."""
    text = data.decode(errors="replace")
    lines = text.splitlines()
    status_line = ""
    for line in lines:
        stripped = line.strip()
        if line.lower().startswith("server:"):
            return stripped
        if not status_line and stripped.startswith("HTTP/"):
            status_line = stripped
    if status_line:
        return status_line
    return lines[0].strip() if lines else ""


async def _grab_tls_banner(
    connect_host: str,
    connect_port: int,
    target_host: Optional[str],
    timeout: float,
) -> str:
    """Opens a best-effort TLS connection and sends an HTTP/1.1 HEAD probe."""
    ssl_ctx = ssl.create_default_context()
    ssl_ctx.check_hostname = False
    ssl_ctx.verify_mode = ssl.CERT_NONE
    server_hostname = target_host if (target_host and not _is_ip_address(target_host)) else None

    tls_writer = None
    try:
        tls_reader, tls_writer = await asyncio.wait_for(
            asyncio.open_connection(
                connect_host,
                connect_port,
                ssl=ssl_ctx,
                server_hostname=server_hostname,
            ),
            timeout=timeout,
        )
        probe = _build_http_probe(target_host or connect_host)
        tls_writer.write(probe)
        drain_timeout = min(1.0, timeout) if timeout > 0 else 1.0
        await asyncio.wait_for(tls_writer.drain(), timeout=drain_timeout)

        data = await asyncio.wait_for(tls_reader.read(512), timeout=timeout)
        if data:
            return _extract_http_banner(data)
    except (asyncio.TimeoutError, OSError, ssl.SSLError):
        pass
    finally:
        if tls_writer is not None:
            tls_writer.close()
            try:
                await tls_writer.wait_closed()
            except Exception:
                pass
    return ""


async def grab_banner(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    port: int,
    timeout: float = 1.5,
    target_host: Optional[str] = None,
    target_ip: Optional[str] = None,
) -> str:
    """
    Attempts to retrieve a service banner from an open connection.
    Uses passive listening first, then falls back to an active TLS or HTTP probe if needed.
    """
    banner = ""
    try:
        # Step 1: Passive grab (services that speak first: SSH, FTP, SMTP, MySQL)
        try:
            data = await asyncio.wait_for(reader.read(512), timeout=timeout)
            if data:
                banner = data.decode(errors="replace").strip()
        except asyncio.TimeoutError:
            pass

        # Step 2: Active probe if still empty (services that wait for client: HTTP, HTTPS, etc.)
        if not banner:
            peername = writer.get_extra_info("peername") if hasattr(writer, "get_extra_info") else None
            peer_ip = peername[0] if isinstance(peername, tuple) and len(peername) >= 2 else None
            peer_port = peername[1] if isinstance(peername, tuple) and len(peername) >= 2 else None

            effective_host = target_host or target_ip or peer_ip

            if port in TLS_PORTS:
                connect_host = target_ip or peer_ip or target_host
                connect_port = peer_port if peer_port is not None else port
                if connect_host:
                    banner = await _grab_tls_banner(
                        connect_host=connect_host,
                        connect_port=connect_port,
                        target_host=effective_host,
                        timeout=timeout,
                    )
            else:
                probe = _build_http_probe(effective_host)
                writer.write(probe)
                drain_timeout = min(1.0, timeout) if timeout > 0 else 1.0
                await asyncio.wait_for(writer.drain(), timeout=drain_timeout)

                data = await asyncio.wait_for(reader.read(512), timeout=timeout)
                if data:
                    banner = _extract_http_banner(data)
    except (asyncio.TimeoutError, OSError, ssl.SSLError):
        # Banner is best-effort: a reset/timeout/TLS error here must not fail the scan.
        pass
    finally:
        # Sanitize banner: remove extra newlines, keep single line, truncate
        if banner:
            banner = " ".join(banner.split())
            if len(banner) > 60:
                banner = banner[:57] + "..."
    return banner


async def scan_single_port(
    target_ip: str,
    port: int,
    semaphore: asyncio.Semaphore,
    timeout: float,
    banner_timeout: float,
    target_host: Optional[str] = None,
) -> Optional[PortScanResult]:
    """
    Scans a single TCP port using asyncio.open_connection (TCP Connect Scan).
    """
    async with semaphore:
        start_time = time.perf_counter()
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(target_ip, port),
                timeout=timeout,
            )
            latency_ms = (time.perf_counter() - start_time) * 1000.0

            try:
                # Connection succeeded -> Port is OPEN
                host = target_host or target_ip
                service_name = WELL_KNOWN_SERVICES.get(port, "Unknown")
                banner = await grab_banner(
                    reader,
                    writer,
                    port,
                    timeout=banner_timeout,
                    target_host=host,
                    target_ip=target_ip,
                )

                # If banner indicates SSH / Apache / etc., refine service name
                if "SSH" in banner:
                    service_name = "SSH"
                elif (
                    "HTTP" in banner
                    or "Apache" in banner
                    or "nginx" in banner
                    or "Cloudflare" in banner
                    or banner.lower().startswith("server:")
                ):
                    service_name = "HTTPS" if port in TLS_PORTS else "HTTP"
                elif "FTP" in banner:
                    service_name = "FTP"
                elif "MySQL" in banner:
                    service_name = "MySQL"
            finally:
                # Safely close the socket
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass

            return PortScanResult(
                port=port,
                state="open",
                service=service_name,
                banner=banner if banner else "-",
                latency_ms=round(latency_ms, 2),
            )
        except (asyncio.TimeoutError, OSError):
            # Port is closed or filtered
            return None


async def resolve_target(target: str) -> Optional[str]:
    """Resolves target hostname to an IPv4 or IPv6 address (preferring IPv4)."""
    try:
        ipaddress.ip_address(target)
        return target
    except ValueError:
        pass

    try:
        loop = asyncio.get_running_loop()
        addr_info = await loop.getaddrinfo(target, None, family=socket.AF_UNSPEC)
        if addr_info:
            for entry in addr_info:
                if entry[0] == socket.AF_INET:
                    return entry[4][0]
            for entry in addr_info:
                if entry[0] == socket.AF_INET6:
                    return entry[4][0]
            return addr_info[0][4][0]
    except Exception as e:
        log_error(f"DNS Resolution failed for {escape(target)}: {escape(str(e))}")
    return None


async def run_port_scan(config: ReconConfig) -> List[PortScanResult]:
    """
    Orchestrates the asynchronous port scan against the target.
    """
    log_status("Port Scanning & Service Enumeration (L4)")
    
    # Step 1: Resolve Target to IP
    log_info(f"Resolving hostname: [bold #d6dbe2]{config.target}[/bold #d6dbe2]...")
    target_ip = await resolve_target(config.target)
    if not target_ip:
        log_error(f"Could not resolve target '{config.target}'. Aborting port scan.")
        return []
        
    config.target_ip = target_ip
    log_success(f"Resolved target to IP: [bold #d9bb6f]{target_ip}[/bold #d9bb6f]")
    log_info(f"Starting scan of [bold #75c1c9]{len(config.ports)}[/bold #75c1c9] ports (Concurrency: {config.concurrency_limit})...")

    # Step 2: Initialize Semaphore and Tasks
    semaphore = asyncio.Semaphore(config.concurrency_limit)
    open_ports: List[PortScanResult] = []

    # Progress bar setup
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(complete_style="#75c1c9", finished_style="#83bd93"),
        TextColumn("[#8ab6d3]{task.percentage:>3.0f}%"),
        TimeRemainingColumn(),
        console=console,
    ) as progress:
        task = progress.add_task("[#75c1c9]Scanning TCP ports...", total=len(config.ports))
        
        async def worker(port: int):
            result = await scan_single_port(
                target_ip=target_ip,
                port=port,
                semaphore=semaphore,
                timeout=config.timeout,
                banner_timeout=config.banner_timeout,
                target_host=config.target,
            )
            progress.advance(task)
            if result and result.state == "open":
                open_ports.append(result)
                log_success(f"Port [bold #83bd93]{result.port}/TCP[/bold #83bd93] is OPEN ({result.service}) {f'-> [#87939f]{escape(result.banner)}[/#87939f]' if result.banner != '-' else ''}")

        # Fire all tasks concurrently
        await asyncio.gather(*(worker(port) for port in config.ports))

    # Step 3: Display Summary Table
    open_ports.sort(key=lambda r: r.port)
    
    table = create_table(
        title=f"Open Ports on {config.target} ({target_ip})",
        columns=["PORT", "STATE", "SERVICE", "BANNER / IDENTIFIER", "LATENCY"],
    )
    
    for r in open_ports:
        table.add_row(
            f"[bold #83bd93]{r.port}/tcp[/bold #83bd93]",
            f"[#83bd93]{r.state}[/#83bd93]",
            f"[#75c1c9]{r.service}[/#75c1c9]",
            f"[#87939f]{escape(r.banner)}[/#87939f]",
            f"{r.latency_ms} ms",
        )
        
    console.print()
    console.print(table)
    log_info(f"Scan complete: Discovered [bold #83bd93]{len(open_ports)}[/bold #83bd93] open ports out of {len(config.ports)} scanned.\n")
    
    return open_ports
