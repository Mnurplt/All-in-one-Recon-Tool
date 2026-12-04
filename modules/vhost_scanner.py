"""
Asynchronous virtual host enumerator.
This probes candidate Host headers against the same HTTP endpoint and highlights responses
that differ from the baseline request.
"""
import asyncio
import difflib
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional
from urllib.parse import urlparse

import aiohttp
from rich.markup import escape
from rich.progress import (
    Progress,
    SpinnerColumn,
    BarColumn,
    TextColumn,
    TimeRemainingColumn,
)

from core.config import ReconConfig
from core.logger import create_table, console, log_error, log_info, log_status, log_success, log_warn

VALID_VHOST_STATUS_CODES = {200, 301, 302, 307, 308, 401, 403}


def _format_host_header(host: str, base_url: str, http_port: Optional[int] = None) -> str:
    """Format the HTTP Host header, appending the port only when non-standard for the scheme."""
    parsed = urlparse(base_url)
    scheme = (parsed.scheme or "http").lower()
    port = http_port if http_port is not None else parsed.port
    if port is not None and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        return f"{host}:{port}"
    return host


@dataclass
class VhostResult:
    """Stores a virtual-host response for a single candidate host."""
    host: str
    status_code: int
    length: int
    note: str


def load_vhost_wordlist(wordlist_path: Path) -> List[str]:
    """Load vhost candidates from a wordlist or fallback to a compact built-in list."""
    defaults = [
        "localhost", "admin", "internal", "dev", "development", "stage", "staging", "test",
        "api", "api-internal", "corp", "intra", "intranet", "backend", "portal", "private",
        "management", "billing", "auth", "mail", "webmail", "cpanel", "jenkins", "grafana",
        "monitor",
    ]

    if not wordlist_path.exists():
        return defaults

    with open(wordlist_path, "r", encoding="utf-8", errors="ignore") as handle:
        values = (line.strip().lower() for line in handle)
        cleaned = [value for value in values if value and not value.startswith("#")]
    return cleaned or defaults


async def fetch_baseline(
    session: aiohttp.ClientSession,
    target: str,
    user_agent: str,
    timeout: float = 3.0,
    base_url: Optional[str] = None,
    http_port: Optional[int] = None,
) -> Optional[tuple[int, int, str]]:
    """Fetch the default response for the target host so vhost responses can be compared against it."""
    resolved_base = (base_url or f"http://{target}").rstrip("/")
    url = f"{resolved_base}/"
    try:
        host_header = _format_host_header(target, resolved_base, http_port=http_port)
        async with session.get(
            url,
            headers={"Host": host_header, "User-Agent": user_agent, "Accept": "text/html,*/*"},
            timeout=aiohttp.ClientTimeout(total=timeout),
            allow_redirects=True,
        ) as response:
            body = await response.text(errors="ignore")
            return response.status, len(body.encode("utf-8", errors="ignore")), body
    except (aiohttp.ClientError, asyncio.TimeoutError, ValueError):
        return None


async def probe_vhost(
    session: aiohttp.ClientSession,
    target: str,
    candidate: str,
    baseline_status: int,
    baseline_length: int,
    baseline_body: str,
    timeout: float,
    user_agent: str,
    similarity_threshold: float = 0.95,
    base_url: Optional[str] = None,
    http_port: Optional[int] = None,
    request_delay: float = 0.0,
    max_retries: int = 1,
) -> Optional[VhostResult]:
    """Compare a virtual-host response with the baseline response."""
    host = f"{candidate}.{target}" if candidate != target else target
    resolved_base = (base_url or f"http://{target}").rstrip("/")
    url = f"{resolved_base}/"
    host_header = _format_host_header(host, resolved_base, http_port=http_port)
    attempts = max(0, max_retries) + 1

    for attempt in range(attempts):
        if request_delay > 0:
            await asyncio.sleep(request_delay)
        try:
            async with session.get(
                url,
                headers={"Host": host_header, "User-Agent": user_agent, "Accept": "text/html,*/*"},
                timeout=aiohttp.ClientTimeout(total=timeout),
                allow_redirects=True,
            ) as response:
                body = await response.text(errors="ignore")
                status = response.status
                length = len(body.encode("utf-8", errors="ignore"))

                if status not in VALID_VHOST_STATUS_CODES:
                    return None

                if status != baseline_status:
                    note = f"status changed ({baseline_status} -> {status})"
                    return VhostResult(host=host, status_code=status, length=length, note=note)

                similarity = difflib.SequenceMatcher(
                    None, baseline_body.lower(), body.lower()
                ).ratio()
                if similarity < similarity_threshold:
                    if length != baseline_length:
                        note = f"length changed ({baseline_length} -> {length}, similarity {similarity:.2f})"
                    else:
                        note = f"different response profile (similarity {similarity:.2f})"
                    return VhostResult(host=host, status_code=status, length=length, note=note)
                return None
        except (aiohttp.ClientError, asyncio.TimeoutError):
            if attempt < attempts - 1:
                continue
            return None
        except ValueError:
            return None

    return None


async def run_vhost_scan(config: ReconConfig) -> List[VhostResult]:
    """Enumerate possible virtual hosts for the target by varying the Host header."""
    log_status("Virtual Host Enumeration (L7 - Reverse Proxy)")
    log_info(f"Target: [bold #d6dbe2]{escape(config.target)}[/bold #d6dbe2]")

    base_url = (
        config.get_http_base_url()
        if hasattr(config, "get_http_base_url")
        else f"http://{config.target}"
    )
    http_port = getattr(config, "http_port", None)
    insecure = bool(getattr(config, "insecure", False))
    request_delay = float(getattr(config, "request_delay", 0.0))
    max_retries = int(getattr(config, "max_retries", 1))

    words = load_vhost_wordlist(config.vhost_wordlist)
    seen = set()
    candidates = []
    for word in words:
        cleaned = word.strip().lower().strip(".")
        if not cleaned or cleaned in seen:
            continue
        seen.add(cleaned)
        candidates.append(cleaned)

    connector = aiohttp.TCPConnector(
        limit=config.concurrency_limit,
        ssl=False if insecure else None,
    )
    async with aiohttp.ClientSession(connector=connector) as session:
        baseline = await fetch_baseline(
            session=session,
            target=config.target,
            user_agent=config.user_agent,
            timeout=config.timeout,
            base_url=base_url,
            http_port=http_port,
        )
        if baseline is None:
            log_error(
                f"Failed to fetch baseline response from {escape(base_url)}/. Skipping virtual host scan."
            )
            return []

        baseline_status, baseline_length, baseline_body = baseline
        semaphore = asyncio.Semaphore(config.concurrency_limit)
        results: List[VhostResult] = []

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(complete_style="#75c1c9", finished_style="#83bd93"),
            TextColumn("[#8ab6d3]{task.percentage:>3.0f}%"),
            TimeRemainingColumn(),
            console=console,
        ) as progress:
            task = progress.add_task("[#75c1c9]Probing virtual hosts...", total=len(candidates))

            async def worker(candidate: str):
                async with semaphore:
                    try:
                        result = await probe_vhost(
                            session=session,
                            target=config.target,
                            candidate=candidate,
                            baseline_status=baseline_status,
                            baseline_length=baseline_length,
                            baseline_body=baseline_body,
                            timeout=config.timeout,
                            user_agent=config.user_agent,
                            similarity_threshold=config.vhost_similarity_threshold,
                            base_url=base_url,
                            http_port=http_port,
                            request_delay=request_delay,
                            max_retries=max_retries,
                        )
                    finally:
                        progress.advance(task)

                    if result:
                        results.append(result)
                        log_success(
                            f"Possible VHost: [bold #83bd93]{escape(result.host)}[/bold #83bd93] "
                            f"[#87939f]HTTP {result.status_code} ({escape(result.note)})[/#87939f]"
                        )

            await asyncio.gather(*(worker(candidate) for candidate in candidates))

    results.sort(key=lambda item: item.host)

    table = create_table(
        title=f"Virtual Hosts for {escape(config.target)}",
        columns=["HOST", "STATUS", "LENGTH", "NOTE"],
    )
    for item in results:
        table.add_row(
            f"[bold #83bd93]{escape(item.host)}[/bold #83bd93]",
            f"[#75c1c9]{item.status_code}[/#75c1c9]",
            f"{item.length} bytes",
            f"[#87939f]{escape(item.note)}[/#87939f]",
        )

    console.print()
    console.print(table)
    log_info(f"VHost scan complete: [bold #83bd93]{len(results)}[/bold #83bd93] candidate virtual hosts discovered.\n")
    return results
