"""
Asynchronous directory / file discovery module.
Minimal but effective HTTP fuzzing with concurrency control and soft-404 filtering.
"""
import asyncio
import difflib
import html
import re
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Set, Tuple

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
from core.logger import create_table, console, log_info, log_success, log_warn, log_status

DEFAULT_STATUS_CODES: Set[int] = {200, 204, 301, 302, 307, 308, 401, 403, 405, 500}


@dataclass
class DirectoryResult:
    """Stores a single discovered HTTP path."""
    path: str
    status_code: int
    length: int
    title: str


def build_dir_candidates(words: List[str], extensions: List[str]) -> List[str]:
    """Build deduplicated directory/file candidates without exponential extension growth."""
    base_candidates: List[str] = []
    seen: Set[str] = set()
    for entry in words:
        cleaned = entry.strip().strip("/")
        if not cleaned or cleaned in seen:
            continue
        seen.add(cleaned)
        base_candidates.append(cleaned)

    candidates: List[str] = list(base_candidates)
    for raw_ext in extensions:
        ext = raw_ext.strip()
        if not ext:
            continue
        for word in base_candidates:
            segments = word.split("/")
            last_segment = segments[-1]
            if "." in last_segment or any(seg.startswith(".") for seg in segments):
                continue
            suffix = f"{word}{ext}"
            if suffix not in seen:
                seen.add(suffix)
                candidates.append(suffix)

    return candidates


def load_dir_wordlist(wordlist_path: Path) -> List[str]:
    """Load directory candidates from disk or fallback to a compact builtin list."""
    defaults = [
        "admin", "administrator", "login", "logout", "dashboard", "api", "api/v1", "api/v2",
        "config", "test", "backup", "backups", "dev", "development", "staging", "git", ".git",
        ".git/HEAD", ".env", ".env.example", ".gitignore", ".htaccess", "robots.txt",
        "sitemap.xml", "uploads", "upload", "files", "images", "assets", "static", "js", "css",
        "include", "includes", "app", "server-status", "swagger", "swagger-ui.html", "docs",
        "openapi.json", "graphql", "console", "phpinfo", "phpinfo.php", "info.php", "temp", "tmp",
        "database", "db", "dump.sql", "wp-admin", "wp-login.php", "wp-content", "secret", "private",
        "internal", "metrics", "health", "healthcheck", "actuator", "actuator/health", "actuator/env",
        "actuator/beans"
    ]

    if not wordlist_path.exists():
        return defaults

    with open(wordlist_path, "r", encoding="utf-8", errors="ignore") as handle:
        words = (line.strip() for line in handle)
        cleaned = [word for word in words if word and not word.startswith("#")]
    return cleaned or defaults


async def fetch_soft404_baseline(
    session: aiohttp.ClientSession,
    base_url: str,
    timeout: float,
    user_agent: str,
    status_codes: Optional[Set[int]] = None,
) -> Optional[Tuple[int, str]]:
    """Request a random non-existent path to capture a soft-404 baseline response."""
    normalized_base = base_url.rstrip("/")
    if "://" not in normalized_base:
        normalized_base = f"http://{normalized_base}"

    allowed_codes = DEFAULT_STATUS_CODES if status_codes is None else status_codes
    url = f"{normalized_base}/wired-recon-404-{uuid.uuid4().hex[:12]}"

    try:
        async with session.get(
            url,
            headers={"User-Agent": user_agent, "Accept": "text/html,application/json,*/*"},
            timeout=aiohttp.ClientTimeout(total=timeout),
            allow_redirects=True,
        ) as response:
            text = await response.text(errors="ignore")
            body = text.strip()
            if response.status != 404 and response.status in allowed_codes:
                return (response.status, body)
    except (aiohttp.ClientError, asyncio.TimeoutError, ValueError):
        return None

    return None


async def probe_directory(
    session: aiohttp.ClientSession,
    base_url: str,
    candidate: str,
    timeout: float,
    user_agent: str,
    extensions: List[str],
    status_codes: Optional[Set[int]] = None,
    soft404_baseline: Optional[Tuple[int, str]] = None,
    request_delay: float = 0.0,
    max_retries: int = 1,
) -> Optional[DirectoryResult]:
    """Probe a single path and return it when it appears valid."""
    cleaned = candidate.strip("/")
    if not cleaned:
        return None

    normalized_base = base_url.rstrip("/")
    if "://" not in normalized_base:
        normalized_base = f"http://{normalized_base}"

    allowed_codes = DEFAULT_STATUS_CODES if status_codes is None else status_codes

    urls = [f"{normalized_base}/{cleaned}"]
    for ext in extensions:
        if not ext:
            continue
        urls.append(f"{normalized_base}/{cleaned}{ext}")

    prefix = f"{normalized_base}/"
    attempts = max(0, max_retries) + 1

    for url in urls:
        for attempt in range(attempts):
            if request_delay > 0:
                await asyncio.sleep(request_delay)
            try:
                async with session.get(
                    url,
                    headers={"User-Agent": user_agent, "Accept": "text/html,application/json,*/*"},
                    timeout=aiohttp.ClientTimeout(total=timeout),
                    allow_redirects=True,
                ) as response:
                    text = await response.text(errors="ignore")
                    body = text.strip()
                    if response.status not in allowed_codes:
                        break

                    if soft404_baseline is not None:
                        baseline_status, baseline_body = soft404_baseline
                        if response.status == baseline_status:
                            similarity = difflib.SequenceMatcher(
                                None, baseline_body.lower(), body.lower()
                            ).ratio()
                            if similarity >= 0.90:
                                break

                    if response.status == 200:
                        lower = body.lower()
                        if not body:
                            break
                        if "404 not found" in lower or "page not found" in lower:
                            break
                        if "apache" in lower and "not found" in lower and len(body) < 200:
                            break

                    title_match = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
                    title = html.unescape(title_match.group(1)).strip() if title_match else "-"
                    path = f"/{url[len(prefix):]}" if url.startswith(prefix) else f"/{cleaned}"
                    return DirectoryResult(
                        path=path,
                        status_code=response.status,
                        length=len(body.encode("utf-8", errors="ignore")),
                        title=title[:80],
                    )
            except (aiohttp.ClientError, asyncio.TimeoutError):
                if attempt + 1 < attempts:
                    continue
                break
            except ValueError:
                break

    return None


async def run_dir_scan(config: ReconConfig) -> List[DirectoryResult]:
    """Run a lightweight directory fuzzing pass against the target."""
    log_status("Directory Fuzzing (L7 - HTTP)")
    log_info(f"Target: [bold #d6dbe2]{escape(config.target)}[/bold #d6dbe2]")

    words = load_dir_wordlist(config.dir_wordlist)
    if not words:
        words = ["admin", "login", "api", "docs", "static"]

    candidates = build_dir_candidates(words, config.extensions)
    base_url = (
        config.get_http_base_url()
        if hasattr(config, "get_http_base_url")
        else f"http://{config.target}"
    )
    allowed_status_codes = set(config.status_codes_to_show)
    insecure = getattr(config, "insecure", False)
    request_delay = getattr(config, "request_delay", 0.0)
    max_retries = getattr(config, "max_retries", 1)

    semaphore = asyncio.Semaphore(config.concurrency_limit)
    results: List[DirectoryResult] = []
    connector = aiohttp.TCPConnector(
        limit=config.concurrency_limit,
        ssl=False if insecure else None,
    )

    async with aiohttp.ClientSession(connector=connector) as session:
        soft404_baseline = await fetch_soft404_baseline(
            session=session,
            base_url=base_url,
            timeout=config.timeout,
            user_agent=config.user_agent,
            status_codes=allowed_status_codes,
        )
        if soft404_baseline is not None:
            log_warn(
                f"Soft-404 baseline detected (HTTP {soft404_baseline[0]}). "
                "Filtering responses with >= 90% similarity."
            )

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(complete_style="#75c1c9", finished_style="#83bd93"),
            TextColumn("[#8ab6d3]{task.percentage:>3.0f}%"),
            TimeRemainingColumn(),
            console=console,
        ) as progress:
            task = progress.add_task("[#75c1c9]Scanning HTTP paths...", total=len(candidates))

            async def worker(candidate: str):
                async with semaphore:
                    try:
                        result = await probe_directory(
                            session=session,
                            base_url=base_url,
                            candidate=candidate,
                            timeout=config.timeout,
                            user_agent=config.user_agent,
                            extensions=[],
                            status_codes=allowed_status_codes,
                            soft404_baseline=soft404_baseline,
                            request_delay=request_delay,
                            max_retries=max_retries,
                        )
                    finally:
                        progress.advance(task)
                    if result:
                        results.append(result)
                        log_success(
                            f"Discovered: [bold #83bd93]{escape(result.path)}[/bold #83bd93] "
                            f"[#87939f]HTTP {result.status_code}[/#87939f]"
                        )

            await asyncio.gather(*(worker(c) for c in candidates))

    results.sort(key=lambda item: (item.status_code, item.path))

    table = create_table(
        title=f"HTTP Paths Discovered for {escape(config.target)}",
        columns=["PATH", "STATUS", "SIZE", "TITLE"],
    )
    for item in results:
        table.add_row(
            f"[bold #83bd93]{escape(item.path)}[/bold #83bd93]",
            f"[#75c1c9]{item.status_code}[/#75c1c9]",
            f"{item.length} bytes",
            f"[#87939f]{escape(item.title)}[/#87939f]",
        )

    console.print()
    console.print(table)
    log_info(f"Directory scan complete: [bold #83bd93]{len(results)}[/bold #83bd93] candidate paths discovered.\n")
    return results
