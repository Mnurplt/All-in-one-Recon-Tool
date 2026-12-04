#!/usr/bin/env python3
"""
WIRED RECON (ワイヤード・リコン)
Author: Nur & AI Co-Engineer
Purpose: Asynchronous Network & Web Attack Surface Discovery
"""
import argparse
import asyncio
import ipaddress
import json
import re
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Iterable, Optional
from urllib.parse import urlsplit

from core import (
    ReconConfig,
    console,
    print_banner,
    log_info,
    log_success,
    log_warn,
    log_error,
    log_status,
)
from core.help import ManualAction, VERSION
from core.report import render_html_report, render_markdown_report
from modules import run_dir_scan, run_port_scan, run_subdomain_scan, run_vhost_scan


MAX_CONCURRENCY = 1000


def _check_port(port: int) -> int:
    """Raises ValueError if the port is outside the valid TCP range (1-65535)."""
    if not 1 <= port <= 65535:
        raise ValueError(f"Port out of range (1-65535): {port}")
    return port


def parse_target_details(raw_target: str) -> tuple[str, str, Optional[int], bool]:
    """
    Parse a target string into (host, scheme, port, explicit_http_target).

    Accepts inputs such as:
    - 'example.com' -> ('example.com', 'http', None, False)
    - 'https://example.com' -> ('example.com', 'https', None, True)
    - 'http://example.com:8080/a/b' -> ('example.com', 'http', 8080, True)
    - 'https://127.0.0.1:8443' -> ('127.0.0.1', 'https', 8443, True)
    - 'example.com:8000' -> ('example.com', 'http', 8000, True)
    - '::1' -> ('::1', 'http', None, False)

    Raises ValueError if the host is empty, scheme is unsupported, or port is invalid.
    """
    if not isinstance(raw_target, str) or not raw_target.strip():
        raise ValueError("Target cannot be empty.")

    cleaned = raw_target.strip()
    has_scheme = "://" in cleaned
    if has_scheme:
        parsed = urlsplit(cleaned)
        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"}:
            raise ValueError(f"Unsupported URL scheme: '{scheme}'. Use http or https.")
    else:
        # Handle bare IPv6 literals (e.g. '::1') without brackets
        candidate = cleaned
        try:
            if isinstance(ipaddress.ip_address(cleaned), ipaddress.IPv6Address):
                candidate = f"[{cleaned}]"
        except ValueError:
            pass
        parsed = urlsplit(f"http://{candidate}")
        scheme = "http"

    host = (parsed.hostname or "").strip()
    if not host or any(ch.isspace() for ch in host):
        raise ValueError(f"Invalid or empty target host: '{raw_target}'")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid port in target '{raw_target}': {exc}") from exc

    if port is not None:
        _check_port(port)

    explicit_http_target = has_scheme or (port is not None)
    return host, scheme, port, explicit_http_target


def parse_target(raw_target: str) -> tuple[str, str, Optional[int]]:
    """
    Parse a target string into (host, scheme, port).

    Accepts inputs such as:
    - 'example.com' -> ('example.com', 'http', None)
    - 'https://example.com' -> ('example.com', 'https', None)
    - 'http://example.com:8080/a/b' -> ('example.com', 'http', 8080)
    - 'https://127.0.0.1:8443' -> ('127.0.0.1', 'https', 8443)
    - 'example.com:8000' -> ('example.com', 'http', 8000)

    Raises ValueError if the host is empty, scheme is unsupported, or port is invalid.
    """
    host, scheme, port, _ = parse_target_details(raw_target)
    return host, scheme, port


def _is_ip_address(target: str) -> bool:
    """Return True if target is a valid IPv4 or IPv6 literal address."""
    try:
        ipaddress.ip_address(target)
        return True
    except ValueError:
        return False


PREFERRED_WEB_PORTS = (443, 80, 8443, 8080, 8000, 8888)
HTTPS_PORTS = {443, 8443}


def infer_http_target_from_ports(ports_result: Iterable[object]) -> Optional[tuple[str, int]]:
    """
    Inspect discovered open ports from run_port_scan and infer the best (scheme, port)
    for subsequent HTTP modules.

    Prefers well-known web ports in order: 443, 80, 8443, 8080, 8000, 8888.
    Falls back to any other open port whose service/banner indicates HTTPS or HTTP.
    """
    open_ports = {}
    for item in ports_result or ():
        state = getattr(item, "state", "open")
        if str(state).lower() != "open":
            continue
        port = getattr(item, "port", None)
        if isinstance(port, int):
            open_ports[port] = item

    if not open_ports:
        return None

    for port in PREFERRED_WEB_PORTS:
        if port in open_ports:
            service = str(getattr(open_ports[port], "service", "") or "").lower()
            scheme = "https" if (port in HTTPS_PORTS or "https" in service) else "http"
            return scheme, port

    # Fallback: check any other open ports whose service or banner indicates HTTPS/HTTP
    for port in sorted(open_ports):
        service = str(getattr(open_ports[port], "service", "") or "").lower()
        if "https" in service:
            return "https", port

    for port in sorted(open_ports):
        item = open_ports[port]
        service = str(getattr(item, "service", "") or "").lower()
        banner = str(getattr(item, "banner", "") or "").upper()
        if "http" in service or banner.startswith("HTTP/"):
            return "http", port

    return None


def parse_ports(port_arg: str) -> list[int]:
    """
    Parses port arguments supporting:
    - Comma-separated: '80,443,8080'
    - Range: '1-100'
    - Presets: 'top20', 'top100'
    """
    if not isinstance(port_arg, str) or not port_arg.strip():
        raise ValueError("Port specification cannot be empty.")

    port_arg = port_arg.strip().lower()

    top_20 = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 8080, 8443]
    top_100 = top_20 + [
        7, 9, 13, 26, 37, 79, 88, 106, 113, 119, 144, 179, 199, 389, 427, 465, 513, 514, 515, 543, 548, 554,
        587, 631, 646, 873, 990, 1025, 1026, 1027, 1028, 1029, 1110, 1433, 1720, 2000, 2049, 2121, 2717,
        3000, 3128, 3268, 3986, 4000, 4899, 5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5631, 5666,
        5800, 5900, 6000, 6001, 6646, 7070, 8000, 8008, 8009, 8081, 8443, 8888, 9000, 9100, 9999, 10000,
        32768, 49152, 49153, 49154, 49155, 49156, 49157
    ]

    if port_arg == "top20":
        return top_20
    if port_arg == "top100":
        return sorted(list(set(top_100)))

    ports = set()
    for part in port_arg.split(","):
        part = part.strip()
        if not part:
            raise ValueError(f"Invalid empty entry in port specification: '{port_arg}'")
        if re.fullmatch(r"[0-9]+-[0-9]+", part):
            start_s, end_s = part.split("-", 1)
            start, end = int(start_s), int(end_s)
            _check_port(start)
            _check_port(end)
            if start > end:
                raise ValueError(f"Invalid port range (start > end): '{part}'")
            ports.update(range(start, end + 1))
        elif "-" in part:
            raise ValueError(f"Invalid port range: '{part}'")
        elif re.fullmatch(r"[0-9]+", part):
            ports.add(_check_port(int(part)))
        else:
            raise ValueError(f"Invalid port value: '{part}'")

    if not ports:
        raise ValueError("No valid ports were given.")
    return sorted(ports)


def _infer_report_format(output_path: Path, explicit_format: Optional[str]) -> str:
    if explicit_format:
        return explicit_format
    suffix = output_path.suffix.lower()
    if suffix == ".html":
        return "html"
    if suffix in {".md", ".markdown"}:
        return "markdown"
    return "json"


def _normalize_concurrency(value: int) -> int:
    if value < 1:
        raise ValueError("--concurrency must be at least 1")
    if value > MAX_CONCURRENCY:
        log_warn(
            f"Concurrency {value} exceeds the limit of {MAX_CONCURRENCY}; "
            f"using {MAX_CONCURRENCY}."
        )
        return MAX_CONCURRENCY
    return value


def build_cli_parser() -> argparse.ArgumentParser:
    """Builds the command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="WIRED RECON (ワイヤード・リコン)",
        description="WIRED RECON (ワイヤード・リコン): asynchronous network and web reconnaissance.",
        formatter_class=argparse.HelpFormatter,
    )
    parser.add_argument(
        "--man",
        action=ManualAction,
        help="Show detailed usage notes and examples",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {VERSION}",
        help="Show version and exit",
    )
    parser.add_argument(
        "--no-banner",
        action="store_true",
        help="Skip the startup animation and banner",
    )
    
    parser.add_argument(
        "-t", "--target",
        type=str,
        help="Target domain or IP address; prompted interactively if omitted",
    )
    
    # Scan modes
    mode_group = parser.add_argument_group("Scan Modes (Choose one or more)")
    mode_group.add_argument(
        "-a", "--all",
        action="store_true",
        help="Run all enumeration modules (Ports, Subdomains, Dirs, VHosts)",
    )
    mode_group.add_argument(
        "-p", "--ports",
        nargs="?",
        const="top20",
        type=str,
        help="Run TCP port scan. (e.g. 'top20', 'top100', '80,443,8080', '1-1024')",
    )
    mode_group.add_argument(
        "--subdomains",
        action="store_true",
        help="Run Subdomain enumeration (DNS Brute-force + crt.sh OSINT)",
    )
    mode_group.add_argument(
        "--dirs",
        action="store_true",
        help="Run HTTP directory and file fuzzing",
    )
    mode_group.add_argument(
        "--vhosts",
        action="store_true",
        help="Run Virtual Host (VHost) header fuzzing",
    )
    
    # Performance & Concurrency
    perf_group = parser.add_argument_group("Performance & Tuning")
    perf_group.add_argument(
        "-c", "--concurrency",
        type=int,
        default=100,
        help="Maximum concurrent async tasks / connections (1-1000; default: 100)",
    )
    perf_group.add_argument(
        "--timeout",
        type=float,
        default=3.0,
        help="Socket / DNS / HTTP connection timeout in seconds (default: 3.0)",
    )
    perf_group.add_argument(
        "--insecure",
        action="store_true",
        help="Allow self-signed or unverified TLS certificates in HTTP scans",
    )
    perf_group.add_argument(
        "--delay",
        type=float,
        default=0.0,
        help="Delay in seconds between HTTP requests (default: 0.0)",
    )
    perf_group.add_argument(
        "--retries",
        type=int,
        default=1,
        help="Retry attempts for transient HTTP errors (default: 1)",
    )
    
    # Wordlists
    wl_group = parser.add_argument_group("Wordlists")
    wl_group.add_argument(
        "--wordlist",
        type=str,
        help="Custom wordlist path (fallback for active fuzzing/subdomain modes without a specific override)",
    )
    wl_group.add_argument(
        "--subdomains-wordlist",
        type=str,
        help="Custom wordlist path for subdomain enumeration",
    )
    wl_group.add_argument(
        "--dirs-wordlist",
        type=str,
        help="Custom wordlist path for directory fuzzing",
    )
    wl_group.add_argument(
        "--vhosts-wordlist",
        type=str,
        help="Custom wordlist path for virtual host enumeration",
    )
    
    # Output
    out_group = parser.add_argument_group("Output & Reporting")
    out_group.add_argument(
        "-o", "--output",
        type=str,
        help="Path to save scan results (JSON by default; .html and .md infer their format)",
    )
    out_group.add_argument(
        "--format",
        choices=("json", "html", "markdown"),
        help="Output format (defaults to JSON or is inferred from the output extension)",
    )
    
    return parser


async def main_async() -> None:
    """Asynchronous entry point."""
    parser = build_cli_parser()
    args = parser.parse_args()

    if not args.no_banner:
        print_banner()
    try:
        args.concurrency = _normalize_concurrency(args.concurrency)
    except ValueError as exc:
        parser.error(str(exc))
    if args.timeout <= 0:
        parser.error("--timeout must be greater than 0")
    if args.delay < 0:
        parser.error("--delay must be greater than or equal to 0")
    if args.retries < 0:
        parser.error("--retries must be greater than or equal to 0")
    if args.format and not args.output:
        log_warn("--format was specified without --output/-o; no report file will be written.")

    if args.target is None:
        try:
            args.target = console.input(
                "[bold #8ab6d3]Target domain or IP (authorized only):[/] "
            ).strip()
        except EOFError:
            parser.error(
                "Target input is unavailable; pass --target in non-interactive runs."
            )
    if not args.target:
        parser.error("Target cannot be empty.")

    # Validate and parse target (extract host, scheme, optional port, and explicitness)
    try:
        target, scheme, http_port, explicit_http_target = parse_target_details(args.target)
    except ValueError as exc:
        log_error(str(exc))
        sys.exit(1)

    config = ReconConfig(
        target=target,
        scheme=scheme,
        http_port=http_port,
        explicit_http_target=explicit_http_target,
        concurrency_limit=args.concurrency,
        timeout=args.timeout,
        insecure=args.insecure,
        request_delay=args.delay,
        max_retries=args.retries,
    )

    # Determine which modes to run
    should_scan_ports = args.ports is not None or args.all or not (args.subdomains or args.dirs or args.vhosts)
    should_scan_subs = args.subdomains or args.all
    should_scan_dirs = args.dirs or args.all
    should_scan_vhosts = args.vhosts or args.all

    # Custom wordlist overrides (per-module overrides take precedence over --wordlist fallback)
    wordlist_modes = [
        ("subdomains", should_scan_subs, args.subdomains_wordlist, "subdomain_wordlist"),
        ("dirs", should_scan_dirs, args.dirs_wordlist, "dir_wordlist"),
        ("vhosts", should_scan_vhosts, args.vhosts_wordlist, "vhost_wordlist"),
    ]
    if args.wordlist:
        shared_modes = [
            mode_name for mode_name, is_active, specific, _ in wordlist_modes
            if is_active and not specific
        ]
        if len(shared_modes) > 1:
            log_warn(
                f"Using --wordlist for multiple active modes ({', '.join(shared_modes)}); "
                "consider --subdomains-wordlist, --dirs-wordlist, or --vhosts-wordlist."
            )
        custom_wl = Path(args.wordlist)
        if custom_wl.exists():
            config.subdomain_wordlist = custom_wl
            config.dir_wordlist = custom_wl
            config.vhost_wordlist = custom_wl
            log_info(f"Using custom wordlist: [bold #d6dbe2]{custom_wl}[/bold #d6dbe2]")
        else:
            log_warn(f"Specified wordlist '{args.wordlist}' not found! Using built-in defaults.")

    for mode_name, _is_active, specific_path, attr_name in wordlist_modes:
        if specific_path:
            specific_wl = Path(specific_path)
            if specific_wl.exists():
                setattr(config, attr_name, specific_wl)
                log_info(
                    f"Using custom {mode_name} wordlist: [bold #d6dbe2]{specific_wl}[/bold #d6dbe2]"
                )
            else:
                log_warn(
                    f"Specified {mode_name} wordlist '{specific_path}' not found! "
                    "Using fallback/default."
                )
    
    if should_scan_ports:
        port_spec = args.ports if args.ports else "top20"
        try:
            config.ports = parse_ports(port_spec)
        except ValueError as e:
            log_error(str(e))
            sys.exit(1)
        
    log_info(f"Target: [bold #d6dbe2]{config.target}[/bold #d6dbe2]")
    log_info(f"Concurrency Limit (Semaphore): [bold #d9bb6f]{config.concurrency_limit}[/bold #d9bb6f]")
    log_info(f"Network Timeout: [bold #d9bb6f]{config.timeout}s[/bold #d9bb6f]")
    
    active_modes = []
    if should_scan_ports:
        active_modes.append(f"Port Scan ({len(config.ports)} ports)")
    if should_scan_subs:
        active_modes.append("Subdomain Enumeration")
    if should_scan_dirs:
        active_modes.append("Directory Fuzzing")
    if should_scan_vhosts:
        active_modes.append("VHost Enumeration")
        
    log_info(f"Active Scan Modules: [bold #75c1c9]{', '.join(active_modes)}[/bold #75c1c9]")
    
    scan_results = {
        "target": config.target,
        "concurrency": config.concurrency_limit,
    }
    
    # Phase 2: Execute Port Scan
    if should_scan_ports:
        ports_result = await run_port_scan(config)
        scan_results["ports"] = [asdict(r) for r in ports_result]
        if not config.explicit_http_target:
            inferred = infer_http_target_from_ports(ports_result)
            if inferred is not None:
                inferred_scheme, inferred_port = inferred
                config.scheme = inferred_scheme
                default_port = 443 if inferred_scheme == "https" else 80
                config.http_port = None if inferred_port == default_port else inferred_port
                log_info(
                    f"Inferred HTTP target from open port {inferred_port}: "
                    f"[bold #d6dbe2]{config.get_http_base_url()}[/bold #d6dbe2]"
                )
        
    # Phase 3: Execute Subdomain Enumeration
    if should_scan_subs:
        if _is_ip_address(config.target):
            log_warn(
                f"Target '{config.target}' is an IP address; skipping subdomain enumeration."
            )
        else:
            subs_result = await run_subdomain_scan(config)
            scan_results["subdomains"] = [asdict(r) for r in subs_result]
        
    if should_scan_dirs:
        dirs_result = await run_dir_scan(config)
        scan_results["directories"] = [asdict(r) for r in dirs_result]
    if should_scan_vhosts:
        vhost_result = await run_vhost_scan(config)
        scan_results["vhosts"] = [asdict(r) for r in vhost_result]

    # Export already-collected results locally in the selected format.
    if args.output:
        out_path = Path(args.output)
        output_format = _infer_report_format(out_path, args.format)
        try:
            if output_format == "html":
                report = render_html_report(scan_results)
            elif output_format == "markdown":
                report = render_markdown_report(scan_results)
            else:
                report = json.dumps(scan_results, indent=2, ensure_ascii=False)
            out_path.write_text(report, encoding="utf-8")
            log_success(f"Results saved to: [bold #d6dbe2]{out_path.resolve()}[/bold #d6dbe2]")
        except OSError as e:
            log_error(f"Could not write results to '{out_path}': {e}")
            sys.exit(1)


def main() -> None:
    """CLI launcher with graceful keyboard interrupt handling."""
    try:
        asyncio.run(main_async())
    except KeyboardInterrupt:
        console.print("\n[bold #d9828b][!] Scan aborted by user (Ctrl+C). Cleaning up tasks...[/bold #d9828b]")
        sys.exit(0)


if __name__ == "__main__":
    main()
