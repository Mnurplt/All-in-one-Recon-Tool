"""
Logger and terminal output styling using Rich.
Provides standardized, color-coded logging and progress tracking.
Includes Windows CP1254/UTF-8 terminal compatibility.
"""
import hashlib
import os
import sys
import tempfile
import time
from pathlib import Path
from typing import Optional
from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

# Ensure UTF-8 output on Windows consoles to prevent charmap/CP1254 UnicodeEncodeErrors
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

# Shared Rich console instance configured for clean output
console = Console(highlight=False)


def _animate_startup() -> None:
    if not console.is_terminal:
        return

    width, height = console.size
    width = max(1, width)
    height = max(1, height)
    trail_length = 6
    stream_spacing = 12
    rain_colors = ("#527d9d", "#739fbe", "#9fcbe4", "#d9f1ff")
    with Live(
        console=console,
        transient=True,
        refresh_per_second=14,
        screen=True,
    ) as live:
        for frame_number in range(16):
            rain = [[(" ", 0) for _ in range(width)] for _ in range(height)]
            for column in range(width):
                stream_count = (
                    height + trail_length + stream_spacing - 1
                ) // stream_spacing
                for stream in range(stream_count):
                    head = (
                        stream * stream_spacing + column * 7 + frame_number * 2
                    ) % (height + trail_length)
                    for trail in range(trail_length):
                        row = head - trail
                        if 0 <= row < height:
                            bit = "1" if (frame_number + column + stream + trail) % 2 else "0"
                            intensity = trail_length - trail
                            if intensity > rain[row][column][1]:
                                rain[row][column] = (bit, intensity)

            frame = Text()
            for row_index, row in enumerate(rain):
                frame.append(
                    "".join(bit for bit, _intensity in row),
                    style=rain_colors[(frame_number + row_index) % len(rain_colors)],
                )
                if row_index < height - 1:
                    frame.append("\n")
            live.update(frame)
            time.sleep(0.09)


def _startup_animation_marker() -> Path:
    session_id = next(
        (
            os.environ[name]
            for name in (
                "WT_SESSION",
                "TERM_SESSION_ID",
                "TMUX_PANE",
                "WEZTERM_PANE",
                "KITTY_WINDOW_ID",
            )
            if os.environ.get(name)
        ),
        "",
    )
    if not session_id and os.name == "nt":
        import ctypes

        console_handle = ctypes.windll.kernel32.GetConsoleWindow()
        if console_handle:
            session_id = f"windows-console-{console_handle}"
    if not session_id and hasattr(os, "getsid"):
        session_id = f"process-session-{os.getsid(0)}"
    if not session_id:
        session_id = f"parent-{os.getppid()}"

    session_hash = hashlib.sha256(session_id.encode("utf-8")).hexdigest()[:20]
    return Path(tempfile.gettempdir()) / "wired-recon" / f"startup-{session_hash}"


def _animate_startup_once() -> None:
    if not console.is_terminal:
        return

    marker = _startup_animation_marker()
    try:
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.touch(exist_ok=False)
    except FileExistsError:
        return
    except OSError as exc:
        console.print(
            f"[#d9bb6f]Could not save first-run animation state: {exc}[/#d9bb6f]"
        )

    _animate_startup()


def print_banner() -> None:
    """Display the Wired Recon terminal banner."""
    _animate_startup_once()
    banner = (
        "[bold #c7e4f2]WIRED RECON[/bold #c7e4f2]\n"
        "[bold #c3cae8]ワイヤード・リコン[/bold #c3cae8]\n\n"
        "[bold #c6d5e9]PRESENT SCAN[/bold #c6d5e9] "
        "[dim #aeb9d5]//[/dim #aeb9d5] "
        "[bold #c6d5e9]PRESENT RECON[/bold #c6d5e9]"
    )
    panel = Panel(
        Text.from_markup(banner),
        subtitle="[dim #a2b9cb]NETWORK SURFACE MAPPING[/dim #a2b9cb]",
        border_style="#9bbbd0",
        padding=(0, 1),
        expand=False,
    )
    console.print(panel)



def log_info(message: str) -> None:
    """Informational message [ * ]"""
    console.print(f"[bold #8ab6d3][*][/bold #8ab6d3] {message}")


def log_success(message: str) -> None:
    """Success / finding message [ + ]"""
    console.print(
        f"[bold #83bd93][+][/bold #83bd93] [#83bd93]{message}[/#83bd93]"
    )


def log_warn(message: str) -> None:
    """Warning message [ ! ]"""
    console.print(
        f"[bold #d9bb6f][!][/bold #d9bb6f] [#d9bb6f]{message}[/#d9bb6f]"
    )


def log_error(message: str) -> None:
    """Error message [ - ]"""
    console.print(
        f"[bold #d9828b][-][/bold #d9828b] [#d9828b]{message}[/#d9828b]"
    )


def log_status(section_name: str) -> None:
    """Visual section separator"""
    console.print(
        f"\n[bold #d79cc7]━━━ 🔍 {section_name.upper()} ━━━[/bold #d79cc7]"
    )


def create_table(title: str, columns: list[str]) -> Table:
    """Helper to create standardized rich tables."""
    table = Table(
        title=title,
        show_header=True,
        header_style="bold #75c1c9",
        border_style="#77828c",
    )
    for col in columns:
        table.add_column(col)
    return table
