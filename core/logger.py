"""
Logger and terminal output styling using Rich.
Provides standardized, color-coded logging and progress tracking.
Includes Windows CP1254/UTF-8 terminal compatibility.
"""
import sys
import time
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

# Shared rich console instance configured for clean output
console = Console(highlight=False)


def _animate_startup() -> None:
    if not console.is_terminal:
        return

    width, height = 34, 8
    rain_colors = ("#527d9d", "#739fbe", "#9fcbe4", "#d9f1ff")
    with Live(console=console, transient=True, refresh_per_second=14) as live:
        for frame_number in range(12):
            rain = [[("", 0) for _ in range(width)] for _ in range(height)]
            for column in range(width):
                head = (frame_number + column * 5) % (height + 4)
                for trail in range(4):
                    row = head - trail
                    if 0 <= row < height:
                        bit = "1" if (frame_number + column + trail) % 2 else "0"
                        rain[row][column] = (bit, 4 - trail)

            frame = Text.from_markup(
                "[bold #c6d5e9]PRESENT SCAN // PRESENT RECON "
                f"{'.' * (1 + frame_number % 3)}[/bold #c6d5e9]\n"
            )
            for row in rain:
                for bit, intensity in row:
                    frame.append(bit or " ", style=rain_colors[intensity - 1] if intensity else None)
                frame.append("\n")

            live.update(
                Panel(
                    frame,
                    border_style="#9bbbd0",
                    padding=(0, 1),
                    expand=False,
                )
            )
            time.sleep(0.09)


def print_banner() -> None:
    """Display the Wired Recon terminal banner."""
    _animate_startup()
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
    console.print(f"[bold blue][*][/bold blue] {message}")


def log_success(message: str) -> None:
    """Success / finding message [ + ]"""
    console.print(f"[bold green][+][/bold green] [green]{message}[/green]")


def log_warn(message: str) -> None:
    """Warning message [ ! ]"""
    console.print(f"[bold yellow][!][/bold yellow] [yellow]{message}[/yellow]")


def log_error(message: str) -> None:
    """Error message [ - ]"""
    console.print(f"[bold red][-][/bold red] [red]{message}[/red]")


def log_status(section_name: str) -> None:
    """Visual section separator"""
    console.print(f"\n[bold magenta]━━━ 🔍 {section_name.upper()} ━━━[/bold magenta]")


def create_table(title: str, columns: list[str]) -> Table:
    """Helper to create standardized rich tables."""
    table = Table(title=title, show_header=True, header_style="bold cyan", border_style="dim")
    for col in columns:
        table.add_column(col)
    return table
