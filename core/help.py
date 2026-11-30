"""CLI version and extended help text."""
import argparse
import sys
from typing import TextIO


VERSION = "1.0.0"

_MANUAL = """
PORT SPECIFICATION
  -p / --ports accepts top20, top100, comma-separated ports, and inclusive
  ranges. Examples: --ports 80,443, --ports 8000-8100.

OUTPUT
  -o / --output writes results collected by the selected scan modules.
  The format defaults to JSON, or is inferred from .html, .md, or .markdown.
  --format can explicitly select json, html, or markdown. HTML and Markdown
  exports are rendered locally from collected results.

EXAMPLES
  python recon.py --help
  python recon.py --man
  python recon.py -t example.com --ports 80,443 -o report.json
  python recon.py -t example.com --dirs --format markdown -o report.md

AUTHORIZED USE
  Run active scans only against systems you own or are explicitly authorized
  to assess. You are responsible for complying with applicable laws and
  service policies.
"""


def format_manual(parser: argparse.ArgumentParser) -> str:
    """Return normal CLI help followed by practical usage notes."""
    return parser.format_help() + _MANUAL


def print_manual(parser: argparse.ArgumentParser, file: TextIO = sys.stdout) -> None:
    """Print the extended manual and exit successfully."""
    parser._print_message(format_manual(parser), file)
    parser.exit()


class ManualAction(argparse.Action):
    """Argparse action that displays the extended manual without scan arguments."""

    def __init__(self, option_strings, dest=argparse.SUPPRESS, default=argparse.SUPPRESS, **kwargs):
        super().__init__(
            option_strings,
            dest,
            nargs=0,
            default=default,
            **kwargs,
        )

    def __call__(self, parser, namespace, values, option_string=None):
        print_manual(parser)
