"""The `tfa` command. One image runs as three roles, each started by its own subcommand."""

import argparse
import sys
from collections.abc import Sequence

from threat_feed_aggregator import __version__

ROLES: dict[str, str] = {
    "migrate": "Apply database migrations, then exit.",
    "worker": "Fetch, normalise and score items from the configured sources.",
    "web": "Serve the dashboard.",
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tfa",
        description="Security news and advisories, ranked against your stack.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
    for name, help_text in ROLES.items():
        commands.add_parser(name, help=help_text, description=help_text)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    # The roles arrive in later changes. Until then each one starts, reports and exits cleanly.
    print(f"tfa {args.command}: not implemented yet", file=sys.stderr)
    return 0
