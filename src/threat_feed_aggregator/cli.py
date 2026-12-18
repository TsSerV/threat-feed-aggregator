"""The `tfa` command. One image runs as three roles, each started by its own subcommand."""

import argparse
import sys
from collections.abc import Callable, Sequence
from typing import NamedTuple

import structlog

from threat_feed_aggregator import __version__, worker
from threat_feed_aggregator.database import migrate
from threat_feed_aggregator.logs import configure_logging
from threat_feed_aggregator.settings import Settings, SettingsError, load_settings
from threat_feed_aggregator.sources import SourcesError

log = structlog.stdlib.get_logger()


class Role(NamedTuple):
    help: str
    run: Callable[[Settings], None]


def not_implemented(_settings: Settings) -> None:
    """Stands in for a role that arrives in a later change."""
    log.warning("not implemented yet")


ROLES: dict[str, Role] = {
    "migrate": Role("Apply database migrations, then exit.", migrate),
    "worker": Role("Fetch, normalise and score items from the configured sources.", worker.run),
    "web": Role("Serve the dashboard.", not_implemented),
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tfa",
        description="Security news and advisories, ranked against your stack.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
    for name, role in ROLES.items():
        commands.add_parser(name, help=role.help, description=role.help)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        settings = load_settings()
    except SettingsError as error:
        # Logging is not set up yet: how to set it up is one of the settings.
        print(f"tfa: invalid settings\n{error}", file=sys.stderr)
        return 2
    configure_logging(settings, role=args.command)
    try:
        ROLES[args.command].run(settings)
    except SourcesError as error:
        # The operator's mistake, like a wrong setting: say what to fix, without a traceback.
        log.error("sources file rejected", file=str(error.path), problems=error.problems)
        return 2
    except Exception:
        # Python would print a bare traceback, outside the log format.
        log.exception("role failed")
        return 1
    return 0
