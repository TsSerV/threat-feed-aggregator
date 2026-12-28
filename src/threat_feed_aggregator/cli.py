"""The `tfa` command. One image runs as three roles, each started by its own subcommand."""

import argparse
import sys
from collections.abc import Callable, Sequence
from typing import NamedTuple

import structlog

from threat_feed_aggregator import __version__, web, worker
from threat_feed_aggregator.database import migrate
from threat_feed_aggregator.logs import configure_logging
from threat_feed_aggregator.profile import ProfileError
from threat_feed_aggregator.settings import Settings, SettingsError, load_settings
from threat_feed_aggregator.sources import SourcesError

log = structlog.stdlib.get_logger()


class Role(NamedTuple):
    help: str
    run: Callable[[Settings, argparse.Namespace], None]


def run_migrate(settings: Settings, _options: argparse.Namespace) -> None:
    migrate(settings)


def run_worker(settings: Settings, options: argparse.Namespace) -> None:
    worker.run(settings, once=options.once)


def run_web(settings: Settings, _options: argparse.Namespace) -> None:
    web.run(settings)


ROLES: dict[str, Role] = {
    "migrate": Role("Apply database migrations, then exit.", run_migrate),
    "worker": Role("Fetch, normalise and score items from the configured sources.", run_worker),
    "web": Role("Serve the dashboard.", run_web),
}

# What `tfa health` can ask about: a role that keeps running, and how to tell it is alive.
HEALTH: dict[str, Callable[[Settings], bool]] = {"worker": worker.is_alive}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tfa",
        description="Security news and advisories, ranked against your stack.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
    roles = {
        name: commands.add_parser(name, help=role.help, description=role.help)
        for name, role in ROLES.items()
    }
    roles["worker"].add_argument(
        "--once",
        action="store_true",
        help="Poll the sources that are due once, then exit.",
    )
    health_help = "Exit with 0 if a running role is healthy. For a container health check."
    health = commands.add_parser("health", help=health_help, description=health_help)
    health.add_argument("role", choices=sorted(HEALTH))
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        settings = load_settings()
    except SettingsError as error:
        # Logging is not set up yet: how to set it up is one of the settings.
        print(f"tfa: invalid settings\n{error}", file=sys.stderr)
        return 2
    if args.command == "health":
        if HEALTH[args.role](settings):
            return 0
        print(f"tfa: the {args.role} is not running, or it is stuck", file=sys.stderr)
        return 1
    configure_logging(settings, role=args.command)
    try:
        ROLES[args.command].run(settings, args)
    except SourcesError as error:
        # The operator's mistake, like a wrong setting: say what to fix, without a traceback.
        log.error("sources file rejected", file=str(error.path), problems=error.problems)
        return 2
    except ProfileError as error:
        # The same. The problems name places in the file and repeat nothing of it.
        log.error("profile rejected", file=str(error.path), problems=error.problems)
        return 2
    except Exception:
        # Python would print a bare traceback, outside the log format.
        log.exception("role failed")
        return 1
    return 0
