"""The `tfa` command. One image runs as three roles, each started by its own subcommand.

Two more subcommands start no role: `health`, which a container asks about one, and
`hash-password`, which makes the hash of a password for the operator to put into `.env`.
"""

import argparse
import getpass
import sys
from collections.abc import Callable, Sequence
from typing import NamedTuple

import structlog

from threat_feed_aggregator import __version__, passwords, web, worker
from threat_feed_aggregator.database import migrate
from threat_feed_aggregator.logs import configure_logging
from threat_feed_aggregator.profile import ProfileError
from threat_feed_aggregator.settings import ENV_PREFIX, Settings, SettingsError, load_settings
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

# The variable in which the operator gives the hash of the password. `tfa hash-password`
# prints the line that sets it.
PASSWORD_HASH = f"{ENV_PREFIX}PASSWORD_HASH"
# How much of standard input is read for a password: far more than the longest one.
MAX_PIPED = 64 * 1024


class NoPassword(Exception):
    """There is no password to hash. The message says why, and nothing of what was typed."""


def hash_password(*, from_stdin: bool, bare: bool) -> int:
    """Print the hash of a password that is typed or piped in, and return the exit code.

    The hash is all that goes to standard output, so it can be led into a file. The
    password goes nowhere: it is no argument of the command, which would put it into the
    history of the shell and the list of processes, and no message repeats it.
    """
    try:
        password = _piped_password() if from_stdin else _typed_password()
        made = passwords.hash_password(password)
    except (NoPassword, passwords.Unusable) as problem:
        print(f"tfa: {problem}", file=sys.stderr)
        return 2
    except (EOFError, KeyboardInterrupt) as stopped:
        # The line break ends the line of the question, which was left without an answer.
        print("\ntfa: no password was entered", file=sys.stderr)
        # 130 is what a shell reports for a command that Ctrl+C ended.
        return 130 if isinstance(stopped, KeyboardInterrupt) else 2
    # In single quotes: outside them Compose reads a $ in .env as the start of a variable,
    # and what is left of the hash is no hash.
    print(made.text if bare else f"{PASSWORD_HASH}='{made.text}'")
    return 0


def _typed_password() -> str:
    """Ask for the password twice, without showing it."""
    if not sys.stdin.isatty():
        # getpass would read a pipe as well, and show what it reads.
        raise NoPassword(
            "there is no terminal to ask for the password on. "
            "To read it from standard input, add --stdin"
        )
    first = getpass.getpass("Password: ")
    # Said now, and not after it was typed a second time.
    passwords.check_password(first)
    if getpass.getpass("Again: ") != first:
        raise NoPassword("the two entries differ")
    return first


def _piped_password() -> str:
    """The one line that standard input holds, without the line break that ends it."""
    line = sys.stdin.read(MAX_PIPED).removesuffix("\n").removesuffix("\r")
    if "\n" in line:
        raise NoPassword("standard input holds more than one line, and a password is one line")
    return line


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
    hash_help = f"Make the hash of a password, for {PASSWORD_HASH} in .env."
    hashing = commands.add_parser(
        "hash-password",
        help=hash_help,
        description=f"{hash_help} The password is asked for twice and is not shown.",
    )
    hashing.add_argument(
        "--stdin",
        action="store_true",
        help="Read the password from standard input, as one line, and ask nothing.",
    )
    hashing.add_argument(
        "--bare",
        action="store_true",
        help="Print the hash alone, without the name of the variable: what a file holds.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "hash-password":
        # Before the settings are read: a hash can be made anywhere, whatever is set.
        return hash_password(from_stdin=args.stdin, bare=args.bare)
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
