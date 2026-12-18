"""Structured logging: every line, from this package or from a library, in one format.

Log an event name and keyword fields, not a formatted sentence:

    log = structlog.stdlib.get_logger()
    log.info("source polled", source="cert-ua", items=3)

Never log the stack profile, credentials or session IDs. Text from a feed may be logged: both
formats escape control characters, so it cannot forge a line or drive the reader's terminal.
"""

import logging
import sys

import structlog
from structlog.typing import EventDict, Processor, WrappedLogger

from threat_feed_aggregator.settings import Settings


def configure_logging(settings: Settings, role: str) -> None:
    """Send all logs of this process to stderr. stdout is left to the output of commands."""

    def add_role(_logger: WrappedLogger, _method: str, event: EventDict) -> EventDict:
        event["role"] = role
        return event

    common: list[Processor] = [
        structlog.stdlib.add_logger_name,
        structlog.stdlib.add_log_level,
        structlog.processors.TimeStamper(fmt="iso", utc=True),
        add_role,
    ]
    # structlog hands its events to the standard library, where they meet the records of
    # uvicorn, SQLAlchemy and the rest. One handler then renders both.
    structlog.configure(
        processors=[
            structlog.stdlib.filter_by_level,
            *common,
            structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
        ],
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
    )

    render: list[Processor]
    if settings.log_format == "json":
        # Escapes everything outside ASCII.
        render = [structlog.processors.JSONRenderer()]
    else:
        render = [
            escape_control_characters,
            structlog.dev.ConsoleRenderer(colors=sys.stderr.isatty()),
        ]

    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(
        structlog.stdlib.ProcessorFormatter(
            foreign_pre_chain=common,
            processors=[
                structlog.stdlib.ProcessorFormatter.remove_processors_meta,
                # A plain traceback. The structured ones include local variables, and those
                # can hold secrets.
                structlog.processors.format_exc_info,
                *render,
            ],
        )
    )
    logging.basicConfig(level=settings.log_level.upper(), handlers=[handler], force=True)
    # The HTTP library logs every request with its full address at level info, and more at
    # debug. The address of a feed can carry a token, so only its warnings get through.
    for name in ("httpx", "httpcore"):
        logging.getLogger(name).setLevel(logging.WARNING)


def escape_control_characters(_logger: WrappedLogger, _method: str, event: EventDict) -> EventDict:
    """Make every string printable, for a format that writes strings as they are."""
    for key, value in event.items():
        if isinstance(value, str):
            # A traceback keeps its line breaks, or it could not be read.
            allowed = "\n" if key == "exception" else ""
            event[key] = "".join(
                char
                if char.isprintable() or char in allowed
                else char.encode("unicode_escape").decode("ascii")
                for char in value
            )
    return event
