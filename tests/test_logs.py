import asyncio
import ipaddress
import json
import logging
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
import structlog

from threat_feed_aggregator.fetcher import Address, fetch
from threat_feed_aggregator.logs import configure_logging
from threat_feed_aggregator.settings import LogFormat, LogLevel, Settings


def configure(log_level: LogLevel = "info", log_format: LogFormat = "json") -> None:
    configure_logging(Settings(log_level=log_level, log_format=log_format), role="worker")


def json_lines(capsys: pytest.CaptureFixture[str]) -> list[dict[str, Any]]:
    captured = capsys.readouterr()
    assert captured.out == ""  # stdout is for the output of commands
    return [json.loads(line) for line in captured.err.splitlines()]


def test_an_event_is_one_json_object(capsys: pytest.CaptureFixture[str]) -> None:
    configure()

    structlog.stdlib.get_logger("tfa.test").info("source polled", source="cert-ua", items=3)

    [line] = json_lines(capsys)
    timestamp = datetime.fromisoformat(line.pop("timestamp"))
    assert timestamp.tzinfo == UTC
    assert line == {
        "event": "source polled",
        "level": "info",
        "logger": "tfa.test",
        "role": "worker",
        "source": "cert-ua",
        "items": 3,
    }


def test_library_logs_take_the_same_form(capsys: pytest.CaptureFixture[str]) -> None:
    configure()

    logging.getLogger("uvicorn.error").warning("listening on %s", "127.0.0.1")

    [line] = json_lines(capsys)
    assert line.keys() == {"event", "level", "logger", "role", "timestamp"}
    assert line["event"] == "listening on 127.0.0.1"
    assert line["level"] == "warning"
    assert line["logger"] == "uvicorn.error"
    assert line["role"] == "worker"


def test_events_below_the_level_are_dropped(capsys: pytest.CaptureFixture[str]) -> None:
    configure(log_level="warning")

    structlog.stdlib.get_logger().info("quiet")
    logging.getLogger("library").info("quiet")
    structlog.stdlib.get_logger().warning("heard")

    assert [line["event"] for line in json_lines(capsys)] == ["heard"]


def test_configuring_twice_does_not_repeat_lines(capsys: pytest.CaptureFixture[str]) -> None:
    configure()
    configure()

    structlog.stdlib.get_logger().info("once")

    assert len(json_lines(capsys)) == 1


@pytest.mark.parametrize("log_format", ["json", "console"])
def test_hostile_text_cannot_forge_a_line_or_control_the_terminal(
    log_format: LogFormat, capsys: pytest.CaptureFixture[str]
) -> None:
    configure(log_format=log_format)
    hostile = "title\n2026-01-01 forged\r\x1b[2J\x9b31m‮gnp.exe"

    structlog.stdlib.get_logger().info("item stored", title=hostile)
    logging.getLogger("library").info("item %s", hostile)

    lines = capsys.readouterr().err.split("\n")
    assert len(lines) == 3  # two events and the end of the last line
    assert all(line.isprintable() for line in lines)
    assert "forged" in lines[0]


@pytest.mark.parametrize("log_format", ["json", "console"])
def test_a_traceback_is_logged_without_local_variables(
    log_format: LogFormat, capsys: pytest.CaptureFixture[str]
) -> None:
    configure(log_format=log_format)
    secret = "-".join(["hunter", "2"])

    try:
        raise ValueError("bad feed\x1b[2J")
    except ValueError:
        structlog.stdlib.get_logger().exception("poll failed")
        logging.getLogger("library").exception("poll failed")

    err = capsys.readouterr().err
    assert err.count("Traceback (most recent call last)") == 2
    assert err.count("ValueError: bad feed") == 2
    assert "\x1b" not in err
    assert secret not in err


def test_console_lines_are_readable(capsys: pytest.CaptureFixture[str]) -> None:
    configure(log_format="console")

    structlog.stdlib.get_logger().info("source polled", source="cert-ua")

    err = capsys.readouterr().err
    assert "source polled" in err
    assert "source=cert-ua" in err
    assert "role=worker" in err


def test_alembic_says_which_migration_it_runs_and_not_what_it_says_at_every_start(
    capsys: pytest.CaptureFixture[str],
) -> None:
    configure(log_level="debug")
    alembic = logging.getLogger("alembic.runtime.migration")

    alembic.info("Context impl %s.", "SQLiteImpl")
    alembic.info("Will assume %s DDL.", "transactional")
    alembic.info("Running %s", "upgrade 0001 -> 0002, add a column")
    alembic.debug("a detail that was asked for")
    alembic.warning("something worth knowing")

    # Only the two lines of every start are left out, whatever the level of the log.
    assert [line["event"] for line in json_lines(capsys)] == [
        "Running upgrade 0001 -> 0002, add a column",
        "a detail that was asked for",
        "something worth knowing",
    ]


def test_the_http_library_does_not_log_the_addresses_it_fetches(
    capsys: pytest.CaptureFixture[str],
) -> None:
    # httpx logs every request with its full address at level info, and httpcore says more at
    # debug. The address of a feed can carry a token.
    configure(log_level="debug")

    async def no_dns(_host: str, _port: int) -> list[Address]:
        return [ipaddress.ip_address("93.184.216.34")]

    async def get() -> None:
        transport = httpx.MockTransport(lambda _request: httpx.Response(304))
        await fetch(
            "https://feeds.example.com/feed?key=hunter2",
            headers={"apiKey": "correct-horse"},
            resolve=no_dns,
            transport=transport,
        )
        logging.getLogger("httpx").warning("something worth knowing")

    asyncio.run(get())

    lines = json_lines(capsys)
    assert [line["event"] for line in lines if line["logger"] == "httpx"] == [
        "something worth knowing"
    ]
    assert "hunter2" not in repr(lines)
    # Nor a key that is sent in a header.
    assert "correct-horse" not in repr(lines)
    assert not [line for line in lines if line["logger"].startswith("httpcore")]
