import json
import logging
from datetime import UTC, datetime
from typing import Any

import pytest
import structlog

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
