import json
from pathlib import Path
from typing import Any

import pytest

from threat_feed_aggregator import __version__
from threat_feed_aggregator.cli import ROLES, main


def test_help_lists_every_role(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(["--help"])

    assert exit_info.value.code == 0
    out = capsys.readouterr().out
    for role in ROLES:
        assert role in out


def log_lines(capsys: pytest.CaptureFixture[str]) -> list[dict[str, Any]]:
    return [json.loads(line) for line in capsys.readouterr().err.splitlines()]


def test_migrate_creates_the_database(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["migrate"]) == 0
    assert (tmp_path / "tfa.db").is_file()
    assert log_lines(capsys)[-1]["event"] == "database is up to date"


def test_a_role_that_fails_logs_one_line_and_exits_with_1(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "tfa.db").write_text("this is not a database, however long it goes on")

    assert main(["migrate"]) == 1
    line = log_lines(capsys)[-1]
    assert line["event"] == "role failed"
    assert line["level"] == "error"
    assert "file is not a database" in line["exception"]


@pytest.mark.parametrize("role", ["web", "worker"])
def test_each_role_starts_and_exits_cleanly(role: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert main([role]) == 0
    line = json.loads(capsys.readouterr().err)
    assert line["role"] == role
    assert line["event"] == "not implemented yet"


def test_a_role_uses_the_settings(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("TFA_LOG_LEVEL", "error")

    assert main(["worker"]) == 0
    assert capsys.readouterr().err == ""


def test_a_wrong_setting_stops_the_role_with_a_clear_message(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("TFA_LOG_LEVEL", "loud")

    assert main(["worker"]) == 2
    err = capsys.readouterr().err
    assert "TFA_LOG_LEVEL" in err
    assert "Traceback" not in err


def test_version_works_with_wrong_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TFA_LOG_LEVEL", "loud")

    with pytest.raises(SystemExit) as exit_info:
        main(["--version"])

    assert exit_info.value.code == 0


def test_a_role_is_required(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exit_info:
        main([])

    assert exit_info.value.code == 2
    assert "required" in capsys.readouterr().err


def test_unknown_role_is_rejected(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(["scheduler"])

    assert exit_info.value.code == 2
    assert "invalid choice" in capsys.readouterr().err


def test_version_is_reported(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(["--version"])

    assert exit_info.value.code == 0
    assert __version__ in capsys.readouterr().out
