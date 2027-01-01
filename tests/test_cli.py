import getpass
import io
import json
import sys
from pathlib import Path
from typing import Any

import pytest

from threat_feed_aggregator import __version__, web, worker
from threat_feed_aggregator.cli import ROLES, main
from threat_feed_aggregator.passwords import matches, read_hash
from threat_feed_aggregator.settings import load_settings


def test_help_lists_every_role(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(["--help"])

    assert exit_info.value.code == 0
    out = capsys.readouterr().out
    for command in [*ROLES, "health", "hash-password"]:
        assert command in out


def log_lines(capsys: pytest.CaptureFixture[str]) -> list[dict[str, Any]]:
    return [json.loads(line) for line in capsys.readouterr().err.splitlines()]


def test_migrate_creates_the_database(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["migrate"]) == 0
    assert (tmp_path / "tfa.db").is_file()
    assert log_lines(capsys)[-1]["event"] == "database is up to date"


def test_migrate_says_which_migrations_it_runs_and_nothing_of_alembic_itself(
    capsys: pytest.CaptureFixture[str],
) -> None:
    migrations = Path(web.__file__).parent / "migrations" / "versions"

    assert main(["migrate"]) == 0

    events = [line["event"] for line in log_lines(capsys)]
    running = [event for event in events if event.startswith("Running upgrade ")]
    # One line for each migration, then the word that all went well, and no other line:
    # what Alembic says of itself at every start is not there.
    assert len(running) == len(list(migrations.glob("[0-9]*.py"))) > 0
    assert events == [*running, "database is up to date"]


def test_migrate_says_one_line_where_there_is_nothing_to_migrate(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["migrate"]) == 0
    capsys.readouterr()

    assert main(["migrate"]) == 0

    assert [line["event"] for line in log_lines(capsys)] == ["database is up to date"]


def test_a_role_that_fails_logs_one_line_and_exits_with_1(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "tfa.db").write_text("this is not a database, however long it goes on")

    assert main(["migrate"]) == 1
    line = log_lines(capsys)[-1]
    assert line["event"] == "role failed"
    assert line["level"] == "error"
    assert "file is not a database" in line["exception"]


def test_the_worker_can_run_one_round(capsys: pytest.CaptureFixture[str]) -> None:
    main(["migrate"])
    capsys.readouterr()

    assert main(["worker", "--once"]) == 0
    loaded, profile, *failed, deleted = log_lines(capsys)
    assert loaded["event"] == "sources loaded"
    assert loaded["role"] == "worker"
    # The example profile: how much it holds, and nothing of what.
    assert (profile["event"], profile["products"], profile["muted_keywords"]) == (
        "profile loaded",
        6,
        0,
    )
    assert set(profile) == {
        "event",
        "level",
        "logger",
        "muted_keywords",
        "products",
        "role",
        "timestamp",
    }
    # conftest.py switches the network off, and a source that fails is not a role that fails.
    # All but NVD fail: with no item stored, there is no CVE to ask it about.
    assert len(failed) == loaded["enabled"] - 1 > 0
    assert "nvd" not in {line["source"] for line in failed}
    assert {line["event"] for line in failed} == {"source failed"}
    assert {line["reason"] for line in failed} == {"the network is off in tests"}
    # One round makes the pass over the items that are too old to keep.
    assert (deleted["event"], deleted["deleted"]) == ("old items deleted", 0)


def test_health_tells_whether_the_worker_is_alive(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["health", "worker"]) == 1
    assert capsys.readouterr().err == "tfa: the worker is not running, or it is stuck\n"

    (load_settings().data_dir / worker.HEARTBEAT_FILE).touch()

    assert main(["health", "worker"]) == 0
    assert capsys.readouterr().err == ""


def test_health_is_asked_about_a_role(capsys: pytest.CaptureFixture[str]) -> None:
    for arguments in (["health"], ["health", "migrate"], ["health", "everything"]):
        with pytest.raises(SystemExit) as exit_info:
            main(arguments)
        assert exit_info.value.code == 2
    capsys.readouterr()


def test_only_the_worker_runs_one_round() -> None:
    for role in ("migrate", "web"):
        with pytest.raises(SystemExit) as exit_info:
            main([role, "--once"])
        assert exit_info.value.code == 2


def test_a_rejected_sources_file_stops_the_worker_with_the_problems(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("TFA_CONFIG_DIR", str(tmp_path))
    (tmp_path / "sources.yaml").write_text("- id: Not An Id\n")

    assert main(["worker"]) == 2
    [line] = log_lines(capsys)
    assert line["event"] == "sources file rejected"
    assert line["level"] == "error"
    assert line["file"] == str(tmp_path / "sources.yaml")
    assert "source 1 url: required" in line["problems"]
    assert "exception" not in line


def test_a_rejected_profile_stops_the_worker_with_the_problems(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("TFA_CONFIG_DIR", str(tmp_path))
    (tmp_path / "sources.yaml").write_text("[]")
    (tmp_path / "profile.yaml").write_text("products:\n  - name: hunter2\n    cpe: hunter2\n")

    assert main(["worker", "--once"]) == 2
    loaded, line = log_lines(capsys)
    assert loaded["event"] == "sources loaded"
    assert line["event"] == "profile rejected"
    assert line["level"] == "error"
    assert line["file"] == str(tmp_path / "profile.yaml")
    assert line["problems"] == ["product 1 cpe: should be a list"]
    assert "exception" not in line
    # The file is the operator's stack. Nothing of it is in what was printed.
    assert "hunter2" not in json.dumps([loaded, line])


def test_only_the_worker_needs_the_configuration(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("TFA_CONFIG_DIR", str(tmp_path / "missing"))

    assert main(["migrate"]) == 0
    web.create_app(load_settings()).state.engine.dispose()


def test_a_role_uses_the_settings(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    main(["migrate"])
    capsys.readouterr()
    monkeypatch.setenv("TFA_LOG_LEVEL", "error")

    assert main(["worker", "--once"]) == 0
    assert capsys.readouterr().err == ""


def test_a_wrong_setting_stops_the_role_with_a_clear_message(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("TFA_LOG_LEVEL", "loud")

    assert main(["worker"]) == 2
    err = capsys.readouterr().err
    assert "TFA_LOG_LEVEL" in err
    assert "Traceback" not in err


def test_a_dashboard_without_a_login_is_not_started_under_another_name(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("TFA_AUTH_MODE", "none")
    monkeypatch.setenv("TFA_BASE_URL", "https://tfa.example.net")
    monkeypatch.setattr(web, "run", lambda _settings: pytest.fail("the dashboard was started"))

    assert main(["web"]) == 2
    err = capsys.readouterr().err
    assert err == (
        "tfa: invalid settings\n"
        "TFA_BASE_URL: without a login the dashboard answers to this machine alone. "
        "Set TFA_AUTH_MODE=password, or leave TFA_BASE_URL out\n"
    )
    # What is wrong is said in the words of the settings, and the address is not repeated.
    assert "tfa.example.net" not in err


def test_a_proxy_mode_that_is_not_whole_is_not_started(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("TFA_AUTH_MODE", "proxy")
    monkeypatch.setenv("TFA_TRUSTED_PROXIES", "172.18.0.5")
    monkeypatch.setenv("TFA_PROXY_USER_HEADER", "Remote-User")
    monkeypatch.setattr(web, "run", lambda _settings: pytest.fail("the dashboard was started"))

    assert main(["web"]) == 2
    assert capsys.readouterr().err == (
        "tfa: invalid settings\n"
        "TFA_PROXY_USERS: TFA_AUTH_MODE=proxy needs the names of the readers that are let "
        "in, as the proxy writes them\n"
    )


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


# tfa hash-password

PHRASE = "correct horse battery staple"


class Terminal:
    """Stands in for the terminal: answers each question in turn, and keeps what was asked."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, *answers: str | BaseException) -> None:
        self.asked: list[str] = []
        self._answers = list(answers)
        monkeypatch.setattr(getpass, "getpass", self)
        # Nothing is piped in: the command is run by someone at a keyboard.
        keyboard = io.StringIO()
        monkeypatch.setattr(keyboard, "isatty", lambda: True)
        monkeypatch.setattr(sys, "stdin", keyboard)

    def __call__(self, prompt: str) -> str:
        self.asked.append(prompt)
        answer = self._answers.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        return answer


def piped(monkeypatch: pytest.MonkeyPatch, text: str) -> None:
    """Put a text on standard input, as a pipe or a file does."""
    monkeypatch.setattr(sys, "stdin", io.StringIO(text))

    def no_question(_prompt: str) -> str:
        raise AssertionError("nothing is asked when the password is piped in")

    monkeypatch.setattr(getpass, "getpass", no_question)


def test_a_password_typed_twice_gives_the_line_for_the_env_file(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    terminal = Terminal(monkeypatch, PHRASE, PHRASE)

    assert main(["hash-password"]) == 0

    out, err = capsys.readouterr()
    # One line, in single quotes: outside them Compose reads a $ as the start of a variable.
    assert out.startswith("TFA_PASSWORD_HASH='$argon2id$v=19$m=65536,t=3,p=4$")
    assert out.endswith("'\n")
    assert out.count("\n") == 1
    assert matches(read_hash(out.removeprefix("TFA_PASSWORD_HASH='").removesuffix("'\n")), PHRASE)
    # Asked without an echo, which is what getpass does, and nothing else is said.
    assert terminal.asked == ["Password: ", "Again: "]
    assert err == ""
    assert PHRASE not in out


def test_two_entries_that_differ_give_no_hash(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    Terminal(monkeypatch, PHRASE, PHRASE + "!")

    assert main(["hash-password"]) == 2

    out, err = capsys.readouterr()
    assert out == ""
    assert err == "tfa: the two entries differ\n"


def test_a_password_that_cannot_be_used_is_refused_before_it_is_typed_again(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    terminal = Terminal(monkeypatch, "hunter2")

    assert main(["hash-password"]) == 2

    out, err = capsys.readouterr()
    assert out == ""
    assert err == "tfa: a password has at least 12 characters\n"
    assert terminal.asked == ["Password: "]


@pytest.mark.parametrize("ending", ["\n", "\r\n", ""])
def test_the_password_is_read_from_standard_input_when_told_to(
    ending: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    piped(monkeypatch, PHRASE + ending)

    assert main(["hash-password", "--stdin"]) == 0

    out, err = capsys.readouterr()
    assert matches(read_hash(out.removeprefix("TFA_PASSWORD_HASH='").removesuffix("'\n")), PHRASE)
    assert err == ""


def test_a_space_at_either_end_of_a_piped_password_is_part_of_it(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    piped(monkeypatch, f" {PHRASE} \n")

    assert main(["hash-password", "--stdin", "--bare"]) == 0

    made = read_hash(capsys.readouterr().out)
    assert matches(made, f" {PHRASE} ")
    assert not matches(made, PHRASE)


@pytest.mark.parametrize("text", [f"{PHRASE}\n{PHRASE}\n", f"{PHRASE}\n\n", f"\n{PHRASE}\n"])
def test_more_than_one_line_on_standard_input_is_refused(
    text: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    piped(monkeypatch, text)

    assert main(["hash-password", "--stdin"]) == 2

    out, err = capsys.readouterr()
    assert out == ""
    assert err == "tfa: standard input holds more than one line, and a password is one line\n"


@pytest.mark.parametrize(
    ("text", "problem"),
    [
        ("", "a password has at least 12 characters"),
        ("hunter2\n", "a password has at least 12 characters"),
        ("a" * 1025, "a password has at most 1,024 characters"),
        # Far more than a password, and not read to its end.
        ("a" * 5_000_000, "a password has at most 1,024 characters"),
        (
            "correct horse\tbattery staple",
            "a password holds no control character, such as a line break or a tab",
        ),
    ],
)
def test_a_piped_password_that_cannot_be_used_is_refused(
    text: str, problem: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    piped(monkeypatch, text)

    assert main(["hash-password", "--stdin"]) == 2

    out, err = capsys.readouterr()
    assert out == ""
    assert err == f"tfa: {problem}\n"


def test_standard_input_is_read_up_to_a_limit_however_much_it_holds(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    class Endless(io.StringIO):
        """A pipe that never ends, such as `yes`."""

        def read(self, size: int | None = -1) -> str:
            if size is None or size < 0:
                raise AssertionError("standard input was read without a limit")
            return "a" * size

    monkeypatch.setattr(sys, "stdin", Endless())

    assert main(["hash-password", "--stdin"]) == 2

    assert capsys.readouterr().err == "tfa: a password has at most 1,024 characters\n"


def test_without_a_terminal_the_password_is_not_asked_for(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Piped in, and the command was not told so. Asking would read it with an echo.
    piped(monkeypatch, PHRASE + "\n")

    assert main(["hash-password"]) == 2

    out, err = capsys.readouterr()
    assert out == ""
    assert err == (
        "tfa: there is no terminal to ask for the password on. "
        "To read it from standard input, add --stdin\n"
    )


def test_the_hash_alone_is_printed_for_a_file(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    Terminal(monkeypatch, PHRASE, PHRASE)

    assert main(["hash-password", "--bare"]) == 0

    out = capsys.readouterr().out
    assert out.startswith("$argon2id$v=19$")
    assert out.endswith("\n")
    assert "'" not in out
    assert matches(read_hash(out), PHRASE)


@pytest.mark.parametrize(
    "answers",
    [
        ("hunter2",),
        ("hunter2 and more", "hunter2 and less"),
        ("hunter2 and a\ttab",),
    ],
)
def test_a_password_is_in_nothing_that_the_command_says(
    answers: tuple[str, ...], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    Terminal(monkeypatch, *answers)

    assert main(["hash-password"]) == 2

    out, err = capsys.readouterr()
    assert "hunter2" not in out + err


def test_the_command_needs_no_settings_and_writes_no_log(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # A hash can be made anywhere: without a data folder, and whatever else is set wrongly.
    monkeypatch.setenv("TFA_DATA_DIR", "/no/such/folder")
    monkeypatch.setenv("TFA_LOG_LEVEL", "loud")
    Terminal(monkeypatch, PHRASE, PHRASE)

    assert main(["hash-password"]) == 0

    out, err = capsys.readouterr()
    assert out.startswith("TFA_PASSWORD_HASH='")
    assert err == ""


def test_a_question_that_is_left_without_an_answer_gives_no_hash(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The terminal was closed, or Ctrl+D was pressed.
    Terminal(monkeypatch, EOFError())

    assert main(["hash-password"]) == 2

    out, err = capsys.readouterr()
    assert out == ""
    assert err == "\ntfa: no password was entered\n"


def test_ctrl_c_at_the_question_ends_the_command_without_a_traceback(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    Terminal(monkeypatch, PHRASE, KeyboardInterrupt())

    # 130 is what a shell reports for a command that Ctrl+C ended.
    assert main(["hash-password"]) == 130

    out, err = capsys.readouterr()
    assert out == ""
    assert err == "\ntfa: no password was entered\n"
    assert PHRASE not in err


def test_the_password_is_never_an_argument_of_the_command(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # It would stand in the history of the shell and in the list of processes.
    Terminal(monkeypatch, PHRASE, PHRASE)

    with pytest.raises(SystemExit) as exit_info:
        main(["hash-password", PHRASE])

    assert exit_info.value.code == 2
    assert capsys.readouterr().out == ""
