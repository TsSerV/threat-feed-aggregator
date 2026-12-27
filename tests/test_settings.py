from collections.abc import Callable
from pathlib import Path

import pytest

from threat_feed_aggregator.settings import Settings, SettingsError, load_settings


def test_defaults_suit_a_container() -> None:
    settings = load_settings()

    assert settings.log_level == "info"
    assert settings.log_format == "json"
    assert Settings.model_fields["data_dir"].default == Path("/data")
    assert Settings.model_fields["config_dir"].default == Path("/config")


@pytest.mark.parametrize("set_explicitly", [True, False])
def test_the_data_directory_must_exist(
    set_explicitly: bool, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    if set_explicitly:
        monkeypatch.setenv("TFA_DATA_DIR", str(tmp_path / "missing"))
    else:
        monkeypatch.delenv("TFA_DATA_DIR")
        monkeypatch.setattr(Path, "is_dir", lambda _path: False)

    with pytest.raises(SettingsError, match="TFA_DATA_DIR"):
        load_settings()


def test_the_configuration_folder_may_be_missing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # Only the worker gets it, and the worker reports a missing file itself.
    monkeypatch.setenv("TFA_CONFIG_DIR", str(tmp_path / "missing"))

    assert load_settings().config_dir == tmp_path / "missing"


def test_values_come_from_prefixed_environment_variables(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TFA_LOG_LEVEL", "debug")
    monkeypatch.setenv("TFA_LOG_FORMAT", "console")
    monkeypatch.setenv("LOG_LEVEL", "error")

    settings = load_settings()

    assert settings.log_level == "debug"
    assert settings.log_format == "console"


def test_values_are_accepted_in_any_case(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TFA_LOG_LEVEL", "WARNING")

    assert load_settings().log_level == "warning"


def test_an_empty_variable_means_the_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TFA_LOG_LEVEL", "")

    assert load_settings().log_level == "info"


def test_a_dotenv_file_is_not_read(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    (tmp_path / ".env").write_text("TFA_LOG_LEVEL=debug\n")
    monkeypatch.chdir(tmp_path)

    assert load_settings().log_level == "info"


def test_an_error_names_every_wrong_variable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TFA_LOG_LEVEL", "loud")
    monkeypatch.setenv("TFA_LOG_FORMAT", "xml")

    with pytest.raises(SettingsError) as error:
        load_settings()

    message = str(error.value)
    assert "TFA_LOG_LEVEL" in message
    assert "'debug'" in message
    assert "TFA_LOG_FORMAT" in message


def test_an_error_does_not_repeat_the_value(monkeypatch: pytest.MonkeyPatch) -> None:
    # A secret pasted into the wrong variable must not end up in the output.
    monkeypatch.setenv("TFA_LOG_LEVEL", "hunter2")

    with pytest.raises(SettingsError) as error:
        load_settings()

    assert "hunter2" not in str(error.value)
    assert error.value.__cause__ is None
    assert error.value.__suppress_context__


# The NVD API key

# The shape of a key of NVD, and plain enough that no scanner for secrets takes it for one.
KEY = "11111111-2222-4333-8444-555555555555"


def test_there_is_no_nvd_key_unless_one_is_given() -> None:
    assert load_settings().nvd_api_key is None


def test_the_nvd_key_comes_from_its_variable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TFA_NVD_API_KEY", KEY)

    key = load_settings().nvd_api_key

    assert key is not None
    assert key.get_secret_value() == KEY


def test_the_nvd_key_comes_from_a_file_when_the_variable_names_one(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # How Docker and Kubernetes hand a secret to a container.
    secret = tmp_path / "nvd_api_key"
    secret.write_text(f"{KEY}\n")
    monkeypatch.setenv("TFA_NVD_API_KEY_FILE", str(secret))

    key = load_settings().nvd_api_key

    assert key is not None
    assert key.get_secret_value() == KEY


@pytest.mark.parametrize("written", [f"  {KEY}  ", f"{KEY}\n", f"\t{KEY}\r\n"])
def test_space_around_the_key_is_not_part_of_it(
    written: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("TFA_NVD_API_KEY", written)
    assert load_settings().nvd_api_key.get_secret_value() == KEY  # type: ignore[union-attr]  # set above

    secret = tmp_path / "key"
    secret.write_text(written)
    monkeypatch.delenv("TFA_NVD_API_KEY")
    monkeypatch.setenv("TFA_NVD_API_KEY_FILE", str(secret))
    assert load_settings().nvd_api_key.get_secret_value() == KEY  # type: ignore[union-attr]  # set above


def test_the_key_is_not_shown_when_the_settings_are_printed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("TFA_NVD_API_KEY", KEY)

    settings = load_settings()

    for shown in (
        repr(settings),
        str(settings),
        repr(settings.nvd_api_key),
        f"{settings.nvd_api_key}",
    ):
        assert KEY not in shown
    assert KEY not in settings.model_dump_json()
    assert KEY not in repr(settings.model_dump())


@pytest.mark.parametrize(
    "key", ["two words", "line\nbreak", "ключ", "null\x00byte", "tab\tinside", "x" * 201]
)
def test_a_key_that_cannot_be_sent_in_a_header_is_rejected(
    key: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    secret = tmp_path / "key"
    secret.write_text(key)
    for name, value in (("TFA_NVD_API_KEY", key), ("TFA_NVD_API_KEY_FILE", str(secret))):
        monkeypatch.delenv("TFA_NVD_API_KEY", raising=False)
        monkeypatch.delenv("TFA_NVD_API_KEY_FILE", raising=False)
        if "\x00" in value:
            continue  # an environment variable cannot hold a null byte, a file can
        monkeypatch.setenv(name, value)

        with pytest.raises(SettingsError) as error:
            load_settings()

        message = str(error.value)
        assert message.startswith(f"{name}: ")
        # The value is a secret, or nearly one, and neither is it kept with the error.
        assert key not in message
        assert error.value.__cause__ is None
        assert error.value.__context__ is None or error.value.__suppress_context__


def test_a_key_given_twice_is_rejected(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    secret = tmp_path / "key"
    secret.write_text("another-key")
    monkeypatch.setenv("TFA_NVD_API_KEY", KEY)
    monkeypatch.setenv("TFA_NVD_API_KEY_FILE", str(secret))

    with pytest.raises(SettingsError) as error:
        load_settings()

    assert str(error.value) == "TFA_NVD_API_KEY_FILE: set this or TFA_NVD_API_KEY, not both"


@pytest.mark.parametrize(
    ("make", "reason"),
    [
        (lambda path: None, "cannot read the file: No such file or directory"),
        (lambda path: path.mkdir(), "cannot read the file: Is a directory"),
        (lambda path: path.write_text(""), "the file is empty"),
        (lambda path: path.write_text("  \n"), "the file is empty"),
        (lambda path: path.write_bytes(b"\xff\xfe\xfd"), "the file is not text"),
        (lambda path: path.write_text("x" * 5000), "the file is too large to be a key"),
    ],
)
def test_a_key_file_that_cannot_be_used_is_rejected(
    make: Callable[[Path], object], reason: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    secret = tmp_path / "private-name-of-the-key-file"
    make(secret)
    monkeypatch.setenv("TFA_NVD_API_KEY_FILE", str(secret))

    with pytest.raises(SettingsError) as error:
        load_settings()

    # Where the file is can say something about the machine, and is not repeated either.
    assert str(error.value) == f"TFA_NVD_API_KEY_FILE: {reason}"


def test_an_empty_key_variable_means_no_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TFA_NVD_API_KEY", "")
    monkeypatch.setenv("TFA_NVD_API_KEY_FILE", "")

    assert load_settings().nvd_api_key is None
