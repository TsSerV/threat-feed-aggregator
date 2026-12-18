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
