import os
import re
from collections.abc import Callable
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

import pytest
import yaml

from threat_feed_aggregator.base_url import BaseUrl, read
from threat_feed_aggregator.passwords import Hash, hash_password, matches
from threat_feed_aggregator.proxies import TrustedProxies, read_proxies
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


# How the dashboard is guarded

PHRASE = "correct horse battery staple"


@pytest.fixture(scope="module")
def made() -> str:
    """The hash of the phrase, as `tfa hash-password` makes it."""
    return hash_password(PHRASE).text


def test_the_dashboard_asks_for_a_password_unless_it_is_told_otherwise() -> None:
    # An image that is run without the example file is locked, not open.
    assert load_settings().auth_mode == "password"
    assert Settings.model_fields["auth_mode"].default == "password"


@pytest.mark.parametrize("written", ["none", "NONE", "None"])
def test_the_login_can_be_switched_off(written: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TFA_AUTH_MODE", written)

    assert load_settings().auth_mode == "none"


@pytest.mark.parametrize("written", ["oidc", "off", "false", "0", "proxy mode"])
def test_a_mode_that_this_release_does_not_have_is_rejected(
    written: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TFA_AUTH_MODE", written)

    with pytest.raises(SettingsError) as error:
        load_settings()

    assert str(error.value) == "TFA_AUTH_MODE: Input should be 'password', 'proxy' or 'none'"


def test_there_is_no_hash_unless_one_is_given() -> None:
    assert load_settings().password_hash is None


def test_the_hash_comes_from_its_variable(made: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TFA_PASSWORD_HASH", made)

    known = load_settings().password_hash

    assert known == Hash(made)
    assert known is not None
    assert matches(known, PHRASE)


@pytest.mark.parametrize("ending", ["", "\n", "\r\n"])
def test_the_hash_comes_from_a_file_when_the_variable_names_one(
    ending: str, made: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # How Docker and Kubernetes hand a secret to a container.
    secret = tmp_path / "password_hash"
    secret.write_text(made + ending)
    monkeypatch.setenv("TFA_PASSWORD_HASH_FILE", str(secret))

    assert load_settings().password_hash == Hash(made)


def test_a_hash_given_twice_is_rejected(
    made: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    secret = tmp_path / "password_hash"
    secret.write_text(made)
    monkeypatch.setenv("TFA_PASSWORD_HASH", made)
    monkeypatch.setenv("TFA_PASSWORD_HASH_FILE", str(secret))

    with pytest.raises(SettingsError) as error:
        load_settings()

    assert str(error.value) == "TFA_PASSWORD_HASH_FILE: set this or TFA_PASSWORD_HASH, not both"


NO_HASH = (
    "not an Argon2id hash as `tfa hash-password` prints it. In .env the hash stands in "
    "single quotes: outside them Compose reads a $ as the start of a variable"
)


@pytest.mark.parametrize(
    ("written", "reason"),
    [
        # The password itself, where its hash belongs.
        ("hunter2-is-the-password", NO_HASH),
        # What Compose leaves of a hash that stands in .env without single quotes.
        ("=19=65536,t=3,p=4", NO_HASH),
        (
            "$argon2id$v=19$m=4096,t=3,p=1$aHVudGVyMmh1bnRlcjI$" + "h" * 43,
            "the memory cost is below 19 MiB",
        ),
        (
            "$argon2id$v=19$m=4194304,t=3,p=4$aHVudGVyMmh1bnRlcjI$" + "h" * 43,
            "the memory cost is above 256 MiB",
        ),
    ],
)
def test_a_hash_that_cannot_be_used_is_rejected_and_not_repeated(
    written: str, reason: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    secret = tmp_path / "password_hash"
    secret.write_text(written)
    for name, value in (("TFA_PASSWORD_HASH", written), ("TFA_PASSWORD_HASH_FILE", str(secret))):
        monkeypatch.delenv("TFA_PASSWORD_HASH", raising=False)
        monkeypatch.delenv("TFA_PASSWORD_HASH_FILE", raising=False)
        monkeypatch.setenv(name, value)

        with pytest.raises(SettingsError) as error:
            load_settings()

        message = str(error.value)
        assert message == f"{name}: {reason}"
        for part in ("hunter2", "aHVudGVy", "hhhh"):
            assert part not in message
        assert error.value.__cause__ is None
        assert error.value.__context__ is None or error.value.__suppress_context__


@pytest.mark.parametrize(
    ("make", "reason"),
    [
        (lambda path: None, "cannot read the file: No such file or directory"),
        (lambda path: path.mkdir(), "cannot read the file: Is a directory"),
        (lambda path: path.write_text(""), "the file is empty"),
        (lambda path: path.write_text("  \n"), "the file is empty"),
        (lambda path: path.write_bytes(b"\xff\xfe\xfd"), "the file is not text"),
        (lambda path: path.write_text("x" * 5000), "the file is too large to be a hash"),
    ],
)
def test_a_hash_file_that_cannot_be_used_is_rejected(
    make: Callable[[Path], object], reason: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    secret = tmp_path / "private-name-of-the-hash-file"
    make(secret)
    monkeypatch.setenv("TFA_PASSWORD_HASH_FILE", str(secret))

    with pytest.raises(SettingsError) as error:
        load_settings()

    assert str(error.value) == f"TFA_PASSWORD_HASH_FILE: {reason}"


def test_the_hash_is_not_shown_when_the_settings_are_printed(
    made: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TFA_PASSWORD_HASH", made)

    settings = load_settings()

    # Whoever holds the hash can guess at the password.
    for shown in (
        repr(settings),
        str(settings),
        repr(settings.password_hash),
        f"{settings.password_hash}",
        settings.model_dump_json(),
        repr(settings.model_dump()),
    ):
        assert made not in shown
        assert "argon2" not in shown


def test_an_empty_hash_variable_means_no_hash(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TFA_PASSWORD_HASH", "")
    monkeypatch.setenv("TFA_PASSWORD_HASH_FILE", "")

    assert load_settings().password_hash is None


def test_a_hash_may_be_set_while_the_login_is_off_and_missing_while_it_is_on(
    made: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Neither stops a role: without a hash the dashboard says itself what to do.
    assert load_settings().auth_mode == "password"
    assert load_settings().password_hash is None

    monkeypatch.setenv("TFA_AUTH_MODE", "none")
    monkeypatch.setenv("TFA_PASSWORD_HASH", made)

    assert load_settings().password_hash == Hash(made)


# The base URL

EXPOSED = (
    "TFA_BASE_URL: without a login the dashboard answers to this machine alone. "
    "Set TFA_AUTH_MODE=password, or leave TFA_BASE_URL out"
)


def test_there_is_no_base_url_unless_one_is_given() -> None:
    # The dashboard then answers to the names of this machine and to no other.
    assert load_settings().base_url is None
    assert Settings.model_fields["base_url"].default is None


@pytest.mark.parametrize(
    ("written", "origin"),
    [
        ("https://tfa.example.net", "https://tfa.example.net"),
        ("HTTPS://TFA.Example.NET:443/", "https://tfa.example.net"),
        ("  http://nas:8000  ", "http://nas:8000"),
    ],
)
def test_the_base_url_comes_from_its_variable(
    written: str, origin: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TFA_BASE_URL", written)

    base = load_settings().base_url

    assert isinstance(base, BaseUrl)
    assert base.origin == origin


@pytest.mark.parametrize(
    ("written", "reason"),
    [
        ("tfa.example.net", "an address of the dashboard starts with http:// or https://"),
        (
            "https://reader:hunter2@tfa.example.net",
            "an address of the dashboard names no user and no password",
        ),
        (
            "https://tfa.example.net/hunter2",
            "the dashboard cannot live under a path: the address ends after the host and its port",
        ),
        (
            "https://tfa.example.net?token=hunter2",
            "an address of the dashboard has no ? and no # in it",
        ),
        (
            "https://hunter2_.example.net",
            "the host is not a name of plain letters, digits, hyphens and dots, or an address",
        ),
        ("https://tfa.example.net:hunter2", "the port is not a number from 1 to 65535"),
    ],
)
def test_a_base_url_that_cannot_be_used_is_rejected_and_not_repeated(
    written: str, reason: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TFA_BASE_URL", written)

    with pytest.raises(SettingsError) as error:
        load_settings()

    message = str(error.value)
    assert message == f"TFA_BASE_URL: {reason}"
    assert "hunter2" not in message
    assert error.value.__cause__ is None
    assert error.value.__context__ is None or error.value.__suppress_context__


@pytest.mark.parametrize(
    "written",
    [
        # Values that the reader of the environment takes for JSON before they are checked.
        '{"scheme": "https", "host": "tfa.example.net/tfa", "port": null}',
        '{"scheme": "https", "host": "tfa.example.net", "port": null}',
        '{"scheme": "https", "host": "TFA.example.net", "port": 443}',
        '["https://tfa.example.net"]',
        "123",
        "true",
        "{}",
    ],
)
def test_a_base_url_is_an_address_and_not_its_parts(
    written: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TFA_BASE_URL", written)

    with pytest.raises(SettingsError) as error:
        load_settings()

    assert str(error.value) == (
        "TFA_BASE_URL: an address of the dashboard starts with http:// or https://"
    )


def test_an_empty_base_url_variable_means_no_base_url(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TFA_BASE_URL", "")

    assert load_settings().base_url is None


@pytest.mark.parametrize(
    "written",
    [
        "https://tfa.example.net",
        "http://nas:8000",
        "http://192.168.1.10:8000",
        "https://[2001:db8::1]",
        # They lead to this machine, and are not the names it answers to without being told.
        "http://127.0.0.2:8000",
        "http://tfa.localhost",
    ],
)
@pytest.mark.parametrize("mode", ["none", "NONE"])
def test_without_a_login_the_dashboard_is_given_no_name_beyond_this_machine(
    mode: str, written: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TFA_AUTH_MODE", mode)
    monkeypatch.setenv("TFA_BASE_URL", written)

    with pytest.raises(SettingsError) as error:
        load_settings()

    assert str(error.value) == EXPOSED


@pytest.mark.parametrize(
    "written",
    [
        "http://localhost:8000",
        "http://127.0.0.1:8000",
        "http://[::1]:8000",
        "https://localhost:8443",
    ],
)
def test_without_a_login_the_base_url_may_be_a_name_of_this_machine(
    written: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TFA_AUTH_MODE", "none")
    monkeypatch.setenv("TFA_BASE_URL", written)

    assert load_settings().base_url == read(written)


def test_with_the_login_the_base_url_may_be_any_name(
    made: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TFA_BASE_URL", "https://tfa.example.net")

    # Without a password too: the dashboard is locked then, and shows nothing.
    assert load_settings().base_url == read("https://tfa.example.net")

    monkeypatch.setenv("TFA_PASSWORD_HASH", made)

    assert load_settings().base_url == read("https://tfa.example.net")


def test_a_base_url_that_cannot_be_read_is_said_before_what_it_would_open(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("TFA_AUTH_MODE", "none")
    monkeypatch.setenv("TFA_BASE_URL", "tfa.example.net")

    with pytest.raises(SettingsError) as error:
        load_settings()

    assert str(error.value) == (
        "TFA_BASE_URL: an address of the dashboard starts with http:// or https://"
    )


# The proxy mode

PROXY_MODE = {
    "TFA_AUTH_MODE": "proxy",
    "TFA_TRUSTED_PROXIES": "172.18.0.5",
    "TFA_PROXY_USER_HEADER": "Remote-User",
    "TFA_PROXY_USERS": "alice",
}
NEEDS = {
    "TFA_TRUSTED_PROXIES": (
        "TFA_TRUSTED_PROXIES: TFA_AUTH_MODE=proxy needs the addresses of the proxy: what it "
        "says of the reader is taken from them alone"
    ),
    "TFA_PROXY_USER_HEADER": (
        "TFA_PROXY_USER_HEADER: TFA_AUTH_MODE=proxy needs the name of the header in which "
        "the proxy names the reader"
    ),
    "TFA_PROXY_USERS": (
        "TFA_PROXY_USERS: TFA_AUTH_MODE=proxy needs the names of the readers that are let "
        "in, as the proxy writes them"
    ),
}


def set_all(monkeypatch: pytest.MonkeyPatch, values: dict[str, str]) -> None:
    for name, value in values.items():
        monkeypatch.setenv(name, value)


@pytest.mark.parametrize("written", ["proxy", "PROXY", "Proxy"])
def test_a_proxy_in_front_can_say_who_the_reader_is(
    written: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    set_all(monkeypatch, PROXY_MODE | {"TFA_AUTH_MODE": written})

    settings = load_settings()

    assert settings.auth_mode == "proxy"
    assert settings.trusted_proxies == read_proxies("172.18.0.5")
    # In small letters, as a server names the headers of a request.
    assert settings.proxy_user_header == "remote-user"
    assert settings.proxy_users == frozenset({"alice"})


def test_nothing_is_said_of_a_proxy_unless_it_is_set() -> None:
    settings = load_settings()

    # No address is trusted, no header is read and nobody is named.
    assert settings.trusted_proxies == TrustedProxies()
    assert settings.proxy_user_header is None
    assert settings.proxy_users == frozenset()


def test_the_addresses_and_the_names_are_lists(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TFA_TRUSTED_PROXIES", " 172.18.0.5, 10.0.0.0/8 fd00:1::/64 ")
    monkeypatch.setenv("TFA_PROXY_USERS", "alice, bob@example.com carol")

    settings = load_settings()

    assert settings.trusted_proxies == read_proxies("172.18.0.5, 10.0.0.0/8, fd00:1::/64")
    assert settings.proxy_users == frozenset({"alice", "bob@example.com", "carol"})


@pytest.mark.parametrize("missing", sorted(NEEDS))
def test_the_proxy_mode_is_whole_or_it_does_not_start(
    missing: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    set_all(monkeypatch, PROXY_MODE)
    monkeypatch.delenv(missing)

    with pytest.raises(SettingsError) as error:
        load_settings()

    assert str(error.value) == NEEDS[missing]


def test_everything_that_the_proxy_mode_lacks_is_said_at_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("TFA_AUTH_MODE", "proxy")

    with pytest.raises(SettingsError) as error:
        load_settings()

    assert str(error.value) == "\n".join(
        NEEDS[name] for name in ("TFA_TRUSTED_PROXIES", "TFA_PROXY_USER_HEADER", "TFA_PROXY_USERS")
    )


@pytest.mark.parametrize("empty", sorted(NEEDS))
def test_an_empty_variable_of_the_proxy_mode_is_one_that_is_not_set(
    empty: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    set_all(monkeypatch, PROXY_MODE | {empty: ""})

    with pytest.raises(SettingsError) as error:
        load_settings()

    assert str(error.value) == NEEDS[empty]


@pytest.mark.parametrize(
    ("name", "written", "reason"),
    [
        (
            "TFA_TRUSTED_PROXIES",
            "172.18.0.5, hunter2.internal",
            "an entry is neither an address nor a network, such as 172.18.0.5 or 172.18.0.0/16",
        ),
        (
            "TFA_TRUSTED_PROXIES",
            "0.0.0.0/0",
            "a network of every address trusts whoever reaches the port: name the addresses "
            "of the proxy",
        ),
        # Values that are JSON, which the reader of the environment would take apart.
        (
            "TFA_TRUSTED_PROXIES",
            '["172.18.0.5"]',
            "an entry is neither an address nor a network, such as 172.18.0.5 or 172.18.0.0/16",
        ),
        (
            "TFA_TRUSTED_PROXIES",
            '{"networks": ["0.0.0.0/0"]}',
            "an entry is neither an address nor a network, such as 172.18.0.5 or 172.18.0.0/16",
        ),
        (
            "TFA_PROXY_USER_HEADER",
            "Remote-User: hunter2",
            "the name of a header is letters, digits and hyphens, such as Remote-User",
        ),
        (
            "TFA_PROXY_USERS",
            "alice, hunter2\u00e9",
            "a name is one word of plain letters, digits and signs, of 254 characters at most",
        ),
    ],
)
@pytest.mark.parametrize("mode", ["proxy", "password", "none"])
def test_a_value_of_the_proxy_mode_that_cannot_be_used_is_rejected_and_not_repeated(
    mode: str, name: str, written: str, reason: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # In every mode: a value that is wrong is said, whether or not it is used.
    set_all(monkeypatch, PROXY_MODE | {"TFA_AUTH_MODE": mode, name: written})

    with pytest.raises(SettingsError) as error:
        load_settings()

    message = str(error.value)
    assert message == f"{name}: {reason}"
    assert "hunter2" not in message
    assert error.value.__cause__ is None
    assert error.value.__context__ is None or error.value.__suppress_context__


@pytest.mark.parametrize("mode", ["password", "none"])
def test_what_is_said_of_a_proxy_stops_no_other_mode(
    mode: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # With the login, the addresses of the proxy say where an attempt to sign in comes
    # from. The header and the names are read in the proxy mode alone.
    set_all(monkeypatch, PROXY_MODE | {"TFA_AUTH_MODE": mode})

    settings = load_settings()

    assert settings.auth_mode == mode
    assert settings.trusted_proxies == read_proxies("172.18.0.5")


def test_the_proxy_mode_is_a_login_for_a_name_beyond_this_machine(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    set_all(monkeypatch, PROXY_MODE | {"TFA_BASE_URL": "https://tfa.example.net"})

    assert load_settings().base_url == read("https://tfa.example.net")


def test_a_proxy_mode_that_is_not_whole_is_said_before_the_base_url(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    set_all(monkeypatch, PROXY_MODE | {"TFA_BASE_URL": "https://tfa.example.net"})
    monkeypatch.delenv("TFA_PROXY_USERS")

    with pytest.raises(SettingsError) as error:
        load_settings()

    assert str(error.value) == NEEDS["TFA_PROXY_USERS"]


# The files that the quick start copies and runs

ROOT = Path(__file__).parent.parent


def documented() -> set[str]:
    """Every setting that `.env.example` names, set there or left as a comment."""
    return set(re.findall(r"^#? ?(TFA_[A-Z_]+)=", (ROOT / ".env.example").read_text(), re.M))


def passed_to(role: str) -> set[str]:
    """The settings that `compose.yaml` hands to a role."""
    services = yaml.safe_load((ROOT / "compose.yaml").read_text())["services"]
    return {name for name in services[role]["environment"] if name.startswith("TFA_")}


def test_every_setting_of_the_example_file_is_one_that_a_role_reads() -> None:
    fields = {f"TFA_{name.upper()}" for name in Settings.model_fields}

    assert documented() <= fields
    assert {
        "TFA_AUTH_MODE",
        "TFA_BASE_URL",
        "TFA_PASSWORD_HASH",
        "TFA_NVD_API_KEY",
        "TFA_TRUSTED_PROXIES",
        "TFA_PROXY_USER_HEADER",
        "TFA_PROXY_USERS",
    } <= documented()


def test_every_setting_of_the_example_file_reaches_a_role() -> None:
    # A setting that Compose hands to nobody would be read by nobody, and say nothing.
    everyone = passed_to("migrate") | passed_to("worker") | passed_to("web")

    assert documented() <= everyone


def test_a_secret_goes_to_the_one_role_that_needs_it() -> None:
    key = {"TFA_NVD_API_KEY", "TFA_NVD_API_KEY_FILE"}
    # With the hash, what says how the dashboard is reached: no other role has a use for it.
    login = {
        "TFA_AUTH_MODE",
        "TFA_BASE_URL",
        "TFA_PASSWORD_HASH",
        "TFA_PASSWORD_HASH_FILE",
        "TFA_TRUSTED_PROXIES",
        "TFA_PROXY_USER_HEADER",
        "TFA_PROXY_USERS",
    }

    assert key <= passed_to("worker")
    assert login <= passed_to("web")
    # The dashboard never has the key of NVD, and the worker never the hash of the password.
    assert not key & (passed_to("web") | passed_to("migrate"))
    assert not login & (passed_to("worker") | passed_to("migrate"))


def test_no_role_is_given_the_env_file_whole() -> None:
    services = yaml.safe_load((ROOT / "compose.yaml").read_text())["services"]

    for name, service in services.items():
        assert "env_file" not in service, name


def test_every_setting_is_handed_on_as_it_is_set_or_left_empty() -> None:
    services = yaml.safe_load((ROOT / "compose.yaml").read_text())["services"]

    for service in services.values():
        for name, value in service["environment"].items():
            # Empty means the default: a role is never given a value of Compose's own.
            assert value == f"${{{name}:-}}"


def test_the_quick_start_is_a_dashboard_without_a_login() -> None:
    # One command, for a dashboard that only this machine reaches. The program itself asks
    # for a password: the example file is where the login is switched off.
    assert "\nTFA_AUTH_MODE=none\n" in (ROOT / ".env.example").read_text()
    assert Settings.model_fields["auth_mode"].default == "password"


def test_the_quick_start_names_no_base_url() -> None:
    # It has no login, so another name would stop the dashboard at its start.
    example = (ROOT / ".env.example").read_text()

    assert re.search(r"^# TFA_BASE_URL=", example, re.M)
    assert not re.search(r"^TFA_BASE_URL=", example, re.M)


def test_the_quick_start_trusts_no_proxy() -> None:
    example = (ROOT / ".env.example").read_text()

    for name in ("TFA_TRUSTED_PROXIES", "TFA_PROXY_USER_HEADER", "TFA_PROXY_USERS"):
        assert re.search(rf"^# {name}=", example, re.M), name
        assert not re.search(rf"^{name}=", example, re.M), name


def test_the_dashboard_is_published_on_this_machine_alone() -> None:
    # A base URL changes which names are answered, and not who can reach the port.
    services = yaml.safe_load((ROOT / "compose.yaml").read_text())["services"]

    assert services["web"]["ports"] == ["127.0.0.1:8000:8000"]
    for name in ("migrate", "worker"):
        assert "ports" not in services[name], name


def test_the_configuration_is_mounted_into_the_worker_alone() -> None:
    services = yaml.safe_load((ROOT / "compose.yaml").read_text())["services"]

    def targets(role: str) -> set[str]:
        mounts = services[role]["volumes"]
        return {
            mount["target"] if isinstance(mount, dict) else mount.split(":")[1] for mount in mounts
        }

    assert targets("worker") == {"/data", "/config"}
    assert targets("web") == {"/data"}
    assert targets("migrate") == {"/data"}


# The deployment guide

GUIDE = ROOT / "docs" / "deployment.md"


def blocks(language: str) -> list[str]:
    """The blocks of the guide that are marked as that language, in order."""
    return re.findall(rf"^```{language}\n(.*?)^```$", GUIDE.read_text(), re.M | re.S)


def env_of(block: str) -> dict[str, str]:
    """The settings that a fragment of `.env` in the guide sets."""
    lines = [line for line in block.splitlines() if line and not line.startswith("#")]
    return {name: value.strip("'") for name, _, value in (line.partition("=") for line in lines)}


def test_the_readme_leads_to_the_guide() -> None:
    assert "(docs/deployment.md)" in (ROOT / "README.md").read_text()
    assert GUIDE.is_file()


def test_every_setting_that_the_guide_names_is_one_that_a_role_reads() -> None:
    named = set(re.findall(r"\bTFA_[A-Z_]+\b", GUIDE.read_text()))
    fields = {f"TFA_{name.upper()}" for name in Settings.model_fields}

    assert named <= fields
    assert {
        "TFA_AUTH_MODE",
        "TFA_BASE_URL",
        "TFA_PASSWORD_HASH",
        "TFA_TRUSTED_PROXIES",
        "TFA_PROXY_USER_HEADER",
        "TFA_PROXY_USERS",
    } <= named


def test_the_settings_that_the_guide_gives_for_each_way_start_a_role(
    made: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    fragments = [env_of(block) for block in blocks("dotenv")]

    assert {fragment["TFA_AUTH_MODE"] for fragment in fragments} == {"none", "password", "proxy"}
    for fragment in fragments:
        for name in list(os.environ):
            if name.startswith("TFA_") and name != "TFA_DATA_DIR":
                monkeypatch.delenv(name)
        for name, value in fragment.items():
            # The guide leaves the hash to the command that makes it.
            monkeypatch.setenv(name, made if name == "TFA_PASSWORD_HASH" else value)

        settings = load_settings()

        assert settings.auth_mode == fragment["TFA_AUTH_MODE"]
        if settings.auth_mode != "none":
            # A way from other devices: under a name of its own with TLS, and behind a
            # proxy that the dashboard knows by its address.
            assert settings.base_url is not None
            assert settings.base_url.secure
            assert not settings.base_url.local
            assert len(settings.trusted_proxies.networks) == 1


def test_in_the_guide_the_proxy_has_the_one_address_that_the_dashboard_trusts() -> None:
    overrides = [yaml.safe_load(block) for block in blocks("yaml")]
    with_proxy = [override for override in overrides if "proxy" in override.get("services", {})]
    trusted = {
        fragment["TFA_TRUSTED_PROXIES"]
        for fragment in map(env_of, blocks("dotenv"))
        if "TFA_TRUSTED_PROXIES" in fragment
    }

    assert len(with_proxy) == 2
    for override in with_proxy:
        proxy = override["services"]["proxy"]
        address = IPv4Address(proxy["networks"]["default"]["ipv4_address"])
        [pool] = override["networks"]["default"]["ipam"]["config"]
        subnet, handed_out = IPv4Network(pool["subnet"]), IPv4Network(pool["ip_range"])
        # A fixed address of the network, outside what Compose hands out by itself, or
        # another container could be given it first.
        assert address in subnet
        assert address not in handed_out
        assert handed_out.subnet_of(subnet)
        assert trusted == {str(address)}
        # The proxy is what is published, and the dashboard stays where compose.yaml
        # puts it.
        assert proxy["ports"] == ["443:443", "80:80"]
        assert "web" not in override["services"]


def test_the_compose_fragments_of_the_guide_name_services_that_there_are() -> None:
    services = yaml.safe_load((ROOT / "compose.yaml").read_text())["services"]

    for block in blocks("yaml"):
        override = yaml.safe_load(block)
        for name, service in override.get("services", {}).items():
            for other in service.get("depends_on", []):
                assert other in services or other in override["services"], (name, other)
