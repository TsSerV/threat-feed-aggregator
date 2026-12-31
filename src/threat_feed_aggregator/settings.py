"""Settings, read from TFA_ environment variables when a role starts.

What to collect and how to rank it is not here: that is config/sources.yaml and
config/profile.yaml. A setting is added together with the code that uses it.
"""

import re
from collections.abc import Callable
from pathlib import Path
from typing import Annotated, Literal

from pydantic import (
    AfterValidator,
    BeforeValidator,
    DirectoryPath,
    Field,
    SecretStr,
    ValidationError,
)
from pydantic_core import PydanticCustomError
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

from threat_feed_aggregator import base_url, passwords, proxies

ENV_PREFIX = "TFA_"

type LogLevel = Literal["debug", "info", "warning", "error"]
type LogFormat = Literal["json", "console"]
# How the dashboard is guarded: by a login with a password, by a proxy in front of it that
# has asked who the reader is, or not at all.
type AuthMode = Literal["password", "proxy", "none"]

AnyCase = BeforeValidator(lambda value: value.lower() if isinstance(value, str) else value)

# A key travels in a request header: one word of visible ASCII, and not an endless one.
_KEY = re.compile(r"[!-~]{1,200}")
# A file that holds a key or a hash holds little else. More than this is some other file.
MAX_SECRET_FILE_BYTES = 4096


def _usable_key(key: SecretStr) -> SecretStr:
    if not _KEY.fullmatch(key.get_secret_value()):
        raise PydanticCustomError("key", "a key is one word of plain letters, digits and signs")
    return key


# Space around a key comes from how it was pasted or from the end of a file, not from the key.
Key = Annotated[
    SecretStr,
    BeforeValidator(lambda value: value.strip() if isinstance(value, str) else value),
    AfterValidator(_usable_key),
]


def _checked_hash(value: object) -> object:
    if not isinstance(value, str):
        return value
    try:
        return passwords.read_hash(value)
    except passwords.Rejected as refusal:
        # The refusal says why and repeats nothing of the hash.
        raise PydanticCustomError("hash", "{reason}", {"reason": str(refusal)}) from refusal


# The hash of the password of the login, checked: nothing is verified against another kind.
PasswordHash = Annotated[passwords.Hash, BeforeValidator(_checked_hash)]


def _read_base_url(value: object) -> object:
    try:
        # What is no text was written as JSON, which the environment is searched for before
        # a value comes here: the parts of an address, perhaps, and no address.
        return base_url.read(value if isinstance(value, str) else "")
    except base_url.Rejected as refusal:
        # The refusal says why and repeats nothing of the address.
        raise PydanticCustomError("base_url", "{reason}", {"reason": str(refusal)}) from refusal


# The address by which a browser reaches the dashboard, in the one form that a request is
# compared with.
BaseUrl = Annotated[base_url.BaseUrl, BeforeValidator(_read_base_url)]


def _said_of_a_proxy(read: Callable[[str], object]) -> BeforeValidator:
    """Reads what the operator wrote of a proxy with `read`, which refuses what it cannot
    use with a reason that repeats nothing of the value.
    """

    def check(value: object) -> object:
        if not isinstance(value, str):
            # The default, which is checked like a value: nothing of a proxy is set.
            return value
        try:
            return read(value)
        except proxies.Rejected as refusal:
            raise PydanticCustomError("proxy", "{reason}", {"reason": str(refusal)}) from refusal

    return BeforeValidator(check)


class SettingsError(Exception):
    """The environment holds a value that cannot be used. The message is safe to print."""


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix=ENV_PREFIX,
        # compose.yaml and .env pass an unset variable on as an empty one.
        env_ignore_empty=True,
        frozen=True,
        # Pydantic quotes the rejected value by default, and that value can be a secret.
        hide_input_in_errors=True,
    )

    log_level: Annotated[LogLevel, AnyCase] = "info"
    log_format: Annotated[LogFormat, AnyCase] = "json"
    # The volume in compose.yaml. Must exist: creating it here would hide a missing volume.
    data_dir: DirectoryPath = Path("/data")
    # The folder with sources.yaml. Not checked here: only the worker is given it, and the
    # worker reports a missing file itself.
    config_dir: Path = Path("/config")
    # Where the dashboard listens: this machine only. The image sets 0.0.0.0, which inside a
    # container is the container's own network, and compose.yaml decides what reaches it.
    web_host: str = "127.0.0.1"
    web_port: Annotated[int, Field(ge=1, le=65535)] = 8000
    # Optional: without a key NVD answers fewer requests. Sent to NVD in a request header and
    # nowhere else, and never printed: SecretStr shows as stars.
    nvd_api_key: Key | None = None
    # The same key in a file, which is how Docker and Kubernetes hand over a secret. Read once,
    # by load_settings, which then puts the key into nvd_api_key.
    nvd_api_key_file: Path | None = None
    # A login unless the operator says otherwise: an image that is run with nothing set is
    # locked, not open. `none` is for a dashboard that only its own machine can reach.
    auth_mode: Annotated[AuthMode, AnyCase] = "password"
    # What `tfa hash-password` prints. Without it the login has nothing to check a password
    # against, and the dashboard says so on every page. Left out of what the settings show
    # of themselves: whoever holds the hash can guess at the password.
    password_hash: Annotated[PasswordHash | None, Field(exclude=True, repr=False)] = None
    # The same hash in a file, read like the file of the NVD key.
    password_hash_file: Path | None = None
    # Where a browser finds the dashboard when that is not this machine, such as
    # https://tfa.example.net: behind a proxy or a tunnel the dashboard cannot tell. It then
    # answers to that name as well. Without it, to the names of this machine alone.
    base_url: BaseUrl | None = None
    # The addresses or networks of the proxies in front of the dashboard, as a list. What a
    # proxy says is believed from them alone: who the reader is, in the proxy mode, and
    # where an attempt to sign in comes from, with the login. Without them nobody is
    # believed. NoDecode: a list is read here, as the operator writes it, and not as JSON.
    trusted_proxies: Annotated[
        proxies.TrustedProxies, NoDecode, _said_of_a_proxy(proxies.read_proxies)
    ] = proxies.TrustedProxies()
    # For the proxy mode: the header in which the proxy names the reader, such as
    # Remote-User. No default: each proxy has its own, and a wrong one is a header that
    # anyone may write.
    proxy_user_header: Annotated[str | None, _said_of_a_proxy(proxies.read_header)] = None
    # For the proxy mode: the readers that are let in, by the names the proxy gives them.
    # "Whoever the proxy lets through" is said here, by the operator, and not implied.
    proxy_users: Annotated[frozenset[str], NoDecode, _said_of_a_proxy(proxies.read_users)] = (
        frozenset()
    )


def load_settings() -> Settings:
    try:
        settings = Settings()
    except ValidationError as error:
        problems = [
            f"{ENV_PREFIX}{'.'.join(map(str, problem['loc'])).upper()}: {problem['msg']}"
            for problem in error.errors(include_input=False, include_url=False)
        ]
        # from None: the original error holds the rejected values.
        raise SettingsError("\n".join(problems)) from None
    return _private_or_guarded(
        _whole_proxy_mode(_with_hash_from_file(_with_key_from_file(settings)))
    )


def _with_key_from_file(settings: Settings) -> Settings:
    """The settings with the NVD key read from its file, when a file is named."""
    path = settings.nvd_api_key_file
    if path is None:
        return settings
    name = f"{ENV_PREFIX}NVD_API_KEY_FILE"
    if settings.nvd_api_key is not None:
        raise SettingsError(f"{name}: set this or {ENV_PREFIX}NVD_API_KEY, not both")
    key = _secret_in(path, name, "a key")
    if not _KEY.fullmatch(key):
        raise SettingsError(f"{name}: a key is one word of plain letters, digits and signs")
    return settings.model_copy(update={"nvd_api_key": SecretStr(key)})


def _with_hash_from_file(settings: Settings) -> Settings:
    """The settings with the hash of the password read from its file, when a file is named."""
    path = settings.password_hash_file
    if path is None:
        return settings
    name = f"{ENV_PREFIX}PASSWORD_HASH_FILE"
    if settings.password_hash is not None:
        raise SettingsError(f"{name}: set this or {ENV_PREFIX}PASSWORD_HASH, not both")
    try:
        known = passwords.read_hash(_secret_in(path, name, "a hash"))
    except passwords.Rejected as refusal:
        raise SettingsError(f"{name}: {refusal}") from None
    return settings.model_copy(update={"password_hash": known})


def _whole_proxy_mode(settings: Settings) -> Settings:
    """The settings, unless the proxy mode is on and was not told all it needs. None of the
    three has a default that would be safe: the mode would let nobody in, or anybody.
    """
    if settings.auth_mode != "proxy":
        return settings
    needs = {
        "TRUSTED_PROXIES": (
            settings.trusted_proxies.networks,
            "the addresses of the proxy: what it says of the reader is taken from them alone",
        ),
        "PROXY_USER_HEADER": (
            settings.proxy_user_header,
            "the name of the header in which the proxy names the reader",
        ),
        "PROXY_USERS": (
            settings.proxy_users,
            "the names of the readers that are let in, as the proxy writes them",
        ),
    }
    missing = [
        f"{ENV_PREFIX}{name}: {ENV_PREFIX}AUTH_MODE=proxy needs {what}"
        for name, (value, what) in needs.items()
        if not value
    ]
    if missing:
        raise SettingsError("\n".join(missing))
    return settings


def _private_or_guarded(settings: Settings) -> Settings:
    """The settings, unless they give a dashboard without a login a name beyond this
    machine: the name is what lets another machine ask, and nothing would stand in its way.
    """
    address = settings.base_url
    if settings.auth_mode == "none" and address is not None and not address.local:
        raise SettingsError(
            f"{ENV_PREFIX}BASE_URL: without a login the dashboard answers to this machine "
            f"alone. Set {ENV_PREFIX}AUTH_MODE=password, or leave {ENV_PREFIX}BASE_URL out"
        )
    return settings


def _secret_in(path: Path, name: str, what: str) -> str:
    """What a file of the operator holds, without the space around it. `name` is the variable
    that names the file and `what` the kind of secret, both for a message.
    """
    # No message repeats the path or what the file holds.
    try:
        with path.open("rb") as file:
            content = file.read(MAX_SECRET_FILE_BYTES + 1)
    except OSError as error:
        raise SettingsError(f"{name}: cannot read the file: {error.strerror}") from None
    if len(content) > MAX_SECRET_FILE_BYTES:
        raise SettingsError(f"{name}: the file is too large to be {what}")
    try:
        secret = content.decode("utf-8").strip()
    except UnicodeDecodeError:
        raise SettingsError(f"{name}: the file is not text") from None
    if not secret:
        raise SettingsError(f"{name}: the file is empty")
    return secret
