"""Settings, read from TFA_ environment variables when a role starts.

What to collect and how to rank it is not here: that is config/sources.yaml and
config/profile.yaml. A setting is added together with the code that uses it.
"""

import re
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
from pydantic_settings import BaseSettings, SettingsConfigDict

ENV_PREFIX = "TFA_"

type LogLevel = Literal["debug", "info", "warning", "error"]
type LogFormat = Literal["json", "console"]

AnyCase = BeforeValidator(lambda value: value.lower() if isinstance(value, str) else value)

# A key travels in a request header: one word of visible ASCII, and not an endless one.
_KEY = re.compile(r"[!-~]{1,200}")
# A file that holds a key holds little else. More than this is some other file.
MAX_KEY_FILE_BYTES = 4096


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
    return _with_key_from_file(settings)


def _with_key_from_file(settings: Settings) -> Settings:
    """The settings with the NVD key read from its file, when a file is named."""
    path = settings.nvd_api_key_file
    if path is None:
        return settings
    name = f"{ENV_PREFIX}NVD_API_KEY_FILE"
    if settings.nvd_api_key is not None:
        raise SettingsError(f"{name}: set this or {ENV_PREFIX}NVD_API_KEY, not both")
    # No message repeats the path or what the file holds.
    try:
        with path.open("rb") as file:
            content = file.read(MAX_KEY_FILE_BYTES + 1)
    except OSError as error:
        raise SettingsError(f"{name}: cannot read the file: {error.strerror}") from None
    if len(content) > MAX_KEY_FILE_BYTES:
        raise SettingsError(f"{name}: the file is too large to be a key")
    try:
        key = content.decode("utf-8").strip()
    except UnicodeDecodeError:
        raise SettingsError(f"{name}: the file is not text") from None
    if not key:
        raise SettingsError(f"{name}: the file is empty")
    if not _KEY.fullmatch(key):
        raise SettingsError(f"{name}: a key is one word of plain letters, digits and signs")
    return settings.model_copy(update={"nvd_api_key": SecretStr(key)})
