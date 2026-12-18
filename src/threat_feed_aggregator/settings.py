"""Settings, read from TFA_ environment variables when a role starts.

What to collect and how to rank it is not here: that is config/sources.yaml and
config/profile.yaml. A setting is added together with the code that uses it.
"""

from pathlib import Path
from typing import Annotated, Literal

from pydantic import BeforeValidator, DirectoryPath, Field, ValidationError
from pydantic_settings import BaseSettings, SettingsConfigDict

ENV_PREFIX = "TFA_"

type LogLevel = Literal["debug", "info", "warning", "error"]
type LogFormat = Literal["json", "console"]

AnyCase = BeforeValidator(lambda value: value.lower() if isinstance(value, str) else value)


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


def load_settings() -> Settings:
    try:
        return Settings()
    except ValidationError as error:
        problems = [
            f"{ENV_PREFIX}{'.'.join(map(str, problem['loc'])).upper()}: {problem['msg']}"
            for problem in error.errors(include_input=False, include_url=False)
        ]
        # from None: the original error holds the rejected values.
        raise SettingsError("\n".join(problems)) from None
