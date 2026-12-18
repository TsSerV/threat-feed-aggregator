import logging
import os
from collections.abc import Iterator
from pathlib import Path

import pytest
import structlog

EXAMPLE_CONFIG = Path(__file__).parent.parent / "config.example"


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Tests see the defaults, whatever TFA_ variables the developer's shell exports.

    The folders are the exception: the defaults exist only in the image. Data goes to a
    temporary folder, and the configuration is the example one.
    """
    for name in list(os.environ):
        if name.upper().startswith("TFA_"):
            monkeypatch.delenv(name)
    monkeypatch.setenv("TFA_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("TFA_CONFIG_DIR", str(EXAMPLE_CONFIG))


@pytest.fixture(autouse=True)
def restore_logging() -> Iterator[None]:
    """Logging is configured per process, so undo what a test configured."""
    root = logging.getLogger()
    handlers, level = root.handlers[:], root.level
    yield
    root.handlers[:] = handlers
    root.setLevel(level)
    structlog.reset_defaults()
