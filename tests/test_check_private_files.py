import pytest

import check_private_files
from check_private_files import find_private, is_private, main


@pytest.mark.parametrize(
    "path",
    [
        "config/sources.yaml",
        "config/profile.yaml",
        "data/tfa.db",
        "notes/tracker.md",
        "scratch/try.py",
        "Config/profile.yaml",
        ".env",
        ".env.local",
        ".env.production",
        "deploy/.env",
        ".env/bin/activate",
        ".ENV",
        "tfa.db",
        "data.db-wal",
        "data.db-shm",
        "data.db-journal",
        "infra/terraform.tfstate",
        "infra/terraform.tfstate.backup",
        "CLAUDE.local.md",
        "docs/CLAUDE.local.md",
    ],
)
def test_private_paths_are_caught(path: str) -> None:
    assert is_private(path)


@pytest.mark.parametrize(
    "path",
    [
        ".env.example",
        "config.example/sources.yaml",
        "config.example/profile.yaml",
        "src/threat_feed_aggregator/config.py",
        "docs/data-model.md",
        "tests/fixtures/notes.xml",
        "README.md",
        "CLAUDE.md",
        "uv.lock",
        "compose.yaml",
        ".github/workflows/ci.yml",
    ],
)
def test_public_paths_pass(path: str) -> None:
    assert not is_private(path)


def test_find_private_returns_only_private_paths_sorted() -> None:
    paths = ["README.md", "notes/tracker.md", ".env", "src/app.py"]

    assert find_private(paths) == [".env", "notes/tracker.md"]


def test_main_fails_and_names_each_private_file(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(
        check_private_files, "tracked_files", lambda: ["README.md", ".env", "config/profile.yaml"]
    )

    assert main() == 1
    err = capsys.readouterr().err
    assert ".env" in err
    assert "config/profile.yaml" in err
    assert "README.md" not in err


def test_this_repository_tracks_no_private_files(capsys: pytest.CaptureFixture[str]) -> None:
    assert main() == 0
    assert "No private files" in capsys.readouterr().out
