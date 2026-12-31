"""Fail when a private file is tracked by git.

Local configuration, secrets, databases and personal notes never belong in the repository.
.gitignore keeps them out of a normal `git add`; this check catches what gets past it, such as
`git add --force` or an edited .gitignore. It does not read .gitignore, so changing that file
cannot switch the check off. `make check` runs it, locally and in CI.
"""

import subprocess
import sys
from collections.abc import Iterable
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath

REPO_ROOT = Path(__file__).resolve().parent.parent

# Top-level folders that hold local data. Their committed counterparts, such as
# config.example/, have other names and are allowed. proxy/ is where an operator keeps the
# files of a proxy in front of the dashboard, its secrets among them (docs/deployment.md).
PRIVATE_FOLDERS = frozenset({"config", "data", "notes", "proxy", "scratch"})

# Names that are private in any folder, as a file or as a folder. Compared in lower case,
# so a change of case does not slip past on a case-insensitive file system.
PRIVATE_NAMES = (
    ".env",
    ".env.*",
    "*.db",
    "*.db-journal",
    "*.db-shm",
    "*.db-wal",
    "*.tfstate",
    "*.tfstate.*",
    "claude.local.md",
    # What an operator adds to compose.yaml: host names and addresses of their own.
    "compose.override.yaml",
    "compose.override.yml",
)

# Committed on purpose: placeholders only, no values.
ALLOWED_NAMES = frozenset({".env.example"})


def is_private(path: str) -> bool:
    """Whether a repository-relative path, as git prints it, must not be tracked."""
    parts = PurePosixPath(path.lower()).parts
    if len(parts) > 1 and parts[0] in PRIVATE_FOLDERS:
        return True
    return any(
        part not in ALLOWED_NAMES and any(fnmatchcase(part, pattern) for pattern in PRIVATE_NAMES)
        for part in parts
    )


def find_private(paths: Iterable[str]) -> list[str]:
    return sorted(path for path in paths if is_private(path))


def tracked_files() -> list[str]:
    # -z prints names as they are: no quoting of unusual characters, no splitting on newlines.
    # Run from the repository root, so the paths are relative to it wherever make starts.
    # S607 (partial executable path): git is taken from PATH, like every other git call here.
    result = subprocess.run(
        ["git", "ls-files", "-z"],  # noqa: S607
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        encoding="utf-8",
        errors="surrogateescape",
    )
    return [path for path in result.stdout.split("\0") if path]


def main() -> int:
    tracked = tracked_files()
    private = find_private(tracked)
    if private:
        print("These files are private and must not be tracked:", file=sys.stderr)
        for path in private:
            print(f"  {path}", file=sys.stderr)
        print("Untrack them with `git rm --cached <path>`.", file=sys.stderr)
        return 1
    print(f"No private files among {len(tracked)} tracked files.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
