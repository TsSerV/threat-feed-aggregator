"""Says which version a tag releases, or why it releases nothing.

The release workflow runs this before it builds anything. A release is made of what
pyproject.toml calls the version, so a tag has to name that version: `v0.1.0` releases it,
and `v0.1.0-rc.1` releases a candidate of it. A tag of another form, or for another
version, stops the workflow here.

    uv run --no-project scripts/release_version.py v0.1.0-rc.1    # prints 0.1.0-rc.1

Without a tag it prints the version of the package, for a run that tries the workflow and
releases nothing.
"""

import re
import sys
import tomllib
from collections.abc import Sequence
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

# A number without a zero before it: 01 is another way to write 1, and a version has one.
_NUMBER = "(?:0|[1-9][0-9]*)"
# v, three numbers, and for a candidate its number, which starts at 1. Nothing else: what
# this takes becomes the tag of an image.
_TAG = re.compile(rf"v({_NUMBER}\.{_NUMBER}\.{_NUMBER})(-rc\.[1-9][0-9]*)?")


class NotARelease(Exception):
    """The tag releases nothing. The message says why and does not repeat the tag."""


def released_by(tag: str, package: str) -> str:
    """The version that a tag releases of a package of that version: the tag without its v."""
    read = _TAG.fullmatch(tag)
    if read is None:
        raise NotARelease(
            "the tag is not a version with a v before it, such as v0.1.0 or v0.1.0-rc.1"
        )
    version, candidate = read.groups(default="")
    if version != package:
        raise NotARelease(
            f"the tag is for {version} and the package is {package}: "
            "the version in pyproject.toml is what a release is made of"
        )
    return version + candidate


def package_version() -> str:
    with (REPO_ROOT / "pyproject.toml").open("rb") as file:
        return str(tomllib.load(file)["project"]["version"])


def main(argv: Sequence[str] | None = None) -> int:
    tags = sys.argv[1:] if argv is None else list(argv)
    if len(tags) > 1:
        print("usage: release_version.py [TAG]", file=sys.stderr)
        return 2
    package = package_version()
    if not tags:
        print(package)
        return 0
    try:
        print(released_by(tags[0], package))
    except NotARelease as refusal:
        print(f"release: {refusal}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
