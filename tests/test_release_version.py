import pytest

from release_version import NotARelease, main, package_version, released_by
from threat_feed_aggregator import __version__


@pytest.mark.parametrize(
    ("tag", "version"),
    [
        ("v0.1.0", "0.1.0"),
        ("v0.1.0-rc.1", "0.1.0-rc.1"),
        ("v0.1.0-rc.12", "0.1.0-rc.12"),
        ("v10.20.30", "10.20.30"),
    ],
)
def test_a_tag_of_the_version_of_the_package_releases_it(tag: str, version: str) -> None:
    package = version.partition("-")[0]

    assert released_by(tag, package) == version


@pytest.mark.parametrize(
    "tag",
    [
        "",
        "v",
        "0.1.0",
        "V0.1.0",
        "vv0.1.0",
        "v0.1",
        "v0.1.0.0",
        "v01.1.0",
        "v0.1.00",
        "v0.1.0-rc1",
        "v0.1.0-rc.0",
        "v0.1.0-rc.01",
        "v0.1.0-RC.1",
        "v0.1.0-beta.1",
        "v0.1.0-rc.1-rc.2",
        "v0.1.0+build",
        "v0.1.0 ",
        " v0.1.0",
        "v0.1.0\n",
        "v0.1.0\n0.2.0",
        # Digits of another script, which a pattern for digits of any kind would take.
        "v\u0660.\u0661.\u0660",
        "v0.1.0/latest",
        "latest",
        "main",
    ],
)
def test_a_tag_of_another_form_releases_nothing(tag: str) -> None:
    with pytest.raises(NotARelease) as refusal:
        released_by(tag, "0.1.0")

    # What came in as a tag is not repeated: it goes to the log of a workflow, and it is
    # whatever someone called a tag.
    assert str(refusal.value) == (
        "the tag is not a version with a v before it, such as v0.1.0 or v0.1.0-rc.1"
    )


@pytest.mark.parametrize("tag", ["v0.2.0", "v0.1.1", "v1.1.0", "v0.2.0-rc.1", "v0.10.0"])
def test_a_tag_of_another_version_than_the_package_releases_nothing(tag: str) -> None:
    with pytest.raises(NotARelease) as refusal:
        released_by(tag, "0.1.0")

    assert str(refusal.value) == (
        f"the tag is for {tag[1:].partition('-')[0]} and the package is 0.1.0: "
        "the version in pyproject.toml is what a release is made of"
    )


def test_the_version_of_the_package_is_the_one_in_pyproject() -> None:
    assert package_version() == __version__


def test_the_command_prints_the_version_and_nothing_else(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main([f"v{__version__}-rc.1"]) == 0

    said = capsys.readouterr()
    # One line, which the workflow takes as it is.
    assert said.out == f"{__version__}-rc.1\n"
    assert said.err == ""


def test_the_command_refuses_with_the_reason_and_prints_no_version(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["v99.0.0"]) == 1

    said = capsys.readouterr()
    assert said.out == ""
    assert said.err == (
        f"release: the tag is for 99.0.0 and the package is {__version__}: "
        "the version in pyproject.toml is what a release is made of\n"
    )


def test_without_a_tag_the_command_prints_the_version_of_the_package(
    capsys: pytest.CaptureFixture[str],
) -> None:
    # A pull request that tries the workflow has no tag, and builds what a tag would.
    assert main([]) == 0

    assert capsys.readouterr().out == f"{__version__}\n"


def test_the_command_takes_one_tag_and_no_more(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([f"v{__version__}", "v0.0.1"]) == 2

    said = capsys.readouterr()
    assert said.out == ""
    assert said.err == "usage: release_version.py [TAG]\n"
