"""The Compose files, read as data: which image the quick start runs, what the second file
changes for a build from the checkout, and who follows the two: the jobs of CI, the guides
and Dependabot.
"""

import re
from pathlib import Path
from typing import Any

import yaml

from release_version import released_by

ROOT = Path(__file__).parent.parent
ROLES = {"migrate", "worker", "web"}
# What a build from the checkout is called, in the development guide too.
BUILT = "threat-feed-aggregator:dev"
# How one command is told of both files, and how a step is: the first is what an operator
# runs, the second builds the image for it.
BOTH_BY_OPTION = "-f compose.yaml -f compose.build.yaml"
BOTH_BY_VARIABLE = {"COMPOSE_FILE": "compose.yaml:compose.build.yaml"}
NAMES_A_FILE = re.compile(r"docker compose (-f|--file)\b")


def read(name: str) -> dict[Any, Any]:
    found = yaml.safe_load((ROOT / name).read_text())
    assert isinstance(found, dict)
    return found


def services(name: str) -> dict[str, dict[str, Any]]:
    found = read(name)["services"]
    assert isinstance(found, dict)
    return found


def quick_start() -> list[str]:
    """The commands of the quick start, as the README has them."""
    block = re.search(
        r"^## Quick start\n.*?^```sh\n(.*?)^```", (ROOT / "README.md").read_text(), re.M | re.S
    )
    assert block
    return block[1].splitlines()


def after_the_clone() -> list[str]:
    """What the quick start runs in the copy of the repository."""
    return [line for line in quick_start() if not line.startswith(("git clone ", "cd "))]


def published() -> str:
    """Where a release is pushed: the registry of GitHub, under the name of the repository in
    lower case. The repository is the one that the quick start clones."""
    (clone,) = [line for line in quick_start() if line.startswith("git clone ")]
    repository = re.fullmatch(r"git clone https://github\.com/([\w.-]+/[\w.-]+)\.git", clone)
    assert repository
    return "ghcr.io/" + repository[1].lower()


def step_of(job: dict[str, Any], name: str) -> dict[str, Any]:
    (found,) = [step for step in job["steps"] if step.get("name") == name]
    assert isinstance(found, dict)
    return found


def test_the_quick_start_runs_one_published_image_named_by_its_version_and_its_digest() -> None:
    (image,) = {service["image"] for service in services("compose.yaml").values()}

    # The digest is what is pulled. The version next to it is for the reader, and for
    # Dependabot, which finds the next one by it.
    named = re.fullmatch(r"(?P<name>[^:@]+):(?P<version>[^:@]+)@sha256:[0-9a-f]{64}", image)
    assert named, image
    assert named["name"] == published()
    # A version as a tag releases it: 0.1.0, or 0.1.0-rc.1 for a candidate.
    version = named["version"]
    assert released_by("v" + version, version.partition("-")[0]) == version


def test_a_release_is_pushed_where_the_quick_start_pulls() -> None:
    release = (ROOT / ".github" / "workflows" / "release.yml").read_text()

    assert 'image="ghcr.io/${GITHUB_REPOSITORY,,}"' in release


def test_the_quick_start_builds_nothing() -> None:
    assert set(services("compose.yaml")) == ROLES
    for role, service in services("compose.yaml").items():
        assert "build" not in service, role

    # And its commands name no second file.
    assert after_the_clone() == [
        "cp -r config.example config",
        "cp .env.example .env",
        "docker compose up -d",
    ]


def test_a_build_from_the_checkout_changes_the_image_and_nothing_else() -> None:
    # Whatever compose.yaml says of a role holds for the image that is built here too: what
    # it may write, what it is given, and where the dashboard is published.
    file = read("compose.build.yaml")

    assert {key for key in file if not key.startswith("x-")} == {"services"}
    assert set(file["services"]) == ROLES
    for role, service in file["services"].items():
        assert service == {"build": ".", "image": BUILT}, role


def test_a_compose_file_that_a_guide_or_a_workflow_names_is_there() -> None:
    texts = [
        ROOT / "README.md",
        ROOT / ".env.example",
        *sorted((ROOT / "docs").glob("*.md")),
        *sorted((ROOT / ".github" / "workflows").glob("*.yml")),
    ]
    named = {
        name
        for text in texts
        for name in re.findall(r"\bcompose(?:\.[\w-]+)?\.ya?ml\b", text.read_text())
    }

    # The override is the operator's own: git ignores it, and no command has to name it.
    assert named - {"compose.override.yaml"} == {"compose.yaml", "compose.build.yaml"}
    assert (ROOT / "compose.yaml").is_file()
    assert (ROOT / "compose.build.yaml").is_file()


def test_no_guide_builds_without_the_file_that_says_what_to_build() -> None:
    # compose.yaml alone has nothing to build, so `--build` would do nothing and say nothing.
    guides = [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]
    building = [
        line
        for guide in guides
        for line in guide.read_text().splitlines()
        if "docker compose" in line and "--build" in line
    ]

    assert building == [f"docker compose {BOTH_BY_OPTION} up --build"]
    assert building[0] in (ROOT / "docs" / "development.md").read_text().splitlines()


def test_ci_tries_under_compose_the_image_that_it_builds_from_the_commit() -> None:
    step = step_of(read(".github/workflows/ci.yml")["jobs"]["image"], "Compose")

    # Every `docker compose` of the step reads both files.
    assert step["env"] == BOTH_BY_VARIABLE
    assert "docker compose up --build --detach" in step["run"]
    # And no command of it names files of its own.
    assert not NAMES_A_FILE.search(step["run"])


def test_ci_follows_the_quick_start_with_the_image_that_compose_names() -> None:
    workflow = read(".github/workflows/ci.yml")
    job = workflow["jobs"]["quick-start"]
    step = step_of(job, "Quick start")
    lines = [line.strip() for line in step["run"].splitlines()]

    # The commands of the README, word for word and in its order.
    assert [line for line in lines if line in after_the_clone()] == after_the_clone()
    # With compose.yaml alone, and nothing is built.
    for place in (workflow, job, *job["steps"]):
        assert "COMPOSE_FILE" not in place.get("env", {})
    for word in ("--build", "docker build ", "compose.build.yaml"):
        assert word not in step["run"], word
    assert not NAMES_A_FILE.search(step["run"])
    # Nothing is built before it: no image is there that was not pulled. What stands before
    # it verifies the signature of the image (tests/test_release_documents.py).
    assert [other.get("name") or other["uses"].split("@")[0] for other in job["steps"]] == [
        "actions/checkout",
        "sigstore/cosign-installer",
        "Verify the image",
        "Quick start",
    ]
    for line in (
        # One image, by its digest, which is the index over both platforms.
        "named=$(docker compose config --images | sort -u)",
        'test "$(echo "$named" | wc -l)" -eq 1',
        "docker buildx imagetools inspect \"$named\" --format '{{json .Manifest}}' > index.json",
        # The roles run, and the image says that it is the version that the file names.
        'test "$health" = healthy',
        'test "$(label version)" = "$version"',
        "test \"$(label source | tr '[:upper:]' '[:lower:]')\" = \"https://github.com/$repository\"",
        "docker compose down --volumes",
    ):
        assert line in lines, line
    assert "linux/amd64" in step["run"]
    assert "linux/arm64" in step["run"]


def test_dependabot_follows_the_image_of_the_quick_start() -> None:
    updates = read(".github/dependabot.yml")["updates"]
    (compose,) = [update for update in updates if update["package-ecosystem"] == "docker-compose"]

    assert compose["directory"] == "/"
    # As the other updates: once a week, with the same wait, in one pull request.
    assert compose["schedule"] == {"interval": "weekly"}
    assert compose["cooldown"] == {"default-days": 7}
    assert compose["commit-message"] == {"prefix": "chore"}
    assert [group["patterns"] for group in compose["groups"].values()] == [["*"]]
