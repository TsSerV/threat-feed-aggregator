"""The release workflow, read as data. It runs for real only when a tag is pushed, so what
has to hold of it is checked here on every change: what starts it, which job may write,
and that the job which publishes is the last, in the protected environment, for a tag alone.
"""

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"
# The one job that pushes, signs and attests.
PUBLISHES = "publish"


@pytest.fixture(scope="module")
def workflow() -> dict[Any, Any]:
    read = yaml.safe_load(WORKFLOW.read_text())
    assert isinstance(read, dict)
    return read


@pytest.fixture(scope="module")
def jobs(workflow: dict[Any, Any]) -> dict[str, dict[str, Any]]:
    found = workflow["jobs"]
    assert isinstance(found, dict)
    return found


def steps(job: dict[str, Any]) -> list[dict[str, Any]]:
    found = job["steps"]
    assert isinstance(found, list)
    return found


def test_a_release_starts_with_a_version_tag_and_is_tried_by_a_pull_request_that_touches_it(
    workflow: dict[Any, Any],
) -> None:
    # YAML reads the key `on` as the word for true.
    starts = workflow[True]

    # A tag, and no branch: nothing is released from a push to main.
    assert starts["push"] == {"tags": ["v*"]}
    # A pull request runs everything but the job that publishes, and only where it
    # changes what a release is built by.
    assert set(starts) == {"push", "pull_request"}
    assert set(starts["pull_request"]) == {"paths"}
    assert {
        ".github/workflows/release.yml",
        "Dockerfile",
        ".dockerignore",
        ".github/scanners/Dockerfile",
        ".trivyignore",
        "Makefile",
        "scripts/release_version.py",
    } <= set(starts["pull_request"]["paths"])


def test_no_job_but_the_one_that_publishes_may_write(
    workflow: dict[Any, Any], jobs: dict[str, dict[str, Any]]
) -> None:
    assert workflow["permissions"] == {"contents": "read"}
    for name, job in jobs.items():
        if name != PUBLISHES:
            # What the workflow gives: to read the repository.
            assert "permissions" not in job, name
    # To push the image, to sign it as this workflow, and to record what was attested.
    assert jobs[PUBLISHES]["permissions"] == {
        "contents": "read",
        "packages": "write",
        "id-token": "write",
        "attestations": "write",
    }


def test_the_job_that_publishes_runs_last_for_a_tag_alone_in_the_protected_environment(
    jobs: dict[str, dict[str, Any]],
) -> None:
    publish = jobs[PUBLISHES]

    assert publish["environment"] == "release"
    # Every other job has to pass first: the tag, the checks, and the image on each platform.
    assert sorted(publish["needs"]) == sorted(set(jobs) - {PUBLISHES})
    assert publish["if"] == "github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')"
    for name, job in jobs.items():
        if name != PUBLISHES:
            assert "environment" not in job, name


def test_the_registry_is_signed_in_to_by_the_job_that_publishes_alone(
    jobs: dict[str, dict[str, Any]],
) -> None:
    for name, job in jobs.items():
        signs_in = any(
            "docker/login-action" in step.get("uses", "") or "docker login" in step.get("run", "")
            for step in steps(job)
        )

        assert signs_in == (name == PUBLISHES), name


def test_the_image_is_built_and_tried_on_both_platforms(jobs: dict[str, dict[str, Any]]) -> None:
    matrix = jobs["build"]["strategy"]["matrix"]["include"]

    assert {entry["platform"] for entry in matrix} == {"linux/amd64", "linux/arm64"}
    # Each on a machine of its own kind, so that the image is started as it will run.
    assert {entry["platform"]: entry["runner"] for entry in matrix} == {
        "linux/amd64": "ubuntu-24.04",
        "linux/arm64": "ubuntu-24.04-arm",
    }
    assert jobs["build"]["runs-on"] == "${{ matrix.runner }}"
    # One platform that fails does not hide what the other shows.
    assert jobs["build"]["strategy"]["fail-fast"] is False


def test_every_action_is_pinned_to_a_commit_with_its_version_next_to_it() -> None:
    uses = re.findall(r"^\s*(?:- )?uses: (\S+)(.*)$", WORKFLOW.read_text(), re.M)

    assert uses
    for action, rest in uses:
        assert re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", action), action
        assert re.fullmatch(r" # v\d+\.\d+\.\d+", rest), action


def test_a_checkout_leaves_no_credentials_behind(jobs: dict[str, dict[str, Any]]) -> None:
    checkouts = [
        (name, step)
        for name, job in jobs.items()
        for step in steps(job)
        if step.get("uses", "").startswith("actions/checkout@")
    ]

    assert checkouts
    for name, step in checkouts:
        assert step["with"]["persist-credentials"] is False, name


def test_every_job_has_a_time_limit(jobs: dict[str, dict[str, Any]]) -> None:
    for name, job in jobs.items():
        assert 1 <= job["timeout-minutes"] <= 30, name


def test_nothing_that_a_pull_request_names_is_written_into_a_command(
    jobs: dict[str, dict[str, Any]],
) -> None:
    # The name of a branch or a tag is whatever someone called it. A command takes it
    # from the environment, where it is one word, and never as a part of its own text.
    for name, job in jobs.items():
        for step in steps(job):
            assert "${{" not in step.get("run", ""), (name, step.get("name"))


def named(job: dict[str, Any], name: str) -> dict[str, Any]:
    (step,) = [step for step in steps(job) if step.get("name") == name]
    return step


def test_no_job_and_no_step_is_switched_off_or_let_fail(
    jobs: dict[str, dict[str, Any]],
) -> None:
    for name, job in jobs.items():
        assert "continue-on-error" not in job, name
        # Only the job that publishes has a condition: the tag.
        assert ("if" in job) == (name == PUBLISHES), name
        for step in steps(job):
            assert "continue-on-error" not in step, (name, step.get("name"))
            # Signing out runs whatever happened before it, and nothing else has a condition.
            assert ("if" in step) == (step.get("name") == "Sign out of the registry"), name


def test_no_job_keeps_a_cache(jobs: dict[str, dict[str, Any]]) -> None:
    # What an earlier run left in a cache would be built into a release, or decide its
    # checks, and a run of any pull request can write to a cache.
    sets_up_uv = 0
    for name, job in jobs.items():
        for step in steps(job):
            uses = step.get("uses", "")
            assert "actions/cache" not in uses, name
            if uses.startswith("astral-sh/setup-uv@"):
                assert step["with"]["enable-cache"] is False, name
                sets_up_uv += 1
    assert sets_up_uv == 4


def test_a_tag_releases_only_a_commit_of_main_and_only_the_version_of_the_package(
    jobs: dict[str, dict[str, Any]],
) -> None:
    version = jobs["version"]
    (checkout,) = [step for step in steps(version) if "actions/checkout" in step.get("uses", "")]
    says = named(version, "The version that the tag releases")

    # The whole history, or nothing could be said of main.
    assert checkout["with"]["fetch-depth"] == 0
    assert "git merge-base --is-ancestor HEAD origin/main\n" in says["run"]
    assert 'scripts/release_version.py "$REF_NAME")\n' in says["run"]
    assert says["run"].startswith("set -eu\n")
    assert says["env"] == {
        "REF_TYPE": "${{ github.ref_type }}",
        "REF_NAME": "${{ github.ref_name }}",
    }
    # Every job that builds or publishes waits for it.
    assert jobs["build"]["needs"] == "version"


def test_the_checks_of_a_pull_request_run_again_on_what_is_released(
    jobs: dict[str, dict[str, Any]],
) -> None:
    def commands(job: str) -> list[str]:
        return [step["run"] for step in steps(jobs[job]) if "run" in step]

    assert commands("tests") == ["uv sync", "make check"]
    assert commands("browser-tests")[-1] == "make browser"
    assert commands("audit") == ["make audit"]
    # With the locked dependencies and no others.
    for job in ("tests", "browser-tests", "audit"):
        assert jobs[job]["env"] == {"UV_LOCKED": "1"}, job


def test_the_image_is_started_as_the_image_job_of_ci_starts_it(
    jobs: dict[str, dict[str, Any]],
) -> None:
    ci = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text())
    (of_ci,) = [step for step in ci["jobs"]["image"]["steps"] if step.get("name") == "Smoke test"]

    of_the_release = named(jobs["build"], "Smoke test")

    # Word for word, but for the name of the image.
    assert "threat-feed-aggregator:ci" in of_ci["run"]
    assert of_the_release["run"] == of_ci["run"].replace(
        "threat-feed-aggregator:ci", "threat-feed-aggregator:release"
    )


def test_the_image_is_scanned_before_it_is_handed_on_and_the_scan_can_stop_a_release(
    jobs: dict[str, dict[str, Any]],
) -> None:
    build = steps(jobs["build"])
    order = [step.get("name") or step["uses"].split("@")[0] for step in build]

    assert order == [
        "actions/checkout",
        "Build",
        "Smoke test",
        "Scan",
        "List what the image holds",
        "Say which image was built",
        "actions/upload-artifact",
    ]
    assert named(jobs["build"], "Scan")["run"].splitlines() == [
        "set -eu",
        "docker save threat-feed-aggregator:release --output image.tar",
        # Docker writes a file that its owner alone may read, and the scanner is another
        # user in its container, with no capability that would let it read all the same.
        "chmod a+r image.tar",
        "make trivy-image-report IMAGE=image.tar",
        "make trivy-image IMAGE=image.tar",
    ]
    assert build[-1]["with"]["path"].split() == ["image.tar", "sbom.spdx.json"]
    assert build[-1]["with"]["if-no-files-found"] == "error"


def test_what_stops_a_release_is_a_fixable_high_or_critical_finding_or_a_dead_base() -> None:
    makefile = (ROOT / "Makefile").read_text()

    gate = re.search(r"^trivy-image:\n(?:\t.*\n)+", makefile, re.M)
    assert gate
    assert (
        "$(scan_image) --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 --exit-on-eol 1\n"
        in (gate.group())
    )
    # The report of everything the scanner knows names no exit code: it stops nothing.
    report = re.search(r"^trivy-image-report:\n(?:\t.*\n)+", makefile, re.M)
    assert report
    assert "exit-code" not in report.group()
    # Both read the list of what is accepted.
    assert "--ignorefile /.trivyignore" in makefile


def test_what_is_pushed_is_what_was_built_and_tried(jobs: dict[str, dict[str, Any]]) -> None:
    publish = jobs[PUBLISHES]
    order = [step.get("name") or step["uses"].split("@")[0] for step in steps(publish)]

    # It loads, pushes, signs and attests, in that order, and builds nothing: no checkout.
    assert order == [
        "actions/download-artifact",
        "Load the images that were built",
        "Sign in to the registry",
        "Push",
        "sigstore/cosign-installer",
        "Sign",
        "Attest how the image was built",
        "Attest what the amd64 image holds",
        "Attest what the arm64 image holds",
        "Sign out of the registry",
        "Say what was released",
    ]
    loads = named(publish, "Load the images that were built")["run"]
    for arch in ("amd64", "arm64"):
        # The id that the job which built the image gave, and not an empty one.
        assert f'test -n "$ID_{arch.upper()}"\n' in loads
        same = "test \"$(docker image inspect --format '{{.Id}}' loaded:" + arch + ')"'
        assert f'{same} = "$ID_{arch.upper()}"\n' in loads
    assert publish["env"]["ID_AMD64"] == "${{ needs.build.outputs.id-amd64 }}"
    assert publish["env"]["ID_ARM64"] == "${{ needs.build.outputs.id-arm64 }}"
    assert named(publish, "Sign out of the registry")["if"] == "always()"


def test_the_index_is_signed_and_attested_and_each_image_has_its_own_list(
    jobs: dict[str, dict[str, Any]],
) -> None:
    publish = jobs[PUBLISHES]

    assert named(publish, "Sign")["run"] == 'cosign sign --yes "$IMAGE@$DIGEST"'
    assert named(publish, "Sign")["env"]["DIGEST"] == "${{ steps.push.outputs.digest }}"
    attested = {
        "Attest how the image was built": ("digest", None),
        "Attest what the amd64 image holds": ("amd64", "image-amd64/sbom.spdx.json"),
        "Attest what the arm64 image holds": ("arm64", "image-arm64/sbom.spdx.json"),
    }
    for name, (digest, listed) in attested.items():
        told = named(publish, name)["with"]

        assert told["subject-name"] == "${{ steps.push.outputs.image }}", name
        assert told["subject-digest"] == "${{ steps.push.outputs." + digest + " }}", name
        assert told.get("sbom-path") == listed, name
        # Kept with the image in the registry as well. A storage record is for a
        # repository of an organization, and asks for a right that this job does not have.
        assert told["push-to-registry"] is True, name
        assert told["create-storage-record"] is False, name
