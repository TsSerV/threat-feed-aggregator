"""What the documents say of a release: how a stranger checks the image, that CI runs that
check as the README gives it, who the signer is, and that the notes of the release are there
for the version of the package.
"""

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

from release_version import package_version, released_by

ROOT = Path(__file__).parent.parent
README = ROOT / "README.md"
GUIDE = ROOT / "docs" / "deployment.md"
NOTES = ROOT / "CHANGELOG.md"
CI = ROOT / ".github" / "workflows" / "ci.yml"
# Who GitHub says a workflow is, when it signs.
ISSUER = "https://token.actions.githubusercontent.com"
# The documents that a reader follows, each with links to the others.
DOCUMENTS = [
    README,
    ROOT / "SECURITY.md",
    NOTES,
    *sorted((ROOT / "docs").glob("*.md")),
]


def repository() -> str:
    """The repository as the quick start of the README clones it."""
    clone = re.search(
        r"^git clone https://github\.com/([\w.-]+/[\w.-]+)\.git$", README.read_text(), re.M
    )
    assert clone
    return clone[1]


def signer() -> str:
    """The pattern for the one signer of a release: the release workflow of this repository,
    run for a version tag. As cosign is given it, in the syntax of Go."""
    workflow = f"https://github.com/{repository()}/.github/workflows/release.yml"
    # A dot of the name stands for itself, and the tag has the form that a release takes.
    return "^" + workflow.replace(".", r"\.") + r"@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$"


def block(document: Path, heading: str) -> str:
    """The first block of commands under a heading."""
    found = re.search(
        rf"^{re.escape(heading)}\n.*?^```sh\n(.*?)^```", document.read_text(), re.M | re.S
    )
    assert found, heading
    return found[1]


def headings(document: Path) -> set[str]:
    """The headings of a document, as the fragments by which a link names them."""
    lines = re.findall(r"^#+ (.+)$", document.read_text(), re.M)
    return {re.sub(r"[^a-z0-9 _-]", "", line.lower()).replace(" ", "-") for line in lines}


def quick_start_job() -> dict[str, Any]:
    job = yaml.safe_load(CI.read_text())["jobs"]["quick-start"]
    assert isinstance(job, dict)
    return job


def test_the_readme_verifies_the_image_that_compose_names() -> None:
    # The reference comes from compose.yaml, digest and all, so what is verified is what
    # Compose pulls, and the command holds for every release.
    assert block(README, "## Verifying the image") == (
        "image=$(docker compose config --images | sort -u)\n"
        'cosign verify "$image" \\\n'
        f"  --certificate-identity-regexp '{signer()}' \\\n"
        f"  --certificate-oidc-issuer {ISSUER}\n"
    )


def test_ci_verifies_the_image_with_the_command_of_the_readme_before_it_starts_it() -> None:
    steps = quick_start_job()["steps"]
    order = [step.get("name") or step["uses"].split("@")[0] for step in steps]

    assert order == [
        "actions/checkout",
        "sigstore/cosign-installer",
        "Verify the image",
        "Quick start",
    ]
    # Word for word. An image that the release workflow did not sign is not started.
    assert steps[2]["run"] == block(README, "## Verifying the image")
    # Nothing switches the check off or lets it fail, in the step or in the job.
    assert set(steps[1]) == {"uses"}
    assert set(steps[2]) == {"name", "run"}
    for place in (quick_start_job(), *steps):
        assert "if" not in place
        assert "continue-on-error" not in place
    # cosign is the one that a release is signed with: the same action at the same commit.
    release = yaml.safe_load((ROOT / ".github" / "workflows" / "release.yml").read_text())
    installers = [
        step["uses"]
        for step in release["jobs"]["publish"]["steps"]
        if step.get("uses", "").startswith("sigstore/cosign-installer@")
    ]
    assert installers == [steps[1]["uses"]]


@pytest.mark.parametrize("tag", ["v0.1.0", "v0.1.0-rc.1", "v1.0.0", "v10.20.30", "v2.0.0-rc.12"])
def test_the_signer_is_the_release_workflow_at_any_tag_that_releases(tag: str) -> None:
    version = tag.removeprefix("v").partition("-")[0]
    assert released_by(tag, version)

    identity = f"https://github.com/{repository()}/.github/workflows/release.yml@refs/tags/{tag}"

    assert re.fullmatch(signer().removeprefix("^").removesuffix("$"), identity)


@pytest.mark.parametrize(
    "identity",
    [
        # The same workflow, run for a branch or for a pull request.
        "https://github.com/{repository}/.github/workflows/release.yml@refs/heads/main",
        "https://github.com/{repository}/.github/workflows/release.yml@refs/pull/1/merge",
        # A tag that is no version, and a version with something after it.
        "https://github.com/{repository}/.github/workflows/release.yml@refs/tags/next",
        "https://github.com/{repository}/.github/workflows/release.yml@refs/tags/v0.1.0/x",
        "https://github.com/{repository}/.github/workflows/release.yml@refs/tags/v0.1.0-beta",
        # Another workflow of this repository.
        "https://github.com/{repository}/.github/workflows/ci.yml@refs/tags/v0.1.0",
        # Another repository, and names that begin or end like this one.
        "https://github.com/someone/threat-feed-aggregator/.github/workflows/release.yml@refs/tags/v0.1.0",
        "https://github.com/{repository}-fork/.github/workflows/release.yml@refs/tags/v0.1.0",
        "https://github.com/x{repository}/.github/workflows/release.yml@refs/tags/v0.1.0",
        # Another site, and this one where a dot stands for any letter.
        "https://github.com.example/{repository}/.github/workflows/release.yml@refs/tags/v0.1.0",
        "https://githubXcom/{repository}/.github/workflows/release.yml@refs/tags/v0.1.0",
        "https://github.com/{repository}/.github/workflows/releaseXyml@refs/tags/v0.1.0",
        "http://github.com/{repository}/.github/workflows/release.yml@refs/tags/v0.1.0",
        # The right name after something else.
        "x https://github.com/{repository}/.github/workflows/release.yml@refs/tags/v0.1.0",
    ],
)
def test_the_signer_is_nobody_else(identity: str) -> None:
    # As cosign reads the pattern: found anywhere in the name unless it says where.
    assert not re.search(signer(), identity.format(repository=repository()))


def test_every_document_and_the_workflow_name_the_same_signer() -> None:
    texts = [README, GUIDE, CI]
    patterns = [
        pattern
        for text in texts
        for pattern in re.findall(r"'(\^https://[^']*)'", text.read_text())
    ]
    issuers = [
        issuer
        for text in texts
        for issuer in re.findall(r"(https://token\.[\w./-]+)", text.read_text())
    ]

    # Each of the three names it at least once, and none names another.
    assert len(patterns) >= len(texts)
    assert set(patterns) == {signer()}
    assert len(issuers) >= len(texts)
    assert set(issuers) == {ISSUER}


def test_the_guide_has_the_three_checks_and_the_readme_leads_to_them() -> None:
    guide = GUIDE.read_text()
    section = guide[guide.index("## Verifying the image") :]
    section = section[: section.index("\n## ", 1)]

    # Who signed it, how it was built, and what it holds, each with cosign alone.
    assert 'cosign verify "$image"' in section
    assert 'cosign verify-attestation "$image" --type slsaprovenance1' in section
    # The list of packages is attested for the image of a platform, by its full type.
    assert "--type https://spdx.dev/Document/v2.3" in section
    # Each of the three is asked of the one signer, whom the section names once.
    asked = '--certificate-identity-regexp "$signer" --certificate-oidc-issuer "$issuer"'
    assert section.count("\ncosign verify") == section.count(asked) == 3
    assert section.count("--certificate-identity") == 3
    assert "(docs/deployment.md#verifying-the-image)" in README.read_text()


def test_the_notes_of_a_release_are_there_for_the_version_of_the_package() -> None:
    # A release is made of the version in pyproject.toml, and it needs its notes: a new
    # version fails this until it has a section, and the newest section comes first.
    sections = re.findall(r"^## (.+)$", NOTES.read_text(), re.M)

    assert sections
    assert sections[0] == package_version()
    assert "(CHANGELOG.md)" in README.read_text()


def test_the_security_policy_says_which_release_gets_fixes() -> None:
    policy = (ROOT / "SECURITY.md").read_text()
    supported = policy[policy.index("## Supported versions") : policy.index("## Reporting")]

    assert "no release yet" not in supported
    assert "latest release" in supported
    # How a fix reaches an install, and how to tell that an image is the released one.
    assert "(docs/deployment.md#upgrade)" in supported
    assert "(README.md#verifying-the-image)" in supported


@pytest.mark.parametrize("document", DOCUMENTS, ids=lambda document: document.name)
def test_every_link_to_a_file_of_the_repository_leads_somewhere(document: Path) -> None:
    links = re.findall(r"\]\(([^)#\s]*)(?:#([^)\s]*))?\)", document.read_text())

    for address, fragment in links:
        if "://" in address:
            continue
        target = (document.parent / address).resolve() if address else document
        assert target.exists(), address
        if fragment:
            assert target.suffix == ".md", address
            assert fragment in headings(target), (address, fragment)
