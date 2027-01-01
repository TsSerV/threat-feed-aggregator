"""The reference of the configuration, docs/configuration.md, read both ways: what it names
is there, with the default, the limit and the message that it gives, and what is there is
named. A setting, a key or a limit that changes fails a test here until the page says so.
"""

import re
from datetime import timedelta
from pathlib import Path
from typing import get_args

import pytest
import yaml
from pydantic import BaseModel

from threat_feed_aggregator import (
    attempts,
    passwords,
    retention,
    rss,
    scoring,
    sessions,
    web,
    worker,
)
from threat_feed_aggregator.fetcher import DEFAULT_LIMITS
from threat_feed_aggregator.profile import (
    MAX_ALIASES,
    MAX_CPES,
    MAX_MUTED,
    MAX_PRODUCTS,
    MAX_SCORE,
    MAX_WORD,
    Product,
    Profile,
    ProfileError,
    Thresholds,
    Weights,
    load_profile,
)
from threat_feed_aggregator.proxies import TrustedProxies
from threat_feed_aggregator.settings import (
    MAX_SECRET_FILE_BYTES,
    Settings,
    SettingsError,
    load_settings,
)
from threat_feed_aggregator.sources import (
    KINDS,
    MAX_ID_LENGTH,
    SIGNALS_CATEGORY,
    Adapter,
    Category,
    Source,
    SourcesError,
    load_sources,
)

ROOT = Path(__file__).parent.parent
REFERENCE = ROOT / "docs" / "configuration.md"
ROLES = ("migrate", "worker", "web")
SETTINGS = {f"TFA_{name.upper()}": field for name, field in Settings.model_fields.items()}


def under(heading: str) -> str:
    """What the reference says under a heading, up to the next heading of its level or of
    a higher one.
    """
    level = heading.split(" ", 1)[0]
    after = REFERENCE.read_text().split(f"\n{heading}\n", 1)[1]
    return re.split(rf"^#{{1,{len(level)}}} ", after, maxsplit=1, flags=re.M)[0]


def table(heading: str) -> list[list[str]]:
    """The rows of the first table under a heading, each as its cells, without the signs
    that mark a cell as code.
    """
    found = re.search(r"(?:^\|.*\|\n)+", under(heading), re.M)
    assert found, heading
    lines = found.group().splitlines()[2:]
    return [[cell.strip().strip("`") for cell in line.strip("|").split("|")] for line in lines]


def block(heading: str, language: str) -> str:
    """The first block under a heading that is marked as that language."""
    found = re.search(rf"^```{language}\n(.*?)^```$", under(heading), re.M | re.S)
    assert found, (heading, language)
    return found.group(1)


def least_of(name: str, model: type[BaseModel]) -> int:
    """The least that a whole number of the operator may be."""
    (least,) = [limit.ge for limit in model.model_fields[name].metadata if hasattr(limit, "ge")]
    return int(least)


def most_of(name: str, model: type[BaseModel]) -> int:
    """The most that it may be."""
    (most,) = [limit.le for limit in model.model_fields[name].metadata if hasattr(limit, "le")]
    return int(most)


def given_by_compose() -> dict[str, list[str]]:
    """Each setting that `compose.yaml` hands on, with the roles it hands it to."""
    services = yaml.safe_load((ROOT / "compose.yaml").read_text())["services"]
    given: dict[str, list[str]] = {}
    for role in ROLES:
        for name in services[role]["environment"]:
            given.setdefault(name, []).append(role)
    return given


# Where the reference is found


def test_the_other_documents_and_the_example_files_lead_to_the_reference() -> None:
    assert REFERENCE.is_file()
    readme = (ROOT / "README.md").read_text()
    assert "(docs/configuration.md)" in readme
    # Where the README names a part of the page, the part is there.
    for fragment in re.findall(r"\(docs/configuration\.md#([^)]*)\)", readme):
        assert fragment in headings(REFERENCE), fragment
    assert "(configuration.md)" in (ROOT / "docs" / "deployment.md").read_text()
    assert "(configuration.md)" in (ROOT / "docs" / "architecture.md").read_text()
    for example in (".env.example", "config.example/sources.yaml", "config.example/profile.yaml"):
        assert "docs/configuration.md" in (ROOT / example).read_text(), example


def headings(document: Path) -> set[str]:
    """The headings of a document, as the fragments by which a link names them."""
    lines = re.findall(r"^#+ (.+)$", document.read_text(), re.M)
    return {re.sub(r"[^a-z0-9 _-]", "", line.lower()).replace(" ", "-") for line in lines}


def test_every_link_of_the_reference_leads_somewhere() -> None:
    links = re.findall(r"\]\(([^)#]*)(?:#([^)]*))?\)", REFERENCE.read_text())

    assert links
    for address, fragment in links:
        document = (REFERENCE.parent / address).resolve() if address else REFERENCE
        assert document.is_file(), address
        assert not fragment or fragment in headings(document), (address, fragment)


# The settings


def test_the_reference_names_the_settings_that_there_are_and_no_other() -> None:
    named = set(re.findall(r"\bTFA_[A-Z_]+\b", REFERENCE.read_text()))

    assert named == set(SETTINGS)


def test_every_setting_is_listed_once_with_its_default() -> None:
    rows = table("### In `.env`") + table("### Outside Compose")

    assert sorted(row[0] for row in rows) == sorted(SETTINGS)
    for name, default, *_rest in rows:
        is_set = SETTINGS[name].default not in (None, TrustedProxies(), frozenset())
        assert default == (str(SETTINGS[name].default) if is_set else "not set"), name


def test_a_setting_is_given_to_the_roles_that_compose_gives_it_to() -> None:
    given = given_by_compose()

    said = {name: roles for name, _default, roles, *_rest in table("### In `.env`")}

    assert said == {
        name: "every role" if roles == list(ROLES) else " and ".join(roles)
        for name, roles in given.items()
    }
    # The rest, which a line of `.env` does not reach, is the other table.
    assert {row[0] for row in table("### Outside Compose")} == set(SETTINGS) - set(given)


def test_the_example_file_describes_the_settings_of_that_table() -> None:
    example = (ROOT / ".env.example").read_text()

    assert set(re.findall(r"^#? ?(TFA_[A-Z_]+)=", example, re.M)) == {
        row[0] for row in table("### In `.env`")
    }


def test_the_limits_of_a_setting_are_those_of_the_program() -> None:
    said = under("## Settings")

    assert f"from {passwords.MIN_LENGTH} to {passwords.MAX_LENGTH:,} characters" in said
    assert f"at most {MAX_SECRET_FILE_BYTES:,} bytes" in said
    assert f"from {least_of('web_port', Settings)} to {most_of('web_port', Settings)}" in said


def test_a_setting_that_cannot_be_used_is_answered_as_the_reference_says(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    heading = "### A setting that cannot be used"
    for line in block(heading, "dotenv").splitlines():
        name, _, value = line.partition("=")
        monkeypatch.setenv(name, value)

    with pytest.raises(SettingsError) as error:
        load_settings()

    # The first line is what the command puts in front of the problems.
    assert f"tfa: invalid settings\n{error.value}\n" == block(heading, "text")


# The sources file


def test_every_key_of_a_source_is_listed_with_its_default() -> None:
    keys = {key: default for key, default, *_rest in table("## `sources.yaml`")}

    assert keys == {
        name: "required" if field.is_required() else str(field.default).lower()
        for name, field in Source.model_fields.items()
    }


def test_the_adapters_are_listed_with_what_each_gives() -> None:
    adapters = {name: gives for name, gives, *_rest in table("### Adapters")}

    assert adapters == {
        name: "articles" if kind == "items" else "signals" for name, kind in KINDS.items()
    }
    assert set(adapters) == set(get_args(Adapter.__value__))


def test_the_categories_are_listed_with_whether_their_articles_are_always_shown() -> None:
    shown = {name: always for name, _for, always in table("### Categories")}

    assert shown == {
        name: "gives no articles"
        if name == SIGNALS_CATEGORY
        else "yes"
        if name in scoring.FLOOR
        else "no"
        for name in get_args(Category.__value__)
    }


def test_the_limits_of_a_source_are_those_of_the_reader() -> None:
    said = under("## `sources.yaml`")

    assert f"from {least_of('poll_minutes', Source)} to {most_of('poll_minutes', Source)}" in said
    assert f"at most {MAX_ID_LENGTH} characters" in said


def test_a_mistake_in_the_sources_file_is_answered_as_the_reference_says(
    tmp_path: Path,
) -> None:
    heading = "### A mistake in the sources file"
    (tmp_path / "sources.yaml").write_text(block(heading, "yaml"))

    with pytest.raises(SourcesError) as error:
        load_sources(tmp_path)

    assert error.value.problems == block(heading, "text").splitlines()


# The profile


def test_every_key_of_the_profile_is_listed() -> None:
    top = [key for key, *_rest in table("## `profile.yaml`")]
    of_a_product = {key: default for key, default, *_rest in table("### A product")}

    assert top == list(Profile.model_fields)
    assert of_a_product == {
        name: "required" if field.is_required() else "none"
        for name, field in Product.model_fields.items()
    }


def test_the_thresholds_and_the_weights_are_listed_with_their_defaults() -> None:
    thresholds = {key: default for key, default, *_rest in table("### Thresholds")}
    weights = {key: default for key, default, *_rest in table("### Weights")}

    assert thresholds == {
        name: str(field.default) for name, field in Thresholds.model_fields.items()
    }
    assert weights == {name: str(field.default) for name, field in Weights.model_fields.items()}


def test_the_limits_of_the_profile_are_those_of_the_reader() -> None:
    said = under("## `profile.yaml`")

    for limit in (
        f"at most {MAX_PRODUCTS} products",
        f"at most {MAX_ALIASES} aliases",
        f"at most {MAX_CPES} names of NVD",
        f"at most {MAX_MUTED} muted keywords",
        f"at most {MAX_WORD} characters",
    ):
        assert limit in said, limit
    assert f"from 0 to {MAX_SCORE}" in under("### Thresholds")
    assert f"from 0 to {MAX_SCORE}" in under("### Weights")
    assert f"from -{MAX_SCORE} to 0" in under("### Weights")


def test_a_mistake_in_the_profile_is_answered_as_the_reference_says(tmp_path: Path) -> None:
    heading = "### A mistake in the profile"
    (tmp_path / "profile.yaml").write_text(block(heading, "yaml"))

    with pytest.raises(ProfileError) as error:
        load_profile(tmp_path)

    assert error.value.problems == block(heading, "text").splitlines()


# What cannot be set


def test_the_numbers_that_cannot_be_set_are_those_of_the_program() -> None:
    megabytes = DEFAULT_LIMITS.max_bytes // 2**20
    fixed = {
        "retention.KEPT": f"{retention.KEPT.days} days",
        "web.TODAY": f"{web.TODAY // timedelta(hours=1)} hours",
        "web.MAX_ITEMS": f"{web.MAX_ITEMS} items",
        "web.PAGE_SIZE": f"{web.PAGE_SIZE} items",
        "sessions.IDLE": f"{sessions.IDLE.days} days",
        "sessions.MAX_AGE": f"{sessions.MAX_AGE.days} days",
        "passwords.MIN_LENGTH": f"{passwords.MIN_LENGTH} characters",
        "attempts.FREE": f"{attempts.FREE} wrong passwords",
        "attempts.LONGEST": f"{attempts.LONGEST // 60} minutes",
        "attempts.FREE_FOR_ALL": f"{attempts.FREE_FOR_ALL} wrong passwords",
        "attempts.LONGEST_FOR_ALL": f"{attempts.LONGEST_FOR_ALL // 60} minute",
        "attempts.FORGOTTEN_AFTER": f"{attempts.FORGOTTEN_AFTER // 3600} hour",
        "fetcher.Limits.max_bytes": f"{megabytes} MB",
        "fetcher.Limits.total_seconds": f"{DEFAULT_LIMITS.total_seconds:.0f} seconds",
        "rss.MAX_ENTRIES": f"{rss.MAX_ENTRIES} entries",
        "worker.MAX_CONCURRENT": f"{worker.MAX_CONCURRENT} sources",
        "worker.MAX_RETRY_MINUTES": f"{worker.MAX_RETRY_MINUTES // 60} hours",
    }

    said = {constant: number for _what, number, constant in table("## What cannot be set")}

    assert said == fixed
