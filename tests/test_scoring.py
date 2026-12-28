import json
import os
from pathlib import Path
from typing import Any

import pytest

from threat_feed_aggregator.profile import Profile
from threat_feed_aggregator.scoring import FEED, PRIORITY, STORED, Known, Score, Scorer, Subject

GOLDEN = Path(__file__).parent / "fixtures" / "scoring" / "golden.json"
PRIVATE_VALUE = "hunter2"

# A made-up stack. No test reads the real config/profile.yaml.
STACK: dict[str, Any] = {
    "products": [
        {"name": "Terraform", "aliases": ["tf"], "cpe": ["hashicorp:terraform"]},
        {"name": "Vault", "aliases": ["HashiCorp Vault"]},
        {"name": "Kubernetes", "aliases": ["k8s"]},
    ],
    "muted_keywords": ["webinar", "sponsored post"],
}


def scorer(**changes: Any) -> Scorer:
    return Scorer(Profile.model_validate({**STACK, **changes}))


def subject(
    title: str = "A flaw in Example Server",
    excerpt: str = "Patch now.",
    *,
    category: str = "vendor",
    tags: tuple[str, ...] = (),
    tier: int = 2,
    cves: tuple[str, ...] = (),
) -> Subject:
    """An item that says nothing of the stack, from a source without a floor, unless told."""
    return Subject(title=title, excerpt=excerpt, category=category, tags=tags, tier=tier, cves=cves)


def words(vendor: str, product: str) -> dict[str, Any]:
    return {"vendor": vendor, "product": product, "cpe": False}


def score(item: Subject | None = None, known: dict[str, Known] | None = None) -> Score:
    return scorer().score(item or subject(), known or {})


ONE, TWO, THREE = "CVE-2026-1000", "CVE-2026-2000", "CVE-2026-3000"


# An item that says nothing


def test_an_item_that_says_nothing_scores_nothing() -> None:
    result = score()

    assert (result.value, result.reasons, result.band, result.stack) == (0, (), STORED, False)


def test_without_a_profile_nothing_of_the_stack_counts() -> None:
    plain = Scorer(Profile())

    result = plain.score(subject("A flaw in Terraform", cves=(ONE,)), {ONE: Known(kev=True)})

    assert (result.value, result.reasons, result.stack) == (30, (f"{ONE} in KEV",), False)


# The stack in the text


def test_a_product_in_the_title_counts() -> None:
    result = score(subject("A flaw in Terraform providers"))

    assert (result.value, result.reasons) == (40, ("stack: Terraform (title)",))
    assert (result.band, result.stack) == (FEED, True)


def test_a_product_in_the_excerpt_counts_for_less() -> None:
    result = score(subject(excerpt="It affects Terraform."))

    assert (result.value, result.reasons) == (20, ("stack: Terraform (excerpt)",))
    assert (result.band, result.stack) == (FEED, True)


def test_a_product_in_both_counts_for_both_and_is_one_reason() -> None:
    result = score(subject("A flaw in Terraform", "Terraform 1.9 fixes it."))

    assert (result.value, result.reasons) == (60, ("stack: Terraform (title and excerpt)",))


def test_a_product_is_named_by_its_name_whichever_alias_was_found() -> None:
    result = score(subject("A flaw in tf modules", "HashiCorp Vault is safe."))

    assert result.reasons == ("stack: Terraform (title)", "stack: Vault (excerpt)")
    assert result.value == 60


def test_several_products_in_one_place_count_once() -> None:
    # A round-up that names half the stack is no more about it than an article about one.
    result = score(subject("Fixes for Kubernetes, Vault and Terraform"))

    assert result.value == 40
    assert result.reasons == (
        "stack: Terraform (title)",
        "stack: Vault (title)",
        "stack: Kubernetes (title)",
    )


def test_several_products_in_the_excerpt_count_once_too() -> None:
    result = score(subject(excerpt="Fixes for Kubernetes, Vault and Terraform."))

    assert result.value == 20
    assert len(result.reasons) == 3


def test_the_products_are_given_in_the_order_of_the_profile() -> None:
    result = score(subject("Kubernetes and Vault", "Vault and Terraform"))

    assert result.reasons == (
        "stack: Terraform (excerpt)",
        "stack: Vault (title and excerpt)",
        "stack: Kubernetes (title)",
    )


def test_the_end_of_the_title_and_the_start_of_the_excerpt_are_no_name() -> None:
    result = score(subject("A statement from HashiCorp", "Vault is a common word."))

    # "HashiCorp Vault" is not there. The bare name is.
    assert result.reasons == ("stack: Vault (excerpt)",)


# A CVE that affects the stack


def test_a_cve_that_affects_a_product_counts() -> None:
    known = {ONE: Known(products=[words("HashiCorp", "Vault Enterprise")])}

    result = score(subject(cves=(ONE,)), known)

    assert (result.value, result.reasons) == (40, (f"{ONE} affects Vault",))
    assert (result.band, result.stack) == (FEED, True)


def test_a_cve_affects_a_product_by_the_cpe_names_of_both() -> None:
    exact = {"vendor": "hashicorp", "product": "terraform", "cpe": True}
    other = {"vendor": "hashicorp", "product": "terraform_enterprise", "cpe": True}

    assert score(subject(cves=(ONE,)), {ONE: Known(products=[exact])}).reasons == (
        f"{ONE} affects Terraform",
    )
    assert score(subject(cves=(ONE,)), {ONE: Known(products=[other])}).value == 0


def test_several_cves_of_one_product_count_once_and_are_one_reason() -> None:
    vault = Known(products=[words("HashiCorp", "Vault")])
    known = {ONE: vault, TWO: Known(products=[words("Example", "Server")]), THREE: vault}

    result = score(subject(cves=(THREE, TWO, ONE)), known)

    # The first that the item names, and how many more.
    assert (result.value, result.reasons) == (40, (f"{THREE} and 1 more affect Vault",))


def test_cves_of_several_products_count_once_with_a_reason_for_each() -> None:
    known = {
        ONE: Known(products=[words("Kubernetes", "kubelet")]),
        TWO: Known(products=[words("HashiCorp", "Vault"), words("HashiCorp", "Terraform")]),
        THREE: Known(products=[words("HashiCorp", "Vault")]),
    }

    result = score(subject(cves=(ONE, TWO, THREE)), known)

    assert result.value == 40
    assert result.reasons == (
        f"{TWO} affects Terraform",
        f"{TWO} and 1 more affect Vault",
        f"{ONE} affects Kubernetes",
    )


def test_a_cve_that_nothing_is_known_about_counts_for_nothing() -> None:
    assert score(subject(cves=(ONE, TWO)), {TWO: Known()}).value == 0
    assert score(subject(cves=(ONE,)), {TWO: Known(kev=True)}).value == 0


def test_only_the_cves_of_the_item_count() -> None:
    known = {ONE: Known(kev=True, epss=0.9, cvss=9.8, products=[words("HashiCorp", "Vault")])}

    assert score(subject(cves=()), known).value == 0


# What is known about the CVEs


def test_a_cve_known_to_be_exploited_counts() -> None:
    result = score(subject(cves=(ONE,)), {ONE: Known(kev=True)})

    assert (result.value, result.reasons) == (30, (f"{ONE} in KEV",))
    assert (result.band, result.stack) == (FEED, False)


def test_several_exploited_cves_count_once() -> None:
    known = {ONE: Known(kev=True), TWO: Known(), THREE: Known(kev=True)}

    result = score(subject(cves=(ONE, TWO, THREE)), known)

    assert (result.value, result.reasons) == (30, (f"{ONE} and 1 more in KEV",))


@pytest.mark.parametrize(
    ("epss", "said"),
    [
        (0.5, "50%"),
        (0.50001, "50%"),
        (0.919, "91%"),
        # Cut and not rounded, and not through a float: 0.57 times 100 is 56.99999999999999.
        (0.57, "57%"),
        (0.999999, "99%"),
        (1.0, "100%"),
    ],
)
def test_a_cve_likely_to_be_exploited_counts(epss: float, said: str) -> None:
    result = score(subject(cves=(ONE,)), {ONE: Known(epss=epss)})

    assert (result.value, result.reasons) == (15, (f"{ONE} EPSS {said}",))


@pytest.mark.parametrize("epss", [None, 0.0, 0.2, 0.49, 0.4999999, float("nan")])
def test_a_lower_epss_score_counts_for_nothing(epss: float | None) -> None:
    assert score(subject(cves=(ONE,)), {ONE: Known(epss=epss)}).value == 0


def test_the_highest_epss_score_is_the_one_that_is_said() -> None:
    known = {ONE: Known(epss=0.6), TWO: Known(epss=0.93), THREE: Known(epss=0.93)}

    result = score(subject(cves=(ONE, TWO, THREE)), known)

    # Of two that are equal, the one the item names first.
    assert (result.value, result.reasons) == (15, (f"{TWO} EPSS 93%",))


@pytest.mark.parametrize(("cvss", "said"), [(9.0, "9.0"), (9.8, "9.8"), (10.0, "10.0"), (9, "9.0")])
def test_a_critical_cve_counts(cvss: float, said: str) -> None:
    result = score(subject(cves=(ONE,)), {ONE: Known(cvss=cvss)})

    assert (result.value, result.reasons) == (10, (f"{ONE} CVSS {said}",))


@pytest.mark.parametrize("cvss", [None, 0.0, 7.5, 8.9, 8.99, float("nan")])
def test_a_lower_cvss_score_counts_for_nothing(cvss: float | None) -> None:
    assert score(subject(cves=(ONE,)), {ONE: Known(cvss=cvss)}).value == 0


def test_the_highest_cvss_score_is_the_one_that_is_said() -> None:
    known = {ONE: Known(cvss=9.1), TWO: Known(cvss=10.0), THREE: Known(cvss=10.0)}

    result = score(subject(cves=(ONE, TWO, THREE)), known)

    assert (result.value, result.reasons) == (10, (f"{TWO} CVSS 10.0",))


def test_a_score_that_is_no_number_does_not_hide_the_others() -> None:
    nothing = float("nan")
    known = {
        ONE: Known(epss=nothing, cvss=nothing),
        TWO: Known(epss=0.9, cvss=9.8),
        THREE: Known(epss=nothing, cvss=nothing),
    }

    result = score(subject(cves=(ONE, TWO, THREE)), known)

    assert (result.value, result.reasons) == (25, (f"{TWO} EPSS 90%", f"{TWO} CVSS 9.8"))


def test_a_cve_named_twice_is_counted_once() -> None:
    known = {ONE: Known(kev=True), TWO: Known(kev=True)}

    result = score(subject(cves=(ONE, TWO, ONE, TWO)), known)

    assert result.reasons == (f"{ONE} and 1 more in KEV",)


# Where the item comes from and what it is


def test_an_official_source_counts() -> None:
    result = score(subject(tier=1))

    assert (result.value, result.reasons, result.stack) == (10, ("official source",), False)
    assert score(subject(tier=2)).value == 0


@pytest.mark.parametrize(
    ("category", "tags", "said"),
    [
        ("vendor", ("postmortem",), "post-mortem"),
        ("vendor", ("CWE-79", "postmortem"), "post-mortem"),
        ("postmortem", (), "post-mortem"),
        ("analysis", (), "analysis"),
        # Both at once is still one signal.
        ("analysis", ("postmortem",), "post-mortem"),
        ("postmortem", ("postmortem",), "post-mortem"),
    ],
)
def test_a_post_mortem_or_an_analysis_counts(
    category: str, tags: tuple[str, ...], said: str
) -> None:
    result = score(subject(category=category, tags=tags))

    assert (result.value, result.reasons, result.stack) == (10, (said,), False)


@pytest.mark.parametrize("category", ["news", "gov", "vendor"])
def test_other_categories_and_tags_count_for_nothing(category: str) -> None:
    assert score(subject(category=category, tags=("CWE-79", "Postmortem"))).value == 0


# Muted keywords


@pytest.mark.parametrize(
    ("title", "excerpt"),
    [
        ("Join our webinar on Thursday", "Seats are limited."),
        ("A flaw in Example Server", "Details in our Webinar."),
        ("Webinar: a flaw in Example Server", "The webinar is on Thursday."),
    ],
)
def test_a_muted_keyword_takes_points_away(title: str, excerpt: str) -> None:
    result = score(subject(title, excerpt))

    assert (result.value, result.reasons) == (-100, ("muted: webinar",))
    assert (result.band, result.stack) == (STORED, False)


def test_several_muted_keywords_take_the_points_once() -> None:
    result = score(subject("A sponsored post", "About a webinar."))

    # In the order of the profile.
    assert (result.value, result.reasons) == (-100, ("muted: webinar", "muted: sponsored post"))


# All of it together


def test_the_signals_add_up_and_the_reasons_keep_one_order() -> None:
    known = {
        ONE: Known(kev=True, epss=0.97, cvss=9.8, products=[words("HashiCorp", "Vault")]),
        TWO: Known(epss=0.2, cvss=7.5),
    }
    item = subject(
        "Post-mortem: the Vault outage",
        "A webinar on Kubernetes follows.",
        category="analysis",
        tags=("postmortem",),
        tier=1,
        cves=(TWO, ONE),
    )

    result = score(item, known)

    assert result.value == 40 + 20 + 40 + 30 + 15 + 10 + 10 + 10 - 100
    assert result.reasons == (
        "stack: Vault (title)",
        "stack: Kubernetes (excerpt)",
        f"{ONE} affects Vault",
        f"{ONE} in KEV",
        f"{ONE} EPSS 97%",
        f"{ONE} CVSS 9.8",
        "official source",
        "post-mortem",
        "muted: webinar",
    )
    assert (result.band, result.stack) == (PRIORITY, True)


def test_the_same_input_gives_the_same_score() -> None:
    known = {ONE: Known(kev=True, epss=0.97), TWO: Known(cvss=9.9)}
    backwards = dict(reversed(list(known.items())))
    item = subject("A flaw in Vault and Terraform", cves=(ONE, TWO))

    first, second = scorer().score(item, known), scorer().score(item, backwards)

    assert first == second
    assert first.reasons == second.reasons


def test_the_weights_are_those_of_the_profile() -> None:
    weights = {
        "alias_in_title": 1,
        "alias_in_excerpt": 2,
        "affected_product": 4,
        "kev": 8,
        "epss": 16,
        "cvss": 32,
        "tier_1": 64,
        "postmortem_or_analysis": 128,
        "muted": -256,
    }
    own = scorer(weights=weights)
    known = {ONE: Known(kev=True, epss=0.9, cvss=9.8, products=[words("HashiCorp", "Vault")])}

    def value(item: Subject) -> int:
        return own.score(item, known).value

    assert value(subject("A flaw in Vault")) == 1
    assert value(subject(excerpt="A flaw in Vault")) == 2
    assert value(subject(cves=(ONE,))) == 4 + 8 + 16 + 32
    assert value(subject(tier=1)) == 64
    assert value(subject(tags=("postmortem",))) == 128
    assert value(subject("A webinar")) == -256


def test_a_signal_that_weighs_nothing_is_still_a_reason() -> None:
    # The reasons say what was found. The weights say how much it counts.
    quiet = scorer(weights={"kev": 0, "tier_1": 0})

    result = quiet.score(subject(tier=1, cves=(ONE,)), {ONE: Known(kev=True)})

    assert (result.value, result.reasons) == (0, (f"{ONE} in KEV", "official source"))


# The band


@pytest.mark.parametrize(
    ("title", "band"),
    [
        # 40 and 60 with the thresholds below: the score that meets a threshold is in.
        ("A flaw in Terraform", FEED),
        ("A flaw in Example Server", STORED),
    ],
)
def test_the_feed_threshold_decides_what_is_shown(title: str, band: str) -> None:
    exact = scorer(thresholds={"priority": 60, "feed": 40})

    assert exact.score(subject(title), {}).band == band
    assert scorer(thresholds={"priority": 60, "feed": 41}).score(subject(title), {}).band == STORED


def test_the_priority_threshold_decides_what_is_pinned() -> None:
    item = subject("A flaw in Terraform", "Terraform 1.9 fixes it.")

    assert scorer(thresholds={"priority": 60, "feed": 20}).score(item, {}).band == PRIORITY
    assert scorer(thresholds={"priority": 61, "feed": 20}).score(item, {}).band == FEED
    assert scorer(thresholds={"priority": 0, "feed": 0}).score(subject(), {}).band == PRIORITY


@pytest.mark.parametrize(
    ("category", "band"),
    [
        ("news", FEED),
        ("analysis", FEED),
        ("postmortem", FEED),
        ("gov", FEED),
        ("vendor", STORED),
        ("vuln-data", STORED),
        ("NEWS", STORED),
        ("", STORED),
    ],
)
def test_some_categories_are_in_the_feed_whatever_their_score(category: str, band: str) -> None:
    # A weight of nothing for the kind of article, so that the category alone decides.
    floor = scorer(weights={"postmortem_or_analysis": 0})

    result = floor.score(subject(category=category), {})

    assert (result.value, result.band) == (0, band)


def test_the_floor_does_not_lift_an_item_to_a_priority() -> None:
    assert score(subject(category="news")).band == FEED
    assert score(subject("A flaw in Terraform", "In Terraform.", category="news", tier=1)).band == (
        PRIORITY
    )


def test_a_muted_keyword_takes_the_floor_away() -> None:
    # Otherwise muting would do nothing for the very items that are always shown.
    result = score(subject("Join our webinar", category="news"))

    assert (result.value, result.band) == (-100, STORED)


def test_a_muted_item_that_still_scores_enough_is_shown() -> None:
    known = {ONE: Known(kev=True, products=[words("HashiCorp", "Vault")])}
    item = subject("A Vault webinar", "Vault 1.20 is out.", category="news", cves=(ONE,))

    result = score(item, known)

    assert (result.value, result.band) == (40 + 20 + 40 + 30 - 100, FEED)


# The profile is private


def test_a_score_does_not_print_its_reasons() -> None:
    # The reasons name the operator's products.
    own = Scorer(Profile.model_validate({"products": [{"name": PRIVATE_VALUE}]}))

    result = own.score(subject(f"A flaw in {PRIVATE_VALUE}"), {})

    assert result.reasons == (f"stack: {PRIVATE_VALUE} (title)",)
    assert PRIVATE_VALUE not in repr(result)
    assert PRIVATE_VALUE not in str(result)
    assert repr(result) == "Score(value=40, band='feed', stack=True)"
    assert PRIVATE_VALUE not in repr(own)


# Golden cases


def golden() -> dict[str, Any]:
    return json.loads(GOLDEN.read_text(encoding="utf-8"))  # type: ignore[no-any-return]  # a dict


def outcome(case: dict[str, Any], own: Scorer, known: dict[str, Known]) -> dict[str, Any]:
    result = own.score(Subject(**{**case["item"], "tags": tuple(case["item"]["tags"])}), known)
    return {
        "score": result.value,
        "band": result.band,
        "stack": result.stack,
        "reasons": list(result.reasons),
    }


def test_the_golden_cases_score_as_they_did() -> None:
    """Made-up items, signals and a made-up stack, with the score each one gets. A rule that
    changes shows here as a diff of the file: run the tests with UPDATE_GOLDEN=1 to write the
    new scores into it, and read the diff before it is committed.
    """
    data = golden()
    own = Scorer(Profile.model_validate(data["profile"]))
    known = {cve_id: Known(**facts) for cve_id, facts in data["known"].items()}
    scored = [{**case, "expect": outcome(case, own, known)} for case in data["cases"]]

    if os.environ.get("UPDATE_GOLDEN"):
        updated = json.dumps({**data, "cases": scored}, indent=2, ensure_ascii=False)
        GOLDEN.write_text(updated + "\n", encoding="utf-8")

    for case, now in zip(data["cases"], scored, strict=True):
        assert now["expect"] == case.get("expect"), case["name"]


def test_the_golden_cases_cover_every_signal_and_every_band() -> None:
    cases = golden()["cases"]

    names = [case["name"] for case in cases]
    assert len(names) == len(set(names)) >= 30
    reasons = [reason for case in cases for reason in case["expect"]["reasons"]]
    for start in ("stack: ", "muted: "):
        assert any(reason.startswith(start) for reason in reasons)
    for part in (" affects ", " in KEV", " EPSS ", " CVSS ", "official source", "post-mortem"):
        assert any(part in reason for reason in reasons)
    assert "analysis" in reasons
    assert {case["expect"]["band"] for case in cases} == {PRIORITY, FEED, STORED}
    assert {case["item"]["category"] for case in cases} >= {
        "news",
        "analysis",
        "postmortem",
        "gov",
        "vendor",
    }
