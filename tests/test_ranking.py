from collections.abc import Iterator
from datetime import UTC, date, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import Connection, Engine, event, insert, select

from threat_feed_aggregator import ranking
from threat_feed_aggregator.database import create_database_engine, migrate
from threat_feed_aggregator.models import EpssScore, Item, KevEntry, NvdRecord
from threat_feed_aggregator.normalise import CleanEntry
from threat_feed_aggregator.profile import Profile
from threat_feed_aggregator.ranking import Scored, score_all, score_some
from threat_feed_aggregator.scoring import Scorer
from threat_feed_aggregator.settings import load_settings
from threat_feed_aggregator.sources import Source
from threat_feed_aggregator.store import store_entries

NOW = datetime(2026, 12, 18, 12, tzinfo=UTC)
EARLIER = NOW - timedelta(hours=3)
ONE, TWO, THREE = "CVE-2026-1000", "CVE-2026-2000", "CVE-2026-3000"

# A made-up stack. No test reads the real config/profile.yaml.
STACK: dict[str, Any] = {
    "products": [
        {"name": "Terraform", "cpe": ["hashicorp:terraform"]},
        {"name": "Vault", "aliases": ["HashiCorp Vault"]},
    ],
    "muted_keywords": ["webinar"],
}


def source(name: str, category: str = "vendor", tier: int = 2) -> Source:
    fields = {"id": name, "adapter": "rss", "url": f"https://{name}.example/feed"}
    return Source.model_validate({**fields, "category": category, "tier": tier})


VENDOR = source("vendor")
OFFICIAL = source("official", tier=1)
NEWS = source("news", "news")
TIERS = {"vendor": 2, "official": 1, "news": 2}


def scorer(**changes: Any) -> Scorer:
    return Scorer(Profile.model_validate({**STACK, **changes}))


@pytest.fixture
def engine() -> Iterator[Engine]:
    settings = load_settings()
    migrate(settings)
    engine = create_database_engine(settings)
    yield engine
    engine.dispose()


@pytest.fixture
def connection(engine: Engine) -> Iterator[Connection]:
    with engine.connect() as connection:
        yield connection


def entry(
    path: str,
    title: str = "A flaw in Example Server",
    excerpt: str = "Patch now.",
    *,
    cves: tuple[str, ...] = (),
    tags: tuple[str, ...] = (),
) -> CleanEntry:
    return CleanEntry(
        title=title,
        url=f"https://example.com/{path}",
        excerpt=excerpt,
        published_at=EARLIER,
        cves=cves,
        tags=tags,
    )


def store(
    connection: Connection, origin: Source, *entries: CleanEntry, now: datetime = NOW
) -> None:
    store_entries(connection, origin, list(entries), now=now)


def in_kev(connection: Connection, *cve_ids: str) -> None:
    rows = [
        {"cve_id": cve_id, "date_added": date(2026, 12, 1), "name": "", "ransomware": False}
        for cve_id in cve_ids
    ]
    connection.execute(insert(KevEntry), rows)


def with_epss(connection: Connection, cve_id: str, epss: float) -> None:
    connection.execute(insert(EpssScore), [{"cve_id": cve_id, "epss": epss, "percentile": 0.9}])


def with_nvd(
    connection: Connection, cve_id: str, cvss: float | None = None, products: Any = ()
) -> None:
    row = {
        "cve_id": cve_id,
        "status": "Analyzed",
        "published_at": None,
        "description": "",
        "cvss_score": cvss,
        "cvss_version": "3.1" if cvss is not None else None,
        "cvss_vector": None,
        "cvss_source": "nvd" if cvss is not None else None,
        "products": list(products),
    }
    connection.execute(insert(NvdRecord), [row])


def words(vendor: str, product: str) -> dict[str, Any]:
    return {"vendor": vendor, "product": product, "cpe": False}


def scores(connection: Connection) -> dict[str, tuple[int, str, bool, list[str]]]:
    """What each item scores, by the last part of its address."""
    rows = connection.execute(select(Item.url, Item.score, Item.band, Item.stack, Item.reasons))
    return {
        row.url.removeprefix("https://example.com/"): (row.score, row.band, row.stack, row.reasons)
        for row in rows
    }


def updates(connection: Connection) -> list[str]:
    """Collects the statements that change rows from here on."""
    seen: list[str] = []

    def note(_conn: Any, _cursor: Any, statement: str, *_rest: Any) -> None:
        if statement.lstrip().upper().startswith("UPDATE"):
            seen.append(statement)

    event.listen(connection, "before_cursor_execute", note)
    return seen


# Every item


def test_every_stored_item_is_scored_against_the_profile(connection: Connection) -> None:
    store(connection, VENDOR, entry("stack", "A flaw in Terraform"), entry("plain"))
    store(connection, NEWS, entry("news"))

    done = score_all(connection, scorer(), TIERS)

    assert scores(connection) == {
        "stack": (40, "feed", True, ["stack: Terraform (title)"]),
        # A bulletin that names nothing is stored only. News is kept by its category.
        "plain": (0, "stored", False, []),
        "news": (0, "feed", False, []),
    }
    # The news item had the score of nothing in the feed before, and has it still.
    assert done == Scored(scored=3, changed=2)


def test_what_is_known_about_the_cves_of_an_item_counts(connection: Connection) -> None:
    store(connection, VENDOR, entry("a", cves=(ONE,)), entry("b", cves=(TWO,)), entry("c"))
    in_kev(connection, ONE)
    with_epss(connection, ONE, 0.94)
    with_epss(connection, TWO, 0.2)
    with_nvd(connection, ONE, 9.8, [words("HashiCorp", "Vault")])
    with_nvd(connection, TWO, 7.5, [words("Example", "Server")])

    score_all(connection, scorer(), TIERS)

    assert scores(connection) == {
        "a": (
            40 + 30 + 15 + 10,
            "priority",
            True,
            [f"{ONE} affects Vault", f"{ONE} in KEV", f"{ONE} EPSS 94%", f"{ONE} CVSS 9.8"],
        ),
        "b": (0, "stored", False, []),
        "c": (0, "stored", False, []),
    }


def test_the_excerpt_of_an_item_counts(connection: Connection) -> None:
    store(connection, VENDOR, entry("a", excerpt="It affects Terraform 1.9."))

    score_all(connection, scorer(), TIERS)

    assert scores(connection)["a"] == (20, "feed", True, ["stack: Terraform (excerpt)"])


def test_a_cve_that_one_source_alone_knows_counts(connection: Connection) -> None:
    store(connection, VENDOR, entry("score", cves=(ONE,)), entry("record", cves=(TWO,)))
    with_epss(connection, ONE, 0.6)
    with_nvd(connection, TWO, 9.1)

    score_all(connection, scorer(), TIERS)

    assert scores(connection) == {
        "score": (15, "stored", False, [f"{ONE} EPSS 60%"]),
        "record": (10, "stored", False, [f"{TWO} CVSS 9.1"]),
    }


def test_a_cve_that_no_source_knows_counts_for_nothing(connection: Connection) -> None:
    store(connection, VENDOR, entry("a", cves=(ONE, TWO, THREE)))
    # Known to one source each, and to none.
    in_kev(connection, ONE)
    with_nvd(connection, TWO)

    score_all(connection, scorer(), TIERS)

    assert scores(connection)["a"] == (30, "feed", False, [f"{ONE} in KEV"])


def test_a_product_is_matched_by_the_cpe_names_of_the_record(connection: Connection) -> None:
    store(connection, VENDOR, entry("exact", cves=(ONE,)), entry("other", cves=(TWO,)))
    with_nvd(
        connection, ONE, products=[{"vendor": "hashicorp", "product": "terraform", "cpe": True}]
    )
    with_nvd(
        connection,
        TWO,
        products=[{"vendor": "hashicorp", "product": "terraform_enterprise", "cpe": True}],
    )

    score_all(connection, scorer(), TIERS)

    assert scores(connection)["exact"] == (40, "feed", True, [f"{ONE} affects Terraform"])
    assert scores(connection)["other"] == (0, "stored", False, [])


def test_the_cves_of_an_item_keep_the_order_in_which_it_names_them(connection: Connection) -> None:
    store(connection, VENDOR, entry("a", cves=(THREE, ONE, TWO)))
    in_kev(connection, ONE, TWO, THREE)

    score_all(connection, scorer(), TIERS)

    assert scores(connection)["a"][3] == [f"{THREE} and 2 more in KEV"]


def test_the_tags_and_the_category_of_an_item_count(connection: Connection) -> None:
    store(connection, VENDOR, entry("tagged", tags=("postmortem", "CWE-79")))
    store(connection, source("analysis", "analysis"), entry("analysis"))

    score_all(connection, scorer(), {**TIERS, "analysis": 2})

    assert scores(connection) == {
        "tagged": (10, "stored", False, ["post-mortem"]),
        "analysis": (10, "feed", False, ["analysis"]),
    }


def test_a_muted_keyword_counts(connection: Connection) -> None:
    store(connection, NEWS, entry("a", "Join our webinar"))

    score_all(connection, scorer(), TIERS)

    assert scores(connection)["a"] == (-100, "stored", False, ["muted: webinar"])


# The tier of a source


def test_the_tier_is_what_the_sources_file_says_now(connection: Connection) -> None:
    store(connection, OFFICIAL, entry("a"))

    score_all(connection, scorer(), TIERS)
    assert scores(connection)["a"] == (10, "stored", False, ["official source"])

    # The operator takes the mark off the source, and the items it gave follow.
    assert score_all(connection, scorer(), {**TIERS, "official": 2}) == Scored(1, 1)
    assert scores(connection)["a"] == (0, "stored", False, [])


def test_an_item_of_a_source_that_left_the_file_is_of_no_special_tier(
    connection: Connection,
) -> None:
    store(connection, OFFICIAL, entry("a"))

    score_all(connection, scorer(), {})

    assert scores(connection)["a"] == (0, "stored", False, [])


# Only what changed is written


def test_scoring_again_writes_nothing(connection: Connection) -> None:
    store(connection, VENDOR, entry("a", "A flaw in Terraform"), entry("b"))
    score_all(connection, scorer(), TIERS)
    written = updates(connection)

    again = score_all(connection, scorer(), TIERS)

    assert again == Scored(scored=2, changed=0)
    assert written == []


def test_only_the_rows_that_change_are_written(connection: Connection) -> None:
    store(connection, VENDOR, entry("a", cves=(ONE,)), entry("b", cves=(TWO,)), entry("c"))
    score_all(connection, scorer(), TIERS)
    in_kev(connection, TWO)

    assert score_all(connection, scorer(), TIERS) == Scored(scored=3, changed=1)
    assert scores(connection)["b"] == (30, "feed", False, [f"{TWO} in KEV"])


@pytest.mark.parametrize(
    ("profile", "after"),
    [
        # Another score, the same band.
        ({"weights": {"alias_in_title": 50}}, (50, "feed", True, ["stack: Terraform (title)"])),
        # The same score, another band.
        (
            {"thresholds": {"priority": 40, "feed": 20}},
            (40, "priority", True, ["stack: Terraform (title)"]),
        ),
        # The same score and band, another reason.
        (
            {"products": [{"name": "HashiCorp Terraform", "aliases": ["Terraform"]}]},
            (40, "feed", True, ["stack: HashiCorp Terraform (title)"]),
        ),
        # Nothing of the stack any more.
        ({"products": []}, (0, "stored", False, [])),
    ],
)
def test_a_changed_profile_changes_what_differs(
    profile: dict[str, Any], after: tuple[Any, ...], connection: Connection
) -> None:
    store(connection, VENDOR, entry("a", "A flaw in Terraform"))
    score_all(connection, scorer(), TIERS)

    assert score_all(connection, scorer(**profile), TIERS) == Scored(scored=1, changed=1)

    assert scores(connection)["a"] == after


def test_a_row_whose_score_stays_and_whose_reasons_change_is_written(
    connection: Connection,
) -> None:
    # A weight of nothing: the product is found, and the score stays what it was.
    store(connection, VENDOR, entry("a", "A flaw in Terraform"))
    silent = scorer(weights={"alias_in_title": 0}, products=[])
    score_all(connection, silent, TIERS)
    assert scores(connection)["a"] == (0, "stored", False, [])

    score_all(connection, scorer(weights={"alias_in_title": 0}), TIERS)

    assert scores(connection)["a"] == (0, "stored", True, ["stack: Terraform (title)"])


# Some items


def test_the_items_first_seen_since_a_moment_are_scored(connection: Connection) -> None:
    store(connection, VENDOR, entry("old", "A flaw in Terraform"), now=EARLIER)
    store(connection, VENDOR, entry("new", "A flaw in Terraform"), entry("newer"), now=NOW)

    done = score_some(connection, scorer(), TIERS, since=NOW, cves=())

    assert done == Scored(scored=2, changed=2)
    assert scores(connection) == {
        # Not looked at: it keeps what it was stored with.
        "old": (0, "feed", False, []),
        "new": (40, "feed", True, ["stack: Terraform (title)"]),
        "newer": (0, "stored", False, []),
    }


def test_the_items_that_name_one_of_some_cves_are_scored(connection: Connection) -> None:
    store(
        connection,
        VENDOR,
        entry("one", cves=(ONE,)),
        entry("both", cves=(THREE, TWO)),
        entry("other", cves=(THREE,)),
        entry("none"),
        now=EARLIER,
    )
    in_kev(connection, ONE, TWO, THREE)

    done = score_some(connection, scorer(), TIERS, since=NOW, cves=[ONE, TWO])

    assert done == Scored(scored=2, changed=2)
    assert scores(connection) == {
        "one": (30, "feed", False, [f"{ONE} in KEV"]),
        # Everything about the item counts, not only the CVE it was chosen for.
        "both": (30, "feed", False, [f"{THREE} and 1 more in KEV"]),
        "other": (0, "feed", False, []),
        "none": (0, "feed", False, []),
    }


def test_an_item_that_is_new_and_names_a_cve_is_scored_once(connection: Connection) -> None:
    store(connection, VENDOR, entry("a", cves=(ONE,)), entry("b"), now=NOW)
    store(connection, VENDOR, entry("c", cves=(ONE,)), entry("d"), now=EARLIER)

    done = score_some(connection, scorer(), TIERS, since=NOW, cves=[ONE])

    # Three were looked at, each once, and the fourth was not.
    assert done == Scored(scored=3, changed=3)
    assert scores(connection)["d"] == (0, "feed", False, [])


def test_nothing_new_and_no_cve_is_nothing_to_score(connection: Connection) -> None:
    store(connection, VENDOR, entry("a", "A flaw in Terraform", cves=(ONE,)), now=EARLIER)
    written = updates(connection)

    assert score_some(connection, scorer(), TIERS, since=NOW, cves=()) == Scored(0, 0)
    assert score_some(connection, scorer(), TIERS, since=NOW, cves=[TWO]) == Scored(0, 0)
    assert written == []


def test_an_empty_table_is_nothing_to_score(connection: Connection) -> None:
    assert score_all(connection, scorer(), TIERS) == Scored(0, 0)


# Many items


def test_many_items_are_scored_a_batch_at_a_time(
    connection: Connection, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ranking, "BATCH", 3)
    names = [f"item-{number}" for number in range(8)]
    store(connection, VENDOR, *(entry(name, "A flaw in Terraform", cves=(ONE,)) for name in names))
    in_kev(connection, ONE)

    assert score_all(connection, scorer(), TIERS) == Scored(scored=8, changed=8)
    assert score_some(connection, scorer(), TIERS, since=NOW, cves=()) == Scored(8, 0)

    assert {name: outcome[0] for name, outcome in scores(connection).items()} == dict.fromkeys(
        names, 70
    )


def test_a_batch_of_items_that_name_many_cves_is_scored(connection: Connection) -> None:
    # The largest a batch can be: every item with as many CVEs as an item keeps.
    assert ranking.BATCH == 500
    batch = [
        entry(str(item), cves=tuple(f"CVE-2026-{item * 100 + cve}" for cve in range(50)))
        for item in range(1000, 1000 + ranking.BATCH)
    ]
    store(connection, VENDOR, *batch)
    in_kev(connection, "CVE-2026-100000", "CVE-2026-149949")

    assert score_all(connection, scorer(), TIERS) == Scored(scored=500, changed=500)

    outcome = scores(connection)
    assert outcome["1000"] == (30, "feed", False, ["CVE-2026-100000 in KEV"])
    assert outcome["1499"] == (30, "feed", False, ["CVE-2026-149949 in KEV"])


# The caller's transaction


def test_scoring_is_part_of_the_callers_transaction(engine: Engine) -> None:
    with engine.begin() as connection:
        store(connection, VENDOR, entry("a", "A flaw in Terraform"))
    with engine.connect() as connection:
        score_all(connection, scorer(), TIERS)
        assert scores(connection)["a"][0] == 40
        connection.rollback()

    with engine.connect() as connection:
        assert scores(connection)["a"] == (0, "feed", False, [])


def test_a_record_of_nvd_is_taken_as_it_came(connection: Connection) -> None:
    # The products of a record are NVD's. An entry that is no product stops nothing.
    store(connection, VENDOR, entry("a", cves=(ONE,)))
    with_nvd(connection, ONE, 9.1, [None, "Vault", {"product": 7}, words("HashiCorp", "Vault")])

    score_all(connection, scorer(), TIERS)

    assert scores(connection)["a"] == (
        50,
        "feed",
        True,
        [f"{ONE} affects Vault", f"{ONE} CVSS 9.1"],
    )
