from collections.abc import Iterator
from datetime import UTC, date, datetime, timedelta

import pytest
from sqlalchemy import Connection, Engine, func, select

from threat_feed_aggregator import epss, nvd
from threat_feed_aggregator.database import create_database_engine, migrate
from threat_feed_aggregator.kev import KnownExploited
from threat_feed_aggregator.models import EpssScore, KevEntry, NvdLookup, NvdRecord
from threat_feed_aggregator.normalise import CleanEntry
from threat_feed_aggregator.settings import load_settings
from threat_feed_aggregator.signals import (
    Due,
    Refused,
    Replaced,
    due_nvd_lookups,
    load_epss,
    load_kev,
    load_nvd,
    replace_epss,
    replace_kev,
    save_nvd,
    save_nvd_lookup,
)
from threat_feed_aggregator.sources import Source
from threat_feed_aggregator.store import store_entries

ADDED = date(2026, 12, 1)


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


@pytest.fixture
def dashboard(engine: Engine) -> Iterator[Engine]:
    """The engine of the dashboard, which reads while the worker holds the write lock."""
    dashboard = create_database_engine(load_settings(), write_lock_at_begin=False)
    yield dashboard
    dashboard.dispose()


def listed(
    number: int, *, date_added: date = ADDED, name: str | None = None, ransomware: bool = False
) -> KnownExploited:
    return KnownExploited(
        cve_id=f"CVE-2026-{number}",
        date_added=date_added,
        name=f"Flaw {number}" if name is None else name,
        ransomware=ransomware,
    )


def many(*numbers: int) -> list[KnownExploited]:
    return [listed(number) for number in numbers]


def stored(connection: Connection) -> list[KevEntry]:
    rows = connection.execute(select(KevEntry).order_by(KevEntry.cve_id))
    return [KevEntry(**row._mapping) for row in rows]


def ids(connection: Connection) -> list[str]:
    return [entry.cve_id for entry in stored(connection)]


# The KEV catalog


def test_the_catalog_is_stored_as_it_was_read(connection: Connection) -> None:
    entries = [
        listed(1000),
        listed(
            2000, date_added=date(2021, 11, 3), name="Veeam Backup & Replication", ransomware=True
        ),
    ]

    assert replace_kev(connection, entries) == Replaced(added=2, removed=0)

    first, second = stored(connection)
    assert (first.cve_id, first.date_added, first.name, first.ransomware) == (
        "CVE-2026-1000",
        date(2026, 12, 1),
        "Flaw 1000",
        False,
    )
    assert (second.cve_id, second.date_added, second.name, second.ransomware) == (
        "CVE-2026-2000",
        date(2021, 11, 3),
        "Veeam Backup & Replication",
        True,
    )


def test_a_new_catalog_takes_the_place_of_the_old_one(connection: Connection) -> None:
    replace_kev(connection, many(*range(1000, 1020)))

    # CISA took one entry out, changed one and added two.
    changed = listed(1001, name="Renamed", ransomware=True, date_added=date(2026, 12, 2))
    new = [changed, *many(*range(1002, 1020)), *many(2000, 2001)]
    assert replace_kev(connection, new) == Replaced(added=2, removed=1)

    assert "CVE-2026-1000" not in ids(connection)
    assert len(ids(connection)) == 21
    renamed = next(entry for entry in stored(connection) if entry.cve_id == "CVE-2026-1001")
    assert (renamed.name, renamed.ransomware, renamed.date_added) == (
        "Renamed",
        True,
        date(2026, 12, 2),
    )


def test_the_same_catalog_again_changes_nothing(connection: Connection) -> None:
    replace_kev(connection, many(1000, 2000))

    assert replace_kev(connection, many(1000, 2000)) == Replaced(added=0, removed=0)
    assert ids(connection) == ["CVE-2026-1000", "CVE-2026-2000"]


def test_a_cve_listed_twice_is_stored_once_as_it_was_listed_first(connection: Connection) -> None:
    twice = [listed(1000, name="First"), listed(2000), listed(1000, name="Second")]

    assert replace_kev(connection, twice) == Replaced(added=2, removed=0)

    assert [(entry.cve_id, entry.name) for entry in stored(connection)] == [
        ("CVE-2026-1000", "First"),
        ("CVE-2026-2000", "Flaw 2000"),
    ]


def test_a_catalog_that_lost_a_tenth_of_its_entries_is_stored(connection: Connection) -> None:
    replace_kev(connection, many(*range(1000, 1100)))

    assert replace_kev(connection, many(*range(1010, 1100))) == Replaced(added=0, removed=10)
    assert len(ids(connection)) == 90


def test_a_catalog_that_lost_more_than_a_tenth_of_its_entries_is_refused(
    connection: Connection,
) -> None:
    # CISA takes out an entry now and then, never a tenth of them. This is a broken file,
    # and storing it would take the mark from entries that are still in the catalog.
    replace_kev(connection, many(*range(1000, 1100)))

    with pytest.raises(Refused) as refused:
        replace_kev(connection, many(*range(1011, 1100), *range(5000, 5500)))

    assert str(refused.value) == "the catalog lost 11 of its 100 entries"
    assert ids(connection) == [f"CVE-2026-{number}" for number in range(1000, 1100)]


def test_an_empty_catalog_does_not_replace_a_stored_one(connection: Connection) -> None:
    replace_kev(connection, many(1000))

    with pytest.raises(Refused, match="the catalog lost 1 of its 1 entries"):
        replace_kev(connection, [])

    assert ids(connection) == ["CVE-2026-1000"]


def test_nothing_into_nothing_is_no_change(connection: Connection) -> None:
    assert replace_kev(connection, []) == Replaced(added=0, removed=0)
    assert ids(connection) == []


def test_the_first_catalog_is_stored_whatever_its_size(connection: Connection) -> None:
    assert replace_kev(connection, many(1000)) == Replaced(added=1, removed=0)


def test_a_catalog_of_the_largest_size_is_stored(connection: Connection) -> None:
    replace_kev(connection, many(*range(10_000, 30_000)))

    assert connection.scalar(select(func.count()).select_from(KevEntry)) == 20_000


def test_replacing_is_part_of_the_callers_transaction(engine: Engine) -> None:
    with engine.begin() as connection:
        replace_kev(connection, many(*range(1000, 1020)))

    with engine.connect() as connection:
        assert replace_kev(connection, many(*range(1001, 1025))) == Replaced(added=5, removed=1)
        connection.rollback()

    with engine.connect() as connection:
        assert ids(connection) == [f"CVE-2026-{number}" for number in range(1000, 1020)]


def test_a_reader_never_sees_the_catalog_half_replaced(engine: Engine, dashboard: Engine) -> None:
    with engine.begin() as connection:
        replace_kev(connection, many(*range(1000, 1100)))

    with engine.connect() as writer, dashboard.connect() as reader:
        replace_kev(writer, many(*range(1005, 1110)))
        # Not committed yet: the reader still sees the whole old catalog.
        assert len(ids(reader)) == 100
        reader.rollback()
        writer.commit()
        assert len(ids(reader)) == 105


def test_text_is_stored_as_data_whatever_it_says(connection: Connection, engine: Engine) -> None:
    hostile = "Robert'); DROP TABLE kev_entries;--"

    replace_kev(connection, [listed(1000, name=hostile)])

    assert stored(connection)[0].name == hostile


def test_the_entries_of_the_cves_asked_for_are_read(connection: Connection) -> None:
    replace_kev(connection, [listed(1000, name="First", ransomware=True), *many(2000, 3000)])

    found = load_kev(connection, ["CVE-2026-1000", "CVE-2026-3000", "CVE-2026-9999"])

    # A CVE that is not in the catalog is not in the answer.
    assert found.keys() == {"CVE-2026-1000", "CVE-2026-3000"}
    first = found["CVE-2026-1000"]
    assert (first.cve_id, first.date_added, first.name, first.ransomware) == (
        "CVE-2026-1000",
        ADDED,
        "First",
        True,
    )


def test_the_entries_of_no_cves_are_none(connection: Connection) -> None:
    replace_kev(connection, many(1000))

    assert load_kev(connection, []) == {}


def test_the_entries_of_many_cves_are_read_at_once(connection: Connection) -> None:
    replace_kev(connection, many(*range(1000, 3000)))

    found = load_kev(connection, {f"CVE-2026-{number}" for number in range(500, 2500)})

    assert len(found) == 1500


# EPSS scores


def scores(*rows: tuple[int, float, float]) -> epss.Scores:
    """A checked file that scores CVE-2026-<number> for each row."""
    lines = [f"CVE-2026-{number},{score},{percentile}" for number, score, percentile in rows]
    return epss.parse(("cve,epss,percentile\n" + "\n".join(lines) + "\n").encode())


def scored(*numbers: int) -> epss.Scores:
    return scores(*((number, 0.5, 0.5) for number in numbers))


def stored_scores(connection: Connection) -> list[tuple[str, float, float]]:
    rows = connection.execute(select(EpssScore).order_by(EpssScore.cve_id))
    return [(row.cve_id, row.epss, row.percentile) for row in rows]


def test_the_scores_are_stored_as_they_were_read(connection: Connection) -> None:
    replace_epss(
        connection, scores((1000, 0.04753, 0.92303), (2000, 0.99999, 1.0), (3000, 0, 4e-05))
    )

    assert stored_scores(connection) == [
        ("CVE-2026-1000", 0.04753, 0.92303),
        ("CVE-2026-2000", 0.99999, 1.0),
        ("CVE-2026-3000", 0.0, 0.00004),
    ]


def test_a_new_file_takes_the_place_of_the_old_scores(connection: Connection) -> None:
    replace_epss(connection, scored(*range(1000, 1020)))

    # One CVE lost its score, one score changed and two CVEs are new.
    new = [
        (1001, 0.9, 0.99),
        *((n, 0.5, 0.5) for n in range(1002, 1020)),
        (2000, 0.1, 0.2),
        (2001, 0.1, 0.2),
    ]
    replace_epss(connection, scores(*new))

    found = dict(
        (cve_id, (score, percentile)) for cve_id, score, percentile in stored_scores(connection)
    )
    assert len(found) == 21
    assert "CVE-2026-1000" not in found
    assert found["CVE-2026-1001"] == (0.9, 0.99)
    assert found["CVE-2026-1002"] == (0.5, 0.5)
    assert found["CVE-2026-2001"] == (0.1, 0.2)


def test_a_cve_scored_twice_in_one_file_keeps_its_first_score(connection: Connection) -> None:
    replace_epss(connection, scores((1000, 0.1, 0.2), (2000, 0.5, 0.5), (1000, 0.9, 0.99)))

    assert stored_scores(connection) == [("CVE-2026-1000", 0.1, 0.2), ("CVE-2026-2000", 0.5, 0.5)]


def test_a_file_that_is_a_tenth_shorter_than_what_is_stored_is_stored(
    connection: Connection,
) -> None:
    replace_epss(connection, scored(*range(1000, 1100)))

    replace_epss(connection, scored(*range(1010, 1100)))

    assert len(stored_scores(connection)) == 90


def test_a_file_that_is_more_than_a_tenth_shorter_is_refused(connection: Connection) -> None:
    # The number of scored CVEs only grows. A file this much shorter was cut off, and
    # storing it would take the score from every CVE that is missing.
    replace_epss(connection, scored(*range(1000, 1100)))

    with pytest.raises(Refused) as refused:
        replace_epss(connection, scored(*range(1000, 1089)))

    assert str(refused.value) == "the file has 89 scores where 100 are stored"
    assert len(stored_scores(connection)) == 100


def test_the_first_file_is_stored_whatever_its_size(connection: Connection) -> None:
    replace_epss(connection, scored(1000))

    assert stored_scores(connection) == [("CVE-2026-1000", 0.5, 0.5)]


def test_a_file_of_many_scores_is_stored_whole(connection: Connection) -> None:
    # More than one batch, and a last batch that is not full.
    replace_epss(connection, scored(*range(10_000, 55_001)))

    assert connection.scalar(select(func.count()).select_from(EpssScore)) == 45_001
    assert connection.scalar(select(func.min(EpssScore.cve_id))) == "CVE-2026-10000"
    assert connection.scalar(select(func.max(EpssScore.cve_id))) == "CVE-2026-55000"


def test_replacing_the_scores_is_part_of_the_callers_transaction(engine: Engine) -> None:
    with engine.begin() as connection:
        replace_epss(connection, scored(*range(1000, 1020)))

    with engine.connect() as connection:
        replace_epss(connection, scored(*range(1001, 1025)))
        connection.rollback()

    with engine.connect() as connection:
        assert [row[0] for row in stored_scores(connection)] == [
            f"CVE-2026-{number}" for number in range(1000, 1020)
        ]


def test_a_reader_never_sees_the_scores_half_replaced(engine: Engine, dashboard: Engine) -> None:
    with engine.begin() as connection:
        replace_epss(connection, scored(*range(1000, 1100)))

    with engine.connect() as writer, dashboard.connect() as reader:
        replace_epss(writer, scored(*range(1005, 1110)))
        assert len(stored_scores(reader)) == 100
        reader.rollback()
        writer.commit()
        assert len(stored_scores(reader)) == 105


def test_the_scores_of_the_cves_asked_for_are_read(connection: Connection) -> None:
    replace_epss(connection, scores((1000, 0.04753, 0.92303), (2000, 0.5, 0.5), (3000, 0.9, 0.99)))

    found = load_epss(connection, ["CVE-2026-1000", "CVE-2026-3000", "CVE-2026-9999"])

    # A CVE without a score is not in the answer.
    assert found.keys() == {"CVE-2026-1000", "CVE-2026-3000"}
    first = found["CVE-2026-1000"]
    assert (first.cve_id, first.epss, first.percentile) == ("CVE-2026-1000", 0.04753, 0.92303)


def test_the_scores_of_no_cves_are_none(connection: Connection) -> None:
    replace_epss(connection, scored(1000))

    assert load_epss(connection, []) == {}


# NVD records

PUBLISHED = datetime(2026, 12, 16, 21, 22, 7, 210000, tzinfo=UTC)
VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


SCORE = nvd.Cvss(score=9.8, version="3.1", vector=VECTOR, source="nvd")
PRODUCTS = (nvd.Product("acme", "tool", cpe=True), nvd.Product("Acme Corp", "Acme Tool", cpe=False))


def record(
    number: int = 1000,
    *,
    status: str = "Analyzed",
    published_at: datetime | None = PUBLISHED,
    description: str | None = None,
    cvss: nvd.Cvss | None = SCORE,
    products: tuple[nvd.Product, ...] = PRODUCTS,
) -> nvd.Record:
    return nvd.Record(
        cve_id=f"CVE-2026-{number}",
        status=status,
        published_at=published_at,
        description=f"A flaw in tool {number}." if description is None else description,
        cvss=cvss,
        products=products,
    )


def stored_records(connection: Connection) -> list[NvdRecord]:
    rows = connection.execute(select(NvdRecord).order_by(NvdRecord.cve_id))
    return [NvdRecord(**row._mapping) for row in rows]


def columns(saved: NvdRecord) -> dict[str, object]:
    return {column.name: getattr(saved, column.name) for column in NvdRecord.__table__.columns}


def test_a_record_is_stored_as_it_was_read(connection: Connection) -> None:
    save_nvd(connection, record())

    [saved] = stored_records(connection)
    assert columns(saved) == {
        "cve_id": "CVE-2026-1000",
        "status": "Analyzed",
        "published_at": PUBLISHED,
        "description": "A flaw in tool 1000.",
        "cvss_score": 9.8,
        "cvss_version": "3.1",
        "cvss_vector": VECTOR,
        "cvss_source": "nvd",
        "products": [
            {"vendor": "acme", "product": "tool", "cpe": True},
            {"vendor": "Acme Corp", "product": "Acme Tool", "cpe": False},
        ],
    }
    assert saved.published_at is not None
    assert saved.published_at.tzinfo is UTC


def test_a_record_without_a_score_a_date_or_products_is_stored_without_them(
    connection: Connection,
) -> None:
    rejected = record(status="Rejected", published_at=None, description="", cvss=None, products=())

    save_nvd(connection, rejected)

    [saved] = stored_records(connection)
    assert columns(saved) == {
        "cve_id": "CVE-2026-1000",
        "status": "Rejected",
        "published_at": None,
        "description": "",
        "cvss_score": None,
        "cvss_version": None,
        "cvss_vector": None,
        "cvss_source": None,
        "products": [],
    }


def test_a_newer_answer_about_a_cve_replaces_every_field(connection: Connection) -> None:
    save_nvd(connection, record(status="Awaiting Analysis", cvss=nvd.Cvss(7.5, "4.0", "", "cna")))

    later = record(
        status="Analyzed",
        description="Now described by NVD.",
        published_at=PUBLISHED.replace(year=2025),
        products=(nvd.Product("acme", "tool", cpe=True),),
    )
    save_nvd(connection, later)

    [saved] = stored_records(connection)
    assert (saved.status, saved.description, saved.published_at) == (
        "Analyzed",
        "Now described by NVD.",
        PUBLISHED.replace(year=2025),
    )
    assert (saved.cvss_score, saved.cvss_version, saved.cvss_vector, saved.cvss_source) == (
        9.8,
        "3.1",
        VECTOR,
        "nvd",
    )
    assert saved.products == [{"vendor": "acme", "product": "tool", "cpe": True}]


def test_a_score_that_nvd_took_back_is_gone(connection: Connection) -> None:
    save_nvd(connection, record())

    save_nvd(connection, record(status="Rejected", cvss=None, products=()))

    [saved] = stored_records(connection)
    assert (saved.cvss_score, saved.cvss_version, saved.cvss_vector, saved.cvss_source) == (
        None,
        None,
        None,
        None,
    )
    assert saved.products == []


def test_each_cve_has_its_own_record(connection: Connection) -> None:
    save_nvd(connection, record(1000))
    save_nvd(connection, record(2000, status="Deferred"))
    save_nvd(connection, record(1000, status="Modified"))

    assert [(saved.cve_id, saved.status) for saved in stored_records(connection)] == [
        ("CVE-2026-1000", "Modified"),
        ("CVE-2026-2000", "Deferred"),
    ]


def test_saving_a_record_is_part_of_the_callers_transaction(engine: Engine) -> None:
    with engine.begin() as connection:
        save_nvd(connection, record(1000))

    with engine.connect() as connection:
        save_nvd(connection, record(1000, status="Modified"))
        save_nvd(connection, record(2000))
        connection.rollback()

    with engine.connect() as connection:
        assert [(saved.cve_id, saved.status) for saved in stored_records(connection)] == [
            ("CVE-2026-1000", "Analyzed")
        ]


def test_the_text_of_a_record_is_stored_as_data_whatever_it_says(connection: Connection) -> None:
    hostile = "Robert'); DROP TABLE nvd_records;--"
    products = (nvd.Product(hostile, '{"cpe": true}', cpe=False),)

    save_nvd(connection, record(description=hostile, status=hostile, products=products))

    [saved] = stored_records(connection)
    assert (saved.description, saved.status) == (hostile, hostile)
    assert saved.products == [{"vendor": hostile, "product": '{"cpe": true}', "cpe": False}]


def test_a_record_with_the_most_products_it_can_have_is_stored(connection: Connection) -> None:
    many = tuple(
        nvd.Product("v" * 100, f"{number:03}" + "p" * 97, cpe=True) for number in range(100)
    )

    save_nvd(connection, record(products=many))

    [saved] = stored_records(connection)
    assert len(saved.products) == 100
    assert saved.products[-1]["product"] == "099" + "p" * 97


def test_the_records_of_the_cves_asked_for_are_read(connection: Connection) -> None:
    for number in (1000, 2000, 3000):
        save_nvd(connection, record(number))

    found = load_nvd(connection, ["CVE-2026-1000", "CVE-2026-3000", "CVE-2026-9999"])

    # A CVE without a record is not in the answer.
    assert found.keys() == {"CVE-2026-1000", "CVE-2026-3000"}
    first = found["CVE-2026-1000"]
    assert (first.cve_id, first.cvss_score, first.description) == (
        "CVE-2026-1000",
        9.8,
        "A flaw in tool 1000.",
    )
    assert first.products[0] == {"vendor": "acme", "product": "tool", "cpe": True}


def test_the_records_of_no_cves_are_none(connection: Connection) -> None:
    save_nvd(connection, record())

    assert load_nvd(connection, []) == {}


# Which CVEs NVD is asked about, and when

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
MONTH_AGO = NOW - timedelta(days=30)
NEWS = Source.model_validate(
    {"id": "news", "adapter": "rss", "url": "https://news.example/rss", "category": "news"}
)


def named(connection: Connection, path: str, days_ago: float, *numbers: int) -> None:
    """Store an item, published that long ago, that names CVE-2026-<number> for each number."""
    entry = CleanEntry(
        title="Title",
        url=f"https://news.example/{path}",
        excerpt="",
        published_at=NOW - timedelta(days=days_ago),
        cves=tuple(f"CVE-2026-{number}" for number in numbers),
    )
    store_entries(connection, NEWS, [entry], now=NOW)


def asked(connection: Connection, number: int, *, days_ago: float, again_in_days: float) -> None:
    """Record that NVD was asked about a CVE that long ago, and is to be asked again."""
    then = NOW - timedelta(days=days_ago)
    save_nvd_lookup(
        connection, f"CVE-2026-{number}", now=then, next_ask_at=NOW + timedelta(days=again_in_days)
    )


def due(connection: Connection, limit: int = 10) -> tuple[list[str], int]:
    found, total = due_nvd_lookups(connection, now=NOW, active_since=MONTH_AGO, limit=limit)
    return [one.cve_id for one in found], total


def test_a_cve_that_an_item_names_and_nvd_was_never_asked_about_is_due(
    connection: Connection,
) -> None:
    named(connection, "a", 1, 1000)

    found, total = due_nvd_lookups(connection, now=NOW, active_since=MONTH_AGO, limit=10)

    assert found == [Due(cve_id="CVE-2026-1000", first_asked_at=None)]
    assert total == 1


def test_nothing_is_due_when_no_item_names_a_cve(connection: Connection) -> None:
    named(connection, "plain", 1)
    # A record of a CVE that no item names, and a lookup that is long overdue.
    save_nvd(connection, record(5000))
    asked(connection, 5000, days_ago=90, again_in_days=-60)

    assert due(connection) == ([], 0)


def test_the_cve_that_was_named_last_is_asked_about_first(connection: Connection) -> None:
    named(connection, "old", 20, 1000, 2000)
    named(connection, "new", 1, 3000)
    named(connection, "middle", 5, 2000, 4000)

    # CVE-2026-2000 counts by the newest item that names it.
    assert due(connection) == (
        ["CVE-2026-3000", "CVE-2026-2000", "CVE-2026-4000", "CVE-2026-1000"],
        4,
    )


def test_a_cve_is_not_asked_about_again_before_its_time(connection: Connection) -> None:
    named(connection, "a", 1, 1000, 2000, 3000)
    asked(connection, 1000, days_ago=1, again_in_days=0.5)
    asked(connection, 2000, days_ago=1, again_in_days=0)
    asked(connection, 3000, days_ago=1, again_in_days=-0.5)

    # At its time and after it, not before.
    assert due(connection) == (["CVE-2026-3000", "CVE-2026-2000"], 2)


def test_a_cve_that_was_never_asked_about_comes_before_one_that_is_asked_again(
    connection: Connection,
) -> None:
    named(connection, "a", 1, 1000, 2000, 3000, 4000)
    asked(connection, 1000, days_ago=9, again_in_days=-3)
    asked(connection, 3000, days_ago=9, again_in_days=-7)

    # Then the one that has waited longest past its time.
    assert due(connection) == (
        ["CVE-2026-2000", "CVE-2026-4000", "CVE-2026-3000", "CVE-2026-1000"],
        4,
    )


def test_a_cve_that_no_item_has_named_for_a_month_is_not_asked_about_again(
    connection: Connection,
) -> None:
    named(connection, "old", 31, 1000)
    named(connection, "edge", 30, 2000)
    named(connection, "recent", 29, 3000)
    named(connection, "old-and-new", 200, 4000)
    named(connection, "new", 2, 4000)
    for number in (1000, 2000, 3000, 4000):
        asked(connection, number, days_ago=40, again_in_days=-1)

    assert sorted(due(connection)[0]) == ["CVE-2026-3000", "CVE-2026-4000"]


def test_a_cve_named_only_long_ago_is_still_asked_about_once(connection: Connection) -> None:
    # The items were stored while nothing asked NVD, or before this release.
    named(connection, "old", 100, 1000)

    assert due(connection) == (["CVE-2026-1000"], 1)


def test_only_as_many_as_asked_for_are_given_and_all_are_counted(connection: Connection) -> None:
    named(connection, "a", 1, *range(1000, 1012))
    named(connection, "b", 2, *range(2000, 2008))
    for number in range(2000, 2008):
        asked(connection, number, days_ago=3, again_in_days=-1)

    found, total = due(connection, limit=14)

    assert total == 20
    assert len(found) == 14
    # The twelve that were never asked about, then two of the eight that are due again.
    assert sorted(found[:12]) == [f"CVE-2026-{number}" for number in range(1000, 1012)]
    assert all(cve_id.startswith("CVE-2026-20") for cve_id in found[12:])
    assert due(connection, limit=3)[1] == 20


def test_a_cve_that_is_due_again_says_when_it_was_first_asked_about(
    connection: Connection,
) -> None:
    named(connection, "a", 1, 1000)
    asked(connection, 1000, days_ago=9, again_in_days=-3)
    asked(connection, 1000, days_ago=4, again_in_days=-1)

    [found], _total = due_nvd_lookups(connection, now=NOW, active_since=MONTH_AGO, limit=10)

    # The first time, however often it was asked about since.
    assert found == Due(cve_id="CVE-2026-1000", first_asked_at=NOW - timedelta(days=9))
    assert found.first_asked_at is not None
    assert found.first_asked_at.tzinfo is UTC


def test_a_lookup_is_stored_with_the_time_of_the_next_one(connection: Connection) -> None:
    save_nvd_lookup(connection, "CVE-2026-1000", now=NOW, next_ask_at=NOW + timedelta(hours=6))
    later = NOW + timedelta(hours=7)
    save_nvd_lookup(connection, "CVE-2026-1000", now=later, next_ask_at=later + timedelta(days=2))
    save_nvd_lookup(connection, "CVE-2026-2000", now=later, next_ask_at=later + timedelta(hours=6))

    rows = connection.execute(select(NvdLookup).order_by(NvdLookup.cve_id)).all()

    assert [(row.cve_id, row.first_asked_at, row.next_ask_at) for row in rows] == [
        ("CVE-2026-1000", NOW, later + timedelta(days=2)),
        ("CVE-2026-2000", later, later + timedelta(hours=6)),
    ]


def test_saving_a_lookup_is_part_of_the_callers_transaction(engine: Engine) -> None:
    with engine.connect() as connection:
        named(connection, "a", 1, 1000)
        connection.commit()
        save_nvd_lookup(connection, "CVE-2026-1000", now=NOW, next_ask_at=NOW + timedelta(days=1))
        connection.rollback()

    with engine.connect() as connection:
        assert due(connection) == (["CVE-2026-1000"], 1)


def test_many_cves_are_looked_through_quickly(connection: Connection) -> None:
    for batch in range(40):
        named(
            connection, f"item{batch}", batch % 28, *range(10_000 + batch * 50, 10_050 + batch * 50)
        )
    for number in range(10_000, 11_000):
        asked(connection, number, days_ago=5, again_in_days=1)

    found, total = due(connection, limit=50)

    assert (len(found), total) == (50, 1000)
