from collections.abc import Iterator
from datetime import UTC, date, datetime

import pytest
from sqlalchemy import Connection, Engine, func, select

from threat_feed_aggregator import epss, nvd
from threat_feed_aggregator.database import create_database_engine, migrate
from threat_feed_aggregator.kev import KnownExploited
from threat_feed_aggregator.models import EpssScore, KevEntry, NvdRecord
from threat_feed_aggregator.settings import load_settings
from threat_feed_aggregator.signals import (
    Refused,
    Replaced,
    load_epss,
    load_kev,
    load_nvd,
    replace_epss,
    replace_kev,
    save_nvd,
)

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


def test_a_reader_never_sees_the_catalog_half_replaced(engine: Engine) -> None:
    with engine.begin() as connection:
        replace_kev(connection, many(*range(1000, 1100)))

    with engine.connect() as writer, engine.connect() as reader:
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


def test_a_reader_never_sees_the_scores_half_replaced(engine: Engine) -> None:
    with engine.begin() as connection:
        replace_epss(connection, scored(*range(1000, 1100)))

    with engine.connect() as writer, engine.connect() as reader:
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
