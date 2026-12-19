from collections.abc import Iterator
from datetime import date

import pytest
from sqlalchemy import Connection, Engine, func, select

from threat_feed_aggregator.database import create_database_engine, migrate
from threat_feed_aggregator.kev import KnownExploited
from threat_feed_aggregator.models import KevEntry
from threat_feed_aggregator.settings import load_settings
from threat_feed_aggregator.signals import Refused, Replaced, load_kev, replace_kev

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
