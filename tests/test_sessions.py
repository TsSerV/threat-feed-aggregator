import hashlib
import re
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import Connection, Engine, event, insert, select

from threat_feed_aggregator import sessions
from threat_feed_aggregator.database import create_database_engine, migrate
from threat_feed_aggregator.models import LoginSession
from threat_feed_aggregator.passwords import hash_password
from threat_feed_aggregator.sessions import (
    IDLE,
    MAX_AGE,
    TOUCH_EVERY,
    Found,
    end,
    find,
    is_id,
    mark_of,
    start,
    touch,
)
from threat_feed_aggregator.settings import load_settings

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
MOMENT = timedelta(microseconds=1)
# What ties a session to the password it was made with.
MARK, OTHER_MARK = "a" * 16, "b" * 16


@pytest.fixture
def engine() -> Iterator[Engine]:
    settings = load_settings()
    migrate(settings)
    # As the dashboard has it: the only role that writes this table.
    engine = create_database_engine(settings, write_lock_at_begin=False)
    yield engine
    engine.dispose()


@pytest.fixture
def connection(engine: Engine) -> Iterator[Connection]:
    with engine.connect() as connection:
        yield connection


def rows(connection: Connection) -> list[tuple[str, datetime, datetime, str]]:
    stored = connection.execute(select(LoginSession).order_by(LoginSession.created_at))
    return [(row.id_hash, row.created_at, row.seen_at, row.made_with) for row in stored]


def statements(connection: Connection) -> list[str]:
    """Collects the first word of every statement that is run from here on."""
    seen: list[str] = []

    def note(_conn: Any, _cursor: Any, statement: str, *_rest: Any) -> None:
        seen.append(statement.split()[0].upper())

    event.listen(connection, "before_cursor_execute", note)
    return seen


# Starting one


def test_a_session_has_an_id_of_256_random_bits(connection: Connection) -> None:
    first = start(connection, made_with=MARK, now=NOW)
    second = start(connection, made_with=MARK, now=NOW)

    # 32 bytes, written in the alphabet that an address and a cookie take as they are.
    assert re.fullmatch("[A-Za-z0-9_-]{43}", first)
    assert re.fullmatch("[A-Za-z0-9_-]{43}", second)
    assert first != second
    assert is_id(first)


def test_the_id_is_not_stored_only_its_hash(connection: Connection) -> None:
    session_id = start(connection, made_with=MARK, now=NOW)

    # Whoever reads the database, or a backup of it, cannot sign in with what it holds.
    assert rows(connection) == [(hashlib.sha256(session_id.encode()).hexdigest(), NOW, NOW, MARK)]
    assert session_id not in repr(rows(connection))


def test_starting_is_part_of_the_callers_transaction(engine: Engine) -> None:
    with engine.connect() as connection:
        start(connection, made_with=MARK, now=NOW)
        connection.rollback()

    with engine.connect() as connection:
        assert rows(connection) == []


# Finding one


def test_a_session_that_was_started_is_found(connection: Connection) -> None:
    session_id = start(connection, made_with=MARK, now=NOW)

    assert find(connection, session_id, made_with=MARK, now=NOW) == Found(due=False)


@pytest.mark.parametrize(
    "unknown",
    [
        "",
        "x",
        "A" * 42,
        "A" * 44,
        "A" * 43,  # the form of an id, and never given out
        "\u0410" * 43,
        "A" * 42 + "=",
        "A" * 42 + "\n",
        "' OR 1=1 --" + "A" * 32,
    ],
)
def test_what_is_no_id_of_a_session_is_not_found(connection: Connection, unknown: str) -> None:
    start(connection, made_with=MARK, now=NOW)

    assert find(connection, unknown, made_with=MARK, now=NOW) is None
    assert is_id(unknown) == (unknown == "A" * 43)


def test_only_what_has_the_form_of_an_id_is_asked_about(connection: Connection) -> None:
    seen = statements(connection)

    # A megabyte in a cookie is not hashed, and the database is not asked.
    assert find(connection, "A" * 1_000_000, made_with=MARK, now=NOW) is None

    assert seen == []


def test_a_session_ends_when_it_was_idle_for_seven_days(connection: Connection) -> None:
    session_id = start(connection, made_with=MARK, now=NOW)

    assert find(connection, session_id, made_with=MARK, now=NOW + IDLE - MOMENT) is not None
    assert find(connection, session_id, made_with=MARK, now=NOW + IDLE) is None
    assert timedelta(days=7) == IDLE


def test_a_session_ends_thirty_days_after_it_was_started_however_much_it_is_used(
    connection: Connection,
) -> None:
    session_id = start(connection, made_with=MARK, now=NOW)
    # Used every day.
    for day in range(1, 31):
        touch(connection, session_id, now=NOW + timedelta(days=day) - MOMENT)

    assert find(connection, session_id, made_with=MARK, now=NOW + MAX_AGE - MOMENT) is not None
    assert find(connection, session_id, made_with=MARK, now=NOW + MAX_AGE) is None
    assert timedelta(days=30) == MAX_AGE


def test_a_session_from_before_a_new_password_is_not_found(connection: Connection) -> None:
    session_id = start(connection, made_with=MARK, now=NOW)

    assert find(connection, session_id, made_with=OTHER_MARK, now=NOW) is None
    assert find(connection, session_id, made_with=MARK, now=NOW) is not None


def test_one_session_does_not_stand_for_another(connection: Connection) -> None:
    first = start(connection, made_with=MARK, now=NOW)
    second = start(connection, made_with=MARK, now=NOW + timedelta(days=6))

    # The first is idle too long by then, the second is not.
    later = NOW + timedelta(days=8)
    assert find(connection, first, made_with=MARK, now=later) is None
    assert find(connection, second, made_with=MARK, now=later) is not None


# The time it was last seen


def test_a_session_is_due_to_be_seen_again_after_an_hour(connection: Connection) -> None:
    session_id = start(connection, made_with=MARK, now=NOW)

    within = find(connection, session_id, made_with=MARK, now=NOW + TOUCH_EVERY - MOMENT)
    after = find(connection, session_id, made_with=MARK, now=NOW + TOUCH_EVERY)

    # Not written with every page: once an hour is enough to tell seven idle days.
    assert (within, after) == (Found(due=False), Found(due=True))
    assert timedelta(hours=1) == TOUCH_EVERY


def test_a_session_that_is_seen_stays_alive(connection: Connection) -> None:
    session_id = start(connection, made_with=MARK, now=NOW)
    seen = NOW + timedelta(days=6)

    touch(connection, session_id, now=seen)

    [(_id, created, last, _mark)] = rows(connection)
    assert (created, last) == (NOW, seen)
    # Seven days count from when it was last seen.
    assert find(connection, session_id, made_with=MARK, now=seen + IDLE - MOMENT) == Found(due=True)
    assert find(connection, session_id, made_with=MARK, now=seen) == Found(due=False)


def test_the_time_a_session_was_last_seen_never_goes_back(connection: Connection) -> None:
    session_id = start(connection, made_with=MARK, now=NOW)
    touch(connection, session_id, now=NOW + timedelta(hours=5))

    # Two requests at once, the earlier one written last.
    touch(connection, session_id, now=NOW + timedelta(hours=2))

    assert rows(connection)[0][2] == NOW + timedelta(hours=5)


def test_seeing_one_session_leaves_the_others_as_they_were(connection: Connection) -> None:
    first = start(connection, made_with=MARK, now=NOW)
    start(connection, made_with=MARK, now=NOW)

    touch(connection, first, now=NOW + timedelta(hours=2))
    touch(connection, "A" * 43, now=NOW + timedelta(hours=3))
    touch(connection, "no id at all", now=NOW + timedelta(hours=3))

    assert sorted(row[2] for row in rows(connection)) == [NOW, NOW + timedelta(hours=2)]


# Ending one


def test_a_session_that_was_ended_is_gone(connection: Connection) -> None:
    first = start(connection, made_with=MARK, now=NOW)
    second = start(connection, made_with=MARK, now=NOW)

    end(connection, first)

    assert find(connection, first, made_with=MARK, now=NOW) is None
    assert find(connection, second, made_with=MARK, now=NOW) is not None
    assert len(rows(connection)) == 1


def test_ending_what_is_no_session_changes_nothing(connection: Connection) -> None:
    start(connection, made_with=MARK, now=NOW)

    end(connection, "A" * 43)
    end(connection, "no id at all")

    assert len(rows(connection)) == 1


def put(
    connection: Connection,
    name: str,
    *,
    created: datetime,
    seen: datetime,
    made_with: str = MARK,
) -> None:
    """A session as an earlier login left it, under a name in place of the hash of its id."""
    connection.execute(
        insert(LoginSession).values(
            id_hash=name.ljust(64, "-"), created_at=created, seen_at=seen, made_with=made_with
        )
    )


def test_starting_a_session_clears_away_those_that_have_ended(connection: Connection) -> None:
    lately = NOW - MOMENT
    put(connection, "idle", created=NOW - IDLE, seen=NOW - IDLE)
    put(connection, "idle-tomorrow", created=NOW - IDLE, seen=NOW - IDLE + MOMENT)
    put(connection, "old", created=NOW - MAX_AGE, seen=lately)
    put(connection, "old-tomorrow", created=NOW - MAX_AGE + MOMENT, seen=lately)
    put(connection, "of-another-password", created=lately, seen=lately, made_with=OTHER_MARK)

    new = start(connection, made_with=MARK, now=NOW)

    kept = {row[0].rstrip("-") for row in rows(connection)}
    assert kept == {"idle-tomorrow", "old-tomorrow", hashlib.sha256(new.encode()).hexdigest()}


# How the table is written


@pytest.mark.parametrize("change", ["start", "touch", "end"])
def test_a_change_reads_nothing_before_it_writes(connection: Connection, change: str) -> None:
    session_id = start(connection, made_with=MARK, now=NOW)
    connection.commit()
    seen = statements(connection)

    if change == "start":
        start(connection, made_with=MARK, now=NOW)
    elif change == "touch":
        touch(connection, session_id, now=NOW + timedelta(hours=2))
    else:
        end(connection, session_id)

    # SQLite refuses a write in a transaction that read before the worker wrote. A
    # statement that writes waits for the worker instead.
    expected = {"start": ["BEGIN", "DELETE", "INSERT"], "touch": ["BEGIN", "UPDATE"]}
    assert seen == expected.get(change, ["BEGIN", "DELETE"])


# The mark of a password


def test_the_mark_of_a_hash_tells_one_password_from_another() -> None:
    known = hash_password("correct horse battery staple")
    another = hash_password("correct horse battery staple")

    mark = mark_of(known)

    assert re.fullmatch("[0-9a-f]{16}", mark)
    assert mark == mark_of(known)
    # Another hash of the same password is another password that was set.
    assert mark != mark_of(another)
    # It says nothing of the hash that could be put back together.
    assert mark not in known.text
    assert mark == hashlib.sha256(known.text.encode()).hexdigest()[:16]
    assert sessions.MARK_LENGTH == 16
