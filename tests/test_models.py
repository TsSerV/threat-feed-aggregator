from collections.abc import Iterator
from datetime import UTC, datetime, timedelta, timezone

import pytest
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.exc import StatementError
from sqlalchemy.orm import Session

from threat_feed_aggregator.models import Base, SourceState


@pytest.fixture
def engine() -> Iterator[Engine]:
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    yield engine
    engine.dispose()


def test_a_new_source_has_never_been_polled(engine: Engine) -> None:
    with Session(engine) as session:
        session.add(SourceState(source_id="cert-ua"))
        session.commit()

        state = session.get_one(SourceState, "cert-ua")
        assert state.next_poll_at is None
        assert state.last_success_at is None
        assert state.consecutive_failures == 0
        assert state.kind == "items"


def test_times_are_stored_in_utc_and_come_back_with_a_time_zone(engine: Engine) -> None:
    kyiv = timezone(timedelta(hours=2))

    with Session(engine) as session:
        session.add(
            SourceState(
                source_id="cert-ua", next_poll_at=datetime(2026, 12, 17, 1, 30, tzinfo=kyiv)
            )
        )
        session.commit()

        stored = session.scalar(text("SELECT next_poll_at FROM source_state"))
        assert str(stored).startswith("2026-12-16 23:30:00")
        state = session.get_one(SourceState, "cert-ua")
        assert state.next_poll_at == datetime(2026, 12, 16, 23, 30, tzinfo=UTC)
        assert state.next_poll_at.tzinfo == UTC


def test_a_time_without_a_time_zone_is_rejected(engine: Engine) -> None:
    naive = datetime(2026, 12, 17)

    with Session(engine) as session:
        session.add(SourceState(source_id="cert-ua", next_poll_at=naive))
        with pytest.raises(StatementError, match="time zone"):
            session.commit()
