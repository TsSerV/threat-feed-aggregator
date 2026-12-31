"""Sessions: who is signed in to the dashboard.

A login gives the browser an id, 256 random bits in a cookie, and the database keeps the
SHA-256 of it: whoever reads the database, or a backup of it, cannot sign in with what it
holds. A session ends when it was idle for a week, a month after it was started however much
it is used, when the reader signs out, and with a new password.

With `state.py`, these are the only rows that `web` writes (ADR-006), and the same rule
holds: a transaction begins with a statement that writes, and reads nothing before it, since
SQLite refuses a write in a transaction that has read before the worker wrote. Finding a
session is a read and waits for nobody.
"""

import hashlib
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import Connection, delete, insert, or_, select, update

from threat_feed_aggregator.models import LoginSession
from threat_feed_aggregator.passwords import Hash

# A session that was not used for this long has ended.
IDLE = timedelta(days=7)
# And so has one that was started this long ago, however much it is used.
MAX_AGE = timedelta(days=30)
# How often the time a session was last seen is written: not with every page. An hour is
# little against the week that it is compared with.
TOUCH_EVERY = timedelta(hours=1)

# 32 random bytes, in the alphabet that a cookie takes as it is.
ID_BYTES = 32
_ID = re.compile("[A-Za-z0-9_-]{43}")
# How much of the hash of a hash ties a session to it.
MARK_LENGTH = 16


@dataclass(frozen=True)
class Found:
    """A session that is alive."""

    # It was last seen long enough ago for that to be written again: `touch`.
    due: bool


def is_id(text: str) -> bool:
    """Whether a text has the form of the id of a session."""
    return _ID.fullmatch(text) is not None


def mark_of(known: Hash) -> str:
    """What ties a session to the password that was set when it was made. A session with
    another mark is one from before a new password, and has ended.

    A part of the hash of the hash: it tells one from another and gives nothing of either
    away.
    """
    return hashlib.sha256(known.text.encode()).hexdigest()[:MARK_LENGTH]


def start(connection: Connection, *, made_with: str, now: datetime) -> str:
    """Start a session and return its id, for the cookie. The sessions that have ended are
    deleted on the way, so the table holds as many rows as there are browsers signed in.

    Nothing is committed here: the caller decides what else belongs to the same transaction.
    """
    ended = or_(
        LoginSession.created_at <= now - MAX_AGE,
        LoginSession.seen_at <= now - IDLE,
        LoginSession.made_with != made_with,
    )
    connection.execute(delete(LoginSession).where(ended))
    # A new id with every login: nothing that a browser had before is taken over.
    session_id = secrets.token_urlsafe(ID_BYTES)
    connection.execute(
        insert(LoginSession).values(
            id_hash=_hashed(session_id), created_at=now, seen_at=now, made_with=made_with
        )
    )
    return session_id


def find(connection: Connection, session_id: str, *, made_with: str, now: datetime) -> Found | None:
    """The session with that id, if it is alive at `now` and was made with the password that
    is set.
    """
    if not is_id(session_id):
        return None
    row = connection.execute(
        select(LoginSession.created_at, LoginSession.seen_at).where(
            LoginSession.id_hash == _hashed(session_id), LoginSession.made_with == made_with
        )
    ).one_or_none()
    if row is None or row.created_at <= now - MAX_AGE or row.seen_at <= now - IDLE:
        return None
    return Found(due=row.seen_at <= now - TOUCH_EVERY)


def touch(connection: Connection, session_id: str, *, now: datetime) -> None:
    """Write that a session was seen at `now`. The time never goes back: of two requests at
    once, the earlier one can be written last.
    """
    if is_id(session_id):
        seen_before = LoginSession.seen_at < now
        connection.execute(
            update(LoginSession)
            .where(LoginSession.id_hash == _hashed(session_id), seen_before)
            .values(seen_at=now)
        )


def end(connection: Connection, session_id: str) -> None:
    """Delete a session: the reader signed out."""
    if is_id(session_id):
        connection.execute(delete(LoginSession).where(LoginSession.id_hash == _hashed(session_id)))


def _hashed(session_id: str) -> str:
    return hashlib.sha256(session_id.encode()).hexdigest()
