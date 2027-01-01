"""Database tables. docs/architecture.md, section 4, describes the whole data model.

A column or table is added, with its migration, together with the code that uses it.
"""

from datetime import UTC, date, datetime
from typing import Any, ClassVar

from sqlalchemy import (
    JSON,
    DateTime,
    Dialect,
    ForeignKey,
    MetaData,
    String,
    TypeDecorator,
    false,
    true,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class UtcDateTime(TypeDecorator[datetime]):
    """A point in time. SQLite has no time zones, so it is stored in UTC and read back as UTC."""

    impl = DateTime
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            raise ValueError("a time without a time zone is ambiguous")
        return value.astimezone(UTC).replace(tzinfo=None)

    def process_result_value(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        return None if value is None else value.replace(tzinfo=UTC)


class Base(DeclarativeBase):
    # Migrations refer to constraints by name, and SQLite gives them none by itself.
    metadata = MetaData(
        naming_convention={
            "ix": "ix_%(table_name)s_%(column_0_N_name)s",
            "uq": "uq_%(table_name)s_%(column_0_N_name)s",
            "ck": "ck_%(table_name)s_%(constraint_name)s",
            "fk": "fk_%(table_name)s_%(column_0_N_name)s",
            "pk": "pk_%(table_name)s",
        }
    )
    type_annotation_map: ClassVar[dict[Any, Any]] = {datetime: UtcDateTime}


class Item(Base):
    """Anything with a URL that a source published. All text is plain text, never HTML."""

    __tablename__ = "items"

    # SHA-256 of the canonical URL, in hex, so a second copy conflicts with the first.
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    source_id: Mapped[str]
    category: Mapped[str]
    title: Mapped[str]
    url: Mapped[str]
    excerpt: Mapped[str]
    # When the source gives no usable date, the time the item was first seen.
    published_at: Mapped[datetime] = mapped_column(index=True)
    first_seen_at: Mapped[datetime]
    # What the article is, such as postmortem, and the CWE ids it names, such as CWE-79, in
    # the order they were found. A list, and empty for most items.
    tags: Mapped[list[str]] = mapped_column(JSON, server_default="[]")
    # How much the item matters to the operator, by the rules of scoring.py, with the profile
    # the worker read last. What a row is given when it is stored is the score of nothing:
    # the worker scores it at the end of the same cycle.
    score: Mapped[int] = mapped_column(index=True, server_default="0")
    # Why: one short line for every signal that was met. They name products of the profile,
    # so they are as private as the profile is.
    reasons: Mapped[list[str]] = mapped_column(JSON, server_default="[]")
    # What the score means with the thresholds of the profile: priority, feed or stored. Kept
    # here so that the dashboard never reads the profile.
    band: Mapped[str] = mapped_column(server_default="feed")
    # A product of the profile is named in the item, or affected by a CVE that it names.
    stack: Mapped[bool] = mapped_column(server_default=false())
    # The cluster of the item: the id of the earliest item that is about the same CVE, by the
    # rule of clusters.py. Missing for an item that names no CVE, and until the worker has
    # looked at the item.
    cluster_id: Mapped[str | None] = mapped_column(String(64), index=True)


class ItemCve(Base):
    """An item names a CVE in its title or its text. One row for each pair."""

    __tablename__ = "item_cves"

    # The mentions go when their item goes.
    item_id: Mapped[str] = mapped_column(
        ForeignKey("items.id", ondelete="CASCADE"), primary_key=True
    )
    # In the one form that cve.find gives. Indexed, for the items that name one CVE.
    cve_id: Mapped[str] = mapped_column(String(28), primary_key=True, index=True)
    # Its place among the CVEs of the item, from 0, in the order the item names them: the
    # title first. The whole text is not stored, so this order cannot be worked out later.
    position: Mapped[int]


class ItemState(Base):
    """What the reader has said about an item. One row for an item, and none for an item
    that was never marked.

    There is no column for a user: the dashboard has one reader by design, and a login
    guards the same rows. This is the only table that `web` writes.
    """

    __tablename__ = "item_state"

    # The state goes when its item goes.
    item_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("items.id", ondelete="CASCADE"), primary_key=True
    )
    # When it was marked as read, and missing while it is unread.
    read_at: Mapped[datetime | None]
    # When it was bookmarked, and missing while it is not.
    bookmarked_at: Mapped[datetime | None]


class DeletedItem(Base):
    """An item that was deleted for its age and had no date of its own: its feed gave none,
    and the item was taken as published when it was first seen.

    While its feed still carries the entry, nothing but this row tells it from a new one:
    it would be stored again, as published today. An item whose feed gave its date needs no
    row, because that date says that it is too old to store (retention.py).
    """

    __tablename__ = "deleted_items"
    # Only ever asked by its key, and the key is all there is: without a row id SQLite
    # keeps an id once, in the tree of the key itself.
    # The lint exception: ruff wants ClassVar here, and SQLAlchemy's typing of the name forbids it.
    __table_args__ = {"sqlite_with_rowid": False}  # noqa: RUF012

    # The id the item had. No foreign key: the item is not stored any more.
    item_id: Mapped[str] = mapped_column(String(64), primary_key=True)


class LoginSession(Base):
    """A browser that is signed in to the dashboard. One row for each, and none while the
    login is switched off. `web` writes this table, through `sessions.py`, and no other role
    touches it.
    """

    __tablename__ = "sessions"
    # Asked by its key with every page, and by nothing else: without a row id SQLite keeps
    # the rows in the tree of the key itself.
    # The lint exception: ruff wants ClassVar here, and SQLAlchemy's typing of the name forbids it.
    __table_args__ = {"sqlite_with_rowid": False}  # noqa: RUF012

    # The SHA-256 of the id that the cookie holds, in hex. The id itself is stored nowhere.
    id_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    # When the reader signed in. A session ends a fixed time after it.
    created_at: Mapped[datetime]
    # When the session was last used, to the hour. It ends when that is too long ago.
    seen_at: Mapped[datetime]
    # A mark of the password that was set at the login (`sessions.mark_of`): a session from
    # before a new password has ended.
    made_with: Mapped[str] = mapped_column(String(16))


class KevEntry(Base):
    """A CVE in the CISA catalog of Known Exploited Vulnerabilities, as the last read gave it.

    The table is the catalog: an entry that CISA takes out is gone after the next read.
    """

    __tablename__ = "kev_entries"

    cve_id: Mapped[str] = mapped_column(String(28), primary_key=True)
    # The day CISA put it into the catalog.
    date_added: Mapped[date]
    # CISA's name for the vulnerability, as plain text. Empty when the catalog gives none.
    name: Mapped[str]
    # CISA knows of ransomware campaigns that use it.
    ransomware: Mapped[bool]


class EpssScore(Base):
    """The EPSS score of a CVE, as the last file of FIRST gave it. One row for every CVE that
    has a score, whether an item names it or not, so a CVE named for the first time has its
    score at once.
    """

    __tablename__ = "epss_scores"
    # Only ever asked by its key, and large: without a row id SQLite keeps the rows in the
    # tree of the key itself, at about two thirds of the size.
    # The lint exception: ruff wants ClassVar here, and SQLAlchemy's typing of the name forbids it.
    __table_args__ = {"sqlite_with_rowid": False}  # noqa: RUF012

    cve_id: Mapped[str] = mapped_column(String(28), primary_key=True)
    # The estimated chance of exploitation in the next 30 days, from 0 to 1.
    epss: Mapped[float]
    # The share of all scored CVEs with a lower score, from 0 to 1.
    percentile: Mapped[float]


class NvdRecord(Base):
    """What NVD says about a CVE, as its last answer gave it. One row for each CVE that NVD
    was asked about and has a record of.
    """

    __tablename__ = "nvd_records"

    cve_id: Mapped[str] = mapped_column(String(28), primary_key=True)
    # As NVD words it, such as "Analyzed", "Awaiting Analysis" or "Rejected".
    status: Mapped[str]
    published_at: Mapped[datetime | None]
    # The English description, as plain text. Empty when the record has none.
    description: Mapped[str]
    # One CVSS score, taken by the rule in nvd.py, or nothing when the record has none.
    # From 0 to 10.
    cvss_score: Mapped[float | None]
    # The version of the standard the score is by: "4.0", "3.1", "3.0" or "2.0".
    cvss_version: Mapped[str | None]
    # Empty when the record gives no vector that can be shown.
    cvss_vector: Mapped[str | None]
    # Whose score it is: "nvd", "cna" for the vendor that assigned the CVE, or "other".
    cvss_source: Mapped[str | None]
    # The products the record names, as a list of {"vendor", "product", "cpe"}: the names of
    # CPEs first ("cpe": true), then the vendor's own words. Kept from the start, although
    # nothing reads them yet: to have them later, NVD would have to be asked about every CVE
    # again, at a few requests a minute.
    products: Mapped[list[dict[str, Any]]] = mapped_column(JSON)


class NvdLookup(Base):
    """That NVD was asked about a CVE, and when it is to be asked again. There is a row whether
    NVD had a record or not: a CVE it does not know yet is not asked about on every turn.
    """

    __tablename__ = "nvd_lookups"

    cve_id: Mapped[str] = mapped_column(String(28), primary_key=True)
    # From when the age of a CVE is counted that NVD gives no date for.
    first_asked_at: Mapped[datetime]
    next_ask_at: Mapped[datetime]


class SourceState(Base):
    """What the worker remembers between polls. The source itself is configuration."""

    __tablename__ = "source_state"

    source_id: Mapped[str] = mapped_column(primary_key=True)
    # Sent back to the source, so it can answer "not modified".
    etag: Mapped[str | None]
    last_modified: Mapped[str | None]
    last_success_at: Mapped[datetime | None]
    consecutive_failures: Mapped[int] = mapped_column(default=0)
    # Empty means due now.
    next_poll_at: Mapped[datetime | None]
    # What the source gives, "items" or "signals". The sources file is the worker's alone, so
    # this is how the dashboard tells a feed that was read from a catalog that was read.
    kind: Mapped[str] = mapped_column(default="items")
    # What else the file says of the source that a page may say: its category, and whether
    # it is switched on. The worker writes both when it reads the file. The address is not
    # kept here: it can carry a token, and the dashboard has no use for it.
    category: Mapped[str] = mapped_column(server_default="")
    enabled: Mapped[bool] = mapped_column(server_default=true())
    # Why the last poll failed, in the words of the log. Missing after a poll that worked.
    last_failure: Mapped[str | None]
