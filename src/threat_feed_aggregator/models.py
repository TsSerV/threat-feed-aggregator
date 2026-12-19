"""Database tables. docs/architecture.md, section 4, describes the whole data model.

A column or table is added, with its migration, together with the code that uses it.
"""

from datetime import UTC, date, datetime
from typing import Any, ClassVar

from sqlalchemy import DateTime, Dialect, ForeignKey, MetaData, String, TypeDecorator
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
