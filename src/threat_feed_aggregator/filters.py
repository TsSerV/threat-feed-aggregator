"""What the Feed view can be asked for, as its address says it.

The state of the view lives in its address, so a view can be linked and the back button
works. This module reads such an address and writes one, and reads nothing else: not the
database, and not the request.

Every value has a type and a length limit. A value that does not fit refuses the whole
address: a view without that filter would show something else than was asked for, and say
nothing about it.
"""

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from datetime import date
from typing import get_args
from urllib.parse import urlencode

from threat_feed_aggregator import search
from threat_feed_aggregator.sources import MAX_ID_LENGTH, SIGNALS_CATEGORY, SOURCE_ID, Category

# The categories an item can have: those of the sources that give items.
CATEGORIES = frozenset(get_args(Category.__value__)) - {SIGNALS_CATEGORY}
# The longest tag there is has eight characters, CWE-1234.
MAX_TAG_LENGTH = 30
# Words of letters and digits with hyphens between them, as the tags of tags.py are. The
# digits are named one by one: \d would also take the digits of every other script.
_TAG = re.compile("[0-9A-Za-z]+(-[0-9A-Za-z]+)*")
_SOURCE = re.compile(SOURCE_ID)
# A day as a date field of a form sends it.
_DAY = re.compile("[0-9]{4}-[0-9]{2}-[0-9]{2}")
# Six digits: more pages than a database of this kind has items.
_PAGE = re.compile("[1-9][0-9]{0,5}")
# What a ticked box sends.
_TICKED = "1"


class Refused(ValueError):
    """An address asks for something that the Feed view does not have.

    It names the filter and never the value: what the reader searched for is in no message.
    """


@dataclass(frozen=True)
class Filters:
    """What a Feed view shows. As it is made here, without a value, it is the whole feed."""

    # What the reader typed into the search, with single spaces. Not printed with the rest:
    # it is the reader's own business, and a printed value can end up in a log.
    query: str = field(default="", repr=False)
    category: str = ""
    # The id of a source.
    source: str = ""
    tag: str = ""
    # The first and the last day of a range, in UTC. Either end can be open.
    since: date | None = None
    until: date | None = None
    # Only the items that match the stack, that are unread, that are bookmarked.
    stack: bool = False
    unread: bool = False
    bookmarked: bool = False
    # Also the items that score below the feed threshold.
    low: bool = False
    # From 1.
    page: int = 1

    @property
    def filtered(self) -> bool:
        """Whether this is less, or more, than the whole feed, on whichever page."""
        return replace(self, page=1) != Filters()


def _query(value: str) -> str:
    if len(value) > search.MAX_LENGTH:
        raise ValueError
    return " ".join(value.split())


def _category(value: str) -> str:
    if value not in CATEGORIES:
        raise ValueError
    return value


def _matching(pattern: re.Pattern[str], longest: int) -> Callable[[str], str]:
    def read_value(value: str) -> str:
        if len(value) > longest or not pattern.fullmatch(value):
            raise ValueError
        return value

    return read_value


def _day(value: str) -> date:
    # The form first: the calendar's own reader also takes a week and a day without hyphens.
    if not _DAY.fullmatch(value):
        raise ValueError
    return date.fromisoformat(value)


def _box(value: str) -> bool:
    if value != _TICKED:
        raise ValueError
    return True


def _page(value: str) -> int:
    if not _PAGE.fullmatch(value):
        raise ValueError
    return int(value)


# The names of an address, in the order `encode` writes them.
_NAMES = (
    "q",
    "category",
    "source",
    "tag",
    "from",
    "to",
    "stack",
    "unread",
    "bookmarked",
    "low",
    "page",
)
_source = _matching(_SOURCE, MAX_ID_LENGTH)
_tag = _matching(_TAG, MAX_TAG_LENGTH)


def is_tag(text: str) -> bool:
    """Whether the Feed view can be asked for a tag."""
    return len(text) <= MAX_TAG_LENGTH and _TAG.fullmatch(text) is not None


def read(pairs: Iterable[tuple[str, str]]) -> Filters:
    """What the names and values of an address ask for.

    A name that is no filter is not read. An empty value asks for nothing: a form sends
    every field it has. A name that comes twice is refused, because which of the two counts
    would depend on who reads the address.
    """
    given: dict[str, str] = {}
    for name, value in pairs:
        if name in _NAMES:
            if name in given:
                raise Refused(name)
            given[name] = value

    def value_of[T](name: str, read_value: Callable[[str], T], unset: T) -> T:
        if not given.get(name):
            return unset
        try:
            return read_value(given[name])
        except ValueError:
            # Without the cause: its message would repeat the value.
            raise Refused(name) from None

    return Filters(
        query=value_of("q", _query, ""),
        category=value_of("category", _category, ""),
        source=value_of("source", _source, ""),
        tag=value_of("tag", _tag, ""),
        since=value_of("from", _day, None),
        until=value_of("to", _day, None),
        stack=value_of("stack", _box, False),
        unread=value_of("unread", _box, False),
        bookmarked=value_of("bookmarked", _box, False),
        low=value_of("low", _box, False),
        page=value_of("page", _page, 1),
    )


def encode(filters: Filters) -> str:
    """The part of an address after the question mark that asks for these filters: what is
    set and nothing else, in one order, each value written so that no sign of it is read as
    part of the address.
    """
    values = {
        "q": filters.query,
        "category": filters.category,
        "source": filters.source,
        "tag": filters.tag,
        "from": filters.since.isoformat() if filters.since else "",
        "to": filters.until.isoformat() if filters.until else "",
        "stack": _TICKED if filters.stack else "",
        "unread": _TICKED if filters.unread else "",
        "bookmarked": _TICKED if filters.bookmarked else "",
        "low": _TICKED if filters.low else "",
        # The first page is the one that an address without a page means.
        "page": str(filters.page) if filters.page > 1 else "",
    }
    return urlencode([(name, values[name]) for name in _NAMES if values[name]])
