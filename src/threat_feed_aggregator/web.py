"""The web role: the dashboard, and the only part that accepts requests.

It is private. It answers only requests made for a name of this machine or for the host of
the base URL, and it is given a base URL beyond this machine only together with a login.

Pages are rendered here from templates that escape everything. Nothing is inline and nothing
is loaded from another site, so the content security policy can refuse all of that.
"""

import re
import signal
import time
from collections.abc import (
    AsyncIterator,
    Callable,
    Collection,
    Iterable,
    Iterator,
    Mapping,
    Sequence,
)
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from decimal import ROUND_DOWN, Decimal
from http import HTTPStatus
from pathlib import Path
from urllib.parse import urlsplit

import structlog
import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from jinja2 import Environment, FileSystemLoader, StrictUndefined
from sqlalchemy import Connection, Engine, text
from sqlalchemy.exc import OperationalError, SQLAlchemyError
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import MutableHeaders
from starlette.exceptions import HTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from threat_feed_aggregator.access import (
    COOKIE,
    LOGIN,
    LOGOUT,
    MAX_FORM_BYTES,
    SECURE_COOKIE,
    Door,
    ProxyDoor,
    Refusal,
    password_in,
)
from threat_feed_aggregator.attempts import Attempts, TooSoon
from threat_feed_aggregator.base_url import LOOPBACK_HOST, BaseUrl
from threat_feed_aggregator.cve import is_id
from threat_feed_aggregator.database import create_database_engine, is_busy
from threat_feed_aggregator.filters import Filters, Refused, encode, is_tag
from threat_feed_aggregator.filters import read as read_filters
from threat_feed_aggregator.models import EpssScore, Item, KevEntry, NvdRecord
from threat_feed_aggregator.retention import KEPT
from threat_feed_aggregator.scoring import PRIORITY, STORED
from threat_feed_aggregator.sessions import MAX_AGE
from threat_feed_aggregator.settings import Settings
from threat_feed_aggregator.signals import load_epss, load_kev, load_nvd
from threat_feed_aggregator.state import (
    State,
    bookmark,
    load_states,
    mark_day_read,
    mark_read,
    mark_unread,
    remove_bookmark,
)
from threat_feed_aggregator.store import (
    NamedCves,
    Others,
    SourceHealth,
    latest_success,
    load_cves_named_since,
    load_cves_of,
    load_day,
    load_feed,
    load_items_naming,
    load_kinds,
    load_source_health,
    load_stale_signals,
)

log = structlog.stdlib.get_logger()

PACKAGE = Path(__file__).parent

# docs/architecture.md, section 9. Nothing from another site, nothing inline, no framing.
CONTENT_SECURITY_POLICY = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
    "connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)
SECURITY_HEADERS = {
    "Content-Security-Policy": CONTENT_SECURITY_POLICY,
    "X-Content-Type-Options": "nosniff",
    # A link in the dashboard does not tell the site it leads to where the reader came from:
    # nothing is said to another origin. To the dashboard itself it is, because under
    # "no-referrer" a browser sends "null" as the origin of a form, and an older browser has
    # nothing else to show that a request comes from a page of the dashboard (the Guard).
    "Referrer-Policy": "same-origin",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    # For browsers that do not know frame-ancestors.
    "X-Frame-Options": "DENY",
    "Permissions-Policy": (
        "camera=(), geolocation=(), microphone=(), payment=(), usb=(), browsing-topics=()"
    ),
}
# What a browser is told where it reaches the dashboard with https: for a year, to ask this
# host with TLS and in no other way. Not for the hosts under it, which are not the
# dashboard's to speak for.
KEEP_TO_TLS = "max-age=31536000"

# The methods that only read. A request with any other is one that changes something.
READS = frozenset({"GET", "HEAD"})

# "Today" is the last 24 hours, not the calendar day: in the morning that is everything since
# yesterday morning, wherever the reader is.
TODAY = timedelta(hours=24)
# More than anyone reads in a day. The page says so when it leaves items out.
MAX_ITEMS = 200
# The Vulnerabilities page: the CVEs that an item of the last week names.
RECENT = timedelta(days=7)
MAX_CVES = 100
# A CVE in that list shows this many of its items. Its own page shows them all.
ITEMS_PER_CVE = 3
# An item shows this many of the CVEs it names and counts the rest. The ones known to be
# exploited come first, then the order in which the item names them.
MAX_CHIPS = 3
# How many tags an item row shows before it counts the rest. A list of the weaknesses of a
# year names dozens.
MAX_TAGS = 5
# How many of the other items of a cluster a row names. The rest are counted.
MAX_OTHERS = 5
# Every source is tried at least once a day, so a day without one success is an outage.
STALE_AFTER = timedelta(hours=24)
# The Sources view counts the items that a feed gave in this time.
GIVEN_LATELY = timedelta(days=7)
# The Feed view shows this many items on a page.
PAGE_SIZE = 50

ERROR_MESSAGES = {
    HTTPStatus.BAD_REQUEST: "This address asks for something that the dashboard does not have.",
    HTTPStatus.NOT_FOUND: "There is no page at this address.",
    HTTPStatus.METHOD_NOT_ALLOWED: "This address does not take that kind of request.",
    HTTPStatus.SERVICE_UNAVAILABLE: "The database is busy. Try again in a moment.",
}

# The id of an item, as it is stored: the SHA-256 of its address, in hexadecimal.
ITEM_ID = re.compile("[0-9a-f]{64}")
# A moment as a page writes it into a form: the microseconds since 1970, in plain digits.
# Seventeen of them reach past the year 5000.
MOMENT = re.compile("[0-9]{1,17}")
# The number of a stored item, as a page writes it into a form. Eighteen digits are fewer
# than the largest number the database can hold.
ROW_NUMBER = re.compile("[0-9]{1,18}")
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
# The page of a CVE, which lists items like Today does: this, and then the id of the CVE.
CVE_PAGE = "/vulnerabilities/"
# The Feed view, and the name by which a request that marks an item says it came from there.
FEED_PAGE = "/feed"
FEED_VIEW = "feed"


class Guard:
    """Wraps every request: refuses the ones for another host name and the ones that would
    change something for another site, and adds the headers.

    A page on any site can make the browser send a request to the dashboard. It cannot read
    the answer, unless that site points its own name at the address of the dashboard: then
    the browser takes the dashboard for a part of the site. Such a request still carries
    the site's name in its Host header, so it is refused here. The names that are answered
    are those of this machine and, where there is a base URL, its host: `_is_served`.

    A request that is no plain read is answered only when the browser says that it comes
    from a page of the dashboard: `_from_own_page`.

    While the login is on, a request then has to pass the door: `access.Door`, or
    `access.ProxyDoor` where a proxy in front has asked who the reader is. What the door
    does not let in is answered by `turn_away`, and never reaches a page.
    """

    def __init__(
        self,
        app: ASGIApp,
        door: Door | ProxyDoor | None = None,
        turn_away: Callable[[Request, Refusal], Response] | None = None,
        base: BaseUrl | None = None,
    ) -> None:
        self.app = app
        self.door = door
        self.turn_away = turn_away
        self.base = base

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                _add_headers(
                    MutableHeaders(scope=message), scope["path"], message["status"], self.base
                )
            await send(message)

        hosts = [value.decode("latin-1") for name, value in scope["headers"] if name == b"host"]
        if len(hosts) != 1 or not _is_served(hosts[0], self.base):
            refusal = PlainTextResponse("This address is not served here.\n", status_code=400)
            await refusal(scope, receive, send_with_headers)
            return
        if scope["method"] not in READS and not _from_own_page(
            scope["headers"], hosts[0], self.base
        ):
            refusal = PlainTextResponse(
                "This request did not come from a page of the dashboard.\n", status_code=403
            )
            await refusal(scope, receive, send_with_headers)
            return
        if self.door is not None and self.turn_away is not None:
            # The address the connection comes from, which no header can change.
            peer = scope["client"][0] if scope.get("client") else None
            # In a thread: finding a session asks the database.
            why = await run_in_threadpool(self.door.refusal, scope["path"], scope["headers"], peer)
            if why is not None:
                await self.turn_away(Request(scope), why)(scope, receive, send_with_headers)
                return
            # For the pages: whoever got past the door to anything but the login is signed in.
            scope.setdefault("state", {})["signed_in"] = scope["path"] != LOGIN
        await self.app(scope, receive, send_with_headers)


def _is_served(host: str, base: BaseUrl | None) -> bool:
    """Whether a request for that host name, as its Host header gives it, is one for the
    dashboard: a name of this machine, by which the health check asks too, or the host of
    the base URL.
    """
    if LOOPBACK_HOST.fullmatch(host):
        return True
    return base is not None and host.lower() in base.names


def _from_own_page(headers: Iterable[tuple[bytes, bytes]], host: str, base: BaseUrl | None) -> bool:
    """Whether the browser says that a request comes from a page of this dashboard.

    A page of another site can have the browser send a form here. But the browser says
    where a request comes from, in headers that a page cannot write. `Sec-Fetch-Site` is
    sent by every browser of the last years to an address with TLS or on its own machine,
    and it decides where it is there. Otherwise a browser sends `Origin` with a request that
    is no plain read, and that has to be the origin of the dashboard. Where there is a base
    URL, that is its origin: behind a proxy that ends TLS a browser says https, and the
    dashboard sees plain HTTP. For a request by a name of this machine it is also plain
    http on that name.

    A request that says neither is refused as well. No program but a browser has a reason to
    change anything here.
    """
    site = [value for name, value in headers if name == b"sec-fetch-site"]
    if site:
        return site == [b"same-origin"]
    origins = [value.decode("latin-1").lower() for name, value in headers if name == b"origin"]
    if len(origins) != 1:
        return False
    if base is not None and origins[0] == base.origin:
        return True
    return bool(LOOPBACK_HOST.fullmatch(host)) and origins[0] == "http://" + host.lower()


def _keeps_to_tls(base: BaseUrl | None) -> bool:
    """Whether a browser is told to ask the host of the dashboard with TLS alone: where it
    reaches the dashboard with https, and not by a name of this machine. A browser applies
    that to every port of a host, and the names of this machine are those of every other
    program on it.
    """
    return base is not None and base.secure and not base.local


def _add_headers(headers: MutableHeaders, path: str, status: int, base: BaseUrl | None) -> None:
    for name, value in SECURITY_HEADERS.items():
        headers[name] = value
    if _keeps_to_tls(base):
        # On every answer: the dashboard cannot see whether TLS carried a request, and a
        # browser takes this line only from an answer that TLS carried.
        headers["Strict-Transport-Security"] = KEEP_TO_TLS
    if path.startswith("/static/") and status in (HTTPStatus.OK, HTTPStatus.NOT_MODIFIED):
        # Kept, but checked with the server on every use, so an upgrade shows at once.
        headers["Cache-Control"] = "no-cache"
    else:
        # A page shows what the reader's stack is. No cache keeps a copy of it.
        headers["Cache-Control"] = "no-store"


@dataclass(frozen=True)
class Chip:
    """A CVE that an item names, as a link to the page of that CVE."""

    cve_id: str
    # It is in the CISA catalog of Known Exploited Vulnerabilities.
    kev: bool


@dataclass(frozen=True)
class KevMark:
    """What the KEV catalog says about a CVE, as a page shows it."""

    # The day CISA put it into the catalog, as 2026-12-18.
    since: str
    ransomware: bool


@dataclass(frozen=True)
class EpssMark:
    """The EPSS score of a CVE, as a page shows it."""

    # The estimated chance of exploitation in the next 30 days, as 4.7% or "under 0.1%".
    score: str
    # Its place among all scored CVEs, as 92nd.
    percentile: str


@dataclass(frozen=True)
class CvssMark:
    """The CVSS score of a CVE, as a page shows it. The version comes from NVD's record:
    templates escape it.
    """

    # From 0.0 to 10.0, with one decimal.
    score: str
    # The band the standard puts the score in: none, low, medium, high or critical.
    severity: str
    # The version of the standard, such as 3.1.
    version: str
    # Whose score it is, in words.
    source: str


@dataclass(frozen=True)
class Tag:
    """A tag of an item, as its row shows it. Text from the database: templates escape it."""

    name: str
    # The Feed view of the items that have the tag. Missing for a tag that the view cannot
    # be asked for, whatever is in the database.
    link: str | None


@dataclass(frozen=True)
class Other:
    """Another item of a cluster, as the row that stands for the cluster names it. Every
    string is text from a feed: templates escape it.
    """

    # The site of the article, or the id of its source where the address shows no site.
    name: str
    # Missing unless the address is https, whatever is in the database.
    link: str | None
    title: str


@dataclass(frozen=True)
class Row:
    """An item as the list shows it. Every string is text from a feed: templates escape it."""

    # The id of the item, as it is stored.
    id: str
    title: str
    # Missing unless the address is https, whatever is in the database.
    link: str | None
    host: str
    source: str
    category: str
    excerpt: str
    published: str
    published_title: str
    age: str
    # What the item scores and why, as the worker left it. The reasons name products of the
    # operator's profile and are text like any other: templates escape them.
    score: int = 0
    reasons: tuple[str, ...] = ()
    # It scores below the feed threshold. Today leaves such an item out; the Feed view shows
    # it when it is asked to, and the page of a CVE shows every item.
    low: bool = False
    # The first of its tags: what the article is, and the weaknesses it names.
    tags: tuple[Tag, ...] = ()
    more_tags: int = 0
    # Some of the CVEs it names, which a CVE's own page gives without that CVE.
    chips: tuple[Chip, ...] = ()
    more_cves: int = 0
    # Where the item stands for a cluster: how many other items are in it, in words, the
    # first of them, and how many more there are than these.
    also: str = ""
    others: tuple[Other, ...] = ()
    more_others: int = 0
    # What the reader has marked.
    read: bool = False
    bookmarked: bool = False


@dataclass(frozen=True)
class Named:
    """A CVE as a card of the list of vulnerabilities names it, with what is known about it."""

    cve_id: str
    # What the vulnerability is called, when a source of vulnerability data says. Text from
    # that source: templates escape it.
    name: str
    # Missing unless the CVE is in the stored KEV catalog.
    kev: KevMark | None
    # Missing unless the stored file of scores has one for the CVE.
    epss: EpssMark | None
    # Missing unless NVD has a record of the CVE with a score in it.
    cvss: CvssMark | None


@dataclass(frozen=True)
class Card:
    """The CVEs that the same items name, as the list of vulnerabilities shows them: one
    card, with the newest of those items once.
    """

    # The ones known to be exploited first, as among the chips of an item, and within each
    # kind the order of the page.
    cves: tuple[Named, ...]
    # How many items name them, in words: "3 items".
    count: str
    # The same, and that they name every CVE of the card where it has several.
    named: str
    rows: list[Row]
    # There are more items than the rows show.
    more: bool


def _link(item: Item) -> str | None:
    """The address of an item where a page may link to it: https and nothing else."""
    return item.url if urlsplit(item.url).scheme == "https" else None


def _host(item: Item) -> str:
    """The name of the site of an item, so the reader sees where a link leads before
    following it. Empty where the address is not one of the web.
    """
    address = urlsplit(item.url)
    return (address.hostname or "") if address.scheme in {"http", "https"} else ""


def _row(
    item: Item,
    now: datetime,
    cves: Sequence[str] = (),
    exploited: Collection[str] = (),
    rest: Others | None = None,
    state: State | None = None,
) -> Row:
    # A stable sort: within each group the order of the item is kept.
    ordered = sorted(cves, key=lambda cve_id: cve_id not in exploited)
    others = rest.items if rest else []
    return Row(
        id=item.id,
        title=item.title,
        link=_link(item),
        host=_host(item),
        source=item.source_id,
        category=item.category,
        excerpt=item.excerpt,
        published=item.published_at.isoformat(),
        published_title=f"{item.published_at:%Y-%m-%d %H:%M} UTC",
        age=_age(now - item.published_at),
        score=item.score,
        reasons=tuple(item.reasons),
        low=item.band == STORED,
        tags=tuple(_tag(name) for name in item.tags[:MAX_TAGS]),
        more_tags=max(len(item.tags) - MAX_TAGS, 0),
        chips=tuple(Chip(cve_id, cve_id in exploited) for cve_id in ordered[:MAX_CHIPS]),
        more_cves=max(len(cves) - MAX_CHIPS, 0),
        also=f"+{_count(rest.total, 'source')}" if rest else "",
        others=tuple(
            Other(name=_host(other) or other.source_id, link=_link(other), title=other.title)
            for other in others
        ),
        more_others=rest.total - len(others) if rest else 0,
        read=state is not None and state.read,
        bookmarked=state is not None and state.bookmarked,
    )


def _tag(name: str) -> Tag:
    return Tag(name, _feed_address(Filters(tag=name)) if is_tag(name) else None)


def _feed_address(asked: Filters) -> str:
    """The address of the Feed view that shows what is asked for."""
    written = encode(asked)
    return FEED_PAGE + "?" + written if written else FEED_PAGE


# What a request can do to an item, by the last part of its address.
CHANGES: dict[str, Callable[[Connection, str, datetime], bool]] = {
    "read": lambda connection, item_id, now: mark_read(connection, item_id, now=now),
    "unread": lambda connection, item_id, _now: mark_unread(connection, item_id),
    "bookmark": lambda connection, item_id, now: bookmark(connection, item_id, now=now),
    "unbookmark": lambda connection, item_id, _now: remove_bookmark(connection, item_id),
}


def _back(request: Request) -> str:
    """The page that a change leads back to: the Feed view or the page of a CVE, where the
    request names one of them, and Today in every other case.

    A request never names an address. It names the Feed view by a fixed word, with the
    filters the view had, and those are read as the view reads them and written anew: the
    way back holds what was understood, not what was sent. Or it names a CVE, whose id is
    added to a fixed path after it was found to be an id and nothing else. Either way the
    path is one of the dashboard's own, whatever the request says.
    """
    said = request.query_params
    if said.getlist("view") == [FEED_VIEW]:
        try:
            return _feed_address(read_filters(said.multi_items()))
        except Refused:
            # The item is marked all the same: the way back is not what the request is for.
            return FEED_PAGE
    named = said.getlist("cve")
    if len(named) == 1 and is_id(named[0]):
        return CVE_PAGE + named[0]
    return "/"


def _kev_mark(entry: KevEntry | None) -> KevMark | None:
    if entry is None:
        return None
    return KevMark(since=entry.date_added.isoformat(), ransomware=entry.ransomware)


def _epss_mark(score: EpssScore | None) -> EpssMark | None:
    if score is None:
        return None
    # Cut and not rounded, so that 99.999% is not shown as 100%. Through the decimal form the
    # number was written in: 0.29 times 100 is 28.999999999999996 as a float.
    per_cent = (Decimal(str(score.epss)) * 100).quantize(Decimal("0.1"), rounding=ROUND_DOWN)
    place = int(Decimal(str(score.percentile)) * 100)
    return EpssMark(
        score=f"{per_cent}%" if per_cent >= Decimal("0.1") else "under 0.1%",
        percentile=_ordinal(place),
    )


def _ordinal(number: int) -> str:
    """A number as a place in a row: 1st, 2nd, 3rd, 4th, 11th, 21st."""
    if number % 100 in (11, 12, 13):
        return f"{number}th"
    ending = {1: "st", 2: "nd", 3: "rd"}.get(number % 10, "th")
    return f"{number}{ending}"


# Whose score a record keeps, in the words a page uses. A CNA is the vendor or the body that
# assigned the CVE; anyone else is, for the most part, CISA.
SCORED_BY = {"nvd": "NVD", "cna": "CNA", "other": "another source"}
# The bands of CVSS 3 and 4, by their lowest score, and those of CVSS 2, which has three.
SEVERITY = ((9.0, "critical"), (7.0, "high"), (4.0, "medium"), (0.1, "low"), (0.0, "none"))
SEVERITY_V2 = ((7.0, "high"), (4.0, "medium"), (0.0, "low"))


def _cvss_mark(record: NvdRecord | None) -> CvssMark | None:
    if record is None or record.cvss_score is None:
        return None
    bands = SEVERITY_V2 if record.cvss_version == "2.0" else SEVERITY
    return CvssMark(
        score=f"{record.cvss_score:.1f}",
        severity=next(name for lowest, name in bands if record.cvss_score >= lowest),
        version=record.cvss_version or "",
        source=SCORED_BY.get(record.cvss_source or "", SCORED_BY["other"]),
    )


def _card(
    group: NamedCves,
    now: datetime,
    exploited: Mapping[str, KevEntry],
    scores: Mapping[str, EpssScore],
    records: Mapping[str, NvdRecord],
) -> Card:
    # A stable sort: within each kind the order of the page is kept.
    ordered = sorted(group.cve_ids, key=lambda cve_id: cve_id not in exploited)
    return Card(
        cves=tuple(
            _named(cve_id, exploited.get(cve_id), scores.get(cve_id), records.get(cve_id))
            for cve_id in ordered
        ),
        count=_count(group.total, "item"),
        named=_named_by(group.total, len(group.cve_ids)),
        rows=[_row(item, now) for item in group.items],
        more=group.total > len(group.items),
    )


def _named(
    cve_id: str, entry: KevEntry | None, score: EpssScore | None, record: NvdRecord | None
) -> Named:
    return Named(
        cve_id=cve_id,
        name=entry.name if entry else "",
        kev=_kev_mark(entry),
        epss=_epss_mark(score),
        cvss=_cvss_mark(record),
    )


def _named_by(items: int, cves: int) -> str:
    """How many items name the CVEs of a card, and that each names them all where the card
    has more than one: the reason they share it.
    """
    count = _count(items, "item")
    if cves == 1:
        return count
    verb = "names" if items == 1 else "name"
    return f"{count} {verb} both" if cves == 2 else f"{count} {verb} all {cves}"


def _count(number: int, noun: str) -> str:
    return f"{number} {noun}" if number == 1 else f"{number} {noun}s"


def _age(age: timedelta) -> str:
    minutes = int(age.total_seconds() // 60)
    if minutes < 1:
        return "just now"
    if minutes < 60:
        return f"{minutes} min ago"
    hours = minutes // 60
    return f"{hours} h ago" if hours < 24 else f"{hours // 24} d ago"


def _summary(shown: int, total: int, left_out: int) -> str:
    """How many items of the day the page shows, and how many the worker put below the
    threshold of the feed.
    """
    if shown < total:
        summary = f"The first {shown} of {total} items from the last 24 hours."
    else:
        summary = f"{_count(total, 'item')} from the last 24 hours."
    if left_out:
        verb = "scores" if left_out == 1 else "score"
        summary += f" {left_out} more {verb} too low to be shown."
    return summary


def _all_left_out(left_out: int) -> str:
    verb = "scores" if left_out == 1 else "score"
    return (
        "Nothing above the threshold in the last 24 hours: "
        f"{_count(left_out, 'item')} {verb} too low to be shown."
    )


def _feed_summary(first: int, shown: int, total: int, below: int) -> str:
    """Which items of a Feed view a page shows, and how many more score too low for it."""
    if shown == total:
        summary = f"{_count(total, 'item')}."
    elif shown == 1:
        summary = f"Item {first} of {total}."
    else:
        summary = f"Items {first} to {first + shown - 1} of {total}."
    if below:
        verb = "is" if below == 1 else "are"
        summary += f" {below} more {verb} below the feed threshold."
    return summary


def _feed_empty(asked: Filters, total: int, below: int, *, stored: bool, never_read: bool) -> str:
    """What a page of the Feed view without a row says in their place. `stored` says whether
    any item is stored at all.
    """
    if asked.since and asked.until and asked.since > asked.until:
        return "The range ends before it starts."
    if total:
        return "This page is past the end of the list."
    if below:
        matches = " matches" if asked.filtered else ""
        verb = "scores" if below == 1 else "score"
        return (
            f"Nothing above the feed threshold{matches}: "
            f"{_count(below, 'item')} {verb} too low to be shown."
        )
    if stored:
        return "No item matches."
    # Whatever was asked for: that nothing is there is why nothing matches.
    if never_read:
        return "No source has been read yet. The worker reads the sources soon after it starts."
    return "No items are stored."


def _feed_way_on(asked: Filters, total: int, below: int) -> tuple[str, str] | None:
    """Where a page of the Feed view without a row leads, as the words of a link and its
    address: to the first page from one past the end, and to the items that score too low
    where only those are left.
    """
    if total:
        return "First page", _feed_address(replace(asked, page=1))
    if below:
        return "Show them", _feed_address(replace(asked, low=True, page=1))
    return None


def _cves_summary(shown: int, total: int) -> str:
    if shown < total:
        return f"The {shown} named last of {total} CVEs named in the last 7 days."
    return f"{_count(total, 'CVE')} named in the last 7 days."


def _cve_summary(shown: int, total: int) -> str:
    if shown < total:
        return f"The newest {shown} of {total} items that name it."
    return f"{total} item names it." if total == 1 else f"{total} items name it."


def _wait(seconds: int) -> str:
    """How long to wait before signing in again, as the page says it."""
    if seconds < 60:
        return _count(seconds, "second")
    # Rounded up: the wait is over when the page says so, and not a moment before.
    return _count(-(-seconds // 60), "minute")


@dataclass(frozen=True)
class Moment:
    """A moment as a page writes it: for a program, in full for whoever points at it, and
    as how long ago it was.
    """

    iso: str
    title: str
    age: str


@dataclass(frozen=True)
class SourceRow:
    """A source as the Sources view shows it."""

    id: str
    # Its category and, for a feed, how many items it gave lately.
    meta: str
    # That its last polls failed, in words: empty for a source that does not fail, and for
    # one that is switched off, whose failures are the operator's to know.
    failed: str
    # Why the last poll failed, in the words of the worker. Empty where no reason was kept.
    reason: str
    # The sources file has it switched off.
    off: bool
    # When it was last read without an error.
    read: Moment | None
    # How far away its next poll is. Empty where it is due, or was when it was switched off.
    next: str


def _until(wait: timedelta) -> str:
    """How far away a moment is, in the units of `_age`. Empty for less than a minute."""
    minutes = int(wait.total_seconds() // 60)
    if minutes < 1:
        return ""
    if minutes < 60:
        return f"in {minutes} min"
    hours = minutes // 60
    return f"in {hours} h" if hours < 24 else f"in {hours // 24} d"


def _needs_a_look(source: SourceHealth) -> tuple[int, int, str]:
    """Where a source stands in the Sources view: what fails first, the more failures the
    higher, then what was never read, then what is read, and last what is switched off.
    Within each, by id.
    """
    if not source.enabled:
        return (3, 0, source.source_id)
    if source.consecutive_failures:
        return (0, -source.consecutive_failures, source.source_id)
    return (1 if source.last_success_at is None else 2, 0, source.source_id)


def _source_row(source: SourceHealth, now: datetime) -> SourceRow:
    said = [source.category] if source.category else []
    if source.kind == "items":
        # A catalog of vulnerability data gives no items to count.
        given = _count(source.items, "item") if source.items else "no items"
        said.append(f"{given} in the last {GIVEN_LATELY.days} days")
    failures = source.consecutive_failures if source.enabled else 0
    failed = ""
    if failures:
        failed = "The last poll failed" if failures == 1 else f"The last {failures} polls failed"
    read = source.last_success_at
    return SourceRow(
        id=source.source_id,
        meta=" · ".join(said),
        failed=failed,
        reason=source.last_failure or "",
        off=not source.enabled,
        read=(
            Moment(read.isoformat(), f"{read:%Y-%m-%d %H:%M} UTC", _age(now - read))
            if read
            else None
        ),
        next=_until(source.next_poll_at - now) if source.next_poll_at else "",
    )


def _sources_summary(rows: Sequence[SourceRow]) -> str:
    summary = f"{_count(len(rows), 'source')}."
    for number, state in (
        (sum(bool(row.failed) for row in rows), "failing"),
        (sum(row.off for row in rows), "switched off"),
    ):
        if number:
            summary += f" {number} {'is' if number == 1 else 'are'} {state}."
    return summary


def _not_read(names: Sequence[str]) -> str:
    """That the catalogs of those names have not been read, as the start of a sentence.
    Empty for no name.
    """
    if not names:
        return ""
    if len(names) == 1:
        return f"{names[0]} has not been read"
    return f"{', '.join(names[:-1])} and {names[-1]} have not been read"


def _stale_notice(read_at: datetime | None, now: datetime) -> str | None:
    if read_at is None or now - read_at <= STALE_AFTER:
        return None
    hours = int((now - read_at).total_seconds() // 3600)
    silence = f"{hours} hours" if hours < 48 else f"{hours // 24} days"
    return f"No source has been read for {silence}. Check that the worker is running."


def _utc_now() -> datetime:
    return datetime.now(UTC)


def create_app(
    settings: Settings,
    *,
    clock: Callable[[], datetime] = _utc_now,
    timer: Callable[[], float] = time.monotonic,
) -> FastAPI:
    """Build the application. `clock` and `timer` exist for tests: the time of day, and the
    seconds that the limits on attempts to sign in go by.
    """
    # Without the write lock at the start of a transaction: a page never waits for the worker.
    engine = create_database_engine(settings, write_lock_at_begin=False)
    base = settings.base_url
    # Where a browser reaches the dashboard with https, the cookie of a session is one that
    # only TLS carries, under the name that goes with that.
    secure = base is not None and base.secure
    # The door of the built-in login, or the one of the proxy mode, or none.
    door: Door | None = None
    proxy: ProxyDoor | None = None
    impatient: Engine | None = None
    if settings.auth_mode == "proxy":
        proxy = ProxyDoor(
            settings.trusted_proxies, settings.proxy_user_header, settings.proxy_users
        )
    if settings.auth_mode == "password":
        # A second engine, for the one write that is left out when the worker is busy.
        impatient = create_database_engine(settings, write_lock_at_begin=False, wait_for_lock=False)
        door = Door(
            engine,
            impatient,
            settings.password_hash,
            clock,
            Attempts(timer),
            SECURE_COOKIE if secure else COOKIE,
        )
    # The door that a request passes.
    gate = door or proxy

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        yield
        close(app)

    # No interactive documentation and no description of an API: there is no API.
    app = FastAPI(
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        # An address either has a page or it has not: no redirect to a guessed one.
        redirect_slashes=False,
        lifespan=lifespan,
    )
    app.state.engine = engine
    app.state.impatient = impatient

    def who(request: Request) -> dict[str, bool]:
        """What every page is told about its reader. Without a login everyone is one."""
        signed_in = getattr(request.state, "signed_in", False)
        # A button that signs out only where there is a session to end: with a proxy in
        # front, signing out is the proxy's.
        return {"nav": gate is None or signed_in, "sign_out": door is not None and signed_in}

    app.state.templates = templates = Jinja2Templates(
        context_processors=[who],
        env=Environment(
            loader=FileSystemLoader(PACKAGE / "templates"),
            # For every template, whatever its file name: all text in the database came
            # from a feed.
            autoescape=True,
            # A misspelt name in a template is an error, not an empty space on the page.
            undefined=StrictUndefined,
            # A template tag on a line of its own leaves no empty line behind.
            trim_blocks=True,
            lstrip_blocks=True,
        ),
    )
    app.mount("/static", StaticFiles(directory=PACKAGE / "static"), name="static")

    def turn_away(request: Request, why: Refusal) -> Response:
        """The answer to a request that the door does not let in."""
        if why is Refusal.LOCKED:
            return templates.TemplateResponse(
                request, "locked.html", {"view": None}, status_code=HTTPStatus.SERVICE_UNAVAILABLE
            )
        if why is Refusal.SIGNED_OUT:
            if request.method in READS:
                # The same answer whatever was asked for, and whether or not there is such
                # a page.
                return RedirectResponse(LOGIN, status_code=HTTPStatus.SEE_OTHER)
            # No redirect for a button: the script of a page takes one as the sign that the
            # change was made.
            return templates.TemplateResponse(
                request, "signed_out.html", {"view": None}, status_code=HTTPStatus.UNAUTHORIZED
            )
        # The proxy mode. A page for a button as well, and never a redirect.
        peer = request.client.host if request.client else None
        # For the operator who sets the mode up, at the level that is off otherwise:
        # whoever keeps asking does not fill the log. The address is the one that is
        # missing from the list where the request did come from the proxy. Neither what
        # was asked for nor the name that was given is said.
        log.debug("request refused", reason=why.value, **({"peer": peer} if peer else {}))
        # The name as the request gives it. The page says it only to a reader whom the
        # proxy names and the dashboard does not let in, so that the name can be put on
        # the list as it is written.
        name = proxy.named(request.scope["headers"]) if proxy is not None else None
        return templates.TemplateResponse(
            request,
            "refused.html",
            {"view": None, "why": why.value, "name": name},
            status_code=HTTPStatus.FORBIDDEN,
        )

    app.add_middleware(Guard, door=gate, turn_away=turn_away, base=base)

    @app.get("/")
    def today(request: Request) -> Response:
        now = clock()
        with engine.connect() as connection:
            day = load_day(connection, now - TODAY, limit=MAX_ITEMS, others=MAX_OTHERS)
            listed_ids = [item.id for item in day.items]
            cves = load_cves_of(connection, listed_ids)
            exploited = load_kev(connection, {cve for named in cves.values() for cve in named})
            states = load_states(connection, listed_ids)
            read_at = latest_success(connection, "items")
        # The worker has ranked the day: the priorities come first in what was read.
        groups: dict[bool, list[Row]] = {True: [], False: []}
        for item in day.items:
            row = _row(
                item,
                now,
                cves.get(item.id, ()),
                exploited,
                day.others.get(item.id),
                states.get(item.id),
            )
            groups[item.band == PRIORITY].append(row)
        # What the rows stand for: each item with a row, and the others of its cluster.
        listed = len(day.items) + sum(rest.total for rest in day.others.values())
        context = {
            "view": "today",
            "priority": groups[True],
            "feed": groups[False],
            "summary": _summary(listed, day.total, day.left_out),
            # The form that marks the day as read says which day it is, by the moment the
            # page was made, and which item was the newest then: what the worker stores
            # later was not on the page, and stays unread.
            "unread": day.unread,
            "at": (now - EPOCH) // timedelta(microseconds=1),
            "last": day.last,
            "all_left_out": _all_left_out(day.left_out) if day.left_out else "",
            "notice": _stale_notice(read_at, now),
            "never_read": read_at is None,
        }
        return templates.TemplateResponse(request, "today.html", context)

    @app.get(FEED_PAGE)
    def feed(request: Request) -> Response:
        """Any stretch of the stored items, newest first, as the address asks for it."""
        try:
            asked = read_filters(request.query_params.multi_items())
        except Refused as refusal:
            # Before anything is read: what cannot be asked for is asked of no database.
            raise HTTPException(HTTPStatus.BAD_REQUEST) from refusal
        now = clock()
        with engine.connect() as connection:
            page = load_feed(connection, asked, limit=PAGE_SIZE)
            listed = [item.id for item in page.items]
            cves = load_cves_of(connection, listed)
            exploited = load_kev(connection, {cve for named in cves.values() for cve in named})
            states = load_states(connection, listed)
            kinds = load_kinds(connection)
            read_at = latest_success(connection, "items")
        rows = [
            _row(item, now, cves.get(item.id, ()), exploited, state=states.get(item.id))
            for item in page.items
        ]
        pages = -(-page.total // PAGE_SIZE)
        written = encode(asked)
        context = {
            "view": "feed",
            # What the form shows: the view as it was asked for.
            "asked": asked,
            "since": asked.since.isoformat() if asked.since else "",
            "until": asked.until.isoformat() if asked.until else "",
            # The filters beside the search are folded away until one of them is set.
            "unfolded": replace(asked, query="", page=1) != Filters(),
            # Said next to the days to pick: an older range finds bookmarked items only.
            "kept_days": KEPT.days,
            # What the lists offer: what stored items have, and what was asked for, or a
            # list would say "any" while the view is narrowed.
            "categories": sorted({*kinds.categories, asked.category} - {""}),
            "sources": sorted({*kinds.sources, asked.source} - {""}),
            "rows": rows,
            "summary": _feed_summary(
                (asked.page - 1) * PAGE_SIZE + 1, len(rows), page.total, page.below
            ),
            "empty": _feed_empty(
                asked,
                page.total,
                page.below,
                stored=bool(kinds.sources),
                never_read=read_at is None,
            ),
            "way_on": _feed_way_on(asked, page.total, page.below),
            # What a button of a row adds to its address, so that the answer leads back to
            # this view: its name, and what it was asked for.
            "back": "?view=" + FEED_VIEW + ("&" + written if written else ""),
            "newer": _feed_address(replace(asked, page=asked.page - 1)) if asked.page > 1 else "",
            "older": _feed_address(replace(asked, page=asked.page + 1))
            if asked.page < pages
            else "",
            "position": f"Page {asked.page} of {pages}",
            "notice": _stale_notice(read_at, now),
        }
        return templates.TemplateResponse(request, "feed.html", context)

    @app.get("/vulnerabilities")
    def vulnerabilities(request: Request) -> Response:
        now = clock()
        with engine.connect() as connection:
            named, total = load_cves_named_since(
                connection, now - RECENT, limit=MAX_CVES, items_per_cve=ITEMS_PER_CVE
            )
            listed = [cve_id for group in named for cve_id in group.cve_ids]
            exploited, scores = load_kev(connection, listed), load_epss(connection, listed)
            records = load_nvd(connection, listed)
            read_at = latest_success(connection, "items")
            stale = load_stale_signals(connection, before=now - STALE_AFTER)
        context = {
            "view": "vulnerabilities",
            "cards": [_card(group, now, exploited, scores, records) for group in named],
            "summary": _cves_summary(len(listed), total),
            "notice": _stale_notice(read_at, now),
            "not_read": _not_read(stale),
            "never_read": read_at is None,
        }
        return templates.TemplateResponse(request, "vulnerabilities.html", context)

    @app.get("/vulnerabilities/{cve_id}")
    def vulnerability(request: Request, cve_id: str) -> Response:
        now = clock()
        with engine.connect() as connection:
            items, total = load_items_naming(connection, cve_id, limit=MAX_ITEMS)
            cves = load_cves_of(connection, [item.id for item in items])
            states = load_states(connection, [item.id for item in items])
            exploited = load_kev(
                connection, {cve_id, *(cve for named in cves.values() for cve in named)}
            )
            score = load_epss(connection, [cve_id]).get(cve_id)
            record = load_nvd(connection, [cve_id]).get(cve_id)
            stale = load_stale_signals(connection, before=now - STALE_AFTER)
        if not items:
            # Only a CVE that a stored item names has a page. The id is then one that was
            # read from the database, in the one form ids are stored in.
            raise HTTPException(HTTPStatus.NOT_FOUND)
        entry = exploited.get(cve_id)
        context = {
            "view": "vulnerabilities",
            "cve_id": cve_id,
            "name": entry.name if entry else "",
            "kev": _kev_mark(entry),
            "epss": _epss_mark(score),
            "cvss": _cvss_mark(record),
            # What NVD says beyond the score. Text from its record: templates escape it.
            "rejected": record is not None and record.status == "Rejected",
            "description": record.description if record else "",
            "published": (
                record.published_at.date().isoformat() if record and record.published_at else ""
            ),
            "vector": (record.cvss_vector or "") if record else "",
            "rows": [
                _row(
                    item,
                    now,
                    [other for other in cves.get(item.id, ()) if other != cve_id],
                    exploited,
                    state=states.get(item.id),
                )
                for item in items
            ],
            "summary": _cve_summary(len(items), total),
            "not_read": _not_read(stale),
        }
        return templates.TemplateResponse(request, "cve.html", context)

    @app.get("/sources")
    def sources(request: Request) -> Response:
        """How each source is doing. What the worker wrote is read and nothing else: the
        dashboard has neither the sources file nor the address of a source.
        """
        now = clock()
        with engine.connect() as connection:
            health = load_source_health(connection, since=now - GIVEN_LATELY)
        rows = [_source_row(source, now) for source in sorted(health, key=_needs_a_look)]
        context = {"view": "sources", "sources": rows, "summary": _sources_summary(rows)}
        return templates.TemplateResponse(request, "sources.html", context)

    @contextmanager
    def waiting() -> Iterator[None]:
        """Around a write of the dashboard: it waits while the worker holds the write lock,
        and a wait that was too long is said as that.
        """
        try:
            yield
        except OperationalError as error:
            if is_busy(error):
                raise HTTPException(HTTPStatus.SERVICE_UNAVAILABLE) from error
            raise

    @contextmanager
    def marking() -> Iterator[Connection]:
        """A transaction for what the reader marks."""
        with waiting(), engine.begin() as connection:
            yield connection

    @app.post("/items/{item_id}/{change}")
    def mark_item(request: Request, item_id: str, change: str) -> Response:
        """Mark one item, and lead back to its row on the page the request came from.

        Nothing of the request is read but its address: there is no body to parse.
        """
        change_item = CHANGES.get(change)
        if change_item is None or not ITEM_ID.fullmatch(item_id):
            raise HTTPException(HTTPStatus.NOT_FOUND)
        with marking() as connection:
            if not change_item(connection, item_id, clock()):
                raise HTTPException(HTTPStatus.NOT_FOUND)
        # 303: the browser reads the page anew, and a reload does not send the request again.
        return RedirectResponse(
            _back(request) + "#item-" + item_id, status_code=HTTPStatus.SEE_OTHER
        )

    @app.post("/today/read")
    def read_today(request: Request) -> Response:
        """Mark as read what the page of Today showed when it was made."""
        now = clock()
        moments = request.query_params.getlist("at")
        newest = request.query_params.getlist("last")
        if len(moments) != 1 or not MOMENT.fullmatch(moments[0]):
            raise HTTPException(HTTPStatus.BAD_REQUEST)
        if len(newest) != 1 or not ROW_NUMBER.fullmatch(newest[0]):
            raise HTTPException(HTTPStatus.BAD_REQUEST)
        # No page was made later than now.
        made = min(EPOCH + timedelta(microseconds=int(moments[0])), now)
        with marking() as connection:
            mark_day_read(connection, since=made - TODAY, last=int(newest[0]), now=now)
        return RedirectResponse("/", status_code=HTTPStatus.SEE_OTHER)

    def login_form(request: Request, status: HTTPStatus, notice: str | None = None) -> Response:
        context = {"view": None, "notice": notice}
        return templates.TemplateResponse(request, "login.html", context, status_code=status)

    @app.get(LOGIN)
    def login_page(request: Request) -> Response:
        if door is None:
            raise HTTPException(HTTPStatus.NOT_FOUND)
        if door.signed_in(request.scope["headers"]):
            return RedirectResponse("/", status_code=HTTPStatus.SEE_OTHER)
        return login_form(request, HTTPStatus.OK)

    @app.post(LOGIN)
    async def login(request: Request) -> Response:
        """Check the password of the form and start a session. The answer leads to Today,
        and never to an address that the request names.
        """
        if door is None:
            raise HTTPException(HTTPStatus.NOT_FOUND)
        password = await _password_sent(request)
        # Where the attempt comes from: the peer of the connection, or what a proxy that
        # the operator named says of it. Read as an address, or it is not known.
        client = settings.trusted_proxies.client(
            request.client.host if request.client else None, request.scope["headers"]
        )
        # The log names the address of an attempt where it is known, and never what was
        # typed: a password typed into the wrong field is a password.
        who = {"client": client} if client else {}
        try:
            with waiting():
                # In a thread: the check takes a tenth of a second and more, by design, and
                # an attempt may wait there for the ones before it.
                session_id = await run_in_threadpool(door.sign_in, password, client)
        except TooSoon as early:
            # No line in the log: whoever keeps asking would fill it.
            response = login_form(
                request,
                HTTPStatus.TOO_MANY_REQUESTS,
                f"Too many attempts to sign in. Try again in {_wait(early.seconds)}.",
            )
            response.headers["Retry-After"] = str(early.seconds)
            return response
        if session_id is None:
            log.warning("sign-in failed", **who)
            # The same answer whatever was wrong with the password.
            return login_form(request, HTTPStatus.UNAUTHORIZED, "That is not the password.")
        log.info("signed in", **who)
        response = RedirectResponse("/", status_code=HTTPStatus.SEE_OTHER)
        response.set_cookie(
            door.cookie,
            session_id,
            # Kept for as long as a session can live, so closing the browser ends nothing.
            max_age=int(MAX_AGE.total_seconds()),
            # For every path and for no domain: the cookie of this host alone.
            path="/",
            # Sent with TLS only, where a browser reaches the dashboard with it.
            secure=secure,
            # Out of reach of a script, and never sent with a request that another site
            # started.
            httponly=True,
            samesite="strict",
        )
        return response

    @app.post(LOGOUT)
    def logout(request: Request) -> Response:
        if door is None:
            raise HTTPException(HTTPStatus.NOT_FOUND)
        with waiting():
            door.sign_out(request.scope["headers"])
        log.info("signed out")
        response = RedirectResponse(LOGIN, status_code=HTTPStatus.SEE_OTHER)
        # As it was set: a browser takes no line for a cookie of the secure name that is
        # not marked secure, and the cookie would stay.
        response.delete_cookie(
            door.cookie, path="/", secure=secure, httponly=True, samesite="strict"
        )
        return response

    @app.get("/health")
    def health() -> Response:
        """For the container health check: the server answers and the database is migrated."""
        try:
            with engine.connect() as connection:
                connection.execute(text("SELECT 1 FROM alembic_version"))
        except SQLAlchemyError:
            return PlainTextResponse("the database cannot be read\n", status_code=503)
        return PlainTextResponse("ok\n")

    def error_page(request: Request, status: int, title: str, message: str) -> Response:
        # The page never repeats the address that was asked for.
        context = {"view": None, "title": title, "message": message}
        return templates.TemplateResponse(request, "error.html", context, status_code=status)

    @app.exception_handler(HTTPException)
    def http_error(request: Request, error: HTTPException) -> Response:
        status = HTTPStatus(error.status_code)
        message = ERROR_MESSAGES.get(status, "The request could not be answered.")
        return error_page(request, status, status.phrase.capitalize(), message)

    @app.exception_handler(Exception)
    def unexpected_error(request: Request, _error: Exception) -> Response:
        # The server logs the error itself. The reader is told nothing about it.
        response = error_page(
            request, 500, "Something went wrong", "The error has been logged. Try again later."
        )
        # This answer is sent from outside the Guard, so it gets its headers here.
        _add_headers(response.headers, request.url.path, 500, base)
        return response

    return app


def close(app: FastAPI) -> None:
    """Let go of the database."""
    app.state.engine.dispose()
    if app.state.impatient is not None:
        app.state.impatient.dispose()


async def _password_sent(request: Request) -> str:
    """The password in the body of the login form. The body is read up to what a password
    can make it and no further, and only when it says that it is a form.
    """
    kind = request.headers.get("content-type", "").partition(";")[0].strip().lower()
    if kind != "application/x-www-form-urlencoded":
        raise HTTPException(HTTPStatus.UNSUPPORTED_MEDIA_TYPE)
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_FORM_BYTES:
            raise HTTPException(HTTPStatus.CONTENT_TOO_LARGE)
    password = password_in(bytes(body))
    if password is None:
        raise HTTPException(HTTPStatus.BAD_REQUEST)
    return password


def run(settings: Settings) -> None:
    # uvicorn shuts down on a signal and then sends itself the same signal again, which
    # would end the process as if it had been killed. With these handlers in place the
    # second signal does nothing, and the role ends like the others.
    for stop_signal in (signal.SIGTERM, signal.SIGINT):
        signal.signal(stop_signal, lambda _number, _frame: None)
    if settings.auth_mode == "password" and settings.password_hash is None:
        # The pages say the same, to whoever opens one. This is for whoever reads the log.
        log.warning("no password is set: the dashboard is locked until one is")
    else:
        said: dict[str, object] = {"login": settings.auth_mode}
        if settings.base_url:
            # As it was understood, which is what a request is compared with.
            said["base_url"] = settings.base_url.origin
        if settings.auth_mode != "none" and settings.trusted_proxies.networks:
            # How many, and not which: the names of the readers are those of people.
            said["trusted_proxies"] = len(settings.trusted_proxies.networks)
        if settings.auth_mode == "proxy":
            said["users"] = len(settings.proxy_users)
        log.info("web starts", **said)
    uvicorn.run(
        create_app(settings),
        host=settings.web_host,
        port=settings.web_port,
        # Logging is set up already, in the format of every role.
        log_config=None,
        # A line per request would put what the reader searches for into the log.
        access_log=False,
        # Not saying what the server is made of.
        server_header=False,
        # No proxy is trusted to say who the client is.
        proxy_headers=False,
    )
    log.info("web stopped")
