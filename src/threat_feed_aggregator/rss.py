"""The rss adapter: turns an RSS 2.0, RSS 1.0 or Atom 1.0 document into entries.

It reads and does not clean. A title or a summary can hold markup, and a link can be anything.
Deciding what is safe to store and show is the job of the code that takes the entries.
"""

from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from itertools import islice

from threat_feed_aggregator.safe_xml import Element, XmlError
from threat_feed_aggregator.safe_xml import parse as parse_xml

# A poll takes the entries at the top of a feed, where feeds put the newest.
MAX_ENTRIES = 200

ATOM = "{http://www.w3.org/2005/Atom}"
RSS1 = "{http://purl.org/rss/1.0/}"
RDF = "{http://www.w3.org/1999/02/22-rdf-syntax-ns#}"
DUBLIN_CORE = "{http://purl.org/dc/elements/1.1/}"
CONTENT = "{http://purl.org/rss/1.0/modules/content/}"


class FeedError(Exception):
    """The document is not a feed that can be read. The message is safe to log."""


@dataclass(frozen=True)
class Entry:
    """One entry, as the feed gave it. Nothing in it is trusted."""

    title: str
    url: str
    # Plain text or HTML: feeds do not say reliably which.
    summary: str
    # In UTC. Missing when the feed gave no date, or one that cannot be read.
    published_at: datetime | None


def parse(body: bytes) -> list[Entry]:
    try:
        root = parse_xml(body)
    except XmlError as error:
        raise FeedError(str(error)) from None

    if root.name == ATOM + "feed":
        found = map(_atom_entry, root.findall(ATOM + "entry"))
    elif root.name in {"rss", RDF + "RDF"}:
        # RSS 2.0 keeps its items inside the channel, RSS 1.0 next to it.
        channel = root.find("channel", RSS1 + "channel")
        items = root.findall(RSS1 + "item") + (channel.findall("item") if channel else [])
        found = map(_rss_item, items)
    else:
        raise FeedError("not an RSS or Atom feed")
    return list(islice((entry for entry in found if entry is not None), MAX_ENTRIES))


def _rss_item(item: Element) -> Entry | None:
    # Names are matched with their namespace, so that an extension element such as
    # media:title is not taken for the title.
    url = _text(item.find("link", RSS1 + "link")) or _permalink(item.find("guid"))
    if not url:
        return None
    return Entry(
        title=_text(item.find("title", RSS1 + "title")),
        url=url,
        summary=_text(item.find("description", RSS1 + "description"))
        or _text(item.find(CONTENT + "encoded")),
        published_at=_first_date(item.find("pubDate"), item.find(DUBLIN_CORE + "date")),
    )


def _permalink(guid: Element | None) -> str:
    """The id of an item, when it is also its address, which is what RSS assumes by default."""
    if guid is None or guid.attributes.get("isPermaLink", "true").strip().lower() != "true":
        return ""
    text = _text(guid)
    return text if text.startswith(("https://", "http://")) else ""


def _atom_entry(entry: Element) -> Entry | None:
    url = ""
    for link in entry.findall(ATOM + "link"):
        # "alternate" is the page the entry is about, and what a link without rel means.
        if link.attributes.get("rel", "alternate") == "alternate":
            url = link.attributes.get("href", "").strip()
            if url:
                break
    if not url:
        return None
    return Entry(
        title=_text(entry.find(ATOM + "title")),
        url=url,
        summary=_text(entry.find(ATOM + "summary")) or _atom_content(entry.find(ATOM + "content")),
        published_at=_first_date(entry.find(ATOM + "published"), entry.find(ATOM + "updated")),
    )


def _atom_content(content: Element | None) -> str:
    """The content of an entry, when it is text: it can also be a file, written out in base64."""
    if content is None:
        return ""
    kind = content.attributes.get("type", "text").strip().lower()
    return _text(content) if kind in {"text", "html", "xhtml"} or kind.startswith("text/") else ""


def _text(element: Element | None) -> str:
    return "" if element is None else element.text().strip()


def _first_date(*elements: Element | None) -> datetime | None:
    return next((date for element in elements if (date := _date(_text(element)))), None)


def _date(text: str) -> datetime | None:
    # ISO 8601 as Atom writes dates, or RFC 822 as RSS does. Feeds of either kind use either,
    # and each reader refuses the other format.
    for read in (datetime.fromisoformat, parsedate_to_datetime):
        try:
            moment = read(text)
            # A date without a zone is taken as UTC.
            return (moment if moment.tzinfo else moment.replace(tzinfo=UTC)).astimezone(UTC)
        except ValueError, TypeError, OverflowError, IndexError:
            continue
    return None
