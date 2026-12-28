"""Normalisation: from an entry as a feed gives it to one that is safe to store and show.

Everything in an entry comes from a server that is not trusted. After this step:

- the title and the excerpt are plain text of a bounded length, with no markup, no control
  characters and nothing invisible that changes how the text reads;
- the link is an https address of a public site, in one canonical form, so that the same
  article is recognised when it comes back with another tracking tag;
- the date is present and not in the future;
- the CVE ids that the title and the text name are listed, each in one form;
- the tags say what the title shows the article to be, and which weaknesses it names.

Nothing here makes a string safe to put into HTML as it is: templates still escape it.
"""

import ipaddress
import unicodedata
from dataclasses import dataclass
from datetime import UTC, datetime
from html.parser import HTMLParser
from urllib.parse import unquote_plus

from pydantic_core import Url

from threat_feed_aggregator import cve, tags
from threat_feed_aggregator.rss import Entry

MAX_TITLE = 300
MAX_EXCERPT = 500
MAX_URL = 2000
# How much of a raw text is looked at. A summary can be a whole article with its markup. The
# excerpt needs only the start of it, and CVE ids and tags are looked for in this much and no
# further.
MAX_RAW = 20_000

# Elements that do not end a word: "CVE-<b>2026</b>-1234" is one word. Any other element
# separates what is before it from what is after, as a paragraph or a line break does.
# fmt: off
INLINE = frozenset({
    "a", "abbr", "b", "bdi", "bdo", "cite", "code", "data", "del", "dfn", "em", "font", "i", "ins",
    "kbd", "mark", "q", "s", "samp", "small", "span", "strike", "strong", "sub", "sup", "time",
    "tt", "u", "var", "wbr",
})
# fmt: on
# Elements whose content a browser does not show as text.
HIDDEN = frozenset(
    {"head", "iframe", "math", "noscript", "object", "script", "style", "svg", "template", "title"}
)

# Query parameters that say where a visitor came from and not which page is asked for.
TRACKING_PREFIX = "utm_"
# fmt: off
TRACKING = frozenset({
    "_hsenc", "_hsmi", "dclid", "fbclid", "gbraid", "gclid", "igshid", "mc_cid", "mc_eid",
    "mkt_tok", "msclkid", "wbraid", "yclid",
})
# fmt: on

# Kept although they are invisible: emoji and several scripts are written with them.
JOINERS = frozenset("\u200c\u200d")


@dataclass(frozen=True)
class CleanEntry:
    title: str
    url: str
    excerpt: str
    published_at: datetime
    # The CVE ids that the title and the text name, in the order they first appear.
    cves: tuple[str, ...] = ()
    # What the article is, by its title, and then the CWE ids that the title and the text name.
    tags: tuple[str, ...] = ()


def normalise(entry: Entry, *, now: datetime) -> CleanEntry | None:
    """Clean an entry, or return None for one without a link that can be shown."""
    if now.tzinfo is None or (entry.published_at and entry.published_at.tzinfo is None):
        raise ValueError("a time without a time zone is ambiguous")
    url = canonical_url(entry.url)
    if url is None:
        return None
    whole_title, whole_text = _clean(entry.title), _clean(entry.summary)
    excerpt = _truncate(whole_text, MAX_EXCERPT)
    title = (
        _truncate(whole_title, MAX_TITLE)
        or plain_text(excerpt, limit=MAX_TITLE)
        # Nothing to read at all: the address without the scheme and the query.
        or plain_text(url.removeprefix("https://").partition("?")[0], limit=MAX_TITLE)
    )
    # A date in the future would keep an entry above newer ones for as long as the feed likes.
    published_at = min(entry.published_at or now, now).astimezone(UTC)
    # From the text before it was cut, so an id named late in a long summary is not lost. The
    # line break keeps the end of the title and the start of the text from reading as one id.
    cves = cve.find(f"{whole_title}\n{whole_text}")
    return CleanEntry(
        title=title,
        url=url,
        excerpt=excerpt,
        published_at=published_at,
        cves=cves,
        # From the whole title and text too, for the same reason.
        tags=tags.find(whole_title, whole_text),
    )


def plain_text(raw: str, *, limit: int) -> str:
    """Text or HTML as one line of plain text, at most `limit` characters long."""
    return _truncate(_clean(raw), limit)


def tidy_text(text: str, *, limit: int) -> str:
    """Text that is not markup as one line of plain text, at most `limit` characters long.

    For a field that a source defines as text. Nothing in it is read as a tag or an escape,
    so "A & B" and "<b>" come out as they went in.
    """
    return _truncate(_tidy(text[:MAX_RAW]), limit)


def _clean(raw: str) -> str:
    extractor = _TextExtractor()
    extractor.feed(raw[:MAX_RAW])
    extractor.close()
    return _tidy("".join(extractor.parts))


def _tidy(text: str) -> str:
    text = unicodedata.normalize("NFC", text)
    text = "".join(char for char in text if _is_shown(char))
    return " ".join(text.split())


class _TextExtractor(HTMLParser):
    """Collects the text of a document. An unfinished tag at the end is dropped by the parser."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.hidden = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in HIDDEN:
            self.hidden += 1
        elif tag not in INLINE and not self.hidden:
            self.parts.append(" ")

    def handle_endtag(self, tag: str) -> None:
        if tag in HIDDEN:
            self.hidden = max(self.hidden - 1, 0)
        elif tag not in INLINE and not self.hidden:
            self.parts.append(" ")

    def handle_data(self, data: str) -> None:
        # A hidden element that is never closed hides the rest, which is the safe way to be wrong.
        if not self.hidden:
            self.parts.append(data)


def _is_shown(char: str) -> bool:
    if char.isspace():
        return True
    # Cc: control characters, which can drive a terminal that prints a log line.
    # Cf: invisible formatting, such as the bidirectional overrides that make text read as
    #     something else, and zero-width characters that split a word for a search.
    # Cs: half of a character, which cannot be stored.
    return char in JOINERS or unicodedata.category(char) not in {"Cc", "Cf", "Cs"}


def _truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    cut = text[: limit - 1]
    # Back to the end of the last whole word, unless that would throw away most of the text.
    last_space = cut.rfind(" ")
    if last_space >= limit // 2:
        cut = cut[:last_space]
    return cut.rstrip(" ,;:") + "…"


def canonical_url(raw: str) -> str | None:
    """The link in its canonical form, or None if it is not an https address of a public site."""
    try:
        # The parser that browsers specify, so the link means here what it will mean there.
        # It also trims the link and escapes what an address cannot hold.
        url = Url(raw)
    except ValueError:
        return None
    # A user name is refused: "https://bank.example@attacker.example/" is how a link is made
    # to look like another site.
    if url.scheme != "https" or url.username is not None or url.password is not None:
        return None
    host = (url.host or "").rstrip(".")
    # An article lives on a named site. A bare name or a number is a host on someone's own
    # network, and a link to it from the dashboard would be a way in.
    if "." not in host or _is_address(host):
        return None

    port = "" if url.port in (None, 443) else f":{url.port}"
    kept = [pair for pair in (url.query or "").split("&") if pair and not _is_tracking(pair)]
    query = "?" + "&".join(kept) if kept else ""
    # No fragment: it names a place on the page, not another page.
    canonical = f"https://{host}{port}{url.path}{query}"
    # Checked on the result: escaping can make a link several times longer than it came.
    return canonical if len(canonical) <= MAX_URL else None


def _is_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


def _is_tracking(pair: str) -> bool:
    name = unquote_plus(pair.partition("=")[0]).lower()
    return name.startswith(TRACKING_PREFIX) or name in TRACKING
