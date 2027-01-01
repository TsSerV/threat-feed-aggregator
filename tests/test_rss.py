import time
from datetime import UTC, datetime
from pathlib import Path

import pytest

from threat_feed_aggregator.rss import MAX_ENTRIES, Entry, FeedError, parse

FEEDS = Path(__file__).parent / "fixtures" / "feeds"
ATOM = 'xmlns="http://www.w3.org/2005/Atom"'


def fixture(name: str) -> list[Entry]:
    return parse((FEEDS / name).read_bytes())


def rss(items: str) -> list[Entry]:
    return parse(f'<rss version="2.0"><channel><title>Feed</title>{items}</channel></rss>'.encode())


def atom(entries: str) -> list[Entry]:
    return parse(f"<feed {ATOM}><title>Feed</title>{entries}</feed>".encode())


def refusal(document: bytes) -> str:
    with pytest.raises(FeedError) as error:
        parse(document)
    assert error.value.__cause__ is None
    assert error.value.__context__ is None or error.value.__suppress_context__
    return str(error.value)


# Whole feeds


def test_an_rss_feed_is_read() -> None:
    first, second, third = fixture("rss2.xml")

    assert first == Entry(
        title="Фішингова кампанія проти державних установ",
        url="https://cert.example/article/1001",
        summary="Виявлено розсилку листів зі шкідливим вкладенням.",
        published_at=datetime(2026, 9, 30, 6, 41, 30, tzinfo=UTC),
    )
    # Markup in a summary is kept as it came. Cleaning it is not the adapter's job.
    assert second == Entry(
        title="Critical flaw in Example Server & Proxy (CVE-2026-1234)",
        url="https://cert.example/article/1002",
        summary="<p>Attackers exploit <b>CVE-2026-1234</b> in the wild.</p>",
        published_at=datetime(2026, 9, 29, 15, 5, tzinfo=UTC),
    )
    # No link and no description: the permalink and the full content stand in.
    assert third == Entry(
        title="Post-mortem: what happened on 12 September",
        url="https://cert.example/article/1003",
        summary="<p>Root cause and lessons learned.</p>",
        published_at=datetime(2026, 9, 28, 9, 0, tzinfo=UTC),
    )


def test_a_recorded_atom_feed_is_read() -> None:
    entries = fixture("github-commits.atom")

    assert len(entries) == 16
    assert entries[0].title == "feat: add the safe fetcher (#30)"
    assert entries[0].url == (
        "https://github.com/TsSerV/threat-feed-aggregator/commit/"
        "eb357aba93c9337c370e5c20e45b0d7334408780"
    )
    assert entries[0].published_at == datetime(2026, 12, 18, 15, 54, 27, tzinfo=UTC)
    assert entries[0].summary == (
        "<pre style='white-space:pre-wrap;width:81ex'>feat: add the safe fetcher (#30)</pre>"
    )
    assert all(entry.url.startswith("https://github.com/") for entry in entries)
    assert all(entry.published_at is not None for entry in entries)


def test_a_feed_in_the_form_of_blogger_is_read() -> None:
    # The form that Chrome Releases sends, with made-up text: one line, a stylesheet in front
    # of the feed, five links to an entry, and dates with a fraction and a zone of their own.
    entries = fixture("blogger.atom")

    assert [entry.title for entry in entries] == [
        "Stable Channel Update for Desktop",
        "Dev Channel Update for ExampleOS / ExampleOS Flex",
    ]
    # Of the links of an entry, to its comments, to its feed and to edit it, the one to its
    # page. The links of the feed itself are no entries.
    assert [entry.url for entry in entries] == [
        "https://releases.example/2026/12/stable-channel-update-for-desktop.html",
        "https://releases.example/2026/12/dev-channel-update-for-exampleos.html",
    ]
    # When it was published, not when it was last changed, and in UTC.
    assert entries[0].published_at == datetime(2026, 12, 30, 18, 8, 12, 994000, tzinfo=UTC)
    assert entries[1].published_at == datetime(2026, 12, 29, 17, 30, tzinfo=UTC)
    # The content stands in for a summary, as the markup it is: what reads it cleans it.
    assert entries[0].summary.startswith(
        '<p><span style="font-family: Arial, sans-serif;">The Stable channel has been updated'
    )
    assert "CVE-2026-1000: Use after free in Example." in entries[0].summary


def test_a_feed_in_the_form_of_jekyll_is_read() -> None:
    # The form that Project Zero sends, with made-up text: titles and summaries that say
    # they are html, and the whole article next to its summary.
    entries = fixture("jekyll.atom")

    # A title is given as it is written. That it is html is for what reads it.
    assert [entry.title for entry in entries] == [
        "Racing the scheduler: a flaw in Example &amp; friends",
        "Testing a format that is everywhere, Part 1",
    ]
    assert [entry.url for entry in entries] == [
        "https://research.example/2026/12/racing-the-scheduler.html",
        "https://research.example/2026/12/testing-a-format.html",
    ]
    assert entries[0].published_at == datetime(2026, 12, 18, 8, 0, tzinfo=UTC)
    # Published on the tenth and changed a day later.
    assert entries[1].published_at == datetime(2026, 12, 10, 8, 0, tzinfo=UTC)
    # The summary wins over the article.
    assert entries[0].summary == (
        "The race condition CVE-2026-1000 can be triggered through two packets that arrive at once."
    )


def test_an_rss_1_0_feed_is_read() -> None:
    assert fixture("rss1.rdf") == [
        Entry(
            title="First story",
            url="https://news.example/a",
            summary="Summary of the first story.",
            published_at=datetime(2026, 9, 30, 6, 0, tzinfo=UTC),
        ),
        Entry(title="Second story", url="https://news.example/b", summary="", published_at=None),
    ]


def test_a_feed_without_entries_is_empty() -> None:
    assert rss("") == []
    assert atom("") == []
    assert parse(b'<rss version="2.0"/>') == []


# RSS items


def test_the_channel_itself_is_not_an_entry() -> None:
    [entry] = rss(
        "<link>https://example.com/</link><item><link>https://example.com/a</link></item>"
    )

    assert entry.url == "https://example.com/a"
    assert entry.title == ""


def test_an_item_without_a_link_is_left_out() -> None:
    entries = rss(
        "<item><title>No link</title></item>"
        "<item><title>Empty link</title><link>  </link></item>"
        '<item><title>An id that is not a link</title><guid isPermaLink="false">id-1</guid></item>'
        '<item><title>An id that looks like one</title><guid isPermaLink="false">'
        "https://example.com/not-a-page</guid></item>"
        "<item><title>An id that is not an address</title><guid>id-2</guid></item>"
        "<item><title>Kept</title><link>https://example.com/kept</link></item>"
    )

    assert [entry.title for entry in entries] == ["Kept"]


@pytest.mark.parametrize(
    "guid",
    [
        "<guid>https://example.com/a</guid>",
        '<guid isPermaLink="true">https://example.com/a</guid>',
        '<guid isPermaLink="TRUE"> https://example.com/a </guid>',
    ],
)
def test_a_permalink_stands_in_for_a_missing_link(guid: str) -> None:
    [entry] = rss(f"<item>{guid}</item>")

    assert entry.url == "https://example.com/a"


def test_the_link_wins_over_the_permalink() -> None:
    [entry] = rss(
        "<item><guid>https://example.com/id</guid><link>https://example.com/a</link></item>"
    )

    assert entry.url == "https://example.com/a"


def test_the_description_wins_over_the_full_content() -> None:
    [entry] = rss(
        '<item xmlns:content="http://purl.org/rss/1.0/modules/content/">'
        "<link>https://example.com/a</link>"
        "<content:encoded>full</content:encoded><description>short</description></item>"
    )

    assert entry.summary == "short"


def test_an_extension_element_with_a_familiar_name_is_not_taken_for_ours() -> None:
    [entry] = rss(
        '<item xmlns:media="http://search.yahoo.com/mrss/" xmlns:other="urn:other">'
        "<media:title>a picture</media:title><media:description>of a cat</media:description>"
        "<other:link>https://attacker.example/</other:link><other:pubDate>"
        "Wed, 30 Sep 2026 06:41:30 GMT</other:pubDate>"
        "<link>https://example.com/a</link></item>"
    )

    assert entry == Entry(title="", url="https://example.com/a", summary="", published_at=None)


def test_text_is_trimmed_and_otherwise_untouched() -> None:
    # Whatever a feed says is passed on as text. What is safe to show is decided later.
    [entry] = rss(
        "<item><title>\n  &lt;script&gt;alert(1)&lt;/script&gt;\n</title>"
        "<link>\n javascript:alert(1) \n</link>"
        "<description><![CDATA[ <img src=x onerror=alert(1)> ]]></description></item>"
    )

    assert entry.title == "<script>alert(1)</script>"
    assert entry.url == "javascript:alert(1)"
    assert entry.summary == "<img src=x onerror=alert(1)>"


# Atom entries


def test_an_atom_entry_is_read() -> None:
    [entry] = atom(
        "<entry><title>Title</title><link href='https://example.com/a'/>"
        "<summary>Summary</summary><published>2026-09-30T06:41:30Z</published>"
        "<updated>2026-10-01T00:00:00Z</updated></entry>"
    )

    assert entry == Entry(
        title="Title",
        url="https://example.com/a",
        summary="Summary",
        published_at=datetime(2026, 9, 30, 6, 41, 30, tzinfo=UTC),
    )


def test_the_link_to_the_page_is_chosen() -> None:
    [entry] = atom(
        "<entry><link rel='self' href='https://example.com/a.atom'/>"
        "<link rel='enclosure' href='https://example.com/a.mp3'/>"
        "<link rel='alternate' type='text/html' href=' https://example.com/a '/>"
        "<link href='https://example.com/other'/></entry>"
    )

    assert entry.url == "https://example.com/a"


def test_an_entry_without_a_link_to_a_page_is_left_out() -> None:
    entries = atom(
        "<entry><title>Only itself</title><link rel='self' href='https://example.com/a'/></entry>"
        "<entry><title>No address</title><link rel='alternate'/></entry>"
        "<entry><title>No link</title><id>https://example.com/id</id></entry>"
    )

    assert entries == []


def test_the_content_stands_in_for_a_missing_summary() -> None:
    [first, second] = atom(
        "<entry><link href='https://example.com/a'/><content type='html'>&lt;p&gt;full&lt;/p&gt;"
        "</content></entry>"
        "<entry><link href='https://example.com/b'/><content>full</content>"
        "<summary>short</summary></entry>"
    )

    assert first.summary == "<p>full</p>"
    assert second.summary == "short"


def test_inline_xhtml_becomes_its_text() -> None:
    [entry] = atom(
        "<entry><link href='https://example.com/a'/>"
        "<title type='xhtml'><div xmlns='http://www.w3.org/1999/xhtml'>A <b>bold</b> title</div>"
        "</title><summary type='xhtml'><div xmlns='http://www.w3.org/1999/xhtml'>"
        "<p>One.</p><p>Two.</p></div></summary></entry>"
    )

    assert entry.title == "A bold title"
    assert entry.summary == "One.Two."


@pytest.mark.parametrize(
    "content",
    [
        "<content src='https://example.com/full.html' type='text/html'/>",
        "<content type='application/pdf'>JVBERi0xLjQK</content>",
        "<content type='image/png'>iVBORw0KGgo=</content>",
    ],
)
def test_content_that_is_not_text_is_not_a_summary(content: str) -> None:
    [entry] = atom(f"<entry><link href='https://example.com/a'/>{content}</entry>")

    assert entry.summary == ""


def test_the_date_of_the_last_change_stands_in_for_a_missing_publication_date() -> None:
    [entry] = atom(
        "<entry><link href='https://example.com/a'/><updated>2026-10-01T00:00:00Z</updated></entry>"
    )

    assert entry.published_at == datetime(2026, 10, 1, tzinfo=UTC)


def test_only_atom_1_0_is_atom() -> None:
    assert refusal(b"<feed><entry/></feed>") == "not an RSS or Atom feed"
    assert refusal(b'<feed xmlns="http://purl.org/atom/ns#"/>') == "not an RSS or Atom feed"


# Dates


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Wed, 30 Sep 2026 06:41:30 GMT", datetime(2026, 9, 30, 6, 41, 30, tzinfo=UTC)),
        ("Wed, 30 Sep 2026 09:41:30 +0300", datetime(2026, 9, 30, 6, 41, 30, tzinfo=UTC)),
        ("30 Sep 2026 06:41:30 -0000", datetime(2026, 9, 30, 6, 41, 30, tzinfo=UTC)),
        ("Wed, 30 Sep 2026 02:41:30 EDT", datetime(2026, 9, 30, 6, 41, 30, tzinfo=UTC)),
        ("  Wed, 30 Sep 2026 06:41 GMT  ", datetime(2026, 9, 30, 6, 41, tzinfo=UTC)),
        ("2026-09-30T06:41:30Z", datetime(2026, 9, 30, 6, 41, 30, tzinfo=UTC)),
        ("2026-09-30T09:41:30+03:00", datetime(2026, 9, 30, 6, 41, 30, tzinfo=UTC)),
        ("2026-09-30T06:41:30.123456Z", datetime(2026, 9, 30, 6, 41, 30, 123456, tzinfo=UTC)),
        ("2026-09-30T06:41:30", datetime(2026, 9, 30, 6, 41, 30, tzinfo=UTC)),
        ("2026-09-30 06:41:30", datetime(2026, 9, 30, 6, 41, 30, tzinfo=UTC)),
        ("2026-09-30", datetime(2026, 9, 30, tzinfo=UTC)),
        ("", None),
        ("yesterday", None),
        ("30/09/2026", None),
        ("Wed, 31 Feb 2026 06:41:30 GMT", None),
        ("Wed, 30 Sep 99999 06:41:30 GMT", None),
        ("0001-01-01T00:00:00+14:00", None),  # before the first date there is, once in UTC
        ("9999-12-31T23:59:59-14:00", None),
        ("2026-13-45T99:99:99Z", None),
    ],
)
def test_a_date_is_read_in_either_format_and_given_in_utc(
    text: str, expected: datetime | None
) -> None:
    [from_rss] = rss(f"<item><link>https://example.com/a</link><pubDate>{text}</pubDate></item>")
    [from_atom] = atom(
        f"<entry><link href='https://example.com/a'/><published>{text}</published></entry>"
    )

    assert from_rss.published_at == expected
    assert from_atom.published_at == expected
    assert expected is None or from_rss.published_at.tzinfo is UTC  # type: ignore[union-attr]


def test_a_date_without_a_zone_does_not_depend_on_where_the_worker_runs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("TZ", "Asia/Tokyo")
    time.tzset()
    try:
        [entry] = rss(
            "<item><link>https://example.com/a</link><pubDate>2026-09-30T06:41:30</pubDate></item>"
        )
    finally:
        monkeypatch.undo()
        time.tzset()

    assert entry.published_at == datetime(2026, 9, 30, 6, 41, 30, tzinfo=UTC)


def test_the_second_date_is_used_when_the_first_cannot_be_read() -> None:
    [entry] = rss(
        '<item xmlns:dc="http://purl.org/dc/elements/1.1/"><link>https://example.com/a</link>'
        "<pubDate>soon</pubDate><dc:date>2026-09-30T06:41:30Z</dc:date></item>"
    )

    assert entry.published_at == datetime(2026, 9, 30, 6, 41, 30, tzinfo=UTC)


# Limits and refusals


def test_only_the_first_entries_are_read() -> None:
    items = "".join(
        f"<item><link>https://example.com/{number}</link></item>" for number in range(250)
    )
    no_link = "<item><title>skipped, and not counted</title></item>" * 50

    entries = rss(no_link + items)

    assert len(entries) == MAX_ENTRIES == 200
    assert entries[0].url == "https://example.com/0"
    assert entries[-1].url == "https://example.com/199"


@pytest.mark.parametrize("name", sorted(path.name for path in FEEDS.glob("hostile-*.xml")))
def test_a_hostile_feed_is_refused(name: str) -> None:
    assert refusal((FEEDS / name).read_bytes()) == "a DOCTYPE is not allowed"


@pytest.mark.parametrize(
    ("document", "reason"),
    [
        (b"<html><body>Sign in to continue</body></html>", "not an RSS or Atom feed"),
        (b'<opml version="2.0"/>', "not an RSS or Atom feed"),
        (b'<Rss version="2.0"/>', "not an RSS or Atom feed"),
        (b'<rss xmlns="urn:something-else"/>', "not an RSS or Atom feed"),
        (b'{"items": []}', "invalid XML, line 1: not well-formed (invalid token)"),
        (b"", "invalid XML, line 1: no element found"),
        (b"<rss><channel><item>", "invalid XML, line 1: no element found"),
    ],
)
def test_what_is_not_a_feed_is_refused(document: bytes, reason: str) -> None:
    assert refusal(document) == reason
