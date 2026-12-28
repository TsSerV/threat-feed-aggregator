import random
import time
import unicodedata
from datetime import UTC, datetime, timedelta, timezone

import pytest

from threat_feed_aggregator.cve import MAX_PER_TEXT
from threat_feed_aggregator.normalise import (
    MAX_EXCERPT,
    MAX_TITLE,
    CleanEntry,
    canonical_url,
    normalise,
    plain_text,
    tidy_text,
)
from threat_feed_aggregator.rss import Entry

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
EARLIER = datetime(2026, 12, 17, 9, 30, tzinfo=UTC)


def entry(
    title: str = "Title",
    url: str = "https://example.com/a",
    summary: str = "Summary",
    published_at: datetime | None = EARLIER,
) -> Entry:
    return Entry(title=title, url=url, summary=summary, published_at=published_at)


def clean(**fields: object) -> CleanEntry:
    result = normalise(entry(**fields), now=NOW)  # type: ignore[arg-type]
    assert result is not None
    return result


def text(raw: str) -> str:
    return plain_text(raw, limit=MAX_EXCERPT)


# A whole entry


def test_an_entry_is_cleaned() -> None:
    result = normalise(
        Entry(
            title="  Critical flaw in <b>Example</b> Server &amp; Proxy\n",
            url="https://Example.com/advisories/1?utm_source=feed&id=7#top",
            summary=(
                "<p>Attackers exploit <code>CVE-2026-1234</code> in the wild.</p><p>Patch now.</p>"
            ),
            published_at=EARLIER,
        ),
        now=NOW,
    )

    assert result == CleanEntry(
        title="Critical flaw in Example Server & Proxy",
        url="https://example.com/advisories/1?id=7",
        excerpt="Attackers exploit CVE-2026-1234 in the wild. Patch now.",
        published_at=EARLIER,
        cves=("CVE-2026-1234",),
    )


def test_an_entry_without_a_usable_link_is_dropped() -> None:
    assert normalise(entry(url="javascript:alert(1)"), now=NOW) is None
    assert normalise(entry(url=""), now=NOW) is None


# Text


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("Plain text stays as it is.", "Plain text stays as it is."),
        (
            "  several   spaces,\n\tnew lines\r\nand\u00a0others\u2028here  ",
            "several spaces, new lines and others here",
        ),
        ("", ""),
        ("   \n ", ""),
    ],
)
def test_whitespace_is_collapsed(raw: str, expected: str) -> None:
    assert text(raw) == expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("<p>One.</p><p>Two.</p>", "One. Two."),
        ("One.<br>Two.<br/>Three.", "One. Two. Three."),
        ("<ul><li>first</li><li>second</li></ul>", "first second"),
        ("<h1>Heading</h1>text<div>block</div>tail", "Heading text block tail"),
        ("<table><tr><td>a</td><td>b</td></tr></table>", "a b"),
        ("<unknown-tag>a</unknown-tag>b", "a b"),
        # Inline markup does not break a word apart.
        ("CVE-<b>2026</b>-<i>1234</i>", "CVE-2026-1234"),
        ('<a href="https://example.com/x" title="a title">linked</a> text', "linked text"),
        ("<span><em><strong><code>deep</code></strong></em></span>ly", "deeply"),
        ("<P>UPPER</P><BR>case", "UPPER case"),
    ],
)
def test_markup_is_removed_and_blocks_are_kept_apart(raw: str, expected: str) -> None:
    assert text(raw) == expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("AT&amp;T &lt;3 &quot;quotes&quot;", 'AT&T <3 "quotes"'),
        ("&#1046;&#x416; &copy; &hellip;", "ЖЖ © …"),
        ("a&nbsp;&nbsp;b", "a b"),
        # Escaped twice is unescaped once: what is left is text, and stays text.
        ("&amp;lt;script&amp;gt;", "&lt;script&gt;"),
        ("&lt;script&gt;alert(1)&lt;/script&gt;", "<script>alert(1)</script>"),
        ("a < b and c > d", "a < b and c > d"),
    ],
)
def test_escapes_become_characters(raw: str, expected: str) -> None:
    assert text(raw) == expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("before<script>alert(1)</script>after", "beforeafter"),
        ("before<style>p { color: red }</style>after", "beforeafter"),
        ("a<svg><title>icon</title><script>x</script></svg>b", "ab"),
        ("a<template><p>hidden</p></template>b", "ab"),
        ("a<iframe src='https://attacker.example'>fallback</iframe>b", "ab"),
        ("a<noscript><img src=x></noscript>b", "ab"),
        ("a<object data=x>fallback</object>b", "ab"),
        ("a<head><title>t</title></head>b", "ab"),
        ("a<math><mi>x</mi></math>b", "ab"),
        ("a<SCRIPT>alert(1)</SCRIPT>b", "ab"),
        ("a<!-- a comment -->b", "ab"),
        ("a<?php echo 1 ?>b", "ab"),
        ("a<!DOCTYPE html>b", "ab"),
        ("a<![CDATA[hidden]]>b", "ab"),
        # Never closed: everything after it goes, which is the safe way to be wrong.
        ("shown<script>alert(1) and the rest", "shown"),
        ("shown<svg><svg></svg> and the rest", "shown"),
        # A closing tag with nothing open does not switch the text off or on.
        ("a</script>b</svg>c", "abc"),
    ],
)
def test_what_a_browser_would_not_show_is_dropped(raw: str, expected: str) -> None:
    assert text(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        'text <a href="https://attacker.example/unfinished',
        "text <img src=x onerror=alert(1)",
        "text <!-- unfinished comment",
        'text <a href="x" onclick="alert(1)">',
        "text <img alt='not shown' src='https://attacker.example/pixel.gif'>",
    ],
)
def test_nothing_from_inside_a_tag_leaks(raw: str) -> None:
    assert text(raw) == "text"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("nul\x00l and bell\x07 and escape\x1b[2J", "null and bell and escape[2J"),
        ("c1\x9b31m control", "c131m control"),
        # Bidirectional controls can make text read differently from what it says.
        ("evil\u202egnp.exe", "evilgnp.exe"),
        ("\u2066isolate\u2069 \u200emark\u200f \u061c", "isolate mark"),
        # Invisible characters that would split a word for a search.
        (
            "ransom\u200bware soft\u00adhyphen word\u2060joiner \ufeffbom",
            "ransomware softhyphen wordjoiner bom",
        ),
        ("tag\U000e0041\U000e007f characters", "tag characters"),
        ("a&#0;b &#x202e;c &#31;d", "a\ufffdb c d"),
        # Joiners are kept: emoji and several scripts are built with them.
        (
            "family 👨\u200d👩\u200d👧 \u0646\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645",
            "family 👨\u200d👩\u200d👧 \u0646\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645",
        ),
    ],
)
def test_control_and_invisible_characters_are_removed(raw: str, expected: str) -> None:
    assert text(raw) == expected


def test_text_is_in_one_unicode_form() -> None:
    assert text("Cafe\u0301 Привіт") == "Café Привіт"
    assert unicodedata.is_normalized("NFC", text("e\u0301\u0301a\u0308"))


def test_text_within_the_limit_is_not_touched() -> None:
    exact = ("word " * 100).strip()
    assert len(exact) == 499

    assert plain_text(exact + "s", limit=500) == exact + "s"


def test_long_text_is_cut_at_a_word_and_marked() -> None:
    result = plain_text("word " * 200, limit=500)

    assert len(result) <= 500
    assert result.endswith("word…")
    assert result == ("word " * 99).strip() + "…"


def test_text_is_not_cut_in_the_middle_of_a_long_run_of_words() -> None:
    result = plain_text("alpha beta, gamma; " * 100, limit=40)

    assert result == "alpha beta, gamma; alpha beta, gamma…"


def test_a_long_last_word_is_cut_rather_than_most_of_the_text_lost() -> None:
    result = plain_text("short " + "x" * 1000, limit=100)

    assert result == "short " + "x" * 93 + "…"


def test_one_endless_word_is_cut_at_the_limit() -> None:
    result = plain_text("x" * 5000, limit=500)

    assert result == "x" * 499 + "…"


def test_only_the_start_of_a_very_long_text_is_read() -> None:
    # A summary can be a whole article. The work is bounded whatever the limit asked for.
    result = plain_text("word " * 4000 + "<p>the end</p>", limit=1_000_000)

    assert result.startswith("word word")
    assert "the end" not in result
    assert len(result) < 20_000


def test_the_excerpt_and_the_title_have_their_limits() -> None:
    result = clean(title="title " * 500, summary="<p>summary</p> " * 500)

    assert len(result.title) <= MAX_TITLE == 300
    assert len(result.excerpt) <= MAX_EXCERPT == 500
    assert result.title.endswith("…")
    assert result.excerpt.endswith("…")


# Text that is not markup


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("Veeam Backup & Replication", "Veeam Backup & Replication"),
        ("AT&T and &copy; and &amp; and &#60;", "AT&T and &copy; and &amp; and &#60;"),
        ("a <b>bold</b> claim", "a <b>bold</b> claim"),
        ("<script>alert(1)</script>", "<script>alert(1)</script>"),
        ("  two  spaces\tand\na line  ", "two spaces and a line"),
        ("Adobe Commerce and\u202fMagento", "Adobe Commerce and Magento"),
        ("bell\x07 escape\x1b[31m null\x00", "bell escape[31m null"),
        ("right\u202eto left", "rightto left"),
        ("zero\u200bwidth", "zerowidth"),
        ("e\u0301", "\u00e9"),
        ("", ""),
    ],
)
def test_text_that_is_not_markup_is_tidied_and_nothing_is_read_into_it(
    raw: str, expected: str
) -> None:
    assert tidy_text(raw, limit=MAX_EXCERPT) == expected


def test_text_that_is_not_markup_is_cut_like_any_other() -> None:
    assert tidy_text("word " * 100, limit=50) == plain_text("word " * 100, limit=50)
    assert len(tidy_text("x" * 100_000, limit=300)) == 300


# Titles


def test_an_entry_without_a_title_takes_the_start_of_its_excerpt() -> None:
    result = clean(title="", summary="<p>" + "The summary says it all. " * 40 + "</p>")

    assert result.title.startswith("The summary says it all. The summary")
    assert len(result.title) <= MAX_TITLE
    assert result.title.endswith("…")


def test_a_title_that_is_only_markup_counts_as_missing() -> None:
    result = clean(title="<script>alert(1)</script>", summary="Real text.")

    assert result.title == "Real text."


def test_an_entry_without_any_text_is_titled_by_its_address() -> None:
    result = clean(title=" ", summary="<img src=x>", url="https://Example.com/advisories/7?id=1")

    assert result.title == "example.com/advisories/7"
    assert result.excerpt == ""


# Links


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("https://example.com/a", "https://example.com/a"),
        ("  https://example.com/a\n", "https://example.com/a"),
        ("HTTPS://Example.COM/Path/Case", "https://example.com/Path/Case"),
        ("https://example.com", "https://example.com/"),
        ("https://example.com:443/a", "https://example.com/a"),
        ("https://example.com:8443/a", "https://example.com:8443/a"),
        ("https://example.com./a", "https://example.com/a"),
        ("https://example.com/a#section", "https://example.com/a"),
        ("https://example.com/a?#", "https://example.com/a"),
        ("https://example.com/a/../b/./c", "https://example.com/b/c"),
        ("https://bücher.example/ö", "https://xn--bcher-kva.example/%C3%B6"),
        ("https://example.com/a b", "https://example.com/a%20b"),
        ("https://example.com/a?id=1&page=2", "https://example.com/a?id=1&page=2"),
        ("https://example.com/a?b=2&a=1&b=1", "https://example.com/a?b=2&a=1&b=1"),
        ("https://example.com/a?q=%7E+x&empty=&flag", "https://example.com/a?q=%7E+x&empty=&flag"),
    ],
)
def test_a_link_is_put_into_one_form(raw: str, expected: str) -> None:
    assert canonical_url(raw) == expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (
            "https://example.com/a?utm_source=feed&utm_medium=rss&utm_campaign=x",
            "https://example.com/a",
        ),
        ("https://example.com/a?id=1&utm_source=feed&page=2", "https://example.com/a?id=1&page=2"),
        ("https://example.com/a?UTM_Source=feed&Id=1", "https://example.com/a?Id=1"),
        ("https://example.com/a?%75tm_source=feed&id=1", "https://example.com/a?id=1"),
        (
            "https://example.com/a?fbclid=x&gclid=y&msclkid=z&mc_cid=1&mc_eid=2",
            "https://example.com/a",
        ),
        (
            "https://example.com/a?_hsenc=x&_hsmi=y&mkt_tok=z&igshid=1&yclid=2",
            "https://example.com/a",
        ),
        ("https://example.com/a?dclid=x&gbraid=y&wbraid=z", "https://example.com/a"),
        ("https://example.com/a?utm_source", "https://example.com/a"),
        # Names that only look alike are kept.
        (
            "https://example.com/a?utmost=1&utm=2&source=3&ref=4",
            "https://example.com/a?utmost=1&utm=2&source=3&ref=4",
        ),
        ("https://example.com/a?q=utm_source%3Dx", "https://example.com/a?q=utm_source%3Dx"),
    ],
)
def test_tracking_parameters_are_dropped(raw: str, expected: str) -> None:
    assert canonical_url(raw) == expected


def test_two_ways_to_write_a_link_come_out_the_same() -> None:
    assert canonical_url("https://Example.com:443/a?utm_source=x#top") == canonical_url(
        "https://example.com./a?fbclid=1"
    )


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "http://example.com/a",
        "ftp://example.com/a",
        "javascript:alert(1)",
        "JaVaScRiPt:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "vbscript:msgbox(1)",
        "file:///etc/passwd",
        "mailto:someone@example.com",
        "//example.com/a",
        "/a/relative/link",
        "example.com/a",
        "https://",
        "https:///a",
        "https://exa mple.com/",
        "not a link",
        # A name before @ is how a link is made to look like another site.
        "https://example.com@attacker.example/",
        "https://user:password@example.com/",
        # Not addresses of articles, and a way into the reader's own network.
        "https://127.0.0.1/",
        "https://192.168.1.1/admin",
        "https://8.8.8.8/",
        "https://2130706433/",
        "https://0x7f.1/",
        "https://[::1]/",
        "https://[2606:4700::1111]/",
        "https://localhost/",
        "https://router/",
        "https://intranet:8443/x",
        "https://./",
        "https://example.com/" + "a" * 2000,
    ],
)
def test_a_link_that_is_not_a_public_https_address_is_refused(raw: str) -> None:
    assert canonical_url(raw) is None


def test_the_length_limit_is_on_the_link_as_it_is_stored() -> None:
    grows = "https://example.com/" + "ї" * 500
    shrinks = "https://example.com/a?utm_content=" + "x" * 3000 + "#" + "y" * 3000

    assert len(grows) < 2000
    assert canonical_url(grows) is None
    assert canonical_url(shrinks) == "https://example.com/a"


def test_a_link_at_the_length_limit_is_accepted() -> None:
    link = "https://example.com/" + "a" * (2000 - len("https://example.com/"))

    assert canonical_url(link) == link


# Dates


def test_a_date_in_the_past_is_kept() -> None:
    assert clean(published_at=EARLIER).published_at == EARLIER


def test_a_missing_date_is_the_time_the_entry_was_seen() -> None:
    assert clean(published_at=None).published_at == NOW


def test_a_date_in_the_future_is_the_time_the_entry_was_seen() -> None:
    # Otherwise a feed could keep its entries on top by dating them next year.
    assert clean(published_at=NOW + timedelta(seconds=1)).published_at == NOW
    assert clean(published_at=datetime(9999, 12, 31, tzinfo=UTC)).published_at == NOW


def test_a_date_comes_out_in_utc() -> None:
    kyiv = timezone(timedelta(hours=2))

    result = clean(published_at=datetime(2026, 12, 17, 11, 30, tzinfo=kyiv))

    assert result.published_at == EARLIER
    assert result.published_at.tzinfo is UTC


def test_times_without_a_zone_are_a_mistake_of_the_caller() -> None:
    naive = datetime(2026, 12, 17, 9, 30)  # the mistake under test

    with pytest.raises(ValueError, match="time zone"):
        normalise(entry(published_at=naive), now=NOW)
    with pytest.raises(ValueError, match="time zone"):
        normalise(entry(), now=naive)


# CVE ids


def test_an_entry_that_names_no_cve_has_none() -> None:
    assert clean().cves == ()


def test_ids_are_taken_from_the_title_first_and_then_the_text() -> None:
    result = clean(
        title="Patch for CVE-2026-2000 is out",
        summary="It also fixes CVE-2026-1000, and CVE-2026-2000 was exploited.",
    )

    assert result.cves == ("CVE-2026-2000", "CVE-2026-1000")


def test_an_id_past_the_end_of_the_excerpt_is_still_found() -> None:
    result = clean(summary="word " * 300 + "and CVE-2026-1234 at the very end.")

    assert "CVE-2026-1234" not in result.excerpt
    assert result.cves == ("CVE-2026-1234",)


def test_an_id_past_the_end_of_the_title_is_still_found() -> None:
    result = clean(title="word " * 100 + "CVE-2026-1234", summary="")

    assert "CVE-2026-1234" not in result.title
    assert result.cves == ("CVE-2026-1234",)


@pytest.mark.parametrize(
    "summary",
    [
        "Fixed: CVE-<b>2026</b>-1234",
        "Fixed: <a href='https://example.com/x'>CVE-2026-1234</a>.",
        "Fixed: CVE&#45;2026&#45;1234",
        "Fixed: CVE-2026-\u00ad1234",  # a soft hyphen, where a browser may break the line
        "Fixed: CVE-2026-\u200b1234",  # a zero-width space
    ],
)
def test_an_id_is_read_as_a_browser_would_show_it(summary: str) -> None:
    assert clean(summary=summary).cves == ("CVE-2026-1234",)


@pytest.mark.parametrize(
    "summary",
    [
        "<script>var id = 'CVE-2026-1234';</script>Nothing to see.",
        "<a href='https://example.com/CVE-2026-1234'>the advisory</a>",
        "<img alt='CVE-2026-1234' src='x.png'>",
        "<!-- CVE-2026-1234 -->An update.",
        "<p>CVE-2026-</p><p>1234</p>",
    ],
)
def test_an_id_that_a_reader_would_not_see_is_not_found(summary: str) -> None:
    assert clean(summary=summary).cves == ()


def test_the_title_and_the_text_do_not_run_into_one_id() -> None:
    assert clean(title="Advisory for CVE-2026-", summary="1234 is the build number.").cves == ()


# Tags


def test_an_entry_that_says_nothing_of_the_kind_has_no_tags() -> None:
    assert clean().tags == ()


def test_tags_come_from_the_title_and_from_the_text() -> None:
    result = clean(
        title="Post-mortem: the injection of 3 December",
        summary="<p>It was <b>CWE-89</b>, helped by CWE-20.</p>",
    )

    assert result.tags == ("postmortem", "CWE-89", "CWE-20")


def test_a_weakness_named_past_the_end_of_the_excerpt_is_still_found() -> None:
    result = clean(summary="word " * 300 + "and CWE-79 at the very end.")

    assert "CWE-79" not in result.excerpt
    assert result.tags == ("CWE-79",)


def test_a_keyword_past_the_end_of_the_title_is_still_found() -> None:
    result = clean(title="word " * 100 + "post-mortem", summary="")

    assert "mortem" not in result.title
    assert result.tags == ("postmortem",)


def test_the_text_alone_does_not_make_a_post_mortem() -> None:
    assert clean(summary="A post-mortem will follow. The root cause is unknown.").tags == ()


@pytest.mark.parametrize(
    ("title", "summary"),
    [
        ("Title", "Fixed: CWE-<b>79</b>"),
        ("Title", "Fixed: <a href='https://example.com/x'>CWE-79</a>."),
        ("Title", "Fixed: CWE&#45;79"),
        ("Title", "Fixed: CWE-\u00ad79"),  # a soft hyphen, where a browser may break the line
        ("Fixed: <i>CWE</i>-79", ""),
    ],
)
def test_a_weakness_is_read_as_a_browser_would_show_it(title: str, summary: str) -> None:
    assert clean(title=title, summary=summary).tags == ("CWE-79",)


@pytest.mark.parametrize(
    "title",
    ["Post&#45;mortem of the outage", "<b>Post</b>-mortem of the outage", "Post\u200b-mortem"],
)
def test_a_keyword_is_read_as_a_browser_would_show_it(title: str) -> None:
    assert clean(title=title, summary="").tags == ("postmortem",)


@pytest.mark.parametrize(
    ("title", "summary"),
    [
        ("Title", "<script>var id = 'CWE-79';</script>Nothing to see."),
        ("Title", "<a href='https://example.com/CWE-79'>the advisory</a>"),
        ("Title", "<!-- CWE-79 -->An update."),
        ("Title", "<p>CWE-</p><p>79</p>"),
        ("An update<script>// post-mortem</script>", ""),
        ("An update<!-- post-mortem -->", ""),
        ("An update", "<p>Root</p><p>cause</p>"),
    ],
)
def test_a_tag_that_a_reader_would_not_see_is_not_found(title: str, summary: str) -> None:
    assert clean(title=title, summary=summary).tags == ()


def test_the_ids_of_one_entry_are_bounded_across_title_and_text() -> None:
    title = " ".join(f"CVE-2026-{number}" for number in range(1000, 1030))
    summary = " ".join(f"CVE-2025-{number}" for number in range(1000, 1100))

    cves = clean(title=title, summary=summary).cves

    assert len(cves) == MAX_PER_TEXT == 50
    assert cves[:30] == tuple(f"CVE-2026-{number}" for number in range(1000, 1030))
    assert cves[30:] == tuple(f"CVE-2025-{number}" for number in range(1000, 1020))


# Hostile input


@pytest.mark.parametrize(
    "payload",
    [
        "<" * 1_000_000,
        ">" * 1_000_000,
        "<!--" * 250_000,
        "<a " * 300_000,
        "<a " + 'b="' * 300_000,
        "&" * 1_000_000,
        "&#" * 500_000,
        "<![CDATA[" * 100_000,
        "<script>" * 100_000,
        "</script>" * 100_000,
        "<p>" * 300_000,
        "\u202e" * 1_000_000,
        "x" * 5_000_000,
        "word " * 1_000_000,
    ],
    ids=lambda payload: f"{payload[:9]!r} x {len(payload)}",
)
def test_a_huge_or_twisted_text_costs_little(payload: str) -> None:
    started = time.monotonic()

    result = clean(title=payload, summary=payload)

    assert time.monotonic() - started < 1
    assert len(result.title) <= MAX_TITLE
    assert len(result.excerpt) <= MAX_EXCERPT


def test_random_input_never_breaks_the_rules() -> None:
    pieces = [
        "<", ">", "</", "/>", "<!--", "-->", "<script>", "</script>", "<p>", "<b>", "<svg>",
        "&", "&amp;", "&#", "&#x202e;", ";", '"', "'", "=", " ", "\n", "\t", "\x00", "\x1b",
        "\u202e", "\u200b", "\u200d", "e\u0301", "word", "https://", "example.com", "/", "?",
        "#", "@", ":", "utm_source=x", "%", "%zz", "[", "]", "..", "javascript:", "😀",
    ]  # fmt: skip
    rng = random.Random(20261218)  # noqa: S311 - a repeatable test, not a secret

    for _round in range(2000):
        raw = "".join(rng.choices(pieces, k=rng.randint(0, 40)))
        link = canonical_url(raw)
        result = normalise(entry(title=raw, summary=raw, url="https://example.com/" + raw), now=NOW)

        for value in [plain_text(raw, limit=50)] + (
            [result.title, result.excerpt] if result else []
        ):
            assert len(value) <= MAX_EXCERPT
            assert value == value.strip()
            assert "  " not in value
            assert not any(unicodedata.category(char) in {"Cc", "Cs"} for char in value)
            assert "\u202e" not in value
            assert "\u200b" not in value
        for address in [link] + ([result.url] if result else []):
            if address is not None:
                assert address.startswith("https://")
                assert "#" not in address
                assert "@" not in address.split("/")[2]
                assert address == canonical_url(address)
        if result is not None:
            assert result.title
