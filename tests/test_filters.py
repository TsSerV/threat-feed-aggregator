import traceback
from dataclasses import replace
from datetime import date
from urllib.parse import parse_qsl

import pytest

from threat_feed_aggregator.filters import Filters, Refused, encode, read


def asked(**values: str) -> Filters:
    """What an address with these names and values asks for. `from_` stands for `from`."""
    return read([(name.rstrip("_"), value) for name, value in values.items()])


def refused(**values: str) -> bool:
    try:
        asked(**values)
    except Refused:
        return True
    return False


# Reading an address


def test_an_address_that_asks_for_nothing_is_the_whole_feed() -> None:
    feed = read([])

    assert feed == Filters()
    assert (feed.query, feed.category, feed.source, feed.tag) == ("", "", "", "")
    assert (feed.since, feed.until) == (None, None)
    assert (feed.stack, feed.unread, feed.bookmarked, feed.low) == (False, False, False, False)
    assert feed.page == 1


def test_every_filter_is_read_from_its_name() -> None:
    feed = read(
        [
            ("q", "nginx ingress"),
            ("category", "news"),
            ("source", "cert-example"),
            ("tag", "CWE-79"),
            ("from", "2026-12-01"),
            ("to", "2026-12-18"),
            ("stack", "1"),
            ("unread", "1"),
            ("bookmarked", "1"),
            ("low", "1"),
            ("page", "3"),
        ]
    )

    assert feed == Filters(
        query="nginx ingress",
        category="news",
        source="cert-example",
        tag="CWE-79",
        since=date(2026, 12, 1),
        until=date(2026, 12, 18),
        stack=True,
        unread=True,
        bookmarked=True,
        low=True,
        page=3,
    )


def test_an_empty_value_asks_for_nothing() -> None:
    # A form sends every field it has, the empty ones too.
    names = ["q", "category", "source", "tag", "from", "to", "stack", "unread", "bookmarked"]
    feed = read([(name, "") for name in [*names, "low", "page"]])

    assert feed == Filters()


def test_a_name_that_is_not_a_filter_is_not_read() -> None:
    feed = read(
        [("view", "feed"), ("category", "news"), ("cve", "CVE-2026-1234"), ("x", "y" * 500)]
    )

    assert feed == Filters(category="news")
    # Not even to see that it comes twice.
    assert read([("x", "1"), ("x", "2"), ("category", "news"), ("x", "")]) == feed


@pytest.mark.parametrize(
    "name",
    [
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
    ],
)
def test_a_name_given_twice_is_refused(name: str) -> None:
    value = {"category": "news", "from": "2026-12-01", "to": "2026-12-01"}.get(name, "1")
    # Once, it is taken.
    read([(name, value)])

    with pytest.raises(Refused):
        read([(name, value), (name, value)])
    # Also where one of the two says nothing.
    with pytest.raises(Refused):
        read([(name, ""), (name, value)])


def test_a_refusal_names_the_filter_and_not_what_was_asked_for() -> None:
    with pytest.raises(Refused) as refusal:
        read([("q", "secret words " * 20)])

    assert str(refusal.value) == "q"
    assert "secret" not in repr(refusal.value)


@pytest.mark.parametrize(
    ("name", "value"),
    [("from", "2026-99-99"), ("to", "2026-02-31"), ("page", "4242x"), ("tag", "a secret tag")],
)
def test_a_refusal_that_is_printed_with_its_origin_says_nothing_of_the_value(
    name: str, value: str
) -> None:
    # What a library says about a value it could not read repeats the value, and a traceback
    # prints what led to an error.
    pairs = [(name, value)]
    with pytest.raises(Refused) as refusal:
        read(pairs)

    printed = "".join(traceback.format_exception(refusal.value))
    assert value not in printed
    assert "Refused: " + name in printed
    # The refusal stands alone: the error that it came from is not printed with it.
    assert "ValueError" not in printed
    assert printed.count("Traceback") == 1


def test_filters_that_are_printed_leave_the_search_out() -> None:
    # What the reader searched for is the reader's own business, like the profile. The other
    # filters are words of the dashboard, and say what was asked for.
    feed = Filters(query="secret words", category="news", page=3)

    assert "secret" not in repr(feed)
    assert "secret" not in str(feed)
    assert "category='news'" in repr(feed)
    assert "page=3" in repr(feed)
    # Left out of what is printed, and of nothing else.
    assert feed.query == "secret words"
    assert feed != Filters(query="other words", category="news", page=3)


# The search


def test_the_search_is_kept_as_it_was_typed_with_single_spaces() -> None:
    assert asked(q="  NGINX   Ingress\t ").query == "NGINX Ingress"
    assert asked(q="Фішинг").query == "Фішинг"
    # Nothing in it is a pattern or a command, so nothing is taken out.
    assert asked(q="100% _ ' \" <b> \\").query == "100% _ ' \" <b> \\"


def test_a_search_of_spaces_alone_asks_for_nothing() -> None:
    assert asked(q="   \t ") == Filters()


def test_a_search_has_a_length_limit() -> None:
    assert asked(q="a" * 100).query == "a" * 100
    assert refused(q="a" * 101)
    # What was sent counts, and not what is left of it.
    assert refused(q=" " * 101)


# Category, source and tag


@pytest.mark.parametrize("category", ["gov", "news", "analysis", "postmortem", "vendor"])
def test_a_category_of_items_is_taken(category: str) -> None:
    assert asked(category=category).category == category


@pytest.mark.parametrize("category", ["vuln-data", "News", "new", "news ", "*", "gov,news"])
def test_any_other_category_is_refused(category: str) -> None:
    # Among them the category of the sources of vulnerability data: no item has it.
    assert refused(category=category)


@pytest.mark.parametrize("source", ["a", "cert-ua", "bleepingcomputer", "aws-security-2", "a" * 64])
def test_a_source_is_named_by_an_id_of_the_form_ids_have(source: str) -> None:
    assert asked(source=source).source == source


@pytest.mark.parametrize(
    "source",
    [
        "CERT-UA",
        "cert_ua",
        "cert ua",
        "-cert",
        "cert-",
        "cert--ua",
        "a" * 65,
        "cert\n",
        "cert\u0430",  # a Cyrillic letter that looks like the Latin one
        "%",
    ],
)
def test_what_cannot_be_the_id_of_a_source_is_refused(source: str) -> None:
    assert refused(source=source)


@pytest.mark.parametrize("tag", ["postmortem", "CWE-79", "cwe-79", "CWE-1234", "a", "A" * 30])
def test_a_tag_is_letters_digits_and_hyphens(tag: str) -> None:
    assert asked(tag=tag).tag == tag


@pytest.mark.parametrize(
    "tag",
    ["CWE 79", "<script>", "CWE-79\n", "a" * 31, "cwe_79", "tag%", "тег", "CWE-٧٩", "'", "-"],
)
def test_any_other_tag_is_refused(tag: str) -> None:
    assert refused(tag=tag)


# Days


def test_a_day_is_a_date_of_the_calendar() -> None:
    feed = asked(from_="2026-02-28", to="2028-02-29")

    assert (feed.since, feed.until) == (date(2026, 2, 28), date(2028, 2, 29))


def test_one_end_of_a_range_can_be_left_open() -> None:
    assert asked(from_="2026-12-01") == Filters(since=date(2026, 12, 1))
    assert asked(to="2026-12-01") == Filters(until=date(2026, 12, 1))


def test_a_range_that_ends_before_it_starts_is_read_as_it_is() -> None:
    # The page says that nothing can be in it. The form can send it, so it is no mistake of
    # the address.
    feed = asked(from_="2026-12-18", to="2026-12-01")

    assert (feed.since, feed.until) == (date(2026, 12, 18), date(2026, 12, 1))


@pytest.mark.parametrize("name", ["from_", "to"])
@pytest.mark.parametrize(
    "day",
    [
        "2026-13-01",
        "2026-02-30",
        "2026-00-10",
        "0000-01-01",
        "20261201",
        "2026-W01-1",
        "2026-12-1",
        "26-12-01",
        " 2026-12-01",
        "2026-12-01 ",
        "2026-12-01T00:00",
        "2026/12/01",
        "\u0662\u0660\u0662\u0666-\u0661\u0662-\u0660\u0661",  # digits of another script
        "today",
        "2026-12-01\n",
    ],
)
def test_what_is_no_day_is_refused(name: str, day: str) -> None:
    assert refused(**{name: day})


def test_the_first_and_the_last_day_of_the_calendar_are_days() -> None:
    feed = asked(from_="0001-01-01", to="9999-12-31")

    assert (feed.since, feed.until) == (date.min, date.max)


# The boxes and the page


@pytest.mark.parametrize("name", ["stack", "unread", "bookmarked", "low"])
def test_a_box_is_ticked_by_one_value(name: str) -> None:
    assert getattr(asked(**{name: "1"}), name) is True
    for value in ["0", "2", "on", "true", "yes", "1 ", "01", "\u0661"]:
        assert refused(**{name: value})


@pytest.mark.parametrize(("value", "page"), [("1", 1), ("2", 2), ("40", 40), ("999999", 999999)])
def test_a_page_is_a_number_from_one_on(value: str, page: int) -> None:
    assert asked(page=value).page == page


@pytest.mark.parametrize(
    "value",
    ["0", "-1", "01", "1000000", "1.0", "1e3", "one", "\u0663", "1\u0663", " 2", "2 ", "+2", "2\n"],
)
def test_what_is_no_page_is_refused(value: str) -> None:
    assert refused(page=value)


def test_anything_but_the_page_makes_a_view_filtered() -> None:
    assert not Filters().filtered
    assert not Filters(page=7).filtered
    for narrowed in [
        Filters(query="x"),
        Filters(category="news"),
        Filters(source="a"),
        Filters(tag="a"),
        Filters(since=date(2026, 1, 1)),
        Filters(until=date(2026, 1, 1)),
        Filters(stack=True),
        Filters(unread=True),
        Filters(bookmarked=True),
        Filters(low=True),
    ]:
        assert narrowed.filtered


# Writing an address


def test_the_whole_feed_needs_nothing_in_its_address() -> None:
    assert encode(Filters()) == ""


def test_an_address_says_what_is_asked_for_and_nothing_else() -> None:
    assert encode(Filters(category="news")) == "category=news"
    assert encode(Filters(unread=True, page=2)) == "unread=1&page=2"
    # The first page is the one an address without a page means.
    assert encode(Filters(tag="CWE-79", page=1)) == "tag=CWE-79"


def test_the_names_come_in_one_order() -> None:
    everything = Filters(
        query="nginx ingress",
        category="news",
        source="cert-example",
        tag="CWE-79",
        since=date(2026, 12, 1),
        until=date(2026, 12, 18),
        stack=True,
        unread=True,
        bookmarked=True,
        low=True,
        page=3,
    )

    assert encode(everything) == (
        "q=nginx+ingress&category=news&source=cert-example&tag=CWE-79"
        "&from=2026-12-01&to=2026-12-18&stack=1&unread=1&bookmarked=1&low=1&page=3"
    )


def test_a_search_is_written_so_that_no_sign_of_it_is_read_as_part_of_the_address() -> None:
    written = encode(Filters(query="a&page=9 #x ?y=%z /\\ \"'<> Фішинг"))

    assert written == (
        "q=a%26page%3D9+%23x+%3Fy%3D%25z+%2F%5C+%22%27%3C%3E+%D0%A4%D1%96%D1%88%D0%B8%D0%BD%D0%B3"
    )
    assert set(written) <= set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789%+=")


@pytest.mark.parametrize(
    "feed",
    [
        Filters(),
        Filters(page=12),
        Filters(query="a&page=9 #x ?y=%z + Фішинг"),
        Filters(query="100% _", category="gov", low=True),
        Filters(source="cert-ua", tag="postmortem", unread=True, bookmarked=True, page=2),
        Filters(since=date(2026, 1, 1), until=date(2026, 6, 30), stack=True),
        Filters(since=date.min, until=date.max),
    ],
)
def test_an_address_that_was_written_is_read_back_as_the_same(feed: Filters) -> None:
    assert read(parse_qsl(encode(feed), keep_blank_values=True)) == feed


def test_another_page_of_a_view_keeps_its_filters() -> None:
    feed = Filters(query="nginx", unread=True)

    assert encode(replace(feed, page=4)) == "q=nginx&unread=1&page=4"
