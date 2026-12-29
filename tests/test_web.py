import asyncio
import json
import os
import re
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from datetime import UTC, date, datetime, timedelta
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
from fastapi import FastAPI
from sqlalchemy import select, update

from threat_feed_aggregator import database, epss, nvd, web
from threat_feed_aggregator.database import create_database_engine, migrate
from threat_feed_aggregator.kev import KnownExploited
from threat_feed_aggregator.models import Item, SourceState
from threat_feed_aggregator.normalise import CleanEntry
from threat_feed_aggregator.settings import Settings, load_settings
from threat_feed_aggregator.signals import replace_epss, replace_kev, save_nvd
from threat_feed_aggregator.sources import Source
from threat_feed_aggregator.state import bookmark, load_states, mark_read
from threat_feed_aggregator.store import item_id, newest_row, save_source_state, store_entries

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
CERT = Source.model_validate(
    {"id": "cert-example", "adapter": "rss", "url": "https://cert.example/rss", "category": "gov"}
)

# The policy of docs/architecture.md, section 9, word for word.
CONTENT_SECURITY_POLICY = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
    "connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)
SECURITY_HEADERS = {
    "content-security-policy": CONTENT_SECURITY_POLICY,
    "x-content-type-options": "nosniff",
    "referrer-policy": "same-origin",
    "cross-origin-opener-policy": "same-origin",
    "cross-origin-resource-policy": "same-origin",
    "x-frame-options": "DENY",
    "permissions-policy": (
        "camera=(), geolocation=(), microphone=(), payment=(), usb=(), browsing-topics=()"
    ),
}


@pytest.fixture
def settings() -> Settings:
    settings = load_settings()
    migrate(settings)
    return settings


class Browser:
    """Sends requests to the application as a browser on this machine would.

    Straight into the application, without a server or a socket in between.
    """

    def __init__(self, app: FastAPI, *, show_errors_as_pages: bool = False) -> None:
        self.app = app
        self.show_errors_as_pages = show_errors_as_pages

    def request(
        self,
        method: str,
        path: str,
        *,
        host: str | None = None,
        says: dict[str, str] | None = None,
    ) -> httpx.Response:
        """`says` is what the browser tells about where a request that changes something
        comes from. Left out, it is what a browser of today says of a form on a page of
        the dashboard itself.
        """
        if says is None:
            says = {} if method in ("GET", "HEAD") else {"sec-fetch-site": "same-origin"}

        async def send() -> httpx.Response:
            transport = httpx.ASGITransport(
                app=self.app, raise_app_exceptions=not self.show_errors_as_pages
            )
            # The address a browser on this machine uses. Any other host name is refused.
            async with httpx.AsyncClient(
                transport=transport, base_url="http://127.0.0.1:8000"
            ) as client:
                headers = says if host is None else {**says, "host": host}
                return await client.request(method, path, headers=headers)

        return asyncio.run(send())

    def get(self, path: str, *, host: str | None = None) -> httpx.Response:
        return self.request("GET", path, host=host)

    def post(self, path: str, *, says: dict[str, str] | None = None) -> httpx.Response:
        return self.request("POST", path, says=says)


@pytest.fixture
def app(settings: Settings) -> Iterator[FastAPI]:
    app = web.create_app(settings, clock=lambda: NOW)
    yield app
    app.state.engine.dispose()


def entry(
    path: str = "a",
    *,
    title: str = "Title",
    excerpt: str = "Excerpt",
    minutes_ago: float = 60,
    url: str | None = None,
    cves: tuple[str, ...] = (),
    tags: tuple[str, ...] = (),
) -> CleanEntry:
    return CleanEntry(
        title=title,
        url=url or f"https://news.example/{path}",
        excerpt=excerpt,
        published_at=NOW - timedelta(minutes=minutes_ago),
        cves=cves,
        tags=tags,
    )


def add_items(app: FastAPI, *entries: CleanEntry, source: Source = CERT) -> None:
    with app.state.engine.begin() as connection:
        store_entries(connection, source, list(entries), now=NOW)


def rank(app: FastAPI, path: str, score: int, band: str, *reasons: str) -> None:
    """Give a stored item a score, a band and reasons, as the worker would."""
    ranked = update(Item).where(Item.url == f"https://news.example/{path}")
    with app.state.engine.begin() as connection:
        connection.execute(ranked.values(score=score, band=band, reasons=list(reasons)))


def paths(page: str) -> list[str]:
    """The items that have a row of their own on a page, in its order, by the last part of
    their address.
    """
    return re.findall(r'class="item-title"><a href="https://news\.example/([^"]+)"', page)


def cluster(app: FastAPI, name: str, *item_paths: str) -> None:
    """Put stored items into one cluster, as the worker would."""
    cluster_urls(app, name, *(f"https://news.example/{path}" for path in item_paths))


def cluster_urls(app: FastAPI, name: str, *urls: str) -> None:
    with app.state.engine.begin() as connection:
        connection.execute(update(Item).where(Item.url.in_(urls)).values(cluster_id=name))


def also(page: str) -> list[str]:
    """The lines that list the other items of a cluster, as text."""
    return [re.sub(r"<[^>]+>", "", line) for line in re.findall(r'<p class="also">(.*?)</p>', page)]


def sources_read(
    app: FastAPI, *, hours_ago: float = 0.5, source: str = "cert-example", kind: str = "items"
) -> None:
    """Record that the worker read a source without an error, that long ago."""
    state = SourceState(
        source_id=source,
        consecutive_failures=0,
        last_success_at=NOW - timedelta(hours=hours_ago),
        kind=kind,
    )
    with app.state.engine.begin() as connection:
        save_source_state(connection, state)


def in_kev(
    app: FastAPI,
    number: int,
    *,
    name: str = "Example Server Code Injection Vulnerability",
    ransomware: bool = False,
    others: tuple[int, ...] = (),
) -> None:
    """Put CVE-2026-<number> into the stored KEV catalog, next to some others."""
    entries = [
        KnownExploited(f"CVE-2026-{number}", date(2026, 12, 1), name, ransomware),
        *(
            KnownExploited(f"CVE-2026-{other}", date(2026, 11, 5), "Another", False)
            for other in others
        ),
    ]
    with app.state.engine.begin() as connection:
        replace_kev(connection, entries)


def with_epss(app: FastAPI, *rows: tuple[int, float, float]) -> None:
    """Store EPSS scores: for CVE-2026-<number> a score and a percentile each."""
    lines = [f"CVE-2026-{number},{score},{percentile}" for number, score, percentile in rows]
    scores = epss.parse(("cve,epss,percentile\n" + "\n".join(lines) + "\n").encode())
    with app.state.engine.begin() as connection:
        replace_epss(connection, scores)


VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def with_nvd(
    app: FastAPI,
    number: int,
    *,
    score: float | None = 9.8,
    version: str = "3.1",
    whose: str = "nvd",
    vector: str = VECTOR,
    status: str = "Analyzed",
    description: str = "A flaw in Example Server.",
    published: datetime | None = datetime(2026, 12, 16, 21, 22, tzinfo=UTC),
) -> None:
    """Store what NVD says about CVE-2026-<number>."""
    cvss = None if score is None else nvd.Cvss(score, version, vector, whose)
    record = nvd.Record(f"CVE-2026-{number}", status, published, description, cvss, ())
    with app.state.engine.begin() as connection:
        save_nvd(connection, record)


FIRST = "https://www.first.org/epss/"


class Markup(HTMLParser):
    """The tags of a page with their attributes, and the text of each script and style."""

    def __init__(self, page: str) -> None:
        super().__init__()
        self.tags: list[tuple[str, dict[str, str | None]]] = []
        self.inline: list[str] = []
        self.open: str | None = None
        self.feed(page)
        self.close()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, dict(attrs)))
        self.open = tag

    def handle_endtag(self, tag: str) -> None:
        self.open = None

    def handle_data(self, data: str) -> None:
        if self.open in {"script", "style"} and data.strip():
            self.inline.append(data)

    def all(self, tag: str) -> list[dict[str, str | None]]:
        return [attributes for name, attributes in self.tags if name == tag]


@pytest.fixture
def client(app: FastAPI) -> Browser:
    return Browser(app)


# The worker on the same file


def test_a_page_does_not_wait_for_the_worker(
    app: FastAPI, client: Browser, settings: Settings
) -> None:
    add_items(app, entry("a"))
    worker = create_database_engine(settings)
    try:
        # A transaction of the worker holds the write lock from its start to its end.
        with worker.begin() as connection:
            connection.execute(update(Item).values(score=40))
            started = time.monotonic()
            page = client.get("/").text
            waited = time.monotonic() - started
    finally:
        worker.dispose()

    assert paths(page) == ["a"]
    assert waited < 1


# Pages


def test_the_front_page_is_a_complete_html_document(client: Browser) -> None:
    response = client.get("/")

    assert response.status_code == 200
    assert response.headers["content-type"] == "text/html; charset=utf-8"
    page = response.text
    assert page.startswith("<!doctype html>")
    assert '<html lang="en">' in page
    assert '<meta charset="utf-8">' in page
    assert '<meta name="viewport" content="width=device-width, initial-scale=1">' in page
    assert "<title>Today - Threat Feed Aggregator</title>" in page
    assert '<link rel="stylesheet" href="/static/app.css">' in page
    assert '<main id="main">' in page
    assert "<h1>" in page


# Where a form of a page may be sent.
MARKS = re.compile(
    r"/items/[0-9a-f]{64}/(read|unread|bookmark|unbookmark)(\?cve=CVE-[0-9-]+)?"
    r"|/today/read\?at=[0-9]+&last=[0-9]+"
)


def test_pages_have_nothing_inline_and_nothing_from_elsewhere(
    app: FastAPI, client: Browser
) -> None:
    # The content security policy would block it, and something blocked is something broken.
    add_items(
        app,
        entry("a", cves=("CVE-2026-1000",)),
        entry("b", title="<style>p{}</style><script>alert(1)</script>"),
    )
    in_kev(app, 1000, name="<style>p{}</style><script>alert(2)</script>", ransomware=True)
    with_epss(app, (1000, 0.9, 0.99))
    with_nvd(
        app, 1000, description="<style>p{}</style><script>alert(3)</script>", status="Rejected"
    )
    sources_read(app, hours_ago=30)
    articles = ["https://news.example/a", "https://news.example/b"]
    record = "https://www.cve.org/CVERecord?id=CVE-2026-1000"
    pages = {
        "/": (True, articles),
        "/vulnerabilities": (True, [*articles[:1], FIRST]),
        "/vulnerabilities/CVE-2026-1000": (True, [*articles[:1], record, FIRST]),
        "/no-such-page": (False, []),
    }

    for path, (has_script, elsewhere) in pages.items():
        markup = Markup(client.get(path).text)

        assert markup.all("style") == []
        assert markup.inline == []
        assert [script["src"] for script in markup.all("script")] == (
            ["/static/app.js"] if has_script else []
        )
        assert [link["href"] for link in markup.all("link")] == ["/static/app.css"]
        assert markup.all("img") == []
        assert markup.all("iframe") == []
        for _tag, attributes in markup.tags:
            assert "style" not in attributes
            assert not [name for name in attributes if name.startswith("on")]
            assert (attributes.get("src") or "/static/").startswith("/static/")
            assert "formaction" not in attributes
            # A form is sent to the dashboard itself, to one of the requests that mark.
            if "action" in attributes:
                assert MARKS.fullmatch(attributes["action"] or "")
                assert attributes["method"] == "post"
        # The only addresses on another site are the links to the articles, and the link to
        # the public record of a CVE.
        found = [
            href for a in markup.all("a") if not (href := a["href"] or "").startswith(("/", "#"))
        ]
        assert sorted(found) == sorted(elsewhere)
        # Each of them opens in a new tab and takes nothing of this page with it.
        for a in markup.all("a"):
            if not (a["href"] or "").startswith(("/", "#")):
                assert (a["target"], a["rel"]) == ("_blank", "noopener noreferrer")


def test_a_private_dashboard_asks_not_to_be_indexed(client: Browser) -> None:
    assert '<meta name="robots" content="noindex, nofollow">' in client.get("/").text


# Today


def test_the_items_of_the_last_day_are_listed_newest_first(app: FastAPI, client: Browser) -> None:
    add_items(
        app,
        entry("yesterday", minutes_ago=23 * 60 + 59),
        entry("too-old", minutes_ago=24 * 60),
        entry("last-week", minutes_ago=7 * 24 * 60),
        entry("morning", minutes_ago=180),
        entry("just-now", minutes_ago=0),
    )
    sources_read(app)

    page = client.get("/").text

    links = [a["href"] for a in Markup(page).all("a") if (a["href"] or "").startswith("https://")]
    assert links == [
        "https://news.example/just-now",
        "https://news.example/morning",
        "https://news.example/yesterday",
    ]
    assert '<p class="summary">3 items from the last 24 hours. Links open in a new tab.</p>' in page


def test_an_item_shows_what_it_is_and_where_it_leads(app: FastAPI, client: Browser) -> None:
    add_items(
        app, entry("advisories/7?id=1", title="A flaw in Example Server", excerpt="Patch now.")
    )
    sources_read(app)

    page = client.get("/").text

    assert (
        '<h2 class="item-title"><a href="https://news.example/advisories/7?id=1" target="_blank" '
        'rel="noopener noreferrer">A flaw in Example Server</a></h2>'
    ) in page
    assert (
        '<p class="item-meta"><span class="item-host">news.example</span> · cert-example · gov · '
        '<time datetime="2026-12-18T11:00:00+00:00" title="2026-12-18 11:00 UTC">1 h ago</time></p>'
    ) in page
    assert '<p class="item-excerpt">Patch now.</p>' in page
    assert '<p class="summary">1 item from the last 24 hours. Links open in a new tab.</p>' in page


def test_an_item_without_an_excerpt_has_no_empty_paragraph(app: FastAPI, client: Browser) -> None:
    add_items(app, entry(excerpt=""))

    assert "item-excerpt" not in client.get("/").text


@pytest.mark.parametrize(
    ("minutes_ago", "age"),
    [
        (0, "just now"),
        (0.9, "just now"),
        (1, "1 min ago"),
        (59.9, "59 min ago"),
        (60, "1 h ago"),
        (119, "1 h ago"),
        (120, "2 h ago"),
        (23 * 60 + 59, "23 h ago"),
    ],
)
def test_the_age_of_an_item_is_said_briefly(
    minutes_ago: float, age: str, app: FastAPI, client: Browser
) -> None:
    add_items(app, entry(minutes_ago=minutes_ago))

    assert f">{age}</time>" in client.get("/").text


def test_everything_from_a_feed_is_shown_as_text(app: FastAPI, client: Browser) -> None:
    add_items(
        app,
        entry(
            title='<script>alert(1)</script> & "quotes"',
            excerpt='"><img src=x onerror=alert(2)> </p><h1>big</h1> {{ 7 * 7 }} {% raw %}',
            url="https://news.example/a?x=\"><script>alert(3)</script>&y='z'",
        ),
    )

    page = client.get("/").text
    markup = Markup(page)

    assert "&lt;script&gt;alert(1)&lt;/script&gt; &amp; &#34;quotes&#34;" in page
    assert "&#34;&gt;&lt;img src=x onerror=alert(2)&gt;" in page
    assert "{{ 7 * 7 }} {% raw %}" in page
    assert markup.all("script") == [{"src": "/static/app.js", "defer": None}]
    assert markup.all("img") == []
    assert len(markup.all("h1")) == 1
    # The address arrives in the href whole, and nowhere else.
    [link] = [a for a in markup.all("a") if (a["href"] or "").startswith("https://")]
    assert link == {
        "href": "https://news.example/a?x=\"><script>alert(3)</script>&y='z'",
        "target": "_blank",
        "rel": "noopener noreferrer",
    }


def test_only_an_https_address_becomes_a_link(app: FastAPI, client: Browser) -> None:
    # Nothing stores such an item. If something ever does, it is still not a link.
    add_items(
        app,
        entry(title="Script", url="javascript:alert(1)"),
        entry(title="Plain", url="http://news.example/plain"),
        entry(title="Data", url="data:text/html,<script>alert(1)</script>"),
    )

    page = client.get("/").text

    assert [a["href"] for a in Markup(page).all("a")] == ["#main", "/", "/", "/vulnerabilities"]
    for title in ("Script", "Plain", "Data"):
        assert f'<h2 class="item-title">{title}</h2>' in page
    # Nothing of such an address is shown, not even as the name of a site.
    for piece in ("javascript:", "alert(1)", "text/html", "data:"):
        assert piece not in page
    assert page.count('<span class="item-host">') == 1
    assert '<span class="item-host">news.example</span>' in page


def test_a_very_long_day_is_cut_at_its_end(app: FastAPI, client: Browser) -> None:
    add_items(app, *(entry(str(number), minutes_ago=number) for number in range(205)))
    # The oldest of the day, and still the first on the page.
    rank(app, "204", 70, "priority")
    rank(app, "203", 30, "feed")

    page = client.get("/").text

    shown = paths(page)
    assert len(shown) == 200
    assert shown[:4] == ["204", "203", "0", "1"]
    assert shown[-1] == "197"
    assert (
        '<p class="summary">The first 200 of 205 items from the last 24 hours. '
        "Links open in a new tab.</p>"
    ) in page


def test_the_priorities_come_first_as_a_group_of_their_own(app: FastAPI, client: Browser) -> None:
    ages = {"a": 60, "b": 300, "c": 0, "d": 1200, "e": 30}
    add_items(app, *(entry(path, minutes_ago=minutes) for path, minutes in ages.items()))
    rank(app, "a", 40, "feed")
    rank(app, "b", 70, "priority")
    rank(app, "d", 95, "priority")
    rank(app, "e", 40, "feed")

    page = client.get("/").text

    # The priorities by their score, then the rest by score and, where that is equal, by age.
    assert paths(page) == ["d", "b", "e", "a", "c"]
    priorities, _label, rest = page.partition('<p class="group" id="group-feed">Feed</p>')
    assert '<p class="group" id="group-priority">Priority</p>' in priorities
    assert '<ul class="items" aria-labelledby="group-priority">' in priorities
    assert paths(priorities) == ["d", "b"]
    assert '<ul class="items" aria-labelledby="group-feed">' in rest
    assert paths(rest) == ["e", "a", "c"]
    assert page.partition("<main")[2].count("<ul") == 2
    assert '<p class="summary">5 items from the last 24 hours. Links open in a new tab.</p>' in page


def test_a_day_without_a_priority_is_one_list_without_a_name(app: FastAPI, client: Browser) -> None:
    add_items(app, entry("a"), entry("b"))
    rank(app, "a", 40, "feed")

    page = client.get("/").text

    assert paths(page) == ["a", "b"]
    assert 'class="group"' not in page
    assert "aria-labelledby" not in page
    assert page.count('<ul class="items">') == 1


def test_a_day_of_priorities_alone_has_no_second_list(app: FastAPI, client: Browser) -> None:
    add_items(app, entry("a"), entry("b"))
    rank(app, "a", 70, "priority")
    rank(app, "b", 90, "priority")

    page = client.get("/").text

    assert paths(page) == ["b", "a"]
    assert '<p class="group" id="group-priority">Priority</p>' in page
    assert "group-feed" not in page
    assert page.partition("<main")[2].count("<ul") == 1


@pytest.mark.parametrize(
    ("hidden", "said"),
    [
        (("b",), "1 more scores too low to be shown."),
        (("b", "c"), "2 more score too low to be shown."),
    ],
)
def test_an_item_that_is_stored_only_is_not_on_the_page_and_is_counted(
    hidden: tuple[str, ...], said: str, app: FastAPI, client: Browser
) -> None:
    add_items(app, entry("a"), entry("b"), entry("c", minutes_ago=5), entry("d", minutes_ago=9))
    for path in hidden:
        rank(app, path, 10, "stored", "official source")

    page = client.get("/").text

    assert set(paths(page)) == {"a", "b", "c", "d"} - set(hidden)
    shown = 4 - len(hidden)
    assert (
        f'<p class="summary">{shown} items from the last 24 hours. {said} '
        "Links open in a new tab.</p>"
    ) in page
    assert "official source" not in page


def test_a_day_whose_items_all_score_too_low_says_so(app: FastAPI, client: Browser) -> None:
    add_items(app, entry("a"), entry("b"))
    rank(app, "a", 0, "stored")
    rank(app, "b", 10, "stored")
    sources_read(app)

    page = client.get("/").text

    assert (
        '<p class="empty">Nothing above the threshold in the last 24 hours: '
        "2 items score too low to be shown.</p>"
    ) in page
    assert "<ul" not in page.partition("<main")[2]
    assert "Nothing new" not in page
    assert "summary" not in page


def test_items_that_score_too_low_are_not_taken_for_a_worker_that_never_ran(
    app: FastAPI, client: Browser
) -> None:
    # Nothing says that a source was read, and the items say that one was.
    add_items(app, entry("a"))
    rank(app, "a", 0, "stored")

    page = client.get("/").text

    assert "Nothing above the threshold in the last 24 hours" in page
    assert "No source has been read yet" not in page


def test_one_item_that_scores_too_low_is_said_in_the_singular(
    app: FastAPI, client: Browser
) -> None:
    add_items(app, entry("a"))
    rank(app, "a", 0, "stored")
    sources_read(app)

    assert (
        "Nothing above the threshold in the last 24 hours: 1 item scores too low to be shown."
    ) in client.get("/").text


# Clusters


def test_a_story_that_several_items_tell_is_one_row(app: FastAPI, client: Browser) -> None:
    add_items(
        app,
        entry("a", title="The first report", minutes_ago=30),
        entry("b", title="A second report", minutes_ago=20),
        entry("c", title="A third report", minutes_ago=10),
        entry("d", title="Another story", minutes_ago=5),
    )
    rank(app, "a", 70, "feed")
    rank(app, "b", 40, "feed")
    cluster(app, "story", "a", "b", "c")

    page = client.get("/").text

    # The best ranked of the three stands for them, and the other story has its own row.
    assert paths(page) == ["a", "d"]
    assert (
        '<p class="also">+2 sources: '
        '<a href="https://news.example/b" target="_blank" rel="noopener noreferrer" '
        'title="A second report" aria-label="news.example: A second report">news.example</a>, '
        '<a href="https://news.example/c" target="_blank" rel="noopener noreferrer" '
        'title="A third report" aria-label="news.example: A third report">news.example</a></p>'
    ) in page
    assert page.count('<p class="also">') == 1
    # Every item of the day is counted, also the ones that have no row of their own.
    assert '<p class="summary">4 items from the last 24 hours.' in page


def test_one_more_source_is_said_in_the_singular(app: FastAPI, client: Browser) -> None:
    add_items(app, entry("a"), entry("b", minutes_ago=90))
    cluster(app, "story", "a", "b")

    assert also(client.get("/").text) == ["+1 source: news.example"]


def test_the_other_sources_are_named_by_their_sites(app: FastAPI, client: Browser) -> None:
    add_items(
        app,
        entry("a"),
        entry("b", url="https://www.other.example/b", minutes_ago=70),
        entry("c", url="https://third.example/2026/c?id=1", minutes_ago=80),
    )
    cluster(app, "story", "a")
    cluster_urls(app, "story", "https://www.other.example/b", "https://third.example/2026/c?id=1")

    page = client.get("/").text

    assert also(page) == ["+2 sources: www.other.example, third.example"]
    assert '<a href="https://third.example/2026/c?id=1" target="_blank"' in page


def test_a_priority_stands_for_its_story_and_the_others_leave_the_feed(
    app: FastAPI, client: Browser
) -> None:
    add_items(
        app,
        entry("advisory", minutes_ago=600),
        entry("news", minutes_ago=5),
        entry("other", minutes_ago=1),
    )
    rank(app, "advisory", 80, "priority")
    rank(app, "news", 40, "feed")
    cluster(app, "story", "advisory", "news")

    page = client.get("/").text

    priorities, _label, rest = page.partition('<p class="group" id="group-feed">Feed</p>')
    assert paths(priorities) == ["advisory"]
    assert also(priorities) == ["+1 source: news.example"]
    assert paths(rest) == ["other"]
    assert also(rest) == []


def test_many_other_sources_are_counted_after_the_first(app: FastAPI, client: Browser) -> None:
    names = [f"item-{number}" for number in range(9)]
    add_items(app, *(entry(name, minutes_ago=number) for number, name in enumerate(names)))
    cluster(app, "story", *names)

    page = client.get("/").text

    assert paths(page) == ["item-0"]
    assert also(page) == [
        "+8 sources: news.example, news.example, news.example, news.example, news.example"
        " and 3 more"
    ]
    assert page.count('aria-label="news.example: Title"') == 5


def test_exactly_as_many_other_sources_as_fit_are_all_named(app: FastAPI, client: Browser) -> None:
    names = [f"item-{number}" for number in range(6)]
    add_items(app, *(entry(name, minutes_ago=number) for number, name in enumerate(names)))
    cluster(app, "story", *names)

    [line] = also(client.get("/").text)

    assert line.count("news.example") == 5
    assert "more" not in line


def test_items_without_a_cluster_are_each_a_row(app: FastAPI, client: Browser) -> None:
    add_items(app, entry("a"), entry("b", minutes_ago=70), entry("c", minutes_ago=80))
    cluster(app, "story", "c")

    page = client.get("/").text

    # A cluster of one is a row like any other.
    assert paths(page) == ["a", "b", "c"]
    assert also(page) == []


def test_an_item_of_a_story_that_is_stored_only_is_not_listed(
    app: FastAPI, client: Browser
) -> None:
    add_items(app, entry("a"), entry("b", minutes_ago=70))
    rank(app, "b", 0, "stored")
    cluster(app, "story", "a", "b")

    page = client.get("/").text

    assert paths(page) == ["a"]
    assert also(page) == []


def test_the_page_of_a_cve_gives_every_item_a_row(app: FastAPI, client: Browser) -> None:
    add_items(app, entry("a", cves=("CVE-2026-1000",)), entry("b", cves=("CVE-2026-1000",)))
    cluster(app, "story", "a", "b")

    page = client.get("/vulnerabilities/CVE-2026-1000").text

    assert sorted(paths(page)) == ["a", "b"]
    assert also(page) == []


def test_another_source_is_linked_only_where_its_address_is_safe(
    app: FastAPI, client: Browser
) -> None:
    add_items(
        app,
        entry("a"),
        entry(title="Plain", url="http://plain.example/b", minutes_ago=70),
        entry(title="Script", url="javascript:alert(1)", minutes_ago=80),
    )
    cluster(app, "story", "a")
    cluster_urls(app, "story", "http://plain.example/b", "javascript:alert(1)")

    page = client.get("/").text

    # The site where the address has one to show, and else the id of the source.
    assert (
        '<p class="also">+2 sources: <span class="unlinked" title="Plain">plain.example</span>, '
        '<span class="unlinked" title="Script">cert-example</span></p>'
    ) in page
    for piece in ("javascript:", "alert(1)", 'href="http://'):
        assert piece not in page


def test_a_cut_day_counts_the_items_its_rows_stand_for(app: FastAPI, client: Browser) -> None:
    add_items(app, *(entry(str(number), minutes_ago=number) for number in range(205)))
    # The first row stands for three items, so 200 rows stand for 202.
    cluster(app, "story", "0", "100", "204")

    page = client.get("/").text

    shown = paths(page)
    assert len(shown) == 200
    assert shown[0] == "0"
    # The hundredth item has no row of its own, so the list reaches one further.
    assert shown[-1] == "200"
    assert '<p class="summary">The first 202 of 205 items from the last 24 hours. ' in page


def test_the_title_of_another_source_is_text_whatever_it_says(
    app: FastAPI, client: Browser
) -> None:
    hostile = '"><script>alert(1)</script><a href="https://evil.example/'
    add_items(app, entry("a"), entry("b", title=hostile, minutes_ago=70))
    cluster(app, "story", "a", "b")

    page = client.get("/").text

    assert "<script>alert" not in page
    assert 'href="https://evil.example/' not in page
    assert also(page) == ["+1 source: news.example"]
    assert "&#34;&gt;&lt;script&gt;" in page


# The reasons of an item


def test_an_item_shows_its_score_and_why(app: FastAPI, client: Browser) -> None:
    add_items(app, entry("a"), entry("b"))
    rank(app, "a", 70, "priority", "stack: Terraform (title and excerpt)", "official source")

    page = client.get("/").text

    assert page.count('<p class="reasons">') == 1
    assert (
        '<p class="reasons"><span class="score">Score 70</span> '
        '<span class="reason">stack: Terraform (title and excerpt)</span> '
        '<span class="reason">official source</span></p>'
    ) in page


def test_an_item_without_a_reason_shows_no_score(app: FastAPI, client: Browser) -> None:
    add_items(app, entry("a"))

    page = client.get("/").text

    assert "reasons" not in page
    assert "Score" not in page


def test_a_score_below_nothing_is_shown_as_it_is(app: FastAPI, client: Browser) -> None:
    # Shown because its category keeps it, or because it scores enough for the thresholds.
    add_items(app, entry("a"))
    rank(app, "a", -60, "feed", "stack: Vault (title)", "muted: webinar")

    page = client.get("/").text

    assert (
        '<p class="reasons"><span class="score">Score -60</span> '
        '<span class="reason">stack: Vault (title)</span> '
        '<span class="reason">muted: webinar</span></p>'
    ) in page


def test_the_reasons_stand_between_the_excerpt_and_the_tags(app: FastAPI, client: Browser) -> None:
    add_items(app, entry(excerpt="Patch now.", tags=("CWE-79",), cves=("CVE-2026-1000",)))
    rank(app, "a", 30, "feed", "CVE-2026-1000 in KEV")

    page = client.get("/").text

    assert (
        page.index('<p class="item-excerpt">')
        < page.index('<p class="reasons">')
        < page.index('<p class="tags">')
        < page.index('<p class="chips">')
    )


def test_the_items_on_the_page_of_a_cve_show_their_reasons(app: FastAPI, client: Browser) -> None:
    add_items(app, entry("a", cves=("CVE-2026-1000",)), entry("b", cves=("CVE-2026-1000",)))
    rank(app, "a", 30, "feed", "CVE-2026-1000 in KEV")
    # Every item that names the CVE is there, also one that Today leaves out.
    rank(app, "b", 10, "stored", "official source")

    page = client.get("/vulnerabilities/CVE-2026-1000").text

    assert (
        '<p class="reasons"><span class="score">Score 30</span> '
        '<span class="reason">CVE-2026-1000 in KEV</span></p>'
    ) in page
    assert '<span class="score">Score 10</span> <span class="reason">official source</span>' in page


def test_the_list_of_cves_shows_no_reasons(app: FastAPI, client: Browser) -> None:
    add_items(app, entry("a", cves=("CVE-2026-1000",)))
    rank(app, "a", 30, "feed", "CVE-2026-1000 in KEV")

    page = client.get("/vulnerabilities").text

    assert "CVE-2026-1000" in page
    assert "reason" not in page
    assert "Score" not in page


def test_a_reason_is_shown_as_text_whatever_it_says(app: FastAPI, client: Browser) -> None:
    # A reason names a product of the profile, in the operator's own words.
    add_items(app, entry("a"))
    rank(app, "a", 40, "feed", "stack: <script>alert(1)</script> (title)", '"><img src=x>')

    page = client.get("/").text

    assert "<script>alert" not in page
    assert "<img" not in page
    assert (
        '<span class="reason">stack: &lt;script&gt;alert(1)&lt;/script&gt; (title)</span>' in page
    )


def test_a_day_without_news_says_so(app: FastAPI, client: Browser) -> None:
    add_items(app, entry("last-week", minutes_ago=7 * 24 * 60))
    sources_read(app)

    page = client.get("/").text

    assert '<p class="empty">Nothing new in the last 24 hours.</p>' in page
    assert "<ul" not in page.partition("<main")[2]
    assert "summary" not in page
    assert "notice" not in page


def test_before_the_first_poll_the_page_says_what_to_expect(client: Browser) -> None:
    page = client.get("/").text

    assert (
        '<p class="empty">No source has been read yet. '
        "The worker reads the sources soon after it starts.</p>"
    ) in page
    assert "Nothing new" not in page
    assert "notice" not in page


@pytest.mark.parametrize(
    ("hours_ago", "notice"),
    [
        (0, None),
        (23.9, None),
        (24, None),
        (24.1, "No source has been read for 24 hours. Check that the worker is running."),
        (47.9, "No source has been read for 47 hours. Check that the worker is running."),
        (48, "No source has been read for 2 days. Check that the worker is running."),
        (24 * 30, "No source has been read for 30 days. Check that the worker is running."),
    ],
)
def test_data_that_has_gone_stale_is_pointed_out(
    hours_ago: float, notice: str | None, app: FastAPI, client: Browser
) -> None:
    # Every source is tried at least once a day, so a day without one success is an outage.
    add_items(app, entry())
    sources_read(app, hours_ago=hours_ago)

    page = client.get("/").text

    if notice is None:
        assert "notice" not in page
    else:
        assert f'<p class="notice" role="status">{notice}</p>' in page
    # The items that are there are still shown.
    assert "https://news.example/a" in page


def test_the_page_reads_the_clock_on_every_request(settings: Settings) -> None:
    moments = iter([NOW, NOW + timedelta(hours=30)])
    app = web.create_app(settings, clock=lambda: next(moments))
    try:
        add_items(app, entry())
        first, second = Browser(app).get("/").text, Browser(app).get("/").text
    finally:
        app.state.engine.dispose()

    assert "https://news.example/a" in first
    assert "https://news.example/a" not in second


def test_the_real_clock_is_used_unless_another_is_given(settings: Settings) -> None:
    app = web.create_app(settings)
    try:
        with app.state.engine.begin() as connection:
            recent = CleanEntry("Recent", "https://news.example/recent", "", datetime.now(UTC))
            store_entries(connection, CERT, [recent], now=datetime.now(UTC))
        page = Browser(app).get("/").text
    finally:
        app.state.engine.dispose()

    assert "https://news.example/recent" in page
    assert ">just now</time>" in page


# Navigation


@pytest.mark.parametrize(
    ("path", "current"),
    [
        ("/", "/"),
        ("/vulnerabilities", "/vulnerabilities"),
        ("/vulnerabilities/CVE-2026-1000", "/vulnerabilities"),
        ("/no-such-page", None),
    ],
)
def test_every_page_leads_to_both_views_and_marks_the_one_it_belongs_to(
    path: str, current: str | None, app: FastAPI, client: Browser
) -> None:
    add_items(app, entry(cves=("CVE-2026-1000",)))

    page = client.get(path).text

    assert '<nav aria-label="Views">' in page
    today = '<li><a href="/"{}>Today</a></li>'
    vulnerabilities = '<li><a href="/vulnerabilities"{}>Vulnerabilities</a></li>'
    mark = ' aria-current="page"'
    assert today.format(mark if current == "/" else "") in page
    assert vulnerabilities.format(mark if current == "/vulnerabilities" else "") in page
    assert page.count("aria-current") == (0 if current is None else 1)


# CVEs on an item


def shown_tags(page: str) -> list[str]:
    return re.findall(r'<span class="tag">([^<]*)</span>', page)


def test_an_item_shows_its_tags(app: FastAPI, client: Browser) -> None:
    add_items(app, entry("a", tags=("postmortem", "CWE-89")), entry("b"))

    page = client.get("/").text

    assert page.count('<p class="tags">') == 1
    assert (
        '<p class="tags"><span class="tag">postmortem</span> <span class="tag">CWE-89</span></p>'
    ) in page


def test_an_item_with_many_tags_shows_the_first_and_counts_the_rest(
    app: FastAPI, client: Browser
) -> None:
    add_items(app, entry(tags=("postmortem", *(f"CWE-{number}" for number in range(100, 109)))))

    page = client.get("/").text

    assert shown_tags(page) == ["postmortem", "CWE-100", "CWE-101", "CWE-102", "CWE-103"]
    assert '<span class="tag">CWE-103</span> <span class="chips-more">+5 more</span></p>' in page


def test_exactly_as_many_tags_as_fit_are_all_shown(app: FastAPI, client: Browser) -> None:
    add_items(app, entry(tags=tuple(f"CWE-{number}" for number in range(100, 105))))

    page = client.get("/").text

    assert shown_tags(page) == [f"CWE-{number}" for number in range(100, 105)]
    assert "chips-more" not in page


def test_the_tags_stand_between_the_excerpt_and_the_cves(app: FastAPI, client: Browser) -> None:
    add_items(app, entry(excerpt="Patch now.", tags=("CWE-79",), cves=("CVE-2026-1000",)))

    page = client.get("/").text

    assert (
        page.index('<p class="item-excerpt">')
        < page.index('<p class="tags">')
        < page.index('<p class="chips">')
    )


def test_the_items_on_the_page_of_a_cve_show_their_tags(app: FastAPI, client: Browser) -> None:
    add_items(app, entry("a", tags=("postmortem",), cves=("CVE-2026-1000",)))

    page = client.get("/vulnerabilities/CVE-2026-1000").text

    assert '<p class="tags"><span class="tag">postmortem</span></p>' in page


def test_the_list_of_cves_shows_no_tags(app: FastAPI, client: Browser) -> None:
    # Its rows are a title and a site each, and nothing else of the item.
    add_items(app, entry("a", tags=("postmortem",), cves=("CVE-2026-1000",)))

    page = client.get("/vulnerabilities").text

    assert "CVE-2026-1000" in page
    assert shown_tags(page) == []
    assert "postmortem" not in page


def test_a_tag_is_shown_as_text_whatever_it_says(app: FastAPI, client: Browser) -> None:
    # The worker makes tags of a fixed kind. The page does not rely on that.
    add_items(app, entry(tags=("<script>alert(1)</script>", '"><img src=x onerror=alert(2)>')))

    page = client.get("/").text

    assert "<script>alert" not in page
    assert "<img" not in page
    assert '<span class="tag">&lt;script&gt;alert(1)&lt;/script&gt;</span>' in page


def test_an_item_shows_the_cves_it_names_as_links_to_their_pages(
    app: FastAPI, client: Browser
) -> None:
    add_items(app, entry("a", cves=("CVE-2026-2000", "CVE-2025-1000")), entry("b"))

    page = client.get("/").text

    assert page.count('<p class="chips">') == 1
    assert (
        '<p class="chips">'
        '<a class="chip" href="/vulnerabilities/CVE-2026-2000">CVE-2026-2000</a> '
        '<a class="chip" href="/vulnerabilities/CVE-2025-1000">CVE-2025-1000</a></p>'
    ) in page


def test_an_item_that_names_many_cves_shows_the_first_and_counts_the_rest(
    app: FastAPI, client: Browser
) -> None:
    add_items(app, entry(cves=tuple(f"CVE-2026-{number}" for number in range(1000, 1008))))

    page = client.get("/").text

    chips = [a["href"] for a in Markup(page).all("a") if a.get("class") == "chip"]
    assert chips == [f"/vulnerabilities/CVE-2026-{number}" for number in (1000, 1001, 1002)]
    assert (
        '<a class="chip" href="/vulnerabilities/CVE-2026-1002">CVE-2026-1002</a> '
        '<span class="chips-more">+5 more</span></p>'
    ) in page


def test_the_chip_of_a_cve_that_is_known_to_be_exploited_says_so(
    app: FastAPI, client: Browser
) -> None:
    add_items(app, entry(cves=("CVE-2026-2000", "CVE-2026-1000")))
    in_kev(app, 1000)

    page = client.get("/").text

    assert (
        '<a class="chip chip-kev" href="/vulnerabilities/CVE-2026-1000">CVE-2026-1000 '
        '<span class="chip-mark">KEV</span></a>'
    ) in page
    assert '<a class="chip" href="/vulnerabilities/CVE-2026-2000">CVE-2026-2000</a>' in page
    assert page.count("chip-kev") == 1


def test_the_cves_known_to_be_exploited_come_first_among_the_chips(
    app: FastAPI, client: Browser
) -> None:
    # Otherwise the one that matters most could be behind "+2 more".
    named = tuple(f"CVE-2026-{number}" for number in (1000, 2000, 3000, 4000, 5000))
    add_items(app, entry(cves=named))
    in_kev(app, 4000, others=(5000, 9999))

    page = client.get("/").text

    chips = [a["href"] for a in Markup(page).all("a") if "chip" in (a.get("class") or "")]
    assert chips == [f"/vulnerabilities/CVE-2026-{number}" for number in (4000, 5000, 1000)]
    assert '<span class="chips-more">+2 more</span>' in page


def test_a_catalog_read_lately_does_not_hide_feeds_that_have_gone_stale(
    app: FastAPI, client: Browser
) -> None:
    add_items(app, entry(cves=("CVE-2026-1000",)))
    sources_read(app, hours_ago=30)
    sources_read(app, hours_ago=0.1, source="cisa-kev", kind="signals")

    for path in ("/", "/vulnerabilities"):
        assert "No source has been read for 30 hours." in client.get(path).text


def test_a_catalog_that_was_read_is_not_a_feed_that_was_read(app: FastAPI, client: Browser) -> None:
    sources_read(app, hours_ago=0.1, source="cisa-kev", kind="signals")

    for path in ("/", "/vulnerabilities"):
        assert "No source has been read yet." in client.get(path).text


# Vulnerabilities


def test_a_cve_known_to_be_exploited_is_marked_in_the_list(app: FastAPI, client: Browser) -> None:
    add_items(app, entry("a", cves=("CVE-2026-1000",)), entry("b", cves=("CVE-2026-2000",)))
    in_kev(app, 1000)

    page = client.get("/vulnerabilities").text

    assert (
        '<h2 class="cve-title"><a href="/vulnerabilities/CVE-2026-1000">CVE-2026-1000</a></h2>\n'
        '<p class="cve-name">Example Server Code Injection Vulnerability</p>\n'
        '<p class="cve-kev"><strong class="kev">Known exploited</strong> · in CISA KEV since '
        '<time datetime="2026-12-01">2026-12-01</time></p>\n'
        '<p class="item-meta">1 item · last named '
    ) in page
    # The other CVE is not in the catalog, and nothing is said about it.
    assert page.count('class="cve-kev"') == 1
    assert page.count('class="cve-name"') == 1
    assert (
        '<h2 class="cve-title"><a href="/vulnerabilities/CVE-2026-2000">CVE-2026-2000</a></h2>\n'
        '<p class="item-meta">1 item · last named '
    ) in page


def test_use_in_ransomware_is_said_where_the_catalog_knows_of_it(
    app: FastAPI, client: Browser
) -> None:
    add_items(app, entry(cves=("CVE-2026-1000",)))
    in_kev(app, 1000, ransomware=True)

    for path in ("/vulnerabilities", "/vulnerabilities/CVE-2026-1000"):
        assert (
            '<time datetime="2026-12-01">2026-12-01</time> · used in ransomware campaigns</p>'
        ) in client.get(path).text


def test_the_page_of_a_cve_known_to_be_exploited_says_so_under_its_id(
    app: FastAPI, client: Browser
) -> None:
    add_items(app, entry(cves=("CVE-2026-1000", "CVE-2026-2000", "CVE-2026-3000")))
    in_kev(app, 1000, others=(3000,))

    page = client.get("/vulnerabilities/CVE-2026-1000").text

    assert (
        "<h1>CVE-2026-1000</h1>\n"
        '<p class="cve-name">Example Server Code Injection Vulnerability</p>\n'
        '<p class="cve-kev"><strong class="kev">Known exploited</strong> · in CISA KEV since '
        '<time datetime="2026-12-01">2026-12-01</time></p>\n'
        '<p class="summary">1 item names it. Links open in a new tab.</p>'
    ) in page
    # The chips of the other CVEs the item names, the exploited one first.
    assert (
        '<p class="chips"><a class="chip chip-kev" href="/vulnerabilities/CVE-2026-3000">'
        'CVE-2026-3000 <span class="chip-mark">KEV</span></a> '
        '<a class="chip" href="/vulnerabilities/CVE-2026-2000">CVE-2026-2000</a></p>'
    ) in page


def test_the_page_of_a_cve_that_is_not_in_the_catalog_says_nothing_about_it(
    app: FastAPI, client: Browser
) -> None:
    add_items(app, entry(cves=("CVE-2026-2000",)))
    in_kev(app, 1000)

    page = client.get("/vulnerabilities/CVE-2026-2000").text

    assert '<h1>CVE-2026-2000</h1>\n<p class="summary">' in page
    for absent in ("cve-kev", "cve-name", 'class="kev"', "chip-kev"):
        assert absent not in page


def test_the_name_from_the_catalog_is_shown_as_text_and_left_out_when_empty(
    app: FastAPI, client: Browser
) -> None:
    add_items(app, entry("a", cves=("CVE-2026-1000",)), entry("b", cves=("CVE-2026-2000",)))
    with app.state.engine.begin() as connection:
        replace_kev(
            connection,
            [
                KnownExploited("CVE-2026-1000", date(2026, 12, 1), '<b>bold</b> & "quoted"', False),
                KnownExploited("CVE-2026-2000", date(2026, 12, 1), "", False),
            ],
        )

    for path in ("/vulnerabilities", "/vulnerabilities/CVE-2026-1000"):
        page = client.get(path).text
        assert '<p class="cve-name">&lt;b&gt;bold&lt;/b&gt; &amp; &#34;quoted&#34;</p>' in page
        assert page.count('class="cve-name"') == 1
    assert 'class="cve-name"' not in client.get("/vulnerabilities/CVE-2026-2000").text
    assert 'class="cve-kev"' in client.get("/vulnerabilities/CVE-2026-2000").text


def test_the_epss_score_of_a_cve_is_shown_in_the_list(app: FastAPI, client: Browser) -> None:
    add_items(app, entry("a", cves=("CVE-2026-1000",)), entry("b", cves=("CVE-2026-2000",)))
    with_epss(app, (1000, 0.04753, 0.92303), (3000, 0.9, 0.99))

    page = client.get("/vulnerabilities").text

    assert (
        '<h2 class="cve-title"><a href="/vulnerabilities/CVE-2026-1000">CVE-2026-1000</a></h2>\n'
        '<p class="cve-epss">EPSS 4.7% · 92nd percentile</p>\n'
        '<p class="item-meta">1 item · last named '
    ) in page
    # The other CVE has no score, and nothing is said about one.
    assert page.count('class="cve-epss"') == 1


def test_the_page_of_a_cve_shows_its_score_under_what_cisa_says(
    app: FastAPI, client: Browser
) -> None:
    add_items(app, entry(cves=("CVE-2026-1000", "CVE-2026-2000")))
    in_kev(app, 1000)
    with_epss(app, (1000, 0.91234, 0.99501), (10000, 0.3, 0.4), (3000, 0.5, 0.6))

    # A CVE that the same item names, and that has no score of its own, shows none.
    assert "cve-epss" not in client.get("/vulnerabilities/CVE-2026-2000").text
    page = client.get("/vulnerabilities/CVE-2026-1000").text

    assert (
        "<h1>CVE-2026-1000</h1>\n"
        '<p class="cve-name">Example Server Code Injection Vulnerability</p>\n'
        '<p class="cve-kev"><strong class="kev">Known exploited</strong> · in CISA KEV since '
        '<time datetime="2026-12-01">2026-12-01</time></p>\n'
        '<p class="cve-epss">EPSS 91.2% · 99th percentile</p>\n'
        '<p class="summary">1 item names it. Links open in a new tab.</p>'
    ) in page


def test_a_cve_with_a_score_and_nothing_else_shows_the_score_alone(
    app: FastAPI, client: Browser
) -> None:
    add_items(app, entry(cves=("CVE-2026-1000",)))
    with_epss(app, (1000, 0.5, 0.5))

    page = client.get("/vulnerabilities/CVE-2026-1000").text

    assert (
        "<h1>CVE-2026-1000</h1>\n"
        '<p class="cve-epss">EPSS 50.0% · 50th percentile</p>\n'
        '<p class="summary">'
    ) in page
    assert "cve-kev" not in page


@pytest.mark.parametrize(
    ("score", "percentile", "shown"),
    [
        # Cut, not rounded: 99.999% is not 100%.
        (0.99999, 1.0, "EPSS 99.9% · 100th percentile"),
        (1.0, 0.999, "EPSS 100.0% · 99th percentile"),
        (0.04753, 0.92303, "EPSS 4.7% · 92nd percentile"),
        (0.29, 0.58, "EPSS 29.0% · 58th percentile"),
        (0.001, 0.01, "EPSS 0.1% · 1st percentile"),
        (0.00099, 0.02, "EPSS under 0.1% · 2nd percentile"),
        (0.00054, 4e-05, "EPSS under 0.1% · 0th percentile"),
        (0.0, 0.0, "EPSS under 0.1% · 0th percentile"),
        (0.5, 0.03, "EPSS 50.0% · 3rd percentile"),
        (0.5, 0.04, "EPSS 50.0% · 4th percentile"),
        (0.5, 0.11, "EPSS 50.0% · 11th percentile"),
        (0.5, 0.12, "EPSS 50.0% · 12th percentile"),
        (0.5, 0.13, "EPSS 50.0% · 13th percentile"),
        (0.5, 0.21, "EPSS 50.0% · 21st percentile"),
        (0.5, 0.22, "EPSS 50.0% · 22nd percentile"),
        (0.5, 0.23, "EPSS 50.0% · 23rd percentile"),
    ],
)
def test_a_score_is_said_in_per_cent_and_its_place_among_the_others(
    score: float, percentile: float, shown: str, app: FastAPI, client: Browser
) -> None:
    add_items(app, entry(cves=("CVE-2026-1000",)))
    with_epss(app, (1000, score, percentile))

    assert f'<p class="cve-epss">{shown}</p>' in client.get("/vulnerabilities/CVE-2026-1000").text


@pytest.mark.parametrize("path", ["/vulnerabilities", "/vulnerabilities/CVE-2026-1000"])
def test_the_pages_about_cves_say_where_the_data_comes_from(
    path: str, app: FastAPI, client: Browser
) -> None:
    # FIRST asks those who show its scores to say so.
    add_items(app, entry(cves=("CVE-2026-1000",)))

    page = client.get(path).text

    assert (
        '<p class="credit">Known exploited: the CISA KEV catalog. EPSS: the estimated chance '
        'of exploitation in the next 30 days, from <a href="https://www.first.org/epss/" '
        'target="_blank" rel="noopener noreferrer">FIRST</a>. CVSS scores and descriptions: '
        "the NVD, which also passes on the scores of others. This product uses the NVD API "
        "but is not endorsed or certified by the NVD.</p>"
    ) in page
    # The notice NVD asks for, word for word.
    assert "This product uses the NVD API but is not endorsed or certified by the NVD." in page


def test_a_list_without_cves_credits_nobody(app: FastAPI, client: Browser) -> None:
    sources_read(app)

    assert 'class="credit"' not in client.get("/vulnerabilities").text
    assert 'class="credit"' not in client.get("/").text


# What NVD says


def test_the_cvss_score_of_a_cve_is_shown_in_the_list(app: FastAPI, client: Browser) -> None:
    add_items(
        app,
        entry("a", cves=("CVE-2026-1000",)),
        entry("b", cves=("CVE-2026-2000",)),
        entry("c", cves=("CVE-2026-3000",)),
    )
    in_kev(app, 1000)
    with_epss(app, (1000, 0.5, 0.5))
    with_nvd(app, 1000)
    # A record without a score, such as one that NVD rejected.
    with_nvd(app, 2000, score=None, status="Rejected")
    with_nvd(app, 9999)

    page = client.get("/vulnerabilities").text

    # Last of the lines under the id.
    assert (
        '<time datetime="2026-12-01">2026-12-01</time></p>\n'
        '<p class="cve-epss">EPSS 50.0% · 50th percentile</p>\n'
        '<p class="cve-cvss">CVSS 9.8 critical · v3.1 · NVD</p>\n'
        '<p class="item-meta">1 item · last named '
    ) in page
    assert page.count('class="cve-cvss"') == 1
    # The description belongs to the page of the CVE, not to the list.
    assert "A flaw in Example Server." not in page


@pytest.mark.parametrize(
    ("whose", "said"),
    [("nvd", "NVD"), ("cna", "CNA"), ("other", "another source")],
)
def test_a_score_says_whose_it_is(whose: str, said: str, app: FastAPI, client: Browser) -> None:
    add_items(app, entry(cves=("CVE-2026-1000",)))
    with_nvd(app, 1000, score=7.5, version="4.0", whose=whose)

    for path in ("/vulnerabilities", "/vulnerabilities/CVE-2026-1000"):
        assert f'<p class="cve-cvss">CVSS 7.5 high · v4.0 · {said}</p>' in client.get(path).text


@pytest.mark.parametrize(
    ("score", "version", "shown"),
    [
        (10.0, "3.1", "10.0 critical"),
        (9.0, "3.1", "9.0 critical"),
        (8.9, "3.1", "8.9 high"),
        (7.0, "3.0", "7.0 high"),
        (6.9, "3.1", "6.9 medium"),
        (4.0, "4.0", "4.0 medium"),
        (3.9, "3.1", "3.9 low"),
        (0.1, "4.0", "0.1 low"),
        (0.0, "3.1", "0.0 none"),
        # The first standard has three bands, and no critical one.
        (10.0, "2.0", "10.0 high"),
        (7.0, "2.0", "7.0 high"),
        (6.9, "2.0", "6.9 medium"),
        (4.0, "2.0", "4.0 medium"),
        (3.9, "2.0", "3.9 low"),
        (0.0, "2.0", "0.0 low"),
    ],
)
def test_a_score_is_shown_with_the_band_its_standard_puts_it_in(
    score: float, version: str, shown: str, app: FastAPI, client: Browser
) -> None:
    add_items(app, entry(cves=("CVE-2026-1000",)))
    with_nvd(app, 1000, score=score, version=version)

    page = client.get("/vulnerabilities/CVE-2026-1000").text

    assert f'<p class="cve-cvss">CVSS {shown} · v{version} · NVD</p>' in page


def test_the_page_of_a_cve_says_what_nvd_knows_about_it(app: FastAPI, client: Browser) -> None:
    add_items(app, entry(cves=("CVE-2026-1000", "CVE-2026-2000")))
    in_kev(app, 1000)
    with_epss(app, (1000, 0.5, 0.5))
    with_nvd(app, 1000)
    with_nvd(app, 10000, description="About another CVE.")

    page = client.get("/vulnerabilities/CVE-2026-1000").text

    assert (
        "<h1>CVE-2026-1000</h1>\n"
        '<p class="cve-name">Example Server Code Injection Vulnerability</p>\n'
        '<p class="cve-kev"><strong class="kev">Known exploited</strong> · in CISA KEV since '
        '<time datetime="2026-12-01">2026-12-01</time></p>\n'
        '<p class="cve-epss">EPSS 50.0% · 50th percentile</p>\n'
        '<p class="cve-cvss">CVSS 9.8 critical · v3.1 · NVD</p>\n'
        '<p class="cve-description">A flaw in Example Server.</p>\n'
        '<p class="cve-facts">Published <time datetime="2026-12-16">2026-12-16</time> · '
        f'<span class="cve-vector">{VECTOR}</span></p>\n'
        '<p class="summary">1 item names it. Links open in a new tab.</p>'
    ) in page
    assert "About another CVE." not in page
    # The other CVE of the item has no record, and its page says nothing of NVD.
    other = client.get("/vulnerabilities/CVE-2026-2000").text
    assert '<h1>CVE-2026-2000</h1>\n<p class="summary">' in other
    for absent in ("cve-cvss", "cve-description", "cve-facts", "cve-vector"):
        assert absent not in other


@pytest.mark.parametrize(
    ("fields", "facts"),
    [
        ({"vector": ""}, 'Published <time datetime="2026-12-16">2026-12-16</time>'),
        ({"published": None}, f'<span class="cve-vector">{VECTOR}</span>'),
        ({"score": None}, 'Published <time datetime="2026-12-16">2026-12-16</time>'),
        ({"published": None, "vector": ""}, None),
        ({"published": None, "score": None}, None),
    ],
)
def test_the_page_of_a_cve_leaves_out_what_nvd_does_not_say(
    fields: dict[str, Any], facts: str | None, app: FastAPI, client: Browser
) -> None:
    add_items(app, entry(cves=("CVE-2026-1000",)))
    with_nvd(app, 1000, description="", **fields)

    page = client.get("/vulnerabilities/CVE-2026-1000").text

    assert "cve-description" not in page
    if facts is None:
        assert "cve-facts" not in page
    else:
        assert f'<p class="cve-facts">{facts}</p>' in page
    assert ("cve-cvss" in page) == (fields.get("score", 9.8) is not None)


def test_a_cve_that_nvd_rejected_says_so_on_its_page(app: FastAPI, client: Browser) -> None:
    add_items(app, entry("a", cves=("CVE-2026-1000",)), entry("b", cves=("CVE-2026-2000",)))
    with_nvd(
        app,
        1000,
        score=None,
        status="Rejected",
        description="Rejected reason: This CVE ID has been rejected by its CVE Numbering "
        "Authority.",
    )
    with_nvd(app, 2000, status="Awaiting Analysis")

    rejected = client.get("/vulnerabilities/CVE-2026-1000").text

    assert (
        "<h1>CVE-2026-1000</h1>\n"
        '<p class="notice" role="status">NVD lists this CVE as rejected.</p>\n'
        '<p class="cve-description">Rejected reason: This CVE ID has been rejected by its CVE '
        "Numbering Authority.</p>\n"
    ) in rejected
    # No other status is a notice.
    assert 'class="notice"' not in client.get("/vulnerabilities/CVE-2026-2000").text


def test_what_nvd_wrote_is_shown_as_text(app: FastAPI, client: Browser) -> None:
    add_items(app, entry(cves=("CVE-2026-1000",)))
    with_nvd(
        app,
        1000,
        description='<script>alert(1)</script> & "quotes" {{ 7 * 7 }}',
        vector='"><img src=x onerror=alert(2)>',
        version="<b>3.1</b>",
    )

    page = client.get("/vulnerabilities/CVE-2026-1000").text
    markup = Markup(page)

    assert (
        '<p class="cve-description">&lt;script&gt;alert(1)&lt;/script&gt; &amp; '
        "&#34;quotes&#34; {{ 7 * 7 }}</p>"
    ) in page
    assert '<span class="cve-vector">&#34;&gt;&lt;img src=x onerror=alert(2)&gt;</span>' in page
    assert "v&lt;b&gt;3.1&lt;/b&gt;" in page
    assert markup.all("script") == [{"src": "/static/app.js", "defer": None}]
    assert markup.all("img") == []


def test_a_record_of_a_cve_that_no_item_names_gives_it_no_page(
    app: FastAPI, client: Browser
) -> None:
    add_items(app, entry(cves=("CVE-2026-2000",)))
    with_nvd(app, 1000)

    assert client.get("/vulnerabilities/CVE-2026-1000").status_code == 404
    assert "CVE-2026-1000" not in client.get("/vulnerabilities").text


def test_a_cve_in_the_catalog_that_no_item_names_has_no_page(app: FastAPI, client: Browser) -> None:
    add_items(app, entry(cves=("CVE-2026-2000",)))
    in_kev(app, 1000)

    assert client.get("/vulnerabilities/CVE-2026-1000").status_code == 404
    assert "CVE-2026-1000" not in client.get("/vulnerabilities").text


def test_the_cves_named_in_the_last_week_are_listed_latest_first(
    app: FastAPI, client: Browser
) -> None:
    week = 7 * 24 * 60
    add_items(
        app,
        entry("old", minutes_ago=week + 600, cves=("CVE-2026-1000", "CVE-2025-5000")),
        entry("edge", minutes_ago=week, cves=("CVE-2026-3000",)),
        entry("monday", minutes_ago=week - 1, cves=("CVE-2026-2000",)),
        entry("today", minutes_ago=120, cves=("CVE-2026-1000",)),
        entry("plain", minutes_ago=5),
    )
    sources_read(app)

    response = client.get("/vulnerabilities")
    page = response.text

    assert response.status_code == 200
    assert "<title>Vulnerabilities - Threat Feed Aggregator</title>" in page
    assert "<h1>Vulnerabilities</h1>" in page
    titles = [a["href"] for a in Markup(page).all("a") if (a["href"] or "").startswith("/vuln")]
    assert titles == [
        "/vulnerabilities",
        "/vulnerabilities/CVE-2026-1000",
        "/vulnerabilities/CVE-2026-2000",
    ]
    assert '<p class="summary">2 CVEs named in the last 7 days.</p>' in page


def test_a_cve_shows_how_often_it_is_named_and_by_what(app: FastAPI, client: Browser) -> None:
    add_items(
        app,
        entry(
            "advisory", title="A flaw in Example Server", minutes_ago=120, cves=("CVE-2026-1000",)
        ),
        entry("older", title="Earlier report", minutes_ago=9000, cves=("CVE-2026-1000",)),
    )

    page = client.get("/vulnerabilities").text

    assert (
        '<h2 class="cve-title"><a href="/vulnerabilities/CVE-2026-1000">CVE-2026-1000</a></h2>'
    ) in page
    assert (
        '<p class="item-meta">2 items · last named <time datetime="2026-12-18T10:00:00+00:00" '
        'title="2026-12-18 10:00 UTC">2 h ago</time></p>'
    ) in page
    assert (
        '<li><a href="https://news.example/advisory" target="_blank" rel="noopener noreferrer">'
        'A flaw in Example Server</a><span class="item-meta">news.example · 2 h ago</span></li>'
    ) in page
    assert page.index("A flaw in Example Server") < page.index("Earlier report")
    assert '<p class="summary">1 CVE named in the last 7 days.</p>' in page
    # Everything that names it is on the page already.
    assert "All 2 items" not in page


def test_a_cve_named_often_shows_its_newest_items_and_leads_to_the_rest(
    app: FastAPI, client: Browser
) -> None:
    add_items(
        app,
        *(
            entry(str(n), title=f"Story {n}", minutes_ago=n, cves=("CVE-2026-1000",))
            for n in range(1, 6)
        ),
    )

    page = client.get("/vulnerabilities").text

    stories = [
        a["href"] for a in Markup(page).all("a") if (a["href"] or "").startswith("https://news.")
    ]
    assert stories == [f"https://news.example/{n}" for n in (1, 2, 3)]
    assert '<p class="item-meta">5 items · last named ' in page
    assert (
        '<p class="cve-more"><a href="/vulnerabilities/CVE-2026-1000">All 5 items</a></p>' in page
    )


# CVEs that the same items name


def cards(page: str) -> list[list[str]]:
    """The CVEs of each card of a page, in its order, by the year and the number."""
    return [
        re.findall(r'<h2 class="cve-title"><a href="/vulnerabilities/CVE-([^"]+)"', card)
        for card in page.split('<li class="cve">')[1:]
    ]


def test_the_cves_that_one_article_names_are_one_card(app: FastAPI, client: Browser) -> None:
    four = ("CVE-2026-1000", "CVE-2026-2000", "CVE-2026-3000", "CVE-2026-4000")
    add_items(
        app,
        entry("bulletin", title="Four flaws in Example Server", minutes_ago=120, cves=four),
        entry("other", minutes_ago=300, cves=("CVE-2026-5000",)),
    )

    page = client.get("/vulnerabilities").text

    assert cards(page) == [["2026-1000", "2026-2000", "2026-3000", "2026-4000"], ["2026-5000"]]
    # The article stands once, under the four.
    assert page.count('href="https://news.example/bulletin"') == 1
    assert (
        '<h2 class="cve-title"><a href="/vulnerabilities/CVE-2026-4000">CVE-2026-4000</a></h2>\n'
        '<p class="item-meta">1 item names all 4 · last named '
        '<time datetime="2026-12-18T10:00:00+00:00" title="2026-12-18 10:00 UTC">2 h ago</time>'
        "</p>\n"
        '<ul class="cve-items">\n'
        '<li><a href="https://news.example/bulletin" target="_blank" rel="noopener noreferrer">'
        "Four flaws in Example Server</a>"
    ) in page
    assert '<p class="item-meta">1 item · last named ' in page
    # CVEs are counted, whatever card they are on.
    assert '<p class="summary">5 CVEs named in the last 7 days.</p>' in page


def test_two_cves_that_the_same_articles_name_are_named_as_both(
    app: FastAPI, client: Browser
) -> None:
    add_items(
        app,
        entry("a", cves=("CVE-2026-1000", "CVE-2026-2000")),
        entry("b", minutes_ago=90, cves=("CVE-2026-2000", "CVE-2026-1000")),
    )

    page = client.get("/vulnerabilities").text

    assert cards(page) == [["2026-1000", "2026-2000"]]
    assert '<p class="item-meta">2 items name both · last named ' in page
    assert page.count('<ul class="cve-items">') == 1


def test_a_cve_that_another_article_names_too_has_a_card_of_its_own(
    app: FastAPI, client: Browser
) -> None:
    three = ("CVE-2026-1000", "CVE-2026-2000", "CVE-2026-3000")
    add_items(
        app,
        entry("bulletin", minutes_ago=120, cves=three),
        entry("story", minutes_ago=30, cves=("CVE-2026-2000",)),
    )

    page = client.get("/vulnerabilities").text

    assert cards(page) == [["2026-2000"], ["2026-1000", "2026-3000"]]
    assert '<p class="item-meta">2 items · last named ' in page
    assert '<p class="item-meta">1 item names both · last named ' in page


def test_each_cve_of_a_card_says_what_is_known_about_it(app: FastAPI, client: Browser) -> None:
    add_items(app, entry("bulletin", cves=("CVE-2026-1000", "CVE-2026-2000", "CVE-2026-3000")))
    in_kev(app, 2000)

    page = client.get("/vulnerabilities").text

    # The one known to be exploited first, as among the chips of an item, and the others in
    # the order they had.
    assert cards(page) == [["2026-2000", "2026-1000", "2026-3000"]]
    assert (
        '<h2 class="cve-title"><a href="/vulnerabilities/CVE-2026-2000">CVE-2026-2000</a></h2>\n'
        '<p class="cve-name">Example Server Code Injection Vulnerability</p>\n'
        '<p class="cve-kev"><strong class="kev">Known exploited</strong> · in CISA KEV since '
        '<time datetime="2026-12-01">2026-12-01</time></p>\n'
        '<h2 class="cve-title"><a href="/vulnerabilities/CVE-2026-1000">CVE-2026-1000</a></h2>\n'
        '<h2 class="cve-title"><a href="/vulnerabilities/CVE-2026-3000">CVE-2026-3000</a></h2>\n'
        '<p class="item-meta">1 item names all 3 · last named '
    ) in page
    assert page.count('class="cve-kev"') == 1


def test_a_card_of_several_cves_leads_to_all_its_items(app: FastAPI, client: Browser) -> None:
    add_items(
        app,
        *(
            entry(str(n), minutes_ago=n, cves=("CVE-2026-2000", "CVE-2026-1000"))
            for n in range(1, 6)
        ),
    )

    page = client.get("/vulnerabilities").text

    assert cards(page) == [["2026-1000", "2026-2000"]]
    assert '<p class="item-meta">5 items name both · last named ' in page
    # The page of any of them lists the same items. The link goes to the first.
    assert (
        '<p class="cve-more"><a href="/vulnerabilities/CVE-2026-1000">All 5 items</a></p>' in page
    )
    assert page.count('class="cve-more"') == 1


def test_a_week_cut_inside_a_card_counts_the_cves_it_shows(app: FastAPI, client: Browser) -> None:
    many = tuple(f"CVE-2026-{1000 + n}" for n in range(120))
    add_items(app, entry("round-up", cves=many))

    page = client.get("/vulnerabilities").text

    [card] = cards(page)
    assert len(card) == 100
    assert '<p class="item-meta">1 item names all 100 · last named ' in page
    assert '<p class="summary">The 100 named last of 120 CVEs named in the last 7 days.</p>' in page


def test_a_very_long_week_is_cut_to_the_cves_named_last(app: FastAPI, client: Browser) -> None:
    add_items(
        app,
        *(entry(str(n), minutes_ago=n, cves=(f"CVE-2026-{1000 + n}",)) for n in range(1, 121)),
    )

    page = client.get("/vulnerabilities").text

    assert page.count('<h2 class="cve-title">') == 100
    assert "CVE-2026-1100" in page
    assert "CVE-2026-1101" not in page
    assert '<p class="summary">The 100 named last of 120 CVEs named in the last 7 days.</p>' in page


def test_a_week_without_a_cve_says_so(app: FastAPI, client: Browser) -> None:
    add_items(app, entry("plain"), entry("old", minutes_ago=8 * 24 * 60, cves=("CVE-2026-1000",)))
    sources_read(app)

    page = client.get("/vulnerabilities").text

    assert '<p class="empty">No item of the last 7 days names a CVE.</p>' in page
    assert "<ul" not in page.partition("<main")[2]
    assert 'class="summary"' not in page
    assert 'class="notice"' not in page


def test_before_the_first_poll_the_vulnerabilities_page_says_what_to_expect(
    client: Browser,
) -> None:
    page = client.get("/vulnerabilities").text

    assert (
        '<p class="empty">No source has been read yet. '
        "The worker reads the sources soon after it starts.</p>"
    ) in page


def test_stale_data_is_pointed_out_on_the_vulnerabilities_page_too(
    app: FastAPI, client: Browser
) -> None:
    add_items(app, entry(cves=("CVE-2026-1000",)))
    sources_read(app, hours_ago=30)

    page = client.get("/vulnerabilities").text

    assert (
        '<p class="notice" role="status">No source has been read for 30 hours. '
        "Check that the worker is running.</p>"
    ) in page
    assert "CVE-2026-1000" in page


def test_what_a_feed_wrote_is_shown_as_text_on_the_vulnerabilities_page(
    app: FastAPI, client: Browser
) -> None:
    add_items(
        app,
        entry(
            title='<script>alert(1)</script> & "quotes"',
            url='https://news.example/a?x="><script>alert(3)</script>',
            cves=("CVE-2026-1000",),
        ),
        entry(title="Plain", url="http://news.example/plain", cves=("CVE-2026-1000",)),
    )

    page = client.get("/vulnerabilities").text
    markup = Markup(page)

    assert "&lt;script&gt;alert(1)&lt;/script&gt; &amp; &#34;quotes&#34;" in page
    assert markup.all("script") == [{"src": "/static/app.js", "defer": None}]
    # An address that is not https is not a link here either.
    assert '<li><span class="unlinked">Plain</span><span class="item-meta">' in page
    [link] = [a for a in markup.all("a") if (a["href"] or "").startswith("https://news.")]
    assert link["href"] == 'https://news.example/a?x="><script>alert(3)</script>'


# One CVE


def test_a_cve_has_a_page_with_every_item_that_names_it(app: FastAPI, client: Browser) -> None:
    add_items(
        app,
        entry(
            "new",
            title="A flaw in Example Server",
            excerpt="Patch now.",
            minutes_ago=120,
            cves=("CVE-2026-1000", "CVE-2025-5000"),
        ),
        entry("old", title="Earlier report", minutes_ago=60 * 24 * 40, cves=("CVE-2026-1000",)),
        entry("other", title="Another flaw", cves=("CVE-2026-10000",)),
    )

    response = client.get("/vulnerabilities/CVE-2026-1000")
    page = response.text

    assert response.status_code == 200
    assert "<title>CVE-2026-1000 - Threat Feed Aggregator</title>" in page
    assert "<h1>CVE-2026-1000</h1>" in page
    assert '<p class="summary">2 items name it. Links open in a new tab.</p>' in page
    # Whole rows, as on the front page, newest first and however old.
    assert (
        '<h2 class="item-title"><a href="https://news.example/new" target="_blank" '
        'rel="noopener noreferrer">A flaw in Example Server</a></h2>'
    ) in page
    assert '<p class="item-excerpt">Patch now.</p>' in page
    assert page.index("A flaw in Example Server") < page.index("Earlier report")
    assert "40 d ago</time>" in page
    assert "Another flaw" not in page


def test_the_page_of_a_cve_leads_to_its_public_record(app: FastAPI, client: Browser) -> None:
    add_items(app, entry(cves=("CVE-2026-1000",)))

    page = client.get("/vulnerabilities/CVE-2026-1000").text

    assert (
        '<p class="record"><a href="https://www.cve.org/CVERecord?id=CVE-2026-1000" '
        'target="_blank" rel="noopener noreferrer">Record at cve.org</a></p>'
    ) in page


def test_on_the_page_of_a_cve_an_item_shows_the_other_cves_it_names(
    app: FastAPI, client: Browser
) -> None:
    add_items(
        app,
        entry("a", cves=("CVE-2026-1000", "CVE-2025-5000", "CVE-2025-6000")),
        entry("b", cves=("CVE-2026-1000",)),
    )

    page = client.get("/vulnerabilities/CVE-2025-5000").text

    chips = [a["href"] for a in Markup(page).all("a") if a.get("class") == "chip"]
    assert chips == ["/vulnerabilities/CVE-2026-1000", "/vulnerabilities/CVE-2025-6000"]
    assert '<p class="summary">1 item names it. Links open in a new tab.</p>' in page


def test_a_cve_named_very_often_shows_its_newest_items(app: FastAPI, client: Browser) -> None:
    add_items(app, *(entry(str(n), minutes_ago=n, cves=("CVE-2026-1000",)) for n in range(1, 206)))

    page = client.get("/vulnerabilities/CVE-2026-1000").text

    assert page.count('<li class="item"') == 200
    assert "https://news.example/200" in page
    assert "https://news.example/201" not in page
    assert (
        '<p class="summary">The newest 200 of 205 items that name it. Links open in a new tab.</p>'
    ) in page


@pytest.mark.parametrize(
    "path",
    [
        "/vulnerabilities/CVE-2026-9999",  # an id that no item names
        "/vulnerabilities/cve-2026-1000",
        "/vulnerabilities/CVE-2026-100",
        "/vulnerabilities/CVE-2026-1000/",
        "/vulnerabilities/CVE-2026-1000/extra",
        "/vulnerabilities/",
        "/vulnerabilities/%25",
        "/vulnerabilities/' OR '1'='1",
        "/vulnerabilities/<script>alert(1)</script>",
    ],
)
def test_a_cve_that_no_item_names_has_no_page(path: str, app: FastAPI, client: Browser) -> None:
    add_items(app, entry(cves=("CVE-2026-1000",)))

    response = client.get(path)

    assert response.status_code == 404
    assert "<title>Not found - Threat Feed Aggregator</title>" in response.text
    assert "alert" not in response.text
    assert "CVE-2026" not in response.text


@pytest.mark.parametrize("path", ["/vulnerabilities", "/vulnerabilities/CVE-2026-1000"])
@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
def test_the_pages_about_cves_are_only_read(
    method: str, path: str, app: FastAPI, client: Browser
) -> None:
    add_items(app, entry(cves=("CVE-2026-1000",)))

    assert client.request(method, path).status_code == 405


# Keyboard


def test_the_page_offers_keys_that_only_the_script_switches_on(
    app: FastAPI, client: Browser
) -> None:
    add_items(app, entry())

    page = client.get("/").text

    # Hidden in the markup: without the script the keys do nothing, and the hint would lie.
    assert (
        '<p class="keys" id="keys" hidden>Keys: <kbd>j</kbd> next, <kbd>k</kbd> previous, '
        "<kbd>o</kbd> open, <kbd>m</kbd> read or unread, <kbd>b</kbd> bookmark.</p>"
    ) in page
    assert '<script src="/static/app.js" defer></script>' in page


def test_the_page_of_a_cve_offers_the_same_keys(app: FastAPI, client: Browser) -> None:
    add_items(app, entry(cves=("CVE-2026-1000",)))

    page = client.get("/vulnerabilities/CVE-2026-1000").text

    assert (
        '<p class="keys" id="keys" hidden>Keys: <kbd>j</kbd> next, <kbd>k</kbd> previous, '
        "<kbd>o</kbd> open, <kbd>m</kbd> read or unread, <kbd>b</kbd> bookmark.</p>"
    ) in page
    assert '<script src="/static/app.js" defer></script>' in page


def test_the_list_of_cves_offers_the_keys_that_work_there(app: FastAPI, client: Browser) -> None:
    add_items(app, entry(cves=("CVE-2026-1000",)))

    page = client.get("/vulnerabilities").text

    # Nothing is marked on this page.
    assert (
        '<p class="keys" id="keys" hidden>Keys: <kbd>j</kbd> next, <kbd>k</kbd> previous, '
        "<kbd>o</kbd> open.</p>"
    ) in page
    assert '<script src="/static/app.js" defer></script>' in page


def test_the_keys_move_through_items_and_through_cves(client: Browser) -> None:
    script = client.get("/static/app.js").text

    assert '".item-title a, .cve-title a"' in script


def test_the_script_is_small_and_talks_to_the_dashboard_alone(client: Browser) -> None:
    response = client.get("/static/app.js")
    script = response.text

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/javascript")
    assert response.headers["cache-control"] == "no-cache"
    # It writes no markup into the page, keeps nothing, and names no address of its own.
    for forbidden in (
        "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "Function(",
        "XMLHttpRequest", "WebSocket", "sendBeacon", "localStorage", "cookie", "http",
    ):  # fmt: skip
        assert forbidden not in script
    # One request, and it goes where a form of the page goes: the form is sent in the
    # background, so that the page need not be read anew.
    assert script.count("fetch(") == 1
    assert 'fetch(form.action, { method: "POST", redirect: "manual" })' in script
    for key in ('"j"', '"k"', '"o"', '"m"', '"b"'):
        assert key in script


def test_styles_and_scripts_stay_within_the_budget() -> None:
    static = Path(web.__file__).parent / "static"

    assert sorted(path.name for path in static.iterdir()) == ["app.css", "app.js"]
    assert sum(path.stat().st_size for path in static.iterdir()) < 50_000


# Security headers


@pytest.mark.parametrize(
    "path",
    [
        "/",
        "/vulnerabilities",
        "/vulnerabilities/CVE-2026-1000",
        "/vulnerabilities/CVE-2026-9999",
        "/health",
        "/static/app.css",
        "/no-such-page",
        "/static/no-such-file",
        "/docs",
    ],
)
def test_every_response_carries_the_security_headers(
    path: str, app: FastAPI, client: Browser
) -> None:
    add_items(app, entry(cves=("CVE-2026-1000",)))

    response = client.get(path)

    assert {name: response.headers.get(name) for name in SECURITY_HEADERS} == SECURITY_HEADERS


def test_a_refused_request_carries_the_security_headers_too(client: Browser) -> None:
    refused = client.get("/", host="attacker.example")
    not_allowed = client.request("POST", "/")

    for response in (refused, not_allowed):
        assert {name: response.headers.get(name) for name in SECURITY_HEADERS} == SECURITY_HEADERS


@pytest.mark.parametrize(
    "path",
    ["/", "/vulnerabilities", "/vulnerabilities/CVE-2026-1000", "/health", "/no-such-page"],
)
def test_pages_are_not_kept_by_the_browser_or_anything_in_between(
    path: str, app: FastAPI, client: Browser
) -> None:
    add_items(app, entry(cves=("CVE-2026-1000",)))

    assert client.get(path).headers["cache-control"] == "no-store"


# Host names


@pytest.mark.parametrize(
    "host",
    ["127.0.0.1:8000", "127.0.0.1", "localhost:8000", "localhost", "LOCALHOST:8000", "[::1]:8000"],
)
def test_a_request_for_this_machine_is_answered(host: str, client: Browser) -> None:
    assert client.get("/", host=host).status_code == 200


@pytest.mark.parametrize(
    "host",
    [
        "attacker.example",
        "attacker.example:8000",
        # A name that another site controls can be pointed at 127.0.0.1.
        "127.0.0.1.attacker.example",
        "localhost.attacker.example:8000",
        "attacker.example#localhost",
        "localhost@attacker.example",
        "192.168.1.10:8000",
        "0.0.0.0:8000",
        "127.0.0.2:8000",
        "[::]:8000",
        "localhost:8000:8000",
        "localhost:port",
        "",
        " ",
    ],
)
def test_a_request_for_any_other_host_name_is_refused(host: str, client: Browser) -> None:
    for path in ("/", "/health", "/static/app.css"):
        response = client.get(path, host=host)

        assert response.status_code == 400
        assert response.headers["content-type"] == "text/plain; charset=utf-8"
        assert "Today" not in response.text


def raw_status(app: FastAPI, headers: list[tuple[bytes, bytes]], method: str = "GET") -> object:
    """Send a request that a well-behaved client could not, and return the status."""
    sent: list[dict[str, object]] = []

    async def receive() -> dict[str, object]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: dict[str, object]) -> None:
        sent.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": "/",
        "raw_path": b"/",
        "query_string": b"",
        "headers": headers,
        "client": ("127.0.0.1", 50000),
        "server": ("127.0.0.1", 8000),
    }
    asyncio.run(app(scope, receive, send))  # type: ignore[arg-type]
    return sent[0]["status"]


def test_a_request_must_name_one_host(app: FastAPI) -> None:
    ours, theirs = (b"host", b"127.0.0.1:8000"), (b"host", b"attacker.example")

    assert raw_status(app, [ours]) == 200
    assert raw_status(app, []) == 400
    # Two names: which one counts depends on who reads the request, so neither does.
    assert raw_status(app, [ours, theirs]) == 400
    assert raw_status(app, [theirs, ours]) == 400
    assert raw_status(app, [ours, ours]) == 400


# Requests that change something

OWN_PAGE = {"sec-fetch-site": "same-origin"}


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
def test_a_request_that_changes_something_must_come_from_the_dashboard(
    method: str, client: Browser
) -> None:
    refused = client.request(method, "/", says={})

    assert refused.status_code == 403
    assert refused.headers["content-type"] == "text/plain; charset=utf-8"
    assert refused.text == "This request did not come from a page of the dashboard.\n"
    assert {name: refused.headers.get(name) for name in SECURITY_HEADERS} == SECURITY_HEADERS
    assert refused.headers["cache-control"] == "no-store"
    # From its own page it gets as far as the page, which is only read.
    assert client.request(method, "/", says=OWN_PAGE).status_code == 405


def test_a_request_that_only_reads_needs_to_say_nothing(client: Browser) -> None:
    assert client.request("GET", "/", says={}).status_code == 200
    # Another site may link here, and a typed address comes from none.
    for site in ("cross-site", "same-site", "none"):
        assert client.request("GET", "/", says={"sec-fetch-site": site}).status_code == 200
    # HEAD only reads too: it gets as far as the page, which answers GET alone.
    assert client.request("HEAD", "/", says={}).status_code == 405
    assert client.request("HEAD", "/", says={"sec-fetch-site": "cross-site"}).status_code == 405


@pytest.mark.parametrize(
    "site", ["cross-site", "same-site", "none", "", "SAME-ORIGIN", "same-origin, same-origin"]
)
def test_what_the_browser_says_of_the_site_decides(site: str, client: Browser) -> None:
    # Another port of this machine is the same site and another origin. The origin of the
    # dashboard next to it changes nothing: a page cannot write this header, and it can try
    # to have the other one sent.
    says = {"sec-fetch-site": site, "origin": "http://127.0.0.1:8000"}

    assert client.post("/", says=says).status_code == 403


def test_a_page_of_the_dashboard_may_change_something_whatever_origin_is_sent(
    client: Browser,
) -> None:
    # A browser sends "null" for a form on a page that asks for no referrer.
    for origin in ("http://127.0.0.1:8000", "null", "http://other.example"):
        says = {"sec-fetch-site": "same-origin", "origin": origin}

        assert client.post("/", says=says).status_code == 405


@pytest.mark.parametrize(
    ("host", "origin"),
    [
        ("127.0.0.1:8000", "http://127.0.0.1:8000"),
        ("localhost:8000", "http://localhost:8000"),
        ("localhost", "http://localhost"),
        ("LOCALHOST:8000", "http://localhost:8000"),
        ("localhost:8000", "HTTP://LOCALHOST:8000"),
        ("[::1]:8000", "http://[::1]:8000"),
    ],
)
def test_a_browser_that_says_only_the_origin_is_believed_when_it_is_the_dashboards(
    host: str, origin: str, client: Browser
) -> None:
    answer = client.request("POST", "/", host=host, says={"origin": origin})

    assert answer.status_code == 405


@pytest.mark.parametrize(
    "origin",
    [
        "null",
        "",
        "http://attacker.example",
        "http://attacker.example:8000",
        # Another program on this machine.
        "http://127.0.0.1:3000",
        "http://127.0.0.1",
        # Another name of this machine than the one the request is for.
        "http://localhost:8000",
        # Nothing here is served with TLS.
        "https://127.0.0.1:8000",
        "http://127.0.0.1:8000/",
        "http://127.0.0.1:8000.attacker.example",
        "http://attacker.example/http://127.0.0.1:8000",
        "127.0.0.1:8000",
        "http://127.0.0.1:8000, http://127.0.0.1:8000",
    ],
)
def test_any_other_origin_is_refused(origin: str, client: Browser) -> None:
    assert client.post("/", says={"origin": origin}).status_code == 403


def test_a_header_given_twice_is_believed_in_neither_form(app: FastAPI) -> None:
    host = (b"host", b"127.0.0.1:8000")
    own_site, other_site = (b"sec-fetch-site", b"same-origin"), (b"sec-fetch-site", b"cross-site")
    ours, theirs = (b"origin", b"http://127.0.0.1:8000"), (b"origin", b"http://attacker.example")

    assert raw_status(app, [host, own_site], "POST") == 405
    assert raw_status(app, [host, ours], "POST") == 405
    for headers in (
        [own_site, own_site],
        [own_site, other_site],
        [other_site, own_site],
        [ours, ours],
        [ours, theirs],
        [theirs, ours],
        # The site is said and is not ours: the origin is not asked.
        [other_site, ours],
    ):
        assert raw_status(app, [host, *headers], "POST") == 403


def test_the_host_is_checked_before_where_a_request_comes_from(client: Browser) -> None:
    says = {"sec-fetch-site": "same-origin", "origin": "http://attacker.example:8000"}

    assert client.request("POST", "/", host="attacker.example:8000", says=says).status_code == 400


# What the reader marks


def id_of(path: str) -> str:
    return item_id(f"https://news.example/{path}")


def marked(app: FastAPI) -> dict[str, tuple[bool, bool]]:
    """What is marked: for each such item whether it is read and whether it is bookmarked,
    by the last part of its address.
    """
    with app.state.engine.connect() as connection:
        urls = dict(connection.execute(select(Item.id, Item.url)).all())
        states = load_states(connection, list(urls))
    return {
        urls[item].rpartition("/")[2]: (state.read, state.bookmarked)
        for item, state in states.items()
    }


def mark(app: FastAPI, path: str, *, read: bool = False, bookmarked: bool = False) -> None:
    """Mark a stored item, as a request of the reader would."""
    with app.state.engine.begin() as connection:
        if read:
            mark_read(connection, id_of(path), now=NOW)
        if bookmarked:
            bookmark(connection, id_of(path), now=NOW)


def state_forms(page: str, path: str) -> str:
    """The forms of the row of one item."""
    row = page.split(f'id="item-{id_of(path)}"')[1].split("</li>")[0]
    return row.split('<div class="state">')[1].split("</div>")[0].strip()


def test_a_row_has_a_button_for_each_thing_the_reader_can_mark(
    app: FastAPI, client: Browser
) -> None:
    add_items(app, entry("a", title="A flaw in Example Server"))
    a = id_of("a")

    page = client.get("/").text

    assert f'<li class="item" id="item-{a}">' in page
    assert state_forms(page, "a") == (
        f'<form class="mark-read" method="post" action="/items/{a}/read">'
        '<button type="submit" data-other="Mark unread" '
        'aria-label="Mark read: A flaw in Example Server">Mark read</button></form>\n'
        f'<form class="mark-bookmark" method="post" action="/items/{a}/bookmark">'
        '<button type="submit" data-other="Remove bookmark" '
        'aria-label="Bookmark: A flaw in Example Server">Bookmark</button></form>'
    )


def test_a_read_item_says_so_and_can_be_marked_unread(app: FastAPI, client: Browser) -> None:
    add_items(app, entry("a"), entry("b", minutes_ago=70))
    mark(app, "a", read=True)
    a = id_of("a")

    page = client.get("/").text

    assert f'<li class="item read" id="item-{a}">' in page
    assert (
        f'<form class="mark-read" method="post" action="/items/{a}/unread">'
        '<button type="submit" data-other="Mark read" aria-label="Mark unread: Title">'
        "Mark unread</button></form>"
    ) in state_forms(page, "a")
    assert f'action="/items/{a}/bookmark"' in state_forms(page, "a")
    # The other item is as it was.
    assert f'<li class="item" id="item-{id_of("b")}">' in page


def test_a_bookmarked_item_says_so_and_the_bookmark_can_be_removed(
    app: FastAPI, client: Browser
) -> None:
    add_items(app, entry("a"))
    mark(app, "a", bookmarked=True)
    a = id_of("a")

    page = client.get("/").text

    assert f'<li class="item bookmarked" id="item-{a}">' in page
    assert (
        f'<form class="mark-bookmark" method="post" action="/items/{a}/unbookmark">'
        '<button type="submit" data-other="Bookmark" aria-label="Remove bookmark: Title">'
        "Remove bookmark</button></form>"
    ) in state_forms(page, "a")
    assert f'action="/items/{a}/read"' in state_forms(page, "a")


def test_an_item_can_be_both(app: FastAPI, client: Browser) -> None:
    add_items(app, entry("a"))
    mark(app, "a", read=True, bookmarked=True)

    assert f'<li class="item read bookmarked" id="item-{id_of("a")}">' in client.get("/").text


def test_the_rows_of_a_cve_lead_back_to_its_page(app: FastAPI, client: Browser) -> None:
    add_items(app, entry("a", cves=("CVE-2026-1000",)))
    mark(app, "a", read=True)
    a = id_of("a")

    page = client.get("/vulnerabilities/CVE-2026-1000").text

    assert f'<li class="item read" id="item-{a}">' in page
    forms = state_forms(page, "a")
    # The form names the CVE, and not an address: the way back is built from the id.
    assert f'action="/items/{a}/unread?cve=CVE-2026-1000"' in forms
    assert f'action="/items/{a}/bookmark?cve=CVE-2026-1000"' in forms


def test_the_list_of_cves_has_nothing_to_mark(app: FastAPI, client: Browser) -> None:
    add_items(app, entry("a", cves=("CVE-2026-1000",)))

    page = client.get("/vulnerabilities").text

    assert "<form" not in page
    assert "<button" not in page


def test_the_title_in_a_button_is_text_whatever_it_says(app: FastAPI, client: Browser) -> None:
    add_items(app, entry("a", title='"><script>alert(1)</script>'))

    page = client.get("/").text

    assert "<script>alert" not in page
    assert 'aria-label="Mark read: &#34;&gt;&lt;script&gt;alert(1)&lt;/script&gt;"' in page


# The requests that mark


@pytest.mark.parametrize(
    ("change", "before", "after"),
    [
        ("read", (False, False), (True, False)),
        ("read", (True, True), (True, True)),
        ("unread", (True, True), (False, True)),
        ("bookmark", (True, False), (True, True)),
        ("unbookmark", (True, True), (True, False)),
    ],
)
def test_a_request_marks_one_item_and_leads_back_to_its_row(
    change: str,
    before: tuple[bool, bool],
    after: tuple[bool, bool],
    app: FastAPI,
    client: Browser,
) -> None:
    add_items(app, entry("a"), entry("b"))
    mark(app, "a", read=before[0], bookmarked=before[1])
    mark(app, "b", bookmarked=True)

    answer = client.post(f"/items/{id_of('a')}/{change}")

    # Back to the page, so that a reload does not send the request again, and to the row.
    assert answer.status_code == 303
    assert answer.headers["location"] == f"/#item-{id_of('a')}"
    assert answer.content == b""
    assert marked(app) == {"a": after, "b": (False, True)}
    assert {name: answer.headers.get(name) for name in SECURITY_HEADERS} == SECURITY_HEADERS
    assert answer.headers["cache-control"] == "no-store"


def test_unmarking_what_was_never_marked_is_no_error(app: FastAPI, client: Browser) -> None:
    add_items(app, entry("a"))

    assert client.post(f"/items/{id_of('a')}/unread").status_code == 303
    assert client.post(f"/items/{id_of('a')}/unbookmark").status_code == 303
    assert marked(app) == {}


def test_a_request_from_the_page_of_a_cve_leads_back_there(app: FastAPI, client: Browser) -> None:
    add_items(app, entry("a", cves=("CVE-2026-1000",)))
    a = id_of("a")

    answer = client.post(f"/items/{a}/read?cve=CVE-2026-1000")

    assert answer.status_code == 303
    assert answer.headers["location"] == f"/vulnerabilities/CVE-2026-1000#item-{a}"
    assert marked(app) == {"a": (True, False)}


@pytest.mark.parametrize(
    "query",
    [
        # Not the id of a CVE, in the one form ids are stored in.
        "?cve=https://attacker.example/",
        "?cve=//attacker.example/",
        "?cve=/%5Cattacker.example/",
        "?cve=attacker.example",
        "?cve=/vulnerabilities/CVE-2026-1000",
        "?cve=/",
        "?cve=",
        "?cve=cve-2026-1000",
        "?cve=CVE-2026-1000/",
        "?cve=CVE-2026-1000/../..",
        "?cve=CVE-2026-1000%2F..%2F..%2F%2Fattacker.example",
        "?cve=CVE-2026-1000%0d%0aSet-Cookie:%20a=b",
        "?cve=CVE-2026-1000%23x",
        "?cve=CVE-2026-1000%3Fx=1",
        "?cve=CVE-2026-1000%20",
        "?cve=%20CVE-2026-1000",
        "?cve=CVE-2026-1000,CVE-2026-2000",
        "?cve=CVE%E2%80%912026%E2%80%911000",
        # Two ids: which one counts depends on who reads the request, so neither does.
        "?cve=CVE-2026-1000&cve=CVE-2026-1000",
        "?cve=CVE-2026-1000&cve=CVE-2026-2000",
        # A request names no address. One that does is not listened to.
        "?next=/vulnerabilities/CVE-2026-1000",
        "?next=https://attacker.example/",
        "?next=//attacker.example/",
        "?url=https://attacker.example/&redirect=https://attacker.example/",
    ],
)
def test_a_request_leads_only_to_today_or_to_the_page_of_a_cve(
    query: str, app: FastAPI, client: Browser
) -> None:
    add_items(app, entry("a", cves=("CVE-2026-1000",)))
    a = id_of("a")

    answer = client.post(f"/items/{a}/read{query}")

    # Whatever else is said leads to Today. The item is marked all the same.
    assert answer.status_code == 303
    assert answer.headers["location"] == f"/#item-{a}"
    assert marked(app) == {"a": (True, False)}


def test_the_way_back_is_built_from_the_id_and_from_nothing_else(
    app: FastAPI, client: Browser
) -> None:
    add_items(app, entry("a"))
    a = id_of("a")

    # An id in the right form, of a CVE that no item names: the way back is a page of the
    # dashboard all the same, which says that it has no such page.
    answer = client.post(f"/items/{a}/read?cve=CVE-1999-0001")

    assert answer.headers["location"] == f"/vulnerabilities/CVE-1999-0001#item-{a}"
    assert client.get("/vulnerabilities/CVE-1999-0001").status_code == 404


@pytest.mark.parametrize("change", ["read", "unread", "bookmark", "unbookmark"])
@pytest.mark.parametrize(
    "item",
    [
        "0" * 64,
        "no-such-item",
        "A" * 64,
        "0" * 63,
        "0" * 65,
        "%27%20OR%201%3D1%20--",
        "..",
    ],
)
def test_an_item_that_is_not_stored_is_not_found(
    change: str, item: str, app: FastAPI, client: Browser
) -> None:
    add_items(app, entry("a"))

    answer = client.post(f"/items/{item}/{change}")

    assert answer.status_code == 404
    assert "<title>Not found - Threat Feed Aggregator</title>" in answer.text
    assert item not in answer.text
    assert marked(app) == {}


def test_an_id_must_be_written_as_it_is_stored(app: FastAPI, client: Browser) -> None:
    add_items(app, entry("a"))

    assert client.post(f"/items/{id_of('a').upper()}/read").status_code == 404
    assert client.post(f"/items/{id_of('a')}/read/").status_code == 404
    assert client.post(f"/items/{id_of('a')}").status_code == 404
    assert client.post(f"/items/{id_of('a')}/delete").status_code == 404
    assert marked(app) == {}


@pytest.mark.parametrize("change", ["read", "unread", "bookmark", "unbookmark"])
def test_marking_is_not_done_by_reading_an_address(
    change: str, app: FastAPI, client: Browser
) -> None:
    add_items(app, entry("a"))

    answer = client.get(f"/items/{id_of('a')}/{change}")

    # A link, an image or a prefetch of any page must not be able to mark anything.
    assert answer.status_code == 405
    assert "<title>Method not allowed - Threat Feed Aggregator</title>" in answer.text
    assert "This address does not take that kind of request." in answer.text
    assert marked(app) == {}


@pytest.mark.parametrize(
    "says",
    [{}, {"sec-fetch-site": "cross-site"}, {"sec-fetch-site": "same-site"}, {"origin": "null"}],
)
def test_another_site_cannot_mark_anything(
    says: dict[str, str], app: FastAPI, client: Browser
) -> None:
    add_items(app, entry("a"))

    assert client.post(f"/items/{id_of('a')}/read", says=says).status_code == 403
    assert client.post(f"/items/{id_of('a')}/bookmark", says=says).status_code == 403
    assert client.post(the_day(app), says=says).status_code == 403
    assert marked(app) == {}


def test_what_a_request_carries_is_not_read(app: FastAPI) -> None:
    add_items(app, entry("a"))
    a = id_of("a")

    async def send() -> httpx.Response:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8000") as c:
            return await c.post(
                f"/items/{a}/read",
                headers={"sec-fetch-site": "same-origin"},
                data={"cve": "CVE-2026-1000", "next": "https://attacker.example/"},
            )

    answer = asyncio.run(send())

    assert answer.headers["location"] == f"/#item-{a}"
    assert marked(app) == {"a": (True, False)}


def test_marking_changes_no_item(app: FastAPI, client: Browser) -> None:
    add_items(app, entry("a"), entry("b"))
    with app.state.engine.connect() as connection:
        before = [tuple(row) for row in connection.execute(select(Item).order_by(Item.id))]

    for change in ("read", "bookmark", "unread", "unbookmark", "read"):
        client.post(f"/items/{id_of('a')}/{change}")
    client.post(the_day(app))

    with app.state.engine.connect() as connection:
        assert [tuple(row) for row in connection.execute(select(Item).order_by(Item.id))] == before


def test_a_request_waits_for_the_worker_and_says_so_when_it_waited_too_long(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(database, "BUSY_SECONDS", 0.2)
    app = web.create_app(settings, clock=lambda: NOW)
    client = Browser(app)
    add_items(app, entry("a"))
    worker = create_database_engine(settings)
    try:
        with worker.begin() as connection:
            connection.execute(update(Item).values(score=40))
            busy = client.post(f"/items/{id_of('a')}/read")
            day = client.post(f"/today/read?at={at(NOW)}&last=1")
            # What cannot be the id of an item, or a moment, is answered without a wait:
            # nothing is asked of the database.
            started = time.monotonic()
            for no_id in ("A" * 64, "0" * 63, "0" * 65, id_of("a") + "0", "0" + id_of("a")):
                assert client.post(f"/items/{no_id}/read").status_code == 404
            assert client.post(f"/items/{id_of('a')}/delete").status_code == 404
            assert client.post("/today/read?at=now&last=1").status_code == 400
            assert client.post(f"/today/read?at={at(NOW)}&last=newest").status_code == 400
            assert time.monotonic() - started < 0.15
        # The worker is done: the same request goes through.
        after = client.post(f"/items/{id_of('a')}/read")
    finally:
        worker.dispose()
        app.state.engine.dispose()

    for answer in (busy, day):
        assert answer.status_code == 503
        assert "<title>Service unavailable - Threat Feed Aggregator</title>" in answer.text
        assert "The database is busy. Try again in a moment." in answer.text
    assert after.status_code == 303


def test_an_error_of_the_database_that_is_no_wait_is_not_called_one(tmp_path: Path) -> None:
    app = web.create_app(load_settings())  # nothing has run `tfa migrate` on this folder
    try:
        answer = Browser(app, show_errors_as_pages=True).post(f"/items/{'0' * 64}/read")
    finally:
        app.state.engine.dispose()

    assert answer.status_code == 500
    assert "The database is busy" not in answer.text
    assert "<title>Something went wrong - Threat Feed Aggregator</title>" in answer.text


# The whole day


def at(moment: datetime) -> int:
    """A moment as a page writes it into its form: the microseconds since 1970."""
    return (moment - datetime(1970, 1, 1, tzinfo=UTC)) // timedelta(microseconds=1)


def newest(app: FastAPI) -> int:
    with app.state.engine.connect() as connection:
        return newest_row(connection)


def the_day(app: FastAPI, moment: datetime = NOW) -> str:
    """The address that the form of Today is sent to, for a page made at that moment that
    knew of every item stored so far.
    """
    return f"/today/read?at={at(moment)}&last={newest(app)}"


def day_form(page: str) -> str:
    return page.split('<form class="day"')[1].split("</form>")[0]


def test_today_says_how_many_items_are_unread_and_offers_to_mark_them_all(
    app: FastAPI, client: Browser
) -> None:
    add_items(app, entry("a"), entry("b", minutes_ago=70), entry("c", minutes_ago=80))
    mark(app, "b", read=True)

    page = client.get("/").text

    assert (
        f'<form class="day" method="post" action="/today/read?at={at(NOW)}&amp;last={newest(app)}">'
        '<span class="unread"><span id="unread">2</span> unread</span> '
        '<button type="submit">Mark all as read</button></form>'
    ) in page
    assert at(NOW) == 1_797_595_200_000_000


def test_a_day_that_is_all_read_offers_nothing(app: FastAPI, client: Browser) -> None:
    add_items(app, entry("a"), entry("b", minutes_ago=70))
    mark(app, "a", read=True)
    mark(app, "b", read=True, bookmarked=True)

    page = client.get("/").text

    assert paths(page) == ["a", "b"]
    assert '<form class="day"' not in page
    assert 'id="unread"' not in page


def test_the_unread_are_counted_as_the_items_of_the_day_are(app: FastAPI, client: Browser) -> None:
    add_items(
        app,
        entry("row"),
        entry("under-it", minutes_ago=70),
        entry("hidden", minutes_ago=80),
        entry("old", minutes_ago=25 * 60),
        entry("read", minutes_ago=90),
    )
    cluster(app, "story", "row", "under-it")
    rank(app, "hidden", 0, "stored")
    mark(app, "read", read=True)

    page = client.get("/").text

    # The row and the item listed under it. Not the one that is stored only, and not the
    # one from before the day.
    assert '<span id="unread">2</span> unread' in day_form(page)


def test_the_whole_day_is_marked_as_read_at_once(app: FastAPI, client: Browser) -> None:
    add_items(
        app,
        entry("row"),
        entry("under-it", minutes_ago=70),
        entry("saved", minutes_ago=75),
        entry("hidden", minutes_ago=80),
        entry("old", minutes_ago=25 * 60),
    )
    cluster(app, "story", "row", "under-it")
    rank(app, "hidden", 0, "stored")
    mark(app, "saved", bookmarked=True)

    answer = client.post(the_day(app))

    assert answer.status_code == 303
    assert answer.headers["location"] == "/"
    assert marked(app) == {
        "row": (True, False),
        "under-it": (True, False),
        "saved": (True, True),
    }
    page = client.get("/").text
    assert '<form class="day"' not in page
    assert page.count('<li class="item read') == 2


def test_an_item_that_came_after_the_page_was_made_stays_unread(
    app: FastAPI, client: Browser
) -> None:
    add_items(app, entry("shown"))
    page = client.get("/").text
    form = re.search(r'action="(/today/read\?at=\d+&amp;last=\d+)"', page)
    assert form is not None
    # The worker stores one more while the page is open, published an hour ago like the
    # other. It says that it saw the item when its cycle began, which was before the page
    # was made: the time of an item cannot tell what a page showed.
    with app.state.engine.begin() as connection:
        store_entries(connection, CERT, [entry("late")], now=NOW - timedelta(minutes=1))

    client.post(form[1].replace("&amp;", "&"))

    assert marked(app) == {"shown": (True, False)}


def test_the_day_that_is_marked_is_the_one_of_the_page(app: FastAPI, client: Browser) -> None:
    # On the page that was made an hour ago: published 24 and a half hours before now.
    yesterday = entry("yesterday", minutes_ago=24 * 60 + 30)
    with app.state.engine.begin() as connection:
        store_entries(connection, CERT, [yesterday, entry("new")], now=NOW - timedelta(hours=2))

    client.post(the_day(app, NOW - timedelta(hours=1)))

    assert marked(app) == {"yesterday": (True, False), "new": (True, False)}


def test_a_moment_that_is_still_to_come_is_taken_as_now(app: FastAPI, client: Browser) -> None:
    add_items(app, entry("a"))

    answer = client.post(the_day(app, NOW + timedelta(days=400)))

    # The day before that moment has no item yet. The day before now has one.
    assert answer.status_code == 303
    assert marked(app) == {"a": (True, False)}


def test_a_number_beyond_the_newest_item_marks_what_is_stored(
    app: FastAPI, client: Browser
) -> None:
    add_items(app, entry("a"))

    assert client.post(f"/today/read?at={at(NOW)}&last={'9' * 18}").status_code == 303
    assert marked(app) == {"a": (True, False)}


@pytest.mark.parametrize(
    "query",
    [
        "",
        "?at=1797595200000000",
        "?last=1",
        "?at=&last=1",
        "?at=now&last=1",
        "?at=-1&last=1",
        "?at=1.5&last=1",
        "?at=1797595200000000&at=1797595200000000&last=1",
        "?at=17975952000000000000000000000000&last=1",
        "?at=%D9%A1%D9%A2%D9%A3&last=1",
        "?at=1797595200000000%20&last=1",
        "?when=1797595200000000&last=1",
        "?at=1797595200000000&last=",
        "?at=1797595200000000&last=newest",
        "?at=1797595200000000&last=-1",
        "?at=1797595200000000&last=1&last=1",
        "?at=1797595200000000&last=9999999999999999999",
        "?at=1797595200000000&last=%D9%A1",
        "?at=1797595200000000&last=1%20",
    ],
)
def test_the_day_is_not_marked_without_what_its_page_says(
    query: str, app: FastAPI, client: Browser
) -> None:
    add_items(app, entry("a"))

    answer = client.post(f"/today/read{query}")

    assert answer.status_code == 400
    assert "<title>Bad request - Threat Feed Aggregator</title>" in answer.text
    assert marked(app) == {}


def test_the_day_is_not_marked_by_reading_an_address(app: FastAPI, client: Browser) -> None:
    add_items(app, entry("a"))

    assert client.get(the_day(app)).status_code == 405
    assert marked(app) == {}


# Health


def test_health_says_ok_when_the_database_is_there(client: Browser) -> None:
    response = client.get("/health")

    assert response.status_code == 200
    assert response.headers["content-type"] == "text/plain; charset=utf-8"
    assert response.text == "ok\n"


def test_health_fails_without_a_migrated_database(tmp_path: Path) -> None:
    app = web.create_app(load_settings())  # nothing has run `tfa migrate` on this folder

    try:
        response = Browser(app).get("/health")
    finally:
        app.state.engine.dispose()

    assert response.status_code == 503
    assert response.text == "the database cannot be read\n"


# Errors


@pytest.mark.parametrize(
    "path",
    [
        "/no-such-page",
        "/static",
        "/static/",
        "/static/no-such-file.css",
        "/static/../web.py",
        "/static/%2e%2e/web.py",
        "/static/..%2fweb.py",
        "/static//etc/passwd",
        # No interactive documentation and no description of an API: there is no API.
        "/docs",
        "/redoc",
        "/openapi.json",
    ],
)
def test_what_is_not_there_is_a_plain_error_page(path: str, client: Browser) -> None:
    response = client.get(path)

    assert response.status_code == 404
    assert response.headers["content-type"] == "text/html; charset=utf-8"
    assert "<title>Not found - Threat Feed Aggregator</title>" in response.text
    assert "def create_app" not in response.text


def test_an_error_page_does_not_repeat_the_address(client: Browser) -> None:
    response = client.get("/<script>alert(1)</script>?q=<img src=x onerror=alert(2)>")

    assert response.status_code == 404
    assert "alert" not in response.text
    assert "onerror" not in response.text


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
def test_pages_are_only_read(method: str, client: Browser) -> None:
    for path in ("/", "/health"):
        response = client.request(method, path)

        assert response.status_code == 405
        assert response.headers["content-type"] == "text/html; charset=utf-8"
        assert "<title>Method not allowed - Threat Feed Aggregator</title>" in response.text


def test_a_bug_is_an_error_page_without_details(
    app: FastAPI, capsys: pytest.CaptureFixture[str]
) -> None:
    @app.get("/broken")
    def broken() -> None:
        raise RuntimeError("the secret reason")

    response = Browser(app, show_errors_as_pages=True).get("/broken")

    assert response.status_code == 500
    assert response.headers["content-type"] == "text/html; charset=utf-8"
    assert "<title>Something went wrong - Threat Feed Aggregator</title>" in response.text
    assert "the secret reason" not in response.text
    assert "Traceback" not in response.text
    assert {name: response.headers.get(name) for name in SECURITY_HEADERS} == SECURITY_HEADERS


# Static files


def test_the_style_sheet_is_served(client: Browser) -> None:
    response = client.get("/static/app.css")

    assert response.status_code == 200
    assert response.headers["content-type"] == "text/css; charset=utf-8"
    # Checked with the server on every use, so an upgrade shows at once.
    assert response.headers["cache-control"] == "no-cache"
    assert "prefers-color-scheme: dark" in response.text
    assert "prefers-reduced-motion" in response.text
    assert ":focus-visible" in response.text


def test_the_style_sheet_loads_nothing_from_elsewhere(client: Browser) -> None:
    css = client.get("/static/app.css").text

    assert "@import" not in css
    assert "url(" not in css
    assert "http" not in css


# Templates


def test_templates_escape_what_they_are_given(app: FastAPI) -> None:
    template = app.state.templates.env.from_string("<p>{{ title }}</p>")

    assert template.render(title='<script>alert("1")</script> & more') == (
        "<p>&lt;script&gt;alert(&#34;1&#34;)&lt;/script&gt; &amp; more</p>"
    )


def test_a_template_that_names_something_missing_fails_instead_of_printing_nothing(
    app: FastAPI,
) -> None:
    template = app.state.templates.env.from_string("{{ no_such_value }}")

    with pytest.raises(Exception, match="no_such_value"):
        template.render()


# Settings


def test_the_server_listens_on_this_machine_only_unless_told_otherwise(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert (load_settings().web_host, load_settings().web_port) == ("127.0.0.1", 8000)

    monkeypatch.setenv("TFA_WEB_HOST", "0.0.0.0")  # noqa: S104 - what the container sets
    monkeypatch.setenv("TFA_WEB_PORT", "8080")

    assert (load_settings().web_host, load_settings().web_port) == ("0.0.0.0", 8080)  # noqa: S104


def test_the_server_is_started_as_the_settings_say(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    started: dict[str, object] = {}

    def fake_run(app: FastAPI, **options: object) -> None:
        started.update(options)
        app.state.engine.dispose()

    monkeypatch.setenv("TFA_WEB_HOST", "192.0.2.7")
    monkeypatch.setenv("TFA_WEB_PORT", "8080")
    monkeypatch.setattr(uvicorn, "run", fake_run)
    handlers = {number: signal.getsignal(number) for number in (signal.SIGTERM, signal.SIGINT)}
    try:
        web.run(load_settings())
    finally:
        for number, handler in handlers.items():
            signal.signal(number, handler)

    assert started == {
        "host": "192.0.2.7",
        "port": 8080,
        "log_config": None,
        "access_log": False,
        "server_header": False,
        "proxy_headers": False,
    }


# The real process


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def test_the_process_serves_pages_and_stops_cleanly_on_sigterm(settings: Settings) -> None:
    port = free_port()
    environment = os.environ | {"TFA_DATA_DIR": str(settings.data_dir), "TFA_WEB_PORT": str(port)}
    command = [sys.executable, "-m", "threat_feed_aggregator", "web"]

    # S603: the command is this interpreter and this package, nothing from outside.
    process = subprocess.Popen(command, env=environment, stderr=subprocess.PIPE, text=True)  # noqa: S603
    try:
        deadline = time.monotonic() + 20
        while True:
            assert process.poll() is None, process.stderr and process.stderr.read()
            assert time.monotonic() < deadline
            try:
                # S310: a fixed http address on this machine.
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=2) as health:
                    headers = health.headers
                    break
            except urllib.error.URLError, ConnectionError:
                time.sleep(0.05)
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=2) as page:
            body = page.read().decode()
        process.send_signal(signal.SIGTERM)
        _out, err = process.communicate(timeout=10)
    finally:
        process.kill()

    assert "<h1>" in body
    # The server does not say what it is made of.
    assert headers["server"] is None
    assert headers["content-security-policy"] == CONTENT_SECURITY_POLICY
    assert process.returncode == 0
    # Every line is in the log format, and none of them is about a single request.
    lines = [json.loads(line) for line in err.splitlines()]
    assert {line["role"] for line in lines} == {"web"}
    assert lines[-1]["event"] == "web stopped"
    assert "/health" not in err
