import asyncio
import inspect
import json
import logging
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator
from datetime import UTC, date, datetime, timedelta
from html import unescape
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode

import httpx
import pytest
import structlog
import uvicorn
from fastapi import FastAPI
from sqlalchemy import event, insert, select, update
from sqlalchemy.exc import OperationalError
from starlette.types import Receive, Scope, Send

from threat_feed_aggregator import access, database, epss, nvd, web
from threat_feed_aggregator.database import create_database_engine, migrate
from threat_feed_aggregator.kev import KnownExploited
from threat_feed_aggregator.logs import configure_logging
from threat_feed_aggregator.models import Item, LoginSession, SourceState
from threat_feed_aggregator.normalise import CleanEntry
from threat_feed_aggregator.passwords import hash_password
from threat_feed_aggregator.safe_xml import parse as parse_xml
from threat_feed_aggregator.settings import Settings, load_settings
from threat_feed_aggregator.signals import replace_epss, replace_kev, save_nvd
from threat_feed_aggregator.sources import Source
from threat_feed_aggregator.state import bookmark, load_states, mark_read
from threat_feed_aggregator.store import (
    item_id,
    keep_sources,
    newest_row,
    save_source_state,
    store_entries,
)

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
CERT = Source.model_validate(
    {"id": "cert-example", "adapter": "rss", "url": "https://cert.example/rss", "category": "gov"}
)

NEWS = Source.model_validate(
    {"id": "news-site", "adapter": "rss", "url": "https://news.example/rss", "category": "news"}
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


@pytest.fixture(autouse=True)
def without_a_login(monkeypatch: pytest.MonkeyPatch) -> None:
    """The dashboard as the quick start has it. The tests of the login switch it on."""
    monkeypatch.setenv("TFA_AUTH_MODE", "none")


@pytest.fixture
def settings() -> Settings:
    settings = load_settings()
    migrate(settings)
    return settings


class Browser:
    """Sends requests to the application as a browser on this machine would.

    Straight into the application, without a server or a socket in between.
    """

    def __init__(
        self,
        app: FastAPI,
        *,
        show_errors_as_pages: bool = False,
        address: str | None = "127.0.0.1",
        host: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.app = app
        self.show_errors_as_pages = show_errors_as_pages
        # What every request of it carries, as a proxy in front adds it.
        self.headers = headers or {}
        # The name it asks the dashboard by, where that is not the address of this machine.
        self.host = host
        # Where its requests come from, or None for a server that cannot tell.
        self.address = address
        # The cookies that the dashboard set, kept and sent back as a browser does.
        self.cookies: dict[str, str] = {}

    def request(
        self,
        method: str,
        path: str,
        *,
        host: str | None = None,
        says: dict[str, str] | None = None,
        form: dict[str, str] | None = None,
        body: bytes | None = None,
        kind: str | None = None,
        sends: dict[str, str] | None = None,
    ) -> httpx.Response:
        """`says` is what the browser tells about where a request that changes something
        comes from. Left out, it is what a browser of today says of a form on a page of
        the dashboard itself. `form` is the fields of a form that is sent, `body` and
        `kind` a body of another kind, and `sends` any other headers.
        """
        if says is None:
            says = {} if method in ("GET", "HEAD") else {"sec-fetch-site": "same-origin"}
        headers = {**self.headers, **says, **(sends or {})}
        asked_by = host if host is not None else self.host
        if asked_by is not None:
            headers["host"] = asked_by
        if self.cookies and "cookie" not in headers:
            headers["cookie"] = "; ".join(f"{name}={value}" for name, value in self.cookies.items())
        if form is not None:
            body, kind = urlencode(form).encode(), "application/x-www-form-urlencoded"
        if kind is not None:
            headers["content-type"] = kind

        async def nameless(scope: Scope, receive: Receive, send: Send) -> None:
            await self.app({**scope, "client": None}, receive, send)

        async def send() -> httpx.Response:
            transport = httpx.ASGITransport(
                app=self.app if self.address is not None else nameless,
                raise_app_exceptions=not self.show_errors_as_pages,
                client=(self.address or "", 50000),
            )
            # The address a browser on this machine uses. Any other host name is refused.
            async with httpx.AsyncClient(
                transport=transport, base_url="http://127.0.0.1:8000"
            ) as client:
                return await client.request(method, path, headers=headers, content=body)

        response = asyncio.run(send())
        for line in response.headers.get_list("set-cookie"):
            pair, _, attributes = line.partition(";")
            name, _, value = pair.partition("=")
            if "max-age=0" in attributes.lower():
                self.cookies.pop(name, None)
            else:
                self.cookies[name] = value
        return response

    def get(self, path: str, *, host: str | None = None) -> httpx.Response:
        return self.request("GET", path, host=host)

    def post(
        self,
        path: str,
        *,
        says: dict[str, str] | None = None,
        form: dict[str, str] | None = None,
        body: bytes | None = None,
        kind: str | None = None,
        sends: dict[str, str] | None = None,
    ) -> httpx.Response:
        return self.request("POST", path, says=says, form=form, body=body, kind=kind, sends=sends)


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


# Where a form of a page may be sent to mark something. From the Feed view such a form names
# the view and its filters, each as the view itself writes them.
MARKS = re.compile(
    r"/items/[0-9a-f]{64}/(read|unread|bookmark|unbookmark)"
    r"(\?cve=CVE-[0-9-]+|\?view=feed(&[a-z]+=[A-Za-z0-9%+._~-]+)*)?"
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
        "/feed": (True, articles),
        "/feed?q=%3Cscript%3Ealert(4)%3C%2Fscript%3E&low=1": (True, []),
        "/feed?page=0": (False, []),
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
        assert [link["href"] for link in markup.all("link")] == [
            "/static/app.css",
            "/static/favicon.png",
            "/static/favicon.svg",
        ]
        assert markup.all("img") == []
        assert markup.all("iframe") == []
        for _tag, attributes in markup.tags:
            assert "style" not in attributes
            assert not [name for name in attributes if name.startswith("on")]
            assert (attributes.get("src") or "/static/").startswith("/static/")
            assert "formaction" not in attributes
            # A form is sent to the dashboard itself: to one of the requests that mark, or,
            # to be read, to the Feed view.
            if attributes.get("action") == "/feed":
                assert attributes["method"] == "get"
            elif "action" in attributes:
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

    assert [a["href"] for a in Markup(page).all("a")] == [
        "#main",
        "/",
        "/",
        "/feed",
        "/vulnerabilities",
        "/sources",
    ]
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
        # And where to look: the view that says how each source is doing.
        assert (
            f'<p class="notice" role="status">{notice} '
            '<a href="/sources">Sources</a> says how each of them is doing.</p>'
        ) in page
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
        ("/feed", "/feed"),
        ("/feed?q=nothing-like-it&page=3", "/feed"),
        ("/vulnerabilities", "/vulnerabilities"),
        ("/vulnerabilities/CVE-2026-1000", "/vulnerabilities"),
        ("/no-such-page", None),
        ("/feed?page=0", None),
        ("/sources", "/sources"),
    ],
)
def test_every_page_leads_to_every_view_and_marks_the_one_it_belongs_to(
    path: str, current: str | None, app: FastAPI, client: Browser
) -> None:
    add_items(app, entry(cves=("CVE-2026-1000",)))

    page = client.get(path).text

    assert '<nav aria-label="Views">' in page
    today = '<li><a href="/"{}>Today</a></li>'
    feed = '<li><a href="/feed"{}>Feed</a></li>'
    vulnerabilities = '<li><a href="/vulnerabilities"{}>Vulnerabilities</a></li>'
    sources = '<li><a href="/sources"{}>Sources</a></li>'
    mark = ' aria-current="page"'
    # In this order: what to read now, everything, the CVEs, and last where it all comes
    # from.
    assert (
        today.format(mark if current == "/" else "")
        + "\n"
        + feed.format(mark if current == "/feed" else "")
        + "\n"
        + vulnerabilities.format(mark if current == "/vulnerabilities" else "")
        + "\n"
        + sources.format(mark if current == "/sources" else "")
    ) in page
    assert page.count("aria-current") == (0 if current is None else 1)


# CVEs on an item


def shown_tags(page: str) -> list[str]:
    return re.findall(r'<(?:a|span) class="tag"[^>]*>([^<]*)</(?:a|span)>', page)


def tag(name: str) -> str:
    """A tag as an item row shows it: a link to the Feed view of the items that have it."""
    return f'<a class="tag" href="/feed?tag={name}">{name}</a>'


def test_an_item_shows_its_tags(app: FastAPI, client: Browser) -> None:
    add_items(app, entry("a", tags=("postmortem", "CWE-89")), entry("b"))

    page = client.get("/").text

    assert page.count('<p class="tags">') == 1
    assert f'<p class="tags">{tag("postmortem")} {tag("CWE-89")}</p>' in page


def test_an_item_with_many_tags_shows_the_first_and_counts_the_rest(
    app: FastAPI, client: Browser
) -> None:
    add_items(app, entry(tags=("postmortem", *(f"CWE-{number}" for number in range(100, 109)))))

    page = client.get("/").text

    assert shown_tags(page) == ["postmortem", "CWE-100", "CWE-101", "CWE-102", "CWE-103"]
    assert f'{tag("CWE-103")} <span class="chips-more">+5 more</span></p>' in page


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

    assert f'<p class="tags">{tag("postmortem")}</p>' in page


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
    # And it is no link: the Feed view takes no such tag.
    assert '<span class="tag">&lt;script&gt;alert(1)&lt;/script&gt;</span>' in page
    assert "/feed?tag=" not in page


@pytest.mark.parametrize("name", ["CWE 79", "тег", "a" * 31, "cwe_79", ""])
def test_a_tag_that_the_feed_view_cannot_be_asked_for_is_no_link(
    name: str, app: FastAPI, client: Browser
) -> None:
    add_items(app, entry(tags=(name, "CWE-79")))

    page = client.get("/").text

    assert f'<span class="tag">{name}</span> {tag("CWE-79")}' in page
    assert page.count("/feed?tag=") == 1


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
        'Check that the worker is running. <a href="/sources">Sources</a> says how each of '
        "them is doing.</p>"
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
    for key in "jkomb/":
        assert f'event.key === "{key}"' in script


def test_styles_and_scripts_stay_within_the_budget() -> None:
    static = Path(web.__file__).parent / "static"

    assert sorted(path.name for path in static.iterdir()) == [
        "app.css",
        "app.js",
        "favicon.png",
        "favicon.svg",
    ]
    assert sum(path.stat().st_size for path in static.iterdir()) < 50_000


# The icon

STATIC = Path(web.__file__).parent / "static"
SVG = "{http://www.w3.org/2000/svg}"


def test_every_page_names_its_icon_so_that_a_browser_asks_for_none_at_the_root(
    client: Browser,
) -> None:
    # A browser that finds no icon in a page asks for /favicon.ico, which is no file of
    # the dashboard: a 404, or with the login a way to the page that signs in.
    for path in ("/", "/feed", "/sources", "/vulnerabilities", "/no-such-page"):
        links = Markup(client.get(path).text).all("link")

        assert [link for link in links if link["rel"] == "icon"] == [
            # For a browser that takes no drawing as an icon. The size keeps the others
            # from taking this one for the better of the two.
            {"rel": "icon", "href": "/static/favicon.png", "sizes": "32x32", "type": "image/png"},
            {"rel": "icon", "href": "/static/favicon.svg", "type": "image/svg+xml"},
        ], path


@pytest.mark.parametrize(
    ("name", "kind"), [("favicon.svg", "image/svg+xml"), ("favicon.png", "image/png")]
)
def test_an_icon_is_served_as_what_it_is(client: Browser, name: str, kind: str) -> None:
    response = client.get("/static/" + name)

    assert response.status_code == 200
    assert response.headers["content-type"] == kind
    assert response.headers["cache-control"] == "no-cache"
    assert response.content == (STATIC / name).read_bytes()


def test_the_drawn_icon_is_plain_shapes_with_nothing_to_run_and_nothing_to_fetch() -> None:
    drawing = parse_xml((STATIC / "favicon.svg").read_bytes())

    # The policy that goes with every answer holds for the icon too: a style in it would
    # be refused, and so would anything from another site.
    assert drawing.name == SVG + "svg"
    assert set(drawing.attributes) == {"viewBox"}
    assert drawing.children
    for shape in drawing.children:
        assert shape.name == SVG + "rect"
        assert set(shape.attributes) <= {"x", "y", "width", "height", "rx", "fill"}
        assert re.fullmatch(r"#[0-9a-f]{6}", shape.attributes["fill"])
        assert not shape.content


def test_the_icon_for_a_browser_that_takes_no_drawing_is_a_small_picture() -> None:
    picture = (STATIC / "favicon.png").read_bytes()

    assert picture.startswith(b"\x89PNG\r\n\x1a\n")
    length, kind, width, height, depth, colours = struct.unpack(">I4sIIBB", picture[8:26])
    assert (length, kind) == (13, b"IHDR")
    assert (width, height) == (32, 32)
    # Eight bits for each of red, green, blue and how much shows through: the corners
    # of the icon are round, and what is behind them is the browser's.
    assert (depth, colours) == (8, 6)
    assert len(picture) < 2_000


# Security headers


@pytest.mark.parametrize(
    "path",
    [
        "/",
        "/feed",
        "/feed?q=nginx&unread=1",
        "/feed?page=0",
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
    [
        "/",
        "/feed",
        "/feed?q=nginx",
        "/feed?page=0",
        "/vulnerabilities",
        "/vulnerabilities/CVE-2026-1000",
        "/health",
        "/no-such-page",
    ],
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
    for path in ("/", "/feed", "/feed?unread=1", "/health"):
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


def luminance(colour: str) -> float:
    """How light a colour written as #rrggbb is, as WCAG defines it."""

    def linear(part: int) -> float:
        share = part / 255
        return share / 12.92 if share <= 0.04045 else ((share + 0.055) / 1.055) ** 2.4

    red, green, blue = (int(colour[at : at + 2], 16) for at in (1, 3, 5))
    return 0.2126 * linear(red) + 0.7152 * linear(green) + 0.0722 * linear(blue)


def contrast(one: str, other: str) -> float:
    lighter, darker = sorted((luminance(one), luminance(other)), reverse=True)
    return (lighter + 0.05) / (darker + 0.05)


def test_the_measure_of_contrast_is_the_one_of_wcag() -> None:
    assert contrast("#000000", "#ffffff") == pytest.approx(21)
    assert contrast("#ffffff", "#ffffff") == pytest.approx(1)
    # The grey that is known for meeting 4.5 to 1 on white, and the one next to it that fails.
    assert contrast("#767676", "#ffffff") >= 4.5 > contrast("#777777", "#ffffff")


def test_every_colour_of_text_stands_out_from_what_is_behind_it_in_both_themes(
    client: Browser,
) -> None:
    css = client.get("/static/app.css").text
    themes = re.findall(r":root \{(.*?)\}", css, flags=re.DOTALL)

    assert len(themes) == 2
    for theme in themes:
        colours = dict(re.findall(r"--([a-z]+): (#[0-9a-f]{6});", theme))
        assert set(colours) == {
            "text",
            "muted",
            "background",
            "line",
            "link",
            "visited",
            "warning",
            "mark",
        }
        # Every colour that text has, on the page: 4.5 to 1, which WCAG asks of text at
        # level AA. The check in a browser measures the same on the pages as they are drawn,
        # but a browser tells no script the colour of a link that was visited. The colour of
        # a link is also that of the outline of what is in focus, of the button that sends
        # the filters, behind its text, and the muted one that of the border of a field.
        for name in ("text", "muted", "link", "visited", "warning"):
            assert contrast(colours[name], colours["background"]) >= 4.5, name
        # The text of a reason stands on a mark.
        assert contrast(colours["text"], colours["mark"]) >= 4.5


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


@pytest.mark.parametrize(
    ("mode", "with_hash", "said"),
    [
        ("none", False, ("web starts", "info", "none")),
        ("password", True, ("web starts", "info", "password")),
        # Nothing to sign in with: said where the operator looks first.
        (
            "password",
            False,
            ("no password is set: the dashboard is locked until one is", "warning", None),
        ),
    ],
)
def test_the_server_says_at_its_start_how_it_is_guarded(
    mode: str,
    with_hash: bool,
    said: tuple[str, str, str | None],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("TFA_AUTH_MODE", mode)
    if with_hash:
        monkeypatch.setenv("TFA_PASSWORD_HASH", hash_password("correct horse battery staple").text)
    settings = load_settings()
    migrate(settings)
    monkeypatch.setattr(uvicorn, "run", lambda app, **_options: web.close(app))
    handlers = {number: signal.getsignal(number) for number in (signal.SIGTERM, signal.SIGINT)}
    try:
        with structlog.testing.capture_logs() as logs:
            web.run(settings)
    finally:
        for number, handler in handlers.items():
            signal.signal(number, handler)

    first = logs[0]
    assert (first["event"], first["log_level"], first.get("login")) == said
    assert "base_url" not in first
    assert "argon2" not in repr(logs)


@pytest.mark.parametrize(
    ("written", "understood"),
    [
        ("https://tfa.example.net", "https://tfa.example.net"),
        ("HTTPS://TFA.Example.NET:443/", "https://tfa.example.net"),
        ("http://nas:8000", "http://nas:8000"),
    ],
)
def test_the_server_says_at_its_start_which_address_it_takes_for_its_own(
    written: str, understood: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TFA_AUTH_MODE", "password")
    monkeypatch.setenv("TFA_PASSWORD_HASH", hash_password("correct horse battery staple").text)
    monkeypatch.setenv("TFA_BASE_URL", written)
    settings = load_settings()
    migrate(settings)
    monkeypatch.setattr(uvicorn, "run", lambda app, **_options: web.close(app))
    handlers = {number: signal.getsignal(number) for number in (signal.SIGTERM, signal.SIGINT)}
    try:
        with structlog.testing.capture_logs() as logs:
            web.run(settings)
    finally:
        for number, handler in handlers.items():
            signal.signal(number, handler)

    # As it was understood, which is what a request is compared with.
    assert logs[0] == {
        "event": "web starts",
        "log_level": "info",
        "login": "password",
        "base_url": understood,
    }


@pytest.mark.parametrize(
    ("mode", "said"),
    [
        # How many addresses and names, and not which: the names are those of people.
        ("proxy", {"login": "proxy", "trusted_proxies": 2, "users": 3}),
        ("password", {"login": "password", "trusted_proxies": 2}),
        # Without a login nothing of a proxy is read.
        ("none", {"login": "none"}),
    ],
)
def test_the_server_says_at_its_start_how_much_it_was_told_of_a_proxy(
    mode: str, said: dict[str, object], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TFA_AUTH_MODE", mode)
    monkeypatch.setenv("TFA_PASSWORD_HASH", hash_password("correct horse battery staple").text)
    monkeypatch.setenv("TFA_TRUSTED_PROXIES", "172.18.0.5, 10.0.0.0/8")
    monkeypatch.setenv("TFA_PROXY_USER_HEADER", "Remote-User")
    monkeypatch.setenv("TFA_PROXY_USERS", "alice@example.com, bob@example.com, carol")
    settings = load_settings()
    migrate(settings)
    monkeypatch.setattr(uvicorn, "run", lambda app, **_options: web.close(app))
    handlers = {number: signal.getsignal(number) for number in (signal.SIGTERM, signal.SIGINT)}
    try:
        with structlog.testing.capture_logs() as logs:
            web.run(settings)
    finally:
        for number, handler in handlers.items():
            signal.signal(number, handler)

    assert logs[0] == {"event": "web starts", "log_level": "info", **said}
    for private in ("alice", "bob", "carol", "172.18.0.5", "remote-user"):
        assert private not in repr(logs).lower()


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


# The Feed view


class Form(HTMLParser):
    """The form of the Feed view as a page shows it: what it would send if it were sent as it
    stands, and what each of its lists offers.
    """

    def __init__(self, page: str) -> None:
        super().__init__()
        self.attributes: dict[str, str | None] = {}
        self.values: dict[str, str] = {}
        self.options: dict[str, list[str]] = {}
        # The fields that are named for the reader: by a label for their id, or by the
        # label they stand in.
        self.fields: list[str] = []
        self.labelled: list[str] = []
        self.inside = False
        self.select = ""
        self.label = False
        self.feed(page)
        self.close()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        if tag == "form" and attributes.get("class") == "filters":
            self.inside = True
            self.attributes = attributes
        if not self.inside:
            return
        name = attributes.get("name") or ""
        if tag == "label":
            self.label = True
            self.labelled.append(attributes.get("for") or "")
        elif tag == "input" and attributes.get("type") == "checkbox":
            self.fields.append(name)
            if self.label:
                self.labelled.append(name)
            if "checked" in attributes:
                self.values[name] = attributes.get("value") or ""
        elif tag == "input":
            self.fields.append(attributes.get("id") or "")
            self.values[name] = attributes.get("value") or ""
        elif tag == "select":
            self.fields.append(attributes.get("id") or "")
            self.select = name
            self.options[name] = []
            # Where no option is marked, a browser takes the first, which says "any".
            self.values[name] = ""
        elif tag == "option":
            self.options[self.select].append(attributes.get("value") or "")
            if "selected" in attributes:
                self.values[self.select] = attributes.get("value") or ""

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self.inside = False
        elif tag == "label":
            self.label = False


NOTHING_ASKED = {"q": "", "category": "", "source": "", "tag": "", "from": "", "to": ""}


def leads_to(page: str) -> list[str | None]:
    """Where the links of a page lead, those of its top apart."""
    return [a["href"] for a in Markup(page.split('<main id="main">')[1]).all("a")]


def match_stack(app: FastAPI, *item_paths: str) -> None:
    """Say that stored items match the stack, as the worker would."""
    urls = [f"https://news.example/{item_path}" for item_path in item_paths]
    with app.state.engine.begin() as connection:
        connection.execute(update(Item).where(Item.url.in_(urls)).values(stack=True))


def pager(page: str) -> tuple[str | None, str, str | None]:
    """The way to the newer page, where the page stands, and the way to the older one."""
    block = re.search(r'<nav class="pages" aria-label="Pages">(.*?)</nav>', page, re.DOTALL)
    assert block is not None
    links = {a["rel"]: a["href"] for a in Markup(block[1]).all("a")}
    position = re.search(r"<span>([^<]*)</span>", block[1])
    assert position is not None
    return links.get("prev"), position[1], links.get("next")


def summary(page: str) -> str:
    found = re.search(r'<p class="summary">([^<]*)</p>', page)
    assert found is not None
    return unescape(found[1])


def empty(page: str) -> str:
    """What a page without rows says in their place, with its links as text."""
    found = re.search(r'<p class="empty">(.*?)</p>', page)
    assert found is not None
    return unescape(re.sub(r"<[^>]+>", "", found[1]))


def test_the_feed_view_is_a_complete_page(app: FastAPI, client: Browser) -> None:
    add_items(app, entry("a"))

    response = client.get("/feed")

    assert response.status_code == 200
    assert response.headers["content-type"] == "text/html; charset=utf-8"
    page = response.text
    assert "<title>Feed - Threat Feed Aggregator</title>" in page
    assert "<h1>Feed</h1>" in page
    assert '<script src="/static/app.js" defer></script>' in page
    assert paths(page) == ["a"]


def test_the_feed_lists_items_however_old_newest_first(app: FastAPI, client: Browser) -> None:
    add_items(
        app,
        entry("month", minutes_ago=60 * 24 * 30),
        entry("hour", minutes_ago=60),
        entry("year", minutes_ago=60 * 24 * 400),
        entry("week", minutes_ago=60 * 24 * 7),
    )

    page = client.get("/feed").text

    assert paths(page) == ["hour", "week", "month", "year"]
    assert summary(page) == "4 items. Links open in a new tab."
    assert ">400 d ago</time>" in page


def test_the_score_of_an_item_does_not_move_it_in_the_feed(app: FastAPI, client: Browser) -> None:
    add_items(
        app, entry("a", minutes_ago=30), entry("b", minutes_ago=20), entry("c", minutes_ago=10)
    )
    rank(app, "a", 90, "priority", "official source")
    rank(app, "b", 40, "feed")

    page = client.get("/feed").text

    # One list in the order of time, without the groups of Today.
    assert paths(page) == ["c", "b", "a"]
    assert 'class="group"' not in page
    assert page.count('<ul class="items">') == 1


def test_one_item_is_said_in_the_singular(app: FastAPI, client: Browser) -> None:
    add_items(app, entry("a"))

    assert summary(client.get("/feed").text) == "1 item. Links open in a new tab."


def test_a_row_of_the_feed_shows_what_a_row_of_today_shows(app: FastAPI, client: Browser) -> None:
    add_items(
        app,
        entry(
            "a",
            title="A flaw in Example Server",
            excerpt="Patch now.",
            cves=("CVE-2026-1000", "CVE-2026-2000"),
            tags=("CWE-79",),
            minutes_ago=60 * 24 * 3,
        ),
    )
    rank(app, "a", 80, "priority", "stack: Example Server (title)", "official source")
    in_kev(app, 2000)
    mark(app, "a", read=True, bookmarked=True)
    a = id_of("a")

    feed = client.get("/feed").text

    row = feed.split(f'id="item-{a}"')[1].split("</li>")[0]
    assert f'<li class="item read bookmarked" id="item-{a}">' in feed
    assert '<a href="https://news.example/a" target="_blank" rel="noopener noreferrer">' in row
    assert "cert-example · gov · <time" in row
    assert ">3 d ago</time>" in row
    assert '<p class="item-excerpt">Patch now.</p>' in row
    assert '<span class="score">Score 80</span>' in row
    assert '<span class="reason">stack: Example Server (title)</span>' in row
    assert tag("CWE-79") in row
    # The exploited one first, as everywhere.
    assert row.index("CVE-2026-2000") < row.index("CVE-2026-1000")
    assert '<span class="chip-mark">KEV</span>' in row
    assert ">Mark unread</button>" in row
    assert ">Remove bookmark</button>" in row


def test_everything_from_a_feed_is_text_in_the_feed_view_too(app: FastAPI, client: Browser) -> None:
    add_items(
        app,
        entry(
            "a",
            title="<script>alert(1)</script>",
            excerpt='"><img src=x onerror=alert(2)>',
            tags=("<b>",),
        ),
    )
    rank(app, "a", 5, "feed", "<script>alert(3)</script>")

    page = client.get("/feed").text

    assert "<script>alert" not in page
    assert "<img" not in page
    assert "<b>" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page


def test_every_item_of_a_story_has_a_row_of_its_own_in_the_feed(
    app: FastAPI, client: Browser
) -> None:
    add_items(
        app,
        entry("first", cves=("CVE-2026-1000",), minutes_ago=30),
        entry("second", cves=("CVE-2026-1000",), minutes_ago=20),
        entry("third", cves=("CVE-2026-1000",), minutes_ago=10),
    )
    cluster(app, id_of("first"), "first", "second", "third")
    rank(app, "first", 90, "priority")

    page = client.get("/feed").text

    # The filters pick items, so a row is an item: an unread one is never out of sight
    # under a read one.
    assert paths(page) == ["third", "second", "first"]
    assert also(page) == []
    assert paths(client.get("/").text) == ["first"]


# What scores too low


def test_an_item_below_the_threshold_is_left_out_of_the_feed_and_counted(
    app: FastAPI, client: Browser
) -> None:
    add_items(
        app, entry("a", minutes_ago=10), entry("b", minutes_ago=20), entry("c", minutes_ago=30)
    )
    rank(app, "b", -80, "stored", "muted: webinar")

    page = client.get("/feed").text

    assert paths(page) == ["a", "c"]
    assert summary(page) == (
        "2 items. 1 more is below the feed threshold. Links open in a new tab."
    )


def test_several_items_below_the_threshold_are_said_in_the_plural(
    app: FastAPI, client: Browser
) -> None:
    add_items(app, entry("a"), entry("b"), entry("c"))
    rank(app, "b", 0, "stored")
    rank(app, "c", 0, "stored")

    assert summary(client.get("/feed").text) == (
        "1 item. 2 more are below the feed threshold. Links open in a new tab."
    )


def test_the_items_below_the_threshold_can_be_asked_for(app: FastAPI, client: Browser) -> None:
    add_items(
        app, entry("a", minutes_ago=10), entry("b", minutes_ago=20), entry("c", minutes_ago=30)
    )
    rank(app, "b", -80, "stored", "muted: webinar")

    page = client.get("/feed?low=1").text

    assert paths(page) == ["a", "b", "c"]
    assert summary(page) == "3 items. Links open in a new tab."
    # The row says what it is, and why it scores as it does.
    assert page.count("</time> · below the feed threshold</p>") == 1
    row = page.split(f'id="item-{id_of("b")}"')[1].split("</li>")[0]
    assert "</time> · below the feed threshold</p>" in row
    assert '<span class="score">Score -80</span> <span class="reason">muted: webinar</span>' in row


def test_no_other_page_lists_an_item_below_the_threshold_without_saying_so(
    app: FastAPI, client: Browser
) -> None:
    add_items(app, entry("a", cves=("CVE-2026-1000",)), entry("b", cves=("CVE-2026-1000",)))
    rank(app, "b", 0, "stored")

    today = client.get("/").text
    of_the_cve = client.get("/vulnerabilities/CVE-2026-1000").text

    assert paths(today) == ["a"]
    assert "below the feed threshold" not in today
    # The page of a CVE has every item that names it, and says which of them scores too low.
    assert sorted(paths(of_the_cve)) == ["a", "b"]
    assert of_the_cve.count("</time> · below the feed threshold</p>") == 1


# The filters


def a_feed(app: FastAPI) -> None:
    """Four items that differ in everything the Feed view can be asked for."""
    add_items(
        app,
        entry("gov-tagged", title="Vault flaw", minutes_ago=60, tags=("CWE-79",)),
        entry("gov-old", title="Old advisory", minutes_ago=60 * 24 * 20),
    )
    add_items(
        app,
        entry("news-stack", title="NGINX update", excerpt="Patch now", minutes_ago=120),
        entry("news-low", title="Webinar", minutes_ago=180),
        source=NEWS,
    )
    rank(app, "news-low", -80, "stored")
    match_stack(app, "news-stack")
    mark(app, "gov-tagged", read=True)
    mark(app, "gov-old", bookmarked=True)


@pytest.mark.parametrize(
    ("query", "shown"),
    [
        ("", ["gov-tagged", "news-stack", "gov-old"]),
        ("category=news", ["news-stack"]),
        ("category=gov", ["gov-tagged", "gov-old"]),
        ("source=cert-example", ["gov-tagged", "gov-old"]),
        ("source=news-site", ["news-stack"]),
        ("tag=CWE-79", ["gov-tagged"]),
        ("tag=cwe-79", ["gov-tagged"]),
        ("stack=1", ["news-stack"]),
        ("unread=1", ["news-stack", "gov-old"]),
        ("bookmarked=1", ["gov-old"]),
        ("low=1", ["gov-tagged", "news-stack", "news-low", "gov-old"]),
        ("q=PATCH", ["news-stack"]),
        ("q=flaw+vault", ["gov-tagged"]),
        ("q=%20%20nginx%20%20", ["news-stack"]),
        # NOW is noon of 18 December 2026, in UTC.
        ("from=2026-12-18", ["gov-tagged", "news-stack"]),
        ("to=2026-12-17", ["gov-old"]),
        ("from=2026-11-28&to=2026-11-28", ["gov-old"]),
        ("from=2026-11-29&to=2026-12-17", []),
        ("category=gov&unread=1", ["gov-old"]),
        ("low=1&q=webinar&source=news-site", ["news-low"]),
        # The form sends its empty fields too.
        ("q=&category=&source=&tag=&from=&to=", ["gov-tagged", "news-stack", "gov-old"]),
        ("q=&category=news&source=&tag=&from=&to=&unread=1", ["news-stack"]),
        # A name that is no filter is not read.
        ("utm_source=newsletter&category=news&cve=CVE-2026-1", ["news-stack"]),
    ],
)
def test_the_address_says_what_the_feed_shows(
    query: str, shown: list[str], app: FastAPI, client: Browser
) -> None:
    a_feed(app)

    response = client.get(f"/feed?{query}")

    assert response.status_code == 200
    assert paths(response.text) == shown


def test_the_form_asks_the_feed_view_itself_and_names_every_field(
    app: FastAPI, client: Browser
) -> None:
    a_feed(app)

    page = client.get("/feed").text
    form = Form(page)

    # Sent by reading an address, so that what is asked for can be linked and gone back to.
    assert '<form class="filters" method="get" action="/feed" role="search">' in page
    assert form.attributes == {
        "class": "filters",
        "method": "get",
        "action": "/feed",
        "role": "search",
    }
    assert form.fields == [
        "q", "category", "source", "tag", "from", "to", "stack", "unread", "bookmarked", "low"
    ]  # fmt: skip
    # Each has a label of its own.
    assert sorted(form.fields) == sorted(name for name in form.labelled if name)
    assert '<button type="submit">Show</button>' in page


def test_a_form_that_was_not_filled_in_asks_for_nothing(app: FastAPI, client: Browser) -> None:
    a_feed(app)

    page = client.get("/feed").text

    assert Form(page).values == NOTHING_ASKED
    # The filters are folded away, and there is nothing to clear.
    assert "<details>" in page
    assert "<details open>" not in page
    assert ">Clear</a>" not in page


def test_the_form_shows_what_the_address_asks_for(app: FastAPI, client: Browser) -> None:
    a_feed(app)

    page = client.get(
        "/feed?q=NGINX++update&category=news&source=news-site&tag=cwe-79"
        "&from=2026-12-01&to=2026-12-18&stack=1&unread=1&bookmarked=1&low=1&page=1"
    ).text

    assert Form(page).values == {
        "q": "NGINX update",
        "category": "news",
        "source": "news-site",
        "tag": "cwe-79",
        "from": "2026-12-01",
        "to": "2026-12-18",
        "stack": "1",
        "unread": "1",
        "bookmarked": "1",
        "low": "1",
    }
    assert "<details open>" in page
    assert '<a href="/feed">Clear</a>' in page


@pytest.mark.parametrize(
    ("query", "open_"),
    [
        ("q=nginx", False),
        ("page=1", False),
        # Another page of the whole feed, or of a search, is no filter.
        ("page=2", False),
        ("q=nginx&page=3", False),
        ("category=news", True),
        ("source=news-site", True),
        ("tag=CWE-79", True),
        ("from=2026-12-01", True),
        ("to=2026-12-01", True),
        ("stack=1", True),
        ("unread=1", True),
        ("bookmarked=1", True),
        ("low=1", True),
        ("q=nginx&unread=1", True),
    ],
)
def test_the_filters_are_unfolded_where_one_of_them_is_set(
    query: str, open_: bool, app: FastAPI, client: Browser
) -> None:
    a_feed(app)

    page = client.get(f"/feed?{query}").text

    assert ("<details open>" in page) is open_
    assert ("<details>" in page) is not open_
    # A search alone is a filter too: there is something to clear.
    assert ('<a href="/feed">Clear</a>' in page) is (query not in ("page=1", "page=2"))


@pytest.mark.parametrize("box", ["stack", "unread", "bookmarked", "low"])
def test_a_box_that_was_ticked_is_shown_ticked_and_no_other(
    box: str, app: FastAPI, client: Browser
) -> None:
    a_feed(app)

    page = client.get(f"/feed?{box}=1").text

    assert Form(page).values == {**NOTHING_ASKED, box: "1"}


def test_the_search_field_takes_as_much_as_the_view_reads(app: FastAPI, client: Browser) -> None:
    page = client.get("/feed?q=nginx").text

    assert (
        '<input type="search" id="q" name="q" value="nginx" maxlength="100" autocomplete="off">'
    ) in page
    assert client.get("/feed?q=" + "a" * 100).status_code == 200
    assert client.get("/feed?q=" + "a" * 101).status_code == 400
    assert ' id="tag" name="tag" value="" maxlength="30"' in page
    assert client.get("/feed?tag=" + "a" * 30).status_code == 200
    assert client.get("/feed?tag=" + "a" * 31).status_code == 400


def test_what_was_searched_for_is_shown_as_text(app: FastAPI, client: Browser) -> None:
    hostile = '"><script>alert(1)</script><img src=x onerror=alert(2)>'

    page = client.get("/feed?q=" + quote(hostile)).text

    assert "<script>alert" not in page
    assert "<img" not in page
    assert Form(page).values["q"] == hostile


def test_the_lists_offer_the_categories_and_the_sources_that_items_have(
    app: FastAPI, client: Browser
) -> None:
    a_feed(app)

    form = Form(client.get("/feed").text)

    # "Any" first, and then each once, in the order of the alphabet.
    assert form.options == {
        "category": ["", "gov", "news"],
        "source": ["", "cert-example", "news-site"],
    }


def test_a_list_also_offers_what_was_asked_for_and_no_item_has(
    app: FastAPI, client: Browser
) -> None:
    a_feed(app)

    page = client.get("/feed?category=vendor&source=a-source-that-is-gone").text
    form = Form(page)

    # Or the list would show "any" while the view shows nothing.
    assert form.options == {
        "category": ["", "gov", "news", "vendor"],
        "source": ["", "a-source-that-is-gone", "cert-example", "news-site"],
    }
    assert (form.values["category"], form.values["source"]) == ("vendor", "a-source-that-is-gone")
    assert paths(page) == []


def test_before_anything_is_stored_the_lists_offer_nothing(client: Browser) -> None:
    form = Form(client.get("/feed").text)

    assert form.options == {"category": [""], "source": [""]}


@pytest.mark.parametrize(
    "query",
    [
        "page=0",
        "page=-1",
        "page=two",
        "page=1000000",
        "category=nope",
        "category=vuln-data",
        "source=UPPER",
        "source=a_b",
        "source=" + "a" * 65,
        "tag=%3Cb%3E",
        "tag=CWE%2079",
        "from=2026-13-01",
        "from=18.12.2026",
        "to=yesterday",
        "to=2026-12-18T12:00",
        "stack=yes",
        "unread=0",
        "bookmarked=true",
        "low=on",
        "q=" + "a" * 101,
        # A name twice: which value counts depends on who reads the address.
        "page=1&page=2",
        "q=a&q=b",
        "category=news&category=news",
        "unread=1&unread=1",
        # One mistake is enough, wherever it stands.
        "category=news&q=nginx&page=x",
    ],
)
def test_an_address_that_asks_for_what_the_view_does_not_have_is_refused(
    query: str, app: FastAPI, client: Browser
) -> None:
    a_feed(app)

    answer = client.get(f"/feed?{query}")

    assert answer.status_code == 400
    assert answer.headers["content-type"] == "text/html; charset=utf-8"
    assert "<title>Bad request - Threat Feed Aggregator</title>" in answer.text
    assert "This address asks for something that the dashboard does not have." in answer.text
    assert paths(answer.text) == []
    assert 'class="filters"' not in answer.text


def test_a_refused_address_is_not_repeated(client: Browser) -> None:
    answer = client.get("/feed?page=%3Cscript%3Ealert(1)%3C/script%3E&tag=%3Cimg%20onerror=x%3E")

    assert answer.status_code == 400
    assert "alert" not in answer.text
    assert "onerror" not in answer.text


def test_a_refused_address_asks_nothing_of_the_database() -> None:
    # Without a migrated database a page fails. A refusal does not get that far.
    app = web.create_app(load_settings())
    try:
        client = Browser(app, show_errors_as_pages=True)
        assert client.get("/feed").status_code == 500
        assert client.get("/feed?page=0").status_code == 400
    finally:
        app.state.engine.dispose()


def test_a_search_that_fails_does_not_reach_the_log(capsys: pytest.CaptureFixture[str]) -> None:
    # Without a migrated database the search fails. The server logs the error, and the
    # error says what failed without what was searched for.
    settings = load_settings()
    configure_logging(settings, "web")
    app = web.create_app(settings)
    # Named here, and not in the line that fails: a traceback quotes that line.
    address = "/feed?q=what-was-searched-for&tag=a-tag-asked-for"
    try:
        with pytest.raises(OperationalError) as failure:
            Browser(app).get(address)
        logging.getLogger("uvicorn.error").error(
            "Exception in ASGI application", exc_info=failure.value
        )
    finally:
        app.state.engine.dispose()

    logged = capsys.readouterr().err
    assert "no such table: items" in logged
    assert "what-was-searched-for" not in logged
    assert "a-tag-asked-for" not in logged


# Pages


def many(app: FastAPI, number: int, source: Source = CERT) -> None:
    """Store that many items, called by their age in minutes."""
    add_items(app, *(entry(str(age), minutes_ago=age) for age in range(number)), source=source)


def test_a_long_feed_comes_in_pages_of_fifty(app: FastAPI, client: Browser) -> None:
    many(app, 120)

    first = client.get("/feed").text
    second = client.get("/feed?page=2").text
    third = client.get("/feed?page=3").text

    assert paths(first) == [str(age) for age in range(50)]
    assert paths(second) == [str(age) for age in range(50, 100)]
    assert paths(third) == [str(age) for age in range(100, 120)]
    assert summary(first) == "Items 1 to 50 of 120. Links open in a new tab."
    assert summary(second) == "Items 51 to 100 of 120. Links open in a new tab."
    assert summary(third) == "Items 101 to 120 of 120. Links open in a new tab."
    assert pager(first) == (None, "Page 1 of 3", "/feed?page=2")
    # The first page is the address without a page.
    assert pager(second) == ("/feed", "Page 2 of 3", "/feed?page=3")
    assert pager(third) == ("/feed?page=2", "Page 3 of 3", None)


def test_a_feed_of_one_page_has_no_other_to_lead_to(app: FastAPI, client: Browser) -> None:
    many(app, 50)

    page = client.get("/feed").text

    assert len(paths(page)) == 50
    assert summary(page) == "50 items. Links open in a new tab."
    assert 'class="pages"' not in page


def test_one_item_more_makes_a_second_page(app: FastAPI, client: Browser) -> None:
    many(app, 51)

    first = client.get("/feed").text
    second = client.get("/feed?page=2").text

    assert pager(first) == (None, "Page 1 of 2", "/feed?page=2")
    assert paths(second) == ["50"]
    assert summary(second) == "Item 51 of 51. Links open in a new tab."
    assert pager(second) == ("/feed", "Page 2 of 2", None)


def test_the_other_pages_of_a_view_keep_what_it_was_asked_for(
    app: FastAPI, client: Browser
) -> None:
    many(app, 120)
    add_items(app, entry("other", minutes_ago=1), source=NEWS)
    rank(app, "7", 0, "stored")

    asked = "q=TITLE++excerpt&category=gov&source=cert-example&from=2026-12-01&unread=1&low=1"
    page = client.get(f"/feed?{asked}&page=2").text

    kept = "q=TITLE+excerpt&category=gov&source=cert-example&from=2026-12-01&unread=1&low=1"
    assert pager(page) == (f"/feed?{kept}", "Page 2 of 3", f"/feed?{kept}&page=3")
    assert paths(page) == [str(age) for age in range(50, 100)]


def test_what_is_below_the_threshold_is_counted_on_every_page(
    app: FastAPI, client: Browser
) -> None:
    many(app, 60)
    rank(app, "3", 0, "stored")
    rank(app, "55", 0, "stored")

    second = client.get("/feed?page=2").text

    assert summary(second) == (
        "Items 51 to 58 of 58. 2 more are below the feed threshold. Links open in a new tab."
    )


def test_a_page_past_the_end_says_so_and_leads_to_the_first(app: FastAPI, client: Browser) -> None:
    many(app, 60)

    response = client.get("/feed?category=gov&page=3")
    page = response.text

    assert response.status_code == 200
    assert paths(page) == []
    assert empty(page) == "This page is past the end of the list. First page"
    assert '<a href="/feed?category=gov">First page</a>' in page
    assert 'class="pages"' not in page
    # The form keeps what was asked for.
    assert Form(page).values == {**NOTHING_ASKED, "category": "gov"}


def test_a_link_to_another_page_writes_a_search_so_that_it_stays_one_value(
    app: FastAPI, client: Browser
) -> None:
    add_items(
        app,
        *(entry(str(age), title="a&page=9 #x <b> Фішинг", minutes_ago=age) for age in range(60)),
    )

    page = client.get("/feed?q=" + quote("a&page=9 #x <b> фішинг")).text

    _newer, position, older = pager(page)
    assert position == "Page 1 of 2"
    assert older is not None
    assert dict(parse_qsl(older.partition("?")[2])) == {"q": "a&page=9 #x <b> фішинг", "page": "2"}
    assert "<b>" not in page
    assert paths(client.get(older).text) == [str(age) for age in range(50, 60)]


# A feed without rows


def test_before_the_first_poll_the_feed_view_says_what_to_expect(client: Browser) -> None:
    page = client.get("/feed").text

    assert empty(page) == (
        "No source has been read yet. The worker reads the sources soon after it starts."
    )
    assert 'class="summary"' not in page
    assert 'class="items"' not in page
    # The form is there all the same.
    assert Form(page).values == NOTHING_ASKED


def test_a_feed_without_items_says_so(app: FastAPI, client: Browser) -> None:
    sources_read(app)

    assert empty(client.get("/feed").text) == "No items are stored."
    # Whatever is asked for: that nothing is stored is why nothing matches.
    assert empty(client.get("/feed?q=nginx&low=1").text) == "No items are stored."


def test_a_feed_whose_items_all_score_too_low_says_so(app: FastAPI, client: Browser) -> None:
    add_items(app, entry("a"), entry("b"))
    rank(app, "a", 0, "stored")
    rank(app, "b", 0, "stored")

    page = client.get("/feed").text

    assert empty(page) == (
        "Nothing above the feed threshold: 2 items score too low to be shown. Show them"
    )
    # The page is no dead end: it leads to the view that shows them.
    assert '<a href="/feed?low=1">Show them</a>' in page
    assert sorted(paths(client.get("/feed?low=1").text)) == ["a", "b"]


def test_filters_that_nothing_matches_say_so(app: FastAPI, client: Browser) -> None:
    a_feed(app)

    page = client.get("/feed?q=kubernetes").text

    assert paths(page) == []
    assert empty(page) == "No item matches."
    assert 'class="summary"' not in page
    # Nothing to lead to but the whole feed.
    assert leads_to(page) == ["/feed"]
    assert '<a href="/feed">Clear</a>' in page


def test_filters_that_only_items_below_the_threshold_match_say_so(
    app: FastAPI, client: Browser
) -> None:
    a_feed(app)

    page = client.get("/feed?q=webinar&source=news-site&page=4").text

    assert empty(page) == (
        "Nothing above the feed threshold matches: 1 item scores too low to be shown. Show them"
    )
    # With what was asked for, from its first page.
    assert leads_to(page) == ["/feed", "/feed?q=webinar&source=news-site&low=1"]
    assert paths(client.get("/feed?q=webinar&source=news-site&low=1").text) == ["news-low"]


def test_a_range_that_ends_before_it_starts_says_so(app: FastAPI, client: Browser) -> None:
    a_feed(app)

    page = client.get("/feed?from=2026-12-18&to=2026-12-01").text

    assert paths(page) == []
    assert empty(page) == "The range ends before it starts."
    assert leads_to(page) == ["/feed"]
    assert Form(page).values == {**NOTHING_ASKED, "from": "2026-12-18", "to": "2026-12-01"}


def test_one_day_without_items_is_no_range_that_ends_before_it_starts(
    app: FastAPI, client: Browser
) -> None:
    a_feed(app)

    page = client.get("/feed?from=2026-12-01&to=2026-12-01").text

    assert empty(page) == "No item matches."


def test_before_the_first_poll_a_filtered_view_says_what_to_expect_too(client: Browser) -> None:
    # That no source was read is why nothing matches, whatever was asked for.
    page = client.get("/feed?q=nginx&unread=1").text

    assert empty(page) == (
        "No source has been read yet. The worker reads the sources soon after it starts."
    )


def test_stale_data_is_pointed_out_in_the_feed_view_too(app: FastAPI, client: Browser) -> None:
    add_items(app, entry("a"))
    sources_read(app, hours_ago=30)

    page = client.get("/feed").text

    assert (
        '<p class="notice" role="status">No source has been read for 30 hours. '
        'Check that the worker is running. <a href="/sources">Sources</a> says how each of '
        "them is doing.</p>"
    ) in page
    assert paths(page) == ["a"]


def test_the_feed_view_says_that_days_are_counted_in_utc(client: Browser) -> None:
    assert "Days are counted in UTC." in client.get("/feed").text


def test_the_feed_view_says_how_long_an_item_is_kept(client: Browser) -> None:
    # Next to the days to pick: a range from before that time finds bookmarked items only.
    assert (
        "Days are counted in UTC. An item is kept for 180 days, "
        "and a bookmarked one for as long as it is bookmarked."
    ) in client.get("/feed").text


# Marking from the Feed view


def test_the_rows_of_the_feed_lead_back_to_the_view_as_it_was_asked_for(
    app: FastAPI, client: Browser
) -> None:
    many(app, 60)
    a = id_of("55")

    plain = client.get("/feed").text
    asked = client.get("/feed?q=TITLE++excerpt&unread=1&category=gov&page=2").text

    # The form names the view and what it was asked for, and not an address.
    assert [form["action"] for form in Markup(state_forms(plain, "5")).all("form")] == [
        f"/items/{id_of('5')}/read?view=feed",
        f"/items/{id_of('5')}/bookmark?view=feed",
    ]
    back = "view=feed&q=TITLE+excerpt&category=gov&unread=1&page=2"
    assert [form["action"] for form in Markup(state_forms(asked, "55")).all("form")] == [
        f"/items/{a}/read?{back}",
        f"/items/{a}/bookmark?{back}",
    ]


def test_a_request_from_the_feed_view_leads_back_to_it(app: FastAPI, client: Browser) -> None:
    add_items(app, entry("a"))
    a = id_of("a")

    plain = client.post(f"/items/{a}/read?view=feed")
    asked = client.post(
        f"/items/{a}/bookmark?view=feed&q=nginx+ingress&category=gov&unread=1&page=2"
    )

    assert plain.status_code == asked.status_code == 303
    assert plain.headers["location"] == f"/feed#item-{a}"
    assert asked.headers["location"] == (
        f"/feed?q=nginx+ingress&category=gov&unread=1&page=2#item-{a}"
    )
    assert marked(app) == {"a": (True, True)}


def test_the_way_back_to_the_feed_view_is_written_anew(app: FastAPI, client: Browser) -> None:
    add_items(app, entry("a"))
    a = id_of("a")

    answer = client.post(
        f"/items/{a}/read?page=2&unread=1&next=https://attacker.example/&view=feed"
        "&category=gov&q=%20a%20%20b%20&x=//attacker.example&source=&cve=CVE-2026-1000"
    )

    # From what was read, in the order the view writes it: a name that is no filter is not
    # in it, and neither is a value as it was sent.
    assert answer.headers["location"] == f"/feed?q=a+b&category=gov&unread=1&page=2#item-{a}"
    assert marked(app) == {"a": (True, False)}


@pytest.mark.parametrize(
    "query",
    [
        "view=feed&q=//attacker.example/",
        "view=feed&q=https://attacker.example/%5C%0d%0aSet-Cookie:%20a=b",
        "view=feed&q=%23x%3Fy%26view%3Dtoday",
        "view=feed&tag=a&q=%2F%2F%5C%5C",
    ],
)
def test_what_was_searched_for_cannot_lead_anywhere_else(
    query: str, app: FastAPI, client: Browser
) -> None:
    add_items(app, entry("a"))
    a = id_of("a")

    location = client.post(f"/items/{a}/read?{query}").headers["location"]

    # One path of the dashboard, then the filters as values, then the row.
    assert location.startswith("/feed?")
    assert location.endswith(f"#item-{a}")
    written = location.removeprefix("/feed?").removesuffix(f"#item-{a}")
    assert set(written) <= set(
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789%+=&-._~"
    )
    assert client.get(location.partition("#")[0]).status_code == 200


@pytest.mark.parametrize(
    "query",
    [
        "view=feed&page=0",
        "view=feed&category=nope",
        "view=feed&source=//attacker.example",
        "view=feed&tag=%3Cscript%3E",
        "view=feed&from=tomorrow",
        "view=feed&unread=yes",
        "view=feed&q=" + "a" * 101,
        "view=feed&category=news&category=gov",
    ],
)
def test_a_way_back_that_the_feed_view_would_refuse_is_the_plain_view(
    query: str, app: FastAPI, client: Browser
) -> None:
    add_items(app, entry("a"))
    a = id_of("a")

    answer = client.post(f"/items/{a}/read?{query}")

    # The item is marked all the same: the way back is not what the request is for.
    assert answer.status_code == 303
    assert answer.headers["location"] == f"/feed#item-{a}"
    assert marked(app) == {"a": (True, False)}


@pytest.mark.parametrize(
    "query",
    [
        "view=today&category=news",
        "view=FEED&category=news",
        "view=feed%20&category=news",
        "view=/feed&category=news",
        "view=&category=news",
        "view=feed&view=feed&category=news",
        "view=feed&view=today",
        "category=news&page=2",
    ],
)
def test_only_the_feed_view_by_its_name_is_led_back_to(
    query: str, app: FastAPI, client: Browser
) -> None:
    add_items(app, entry("a"))
    a = id_of("a")

    answer = client.post(f"/items/{a}/read?{query}")

    assert answer.headers["location"] == f"/#item-{a}"


def test_the_view_that_a_request_names_counts_before_a_cve(app: FastAPI, client: Browser) -> None:
    add_items(app, entry("a", cves=("CVE-2026-1000",)))
    a = id_of("a")

    answer = client.post(f"/items/{a}/read?view=feed&cve=CVE-2026-1000")

    assert answer.headers["location"] == f"/feed#item-{a}"


def test_an_item_marked_from_the_feed_view_is_shown_as_marked_there(
    app: FastAPI, client: Browser
) -> None:
    add_items(app, entry("a"), entry("b"))
    a = id_of("a")

    location = client.post(f"/items/{a}/read?view=feed").headers["location"]
    page = client.get(location.partition("#")[0]).text

    assert f'<li class="item read" id="item-{a}">' in page
    assert f'<li class="item" id="item-{id_of("b")}">' in page
    # And it is gone from the unread ones.
    assert len(paths(client.get("/feed?unread=1").text)) == 1


# The keys of the Feed view


def test_the_feed_view_offers_its_keys_and_one_for_the_search(
    app: FastAPI, client: Browser
) -> None:
    add_items(app, entry())

    page = client.get("/feed").text

    assert (
        '<p class="keys" id="keys" hidden>Keys: <kbd>j</kbd> next, <kbd>k</kbd> previous, '
        "<kbd>o</kbd> open, <kbd>m</kbd> read or unread, <kbd>b</kbd> bookmark, "
        "<kbd>/</kbd> search.</p>"
    ) in page


def test_the_key_for_the_search_goes_to_the_field_of_the_page(client: Browser) -> None:
    script = client.get("/static/app.js").text

    assert 'document.getElementById("q")' in script
    assert '<input type="search" id="q"' in client.get("/feed").text


# The login

PHRASE = "correct horse battery staple"
SESSION = "tfa_session"
# Every page of the dashboard and the address of none.
PAGES = ("/", "/feed", "/feed?q=ransomware", "/vulnerabilities", "/vulnerabilities/CVE-2026-1000")
ELSEWHERE = ("/no-such-page", "/items", "/login/", "//login", "/logout", "/favicon.ico", "/docs")
DAY = timedelta(days=1)


@pytest.fixture(scope="module")
def known() -> str:
    """The hash of the phrase, as `tfa hash-password` makes it."""
    return hash_password(PHRASE).text


class Clock:
    """A clock that a test sets."""

    def __init__(self) -> None:
        self.now = NOW

    def __call__(self) -> datetime:
        return self.now


@pytest.fixture
def clock() -> Clock:
    return Clock()


class Timer:
    """A timer that a test sets, in seconds: what the limits on attempts go by."""

    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def timer() -> Timer:
    return Timer()


def guarded_app(clock: Clock, timer: Timer | None = None) -> FastAPI:
    settings = load_settings()
    migrate(settings)
    return web.create_app(settings, clock=clock, timer=timer or Timer())


@pytest.fixture
def guarded(
    known: str, clock: Clock, timer: Timer, monkeypatch: pytest.MonkeyPatch
) -> Iterator[FastAPI]:
    """The dashboard with its login on and a password set."""
    monkeypatch.setenv("TFA_AUTH_MODE", "password")
    monkeypatch.setenv("TFA_PASSWORD_HASH", known)
    app = guarded_app(clock, timer)
    yield app
    web.close(app)


@pytest.fixture
def locked(clock: Clock, monkeypatch: pytest.MonkeyPatch) -> Iterator[FastAPI]:
    """The dashboard with its login on and no password: an image that is run with nothing
    set, or an install from before the login.
    """
    monkeypatch.setenv("TFA_AUTH_MODE", "password")
    app = guarded_app(clock)
    yield app
    web.close(app)


@pytest.fixture
def visitor(guarded: FastAPI) -> Browser:
    """A browser that has not signed in."""
    return Browser(guarded)


def sign_in(browser: Browser, phrase: str = PHRASE) -> httpx.Response:
    return browser.post("/login", form={"password": phrase})


@pytest.fixture
def reader(guarded: FastAPI) -> Browser:
    """A browser that has signed in."""
    browser = Browser(guarded)
    assert sign_in(browser).status_code == 303
    return browser


def sessions_of(app: FastAPI) -> list[tuple[str, datetime, datetime]]:
    with app.state.engine.connect() as connection:
        rows = connection.execute(select(LoginSession).order_by(LoginSession.created_at))
        return [(row.id_hash, row.created_at, row.seen_at) for row in rows]


# Without a login


def test_without_a_login_there_is_no_page_to_sign_in_on(client: Browser) -> None:
    assert client.get("/login").status_code == 404
    assert sign_in(client).status_code == 404
    assert client.post("/logout").status_code == 404
    assert client.cookies == {}
    assert "Sign out" not in client.get("/").text


# Locked


@pytest.mark.parametrize("path", [*PAGES, *ELSEWHERE, "/login"])
def test_without_a_password_every_page_says_how_to_set_one(locked: FastAPI, path: str) -> None:
    add_items(locked, entry("a", title="A story that is stored"))
    browser = Browser(locked)

    answer = browser.get(path)

    assert answer.status_code == 503
    assert "<h1>The dashboard is locked</h1>" in answer.text
    assert "No password is set for it." in answer.text
    # Both ways on: a password, or no login for a dashboard that only this machine reaches.
    assert "<code>docker compose run --rm web tfa hash-password</code>" in answer.text
    assert "<code>TFA_AUTH_MODE=none</code>" in answer.text
    assert "<code>docker compose up -d</code>" in answer.text
    # Nothing of what is stored, and no way further in.
    assert "A story that is stored" not in answer.text
    assert 'aria-label="Views"' not in answer.text
    assert "Sign out" not in answer.text
    assert "<form" not in answer.text
    for name, value in SECURITY_HEADERS.items():
        assert answer.headers[name] == value
    assert answer.headers["cache-control"] == "no-store"


def test_without_a_password_no_button_does_anything(locked: FastAPI) -> None:
    add_items(locked, entry("a"))
    browser = Browser(locked)
    item = item_id("https://news.example/a")

    for address in (f"/items/{item}/read", "/today/read?at=1&last=1", "/logout"):
        assert browser.post(address).status_code == 503
    assert sign_in(browser).status_code == 503

    with locked.state.engine.connect() as connection:
        assert load_states(connection, [item]) == {}
    assert sessions_of(locked) == []
    assert browser.cookies == {}


def test_a_locked_dashboard_is_healthy_and_serves_its_style(locked: FastAPI) -> None:
    # Or the container would be started again and again, and the page would be bare.
    browser = Browser(locked)

    assert browser.get("/health").text == "ok\n"
    assert browser.get("/static/app.css").status_code == 200


# Signed out


@pytest.mark.parametrize("path", [*PAGES, *ELSEWHERE])
@pytest.mark.parametrize("method", ["GET", "HEAD"])
def test_a_page_leads_to_the_login_while_nobody_is_signed_in(
    guarded: FastAPI, visitor: Browser, method: str, path: str
) -> None:
    add_items(guarded, entry("a", title="A story that is stored", cves=("CVE-2026-1000",)))

    answer = visitor.request(method, path)

    # The same answer whether the address has a page or not.
    assert answer.status_code == 303
    assert answer.headers["location"] == "/login"
    assert answer.text == ""
    for name, value in SECURITY_HEADERS.items():
        assert answer.headers[name] == value
    assert answer.headers["cache-control"] == "no-store"


def test_a_button_does_nothing_while_nobody_is_signed_in(
    guarded: FastAPI, visitor: Browser
) -> None:
    add_items(guarded, entry("a"))
    item = item_id("https://news.example/a")

    for address in (
        f"/items/{item}/read",
        f"/items/{item}/bookmark",
        "/today/read?at=1&last=1",
        "/logout",
        "/no-such-page",
    ):
        answer = visitor.post(address)

        # No redirect: the script takes one for the sign that a change was made.
        assert answer.status_code == 401
        assert "<h1>You are signed out</h1>" in answer.text
        assert '<a href="/login">Sign in</a>' in answer.text
        assert 'aria-label="Views"' not in answer.text
    with guarded.state.engine.connect() as connection:
        assert load_states(connection, [item]) == {}


@pytest.mark.parametrize(
    "path",
    ["/health", "/static/app.css", "/static/app.js", "/static/favicon.svg", "/static/favicon.png"],
)
def test_what_is_no_secret_needs_no_session(visitor: Browser, path: str) -> None:
    assert visitor.get(path).status_code == 200


@pytest.mark.parametrize(
    ("path", "status"),
    [
        # Under the open folder and no file of it, as it arrives once it is decoded:
        # /static/../feed. The static files answer, and they have no such file.
        ("/static/..%2Ffeed", 404),
        ("/static/%2E%2E/feed", 404),
        # Names that only begin like an open one.
        ("/static", 303),
        ("/staticx/app.css", 303),
        ("/health/", 303),
        ("/healthy", 303),
        ("/login/", 303),
        ("/login/x", 303),
        ("/loginx", 303),
    ],
)
def test_only_those_addresses_themselves_are_open(
    guarded: FastAPI, visitor: Browser, path: str, status: int
) -> None:
    add_items(guarded, entry("a", title="A story that is stored"))

    answer = visitor.get(path)

    assert answer.status_code == status
    assert "A story that is stored" not in answer.text


def test_the_login_page_asks_for_the_password_and_nothing_else(visitor: Browser) -> None:
    answer = visitor.get("/login")

    assert answer.status_code == 200
    page = answer.text
    assert "<title>Sign in - Threat Feed Aggregator</title>" in page
    assert "<h1>Sign in</h1>" in page
    assert '<form class="login" method="post" action="/login">' in page
    assert (
        '<input type="password" id="password" name="password" '
        'autocomplete="current-password" required autofocus>'
    ) in page
    assert '<label for="password">Password</label>' in page
    assert '<button type="submit">Sign in</button>' in page
    assert page.count("<input") == 1
    # No way further in, and nothing said that was not asked.
    assert 'aria-label="Views"' not in page
    assert "Sign out" not in page
    assert 'role="alert"' not in page
    for name, value in SECURITY_HEADERS.items():
        assert answer.headers[name] == value
    assert answer.headers["cache-control"] == "no-store"
    assert "set-cookie" not in answer.headers


def test_the_login_page_has_nothing_inline(visitor: Browser) -> None:
    page = visitor.get("/login").text

    assert "<style" not in page
    assert "style=" not in page
    assert "<script" not in page
    assert not re.search(r"\son[a-z]+=", page)


# Signing in


def test_the_right_password_starts_a_session_and_leads_to_today(
    guarded: FastAPI, visitor: Browser
) -> None:
    add_items(guarded, entry("a", title="A story that is stored"))

    answer = sign_in(visitor)

    assert answer.status_code == 303
    assert answer.headers["location"] == "/"
    cookie = answer.headers["set-cookie"]
    name, _, rest = cookie.partition("=")
    value, *attributes = rest.split("; ")
    assert name == SESSION
    assert re.fullmatch("[A-Za-z0-9_-]{43}", value)
    # Out of reach of a script, never sent with a request that another site started, and
    # kept for as long as a session can live. Not marked secure: this is plain HTTP.
    assert sorted(attributes) == ["HttpOnly", "Max-Age=2592000", "Path=/", "SameSite=strict"]
    assert len(sessions_of(guarded)) == 1
    assert "A story that is stored" in visitor.get("/").text


@pytest.mark.parametrize("path", PAGES)
def test_every_page_is_there_for_who_is_signed_in(
    guarded: FastAPI, reader: Browser, path: str
) -> None:
    add_items(guarded, entry("a", cves=("CVE-2026-1000",)))

    answer = reader.get(path)

    assert answer.status_code == 200
    # And each has the button that signs out.
    assert (
        '<form class="sign-out" method="post" action="/logout">'
        '<button type="submit">Sign out</button></form>'
    ) in answer.text


def test_a_button_works_for_who_is_signed_in(guarded: FastAPI, reader: Browser) -> None:
    add_items(guarded, entry("a"))
    item = item_id("https://news.example/a")

    assert reader.post(f"/items/{item}/read").status_code == 303

    with guarded.state.engine.connect() as connection:
        assert load_states(connection, [item])[item].read is True


@pytest.mark.parametrize("phrase", ["", "wrong", PHRASE + " ", PHRASE.upper(), PHRASE[:-1]])
def test_a_wrong_password_starts_nothing(guarded: FastAPI, visitor: Browser, phrase: str) -> None:
    answer = sign_in(visitor, phrase)

    assert answer.status_code == 401
    assert '<p class="notice" role="alert">That is not the password.</p>' in answer.text
    # The form again, without what was typed.
    assert '<form class="login" method="post" action="/login">' in answer.text
    assert 'value="' not in answer.text
    assert "set-cookie" not in answer.headers
    assert sessions_of(guarded) == []
    assert visitor.get("/").status_code == 303


@pytest.mark.parametrize(
    "phrase",
    [
        " leading and trailing ",
        "plus + and & and = and % and ;",
        "\u043f\u0430\u0440\u043e\u043b\u044c \u0437 \u043b\u0456\u0442\u0435\u0440",
        "caf\u00e9 au lait, deux",
        "\U0001f511" * 12,
    ],
)
def test_a_password_reaches_the_check_as_it_was_typed(
    phrase: str, clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TFA_AUTH_MODE", "password")
    monkeypatch.setenv("TFA_PASSWORD_HASH", hash_password(phrase).text)
    app = guarded_app(clock)
    try:
        browser = Browser(app)

        assert sign_in(browser, phrase + "x").status_code == 401
        assert sign_in(browser, phrase).status_code == 303
    finally:
        web.close(app)


def test_each_login_gives_a_new_id_and_takes_over_none(guarded: FastAPI, visitor: Browser) -> None:
    # An id that someone else put into the browser beforehand, to use it afterwards.
    planted = "A" * 43
    visitor.cookies[SESSION] = planted

    sign_in(visitor)
    first = visitor.cookies[SESSION]
    sign_in(visitor)
    second = visitor.cookies[SESSION]

    assert len({planted, first, second}) == 3
    stranger = Browser(guarded)
    stranger.cookies[SESSION] = planted
    assert stranger.get("/").status_code == 303
    # Both logins hold: two browsers, or one that signed in twice.
    stranger.cookies[SESSION] = first
    assert stranger.get("/").status_code == 200
    assert visitor.get("/").status_code == 200


def test_who_is_signed_in_is_led_past_the_login_page(reader: Browser) -> None:
    answer = reader.get("/login")

    assert answer.status_code == 303
    assert answer.headers["location"] == "/"


@pytest.mark.parametrize(
    "says",
    [{"sec-fetch-site": "cross-site"}, {"sec-fetch-site": "same-site"}, {}],
)
def test_another_site_cannot_sign_a_browser_in_or_out(
    guarded: FastAPI, reader: Browser, says: dict[str, str]
) -> None:
    visitor = Browser(guarded)

    # Signed in by another site, a reader would use a dashboard that someone else set up.
    assert visitor.post("/login", says=says, form={"password": PHRASE}).status_code == 403
    assert visitor.cookies == {}
    assert reader.post("/logout", says=says).status_code == 403
    assert reader.get("/").status_code == 200


# The form of the login


@pytest.mark.parametrize(
    "kind",
    [
        "application/x-www-form-urlencoded",
        "application/x-www-form-urlencoded; charset=UTF-8",
        "Application/X-WWW-Form-Urlencoded",
    ],
)
def test_the_form_is_taken_as_a_browser_sends_it(visitor: Browser, kind: str) -> None:
    body = b"password=correct+horse+battery+staple"

    assert visitor.post("/login", body=body, kind=kind).status_code == 303


@pytest.mark.parametrize(
    "kind",
    [
        None,
        "multipart/form-data; boundary=x",
        "application/json",
        "text/plain",
        "application/x-www-form-urlencoded-not",
    ],
)
def test_a_body_of_another_kind_is_not_read(
    guarded: FastAPI, visitor: Browser, kind: str | None
) -> None:
    body = b"password=correct+horse+battery+staple"

    assert visitor.post("/login", body=body, kind=kind).status_code == 415
    assert sessions_of(guarded) == []


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"password",
        b"passwd=correct+horse+battery+staple",
        b"password=correct+horse+battery+staple&password=correct+horse+battery+staple",
        b"password=correct+horse+battery+staple&next=https://elsewhere.example/",
        b'{"password": "correct horse battery staple"}',
        b"password=\xff",
    ],
)
def test_a_form_that_is_not_the_one_of_the_page_is_refused(
    guarded: FastAPI, visitor: Browser, body: bytes
) -> None:
    answer = visitor.post("/login", body=body, kind="application/x-www-form-urlencoded")

    assert answer.status_code == 400
    assert sessions_of(guarded) == []
    assert visitor.cookies == {}


def test_a_form_larger_than_a_password_can_make_it_is_not_read(
    guarded: FastAPI, visitor: Browser
) -> None:
    kind = "application/x-www-form-urlencoded"
    exactly = b"password=" + b"a" * (16 * 1024 - len(b"password="))

    assert visitor.post("/login", body=exactly, kind=kind).status_code == 401
    assert visitor.post("/login", body=exactly + b"a", kind=kind).status_code == 413
    # However long it says it is: what counts is what arrives.
    lying = {"content-length": "10"}
    assert visitor.post("/login", body=b"a" * 100_000, kind=kind, sends=lying).status_code in (
        400,
        413,
    )
    assert sessions_of(guarded) == []


def test_a_login_names_no_address_to_go_on_to(visitor: Browser) -> None:
    answer = visitor.post("/login?next=https://elsewhere.example/", form={"password": PHRASE})

    assert answer.status_code == 303
    assert answer.headers["location"] == "/"


# How long a session lives


def test_a_session_ends_after_a_week_without_a_visit(reader: Browser, clock: Clock) -> None:
    clock.now = NOW + 7 * DAY - timedelta(seconds=1)
    assert reader.get("/").status_code == 200

    # That visit counts: the week starts anew.
    clock.now += 7 * DAY - timedelta(seconds=1)
    assert reader.get("/").status_code == 200

    clock.now += 7 * DAY
    assert reader.get("/").status_code == 303
    assert reader.get("/login").status_code == 200


def test_a_session_ends_a_month_after_the_login_however_often_it_is_used(
    reader: Browser, clock: Clock
) -> None:
    for _day in range(29):
        clock.now += DAY
        assert reader.get("/").status_code == 200

    clock.now = NOW + 30 * DAY - timedelta(seconds=1)
    assert reader.get("/").status_code == 200
    clock.now = NOW + 30 * DAY
    assert reader.get("/").status_code == 303


def test_a_visit_is_written_down_once_an_hour_and_not_with_every_page(
    guarded: FastAPI, reader: Browser, clock: Clock
) -> None:
    def seen() -> datetime:
        [(_id, _created, last)] = sessions_of(guarded)
        return last

    clock.now = NOW + timedelta(minutes=59)
    reader.get("/")
    reader.get("/feed")
    assert seen() == NOW

    clock.now = NOW + timedelta(hours=1)
    reader.get("/")
    assert seen() == NOW + timedelta(hours=1)

    clock.now = NOW + timedelta(hours=1, minutes=30)
    reader.get("/static/app.css")
    reader.get("/")
    assert seen() == NOW + timedelta(hours=1)


def test_a_page_does_not_wait_for_the_worker_to_write_a_visit_down(
    guarded: FastAPI, reader: Browser, clock: Clock
) -> None:
    add_items(guarded, entry("a"))
    clock.now = NOW + timedelta(hours=2)
    worker = create_database_engine(load_settings())
    try:
        # A transaction of the worker holds the write lock from its start to its end.
        with worker.begin() as connection:
            connection.execute(update(Item).values(score=40))
            started = time.monotonic()
            answer = reader.get("/")
            waited = time.monotonic() - started
    finally:
        worker.dispose()

    assert answer.status_code == 200
    assert waited < 1
    # Left out this time, and made up for with the next page.
    assert sessions_of(guarded)[0][2] == NOW
    reader.get("/")
    assert sessions_of(guarded)[0][2] == NOW + timedelta(hours=2)


def test_a_new_password_ends_every_session(
    guarded: FastAPI, reader: Browser, clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert reader.get("/").status_code == 200
    # The operator sets another hash and starts the dashboard again, on the same database.
    monkeypatch.setenv("TFA_PASSWORD_HASH", hash_password("another phrase altogether").text)
    restarted = guarded_app(clock)
    try:
        reader.app = restarted

        assert reader.get("/").status_code == 303
        assert sign_in(reader).status_code == 401
        assert sign_in(reader, "another phrase altogether").status_code == 303
        # The login cleared the session of the old password away.
        assert len(sessions_of(restarted)) == 1
    finally:
        web.close(restarted)


def test_a_session_outlives_a_restart(guarded: FastAPI, reader: Browser, clock: Clock) -> None:
    restarted = guarded_app(clock)
    try:
        reader.app = restarted

        assert reader.get("/").status_code == 200
    finally:
        web.close(restarted)


@pytest.mark.parametrize(
    "cookie",
    [
        "tfa_session=",
        "tfa_session=" + "A" * 43,
        "tfa_session=not-an-id",
        'tfa_session="quoted"',
        "tfa_session=" + "A" * 100_000,
        "other=1",
    ],
)
def test_a_cookie_that_is_no_session_is_no_way_in(visitor: Browser, cookie: str) -> None:
    answer = visitor.request("GET", "/", sends={"cookie": cookie})

    assert answer.status_code == 303
    assert answer.headers["location"] == "/login"


def test_a_session_cookie_that_comes_twice_is_no_way_in(reader: Browser) -> None:
    real = reader.cookies[SESSION]
    twice = {"cookie": f"{SESSION}={'A' * 43}; {SESSION}={real}"}

    assert reader.request("GET", "/", sends=twice).status_code == 303
    assert reader.request("GET", "/", sends={"cookie": f"{SESSION}={real}"}).status_code == 200


# Signing out


def test_signing_out_ends_the_session_in_the_browser_and_in_the_database(
    guarded: FastAPI, reader: Browser
) -> None:
    held = reader.cookies[SESSION]

    answer = reader.post("/logout")

    assert answer.status_code == 303
    assert answer.headers["location"] == "/login"
    cleared = answer.headers["set-cookie"]
    assert cleared.startswith(f'{SESSION}="";') or cleared.startswith(f"{SESSION}=;")
    assert "Max-Age=0" in cleared
    assert "HttpOnly" in cleared
    assert "Path=/" in cleared
    assert SESSION not in reader.cookies
    assert sessions_of(guarded) == []
    assert reader.get("/").status_code == 303
    # Whoever copied the cookie before cannot use it after.
    thief = Browser(guarded)
    thief.cookies[SESSION] = held
    assert thief.get("/").status_code == 303


def test_signing_out_ends_one_session_and_leaves_the_others(
    guarded: FastAPI, reader: Browser
) -> None:
    other = Browser(guarded)
    sign_in(other)

    reader.post("/logout")

    assert other.get("/").status_code == 200
    assert len(sessions_of(guarded)) == 1


def test_signing_out_is_never_done_by_reading_an_address(reader: Browser) -> None:
    # A link, an image or a prefetch cannot sign anyone out.
    assert reader.get("/logout").status_code == 405
    assert reader.get("/").status_code == 200


# What a login writes down


def test_a_login_waits_for_the_worker_and_says_so_when_it_waited_too_long(
    guarded: FastAPI, monkeypatch: pytest.MonkeyPatch, known: str, clock: Clock
) -> None:
    monkeypatch.setattr(database, "BUSY_SECONDS", 0.2)
    slow = guarded_app(clock)
    visitor = Browser(slow, show_errors_as_pages=True)
    worker = create_database_engine(load_settings())
    try:
        with worker.begin() as connection:
            connection.execute(update(Item).values(score=40))
            answer = sign_in(visitor)
    finally:
        worker.dispose()
        web.close(slow)

    assert answer.status_code == 503
    assert "The database is busy. Try again in a moment." in answer.text
    assert visitor.cookies == {}


def test_the_log_says_that_someone_signed_in_and_never_with_what(
    guarded: FastAPI, visitor: Browser, caplog: pytest.LogCaptureFixture
) -> None:
    with structlog.testing.capture_logs() as logs:
        sign_in(visitor, "hunter2-is-wrong")
        sign_in(visitor)
        visitor.get("/")
        held = visitor.cookies[SESSION]
        visitor.post("/logout")

    assert [(line["event"], line["log_level"]) for line in logs] == [
        ("sign-in failed", "warning"),
        ("signed in", "info"),
        ("signed out", "info"),
    ]
    said = repr(logs) + caplog.text
    for secret in ("hunter2", PHRASE, held, "argon2"):
        assert secret not in said


# How often a password may be tried

NOT_IT = "not the phrase at all"
AWAY = "203.0.113.5"


def fail(browser: Browser, timer: Timer, times: int) -> None:
    """Try wrong passwords, each as soon as it is taken."""
    for _ in range(times):
        while (answer := sign_in(browser, NOT_IT)).status_code == 429:
            timer.now += int(answer.headers["retry-after"])
        assert answer.status_code == 401


def test_five_wrong_passwords_are_answered_and_the_next_attempt_is_told_to_wait(
    visitor: Browser,
) -> None:
    for _ in range(5):
        assert sign_in(visitor, NOT_IT).status_code == 401

    answer = sign_in(visitor, NOT_IT)

    assert answer.status_code == 429
    assert answer.headers["retry-after"] == "1"
    assert (
        '<p class="notice" role="alert">Too many attempts to sign in. Try again in 1 second.</p>'
    ) in answer.text
    assert "That is not the password." not in answer.text
    # The form again, for when the wait is over, without what was typed.
    assert '<form class="login" method="post" action="/login">' in answer.text
    assert 'value="' not in answer.text
    assert "set-cookie" not in answer.headers
    for name, value in SECURITY_HEADERS.items():
        assert answer.headers[name] == value
    assert answer.headers["cache-control"] == "no-store"


def test_the_right_password_waits_as_well_and_is_taken_when_the_wait_is_over(
    guarded: FastAPI, visitor: Browser, timer: Timer
) -> None:
    fail(visitor, timer, 5)

    assert sign_in(visitor).status_code == 429
    assert sessions_of(guarded) == []
    assert visitor.cookies == {}

    timer.now += 1
    answer = sign_in(visitor)

    assert answer.status_code == 303
    assert "retry-after" not in answer.headers
    assert visitor.get("/").status_code == 200


def test_an_answer_that_is_no_refusal_names_no_wait(visitor: Browser) -> None:
    assert "retry-after" not in visitor.get("/login").headers
    assert "retry-after" not in sign_in(visitor, NOT_IT).headers


@pytest.mark.parametrize(
    ("failures", "passed", "seconds", "said"),
    [
        (5, 0, "1", "1 second"),
        (7, 0, "4", "4 seconds"),
        (10, 0, "32", "32 seconds"),
        (11, 0, "64", "2 minutes"),
        (11, 3.5, "61", "2 minutes"),
        (11, 4, "60", "1 minute"),
        (11, 5, "59", "59 seconds"),
        (15, 0, "900", "15 minutes"),
    ],
)
def test_the_wait_is_said_in_seconds_and_from_a_minute_on_in_minutes(
    visitor: Browser, timer: Timer, failures: int, passed: float, seconds: str, said: str
) -> None:
    fail(visitor, timer, failures)
    timer.now += passed

    answer = sign_in(visitor, NOT_IT)

    assert answer.status_code == 429
    assert answer.headers["retry-after"] == seconds
    assert f"Too many attempts to sign in. Try again in {said}.</p>" in answer.text


def test_another_address_does_not_wait_with_the_one_that_failed(
    guarded: FastAPI, visitor: Browser, timer: Timer
) -> None:
    fail(visitor, timer, 7)
    elsewhere = Browser(guarded, address=AWAY)

    assert sign_in(elsewhere, NOT_IT).status_code == 401
    assert sign_in(elsewhere).status_code == 303
    assert sign_in(visitor).status_code == 429


def test_without_an_address_an_attempt_counts_for_everyone_alone(
    guarded: FastAPI, timer: Timer
) -> None:
    nameless = Browser(guarded, address=None)

    for _ in range(20):
        assert sign_in(nameless, NOT_IT).status_code == 401

    assert sign_in(nameless).status_code == 429
    assert sign_in(Browser(guarded, address=AWAY)).status_code == 429
    timer.now += 1
    assert sign_in(nameless).status_code == 303


def test_who_is_signed_in_stays_so_while_the_address_waits(
    guarded: FastAPI, reader: Browser, timer: Timer
) -> None:
    add_items(guarded, entry("a"))
    item = item_id("https://news.example/a")
    visitor = Browser(guarded)
    fail(visitor, timer, 9)

    assert sign_in(visitor).status_code == 429
    # A wait is for signing in, and for nothing else.
    assert reader.get("/").status_code == 200
    assert reader.post(f"/items/{item}/read").status_code == 303
    assert visitor.get("/login").status_code == 200
    assert visitor.get("/health").status_code == 200


def test_a_restart_forgets_the_wrong_passwords(
    guarded: FastAPI, visitor: Browser, clock: Clock, timer: Timer
) -> None:
    fail(visitor, timer, 9)
    assert sign_in(visitor).status_code == 429

    started_again = guarded_app(clock, timer)
    try:
        assert sign_in(Browser(started_again)).status_code == 303
    finally:
        web.close(started_again)


def test_a_wrong_password_asks_the_database_nothing(
    guarded: FastAPI, visitor: Browser, timer: Timer
) -> None:
    asked: list[str] = []

    def note(_connection: Any, _cursor: Any, statement: str, *_rest: Any) -> None:
        asked.append(statement)

    for engine in (guarded.state.engine, guarded.state.impatient):
        event.listen(engine, "before_cursor_execute", note)

    fail(visitor, timer, 5)
    assert sign_in(visitor).status_code == 429

    assert asked == []
    assert sessions_of(guarded) == []
    # The right password is the first to write.
    asked.clear()
    timer.now += 1
    assert sign_in(visitor).status_code == 303
    assert any(statement.startswith("INSERT INTO sessions") for statement in asked)


def test_a_form_that_is_refused_is_no_attempt(visitor: Browser) -> None:
    kind = "application/x-www-form-urlencoded"

    for _ in range(6):
        assert visitor.post("/login", body=b"passwd=wrong", kind=kind).status_code == 400
        assert visitor.post("/login", body=b"password=wrong", kind="text/plain").status_code == 415
        assert visitor.post("/login", body=b"a" * 20_000, kind=kind).status_code == 413

    assert sign_in(visitor).status_code == 303


def test_another_site_cannot_make_the_reader_wait(visitor: Browser) -> None:
    # Its requests are refused before a password is looked at, so they count as nothing.
    for _ in range(6):
        answer = visitor.post(
            "/login", says={"sec-fetch-site": "cross-site"}, form={"password": NOT_IT}
        )
        assert answer.status_code == 403

    assert sign_in(visitor).status_code == 303


def test_attempts_at_once_are_verified_one_after_another_and_a_sixth_is_refused(
    guarded: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    go = threading.Event()
    lock = threading.Lock()
    seen = {"came": 0, "inside": 0, "most": 0}

    def slow(_known: object, _password: str) -> bool:
        with lock:
            seen["inside"] += 1
            seen["most"] = max(seen["most"], seen["inside"])
        go.wait(5)
        with lock:
            seen["inside"] -= 1
        return False

    sign_in_for_real = access.Door.sign_in

    def counted(door: access.Door, password: str, client: str | None) -> str | None:
        with lock:
            seen["came"] += 1
        return sign_in_for_real(door, password, client)

    monkeypatch.setattr(access, "matches", slow)
    monkeypatch.setattr(access.Door, "sign_in", counted)

    async def burst() -> tuple[httpx.Response, list[httpx.Response]]:
        transport = httpx.ASGITransport(app=guarded)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://127.0.0.1:8000"
        ) as client:

            async def attempt() -> httpx.Response:
                return await client.post(
                    "/login",
                    headers={
                        "sec-fetch-site": "same-origin",
                        "content-type": "application/x-www-form-urlencoded",
                    },
                    content=b"password=not+the+phrase+at+all",
                )

            try:
                line = [asyncio.create_task(attempt()) for _ in range(5)]
                # Until one is being verified and the other four stand behind it.
                async with asyncio.timeout(5):
                    while seen["came"] < 5:
                        await asyncio.sleep(0.01)
                await asyncio.sleep(0.05)
                late = await asyncio.wait_for(attempt(), 2)
            finally:
                go.set()
            return late, await asyncio.gather(*line)

    late, line = asyncio.run(burst())

    # Answered at once, while the others were still in the line.
    assert late.status_code == 429
    assert late.headers["retry-after"] == "1"
    assert "Too many attempts to sign in. Try again in 1 second." in late.text
    assert [answer.status_code for answer in line] == [401] * 5
    assert seen["most"] == 1


def test_the_limits_go_by_a_clock_that_no_one_can_set() -> None:
    # The clock of the day can be set back, and a wait would then last as long as it was
    # set back.
    assert inspect.signature(web.create_app).parameters["timer"].default is time.monotonic


def test_the_log_names_the_address_of_an_attempt_and_never_what_was_typed(
    guarded: FastAPI, timer: Timer, caplog: pytest.LogCaptureFixture
) -> None:
    visitor = Browser(guarded, address=AWAY)

    with structlog.testing.capture_logs() as logs:
        for _ in range(5):
            sign_in(visitor, "hunter2-is-wrong")
        refused = sign_in(visitor, "hunter2-was-refused")
        timer.now += 1
        sign_in(visitor)

    assert refused.status_code == 429
    # A line for every password that was verified, and none for an attempt that was not:
    # whoever keeps asking does not fill the log.
    assert logs == [
        *[{"event": "sign-in failed", "log_level": "warning", "client": AWAY}] * 5,
        {"event": "signed in", "log_level": "info", "client": AWAY},
    ]
    said = repr(logs) + caplog.text
    for secret in ("hunter2", PHRASE, visitor.cookies[SESSION], "argon2"):
        assert secret not in said


@pytest.mark.parametrize("address", [None, ""])
def test_the_log_names_no_address_where_none_is_known(
    guarded: FastAPI, address: str | None
) -> None:
    nameless = Browser(guarded, address=address)

    with structlog.testing.capture_logs() as logs:
        sign_in(nameless, NOT_IT)
        sign_in(nameless)

    assert logs == [
        {"event": "sign-in failed", "log_level": "warning"},
        {"event": "signed in", "log_level": "info"},
    ]


# The base URL

BASE = "https://tfa.example.net"
NAME = "tfa.example.net"
SECURE_SESSION = "__Host-tfa_session"
HSTS = "max-age=31536000"


@pytest.fixture
def served_at(
    known: str, clock: Clock, timer: Timer, monkeypatch: pytest.MonkeyPatch
) -> Iterator[Callable[[str], FastAPI]]:
    """Makes the dashboard with its login on, a password set, and a base URL."""
    made: list[FastAPI] = []

    def make(base_url: str) -> FastAPI:
        monkeypatch.setenv("TFA_AUTH_MODE", "password")
        monkeypatch.setenv("TFA_PASSWORD_HASH", known)
        monkeypatch.setenv("TFA_BASE_URL", base_url)
        made.append(guarded_app(clock, timer))
        return made[-1]

    yield make
    for app in made:
        web.close(app)


@pytest.fixture
def named(served_at: Callable[[str], FastAPI]) -> FastAPI:
    """The dashboard under a name of its own, behind a proxy that ends TLS."""
    return served_at(BASE)


def attributes_of(line: str) -> tuple[str, str, list[str]]:
    """A line that sets a cookie: its name, its value, and what else it says, in order."""
    name, _, rest = line.partition("=")
    value, *attributes = rest.split("; ")
    return name, value, sorted(attributes)


# The names it answers to


@pytest.mark.parametrize("host", [NAME, "TFA.Example.NET", NAME + ":443"])
def test_a_request_for_the_name_of_the_base_url_is_answered(named: FastAPI, host: str) -> None:
    browser = Browser(named)

    assert browser.get("/login", host=host).status_code == 200
    assert browser.get("/health", host=host).text == "ok\n"
    assert browser.get("/static/app.css", host=host).status_code == 200


@pytest.mark.parametrize(
    "host", ["127.0.0.1:8000", "127.0.0.1", "localhost:8000", "LOCALHOST", "[::1]:8000"]
)
def test_with_a_base_url_a_request_for_this_machine_is_still_answered(
    named: FastAPI, host: str
) -> None:
    # The health check of the container asks by such a name.
    browser = Browser(named)

    assert browser.get("/health", host=host).text == "ok\n"
    assert browser.get("/login", host=host).status_code == 200


@pytest.mark.parametrize(
    "host",
    [
        "attacker.example",
        "tfa.example.net.attacker.example",
        "xtfa.example.net",
        "sub.tfa.example.net",
        "example.net",
        # A browser keeps the last dot, and that is another name.
        "tfa.example.net.",
        # Another port of the host is another program.
        "tfa.example.net:8443",
        "tfa.example.net:80",
        "tfa.example.net:",
        "tfa.example.net:443:443",
        "tfa.example.net@attacker.example",
        "attacker.example#tfa.example.net",
        "tfa.example.net, attacker.example",
        "https://tfa.example.net",
        "192.168.1.10:8000",
        "127.0.0.2:8000",
        "",
        " ",
    ],
)
def test_with_a_base_url_a_request_for_any_other_name_is_refused(named: FastAPI, host: str) -> None:
    for path in ("/", "/login", "/health", "/static/app.css"):
        response = Browser(named).get(path, host=host)

        assert response.status_code == 400
        assert response.text == "This address is not served here.\n"


@pytest.mark.parametrize(
    ("base", "answered", "refused"),
    [
        (
            "https://tfa.example.net:8443",
            ["tfa.example.net:8443", "TFA.EXAMPLE.NET:8443"],
            ["tfa.example.net", "tfa.example.net:443", "tfa.example.net:8444"],
        ),
        ("http://nas:8000", ["nas:8000"], ["nas", "nas:80", "nas:8001", "nas:443"]),
        ("http://nas", ["nas", "nas:80"], ["nas:443", "nas:8000", "nas."]),
        (
            "http://192.168.1.10:8000",
            ["192.168.1.10:8000"],
            ["192.168.1.10", "192.168.1.11:8000", "192.168.1.100:8000"],
        ),
        (
            "https://[2001:0DB8::1]",
            ["[2001:db8::1]", "[2001:db8::1]:443", "[2001:DB8::1]"],
            ["2001:db8::1", "[2001:db8::2]", "[2001:db8::1]:8443"],
        ),
    ],
)
def test_the_name_is_the_host_of_the_base_url_with_its_port(
    served_at: Callable[[str], FastAPI], base: str, answered: list[str], refused: list[str]
) -> None:
    browser = Browser(served_at(base))

    for host in answered:
        assert browser.get("/health", host=host).status_code == 200, host
    for host in refused:
        assert browser.get("/health", host=host).status_code == 400, host


def test_with_a_base_url_a_request_must_still_name_one_host(named: FastAPI) -> None:
    name, this_machine = (b"host", b"tfa.example.net"), (b"host", b"127.0.0.1:8000")

    # As far as the door, which leads a visitor to the login.
    assert raw_status(named, [name]) == 303
    assert raw_status(named, [this_machine]) == 303
    assert raw_status(named, [name, this_machine]) == 400
    assert raw_status(named, [this_machine, name]) == 400
    assert raw_status(named, [name, name]) == 400


def test_without_a_login_a_base_url_of_this_machine_adds_no_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A port of this machine that leads to the dashboard, for instance.
    monkeypatch.setenv("TFA_BASE_URL", "http://localhost:9000")
    settings = load_settings()
    migrate(settings)
    app = web.create_app(settings, clock=lambda: NOW)
    try:
        browser = Browser(app)

        for host in ("localhost:9000", "127.0.0.1:8000", "[::1]:9000"):
            assert browser.get("/", host=host).status_code == 200
        for host in ("nas:9000", "tfa.example.net"):
            assert browser.get("/", host=host).status_code == 400
        assert "strict-transport-security" not in browser.get("/").headers
    finally:
        web.close(app)


# Where a request that changes something comes from


def believed(app: FastAPI, host: str, says: dict[str, str]) -> bool:
    """Whether a request that changes something is taken to come from a page of the
    dashboard: it then gets as far as the door, which finds nobody signed in.
    """
    status = Browser(app).request("POST", "/", host=host, says=says).status_code
    assert status in (401, 403)
    return status == 401


def test_behind_a_proxy_that_ends_tls_the_origin_is_the_one_of_the_base_url(
    named: FastAPI,
) -> None:
    # The browser says https, which is what it uses. The dashboard sees plain HTTP.
    assert believed(named, NAME, {"origin": "https://tfa.example.net"})
    assert believed(named, NAME, {"origin": "HTTPS://TFA.EXAMPLE.NET"})
    assert believed(named, NAME + ":443", {"origin": "https://tfa.example.net"})
    # A proxy that does not hand on the name by which it was asked.
    assert believed(named, "127.0.0.1:8000", {"origin": "https://tfa.example.net"})


@pytest.mark.parametrize(
    "origin",
    [
        # The name without TLS: a page that anyone on the way could have written.
        "http://tfa.example.net",
        "http://tfa.example.net:443",
        # A browser leaves the usual port out.
        "https://tfa.example.net:443",
        "https://tfa.example.net:8443",
        "https://tfa.example.net/",
        "https://tfa.example.net.",
        "https://sub.tfa.example.net",
        "https://example.net",
        "https://attacker.example",
        "https://tfa.example.net.attacker.example",
        "https://attacker.example/https://tfa.example.net",
        "http://127.0.0.1:8000",
        "tfa.example.net",
        "null",
        "",
        "https://tfa.example.net, https://tfa.example.net",
    ],
)
def test_under_the_name_of_the_base_url_no_other_origin_is_believed(
    named: FastAPI, origin: str
) -> None:
    assert not believed(named, NAME, {"origin": origin})


def test_with_a_base_url_a_browser_on_this_machine_is_believed_as_before(named: FastAPI) -> None:
    for host in ("127.0.0.1:8000", "localhost:8000", "[::1]:8000"):
        assert believed(named, host, {"origin": "http://" + host})
    # Another name of this machine than the one the request is for, and TLS that is not there.
    assert not believed(named, "127.0.0.1:8000", {"origin": "http://localhost:8000"})
    assert not believed(named, "127.0.0.1:8000", {"origin": "https://127.0.0.1:8000"})
    assert not believed(named, "127.0.0.1:8000", {"origin": "http://tfa.example.net"})


def test_under_the_name_of_the_base_url_what_the_browser_says_of_the_site_decides(
    named: FastAPI,
) -> None:
    ours = "https://tfa.example.net"

    assert believed(named, NAME, {"sec-fetch-site": "same-origin"})
    assert believed(named, NAME, {"sec-fetch-site": "same-origin", "origin": "null"})
    for site in ("cross-site", "same-site", "none", ""):
        assert not believed(named, NAME, {"sec-fetch-site": site, "origin": ours})
    # A request that says neither is refused.
    assert not believed(named, NAME, {})


@pytest.mark.parametrize(
    ("base", "host", "origin", "is_believed"),
    [
        # A browser sends no word of the site to a name without TLS: the origin decides.
        ("http://nas:8000", "nas:8000", "http://nas:8000", True),
        ("http://nas:8000", "nas:8000", "HTTP://NAS:8000", True),
        ("http://nas:8000", "nas:8000", "https://nas:8000", False),
        ("http://nas:8000", "nas:8000", "http://nas", False),
        ("http://nas:8000", "nas:8000", "http://nas:8001", False),
        ("http://nas", "nas", "http://nas", True),
        ("http://nas", "nas:80", "http://nas", True),
        ("http://nas", "nas", "http://nas:80", False),
        ("http://nas", "nas", "https://nas", False),
        (
            "https://tfa.example.net:8443",
            "tfa.example.net:8443",
            "https://tfa.example.net:8443",
            True,
        ),
        ("https://tfa.example.net:8443", "tfa.example.net:8443", "https://tfa.example.net", False),
        (
            "https://tfa.example.net:8443",
            "tfa.example.net:8443",
            "http://tfa.example.net:8443",
            False,
        ),
        ("https://[2001:db8::1]", "[2001:db8::1]", "https://[2001:db8::1]", True),
        ("https://[2001:db8::1]", "[2001:db8::1]", "https://[2001:db8::2]", False),
        # TLS in front of the dashboard on this machine.
        ("https://localhost:8443", "localhost:8443", "https://localhost:8443", True),
        ("https://localhost:8443", "localhost:8443", "https://localhost", False),
    ],
)
def test_the_origin_is_the_base_url_as_a_browser_writes_it(
    served_at: Callable[[str], FastAPI], base: str, host: str, origin: str, is_believed: bool
) -> None:
    assert believed(served_at(base), host, {"origin": origin}) is is_believed


def test_under_the_name_of_the_base_url_an_origin_given_twice_is_not_believed(
    named: FastAPI,
) -> None:
    host = (b"host", b"tfa.example.net")
    ours, theirs = (b"origin", b"https://tfa.example.net"), (b"origin", b"https://attacker.example")

    assert raw_status(named, [host, ours], "POST") == 401
    for headers in ([ours, ours], [ours, theirs], [theirs, ours]):
        assert raw_status(named, [host, *headers], "POST") == 403


def test_under_the_name_of_the_base_url_the_host_is_checked_first(named: FastAPI) -> None:
    says = {"sec-fetch-site": "same-origin", "origin": "https://tfa.example.net"}

    answer = Browser(named).request("POST", "/", host="attacker.example", says=says)

    assert answer.status_code == 400


# The login under the base URL


def test_an_answer_leads_to_a_path_and_names_no_host(named: FastAPI) -> None:
    # The dashboard does not know by which way a reader came: every way on is a path.
    add_items(named, entry("a"))
    item = item_id("https://news.example/a")
    browser = Browser(named, host=NAME)

    assert browser.get("/feed").headers["location"] == "/login"
    assert sign_in(browser).headers["location"] == "/"
    assert browser.post(f"/items/{item}/read").headers["location"] == f"/#item-{item}"
    for path in ("/", "/feed", "/vulnerabilities"):
        page = browser.get(path).text
        assert NAME not in page
        assert "127.0.0.1" not in page
    assert browser.post("/logout").headers["location"] == "/login"


def test_with_https_the_cookie_is_one_that_only_the_host_itself_sets_and_tls_carries(
    named: FastAPI,
) -> None:
    visitor = Browser(named, host=NAME)

    answer = sign_in(visitor)

    assert answer.status_code == 303
    name, value, attributes = attributes_of(answer.headers["set-cookie"])
    assert name == "__Host-tfa_session"
    assert re.fullmatch("[A-Za-z0-9_-]{43}", value)
    # What a browser asks of a cookie with that name: marked secure, for every path, and
    # for no domain, which makes it the cookie of this host alone.
    assert attributes == ["HttpOnly", "Max-Age=2592000", "Path=/", "SameSite=strict", "Secure"]
    assert visitor.get("/").status_code == 200
    assert len(sessions_of(named)) == 1


def test_with_https_a_cookie_of_the_plain_name_is_no_session(named: FastAPI) -> None:
    reader = Browser(named, host=NAME)
    sign_in(reader)
    held = reader.cookies[SECURE_SESSION]

    # A site next to the dashboard can set a cookie of the plain name for it.
    other = Browser(named, host=NAME)
    other.cookies[SESSION] = held
    assert other.get("/").status_code == 303
    other.cookies = {SECURE_SESSION: held}
    assert other.get("/").status_code == 200
    # And one that it puts next to the real cookie takes nothing from the reader.
    reader.cookies[SESSION] = "A" * 43
    assert reader.get("/").status_code == 200


def test_without_https_a_cookie_of_the_other_name_is_no_session(
    guarded: FastAPI, reader: Browser
) -> None:
    other = Browser(guarded)
    other.cookies[SECURE_SESSION] = reader.cookies[SESSION]

    assert other.get("/").status_code == 303


def test_with_https_signing_out_clears_the_cookie_as_its_name_asks(named: FastAPI) -> None:
    reader = Browser(named, host=NAME)
    sign_in(reader)

    answer = reader.post("/logout")

    assert answer.status_code == 303
    name, value, attributes = attributes_of(answer.headers["set-cookie"])
    assert name == SECURE_SESSION
    assert value in ("", '""')
    # Without the mark a browser does not take a line for a cookie of that name, and the
    # cookie would stay.
    assert "Secure" in attributes
    assert {"HttpOnly", "Max-Age=0", "Path=/", "SameSite=strict"} <= set(attributes)
    assert not [said for said in attributes if said.lower().startswith("domain")]
    assert reader.cookies == {}
    assert sessions_of(named) == []
    assert reader.get("/").status_code == 303


@pytest.mark.parametrize(
    ("base", "host"),
    [
        ("http://nas:8000", "nas:8000"),
        ("http://tfa.example.net", "tfa.example.net"),
        ("http://localhost:9000", "localhost:9000"),
    ],
)
def test_without_https_the_cookie_is_the_plain_one(
    served_at: Callable[[str], FastAPI], base: str, host: str
) -> None:
    # A browser would not send a cookie that is marked secure back over plain HTTP.
    browser = Browser(served_at(base), host=host)

    name, _value, attributes = attributes_of(sign_in(browser).headers["set-cookie"])

    assert name == SESSION
    assert attributes == ["HttpOnly", "Max-Age=2592000", "Path=/", "SameSite=strict"]
    assert browser.get("/").status_code == 200
    _name, _value, cleared = attributes_of(browser.post("/logout").headers["set-cookie"])
    assert "Secure" not in cleared


def test_with_https_on_this_machine_the_cookie_is_the_secure_one(
    served_at: Callable[[str], FastAPI],
) -> None:
    browser = Browser(served_at("https://localhost:8443"), host="localhost:8443")

    name, _value, attributes = attributes_of(sign_in(browser).headers["set-cookie"])

    assert name == SECURE_SESSION
    assert "Secure" in attributes


# What https adds to every answer


@pytest.mark.parametrize(
    "path",
    [
        "/",
        "/feed",
        "/vulnerabilities",
        "/login",
        "/health",
        "/static/app.css",
        "/static/no-such-file",
        "/no-such-page",
    ],
)
def test_with_https_every_answer_tells_the_browser_to_keep_to_tls(
    named: FastAPI, path: str
) -> None:
    reader = Browser(named, host=NAME)
    sign_in(reader)

    answer = reader.get(path)

    # For a year, for this host and not for the ones under it: those are not the dashboard's.
    assert answer.headers["strict-transport-security"] == "max-age=31536000"
    for name, value in SECURITY_HEADERS.items():
        assert answer.headers[name] == value


def test_with_https_an_answer_that_turns_a_request_away_says_so_too(named: FastAPI) -> None:
    visitor = Browser(named, host=NAME)

    answers = [
        visitor.get("/"),
        visitor.get("/", host="attacker.example"),
        visitor.post("/", says={}),
        visitor.post("/logout"),
        sign_in(visitor, NOT_IT),
        sign_in(visitor),
        # By a name of this machine, as the health check asks: the dashboard cannot see
        # whether TLS carried a request, and a browser takes the line only where it did.
        visitor.get("/health", host="127.0.0.1:8000"),
    ]

    assert [answer.status_code for answer in answers] == [303, 400, 403, 401, 401, 303, 200]
    for answer in answers:
        assert answer.headers["strict-transport-security"] == HSTS


def test_with_https_a_bug_is_an_error_page_that_says_so_too(named: FastAPI) -> None:
    @named.get("/broken")
    def broken() -> None:
        raise RuntimeError("the secret reason")

    reader = Browser(named, host=NAME, show_errors_as_pages=True)
    sign_in(reader)

    answer = reader.get("/broken")

    assert answer.status_code == 500
    assert answer.headers["strict-transport-security"] == HSTS
    assert {name: answer.headers.get(name) for name in SECURITY_HEADERS} == SECURITY_HEADERS


def test_with_https_and_no_password_the_locked_page_says_so_too(
    clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TFA_AUTH_MODE", "password")
    monkeypatch.setenv("TFA_BASE_URL", BASE)
    app = guarded_app(clock)
    try:
        answer = Browser(app, host=NAME).get("/")
    finally:
        web.close(app)

    assert answer.status_code == 503
    assert "<h1>The dashboard is locked</h1>" in answer.text
    assert answer.headers["strict-transport-security"] == HSTS


def test_without_a_base_url_no_answer_speaks_of_tls(guarded: FastAPI, reader: Browser) -> None:
    answers = [
        reader.get("/"),
        reader.get("/health"),
        reader.get("/static/app.css"),
        reader.get("/", host="attacker.example"),
        reader.post("/", says={}),
        reader.post("/logout"),
    ]

    assert [answer.status_code for answer in answers] == [200, 200, 200, 400, 403, 303]
    for answer in answers:
        assert "strict-transport-security" not in answer.headers


@pytest.mark.parametrize(
    ("base", "host"),
    [
        ("http://nas:8000", "nas:8000"),
        ("http://tfa.example.net", "tfa.example.net"),
        # With TLS, and a name that every other program of this machine has too: a browser
        # that was told to keep to TLS for it would ask them all with TLS, for a year.
        ("https://localhost:8443", "localhost:8443"),
        ("https://127.0.0.1:8443", "127.0.0.1:8443"),
        ("https://[::1]:8443", "[::1]:8443"),
    ],
)
def test_without_https_or_on_this_machine_no_answer_speaks_of_tls(
    served_at: Callable[[str], FastAPI], base: str, host: str
) -> None:
    browser = Browser(served_at(base), host=host)

    answers = [
        browser.get("/"),
        sign_in(browser),
        browser.get("/"),
        browser.get("/", host="attacker.example"),
    ]

    assert [answer.status_code for answer in answers] == [303, 303, 200, 400]
    for answer in answers:
        assert "strict-transport-security" not in answer.headers


# The proxy mode

PROXY = "172.18.0.5"
ALICE = "alice@example.com"
STRANGER = "203.0.113.50"
NOT_LET_IN = "<title>Not let in - Threat Feed Aggregator</title>"


@pytest.fixture
def behind(clock: Clock, monkeypatch: pytest.MonkeyPatch) -> Iterator[FastAPI]:
    """The dashboard behind a proxy that has asked who the reader is: the proxy at one
    address, one reader that is let in.
    """
    monkeypatch.setenv("TFA_AUTH_MODE", "proxy")
    monkeypatch.setenv("TFA_TRUSTED_PROXIES", PROXY)
    monkeypatch.setenv("TFA_PROXY_USER_HEADER", "Remote-User")
    monkeypatch.setenv("TFA_PROXY_USERS", ALICE)
    app = guarded_app(clock)
    yield app
    web.close(app)


def through(app: FastAPI, name: str | None = ALICE, **options: Any) -> Browser:
    """A browser whose requests come through the proxy, which names its reader."""
    headers = {} if name is None else {"remote-user": name}
    return Browser(app, address=PROXY, headers=headers, **options)


BUTTONS = ("/items/{item}/read", "/items/{item}/bookmark", "/today/read?at=1&last=1")


def assert_refused(answer: httpx.Response, *said: str) -> None:
    assert answer.status_code == 403
    assert NOT_LET_IN in answer.text
    assert "<h1>You are not let in</h1>" in answer.text
    for sentence in said:
        assert sentence in answer.text
    # No way further in, and nothing of what is stored.
    assert 'aria-label="Views"' not in answer.text
    assert "<form" not in answer.text
    assert "A story that is stored" not in answer.text
    for name, value in SECURITY_HEADERS.items():
        assert answer.headers[name] == value
    assert answer.headers["cache-control"] == "no-store"
    assert "set-cookie" not in answer.headers
    assert "location" not in answer.headers


@pytest.mark.parametrize("path", PAGES)
def test_a_reader_that_the_proxy_names_reads_every_page(behind: FastAPI, path: str) -> None:
    add_items(behind, entry("a", title="A story that is stored", cves=("CVE-2026-1000",)))

    answer = through(behind).get(path)

    assert answer.status_code == 200
    assert 'aria-label="Views"' in answer.text
    # Signing out is the proxy's: there is no session here to end.
    assert "Sign out" not in answer.text
    assert "set-cookie" not in answer.headers
    assert sessions_of(behind) == []


def test_a_reader_that_the_proxy_names_presses_every_button(behind: FastAPI) -> None:
    add_items(behind, entry("a"))
    item = item_id("https://news.example/a")
    reader = through(behind)

    assert reader.post(f"/items/{item}/read").status_code == 303
    assert reader.post(f"/items/{item}/bookmark").status_code == 303

    with behind.state.engine.connect() as connection:
        state = load_states(connection, [item])[item]
    assert (state.read, state.bookmarked) == (True, True)


@pytest.mark.parametrize("path", [*PAGES, *ELSEWHERE, "/login"])
@pytest.mark.parametrize("address", ["127.0.0.1", STRANGER, "172.18.0.6", None])
def test_a_request_that_does_not_come_from_the_proxy_is_refused_whatever_it_says(
    behind: FastAPI, path: str, address: str | None
) -> None:
    add_items(behind, entry("a", title="A story that is stored", cves=("CVE-2026-1000",)))
    # The name of the reader that is let in, as anyone who reaches the port can write it,
    # and the address of the proxy where a proxy would write that of a client.
    forged = {"remote-user": ALICE, "x-forwarded-for": PROXY}

    answer = Browser(behind, address=address, headers=forged).get(path)

    assert_refused(
        answer,
        "<p>The dashboard is reached through the proxy in front of it, and this request "
        "did not come from there.</p>",
        "<code>TFA_TRUSTED_PROXIES</code>",
    )
    # Nothing is said of the name that was sent.
    assert ALICE not in answer.text


def test_a_button_does_nothing_for_a_request_that_does_not_come_from_the_proxy(
    behind: FastAPI,
) -> None:
    add_items(behind, entry("a"))
    item = item_id("https://news.example/a")
    stranger = Browser(behind, address=STRANGER, headers={"remote-user": ALICE})

    for button in (*BUTTONS, "/logout", "/login", "/no-such-page"):
        # A page and no redirect: the script takes a redirect as the sign of a change.
        assert_refused(stranger.post(button.format(item=item)))

    with behind.state.engine.connect() as connection:
        assert load_states(connection, [item]) == {}


@pytest.mark.parametrize(
    "sends",
    [
        {},
        {"remote-user": ""},
        {"remote-user": "alice@example.com, mallory"},
        {"remote-user": "alice@example.com mallory"},
        # Another header that names a reader says nothing.
        {"x-forwarded-user": ALICE},
        {"x-remote-user": ALICE},
    ],
)
def test_a_request_of_the_proxy_that_names_no_reader_is_refused(
    behind: FastAPI, sends: dict[str, str]
) -> None:
    add_items(behind, entry("a", title="A story that is stored"))
    browser = Browser(behind, address=PROXY, headers=sends)

    for answer in (browser.get("/"), browser.get("/feed"), browser.post("/today/read?at=1&last=1")):
        assert_refused(
            answer,
            "<p>The proxy in front of the dashboard did not say who you are.</p>",
            "<code>TFA_PROXY_USER_HEADER</code>",
        )


def test_a_name_that_comes_twice_is_no_name(behind: FastAPI) -> None:
    # The line of the proxy and one that came with the request: which is whose cannot be
    # told.
    twice = [
        (b"host", b"127.0.0.1:8000"),
        (b"remote-user", ALICE.encode()),
        (b"remote-user", ALICE.encode()),
    ]
    once = twice[:2]

    def status(headers: list[tuple[bytes, bytes]]) -> object:
        sent: list[dict[str, Any]] = []

        async def receive() -> dict[str, object]:
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message: dict[str, Any]) -> None:
            sent.append(message)

        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "GET",
            "scheme": "http",
            "path": "/",
            "raw_path": b"/",
            "query_string": b"",
            "headers": headers,
            "client": (PROXY, 50000),
            "server": ("127.0.0.1", 8000),
        }
        asyncio.run(behind(scope, receive, send))  # type: ignore[arg-type]
        return sent[0]["status"]

    assert status(once) == 200
    assert status(twice) == 403


@pytest.mark.parametrize("name", ["mallory", "bob@example.com", "ALICE@EXAMPLE.COM", "alice"])
def test_a_reader_that_is_not_on_the_list_is_told_the_name_the_proxy_gave(
    behind: FastAPI, name: str
) -> None:
    add_items(behind, entry("a", title="A story that is stored"))
    browser = through(behind, name)

    for answer in (browser.get("/"), browser.post("/today/read?at=1&last=1")):
        assert_refused(
            answer,
            f"<p>The proxy in front of the dashboard names you as <code>{name}</code>, and "
            "that is not a name the dashboard lets in.</p>",
            "<code>TFA_PROXY_USERS</code>",
        )


def test_the_name_that_the_proxy_gave_is_shown_as_text(behind: FastAPI) -> None:
    answer = through(behind, '<script>alert(1)</script>&"x').get("/")

    assert_refused(answer)
    assert "<code>&lt;script&gt;alert(1)&lt;/script&gt;&amp;&#34;x</code>" in answer.text
    assert "<script>alert" not in answer.text


@pytest.mark.parametrize(
    "path",
    ["/health", "/static/app.css", "/static/app.js", "/static/favicon.svg", "/static/favicon.png"],
)
@pytest.mark.parametrize("address", ["127.0.0.1", STRANGER, PROXY])
def test_in_the_proxy_mode_what_is_no_secret_is_open(
    behind: FastAPI, path: str, address: str
) -> None:
    # The health check of the container asks from inside it, without a proxy.
    assert Browser(behind, address=address).get(path).status_code == 200


def test_in_the_proxy_mode_there_is_no_page_to_sign_in_on_and_no_session(behind: FastAPI) -> None:
    reader = through(behind)

    assert reader.get("/login").status_code == 404
    assert reader.post("/login", form={"password": PHRASE}).status_code == 404
    assert reader.post("/logout").status_code == 404
    assert reader.cookies == {}
    assert sessions_of(behind) == []


def test_a_session_cookie_opens_nothing_in_the_proxy_mode(
    behind: FastAPI, known: str, clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A session from when the dashboard had its own login, on the same database.
    monkeypatch.setenv("TFA_AUTH_MODE", "password")
    monkeypatch.setenv("TFA_PASSWORD_HASH", known)
    before = guarded_app(clock)
    try:
        signed_in = Browser(before)
        assert sign_in(signed_in).status_code == 303
        held = signed_in.cookies[SESSION]
    finally:
        web.close(before)

    stranger = Browser(behind, address=STRANGER)
    stranger.cookies[SESSION] = held

    assert_refused(stranger.get("/"))


def test_in_the_proxy_mode_a_change_still_has_to_come_from_a_page_of_the_dashboard(
    behind: FastAPI,
) -> None:
    add_items(behind, entry("a"))
    item = item_id("https://news.example/a")
    reader = through(behind)

    for says in ({"sec-fetch-site": "cross-site"}, {"sec-fetch-site": "same-site"}, {}):
        answer = reader.post(f"/items/{item}/read", says=says)

        assert answer.status_code == 403
        assert answer.text == "This request did not come from a page of the dashboard.\n"
    with behind.state.engine.connect() as connection:
        assert load_states(connection, [item]) == {}


def test_in_the_proxy_mode_the_host_is_still_checked_first(behind: FastAPI) -> None:
    answer = through(behind).get("/", host="attacker.example")

    assert answer.status_code == 400
    assert answer.text == "This address is not served here.\n"


def test_a_refusal_is_in_the_log_only_for_who_asks_for_every_line(behind: FastAPI) -> None:
    with structlog.testing.capture_logs() as logs:
        Browser(behind, address=STRANGER, headers={"remote-user": ALICE}).get("/feed?q=hunter2")
        through(behind, None).get("/")
        through(behind, "mallory").get("/")
        through(behind).get("/")
        Browser(behind, address=STRANGER).get("/health")

    # At the level that is off unless the operator asks: whoever keeps asking does not
    # fill the log. The address is the one to add to the list, where it is the proxy's.
    assert logs == [
        {
            "event": "request refused",
            "log_level": "debug",
            "reason": "not the proxy",
            "peer": STRANGER,
        },
        {"event": "request refused", "log_level": "debug", "reason": "unnamed", "peer": PROXY},
        {"event": "request refused", "log_level": "debug", "reason": "not let in", "peer": PROXY},
    ]
    # Neither what was asked for nor the name that was given.
    for private in ("hunter2", "mallory", "alice", "/feed"):
        assert private not in repr(logs)


def test_a_refusal_without_a_peer_names_none_in_the_log(behind: FastAPI) -> None:
    with structlog.testing.capture_logs() as logs:
        Browser(behind, address=None).get("/")

    assert logs == [{"event": "request refused", "log_level": "debug", "reason": "not the proxy"}]


@pytest.mark.parametrize("mode", ["password", "none"])
def test_in_the_other_modes_the_header_of_the_proxy_is_not_read(
    mode: str, known: str, clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TFA_AUTH_MODE", mode)
    monkeypatch.setenv("TFA_PASSWORD_HASH", known)
    monkeypatch.setenv("TFA_TRUSTED_PROXIES", PROXY)
    monkeypatch.setenv("TFA_PROXY_USER_HEADER", "Remote-User")
    monkeypatch.setenv("TFA_PROXY_USERS", ALICE)
    app = guarded_app(clock)
    try:
        named = through(app)
        nameless = through(app, None)

        # The same answer with the name and without it: the login, or the open dashboard.
        expected = 303 if mode == "password" else 200
        assert named.get("/").status_code == expected
        assert nameless.get("/").status_code == expected
        assert "Not let in" not in nameless.get("/").text
    finally:
        web.close(app)


# The address of an attempt to sign in behind a proxy


@pytest.fixture
def fronted(
    known: str, clock: Clock, timer: Timer, monkeypatch: pytest.MonkeyPatch
) -> Iterator[FastAPI]:
    """The dashboard with its own login behind a reverse proxy at one address."""
    monkeypatch.setenv("TFA_AUTH_MODE", "password")
    monkeypatch.setenv("TFA_PASSWORD_HASH", known)
    monkeypatch.setenv("TFA_TRUSTED_PROXIES", PROXY)
    app = guarded_app(clock, timer)
    yield app
    web.close(app)


def client_at(app: FastAPI, forwarded_for: str | None) -> Browser:
    """A browser behind the proxy, which says where its requests come from."""
    headers = {} if forwarded_for is None else {"x-forwarded-for": forwarded_for}
    return Browser(app, address=PROXY, headers=headers)


def test_behind_a_proxy_the_wrong_passwords_of_each_client_are_counted_apart(
    fronted: FastAPI,
) -> None:
    one, other = client_at(fronted, "203.0.113.7"), client_at(fronted, "198.51.100.9")

    for _ in range(5):
        assert sign_in(one, NOT_IT).status_code == 401
    assert sign_in(one, NOT_IT).status_code == 429

    # The other client comes from the same proxy, and does not wait with the first.
    assert sign_in(other, NOT_IT).status_code == 401
    assert sign_in(other).status_code == 303


def test_what_a_client_wrote_before_the_address_of_the_proxy_counts_for_nothing(
    fronted: FastAPI,
) -> None:
    # A new address in front with every attempt: the proxy adds the real one behind it.
    for attempt in range(5):
        client = client_at(fronted, f"198.51.100.{attempt}, 203.0.113.7")
        assert sign_in(client, NOT_IT).status_code == 401

    assert sign_in(client_at(fronted, "198.51.100.99, 203.0.113.7"), NOT_IT).status_code == 429


@pytest.mark.parametrize("trusted", [PROXY, None])
def test_a_peer_that_is_no_proxy_cannot_say_where_it_comes_from(
    trusted: str | None,
    known: str,
    clock: Clock,
    timer: Timer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # With a proxy named and with none: the header of anyone else is not read, or a new
    # address with every attempt would get around the wait.
    monkeypatch.setenv("TFA_AUTH_MODE", "password")
    monkeypatch.setenv("TFA_PASSWORD_HASH", known)
    if trusted is not None:
        monkeypatch.setenv("TFA_TRUSTED_PROXIES", trusted)
    app = guarded_app(clock, timer)
    try:
        for attempt in range(5):
            forged = {"x-forwarded-for": f"198.51.100.{attempt}"}
            stranger = Browser(app, address=STRANGER, headers=forged)
            assert sign_in(stranger, NOT_IT).status_code == 401

        forged = {"x-forwarded-for": "198.51.100.99"}
        assert sign_in(Browser(app, address=STRANGER, headers=forged), NOT_IT).status_code == 429
    finally:
        web.close(app)


def test_behind_a_proxy_the_log_names_the_address_of_the_client(fronted: FastAPI) -> None:
    client = client_at(fronted, "198.51.100.1, 2001:DB8::7")

    with structlog.testing.capture_logs() as logs:
        sign_in(client, NOT_IT)
        sign_in(client)

    # The address as the proxy gave it, read as an address and written in one form.
    assert logs == [
        {"event": "sign-in failed", "log_level": "warning", "client": "2001:db8::7"},
        {"event": "signed in", "log_level": "info", "client": "2001:db8::7"},
    ]


@pytest.mark.parametrize("forwarded_for", ["unknown", "203.0.113.7:50000", "<script>", ""])
def test_where_the_proxy_names_no_address_the_log_names_none(
    fronted: FastAPI, forwarded_for: str
) -> None:
    client = client_at(fronted, forwarded_for)

    with structlog.testing.capture_logs() as logs:
        sign_in(client, NOT_IT)

    # Nothing of what the header held, which is no address.
    assert logs == [{"event": "sign-in failed", "log_level": "warning"}]


def test_a_proxy_that_says_nothing_is_itself_where_an_attempt_comes_from(
    fronted: FastAPI,
) -> None:
    silent = client_at(fronted, None)

    with structlog.testing.capture_logs() as logs:
        sign_in(silent, NOT_IT)

    assert logs == [{"event": "sign-in failed", "log_level": "warning", "client": PROXY}]


def test_clients_whose_address_is_not_known_wait_with_everyone_alone(
    fronted: FastAPI, timer: Timer
) -> None:
    unknown = client_at(fronted, "unknown")

    # More than one address may send without a wait, and fewer than all of them together.
    for _ in range(20):
        assert sign_in(unknown, NOT_IT).status_code == 401
    assert sign_in(unknown, NOT_IT).status_code == 429


# The Sources view


def listed(name: str, **fields: object) -> Source:
    said = {"id": name, "adapter": "rss", "url": f"https://{name}.example/rss", "category": "news"}
    return Source.model_validate(said | fields)


def catalog_source(name: str = "cisa-kev", **fields: object) -> Source:
    return listed(name, adapter="kev_json", category="vuln-data", **fields)


def polled(app: FastAPI, source: Source, **left: object) -> None:
    """Write what a poll of a source left, as the worker would."""
    state = SourceState(
        source_id=source.id, kind=source.kind, **({"consecutive_failures": 0} | left)
    )
    with app.state.engine.begin() as connection:
        save_source_state(connection, state)


def in_the_file(app: FastAPI, *sources: Source) -> None:
    """Write what the sources file says, as the worker does when it reads the file."""
    with app.state.engine.begin() as connection:
        keep_sources(connection, list(sources))


def source_rows(page: str) -> dict[str, list[str]]:
    """Each source of the page with the lines of its row as text, in the order of the page."""
    rows = re.findall(r'<li class="source[^"]*">(.*?)</li>', page, flags=re.DOTALL)
    found = {}
    for row in rows:
        lines = [re.sub(r"<[^>]+>", "", line).strip() for line in row.strip().splitlines()]
        found[lines[0]] = lines[1:]
    return found


def ago(**time: float) -> datetime:
    return NOW - timedelta(**time)


def test_the_sources_view_says_how_each_source_is_doing(app: FastAPI, client: Browser) -> None:
    fine, failing = listed("bleepingcomputer"), listed("krebs")
    never, off = listed("new-feed", category="analysis"), listed("old-feed", enabled=False)
    catalog = catalog_source()
    in_the_file(app, fine, failing, never, off, catalog)
    polled(app, fine, last_success_at=ago(minutes=12), next_poll_at=NOW + timedelta(minutes=48))
    polled(
        app,
        failing,
        last_success_at=ago(hours=3),
        consecutive_failures=3,
        last_failure="HTTP 503",
        next_poll_at=NOW + timedelta(hours=2),
    )
    polled(app, off, last_success_at=ago(days=3), next_poll_at=ago(days=3))
    polled(app, catalog, last_success_at=ago(minutes=30), next_poll_at=NOW + timedelta(minutes=30))
    add_items(app, entry("a"), entry("b", minutes_ago=3 * 24 * 60), source=fine)
    add_items(app, entry("c", minutes_ago=8 * 24 * 60), source=fine)
    add_items(app, entry("d"), source=failing)

    response = client.get("/sources")

    assert response.status_code == 200
    page = response.text
    assert "<title>Sources - Threat Feed Aggregator</title>" in page
    assert "<h1>Sources</h1>" in page
    assert '<p class="summary">5 sources. 1 is failing. 1 is switched off.</p>' in page
    # What needs a look comes first: the one that fails, then the one that was never read.
    # Then those that are read, by their ids, and last the one that is switched off.
    assert source_rows(page) == {
        "krebs": [
            "news · 1 item in the last 7 days",
            "The last 3 polls failed: HTTP 503. Last read 3 h ago. Next try in 2 h.",
        ],
        "new-feed": ["analysis · no items in the last 7 days", "Not read yet."],
        "bleepingcomputer": [
            "news · 2 items in the last 7 days",
            "Read 12 min ago. Next in 48 min.",
        ],
        # A catalog of vulnerability data gives no items to count.
        "cisa-kev": ["vuln-data", "Read 30 min ago. Next in 30 min."],
        "old-feed": ["news · no items in the last 7 days", "Switched off. Last read 3 d ago."],
    }
    assert list(source_rows(page)) == [
        "krebs",
        "new-feed",
        "bleepingcomputer",
        "cisa-kev",
        "old-feed",
    ]


def test_a_row_of_the_sources_view_is_a_heading_and_two_lines(
    app: FastAPI, client: Browser
) -> None:
    feed = listed("krebs")
    in_the_file(app, feed)
    polled(
        app,
        feed,
        last_success_at=ago(hours=3),
        consecutive_failures=2,
        last_failure="timed out",
        next_poll_at=NOW + timedelta(minutes=90),
    )

    page = client.get("/sources").text

    # That it fails is said in words and set apart by weight, not by a colour alone. The
    # moment of the last read is there in full for whoever points at it.
    assert (
        '<li class="source failing">\n'
        '<h2 class="source-id">krebs</h2>\n'
        '<p class="item-meta">news · no items in the last 7 days</p>\n'
        '<p class="source-state"><strong class="failing">The last 2 polls failed</strong>: '
        'timed out. Last read <time datetime="2026-12-18T09:00:00+00:00" '
        'title="2026-12-18 09:00 UTC">3 h ago</time>. Next try in 1 h.</p>\n'
        "</li>"
    ) in page


@pytest.mark.parametrize(
    ("left", "said"),
    [
        # One failure, and a source that was never read.
        (
            {"consecutive_failures": 1, "last_failure": "the host cannot be resolved"},
            "The last poll failed: the host cannot be resolved. Never read.",
        ),
        # A failure from before reasons were kept: the log has it.
        (
            {"consecutive_failures": 4, "last_success_at": ago(days=2)},
            "The last 4 polls failed. The log of the worker says why. Last read 2 d ago.",
        ),
        # Due: the worker gets to it with its next round, so there is no time to name.
        ({"last_success_at": ago(minutes=61), "next_poll_at": ago(minutes=1)}, "Read 1 h ago."),
        ({"last_success_at": ago(seconds=20), "next_poll_at": NOW}, "Read just now."),
        ({"last_success_at": ago(minutes=5)}, "Read 5 min ago."),
        # An hour begins with its sixtieth minute.
        (
            {"last_success_at": ago(hours=2), "next_poll_at": NOW + timedelta(minutes=59)},
            "Read 2 h ago. Next in 59 min.",
        ),
        (
            {"last_success_at": ago(hours=2), "next_poll_at": NOW + timedelta(minutes=60)},
            "Read 2 h ago. Next in 1 h.",
        ),
        # Less than a minute away is now, and days are days.
        (
            {"last_success_at": ago(hours=2), "next_poll_at": NOW + timedelta(seconds=59)},
            "Read 2 h ago.",
        ),
        (
            {
                "last_success_at": ago(hours=2),
                "next_poll_at": NOW + timedelta(hours=23, minutes=59),
            },
            "Read 2 h ago. Next in 23 h.",
        ),
        (
            {
                "consecutive_failures": 9,
                "last_failure": "HTTP 404",
                "last_success_at": ago(days=40),
                "next_poll_at": NOW + timedelta(days=1),
            },
            "The last 9 polls failed: HTTP 404. Last read 40 d ago. Next try in 1 d.",
        ),
    ],
)
def test_the_state_of_a_source_in_words(
    left: dict[str, object], said: str, app: FastAPI, client: Browser
) -> None:
    feed = listed("feed")
    in_the_file(app, feed)
    polled(app, feed, **left)

    assert source_rows(client.get("/sources").text)["feed"][1] == said


def test_of_the_sources_that_fail_the_one_that_fails_longest_stands_first(
    app: FastAPI, client: Browser
) -> None:
    names = {"a-fails-once": 1, "m-fails-most": 9, "z-fails-often": 5, "b-fails-often": 5}
    in_the_file(app, *(listed(name) for name in names), listed("fine"))
    for name, failures in names.items():
        polled(app, listed(name), consecutive_failures=failures, last_failure="timed out")
    polled(app, listed("fine"), last_success_at=ago(minutes=1))

    # By how many polls in a row failed, and of the same number by id.
    assert list(source_rows(client.get("/sources").text)) == [
        "m-fails-most",
        "b-fails-often",
        "z-fails-often",
        "a-fails-once",
        "fine",
    ]


def test_a_source_that_is_switched_off_is_not_counted_as_failing(
    app: FastAPI, client: Browser
) -> None:
    off = listed("old-feed", enabled=False)
    in_the_file(app, off, listed("fine"))
    polled(app, off, consecutive_failures=7, last_failure="HTTP 410")
    polled(app, listed("fine"), last_success_at=ago(minutes=1))

    page = client.get("/sources").text

    # The operator switched it off and knows why. What it last did is still said.
    assert '<p class="summary">2 sources. 1 is switched off.</p>' in page
    assert '<li class="source off">' in page
    assert "failing" not in page
    assert source_rows(page)["old-feed"][1] == "Switched off. Never read."


@pytest.mark.parametrize(
    ("failing", "off", "summary"),
    [
        (0, 0, "3 sources."),
        (2, 0, "3 sources. 2 are failing."),
        (0, 2, "3 sources. 2 are switched off."),
        (1, 1, "3 sources. 1 is failing. 1 is switched off."),
    ],
)
def test_the_sources_view_sums_up(
    failing: int, off: int, summary: str, app: FastAPI, client: Browser
) -> None:
    sources = [listed(f"feed-{number}", enabled=number >= off) for number in range(3)]
    in_the_file(app, *sources)
    for source in sources[3 - failing :]:
        polled(app, source, consecutive_failures=1, last_failure="timed out")

    assert f'<p class="summary">{summary}</p>' in client.get("/sources").text


def test_one_source_is_one_source(app: FastAPI, client: Browser) -> None:
    in_the_file(app, listed("only"))

    assert '<p class="summary">1 source.</p>' in client.get("/sources").text


def test_the_sources_view_before_the_worker_has_started(client: Browser) -> None:
    response = client.get("/sources")

    assert response.status_code == 200
    assert (
        '<p class="empty">No source is listed yet. The worker lists them when it starts.</p>'
        in (response.text)
    )
    assert "summary" not in response.text


def test_the_sources_view_shows_what_it_reads_as_text(app: FastAPI, client: Browser) -> None:
    # Ids and categories come from the sources file through the worker, which checks them,
    # and a reason is the worker's own words. A page trusts none of that: the database may
    # have been written by something else.
    hostile = '<script>alert("1")</script>'
    with app.state.engine.begin() as connection:
        connection.execute(
            insert(SourceState).values(
                source_id=f"id {hostile}",
                kind="items",
                category=f"category {hostile}",
                consecutive_failures=1,
                last_failure=f"reason {hostile}",
            )
        )

    page = client.get("/sources").text

    assert "<script" not in page
    for field in ("id", "category", "reason"):
        assert f"{field} &lt;script&gt;alert(&#34;1&#34;)&lt;/script&gt;" in page


def test_the_sources_view_needs_no_script_and_names_no_address(
    app: FastAPI, client: Browser
) -> None:
    feed = listed("krebs")
    in_the_file(app, feed)
    polled(app, feed, last_success_at=ago(minutes=5))

    page = client.get("/sources").text

    # Nothing to mark and no list of articles to move through.
    assert "<script" not in page
    assert "<form" not in page
    # The address of a source never reaches the database that the dashboard reads.
    assert "krebs.example" not in page
    assert "https://" not in page


def test_the_sources_view_changes_nothing(app: FastAPI, client: Browser) -> None:
    feed = listed("krebs")
    in_the_file(app, feed)
    polled(app, feed, last_success_at=ago(minutes=5), consecutive_failures=2, last_failure="x")

    def stored() -> list[tuple[object, ...]]:
        with app.state.engine.connect() as connection:
            return [tuple(row) for row in connection.execute(select(SourceState))]

    before = stored()
    assert client.get("/sources").status_code == 200

    assert stored() == before
    assert client.post("/sources").status_code == 405


# Vulnerability data that has gone stale


def test_a_catalog_that_fails_for_a_day_is_pointed_out_where_its_data_is_shown(
    app: FastAPI, client: Browser
) -> None:
    add_items(app, entry(cves=("CVE-2026-1000",)))
    sources_read(app)
    catalog = catalog_source()
    in_the_file(app, CERT, catalog)
    polled(app, catalog, last_success_at=ago(hours=30), consecutive_failures=5, last_failure="x")

    notice = (
        '<p class="notice" role="status">Vulnerability data may be out of date: cisa-kev has not '
        'been read for a day or more. <a href="/sources">Sources</a> says why.</p>'
    )
    for path in ("/vulnerabilities", "/vulnerabilities/CVE-2026-1000"):
        assert notice in client.get(path).text
    # The other views show articles, and say nothing of it.
    for path in ("/", "/feed"):
        assert "out of date" not in client.get(path).text


@pytest.mark.parametrize(
    ("names", "said"),
    [
        (["cisa-kev", "first-epss"], "cisa-kev and first-epss have not been read"),
        (["cisa-kev", "first-epss", "nvd"], "cisa-kev, first-epss and nvd have not been read"),
    ],
)
def test_several_stale_catalogs_are_named_together(
    names: list[str], said: str, app: FastAPI, client: Browser
) -> None:
    add_items(app, entry(cves=("CVE-2026-1000",)))
    catalogs = [catalog_source(name) for name in names]
    in_the_file(app, *catalogs)
    for catalog in catalogs:
        polled(app, catalog, last_success_at=ago(days=2), consecutive_failures=1)

    page = client.get("/vulnerabilities").text

    assert f"Vulnerability data may be out of date: {said} for a day or more." in page


@pytest.mark.parametrize(
    "left",
    [
        # Read within the day.
        {"last_success_at": ago(hours=23), "consecutive_failures": 3},
        # Old, and not failing: NVD is asked only while there is something to ask.
        {"last_success_at": ago(days=9), "consecutive_failures": 0},
        # Never read: nothing that the page shows came from it.
        {"consecutive_failures": 3},
    ],
)
def test_a_catalog_that_is_not_stale_is_not_pointed_out(
    left: dict[str, object], app: FastAPI, client: Browser
) -> None:
    add_items(app, entry(cves=("CVE-2026-1000",)))
    sources_read(app)
    catalog = catalog_source()
    in_the_file(app, CERT, catalog)
    polled(app, catalog, **left)

    for path in ("/vulnerabilities", "/vulnerabilities/CVE-2026-1000"):
        assert "notice" not in client.get(path).text
