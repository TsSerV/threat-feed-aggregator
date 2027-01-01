"""The dashboard in a real browser: what its script does, and an accessibility check.

The other tests read the pages as text. These start a real server and drive Chromium, so
they show what only a browser can: the keys, a button that marks without a new page, the
content security policy at work, and the pages as a tool for accessibility judges them.

They are left out of `make check` and run by `make browser`, which CI does in a job of its
own. They need the browser of Playwright: `uv run playwright install --only-shell chromium`.
"""

import base64
import re
import socket
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from textwrap import indent
from typing import Literal

import pytest
import uvicorn
from axe_playwright_python.sync_playwright import Axe  # type: ignore[import-untyped]  # the package has no type information
from fastapi import FastAPI
from playwright.sync_api import (
    Browser,
    BrowserContext,
    Locator,
    Page,
    Route,
    expect,
    sync_playwright,
)
from sqlalchemy import delete, update

from threat_feed_aggregator import epss, nvd, web
from threat_feed_aggregator.database import migrate
from threat_feed_aggregator.kev import KnownExploited
from threat_feed_aggregator.models import Item, LoginSession, SourceState
from threat_feed_aggregator.normalise import CleanEntry
from threat_feed_aggregator.passwords import hash_password
from threat_feed_aggregator.settings import load_settings
from threat_feed_aggregator.signals import replace_epss, replace_kev, save_nvd
from threat_feed_aggregator.sources import Source
from threat_feed_aggregator.state import load_states
from threat_feed_aggregator.store import item_id, keep_sources, save_source_state, store_entries

pytestmark = pytest.mark.browser

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
PHRASE = "correct horse battery staple"
CVE = "CVE-2026-1000"
# One that NVD has taken back, and those that one article names together.
REJECTED = "CVE-2026-2000"
TOGETHER = tuple(f"CVE-2026-30{number:02}" for number in range(1, 9))
# One whose every text is as long as a feed, a catalog or the profile can make it.
WORDY = "CVE-2026-4000"
# A word that a browser finds no place to break.
ENDLESS = "pneumonoultramicroscopic" * 4
# The name of a site, with a part as long as a part of one can be.
LONG_SITE = "a" + "verylongnameofasite" * 3 + "abc.example"
READER = "alice@example.com"
SOURCE = Source.model_validate(
    {"id": "cert-example", "adapter": "rss", "url": "https://cert.example/rss", "category": "gov"}
)
VENDOR = Source.model_validate(
    {
        "id": "vendor-example",
        "adapter": "rss",
        "url": "https://vendor.example/rss",
        "category": "vendor",
    }
)
READ = re.compile(r"(^|\s)read(\s|$)")
BOOKMARKED = re.compile(r"(^|\s)bookmarked(\s|$)")
# What stands in for every other site: no test asks the network for anything.
ELSEWHERE = "<!doctype html><html lang=en><title>Elsewhere</title><h1>Elsewhere</h1>"
Scheme = Literal["light", "dark"]


# The dashboard behind a real server


def fill(app: FastAPI) -> None:
    """Three items of today, the first about a CVE that every source of vulnerability data
    knows, and the second one a priority with its reasons.
    """
    entries = [
        CleanEntry(
            title=f"Story {name}",
            url=f"https://news.example/{name}",
            excerpt=f"What story {name} is about.",
            published_at=NOW - timedelta(minutes=minutes),
            cves=cves,
            tags=tags,
        )
        for name, minutes, cves, tags in (
            ("a", 10, (CVE,), ("CWE-79",)),
            ("b", 20, (), ("postmortem",)),
            ("c", 30, (), ()),
        )
    ]
    record = nvd.Record(
        CVE,
        "Analyzed",
        NOW - timedelta(days=2),
        "A flaw in Example Server.",
        nvd.Cvss(9.8, "3.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "nvd"),
        (),
    )
    scores = epss.parse(f"cve,epss,percentile\n{CVE},0.5,0.9\n".encode())
    with app.state.engine.begin() as connection:
        store_entries(connection, SOURCE, entries, now=NOW)
        replace_kev(connection, [KnownExploited(CVE, date(2026, 12, 1), "A flaw", True)])
        replace_epss(connection, scores)
        save_nvd(connection, record)
        connection.execute(
            update(Item)
            .where(Item.url == "https://news.example/b")
            .values(score=80, band="priority", reasons=["names nginx", "known exploited"])
        )


def fill_more(app: FastAPI) -> None:
    """What a page can show besides: every kind of line of a row and of a page."""

    def story(
        name: str,
        age: timedelta,
        cves: tuple[str, ...] = (),
        tags: tuple[str, ...] = (),
        site: str = "https://other.example",
    ) -> CleanEntry:
        return CleanEntry(
            title=f"Story {name}",
            url=f"{site}/{name}",
            excerpt=f"What story {name} is about.",
            published_at=NOW - age,
            cves=cves,
            tags=tags,
        )

    many = ("postmortem", "CWE-20", "CWE-22", "CWE-78", "CWE-89", "CWE-94", "CWE-119")
    entries = [
        # The same story as the one about the CVE, from another site, and from one whose
        # address is no link.
        story("d", timedelta(minutes=40), (CVE,)),
        story("f", timedelta(minutes=60), (CVE,), site="http://plain.example"),
        story("i", timedelta(minutes=65), (CVE,), site=f"https://{LONG_SITE}"),
        # One that scores below the feed.
        story("e", timedelta(minutes=50)),
        # More tags and more CVEs than a row shows.
        story("g", timedelta(minutes=70), TOGETHER, many),
        story("r", timedelta(days=3), (REJECTED,)),
        # More than a page of the Feed view, and more about one CVE than its card shows.
        *(
            story(f"h{number}", timedelta(days=2, minutes=number), (CVE,) if number < 8 else ())
            for number in range(60)
        ),
    ]
    wordy = CleanEntry(
        title=f"Story w, {ENDLESS} and what came of it for everyone who runs it",
        url=f"https://{LONG_SITE}/w",
        excerpt=f"What story w is about: {ENDLESS}. " * 3,
        published_at=NOW - timedelta(minutes=80),
        cves=(WORDY,),
        tags=("postmortem",),
    )
    described = nvd.Record(
        WORDY,
        "Analyzed",
        NOW - timedelta(days=1),
        f"A flaw in {ENDLESS}, in /a/path/{ENDLESS}/that/goes/on.",
        nvd.Cvss(
            9.3,
            "4.0",
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A/CR:H/IR:H/AR:H",
            "cna",
        ),
        (),
    )
    exploited = [
        KnownExploited(CVE, date(2026, 12, 1), "A flaw", True),
        KnownExploited(WORDY, date(2026, 12, 2), f"A flaw of {ENDLESS} in every version", False),
    ]
    told = [
        "https://news.example/a",
        "https://other.example/d",
        "http://plain.example/f",
        f"https://{LONG_SITE}/i",
    ]
    taken_back = nvd.Record(REJECTED, "Rejected", NOW - timedelta(days=30), "Not a flaw.", None, ())
    with app.state.engine.begin() as connection:
        store_entries(connection, VENDOR, [*entries, wordy], now=NOW)
        save_nvd(connection, taken_back)
        save_nvd(connection, described)
        replace_kev(connection, exploited)
        connection.execute(
            update(Item)
            .where(Item.url == wordy.url)
            .values(score=45, reasons=[f"stack: {ENDLESS} (title and excerpt)", "official source"])
        )
        connection.execute(
            update(Item)
            .where(Item.url.in_(told))
            .values(cluster_id=item_id("https://news.example/a"))
        )
        connection.execute(
            update(Item).where(Item.url == "https://other.example/e").values(score=5, band="stored")
        )
        # The sources, in every state that the Sources view has a line for. No feed was
        # read for three days, and a catalog of vulnerability data fails for as long.
        catalog = Source.model_validate(
            {
                "id": "catalog",
                "adapter": "kev_json",
                "url": "https://kev.example/",
                "category": "vuln-data",
            }
        )
        new = Source.model_validate(
            {
                "id": "not-read-yet",
                "adapter": "rss",
                "url": "https://new.example/",
                "category": "news",
            }
        )
        off = Source.model_validate(
            {
                "id": "switched-off",
                "adapter": "rss",
                "url": "https://off.example/",
                "category": "analysis",
                "enabled": False,
            }
        )
        keep_sources(connection, [SOURCE, VENDOR, catalog, new, off])
        long_ago = NOW - timedelta(days=3)
        for source, left in (
            (VENDOR, {"last_success_at": long_ago, "next_poll_at": NOW + timedelta(minutes=40)}),
            (
                SOURCE,
                {
                    "last_success_at": long_ago,
                    "consecutive_failures": 12,
                    # The longest reason there is: a feed that moved to a site of a long name.
                    "last_failure": f"redirect to another site: {LONG_SITE}",
                    "next_poll_at": NOW + timedelta(hours=20),
                },
            ),
            (
                catalog,
                {
                    "last_success_at": long_ago,
                    "consecutive_failures": 3,
                    "last_failure": "HTTP 503",
                },
            ),
            (off, {"last_success_at": long_ago}),
        ):
            save_source_state(
                connection,
                SourceState(
                    source_id=source.id, kind=source.kind, **({"consecutive_failures": 0} | left)
                ),
            )


@dataclass
class Served:
    """The dashboard as a browser reaches it."""

    app: FastAPI
    url: str

    def states(self, *names: str) -> dict[str, tuple[bool, bool]]:
        """What is marked in the database: for each of the stories whether it is read and
        whether it is bookmarked.
        """
        ids = {name: item_id(f"https://news.example/{name}") for name in names}
        with self.app.state.engine.connect() as connection:
            found = load_states(connection, list(ids.values()))
        return {
            name: (found[item].read, found[item].bookmarked) if item in found else (False, False)
            for name, item in ids.items()
        }


@pytest.fixture(scope="module")
def known() -> str:
    """The hash of the phrase, as `tfa hash-password` makes it."""
    return hash_password(PHRASE).text


@pytest.fixture
def serve(known: str, monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[..., Served]]:
    """Starts the dashboard in a mode behind a real server on this machine. Each one that a
    test starts is on the same database, which the first one fills.
    """
    servers: list[tuple[uvicorn.Server, threading.Thread, FastAPI]] = []

    def start(
        mode: str = "none", *, stored: bool = True, full: bool = False, proxy: str = "127.0.0.1"
    ) -> Served:
        given = {
            # Locked is the login without a password to compare with.
            "TFA_AUTH_MODE": "password" if mode == "locked" else mode,
            "TFA_PASSWORD_HASH": known if mode == "password" else None,
            # The browser stands where the proxy would: it is the peer, and it names the reader.
            "TFA_TRUSTED_PROXIES": proxy if mode == "proxy" else None,
            "TFA_PROXY_USER_HEADER": "Remote-User" if mode == "proxy" else None,
            "TFA_PROXY_USERS": READER if mode == "proxy" else None,
        }
        for name, value in given.items():
            if value is None:
                monkeypatch.delenv(name, raising=False)
            else:
                monkeypatch.setenv(name, value)
        settings = load_settings()
        migrate(settings)
        app = web.create_app(settings, clock=lambda: NOW)
        if stored and not servers:
            fill(app)
            if full:
                fill_more(app)
        # A port that is free, taken here and handed to the server, so that nothing else
        # takes it in between.
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        # With what `web.run` gives the server.
        config = uvicorn.Config(
            app,
            log_config=None,
            access_log=False,
            server_header=False,
            proxy_headers=False,
        )
        server = uvicorn.Server(config)
        thread = threading.Thread(target=server.run, args=([listener],), daemon=True)
        thread.start()
        deadline = time.monotonic() + 10
        while not server.started:
            assert thread.is_alive(), "the server did not start"
            assert time.monotonic() < deadline, "the server took too long to start"
            time.sleep(0.01)
        servers.append((server, thread, app))
        return Served(app, f"http://127.0.0.1:{port}")

    yield start
    for server, thread, app in servers:
        server.should_exit = True
        thread.join(10)
        web.close(app)
        assert not thread.is_alive(), "the server did not stop"


# A browser


@pytest.fixture(scope="module")
def chromium() -> Iterator[Browser]:
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        yield browser
        browser.close()


@dataclass
class Tab:
    """A tab of a browser, with what it asked of other sites and what went wrong in it."""

    page: Page
    # The addresses that were asked for beyond the dashboard.
    elsewhere: list[str] = field(default_factory=list)
    # What the console said was an error, and errors of the script.
    errors: list[str] = field(default_factory=list)

    def stayed(self) -> bool:
        """Whether the page is still the one that `stays` marked: nothing was read anew."""
        return bool(self.page.evaluate("window.stayed === true"))

    def stays(self) -> None:
        self.page.evaluate("window.stayed = true")


@pytest.fixture
def open_tab(chromium: Browser) -> Iterator[Callable[..., Tab]]:
    """Opens a tab at an address of the dashboard. Whatever it asks of another site is
    answered here, and written down.
    """
    contexts: list[BrowserContext] = []

    def open_at(
        address: str,
        *,
        width: int = 900,
        scheme: Scheme = "light",
        script: bool = True,
        headers: dict[str, str] | None = None,
        forced_colors: bool = False,
        still: bool = False,
    ) -> Tab:
        own = re.match(r"https?://[^/]+", address)
        assert own is not None
        context = chromium.new_context(
            viewport={"width": width, "height": 800},
            color_scheme=scheme,
            java_script_enabled=script,
            # What a proxy in front of the dashboard would add to every request.
            extra_http_headers=headers,
            # The colours of the reader in place of those of the page, as Windows does it.
            forced_colors="active" if forced_colors else "none",
            reduced_motion="reduce" if still else "no-preference",
        )
        contexts.append(context)
        tab = Tab(context.new_page())

        def answer(route: Route) -> None:
            if route.request.url.startswith(own.group() + "/"):
                route.continue_()
            else:
                tab.elsewhere.append(route.request.url)
                route.fulfill(status=200, content_type="text/html", body=ELSEWHERE)

        context.route("**/*", answer)
        tab.page.on(
            "console",
            lambda message: tab.errors.append(message.text) if message.type == "error" else None,
        )
        tab.page.on("pageerror", lambda error: tab.errors.append(str(error)))
        tab.page.goto(address)
        return tab

    yield open_at
    for context in contexts:
        context.close()


def row(page: Page, name: str) -> Locator:
    """The row of one of the stories."""
    link = page.locator(f'.item-title a[href="https://news.example/{name}"]')
    return page.locator("li.item").filter(has=link)


def sign_in(page: Page, dashboard: Served) -> None:
    """Type the phrase into the login page, which is open, and arrive at Today."""
    # The field takes the focus by itself, a moment after the page is there.
    expect(page.locator("#password")).to_be_focused()
    page.keyboard.type(PHRASE)
    page.keyboard.press("Enter")
    page.wait_for_url(dashboard.url + "/")


# The keys


def test_the_script_shows_the_keys_and_asks_no_other_site(
    serve: Callable[..., Served], open_tab: Callable[..., Tab]
) -> None:
    dashboard = serve()

    for address in ("/", "/feed", "/vulnerabilities", f"/vulnerabilities/{CVE}"):
        tab = open_tab(dashboard.url + address)

        # Hidden in the markup, and shown by the script: where the keys work.
        expect(tab.page.locator("#keys")).to_be_visible()
        # The content security policy let the script and the style in, and nothing was
        # asked of anyone else. A browser gives a page a margin until a style takes it away.
        assert tab.errors == [], address
        assert tab.elsewhere == [], address
        assert tab.page.evaluate("getComputedStyle(document.body).marginTop") == "0px"


# What a page would do if text from a feed ever reached it as markup: run a script of its
# own, in a tag or in an attribute, style itself, and ask another site for a picture.
PLANTED = """() => {
  document.body.insertAdjacentHTML("beforeend",
    '<button id="planted" onclick="window.pressed = true">Planted</button>' +
    '<style>#planted { margin-left: 123px; }</style>' +
    '<img src="https://elsewhere.example/picture.png" alt="">');
  const script = document.createElement("script");
  script.textContent = "window.ran = true";
  document.head.append(script);
  document.getElementById("planted").click();
  return [window.ran === true, window.pressed === true,
          getComputedStyle(document.getElementById("planted")).marginLeft];
}"""


def test_the_browser_keeps_to_the_content_security_policy_of_the_dashboard(
    serve: Callable[..., Served], open_tab: Callable[..., Tab]
) -> None:
    tab = open_tab(serve().url + "/")

    ran, pressed, margin = tab.page.evaluate(PLANTED)

    # Nothing of it happened, and the browser said why.
    assert (ran, pressed, margin) == (False, False, "0px")
    assert tab.elsewhere == []
    assert len(tab.errors) == 4
    assert all("Content Security Policy" in error for error in tab.errors)


def test_j_and_k_move_through_the_items(
    serve: Callable[..., Served], open_tab: Callable[..., Tab]
) -> None:
    tab = open_tab(serve().url + "/")
    page = tab.page
    titles = page.locator(".item-title a")
    expect(titles).to_have_count(3)

    # The priority stands first, then the feed, newest first.
    page.keyboard.press("j")
    expect(titles.nth(0)).to_be_focused()
    expect(titles.nth(0)).to_have_text("Story b")
    page.keyboard.press("j")
    expect(titles.nth(1)).to_be_focused()
    page.keyboard.press("k")
    expect(titles.nth(0)).to_be_focused()
    # At either end the focus stays where it is.
    page.keyboard.press("k")
    expect(titles.nth(0)).to_be_focused()
    for _ in range(5):
        page.keyboard.press("j")
    expect(titles.nth(2)).to_be_focused()
    assert tab.errors == []


def test_k_before_any_key_goes_to_the_first_item(
    serve: Callable[..., Served], open_tab: Callable[..., Tab]
) -> None:
    tab = open_tab(serve().url + "/")

    tab.page.keyboard.press("k")

    expect(tab.page.locator(".item-title a").first).to_be_focused()
    assert tab.errors == []


def test_m_marks_the_item_in_focus_as_read_without_a_new_page(
    serve: Callable[..., Served], open_tab: Callable[..., Tab]
) -> None:
    dashboard = serve()
    tab = open_tab(dashboard.url + "/")
    page = tab.page
    tab.stays()
    first = row(page, "b")
    expect(page.locator("#unread")).to_have_text("3")

    page.keyboard.press("j")
    page.keyboard.press("m")

    expect(first).to_have_class(READ)
    expect(first.locator(".mark-read button")).to_have_text("Mark unread")
    expect(first.locator(".mark-read button")).to_have_attribute(
        "aria-label", "Mark unread: Story b"
    )
    expect(page.locator("#unread")).to_have_text("2")
    # The focus is where it was, so the next key goes on from there.
    expect(first.locator(".item-title a")).to_be_focused()
    assert tab.stayed()
    assert dashboard.states("a", "b", "c") == {
        "a": (False, False),
        "b": (True, False),
        "c": (False, False),
    }

    # The same key takes the mark back.
    page.keyboard.press("m")

    expect(first).not_to_have_class(READ)
    expect(first.locator(".mark-read button")).to_have_text("Mark read")
    expect(page.locator("#unread")).to_have_text("3")
    assert tab.stayed()
    assert dashboard.states("b") == {"b": (False, False)}
    assert tab.errors == []


def test_b_bookmarks_the_item_in_focus_without_a_new_page(
    serve: Callable[..., Served], open_tab: Callable[..., Tab]
) -> None:
    dashboard = serve()
    tab = open_tab(dashboard.url + "/")
    page = tab.page
    tab.stays()
    second = row(page, "a")

    page.keyboard.press("j")
    page.keyboard.press("j")
    page.keyboard.press("b")

    expect(second).to_have_class(BOOKMARKED)
    expect(second.locator(".mark-bookmark button")).to_have_text("Remove bookmark")
    expect(second.locator(".mark-bookmark button")).to_have_attribute(
        "aria-label", "Remove bookmark: Story a"
    )
    # A bookmark is no reading: the count of the unread stays.
    expect(page.locator("#unread")).to_have_text("3")
    expect(second).not_to_have_class(READ)
    assert tab.stayed()
    assert dashboard.states("a") == {"a": (False, True)}

    page.keyboard.press("b")

    expect(second).not_to_have_class(BOOKMARKED)
    expect(second.locator(".mark-bookmark button")).to_have_text("Bookmark")
    assert dashboard.states("a") == {"a": (False, False)}
    assert tab.errors == []


def test_o_opens_the_article_in_focus_in_a_new_tab_and_marks_it_as_read(
    serve: Callable[..., Served], open_tab: Callable[..., Tab]
) -> None:
    dashboard = serve()
    tab = open_tab(dashboard.url + "/")
    page = tab.page
    tab.stays()

    page.keyboard.press("j")
    with page.context.expect_page() as opened:
        page.keyboard.press("o")

    article = opened.value
    article.wait_for_load_state()
    assert article.url == "https://news.example/b"
    # The new tab cannot reach the one it came from.
    assert article.evaluate("window.opener === null")
    assert tab.elsewhere == ["https://news.example/b"]
    expect(row(page, "b")).to_have_class(READ)
    expect(page.locator("#unread")).to_have_text("2")
    assert tab.stayed()
    assert dashboard.states("b") == {"b": (True, False)}


def test_an_article_that_is_opened_with_the_pointer_is_marked_as_read_too(
    serve: Callable[..., Served], open_tab: Callable[..., Tab]
) -> None:
    dashboard = serve()
    tab = open_tab(dashboard.url + "/")
    page = tab.page
    tab.stays()

    with page.context.expect_page():
        row(page, "c").locator(".item-title a").click()

    expect(row(page, "c")).to_have_class(READ)
    assert tab.stayed()
    assert dashboard.states("c") == {"c": (True, False)}
    # An article that is read already stays read when it is opened again.
    with page.context.expect_page():
        row(page, "c").locator(".item-title a").click()
    expect(row(page, "c")).to_have_class(READ)
    expect(page.locator("#unread")).to_have_text("2")
    assert dashboard.states("c") == {"c": (True, False)}


def test_a_key_does_nothing_before_an_item_is_in_focus(
    serve: Callable[..., Served], open_tab: Callable[..., Tab]
) -> None:
    dashboard = serve()
    tab = open_tab(dashboard.url + "/")
    tab.stays()

    for key in ("m", "b", "o", "x", "Enter"):
        tab.page.keyboard.press(key)

    expect(tab.page.locator("#unread")).to_have_text("3")
    assert tab.stayed()
    assert len(tab.page.context.pages) == 1
    assert dashboard.states("a", "b", "c") == dict.fromkeys("abc", (False, False))
    assert tab.errors == []


@pytest.mark.parametrize("held", ["Control", "Meta", "Alt"])
def test_a_key_that_is_pressed_with_another_one_held_is_left_to_the_browser(
    serve: Callable[..., Served], open_tab: Callable[..., Tab], held: str
) -> None:
    dashboard = serve()
    tab = open_tab(dashboard.url + "/")
    page = tab.page

    page.keyboard.press("j")
    for key in ("j", "m", "b"):
        page.keyboard.press(f"{held}+{key}")

    expect(page.locator(".item-title a").first).to_be_focused()
    expect(page.locator("#unread")).to_have_text("3")
    assert dashboard.states("b") == {"b": (False, False)}


def test_the_slash_leads_to_the_search_and_a_key_that_is_typed_there_is_a_letter(
    serve: Callable[..., Served], open_tab: Callable[..., Tab]
) -> None:
    dashboard = serve()
    tab = open_tab(dashboard.url + "/feed?q=story")
    page = tab.page
    search = page.locator("#q")

    page.keyboard.press("/")

    expect(search).to_be_focused()
    # What was searched for is selected, so the next word takes its place.
    selected = "(() => { const q = document.getElementById('q');"
    selected += " return [q.selectionStart, q.selectionEnd]; })()"
    assert page.evaluate(selected) == [0, len("story")]
    page.keyboard.type("jmb/")
    expect(search).to_have_value("jmb/")
    expect(search).to_be_focused()
    assert dashboard.states("a", "b", "c") == dict.fromkeys("abc", (False, False))

    page.keyboard.press("Enter")

    page.wait_for_url(re.compile(r"/feed\?q=jmb%2F(&|$)"))
    expect(page.locator("#q")).to_have_value("jmb/")
    assert tab.errors == []


@pytest.mark.parametrize("field", ["#category", "#tag", "#from", "input[name=unread]"])
def test_a_key_that_is_pressed_in_a_field_of_the_filters_is_left_to_the_field(
    serve: Callable[..., Served], open_tab: Callable[..., Tab], field: str
) -> None:
    dashboard = serve()
    page = open_tab(dashboard.url + "/feed").page
    page.locator("summary").click()
    target = page.locator(field)

    target.focus()
    for key in ("j", "k", "m", "b", "o", "/"):
        page.keyboard.press(key)

    expect(target).to_be_focused()
    assert len(page.context.pages) == 1
    assert dashboard.states("a", "b", "c") == dict.fromkeys("abc", (False, False))


def test_the_slash_leads_to_the_search_where_nothing_is_listed(
    serve: Callable[..., Served], open_tab: Callable[..., Tab]
) -> None:
    page = open_tab(serve().url + "/feed?q=nothing-of-the-kind").page
    expect(page.locator(".item-title a")).to_have_count(0)

    page.keyboard.press("/")

    expect(page.locator("#q")).to_be_focused()


def test_in_the_list_of_cves_the_keys_move_and_open_and_mark_nothing(
    serve: Callable[..., Served], open_tab: Callable[..., Tab]
) -> None:
    dashboard = serve()
    tab = open_tab(dashboard.url + "/vulnerabilities")
    page = tab.page

    page.keyboard.press("j")
    expect(page.locator(".cve-title a").first).to_be_focused()
    page.keyboard.press("m")
    page.keyboard.press("b")
    assert dashboard.states("a") == {"a": (False, False)}
    page.keyboard.press("o")

    # The page of the CVE, in the same tab: it is a page of the dashboard.
    page.wait_for_url(f"**/vulnerabilities/{CVE}")
    expect(page.locator("h1")).to_have_text(CVE)
    assert tab.errors == []
    assert tab.elsewhere == []


# The buttons


def test_a_button_marks_without_a_new_page_and_becomes_the_button_for_the_other_state(
    serve: Callable[..., Served], open_tab: Callable[..., Tab]
) -> None:
    dashboard = serve()
    tab = open_tab(dashboard.url + "/")
    page = tab.page
    tab.stays()
    story = row(page, "a")
    read, keep = story.locator(".mark-read button"), story.locator(".mark-bookmark button")

    read.click()
    expect(read).to_have_text("Mark unread")
    expect(story).to_have_class(READ)
    keep.click()
    expect(keep).to_have_text("Remove bookmark")
    expect(story).to_have_class(BOOKMARKED)
    assert dashboard.states("a") == {"a": (True, True)}

    # Each button now does the opposite, to the same item.
    read.click()
    expect(read).to_have_text("Mark read")
    keep.click()
    expect(keep).to_have_text("Bookmark")
    expect(story).not_to_have_class(READ)
    expect(story).not_to_have_class(BOOKMARKED)

    assert tab.stayed()
    assert dashboard.states("a", "b", "c") == dict.fromkeys("abc", (False, False))
    assert tab.errors == []


@pytest.mark.parametrize("address", ["/feed", f"/vulnerabilities/{CVE}"])
def test_a_button_marks_without_a_new_page_on_the_other_pages_that_list_items(
    serve: Callable[..., Served], open_tab: Callable[..., Tab], address: str
) -> None:
    dashboard = serve()
    tab = open_tab(dashboard.url + address)
    tab.stays()
    story = row(tab.page, "a")

    story.locator(".mark-read button").click()

    expect(story).to_have_class(READ)
    assert tab.stayed()
    assert dashboard.states("a") == {"a": (True, False)}
    # After a new reading of the page the row is as the script left it.
    tab.page.reload()
    expect(row(tab.page, "a")).to_have_class(READ)
    expect(row(tab.page, "a").locator(".mark-read button")).to_have_text("Mark unread")


@pytest.mark.parametrize("key", ["Enter", "Space"])
def test_a_button_that_is_pressed_with_the_keyboard_keeps_the_focus(
    serve: Callable[..., Served], open_tab: Callable[..., Tab], key: str
) -> None:
    dashboard = serve()
    page = open_tab(dashboard.url + "/").page
    story = row(page, "a")
    button = story.locator(".mark-read button")

    button.focus()
    page.keyboard.press(key)

    expect(button).to_have_text("Mark unread")
    assert dashboard.states("a") == {"a": (True, False)}
    # The reader is where they were, and the next key goes on from there, not from the top
    # of the page.
    expect(button).to_be_focused()
    page.keyboard.press("Tab")
    expect(story.locator(".mark-bookmark button")).to_be_focused()


def test_the_whole_day_is_marked_by_its_button(
    serve: Callable[..., Served], open_tab: Callable[..., Tab]
) -> None:
    dashboard = serve()
    page = open_tab(dashboard.url + "/").page

    page.get_by_role("button", name="Mark all as read").click()

    # A form like any other: the page is read anew, and nothing is left unread.
    expect(page.locator("li.item.read")).to_have_count(3)
    expect(page.locator("#unread")).to_have_count(0)
    assert dashboard.states("a", "b", "c") == dict.fromkeys("abc", (True, False))


def test_where_the_change_is_not_made_the_browser_sends_the_form_and_shows_the_answer(
    serve: Callable[..., Served], open_tab: Callable[..., Tab]
) -> None:
    dashboard = serve()
    tab = open_tab(dashboard.url + "/")
    page = tab.page
    # The dashboard answers a button with something that is no way back to the page.
    broken = "<!doctype html><title>Broken</title><h1>The change was not made</h1>"
    page.route(
        "**/items/**",
        lambda route: route.fulfill(status=500, content_type="text/html", body=broken),
    )

    row(page, "a").locator(".mark-read button").click()

    # Not a row that says read while the item is not.
    expect(page.locator("h1")).to_have_text("The change was not made")
    assert dashboard.states("a") == {"a": (False, False)}


def test_a_button_that_is_pressed_twice_at_once_makes_one_change(
    serve: Callable[..., Served], open_tab: Callable[..., Tab]
) -> None:
    dashboard = serve()
    tab = open_tab(dashboard.url + "/")
    page = tab.page
    asked: list[str] = []
    page.on(
        "request", lambda request: asked.append(request.url) if request.method == "POST" else None
    )

    page.evaluate(
        """() => {
            const form = document.querySelector(".mark-read");
            form.requestSubmit();
            form.requestSubmit();
        }"""
    )

    expect(page.locator("li.item.read")).to_have_count(1)
    expect(page.locator("#unread")).to_have_text("2")
    assert len(asked) == 1


# Without the script


def test_without_the_script_the_buttons_are_forms_and_the_keys_are_not_offered(
    serve: Callable[..., Served], open_tab: Callable[..., Tab]
) -> None:
    dashboard = serve()
    tab = open_tab(dashboard.url + "/", script=False)
    page = tab.page

    expect(page.locator("#keys")).to_be_hidden()
    page.keyboard.press("j")
    expect(page.locator(".item-title a").first).not_to_be_focused()

    row(page, "a").locator(".mark-read button").click()

    # The answer leads back to the row on the page it came from.
    page.wait_for_url(re.compile(r"/#item-[0-9a-f]{64}$"))
    expect(row(page, "a")).to_have_class(READ)
    expect(row(page, "a").locator(".mark-read button")).to_have_text("Mark unread")
    expect(page.locator("#unread")).to_have_text("2")
    assert dashboard.states("a") == {"a": (True, False)}

    row(page, "a").locator(".mark-bookmark button").click()
    expect(row(page, "a")).to_have_class(BOOKMARKED)
    assert dashboard.states("a") == {"a": (True, True)}


def test_without_the_script_a_button_of_the_feed_view_leads_back_to_the_view_as_it_was(
    serve: Callable[..., Served], open_tab: Callable[..., Tab]
) -> None:
    dashboard = serve()
    page = open_tab(dashboard.url + "/feed?q=story&unread=1", script=False).page

    row(page, "c").locator(".mark-bookmark button").click()

    page.wait_for_url(re.compile(r"/feed\?q=story&unread=1#item-[0-9a-f]{64}$"))
    expect(row(page, "c")).to_have_class(BOOKMARKED)
    expect(page.locator("#q")).to_have_value("story")


# The login


def test_the_login_form_signs_in_and_the_button_in_the_header_signs_out(
    serve: Callable[..., Served], open_tab: Callable[..., Tab]
) -> None:
    dashboard = serve("password")
    tab = open_tab(dashboard.url + "/feed")
    page = tab.page

    # Every page leads to the login, whose one field is ready to be typed into.
    page.wait_for_url("**/login")
    expect(page.locator("#password")).to_be_focused()
    expect(page.get_by_role("navigation")).to_have_count(0)

    page.keyboard.type("not the phrase at all")
    page.keyboard.press("Enter")

    expect(page.get_by_role("alert")).to_have_text("That is not the password.")
    # The form again, without what was typed.
    expect(page.locator("#password")).to_have_value("")
    expect(page.locator("#password")).to_be_focused()

    page.keyboard.type(PHRASE)
    page.keyboard.press("Enter")

    # To Today, whatever was asked for before.
    page.wait_for_url(dashboard.url + "/")
    expect(page.locator("li.item")).to_have_count(3)
    # The cookie of the session is out of reach of a script.
    assert page.evaluate("document.cookie") == ""
    [cookie] = page.context.cookies()
    assert (cookie["name"], cookie["httpOnly"], cookie["sameSite"]) == (
        "tfa_session",
        True,
        "Strict",
    )

    page.get_by_role("button", name="Sign out").click()

    page.wait_for_url("**/login")
    assert page.context.cookies() == []
    # The login again, ready to be typed into, with the outline of what is in focus.
    expect(page.locator("#password")).to_be_focused()
    assert page.evaluate("getComputedStyle(document.activeElement).outlineStyle") == "solid"
    page.goto(dashboard.url + "/")
    page.wait_for_url("**/login")


def test_signed_in_the_keys_and_the_buttons_work_as_without_a_login(
    serve: Callable[..., Served], open_tab: Callable[..., Tab]
) -> None:
    dashboard = serve("password")
    tab = open_tab(dashboard.url + "/login")
    page = tab.page
    sign_in(page, dashboard)
    tab.stays()

    page.keyboard.press("j")
    page.keyboard.press("m")
    row(page, "a").locator(".mark-bookmark button").click()

    expect(row(page, "b")).to_have_class(READ)
    expect(row(page, "a")).to_have_class(BOOKMARKED)
    assert tab.stayed()
    assert dashboard.states("a", "b") == {"a": (False, True), "b": (True, False)}
    assert tab.errors == []


def test_a_button_that_is_pressed_after_the_session_has_ended_marks_nothing_and_says_so(
    serve: Callable[..., Served], open_tab: Callable[..., Tab]
) -> None:
    dashboard = serve("password")
    tab = open_tab(dashboard.url + "/login")
    page = tab.page
    sign_in(page, dashboard)
    # The session ends while the page is open: signed out in another tab, or grown old.
    with dashboard.app.state.engine.begin() as connection:
        connection.execute(delete(LoginSession))

    row(page, "a").locator(".mark-read button").click()

    # The dashboard answers with a page and no way back, so the script shows the answer
    # and not a row that says read.
    expect(page.locator("h1")).to_have_text("You are signed out")
    assert dashboard.states("a") == {"a": (False, False)}
    page.get_by_role("link", name="Sign in").click()
    page.wait_for_url("**/login")


# Behind a proxy


def test_behind_a_proxy_the_reader_it_names_has_the_keys_and_the_buttons_and_no_cookie(
    serve: Callable[..., Served], open_tab: Callable[..., Tab]
) -> None:
    dashboard = serve("proxy")
    tab = open_tab(dashboard.url + "/", headers={"Remote-User": READER})
    page = tab.page
    tab.stays()

    page.keyboard.press("j")
    page.keyboard.press("m")
    row(page, "a").locator(".mark-bookmark button").click()

    expect(row(page, "b")).to_have_class(READ)
    expect(row(page, "a")).to_have_class(BOOKMARKED)
    assert tab.stayed()
    assert dashboard.states("a", "b") == {"a": (False, True), "b": (True, False)}
    # Nobody signed in here, so there is nothing to sign out of.
    assert page.context.cookies() == []
    expect(page.get_by_role("button", name="Sign out")).to_have_count(0)
    assert tab.errors == []


# Accessibility

# The success criteria of WCAG 2.2 at level AA, which is what the dashboard is held to, and
# what the makers of the tool call good practice.
RULES = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]
# Every kind of page that lists something or says that there is nothing, over a store with
# every kind of line.
PAGES = (
    "/",
    "/feed",
    "/feed?low=1&page=2",
    "/feed?q=story&unread=1",
    # Nothing is found, for a word as long as the search takes.
    "/feed?q=no" + ENDLESS,
    "/vulnerabilities",
    f"/vulnerabilities/{CVE}",
    f"/vulnerabilities/{REJECTED}",
    f"/vulnerabilities/{WORDY}",
    "/vulnerabilities/CVE-1999-0001",
    "/sources",
    "/no-such-page",
    "/feed?page=0",
)
# What those pages show between them. A line that is on none of them is judged by nobody.
LINES = (
    "#group-priority",
    ".day button",
    ".keys kbd",
    ".notice",
    ".reasons .reason",
    "a.tag",
    ".tags .chips-more",
    ".chip-kev .chip-mark",
    ".chips .chips-more",
    ".also a",
    ".also .unlinked",
    ".item-title:not(:has(a))",
    ".item.read",
    ".item.bookmarked",
    "details:not([open])",
    "details[open] select",
    '.pages a[rel="prev"]',
    '.pages a[rel="next"]',
    ".actions a",
    ".empty",
    ".cve-title ~ .cve-title",
    ".cve-kev .kev",
    ".cve-epss",
    ".cve-cvss",
    ".cve-items .unlinked",
    ".cve-more a",
    ".cve-description",
    ".cve-vector",
    ".record a",
    ".credit a",
    ".notice a",
    ".source.failing strong",
    ".source.off",
    ".source-state time",
)


def violations(page: Page) -> list[str]:
    """What the tool finds on a page, each finding with the elements it is about. What it
    cannot decide is found as well: a person has to look at it.
    """
    options = {
        "runOnly": {"type": "tag", "values": RULES},
        "resultTypes": ["violations", "incomplete"],
    }
    found = Axe().run(page, options=options).response
    # The tool did look, at the colours among the rest.
    assert {"color-contrast", "document-title", "html-has-lang", "region"} <= {
        rule["id"] for rule in found["passes"]
    }
    return [
        f"{kind} {rule['id']}: {rule['help']} -> "
        + "; ".join(node["html"][:120] for node in rule["nodes"])
        for kind in ("violations", "incomplete")
        for rule in found[kind]
    ]


def every_page(
    serve: Callable[..., Served], open_tab: Callable[..., Tab], **screen: object
) -> Iterator[tuple[str, Page]]:
    """Every kind of page that the dashboard shows, in every mode, opened on a screen, each
    with everything it loads.
    """
    for name, page in kinds_of_pages(serve, open_tab, **screen):
        # A form that was sent leads to a page whose style may still be on its way, and a
        # page without its style would be judged for what it is not. A browser gives a page
        # a margin until a style takes it away.
        page.wait_for_load_state()
        assert page.evaluate("getComputedStyle(document.body).marginTop") == "0px", name
        yield name, page


def kinds_of_pages(
    serve: Callable[..., Served], open_tab: Callable[..., Tab], **screen: object
) -> Iterator[tuple[str, Page]]:
    dashboard = serve(full=True)
    for address in PAGES:
        page = open_tab(dashboard.url + address, **screen).page
        yield address, page
        if address == "/":
            # A row that is read and one that is bookmarked have colours of their own.
            page.keyboard.press("j")
            page.keyboard.press("m")
            page.keyboard.press("j")
            page.keyboard.press("b")
            expect(page.locator(".item.bookmarked")).to_have_count(1)
            yield "Today with what the reader marked", page
            page.keyboard.press("b")
            page.keyboard.press("k")
            page.keyboard.press("m")
            expect(page.locator(".item.read, .item.bookmarked")).to_have_count(0)
        if address == "/feed":
            page.locator("summary").click()
            yield "the Feed view with its filters unfolded", page

    guarded = serve("password")
    page = open_tab(guarded.url + "/", **screen).page
    page.wait_for_url("**/login")
    yield "the login page", page
    expect(page.locator("#password")).to_be_focused()
    page.keyboard.type("not the phrase at all")
    page.keyboard.press("Enter")
    expect(page.get_by_role("alert")).to_be_visible()
    yield "the login page after a wrong password", page
    sign_in(page, guarded)
    yield "Today with the button that signs out", page
    with guarded.app.state.engine.begin() as connection:
        connection.execute(delete(LoginSession))
    page.locator(".mark-read button").first.click()
    expect(page.locator("h1")).to_have_text("You are signed out")
    yield "the page of a button without a session", page

    page = open_tab(serve("locked").url + "/", **screen).page
    expect(page.locator("h1")).to_have_text("The dashboard is locked")
    yield "the page of a locked dashboard", page

    behind = serve("proxy")
    for said, headers in (
        ("did not say who you are", {}),
        ("not a name the dashboard lets in", {"Remote-User": f"mallory.{ENDLESS}@example.com"}),
    ):
        page = open_tab(behind.url + "/", headers=headers, **screen).page
        expect(page.locator("main")).to_contain_text(said)
        yield "the page of a proxy that " + said, page
    page = open_tab(serve("proxy", proxy="172.18.0.5").url + "/", **screen).page
    expect(page.locator("main")).to_contain_text("did not come from there")
    yield "the page of a request that came past the proxy", page


@pytest.mark.parametrize("scheme", ["light", "dark"])
@pytest.mark.parametrize("width", [360, 900])
def test_every_page_passes_an_accessibility_check(
    serve: Callable[..., Served], open_tab: Callable[..., Tab], width: int, scheme: Scheme
) -> None:
    shown: set[str] = set()
    checked = 0

    for name, page in every_page(serve, open_tab, width=width, scheme=scheme):
        assert violations(page) == [], name
        shown |= {line for line in LINES if page.locator(line).count()}
        checked += 1

    assert sorted(set(LINES) - shown) == []
    assert checked == len(PAGES) + 10


@pytest.mark.parametrize("scheme", ["light", "dark"])
def test_the_pages_of_an_empty_store_pass_an_accessibility_check(
    serve: Callable[..., Served], open_tab: Callable[..., Tab], scheme: Scheme
) -> None:
    dashboard = serve(stored=False)

    for address in ("/", "/feed", "/vulnerabilities"):
        page = open_tab(dashboard.url + address, width=360, scheme=scheme).page

        expect(page.locator(".empty")).to_have_count(1)
        assert violations(page) == [], address


CUT_OFF = """() => Array.from(document.querySelectorAll("body *"))
  .filter((element) => !element.matches("input, select") &&
    element.clientWidth > 0 && element.scrollWidth > element.clientWidth + 1)
  .map((element) => element.tagName.toLowerCase() + "." + element.className)"""


# The width that WCAG names for a page that is read without scrolling sideways, and the
# narrowest screen the dashboard is made for.
@pytest.mark.parametrize("width", [320, 360])
def test_no_page_scrolls_sideways_on_a_small_screen(
    serve: Callable[..., Served], open_tab: Callable[..., Tab], width: int
) -> None:
    checked = 0

    for name, page in every_page(serve, open_tab, width=width):
        wide, room = page.evaluate(
            "[document.documentElement.scrollWidth, document.documentElement.clientWidth]"
        )

        assert (wide, room) == (width, width), name
        # Nor is anything cut off at its side, where a box hides what does not fit. A field
        # scrolls what is typed into it, which is its own business.
        assert page.evaluate(CUT_OFF) == [], name
        checked += 1

    assert checked == len(PAGES) + 10


# How tall the area is that takes a tap, for everything on a page that can be pressed: the
# rows of pixels through it that lead to it and to nothing else, so that what a neighbour
# covers does not count. A link in a sentence is as tall as its line, which WCAG lets it
# be, and is left out. So is what is not drawn, such as the fields of folded filters.
# A box of 44 px that does not begin on a whole pixel can lose one row at an edge to the
# box next to it, where the browser rounds the two: 43 rows are a box of 44 px.
ROWS_OF_A_FINGER = 43
TAPS = """() => {
  const found = [];
  const pressed = "a, button, select, summary, input:not([type=checkbox]), label:has(input)";
  for (const element of document.querySelectorAll(pressed)) {
    const inSentence = getComputedStyle(element).display === "inline" &&
      Array.from(element.parentElement.childNodes).some(
        (node) => node.nodeType === Node.TEXT_NODE && node.textContent.trim() !== "");
    if (inSentence || !element.checkVisibility()) {
      continue;
    }
    element.scrollIntoView({ block: "center" });
    const box = element.getClientRects()[0];
    if (box.right <= 0) {
      continue;
    }
    const across = box.left + Math.min(box.width / 2, 12);
    const middle = Math.floor(box.top + box.height / 2) + 0.5;
    const leadsToIt = (down) => {
      const hit = document.elementFromPoint(across, down);
      return hit !== null && element.contains(hit);
    };
    let tall = 0;
    for (let down = middle; leadsToIt(down) && tall < 100; down -= 1) {
      tall += 1;
    }
    for (let down = middle + 1; leadsToIt(down) && tall < 100; down += 1) {
      tall += 1;
    }
    found.push([element.tagName.toLowerCase(), element.textContent.trim().slice(0, 30), tall]);
  }
  window.scrollTo(0, 0);
  return found;
}"""


def test_what_is_pressed_is_as_tall_as_a_finger_needs(
    serve: Callable[..., Served], open_tab: Callable[..., Tab]
) -> None:
    kinds: set[str] = set()

    for name, page in every_page(serve, open_tab, width=360):
        taps = page.evaluate(TAPS)

        assert [tap for tap in taps if tap[2] < ROWS_OF_A_FINGER] == [], name
        kinds |= {kind for kind, _said, _tall in taps}

    assert kinds == {"a", "button", "select", "summary", "input", "label"}


@pytest.mark.parametrize("forced_colors", [False, True])
def test_the_keyboard_alone_reaches_everything_in_the_order_of_the_page(
    serve: Callable[..., Served], open_tab: Callable[..., Tab], forced_colors: bool
) -> None:
    page = open_tab(serve().url + "/", forced_colors=forced_colors).page

    def in_focus() -> str:
        return str(
            page.evaluate(
                """() => {
                    const element = document.activeElement;
                    const text = (element.getAttribute("aria-label") || element.textContent).trim();
                    return element.tagName.toLowerCase() + " " + text;
                }"""
            )
        )

    reached = []
    for _ in range(40):
        page.keyboard.press("Tab")
        if in_focus().startswith("body"):
            break
        reached.append(in_focus())
        # What is in focus shows that it is: an outline, or the skip link coming into view.
        outline = page.evaluate(
            "(() => { const s = getComputedStyle(document.activeElement);"
            " return s.outlineStyle !== 'none' && parseFloat(s.outlineWidth) >= 2; })()"
        )
        assert outline, in_focus()

    assert reached == [
        "a Skip to content",
        "a Threat Feed Aggregator",
        "a Today",
        "a Feed",
        "a Vulnerabilities",
        "a Sources",
        "button Mark all as read",
        "a Story b",
        "a postmortem",
        "button Mark read: Story b",
        "button Bookmark: Story b",
        "a Story a",
        "a CWE-79",
        f"a {CVE} KEV",
        "button Mark read: Story a",
        "button Bookmark: Story a",
        "a Story c",
        "button Mark read: Story c",
        "button Bookmark: Story c",
    ]


def test_the_skip_link_leads_past_the_header(
    serve: Callable[..., Served], open_tab: Callable[..., Tab]
) -> None:
    page = open_tab(serve().url + "/").page

    # Out of sight until the keyboard reaches it.
    skip = page.get_by_role("link", name="Skip to content")
    expect(skip).not_to_be_in_viewport()
    page.keyboard.press("Tab")
    expect(skip).to_be_focused()
    expect(skip).to_be_in_viewport()
    box = skip.bounding_box()
    assert box is not None
    assert box["height"] >= 44
    page.keyboard.press("Enter")
    page.keyboard.press("Tab")

    # Not the header again: the first thing in the page itself.
    expect(page.get_by_role("button", name="Mark all as read")).to_be_focused()


# What a screen reader gets: the landmarks, the headings, the lists and the names of what
# can be pressed, as the browser hands them on.

TODAY = """\
- heading "Today" [level=1]
- paragraph: 3 items from the last 24 hours. Links open in a new tab.
- paragraph: "Keys: j next, k previous, o open, m read or unread, b bookmark."
- text: 3 unread
- button "Mark all as read"
- paragraph: Priority
- list "Priority":
  - listitem:
    - heading "Story b" [level=2]:
      - link "Story b":
        - /url: https://news.example/b
    - paragraph:
      - text: news.example · cert-example · gov ·
      - time: 20 min ago
    - paragraph: What story b is about.
    - paragraph: Score 80 names nginx known exploited
    - paragraph:
      - link "postmortem":
        - /url: /feed?tag=postmortem
    - 'button "Mark read: Story b"': Mark read
    - 'button "Bookmark: Story b"': Bookmark
- paragraph: Feed
- list "Feed":
  - listitem:
    - heading "Story a" [level=2]:
      - link "Story a":
        - /url: https://news.example/a
    - paragraph:
      - text: news.example · cert-example · gov ·
      - time: 10 min ago
    - paragraph: What story a is about.
    - paragraph:
      - link "CWE-79":
        - /url: /feed?tag=CWE-79
    - paragraph:
      - link "CVE-2026-1000 KEV":
        - /url: /vulnerabilities/CVE-2026-1000
    - 'button "Mark read: Story a"': Mark read
    - 'button "Bookmark: Story a"': Bookmark
  - listitem:
    - heading "Story c" [level=2]:
      - link "Story c":
        - /url: https://news.example/c
    - paragraph:
      - text: news.example · cert-example · gov ·
      - time: 30 min ago
    - paragraph: What story c is about.
    - 'button "Mark read: Story c"': Mark read
    - 'button "Bookmark: Story c"': Bookmark"""

AROUND = """\
- link "Skip to content":
  - /url: "#main"
- banner:
  - paragraph:
    - link "Threat Feed Aggregator":
      - /url: /
  - navigation "Views":
    - list:
      - listitem:
        - link "Today":
          - /url: /
      - listitem:
        - link "Feed":
          - /url: /feed
      - listitem:
        - link "Vulnerabilities":
          - /url: /vulnerabilities
      - listitem:
        - link "Sources":
          - /url: /sources
- main"""

LOGIN = """\
- link "Skip to content":
  - /url: "#main"
- banner:
  - paragraph:
    - link "Threat Feed Aggregator":
      - /url: /
- main:
  - heading "Sign in" [level=1]
  - paragraph:
    - text: Password
    - textbox "Password" [required]
  - paragraph:
    - button "Sign in\""""


FILTERS = """\
- search:
  - paragraph:
    - text: Search titles and excerpts
    - searchbox "Search titles and excerpts": story
  - group:
    - text: Filters
    - paragraph:
      - text: Category
      - combobox "Category":
        - option "Any" [selected]
        - option "gov"
    - paragraph:
      - text: Source
      - combobox "Source":
        - option "Any" [selected]
        - option "cert-example"
    - paragraph:
      - text: Tag
      - textbox "Tag"
    - paragraph:
      - text: From
      - textbox "From"
    - paragraph:
      - text: To
      - textbox "To"
    - paragraph: Days are counted in UTC. An item is kept for 180 days, and a bookmarked \
one for as long as it is bookmarked.
    - paragraph:
      - checkbox "Matches my stack"
      - text: Matches my stack
      - checkbox "Unread" [checked]
      - text: Unread
      - checkbox "Bookmarked"
      - text: Bookmarked
      - checkbox "Also below the feed threshold"
      - text: Also below the feed threshold
  - paragraph:
    - button "Show"
    - link "Clear":
      - /url: /feed"""


def test_a_screen_reader_gets_today_as_landmarks_headings_lists_and_named_buttons(
    serve: Callable[..., Served], open_tab: Callable[..., Tab]
) -> None:
    page = open_tab(serve().url + "/").page

    assert page.locator("body").aria_snapshot() == AROUND + ":\n" + indent(TODAY, "  ")
    # The view that is open is said to be the current one.
    expect(page.locator('nav a[aria-current="page"]')).to_have_text("Today")


def test_a_screen_reader_gets_what_was_marked_in_the_names_of_the_row(
    serve: Callable[..., Served], open_tab: Callable[..., Tab]
) -> None:
    page = open_tab(serve().url + "/").page

    page.keyboard.press("j")
    page.keyboard.press("m")
    page.keyboard.press("b")

    expect(row(page, "b")).to_have_class(BOOKMARKED)
    marked = row(page, "b").aria_snapshot()
    assert "- 'button \"Mark unread: Story b\"': Mark unread" in marked
    assert "- 'button \"Remove bookmark: Story b\"': Remove bookmark" in marked
    assert "- text: 2 unread" in page.locator("main").aria_snapshot()


def test_a_screen_reader_gets_the_filters_as_a_search_with_a_name_for_every_field(
    serve: Callable[..., Served], open_tab: Callable[..., Tab]
) -> None:
    page = open_tab(serve().url + "/feed?q=story&unread=1").page

    # Unfolded, because one of the filters inside is in use.
    assert page.locator("form.filters").aria_snapshot() == FILTERS


SOURCES = f"""\
- main:
  - heading "Sources" [level=1]
  - paragraph: 5 sources. 2 are failing. 1 is switched off.
  - list:
    - listitem:
      - heading "cert-example" [level=2]
      - paragraph: gov · 3 items in the last 7 days
      - paragraph:
        - strong: The last 12 polls failed
        - text: ": redirect to another site: {LONG_SITE}. Last read"
        - time: 3 d ago
        - text: . Next try in 20 h.
    - listitem:
      - heading "catalog" [level=2]
      - paragraph: vuln-data
      - paragraph:
        - strong: The last 3 polls failed
        - text: ": HTTP 503. Last read"
        - time: 3 d ago
        - text: .
    - listitem:
      - heading "not-read-yet" [level=2]
      - paragraph: news · no items in the last 7 days
      - paragraph: Not read yet.
    - listitem:
      - heading "vendor-example" [level=2]
      - paragraph: vendor · 67 items in the last 7 days
      - paragraph:
        - text: Read
        - time: 3 d ago
        - text: . Next in 40 min.
    - listitem:
      - heading "switched-off" [level=2]
      - paragraph: analysis · no items in the last 7 days
      - paragraph:
        - text: Switched off. Last read
        - time: 3 d ago
        - text: ."""


def test_a_screen_reader_gets_each_source_as_a_heading_with_its_state_in_words(
    serve: Callable[..., Served], open_tab: Callable[..., Tab]
) -> None:
    tab = open_tab(serve(full=True).url + "/sources")

    # That a source fails or is switched off is said, and not shown by a colour alone.
    assert tab.page.locator("main").aria_snapshot() == SOURCES
    expect(tab.page.locator('nav a[aria-current="page"]')).to_have_text("Sources")
    # The page has nothing to press in it, so it loads no script and offers no keys.
    assert tab.page.locator("script").count() == 0
    assert tab.errors == []
    assert tab.elsewhere == []


def test_a_screen_reader_gets_the_login_as_one_named_field_and_one_button(
    serve: Callable[..., Served], open_tab: Callable[..., Tab]
) -> None:
    page = open_tab(serve("password").url + "/").page
    page.wait_for_url("**/login")

    assert page.locator("body").aria_snapshot() == LOGIN

    expect(page.locator("#password")).to_be_focused()
    page.keyboard.type("not the phrase at all")
    page.keyboard.press("Enter")

    # What went wrong is said at once, without the reader looking for it.
    expect(page.get_by_role("alert")).to_have_text("That is not the password.")
    assert "- alert: That is not the password." in page.locator("main").aria_snapshot()


# The icon

# How far the two are apart at the point where they differ most, on a scale of 255. Each
# is drawn at the size of the picture, and a colour counts for as much as shows of it.
FURTHEST_APART = """async (addresses) => {
  const drawn = async (address) => {
    const image = new Image();
    image.src = address;
    await image.decode();
    const canvas = document.createElement("canvas");
    canvas.width = canvas.height = 32;
    const context = canvas.getContext("2d");
    context.drawImage(image, 0, 0, 32, 32);
    return context.getImageData(0, 0, 32, 32).data;
  };
  const [one, other] = [await drawn(addresses[0]), await drawn(addresses[1])];
  let furthest = 0;
  for (let point = 0; point < one.length; point += 4) {
    const [shows, showsToo] = [one[point + 3], other[point + 3]];
    furthest = Math.max(furthest, Math.abs(shows - showsToo));
    for (const colour of [0, 1, 2]) {
      const apart = (one[point + colour] * shows - other[point + colour] * showsToo) / 255;
      furthest = Math.max(furthest, Math.abs(apart));
    }
  }
  return furthest;
}"""


def test_the_picture_of_the_icon_shows_what_the_drawing_shows(chromium: Browser) -> None:
    static = Path(web.__file__).parent / "static"
    addresses = [
        f"data:{kind};base64,{base64.b64encode((static / name).read_bytes()).decode()}"
        for name, kind in (("favicon.svg", "image/svg+xml"), ("favicon.png", "image/png"))
    ]
    page = chromium.new_page()

    furthest = page.evaluate(FURTHEST_APART, addresses)

    page.close()
    # scripts/draw_favicon.py makes the picture from the drawing. At the edge of a round
    # corner two browsers may round a point differently, and that is all that differs.
    assert furthest <= 4
