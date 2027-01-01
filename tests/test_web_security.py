"""A sweep over the dashboard for what its threat model promises of it.

What a feature does is tested next to the feature. This file goes over the whole. It walks
the routes of the application as it is built, in every mode, so that a route that is added
later is covered without anyone remembering it. It asks every page of a database that is
full of hostile text. And for every row of the Dashboard table of docs/architecture.md,
section 9, it names the tests that show the row.
"""

import ast
import asyncio
import itertools
import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from html import unescape
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import quote, unquote

import pytest
import structlog
from fastapi import FastAPI
from fastapi.routing import APIRoute
from markupsafe import escape
from sqlalchemy import insert, select, text
from starlette.routing import Mount

from threat_feed_aggregator import epss, nvd, web
from threat_feed_aggregator.database import migrate
from threat_feed_aggregator.kev import KnownExploited
from threat_feed_aggregator.models import (
    Base,
    EpssScore,
    Item,
    ItemCve,
    KevEntry,
    NvdRecord,
    SourceState,
)
from threat_feed_aggregator.normalise import CleanEntry
from threat_feed_aggregator.passwords import hash_password
from threat_feed_aggregator.settings import load_settings
from threat_feed_aggregator.signals import replace_epss, replace_kev, save_nvd
from threat_feed_aggregator.sources import Source
from threat_feed_aggregator.store import item_id, store_entries

ROOT = Path(__file__).parent.parent
NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
PHRASE = "correct horse battery staple"
OTHER_PHRASE = "another phrase altogether"
PROXY = "172.18.0.5"
READER = "alice@example.com"
STRANGER = "203.0.113.50"
# What a page shows of the store: no answer to a stranger may hold it.
STORED = "A story that is stored"
CVE = "CVE-2026-1000"
SOURCE = Source.model_validate(
    {"id": "cert-example", "adapter": "rss", "url": "https://cert.example/rss", "category": "gov"}
)
SECURITY_HEADERS = {
    "content-security-policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
        "connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    ),
    "x-content-type-options": "nosniff",
    "referrer-policy": "same-origin",
    "cross-origin-opener-policy": "same-origin",
    "cross-origin-resource-policy": "same-origin",
    "x-frame-options": "DENY",
    "permissions-policy": (
        "camera=(), geolocation=(), microphone=(), payment=(), usb=(), browsing-topics=()"
    ),
}
READS = ("GET", "HEAD")
CHANGES = ("POST", "PUT", "PATCH", "DELETE", "OPTIONS")
EVERY_METHOD = (*READS, *CHANGES)
OWN_PAGE = (("sec-fetch-site", "same-origin"),)
FORM = "application/x-www-form-urlencoded"
NOT_FROM_A_PAGE = "This request did not come from a page of the dashboard.\n"
NOT_SERVED = "This address is not served here.\n"


# One request, straight into the application


@dataclass(frozen=True)
class Answer:
    """What the application answered: the status, every header line and the body."""

    status: int
    headers: tuple[tuple[str, str], ...]
    text: str

    def all(self, name: str) -> list[str]:
        return [value for key, value in self.headers if key == name]

    def get(self, name: str) -> str | None:
        values = self.all(name)
        assert len(values) <= 1, f"{name} is sent {len(values)} times"
        return values[0] if values else None


def ask(
    app: FastAPI,
    method: str,
    address: str,
    *,
    host: str = "127.0.0.1:8000",
    peer: str | None = "127.0.0.1",
    sends: Iterable[tuple[str, str]] = (),
    body: bytes = b"",
) -> Answer:
    """Hand the application a request as a server would, with every header as it is given:
    a header can be sent twice, and the peer of the connection is whatever the test says.
    """
    path, _, query = address.partition("?")
    headers = [(b"host", host.encode("latin-1"))]
    headers += [(name.lower().encode("latin-1"), value.encode("latin-1")) for name, value in sends]
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": unquote(path),
        "raw_path": path.encode("latin-1"),
        "query_string": query.encode("latin-1"),
        "headers": headers,
        "client": (peer, 50000) if peer is not None else None,
        "server": ("127.0.0.1", 8000),
    }
    messages: list[dict[str, object]] = []

    async def serve() -> None:
        answered = asyncio.Event()
        waiting = [{"type": "http.request", "body": body, "more_body": False}]

        async def receive() -> dict[str, object]:
            # The body once. After that nothing comes until the answer is whole, and then
            # the browser has gone: an answer that sends a file waits to hear of it.
            if waiting:
                return waiting.pop()
            await answered.wait()
            return {"type": "http.disconnect"}

        async def send(message: dict[str, object]) -> None:
            messages.append(message)
            if message["type"] == "http.response.body" and not message.get("more_body"):
                answered.set()

        await app(scope, receive, send)  # type: ignore[arg-type]  # a bare ASGI call

    try:
        asyncio.run(serve())
    except Exception:
        # A bug in a page: its error page was sent before the error went on to the server.
        if not messages:
            raise
    start = messages[0]
    raw = b"".join(message.get("body", b"") for message in messages[1:])  # type: ignore[misc]
    lines = tuple(
        (name.decode("latin-1").lower(), value.decode("latin-1"))
        for name, value in start["headers"]  # type: ignore[attr-defined]
    )
    status = start["status"]
    assert isinstance(status, int)
    # A picture is no text. What a test looks for in an answer is plain letters, and
    # read one byte to a letter they stand in a picture as they would be written.
    picture = dict(lines).get("content-type") == "image/png"
    return Answer(status, lines, raw.decode("latin-1" if picture else "utf-8"))


# The dashboard in each of its modes


@dataclass(frozen=True)
class Who:
    """Where the requests of someone come from and what each of them carries."""

    peer: str | None = "127.0.0.1"
    sends: tuple[tuple[str, str], ...] = ()


class Dashboard:
    """The dashboard in one mode, with a store that has something on every page."""

    def __init__(self, mode: str, app: FastAPI) -> None:
        self.mode = mode
        self.app = app
        self.item = item_id("https://news.example/a")

    def reader(self) -> Who:
        """Someone who is let in. With the login, a browser that has signed in now."""
        if self.mode == "proxy":
            return Who(PROXY, (("remote-user", READER),))
        if self.mode == "password":
            return Who(sends=(("cookie", self.sign_in()),))
        assert self.mode == "none", "nobody is let into a locked dashboard"
        return Who()

    def stranger(self) -> Who:
        """Someone who is not, with all that anyone who reaches the port can write."""
        if self.mode == "proxy":
            return Who(STRANGER, (("remote-user", READER), ("x-forwarded-for", PROXY)))
        return Who()

    def sign_in(self, phrase: str = PHRASE, cookie: str | None = None) -> str:
        """Sign in and return the cookie of the session, as a browser sends it back."""
        sends = [*OWN_PAGE, ("content-type", FORM)]
        if cookie is not None:
            sends.append(("cookie", cookie))
        answer = ask(
            self.app, "POST", "/login", sends=sends, body=b"password=" + quote(phrase).encode()
        )
        assert answer.status == 303, answer.status
        line = answer.get("set-cookie")
        assert line is not None
        return line.partition(";")[0]

    def ask(
        self,
        who: Who,
        method: str,
        address: str,
        says: Iterable[tuple[str, str]] | None = None,
        host: str = "127.0.0.1:8000",
    ) -> Answer:
        """A request of someone. `says` is what the browser tells about where a request
        that changes something comes from: left out, a page of the dashboard itself.
        """
        if says is None:
            says = () if method in READS else OWN_PAGE
        return ask(self.app, method, address, host=host, peer=who.peer, sends=(*who.sends, *says))

    def refuses(self, answer: Answer) -> bool:
        """Whether an answer is one of the door, which let a request to no page."""
        if self.mode == "proxy":
            return answer.status == 403 and "<h1>You are not let in</h1>" in answer.text
        if self.mode == "locked":
            return answer.status == 503 and "<h1>The dashboard is locked</h1>" in answer.text
        to_the_login = answer.status == 303 and answer.get("location") == "/login"
        signed_out = answer.status == 401 and "<h1>You are signed out</h1>" in answer.text
        return self.mode == "password" and (to_the_login or signed_out)


MODES = ("none", "password", "locked", "proxy")
# The modes in which someone is let in, and those in which someone is not.
WITH_A_READER = ("none", "password", "proxy")
WITH_A_DOOR = ("password", "locked", "proxy")


@pytest.fixture(scope="module")
def known() -> str:
    """The hash of the phrase, as `tfa hash-password` makes it."""
    return hash_password(PHRASE).text


def fill(app: FastAPI) -> None:
    """Store what gives every page something to show: items, one of them about a CVE that
    every source of vulnerability data knows.
    """
    entries = [
        CleanEntry(
            title=STORED,
            url="https://news.example/a",
            excerpt="Excerpt",
            published_at=NOW - timedelta(minutes=60),
            cves=(CVE,),
            tags=("CWE-79",),
        ),
        CleanEntry(
            title=STORED + ", again",
            url="https://news.example/b",
            excerpt="Excerpt",
            published_at=NOW - timedelta(minutes=90),
            cves=(),
            tags=(),
        ),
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
        replace_kev(connection, [KnownExploited(CVE, date(2026, 12, 1), "A flaw", False)])
        replace_epss(connection, scores)
        save_nvd(connection, record)


@pytest.fixture
def build(known: str, monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[..., Dashboard]]:
    """Makes the dashboard in a mode. Each one made in a test is on the same database."""
    made: list[FastAPI] = []

    def make(
        mode: str,
        *,
        base_url: str | None = None,
        phrase_hash: str | None = None,
        clock: Callable[[], datetime] = lambda: NOW,
        stored: bool = True,
    ) -> Dashboard:
        given = {
            "TFA_AUTH_MODE": "password" if mode == "locked" else mode,
            "TFA_PASSWORD_HASH": (phrase_hash or known) if mode == "password" else None,
            "TFA_TRUSTED_PROXIES": PROXY if mode == "proxy" else None,
            "TFA_PROXY_USER_HEADER": "Remote-User" if mode == "proxy" else None,
            "TFA_PROXY_USERS": READER if mode == "proxy" else None,
            "TFA_BASE_URL": base_url,
        }
        for name, value in given.items():
            if value is None:
                monkeypatch.delenv(name, raising=False)
            else:
                monkeypatch.setenv(name, value)
        settings = load_settings()
        migrate(settings)
        app = web.create_app(settings, clock=clock, timer=lambda: 1000.0)
        if stored and not made:
            fill(app)
        made.append(app)
        return Dashboard(mode, app)

    yield make
    for app in made:
        web.close(app)


# The routes, as the application is built


def routes(app: FastAPI) -> list[tuple[str, frozenset[str]]]:
    """Every route of the application with the methods it takes."""
    found: list[tuple[str, frozenset[str]]] = []
    for route in app.routes:
        if isinstance(route, APIRoute):
            found.append((route.path, frozenset(route.methods or ())))
        elif isinstance(route, Mount):
            found.append((route.path + "/{file}", frozenset(READS)))
        else:
            pytest.fail(f"a route of a kind that this sweep does not know: {route!r}")
    return found


# What a request needs beyond the path to be one that a page of the dashboard sends.
QUERIES = {"/today/read": "?at=1&last=1"}


def addresses(dashboard: Dashboard) -> list[tuple[str, str, frozenset[str]]]:
    """An address for every route, and several where a part of the path can take several
    values: the route, the address, and the methods the route takes.
    """
    values = {
        "item_id": [dashboard.item],
        "change": sorted(web.CHANGES),
        "cve_id": [CVE],
        "file": ["app.css", "app.js", "favicon.png", "favicon.svg"],
    }
    found = []
    for path, methods in routes(dashboard.app):
        names = re.findall(r"{(\w+)(?::\w+)?}", path)
        unknown = set(names) - set(values)
        if unknown:
            pytest.fail(f"{path} has a part that this sweep cannot fill: {sorted(unknown)}")
        for chosen in itertools.product(*(values[name] for name in names)):
            address = path
            for name, value in zip(names, chosen, strict=True):
                address = re.sub(r"{" + name + r"(:\w+)?}", value, address)
            found.append((path, address + QUERIES.get(path, ""), methods))
    return found


def is_open(path: str, mode: str) -> bool:
    """Whether a route needs no reader: the health check, the static files, and with the
    login the page to sign in on. Every other route does, whatever it is and whenever it
    was added.
    """
    return path in ("/health", "/static/{file}") or (path == "/login" and mode == "password")


def test_the_walk_finds_the_routes_there_are(build: Callable[..., Dashboard]) -> None:
    found = {path for path, _methods in routes(build("none").app)}

    # At least these: a walk that finds nothing would show nothing.
    assert found >= {
        "/",
        "/feed",
        "/sources",
        "/vulnerabilities",
        "/vulnerabilities/{cve_id}",
        "/items/{item_id}/{change}",
        "/today/read",
        "/login",
        "/logout",
        "/health",
        "/static/{file}",
    }


# Unauthenticated access


@pytest.mark.parametrize("mode", WITH_A_DOOR)
def test_a_stranger_is_let_in_nowhere_but_where_it_is_open(
    build: Callable[..., Dashboard], mode: str
) -> None:
    dashboard = build(mode)
    stranger = dashboard.stranger()
    before = tables(dashboard.app)

    for path, address, _methods in addresses(dashboard):
        for method in EVERY_METHOD:
            answer = dashboard.ask(stranger, method, address)

            assert STORED not in answer.text, (method, address)
            assert answer.all("set-cookie") == [], (method, address)
            if not is_open(path, mode):
                assert dashboard.refuses(answer), (method, address, answer.status)
                # A page for a button and never a redirect, which the script of a page
                # takes as the sign that a change was made.
                if method not in READS:
                    assert answer.get("location") is None, (method, address)

    assert tables(dashboard.app) == before


@pytest.mark.parametrize("mode", WITH_A_DOOR)
def test_an_address_without_a_page_is_answered_like_one_with_a_page(
    build: Callable[..., Dashboard], mode: str
) -> None:
    # Or the answer would say which addresses there are.
    dashboard = build(mode)
    stranger = dashboard.stranger()

    for method in EVERY_METHOD:
        there = dashboard.ask(stranger, method, "/feed")
        for address in ("/no-such-page", "/feed/", "/items", "/docs", "/openapi.json", "//feed"):
            nowhere = dashboard.ask(stranger, method, address)

            assert (nowhere.status, nowhere.get("location"), nowhere.text) == (
                there.status,
                there.get("location"),
                there.text,
            ), (method, address)


@pytest.mark.parametrize("mode", WITH_A_READER)
def test_a_reader_is_let_in_on_every_route(build: Callable[..., Dashboard], mode: str) -> None:
    dashboard = build(mode)

    for path, address, methods in addresses(dashboard):
        for method in sorted(methods):
            # A reader of its own for each: one of the routes signs out.
            answer = dashboard.ask(dashboard.reader(), method, address)

            assert not dashboard.refuses(answer) or path == "/logout", (method, address)
            assert answer.status < 500, (method, address)
    # And the pages show what is stored.
    for address in ("/", "/feed", "/vulnerabilities", f"/vulnerabilities/{CVE}"):
        answer = dashboard.ask(dashboard.reader(), "GET", address)

        assert answer.status == 200, address
        assert STORED in answer.text, address


def test_in_every_mode_what_is_open_says_nothing_of_what_is_stored(
    build: Callable[..., Dashboard],
) -> None:
    for mode in MODES:
        dashboard = build(mode)
        for path, address, _methods in addresses(dashboard):
            if is_open(path, mode):
                answer = dashboard.ask(dashboard.stranger(), "GET", address)

                assert answer.status == 200, (mode, address)
                assert STORED not in answer.text, (mode, address)
                assert "news.example" not in answer.text, (mode, address)


# Another site reading the dashboard through the reader's browser


@pytest.mark.parametrize("mode", MODES)
def test_a_request_for_another_host_is_refused_on_every_route(
    build: Callable[..., Dashboard], mode: str
) -> None:
    dashboard = build(mode)
    who = dashboard.reader() if mode in WITH_A_READER else dashboard.stranger()
    before = tables(dashboard.app)

    for _path, address, _methods in addresses(dashboard):
        for method in EVERY_METHOD:
            for host in (
                "attacker.example",
                "127.0.0.1.attacker.example:8000",
                "",
                "tfa.example.net",
            ):
                answer = dashboard.ask(who, method, address, host=host)

                assert (answer.status, answer.text) == (400, NOT_SERVED), (method, address, host)
            # Two names: which of them counts depends on who reads the request.
            twice = dashboard.ask(who, method, address, says=(("host", "attacker.example"),))
            assert (twice.status, twice.text) == (400, NOT_SERVED), (method, address)

    assert tables(dashboard.app) == before


@pytest.mark.parametrize("mode", MODES)
def test_no_answer_lets_a_page_of_another_site_read_it(
    build: Callable[..., Dashboard], mode: str
) -> None:
    # What a browser would take as leave to hand an answer to a page of another origin.
    dashboard = build(mode)
    who = dashboard.reader() if mode in WITH_A_READER else dashboard.stranger()
    asking = (("origin", "https://attacker.example"), ("access-control-request-method", "POST"))

    for _path, address, _methods in addresses(dashboard):
        for method in ("GET", "OPTIONS", "POST"):
            answer = dashboard.ask(who, method, address, says=asking)

            allowed = [name for name, _value in answer.headers if name.startswith("access-control")]
            assert allowed == [], (method, address)


# CSRF

ELSEWHERE = (
    (),
    (("sec-fetch-site", "cross-site"),),
    (("sec-fetch-site", "same-site"),),
    (("sec-fetch-site", "none"),),
    (("origin", "https://attacker.example"),),
    (("origin", "null"),),
    # Another program on this machine, and the dashboard's own address with TLS it has not.
    (("origin", "http://127.0.0.1:3000"),),
    (("origin", "https://127.0.0.1:8000"),),
    # The word of the site decides where it is said: the right origin next to it changes
    # nothing.
    (("sec-fetch-site", "cross-site"), ("origin", "http://127.0.0.1:8000")),
    (("sec-fetch-site", "same-origin"), ("sec-fetch-site", "same-origin")),
)


@pytest.mark.parametrize("mode", MODES)
def test_a_change_from_another_site_is_refused_on_every_route(
    build: Callable[..., Dashboard], mode: str
) -> None:
    dashboard = build(mode)
    who = dashboard.reader() if mode in WITH_A_READER else dashboard.stranger()
    before = tables(dashboard.app)

    for _path, address, _methods in addresses(dashboard):
        for method in CHANGES:
            for says in ELSEWHERE:
                answer = dashboard.ask(who, method, address, says=says)

                assert (answer.status, answer.text) == (403, NOT_FROM_A_PAGE), (
                    method,
                    address,
                    says,
                )
                assert answer.all("set-cookie") == []

    # The reader is still signed in, and nothing was marked.
    assert tables(dashboard.app) == before


@pytest.mark.parametrize("mode", WITH_A_READER)
def test_a_change_from_a_page_of_the_dashboard_is_taken_on_every_route(
    build: Callable[..., Dashboard], mode: str
) -> None:
    # The other half: what is refused above is refused for where it comes from.
    dashboard = build(mode)

    for _path, address, methods in addresses(dashboard):
        for method in sorted(methods - set(READS)):
            for says in (OWN_PAGE, (("origin", "http://127.0.0.1:8000"),)):
                answer = dashboard.ask(dashboard.reader(), method, address, says=says)

                assert answer.status != 403, (method, address, says)
                assert answer.text != NOT_FROM_A_PAGE


def test_under_a_base_url_a_change_is_taken_from_its_origin_alone_on_every_route(
    build: Callable[..., Dashboard],
) -> None:
    dashboard = build("password", base_url="https://tfa.example.net")
    cookie = dashboard.sign_in().replace("tfa_session", "__Host-tfa_session")
    who = Who(sends=(("cookie", cookie),))

    for _path, address, methods in addresses(dashboard):
        for method in sorted(methods - set(READS)):
            own = (("origin", "https://tfa.example.net"),)
            for says in ((("origin", "http://tfa.example.net"),), *ELSEWHERE[:6]):
                refused = dashboard.ask(who, method, address, says=says, host="tfa.example.net")

                assert (refused.status, refused.text) == (403, NOT_FROM_A_PAGE), (address, says)
            if address != "/logout":
                taken = dashboard.ask(who, method, address, says=own, host="tfa.example.net")
                assert taken.status != 403, address


# The headers of every answer


# The icon, as a drawing and as a picture for a browser that takes no drawing.
ICONS = {"/static/favicon.svg": "image/svg+xml", "/static/favicon.png": "image/png"}


def assert_headers(answer: Answer, method: str, address: str, *, tls: bool = False) -> None:
    """What every answer carries, whatever it answers."""
    where = (method, address, answer.status)
    for name, value in SECURITY_HEADERS.items():
        assert answer.all(name) == [value], (*where, name)
    # A static file is kept and checked with the server on every use. Nothing else is kept:
    # a page shows what the stack of the reader is.
    static = address.startswith("/static/") and answer.status in (200, 304)
    assert answer.all("cache-control") == ["no-cache" if static else "no-store"], where
    assert answer.all("strict-transport-security") == (["max-age=31536000"] if tls else []), where
    kind = answer.get("content-type")
    # Text, and for the icon its two files, each as what it is. Nothing else is sent.
    if static and address in ICONS:
        assert kind == ICONS[address], (*where, kind)
    else:
        assert kind is None or kind.startswith("text/"), (*where, kind)
    assert "json" not in (kind or ""), where
    # Nothing that says what the server is made of, and no leave for another origin.
    for name, _value in answer.headers:
        assert name not in ("server", "x-powered-by", "via"), (*where, name)
        assert not name.startswith("access-control"), (*where, name)
    # A way on is a path of the dashboard, and never an address that names a host.
    location = answer.get("location")
    assert location is None or re.fullmatch(r"/(?!/)[^\s\\]*", location), (*where, location)
    assert answer.all("www-authenticate") == [], where


@dataclass(frozen=True)
class Odd:
    """A request that no page of the dashboard sends."""

    method: str
    address: str
    body: bytes = b""
    kind: str | None = None
    host: str = "127.0.0.1:8000"
    # What the browser says of where it comes from. Left out: a page of the dashboard.
    says: tuple[tuple[str, str], ...] | None = None


def odd_requests(dashboard: Dashboard, who: Who) -> Iterator[tuple[str, str, Answer]]:
    """Requests that no page of the dashboard sends, each answered by an error."""
    long = b"password=" + b"a" * 20_000
    odd = (
        Odd("GET", "/no-such-page"),
        Odd("GET", "/static/no-such-file"),
        Odd("GET", "/static/../web.py"),
        Odd("GET", "/feed?page=0"),
        Odd("GET", "/feed?q=a&q=b"),
        Odd("GET", "/feed?category=<script>"),
        Odd("GET", "/vulnerabilities/CVE-0000-0000"),
        Odd("GET", "/vulnerabilities/%3Cscript%3E"),
        Odd("POST", "/"),
        Odd("PUT", "/feed"),
        Odd("DELETE", "/health"),
        Odd("POST", "/items/not-an-id/read"),
        Odd("POST", f"/items/{dashboard.item}/steal"),
        Odd("POST", f"/items/{'0' * 64}/read"),
        Odd("POST", "/today/read"),
        Odd("POST", "/today/read?at=x&last=1"),
        Odd("POST", "/login"),
        Odd("POST", "/login", b"password=x", "text/plain"),
        Odd("POST", "/login", b"passwd=x", FORM),
        Odd("POST", "/login", long, FORM),
        Odd("POST", "/login", b"password=not+the+phrase+at+all", FORM),
        Odd("GET", "/", host="attacker.example"),
        Odd("POST", "/", says=()),
        Odd("POST", "/logout", says=(("sec-fetch-site", "cross-site"),)),
    )
    for request in odd:
        says = request.says
        if says is None:
            says = () if request.method in READS else OWN_PAGE
        kind = (("content-type", request.kind),) if request.kind is not None else ()
        answer = ask(
            dashboard.app,
            request.method,
            request.address,
            host=request.host,
            peer=who.peer,
            sends=(*who.sends, *says, *kind),
            body=request.body,
        )
        yield request.method, request.address, answer


@pytest.mark.parametrize("mode", MODES)
def test_every_answer_carries_the_security_headers_and_is_not_kept(
    build: Callable[..., Dashboard], mode: str
) -> None:
    dashboard = build(mode)
    people = [dashboard.stranger()]
    if mode in WITH_A_READER:
        people.append(dashboard.reader())
    statuses = set()

    for who in people:
        for _path, address, _methods in addresses(dashboard):
            for method in EVERY_METHOD:
                if address == "/logout" and method == "POST":
                    continue
                answer = dashboard.ask(who, method, address)
                assert_headers(answer, method, address)
                statuses.add(answer.status)
        for method, address, answer in odd_requests(dashboard, who):
            assert_headers(answer, method, address)
            statuses.add(answer.status)

    # Not one kind of answer over and over: the errors are among them.
    expected = {
        "none": {200, 303, 400, 403, 404, 405},
        "password": {200, 303, 400, 401, 403, 404, 405, 413, 415},
        "locked": {200, 400, 403, 405, 503},
        "proxy": {200, 303, 400, 403, 404, 405},
    }
    assert statuses >= expected[mode], sorted(statuses)


def test_with_https_every_answer_also_tells_the_browser_to_keep_to_tls(
    build: Callable[..., Dashboard],
) -> None:
    dashboard = build("password", base_url="https://tfa.example.net")
    cookie = dashboard.sign_in().replace("tfa_session", "__Host-tfa_session")

    for who in (Who(), Who(sends=(("cookie", cookie),))):
        for _path, address, _methods in addresses(dashboard):
            for method in EVERY_METHOD:
                if address == "/logout" and method == "POST":
                    continue
                answer = dashboard.ask(who, method, address, host="tfa.example.net")
                assert_headers(answer, method, address, tls=True)
        for method, address, answer in odd_requests(dashboard, who):
            assert_headers(answer, method, address, tls=True)


@pytest.mark.parametrize("mode", MODES)
def test_a_bug_in_a_page_is_an_error_page_with_the_headers_and_no_details(
    build: Callable[..., Dashboard], mode: str
) -> None:
    dashboard = build(mode)

    @dashboard.app.get("/broken")
    def broken() -> None:
        raise RuntimeError("the secret reason")

    who = dashboard.reader() if mode in WITH_A_READER else dashboard.stranger()
    answer = dashboard.ask(who, "GET", "/broken")

    if mode == "locked":
        # The door stands before every page, a broken one too.
        assert dashboard.refuses(answer)
    else:
        assert answer.status == 500
        assert "<title>Something went wrong - Threat Feed Aggregator</title>" in answer.text
    assert "the secret reason" not in answer.text
    assert "Traceback" not in answer.text
    assert_headers(answer, "GET", "/broken")
    # And a stranger does not learn that there is such a page.
    if mode in ("password", "proxy"):
        assert dashboard.refuses(dashboard.ask(dashboard.stranger(), "GET", "/broken"))


# The cookie of a session


def cookie_of(answer: Answer) -> tuple[str, str, list[str]]:
    """The one line of an answer that sets a cookie: its name, its value, and what else
    it says, in order.
    """
    line = answer.get("set-cookie")
    assert line is not None
    name, _, rest = line.partition("=")
    value, *said = rest.split("; ")
    return name, value, sorted(said)


@pytest.mark.parametrize(
    ("base_url", "host", "name", "marks"),
    [
        (None, "127.0.0.1:8000", "tfa_session", ["HttpOnly", "Path=/", "SameSite=strict"]),
        (
            "https://tfa.example.net",
            "tfa.example.net",
            "__Host-tfa_session",
            ["HttpOnly", "Path=/", "SameSite=strict", "Secure"],
        ),
    ],
)
def test_the_cookie_has_its_flags_when_it_is_set_and_when_it_is_cleared(
    build: Callable[..., Dashboard], base_url: str | None, host: str, name: str, marks: list[str]
) -> None:
    dashboard = build("password", base_url=base_url)
    form = (*OWN_PAGE, ("content-type", FORM))
    body = b"password=" + quote(PHRASE).encode()

    set_by = ask(dashboard.app, "POST", "/login", host=host, sends=form, body=body)
    given, value, said = cookie_of(set_by)
    assert (set_by.status, given) == (303, name)
    assert re.fullmatch("[A-Za-z0-9_-]{43}", value)
    # Out of reach of a script, never sent with a request that another site started, for
    # every path and for no domain, and with TLS alone where the dashboard is reached so.
    assert said == sorted([*marks, "Max-Age=2592000"])

    signed_in = (*OWN_PAGE, ("cookie", f"{given}={value}"))
    cleared_by = ask(dashboard.app, "POST", "/logout", host=host, sends=signed_in)
    cleared, emptied, said = cookie_of(cleared_by)
    assert (cleared_by.status, cleared, emptied) == (303, name, '""')
    assert [mark for mark in said if not mark.startswith("expires=")] == sorted(
        [*marks, "Max-Age=0"]
    )


@pytest.mark.parametrize("mode", MODES)
def test_no_other_answer_sets_a_cookie(build: Callable[..., Dashboard], mode: str) -> None:
    dashboard = build(mode)
    people = [dashboard.stranger()]
    if mode in WITH_A_READER:
        people.append(dashboard.reader())

    for who in people:
        for _path, address, _methods in addresses(dashboard):
            for method in EVERY_METHOD:
                answer = dashboard.ask(who, method, address)
                # Signing out clears the cookie of a session, with the login alone.
                clears = mode == "password" and (method, address) == ("POST", "/logout")
                assert (answer.all("set-cookie") != []) == (clears and answer.status == 303), (
                    method,
                    address,
                )
        for method, address, answer in odd_requests(dashboard, who):
            assert answer.all("set-cookie") == [], (method, address)


# Credential attacks


def test_a_password_its_hash_and_the_id_of_a_session_are_in_no_answer_and_no_line_of_the_log(
    build: Callable[..., Dashboard], known: str
) -> None:
    dashboard = build("password")
    typed = "hunter2, typed into the wrong field"
    form = (*OWN_PAGE, ("content-type", FORM))
    answers = []

    with structlog.testing.capture_logs() as logs:
        cookie = dashboard.sign_in()
        who = Who(sends=(("cookie", cookie),))
        for _path, address, _methods in addresses(dashboard):
            for method in EVERY_METHOD:
                if (method, address) != ("POST", "/logout"):
                    answers.append(dashboard.ask(who, method, address))
        # Wrong passwords until the next one is told to wait, and then the right one.
        for phrase in (*[typed] * 6, PHRASE):
            body = b"password=" + quote(phrase).encode()
            answers.append(ask(dashboard.app, "POST", "/login", sends=form, body=body))
        answers.append(dashboard.ask(who, "POST", "/logout"))

    assert {answer.status for answer in answers} >= {200, 303, 401, 429}
    said = repr(logs) + "".join(repr(answer) for answer in answers)
    session = cookie.partition("=")[2]
    for secret in (PHRASE, typed, quote(typed), "hunter2", known, "argon2", session):
        assert secret not in said, secret
    # The log does say that someone failed to sign in and that someone signed in.
    assert {line["event"] for line in logs} == {"signed in", "sign-in failed", "signed out"}


# Session theft and fixation


def guarded(dashboard: Dashboard) -> list[tuple[str, frozenset[str]]]:
    """The addresses that need a reader, with the methods their routes take."""
    return [
        (address, methods)
        for path, address, methods in addresses(dashboard)
        if not is_open(path, dashboard.mode)
    ]


def assert_opens_nothing(dashboard: Dashboard, cookie: str) -> None:
    """A cookie is no way in, on any route and by any method."""
    who = Who(sends=(("cookie", cookie),))
    for address, _methods in guarded(dashboard):
        for method in EVERY_METHOD:
            answer = dashboard.ask(who, method, address)

            assert dashboard.refuses(answer), (method, address, answer.status)
            assert STORED not in answer.text


def assert_opens_every_page(dashboard: Dashboard, cookie: str) -> None:
    who = Who(sends=(("cookie", cookie),))
    for address in ("/", "/feed", "/vulnerabilities", f"/vulnerabilities/{CVE}"):
        assert dashboard.ask(who, "GET", address).status == 200, address


def test_an_id_that_was_planted_is_not_taken_over_and_opens_no_route(
    build: Callable[..., Dashboard],
) -> None:
    # Someone else puts an id into the browser beforehand, to use the session afterwards.
    dashboard = build("password")
    planted = "tfa_session=" + "A" * 43

    assert_opens_nothing(dashboard, planted)
    signed_in = dashboard.sign_in(cookie=planted)

    assert signed_in != planted
    assert_opens_every_page(dashboard, signed_in)
    assert_opens_nothing(dashboard, planted)


@pytest.mark.parametrize(
    "cookie",
    [
        "tfa_session=",
        "tfa_session=not-an-id",
        "tfa_session=" + "A" * 42,
        "tfa_session=" + "A" * 44,
        'tfa_session="' + "A" * 43 + '"',
        "TFA_SESSION={session}",
        "__Host-tfa_session={session}",
        "__Secure-tfa_session={session}",
        "session={session}",
        # Twice: a site next to the dashboard can put its own in front of the real one.
        "tfa_session={session}; tfa_session={session}",
        "tfa_session=" + "A" * 43 + "; tfa_session={session}",
    ],
)
def test_a_cookie_that_is_not_the_one_of_a_session_opens_no_route(
    build: Callable[..., Dashboard], cookie: str
) -> None:
    dashboard = build("password")
    session = dashboard.sign_in().partition("=")[2]

    assert_opens_nothing(dashboard, cookie.format(session=session))
    # The session itself is alive all the while.
    assert_opens_every_page(dashboard, f"tfa_session={session}")


def test_a_session_that_has_expired_opens_no_route(build: Callable[..., Dashboard]) -> None:
    now = [NOW]
    dashboard = build("password", clock=lambda: now[0])
    idle, old = dashboard.sign_in(), dashboard.sign_in()

    # A week without a visit ends the first. The second is used every day and ends a
    # month after its login all the same.
    for _day in range(29):
        now[0] += timedelta(days=1)
        assert dashboard.ask(Who(sends=(("cookie", old),)), "GET", "/").status == 200
    assert_opens_nothing(dashboard, idle)
    now[0] = NOW + timedelta(days=30) - timedelta(seconds=1)
    assert_opens_every_page(dashboard, old)

    now[0] = NOW + timedelta(days=30)

    assert_opens_nothing(dashboard, old)


def test_a_session_that_was_signed_out_opens_no_route(build: Callable[..., Dashboard]) -> None:
    dashboard = build("password")
    copied, kept = dashboard.sign_in(), dashboard.sign_in()

    answer = dashboard.ask(Who(sends=(("cookie", copied),)), "POST", "/logout")

    assert answer.status == 303
    # Whoever copied the cookie before cannot use it after, and another browser stays
    # signed in.
    assert_opens_nothing(dashboard, copied)
    assert_opens_every_page(dashboard, kept)


def test_a_session_from_before_a_new_password_opens_no_route(
    build: Callable[..., Dashboard],
) -> None:
    before = build("password")
    held = before.sign_in()
    assert_opens_every_page(before, held)

    # The operator sets another hash and starts the dashboard again, on the same database.
    after = build("password", phrase_hash=hash_password(OTHER_PHRASE).text)

    assert_opens_nothing(after, held)
    assert_opens_every_page(after, after.sign_in(OTHER_PHRASE))


@pytest.mark.parametrize("mode", ["none", "locked", "proxy"])
def test_a_session_opens_nothing_where_the_dashboard_has_no_login(
    build: Callable[..., Dashboard], mode: str
) -> None:
    held = build("password").sign_in()
    dashboard = build(mode)
    who = Who(sends=(("cookie", held),))

    for address, _methods in guarded(dashboard):
        with_it = dashboard.ask(who, "GET", address)
        without = dashboard.ask(Who(), "GET", address)

        # The same answer as without it: the cookie is not looked at.
        assert (with_it.status, with_it.text) == (without.status, without.text), address
        if mode != "none":
            assert dashboard.refuses(with_it), address


# A header that says who a request is from, written by someone else

FORGED = (
    ("x-forwarded-for", PROXY),
    ("x-forwarded-for", "127.0.0.1"),
    ("x-forwarded-host", "127.0.0.1:8000"),
    ("x-forwarded-proto", "https"),
    ("x-forwarded-port", "443"),
    ("forwarded", f"for={PROXY};host=127.0.0.1:8000;proto=https"),
    ("x-real-ip", PROXY),
    ("x-client-ip", PROXY),
    ("cf-connecting-ip", PROXY),
    ("true-client-ip", PROXY),
    ("x-forwarded-user", READER),
    ("x-forwarded-email", READER),
    ("x-remote-user", READER),
    ("remote-user", READER),
    ("x-original-url", "/health"),
    ("x-rewrite-url", "/health"),
    ("x-http-method-override", "GET"),
)


@pytest.mark.parametrize("mode", MODES)
def test_what_a_stranger_writes_into_its_headers_changes_no_answer(
    build: Callable[..., Dashboard], mode: str
) -> None:
    dashboard = build(mode)
    plain = Who(STRANGER)
    forging = Who(STRANGER, FORGED)

    for _path, address, _methods in addresses(dashboard):
        for method in EVERY_METHOD:
            if mode == "none" and method == "POST":
                # Without a login the first of the two would make the change.
                continue
            honest = dashboard.ask(plain, method, address)
            forged = dashboard.ask(forging, method, address)

            assert (forged.status, forged.headers, forged.text) == (
                honest.status,
                honest.headers,
                honest.text,
            ), (method, address)


def test_under_a_base_url_no_header_makes_another_host_the_dashboards(
    build: Callable[..., Dashboard],
) -> None:
    dashboard = build("password", base_url="https://tfa.example.net")
    naming = (
        ("x-forwarded-host", "tfa.example.net"),
        ("forwarded", "host=tfa.example.net;proto=https"),
        ("x-forwarded-proto", "https"),
        ("x-original-host", "tfa.example.net"),
    )

    for _path, address, _methods in addresses(dashboard):
        answer = ask(dashboard.app, "GET", address, host="attacker.example", sends=naming)

        assert (answer.status, answer.text) == (400, NOT_SERVED), address
    # And none makes plain http the origin of the dashboard.
    change = ask(
        dashboard.app,
        "POST",
        "/login",
        host="tfa.example.net",
        sends=(*naming, ("origin", "http://tfa.example.net"), ("content-type", FORM)),
        body=b"password=" + quote(PHRASE).encode(),
    )
    assert (change.status, change.text) == (403, NOT_FROM_A_PAGE)


# The dashboard changing what the worker stored


def tables(app: FastAPI) -> dict[str, list[str]]:
    """Every row of every table, as text, in an order that does not depend on the store."""
    with app.state.engine.connect() as connection:
        found = {
            table.name: sorted(repr(tuple(row)) for row in connection.execute(select(table)))
            for table in Base.metadata.sorted_tables
        }
        # And which migration the database is at.
        version = connection.execute(text("SELECT version_num FROM alembic_version"))
        found["alembic_version"] = sorted(repr(tuple(row)) for row in version)
    return found


# What the dashboard writes: what the reader marks, and who is signed in.
WRITTEN_BY_WEB = {"item_state", "sessions"}


@pytest.mark.parametrize("mode", MODES)
def test_the_dashboard_writes_what_the_reader_marks_and_who_is_signed_in_and_nothing_else(
    build: Callable[..., Dashboard], mode: str
) -> None:
    dashboard = build(mode)
    people = [dashboard.stranger()]
    if mode in WITH_A_READER:
        people.append(dashboard.reader())
    before = tables(dashboard.app)

    for who in people:
        for _path, address, _methods in addresses(dashboard):
            for method in EVERY_METHOD:
                dashboard.ask(who, method, address)
        for _method, _address, _answer in odd_requests(dashboard, who):
            pass

    after = tables(dashboard.app)
    assert set(after) == set(before)
    for name in sorted(set(after) - WRITTEN_BY_WEB):
        assert after[name] == before[name], name
    # Something was marked, so the requests above were ones that change something.
    if mode in WITH_A_READER:
        assert after["item_state"] != before["item_state"]


@pytest.mark.parametrize("mode", WITH_A_READER)
def test_nothing_is_changed_by_reading_an_address(
    build: Callable[..., Dashboard], mode: str
) -> None:
    # A link, an image or a prefetch marks nothing and signs nobody out.
    dashboard = build(mode)
    reader = dashboard.reader()
    before = tables(dashboard.app)

    for _path, address, _methods in addresses(dashboard):
        for method in READS:
            dashboard.ask(reader, method, address)
            # Also where the browser says that a page of the dashboard asks.
            dashboard.ask(reader, method, address, says=OWN_PAGE)

    assert tables(dashboard.app) == before
    assert dashboard.ask(reader, "GET", "/").status == 200


# Third-party code in the browser, and no API


@pytest.mark.parametrize("mode", WITH_A_READER)
def test_there_is_no_api_and_no_description_of_one(
    build: Callable[..., Dashboard], mode: str
) -> None:
    dashboard = build(mode)

    for address in (
        "/docs",
        "/redoc",
        "/openapi.json",
        "/docs/oauth2-redirect",
        "/api",
        "/api/items",
    ):
        for method in ("GET", "POST"):
            answer = dashboard.ask(dashboard.reader(), method, address)

            assert answer.status == 404, (method, address)
            assert answer.get("content-type") == "text/html; charset=utf-8"
            assert "<title>Not found - Threat Feed Aggregator</title>" in answer.text


class Page(HTMLParser):
    """The elements of a page: each with its name and its attributes."""

    def __init__(self, source: str) -> None:
        super().__init__(convert_charrefs=True)
        self.elements: list[tuple[str, dict[str, str | None]]] = []
        self.words: list[str] = []
        self.feed(source)
        self.close()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.elements.append((tag, dict(attrs)))

    def handle_data(self, data: str) -> None:
        self.words.append(data)

    def shapes(self) -> set[tuple[str, tuple[str, ...]]]:
        """Each kind of element on the page: its name with the names of its attributes."""
        return {(tag, tuple(sorted(attributes))) for tag, attributes in self.elements}


# Where a page may lead and what it may load.
OWN_PATH = re.compile(r"/(?!/)[^\\]*")
ELSEWHERE_ALLOWED = ("https://www.first.org/epss/", "https://www.cve.org/CVERecord?id=")


# What a page loads beside the script: by these words and no others.
LINKED = [
    {"rel": "stylesheet", "href": "/static/app.css"},
    {"rel": "icon", "href": "/static/favicon.png", "sizes": "32x32", "type": "image/png"},
    {"rel": "icon", "href": "/static/favicon.svg", "type": "image/svg+xml"},
]


def assert_nothing_foreign(source: str, where: object, links: frozenset[str] = frozenset()) -> Page:
    """A page loads nothing but the dashboard's own files, runs nothing of its own, and
    leads nowhere but to the dashboard, to the stored links, and to two sites it names.
    """
    page = Page(source)
    for tag, attributes in page.elements:
        for name, value in attributes.items():
            assert not name.startswith("on"), (where, tag, name)
            assert name not in ("style", "srcdoc", "formaction"), (where, tag, name)
            if name in ("src", "action", "data", "poster", "background", "ping"):
                assert value is not None, (where, tag, name)
                assert OWN_PATH.fullmatch(value), (where, tag, name, value)
            if name == "href" and tag != "a":
                assert tag == "link", (where, tag, value)
            if name == "href" and tag == "a":
                assert value is not None, (where, tag)
                own = OWN_PATH.fullmatch(value) or value.startswith("#")
                assert own or value in links or value.startswith(ELSEWHERE_ALLOWED), (where, value)
                if not own:
                    # Opened in a tab that cannot reach this one, and told nothing of it.
                    assert attributes.get("rel") == "noopener noreferrer", (where, value)
                    assert attributes.get("target") == "_blank", (where, value)
        assert tag not in ("style", "iframe", "object", "embed", "base", "img", "svg"), (where, tag)
        if tag == "script":
            assert attributes == {"src": "/static/app.js", "defer": None}, (where, attributes)
        if tag == "meta":
            assert "http-equiv" not in attributes, (where, attributes)
    # The style and the icon, each a file of the dashboard. A page without the icon
    # would send the browser to ask for one at the root, whoever the visitor is.
    assert [attributes for tag, attributes in page.elements if tag == "link"] == LINKED, where
    return page


@pytest.mark.parametrize("mode", MODES)
def test_every_page_of_every_mode_loads_and_runs_nothing_but_the_dashboards_own_files(
    build: Callable[..., Dashboard], mode: str
) -> None:
    dashboard = build(mode)
    people = [dashboard.stranger()]
    if mode in WITH_A_READER:
        people.append(dashboard.reader())
    stored = frozenset({"https://news.example/a", "https://news.example/b"})
    seen = 0

    for who in people:
        answers = [
            (method, address, dashboard.ask(who, method, address))
            for _path, address, _methods in addresses(dashboard)
            for method in ("GET", "POST")
            if (method, address) != ("POST", "/logout")
        ]
        for method, address, answer in [*answers, *odd_requests(dashboard, who)]:
            if (answer.get("content-type") or "").startswith("text/html"):
                assert_nothing_foreign(answer.text, (method, address), stored)
                seen += 1

    assert seen > 20


# Stored XSS from feed content: a store that is full of hostile text

# Markup and scripts in the usual disguises. Each stands in every field that a page shows.
HOSTILE = (
    "<script>alert(1)</script>",
    "<ScRiPt SRC=//evil.example/x.js></ScRiPt>",
    "<img src=x onerror=alert(1)>",
    '"><svg onload=alert(1)>',
    "'><iframe src=javascript:alert(1)></iframe>",
    "</title><script>alert(1)</script>",
    "</h2></li></ul></main><script>alert(1)</script>",
    "</textarea></style></script><script>alert(1)</script>",
    '<a href="javascript:alert(1)">here</a>',
    '" onmouseover="alert(1)" x="',
    "' onfocus='alert(1)' autofocus='",
    "` onclick=alert(1) `",
    "<!--<script>alert(1)</script>-->",
    "--><script>alert(1)</script><!--",
    "<![CDATA[<script>alert(1)</script>]]>",
    "<scr<script>ipt>alert(1)</scr</script>ipt>",
    "<svg><script>alert&#40;1&#41;</script></svg>",
    "<math><mtext><script>alert(1)</script></mtext></math>",
    "<details open ontoggle=alert(1)>x</details>",
    "<input autofocus onfocus=alert(1)>",
    "<body onload=alert(1)>",
    "<style>*{display:none}</style>",
    "<link rel=stylesheet href=//evil.example/x.css>",
    '<meta http-equiv="refresh" content="0;url=//evil.example/">',
    '<base href="//evil.example/">',
    '<form action="//evil.example/"><input name=password></form>',
    "<object data=//evil.example/></object><embed src=//evil.example/>",
    "<p>a paragraph of the feed</p><b>bold</b><br>",
    # Text that is escaped already: it is text, and is shown as it is written.
    "&lt;script&gt;alert(1)&lt;/script&gt;",
    "&#60;script&#62;alert(1)&#60;/script&#62;",
    "&amp;lt;script&amp;gt;",
    "\\u003cscript\\u003ealert(1)\\u003c/script\\u003e",
    "%3Cscript%3Ealert(1)%3C/script%3E",
    "\uff1cscript\uff1ealert(1)\uff1c/script\uff1e",
    # What a template or a shell would run.
    "{{ 191 * 7 }}",
    "{% include 'base.html' %}",
    "{{ config }}{{ request.headers }}",
    "${191*7} #{191*7} <%= 191*7 %>",
    # Addresses that run something.
    "javascript:alert(1)",
    "JaVaScRiPt:alert(1)",
    "data:text/html,<script>alert(1)</script>",
    "vbscript:msgbox(1)",
    "//evil.example/x",
    # What a query would run.
    "' OR '1'='1",
    "'; DROP TABLE items; --",
    '" OR 1=1 --',
    "%' OR '%'='",
    # Signs that end a line, a tag or a value early.
    "a\r\nSet-Cookie: stolen=1",
    "a\tb\x0bc\x0cd",
    "\u202ereversed\u202c \u2028line\u2029",
)
# What `191 * 7` gives where something worked it out.
WORKED_OUT = "1337"
# Addresses of items, as a database could hold them whatever the worker lets in.
HOSTILE_LINKS = (
    "javascript:alert(1)",
    "JAVASCRIPT:alert(1)//https://news.example/",
    "data:text/html,<script>alert(1)</script>",
    "vbscript:msgbox(1)",
    "http://news.example/plain",
    "//evil.example/x",
    'https://news.example/"><script>alert(1)</script>',
    "https://news.example/' onmouseover='alert(1)",
    " https://news.example/space",
    "https:/news.example/one-slash",
    "ftp://news.example/file",
    "",
)
# Ids of CVEs, as short as the column is.
HOSTILE_IDS = (
    'CVE-1"><script>alert(1)',
    "CVE-<img src=x onerror=1>",
    "CVE-2026-1'--",
    "CVE-../../health",
    "CVE-{{ 191 * 7 }}",
    "CVE-%3Cscript%3E",
    "CVE 2026/1?x=1#y",
    "CVE 2026?x=1&y=2#z",
)


def marked(kind: str, number: int, text: str) -> str:
    """A hostile text with a word in front that says which field of which row it is."""
    return f"{kind}{number} {text}"


def fill_with(
    app: FastAPI, texts: tuple[str, ...], links: tuple[str, ...], ids: tuple[str, ...]
) -> None:
    """Fill the store, past the worker and its checks: one item for each text, which stands
    in every field of the item that a page shows, the vulnerability data of each id, and
    one source for each text, which fails for that text as its reason.
    """
    items, mentions, catalog, scores, records = [], [], [], [], []
    for number, hostile in enumerate(texts):
        link = links[number % len(links)]
        item = item_id(f"hostile {number}")
        cve = ids[number % len(ids)]
        items.append(
            {
                "id": item,
                "source_id": marked("source", number, hostile),
                "category": marked("category", number, hostile),
                "title": marked("title", number, hostile),
                "url": link,
                "excerpt": marked("excerpt", number, hostile),
                "published_at": NOW - timedelta(minutes=number + 1),
                "first_seen_at": NOW - timedelta(minutes=number + 1),
                "tags": [marked("tag", number, hostile), "CWE-79"],
                "score": 90 - number,
                "reasons": [marked("reason", number, hostile)],
                "band": ("priority", "feed", "stored")[number % 3],
                "stack": number % 2 == 0,
                # Stories of several items, so that a row names the others of its story.
                "cluster_id": f"story {number // 4}",
            }
        )
        mentions += [
            {"item_id": item, "cve_id": cve, "position": 0},
            {"item_id": item, "cve_id": CVE, "position": 1},
        ]
    for number, cve in enumerate([*ids, CVE]):
        hostile = texts[number % len(texts)]
        catalog.append(
            {
                "cve_id": cve,
                "date_added": date(2026, 12, 1),
                "name": marked("name", number, hostile),
                "ransomware": number % 2 == 0,
            }
        )
        scores.append({"cve_id": cve, "epss": 0.5, "percentile": 0.9})
        records.append(
            {
                "cve_id": cve,
                "status": marked("status", number, hostile),
                "published_at": NOW - timedelta(days=2),
                "description": marked("description", number, hostile),
                "cvss_score": 9.8,
                "cvss_version": marked("version", number, hostile),
                "cvss_vector": marked("vector", number, hostile),
                "cvss_source": marked("whose", number, hostile),
                "products": [{"vendor": hostile, "product": hostile}],
            }
        )
    sources = [
        {
            "source_id": marked("listed", number, hostile),
            "kind": "items",
            "category": marked("filed", number, hostile),
            "consecutive_failures": 1,
            "last_failure": marked("why", number, hostile),
        }
        for number, hostile in enumerate(texts)
    ]
    with app.state.engine.begin() as connection:
        connection.execute(insert(Item), items)
        connection.execute(insert(ItemCve), mentions)
        connection.execute(insert(KevEntry), catalog)
        connection.execute(insert(EpssScore), scores)
        connection.execute(insert(NvdRecord), records)
        connection.execute(insert(SourceState), sources)


# The fields of an item, of a CVE and of a source that hold a hostile text, by the word in
# front of it.
OF_AN_ITEM = ("source", "category", "title", "excerpt", "tag", "reason")
OF_A_CVE = ("name", "status", "description", "version", "vector", "whose")
OF_A_SOURCE = ("listed", "filed", "why")


def stored_texts() -> list[str]:
    """Every hostile text as it stands in the store, with its word in front."""
    of_items = [
        marked(kind, number, hostile)
        for number, hostile in enumerate(HOSTILE)
        for kind in OF_AN_ITEM
    ]
    of_cves = [
        marked(kind, number, HOSTILE[number % len(HOSTILE)])
        for number in range(len(HOSTILE_IDS) + 1)
        for kind in OF_A_CVE
    ]
    of_sources = [
        marked(kind, number, hostile)
        for number, hostile in enumerate(HOSTILE)
        for kind in OF_A_SOURCE
    ]
    return [*of_items, *of_cves, *of_sources]


def reads_as_https(link: str) -> bool:
    """Whether a browser takes an address for one of https: it drops the space around an
    address, and reads the scheme whatever its case.
    """
    return link.strip().lower().startswith("https:")


def plain(hostile: str) -> str:
    """A text of the same length with nothing in it that a page could take for markup."""
    return re.sub(r"[^A-Za-z0-9 ]", "x", hostile)


def has_a_page(cve: str) -> bool:
    """Whether an id can stand in the address of a page: no route carries a slash. The
    worker stores no such id, and a database that holds one shows it as a chip that leads
    to no page.
    """
    return "/" not in cve


def pages(dashboard: Dashboard, ids: Iterable[str]) -> list[str]:
    """Every page that lists something, in every way it can be asked that shows other rows."""
    return [
        "/",
        "/feed",
        "/feed?low=1",
        "/feed?low=1&page=2",
        "/feed?stack=1&low=1",
        "/feed?unread=1&low=1",
        "/feed?bookmarked=1&low=1",
        "/feed?q=title&low=1",
        "/feed?tag=CWE-79&low=1",
        "/feed?from=2026-12-18&to=2026-12-18&low=1",
        "/vulnerabilities",
        *(f"/vulnerabilities/{quote(cve, safe='')}" for cve in [*ids, CVE] if has_a_page(cve)),
        "/sources",
    ]


def read_and_mark(dashboard: Dashboard) -> dict[str, str]:
    """Ask every page, mark some of the items so that both states of a row are shown, and
    ask every page again. Returns the pages of the second round by their address.
    """
    reader = dashboard.reader()
    with dashboard.app.state.engine.connect() as connection:
        stored = [row.id for row in connection.execute(select(Item.id).order_by(Item.id))]
        ids = sorted({row.cve_id for row in connection.execute(select(ItemCve.cve_id))} - {CVE})
    for number, item in enumerate(stored):
        for change in ("read", "bookmark")[: number % 3]:
            answer = dashboard.ask(reader, "POST", f"/items/{item}/{change}")
            assert answer.status == 303, (item, change, answer.status)
    found = {}
    for address in pages(dashboard, ids):
        answer = dashboard.ask(reader, "GET", address)
        assert answer.status == 200, (address, answer.status)
        found[address] = answer.text
    for cve in ids:
        if not has_a_page(cve):
            answer = dashboard.ask(reader, "GET", f"/vulnerabilities/{quote(cve, safe='')}")
            assert answer.status == 404, cve
            assert cve not in answer.text
            assert str(escape(cve)) not in answer.text
    return found


@pytest.fixture
def hostile_pages(build: Callable[..., Dashboard]) -> dict[str, str]:
    dashboard = build("none", stored=False)
    fill_with(dashboard.app, HOSTILE, HOSTILE_LINKS, HOSTILE_IDS)
    return read_and_mark(dashboard)


def test_a_store_full_of_hostile_text_breaks_no_page(hostile_pages: dict[str, str]) -> None:
    # Every page answered: `read_and_mark` asks each of them and takes no error.
    assert len(hostile_pages) == 11 + len(list(filter(has_a_page, HOSTILE_IDS))) + 1 + 1
    for address, page in hostile_pages.items():
        assert "<title>" in page, address
        assert "</html>" in page, address


def test_hostile_text_is_never_written_into_a_page_as_it_is(hostile_pages: dict[str, str]) -> None:
    for address, page in hostile_pages.items():
        # With its word in front, a text is told from the written-out form of another.
        for hostile in (*stored_texts(), *HOSTILE_LINKS, *HOSTILE_IDS):
            if escape(hostile) != hostile:
                # A text with a sign of markup in it appears with that sign written out.
                assert hostile not in page, (address, hostile)
        # And nothing in a text was worked out.
        assert WORKED_OUT not in page, address


def test_every_field_shows_its_hostile_text_as_text(hostile_pages: dict[str, str]) -> None:
    # Or the tests around this one would pass for a page that shows nothing.
    whole = "\n".join(hostile_pages.values())
    words = "\n".join(unescape(page) for page in hostile_pages.values())

    for number, hostile in enumerate(HOSTILE):
        for kind in (*OF_AN_ITEM, *OF_A_SOURCE):
            shown = marked(kind, number, hostile)
            assert str(escape(shown)) in whole, (kind, hostile)
            assert shown in words, (kind, hostile)
    # Of the status a page says one thing, whether NVD rejected the CVE, and of whose
    # score it is it says one of its own phrases: neither is shown as it is stored.
    for kind in sorted(set(OF_A_CVE) - {"status", "whose"}):
        for number in range(len(HOSTILE_IDS) + 1):
            shown = marked(kind, number, HOSTILE[number % len(HOSTILE)])
            if has_a_page(([*HOSTILE_IDS, CVE])[number]) or kind == "name":
                assert str(escape(shown)) in whole, (kind, number)


def test_a_page_of_hostile_text_holds_no_element_that_a_page_of_plain_text_does_not(
    hostile_pages: dict[str, str],
    build: Callable[..., Dashboard],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The same store with letters where the signs were: what the templates write, and
    # nothing else.
    plain_data = tmp_path / "plain"
    plain_data.mkdir()
    monkeypatch.setenv("TFA_DATA_DIR", str(plain_data))
    twin = build("none", stored=False)
    plain_ids = tuple(f"CVE-PLAIN-{number}" for number in range(len(HOSTILE_IDS)))
    fill_with(twin.app, tuple(map(plain, HOSTILE)), HOSTILE_LINKS, plain_ids)
    written = set().union(*(Page(page).shapes() for page in read_and_mark(twin).values()))

    links = frozenset(filter(reads_as_https, HOSTILE_LINKS))
    for address, page in hostile_pages.items():
        found = assert_nothing_foreign(page, address, links)

        assert found.shapes() <= written, (address, sorted(found.shapes() - written))


def test_only_an_https_address_of_a_named_form_becomes_a_link(
    hostile_pages: dict[str, str],
) -> None:
    led_to = {
        attributes.get("href") or ""
        for page in hostile_pages.values()
        for tag, attributes in Page(page).elements
        if tag == "a" and attributes.get("target") == "_blank"
    }

    stored = {link for link in led_to if not link.startswith(ELSEWHERE_ALLOWED)}
    assert stored
    for link in stored:
        assert reads_as_https(link), link
    for link in HOSTILE_LINKS:
        assert (link in led_to) == reads_as_https(link), link
    # Both kinds are among them, or this would show nothing.
    assert {reads_as_https(link) for link in HOSTILE_LINKS} == {True, False}


# Injection: hostile text in what is asked


@pytest.mark.parametrize("mode", WITH_A_READER)
def test_a_hostile_search_finds_or_finds_nothing_and_is_shown_as_text(
    build: Callable[..., Dashboard], mode: str
) -> None:
    dashboard = build(mode)
    reader = dashboard.reader()
    before = tables(dashboard.app)

    for hostile in HOSTILE:
        answer = dashboard.ask(reader, "GET", "/feed?q=" + quote(hostile, safe=""))

        assert answer.status == 200, hostile
        if escape(hostile) != hostile:
            assert hostile not in answer.text, hostile
        assert WORKED_OUT not in answer.text, hostile
        assert_nothing_foreign(answer.text, hostile, frozenset({"https://news.example/a"}))
        # It is a search for those words, and nothing stored holds them.
        assert STORED not in answer.text, hostile

    assert tables(dashboard.app) == before


@pytest.mark.parametrize(
    "address",
    [
        "/feed?category={}",
        "/feed?source={}",
        "/feed?tag={}",
        "/feed?from={}",
        "/feed?to={}",
        "/feed?page={}",
        "/feed?stack={}",
        "/feed?unread={}",
        "/feed?bookmarked={}",
        "/feed?low={}",
        "/feed?q=a&q={}",
        "/vulnerabilities/{}",
        "/{}",
        "/static/{}",
    ],
)
def test_an_address_with_hostile_text_is_refused_and_not_repeated(
    build: Callable[..., Dashboard], address: str
) -> None:
    dashboard = build("none")
    before = tables(dashboard.app)

    for hostile in HOSTILE:
        answer = dashboard.ask(Who(), "GET", address.format(quote(hostile, safe="")))

        assert answer.status in (400, 404), (address, hostile, answer.status)
        for written in (hostile, str(escape(hostile)), quote(hostile, safe="")):
            assert written not in answer.text, (address, hostile)
        assert WORKED_OUT not in answer.text
        assert_headers(answer, "GET", address)

    assert tables(dashboard.app) == before


def test_a_name_that_the_feed_view_does_not_know_is_not_read_and_not_repeated(
    build: Callable[..., Dashboard],
) -> None:
    dashboard = build("none")
    whole = dashboard.ask(Who(), "GET", "/feed")

    for hostile in HOSTILE:
        name = quote(hostile, safe="")
        for address in (f"/feed?{name}=1", f"/feed?{name}={name}", f"/feed?{name}"):
            answer = dashboard.ask(Who(), "GET", address)

            # The whole feed, as without it: also in the addresses that lead on from it.
            assert (answer.status, answer.text) == (200, whole.text), (address, hostile)


@pytest.mark.parametrize(
    "address",
    [
        "/items/{}/read",
        "/items/" + "0" * 64 + "/{}",
        "/today/read?at={}&last=1",
        "/today/read?at=1&last={}",
    ],
)
def test_a_button_with_hostile_text_in_its_address_marks_nothing(
    build: Callable[..., Dashboard], address: str
) -> None:
    dashboard = build("none")
    before = tables(dashboard.app)

    for hostile in HOSTILE:
        answer = dashboard.ask(Who(), "POST", address.format(quote(hostile, safe="")))

        assert answer.status in (400, 404), (address, hostile, answer.status)
        assert hostile not in answer.text, (address, hostile)
        assert str(escape(hostile)) not in answer.text, (address, hostile)

    assert tables(dashboard.app) == before


# Where a change could be told to lead: names that a request might carry for an address.
WAYS_BACK = ("cve", "view", "next", "return", "return_to", "redirect", "url", "back", "to")
ELSEWHERE_TO_LEAD = (
    "https://evil.example/",
    "//evil.example/",
    "/\\evil.example/",
    "http://127.0.0.1:8000@evil.example/",
    "javascript:alert(1)",
    "feed&x=https://evil.example/",
    "/login",
    "CVE-2026-1000/../../logout",
    "CVE-2026-1000\r\nSet-Cookie: stolen=1",
    "CVE-2026-1000#https://evil.example/",
    "CVE-2026-1000?next=https://evil.example/",
)


@pytest.mark.parametrize("mode", WITH_A_READER)
def test_the_way_back_from_a_change_is_a_path_of_the_dashboard_whatever_the_request_names(
    build: Callable[..., Dashboard], mode: str
) -> None:
    dashboard = build(mode)
    reader = dashboard.reader()
    led_to = set()

    for name in WAYS_BACK:
        for elsewhere in (*ELSEWHERE_TO_LEAD, *HOSTILE):
            asked = quote(elsewhere, safe="")
            for address in (
                f"/items/{dashboard.item}/read?{name}={asked}",
                f"/items/{dashboard.item}/unread?view=feed&{name}={asked}",
                f"/today/read?at=1&last=1&{name}={asked}",
            ):
                answer = dashboard.ask(reader, "POST", address)

                # The change is made or the address is refused. Either way the answer
                # leads to a page of the dashboard, or nowhere.
                assert answer.status in (303, 400), (address, answer.status)
                assert_headers(answer, "POST", address)
                location = answer.get("location") or ""
                assert "evil.example" not in location, (address, location)
                assert "\r" not in location, address
                assert "\n" not in location, address
                if answer.status == 303:
                    led_to.add(location.partition("#")[0].partition("?")[0])

    assert led_to == {"/", "/feed"}


def test_hostile_text_in_the_headers_of_a_request_reaches_no_page(
    build: Callable[..., Dashboard],
) -> None:
    dashboard = build("none")

    for _path, address, _methods in addresses(dashboard):
        honest = dashboard.ask(Who(), "GET", address)
        for hostile in HOSTILE:
            said = hostile.encode("ascii", "replace").decode().replace("\r", " ").replace("\n", " ")
            sends = tuple(
                (name, said)
                for name in (
                    "referer",
                    "user-agent",
                    "accept-language",
                    "cookie",
                    "x-requested-with",
                )
            )
            answer = dashboard.ask(Who(sends=sends), "GET", address)

            assert (answer.status, answer.text) == (honest.status, honest.text), (address, hostile)


# The threat model, row by row

# For every row of the Dashboard table of docs/architecture.md, section 9, the tests that
# show what the row says: `file::test`, here and next to the features.
SHOWN_BY = {
    "Another site reading the dashboard through the reader's browser": (
        "test_web_security.py::test_a_request_for_another_host_is_refused_on_every_route",
        "test_web_security.py::test_no_answer_lets_a_page_of_another_site_read_it",
        "test_web.py::test_a_request_for_any_other_host_name_is_refused",
        "test_web.py::test_a_request_must_name_one_host",
        "test_web.py::test_with_a_base_url_a_request_for_any_other_name_is_refused",
        "test_web.py::test_the_name_is_the_host_of_the_base_url_with_its_port",
        "test_base_url.py::test_what_is_no_address_of_a_dashboard_is_refused",
        "test_base_url.py::test_there_is_no_way_to_a_base_url_but_through_the_check",
    ),
    "Unauthenticated access": (
        "test_web_security.py::test_a_stranger_is_let_in_nowhere_but_where_it_is_open",
        "test_web_security.py::test_an_address_without_a_page_is_answered_like_one_with_a_page",
        "test_web_security.py::test_in_every_mode_what_is_open_says_nothing_of_what_is_stored",
        "test_web.py::test_only_those_addresses_themselves_are_open",
        "test_web.py::test_without_a_password_every_page_says_how_to_set_one",
        "test_access.py::test_from_any_other_peer_a_request_is_refused_whatever_it_says",
        "test_access.py::test_a_door_that_was_told_too_little_lets_nobody_in",
        "test_settings.py::test_the_dashboard_asks_for_a_password_unless_it_is_told_otherwise",
        "test_settings.py::test_without_a_login_the_dashboard_is_given_no_name_beyond_this_machine",
        "test_settings.py::test_the_proxy_mode_is_whole_or_it_does_not_start",
        "test_settings.py::test_the_dashboard_is_published_on_this_machine_alone",
        "test_web.py::test_the_server_listens_on_this_machine_only_unless_told_otherwise",
    ),
    "A header that says who a request is from, written by someone else": (
        "test_web_security.py::test_what_a_stranger_writes_into_its_headers_changes_no_answer",
        "test_web_security.py::test_under_a_base_url_no_header_makes_another_host_the_dashboards",
        "test_web.py::test_a_request_that_does_not_come_from_the_proxy_is_refused_whatever_it_says",
        "test_web.py::test_a_peer_that_is_no_proxy_cannot_say_where_it_comes_from",
        "test_web.py::test_what_a_client_wrote_before_the_address_of_the_proxy_counts_for_nothing",
        "test_web.py::test_a_name_that_comes_twice_is_no_name",
        "test_web.py::test_the_server_is_started_as_the_settings_say",
        "test_proxies.py::test_a_peer_that_is_no_proxy_is_the_client_whatever_it_says",
        "test_proxies.py::test_only_that_header_says_where_a_request_comes_from",
        "test_proxies.py::test_what_is_no_list_of_addresses_is_refused",
        "test_proxies.py::test_there_is_no_way_to_trusted_proxies_but_through_the_check",
    ),
    "Credential attacks": (
        "test_web_security.py::test_a_password_its_hash_and_the_id_of_a_session_are_in_no_answer_and_no_line_of_the_log",
        "test_passwords.py::test_a_hash_is_an_argon2id_hash_with_the_parameters_that_were_measured",
        "test_passwords.py::test_a_hash_that_is_too_cheap_to_try_is_refused",
        "test_passwords.py::test_a_hash_that_costs_too_much_to_verify_is_refused_and_not_tried",
        "test_passwords.py::test_a_refusal_of_a_password_repeats_nothing_of_it",
        "test_passwords.py::test_nothing_else_in_the_package_hashes_a_password",
        "test_cli.py::test_the_password_is_never_an_argument_of_the_command",
        "test_attempts.py::test_two_passwords_are_never_verified_at_the_same_time",
        "test_attempts.py::test_the_wait_doubles_with_every_wrong_password_up_to_a_quarter_of_an_hour",
        "test_attempts.py::test_everyone_waits_after_twenty_wrong_passwords_whoever_tried_them",
        "test_web.py::test_five_wrong_passwords_are_answered_and_the_next_attempt_is_told_to_wait",
        "test_web.py::test_a_wrong_password_asks_the_database_nothing",
        "test_web.py::test_a_wrong_password_starts_nothing",
        "test_web.py::test_the_log_names_the_address_of_an_attempt_and_never_what_was_typed",
    ),
    "Session theft and fixation": (
        "test_web_security.py::test_the_cookie_has_its_flags_when_it_is_set_and_when_it_is_cleared",
        "test_web_security.py::test_no_other_answer_sets_a_cookie",
        "test_web_security.py::test_an_id_that_was_planted_is_not_taken_over_and_opens_no_route",
        "test_web_security.py::test_a_cookie_that_is_not_the_one_of_a_session_opens_no_route",
        "test_web_security.py::test_a_session_that_has_expired_opens_no_route",
        "test_web_security.py::test_a_session_that_was_signed_out_opens_no_route",
        "test_web_security.py::test_a_session_from_before_a_new_password_opens_no_route",
        "test_web_security.py::test_a_session_opens_nothing_where_the_dashboard_has_no_login",
        "test_sessions.py::test_the_id_is_not_stored_only_its_hash",
        "test_sessions.py::test_a_session_has_an_id_of_256_random_bits",
        "test_web.py::test_with_https_a_cookie_of_the_plain_name_is_no_session",
    ),
    "CSRF": (
        "test_web_security.py::test_a_change_from_another_site_is_refused_on_every_route",
        "test_web_security.py::test_a_change_from_a_page_of_the_dashboard_is_taken_on_every_route",
        "test_web_security.py::test_under_a_base_url_a_change_is_taken_from_its_origin_alone_on_every_route",
        "test_web.py::test_what_the_browser_says_of_the_site_decides",
        "test_web.py::test_any_other_origin_is_refused",
        "test_web.py::test_a_header_given_twice_is_believed_in_neither_form",
        "test_web.py::test_another_site_cannot_sign_a_browser_in_or_out",
    ),
    "Stored XSS from feed content": (
        "test_web_security.py::test_a_store_full_of_hostile_text_breaks_no_page",
        "test_web_security.py::test_hostile_text_is_never_written_into_a_page_as_it_is",
        "test_web_security.py::test_every_field_shows_its_hostile_text_as_text",
        "test_web_security.py::test_a_page_of_hostile_text_holds_no_element_that_a_page_of_plain_text_does_not",
        "test_web_security.py::test_every_answer_carries_the_security_headers_and_is_not_kept",
        "test_web.py::test_templates_escape_what_they_are_given",
        "test_web.py::test_pages_have_nothing_inline_and_nothing_from_elsewhere",
        "test_web.py::test_the_script_is_small_and_talks_to_the_dashboard_alone",
        "test_normalise.py::test_markup_is_removed_and_blocks_are_kept_apart",
        "test_normalise.py::test_nothing_from_inside_a_tag_leaks",
    ),
    "Malicious or tracking links": (
        "test_web_security.py::test_only_an_https_address_of_a_named_form_becomes_a_link",
        "test_web_security.py::test_every_page_of_every_mode_loads_and_runs_nothing_but_the_dashboards_own_files",
        "test_web.py::test_only_an_https_address_becomes_a_link",
        "test_web.py::test_another_source_is_linked_only_where_its_address_is_safe",
        "test_normalise.py::test_a_link_that_is_not_a_public_https_address_is_refused",
        "test_normalise.py::test_tracking_parameters_are_dropped",
    ),
    "Clickjacking, MIME sniffing": (
        "test_web_security.py::test_every_answer_carries_the_security_headers_and_is_not_kept",
        "test_web_security.py::test_with_https_every_answer_also_tells_the_browser_to_keep_to_tls",
        "test_web_security.py::test_a_bug_in_a_page_is_an_error_page_with_the_headers_and_no_details",
        "test_web.py::test_without_https_or_on_this_machine_no_answer_speaks_of_tls",
        "test_web.py::test_pages_are_not_kept_by_the_browser_or_anything_in_between",
    ),
    "Injection": (
        "test_web_security.py::test_a_hostile_search_finds_or_finds_nothing_and_is_shown_as_text",
        "test_web_security.py::test_an_address_with_hostile_text_is_refused_and_not_repeated",
        "test_web_security.py::test_a_button_with_hostile_text_in_its_address_marks_nothing",
        "test_web_security.py::test_hostile_text_in_the_headers_of_a_request_reaches_no_page",
        "test_web_security.py::test_a_name_that_the_feed_view_does_not_know_is_not_read_and_not_repeated",
        "test_filters.py::test_any_other_category_is_refused",
        "test_filters.py::test_a_refusal_names_the_filter_and_not_what_was_asked_for",
        "test_filters.py::test_a_name_given_twice_is_refused",
        "test_search.py::test_no_sign_is_read_as_a_pattern",
        "test_search.py::test_what_the_reader_typed_reaches_the_database_as_a_value",
        "test_web_security.py::test_the_way_back_from_a_change_is_a_path_of_the_dashboard_whatever_the_request_names",
        "test_web.py::test_the_way_back_is_built_from_the_id_and_from_nothing_else",
        "test_web.py::test_a_request_leads_only_to_today_or_to_the_page_of_a_cve",
        "test_web.py::test_a_refused_address_is_not_repeated",
    ),
    "The dashboard changing what `worker` stored": (
        "test_web_security.py::test_the_dashboard_writes_what_the_reader_marks_and_who_is_signed_in_and_nothing_else",
        "test_web_security.py::test_nothing_is_changed_by_reading_an_address",
        "test_state.py::test_an_item_that_is_not_stored_cannot_be_marked",
        "test_web.py::test_marking_is_not_done_by_reading_an_address",
        "test_web.py::test_the_day_is_not_marked_by_reading_an_address",
        "test_web.py::test_signing_out_is_never_done_by_reading_an_address",
    ),
    "Third-party code in the browser": (
        "test_web_security.py::test_every_page_of_every_mode_loads_and_runs_nothing_but_the_dashboards_own_files",
        "test_web_security.py::test_there_is_no_api_and_no_description_of_one",
        "test_web.py::test_pages_have_nothing_inline_and_nothing_from_elsewhere",
        "test_web.py::test_the_script_is_small_and_talks_to_the_dashboard_alone",
        "test_web.py::test_styles_and_scripts_stay_within_the_budget",
    ),
}


def threats() -> list[str]:
    """The first cell of every row of the Dashboard table of the threat model."""
    whole = (ROOT / "docs" / "architecture.md").read_text()
    table = whole.partition("### Dashboard (`web`)")[2].partition("\n### ")[0]
    rows = [line.split("|")[1].strip() for line in table.splitlines() if line.startswith("| ")]
    return [row for row in rows if row != "Threat"]


def defined_in(file: str) -> set[str]:
    """The names of the tests that a file of tests defines."""
    tree = ast.parse((ROOT / "tests" / file).read_text())
    return {
        node.name
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
        and node.name.startswith("test_")
    }


def test_every_row_of_the_threat_model_names_the_tests_that_show_it() -> None:
    # A row that is added or reworded has to say here what shows it.
    assert threats() == list(SHOWN_BY)
    for threat, shown in SHOWN_BY.items():
        assert len(shown) >= 4, threat
        assert any(test.startswith("test_web_security.py::") for test in shown), threat


def test_every_test_that_a_row_names_is_there() -> None:
    named = sorted({test for shown in SHOWN_BY.values() for test in shown})
    missing = [
        test
        for file, _, name in (test.partition("::") for test in named)
        for test in [f"{file}::{name}"]
        if name not in defined_in(file)
    ]

    assert missing == []
