import asyncio
import gzip
import json
import math
import os
import signal
import subprocess
import sys
import time
from collections.abc import Awaitable, Callable, Iterator, MutableMapping
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

import pytest
import structlog
from sqlalchemy import Connection, Engine, select, update

from threat_feed_aggregator import worker
from threat_feed_aggregator.clusters import assign_clusters
from threat_feed_aggregator.database import create_database_engine, migrate
from threat_feed_aggregator.fetcher import DEFAULT_LIMITS, Fetched, FetchError, Limits, NotModified
from threat_feed_aggregator.models import (
    EpssScore,
    Item,
    ItemCve,
    KevEntry,
    NvdLookup,
    NvdRecord,
    SourceState,
)
from threat_feed_aggregator.normalise import CleanEntry
from threat_feed_aggregator.profile import Profile, ProfileError
from threat_feed_aggregator.ranking import score_all, score_some
from threat_feed_aggregator.retention import delete_old
from threat_feed_aggregator.settings import Settings, load_settings
from threat_feed_aggregator.signals import save_nvd_lookup
from threat_feed_aggregator.sources import Source, SourcesError
from threat_feed_aggregator.store import load_source_states, save_source_state, store_entries

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
PRIVATE_VALUE = "hunter2"
FEEDS = Path(__file__).parent / "fixtures" / "feeds"

type Answer = bytes | Fetched | NotModified | Exception | Callable[[str], Any]
type Logs = list[MutableMapping[str, Any]]


def source(name: str = "alpha", **fields: object) -> Source:
    # The address carries a token, as a private feed's would. It must never be logged.
    address = f"https://{name}.example/feed?key={PRIVATE_VALUE}"
    return Source.model_validate(
        {"id": name, "adapter": "rss", "url": address, "category": "news", **fields}
    )


def feed(*paths: str) -> bytes:
    items = "".join(
        f"<item><title>Story {path}</title><link>https://example.com/{path}</link></item>"
        for path in paths
    )
    return f"<rss><channel>{items}</channel></rss>".encode()


class Feeds:
    """Stands in for the fetcher. Answers by source name, and records what it was asked."""

    def __init__(self) -> None:
        self.answers: dict[str, Answer] = {}
        self.calls: list[tuple[str, str | None, str | None]] = []
        self.limits: dict[str, Limits] = {}
        # Every request with its address and its own headers.
        self.sent: list[tuple[str, dict[str, str]]] = []
        self.seconds = 0.0
        self.in_flight = 0
        self.most_in_flight = 0
        self.on_call: Callable[[str], None] = lambda _name: None

    @property
    def polled(self) -> list[str]:
        return [name for name, _etag, _last_modified in self.calls]

    async def __call__(
        self,
        url: str,
        *,
        etag: str | None = None,
        last_modified: str | None = None,
        headers: dict[str, str] | None = None,
        limits: Limits = DEFAULT_LIMITS,
    ) -> Fetched | NotModified:
        name = url.removeprefix("https://").partition(".")[0]
        self.calls.append((name, etag, last_modified))
        self.limits[name] = limits
        self.sent.append((url, dict(headers or {})))
        self.on_call(name)
        self.in_flight += 1
        self.most_in_flight = max(self.most_in_flight, self.in_flight)
        try:
            await asyncio.sleep(self.seconds)
        finally:
            self.in_flight -= 1
        answer = self.answers.get(name, feed(name))
        if callable(answer):
            # A stand-in for an API: it answers by what the address asks for.
            answer = answer(url)
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, bytes):
            return Fetched(body=answer, etag=None, last_modified=None, content_type=None)
        return answer


@pytest.fixture
def feeds(monkeypatch: pytest.MonkeyPatch) -> Feeds:
    feeds = Feeds()
    monkeypatch.setattr(worker, "fetch", feeds)
    return feeds


@pytest.fixture
def settings(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Settings:
    config = tmp_path / "config"
    config.mkdir()
    monkeypatch.setenv("TFA_CONFIG_DIR", str(config))
    settings = load_settings()
    migrate(settings)
    return settings


@pytest.fixture
def engine(settings: Settings) -> Iterator[Engine]:
    engine = create_database_engine(settings)
    yield engine
    engine.dispose()


@pytest.fixture
def logs() -> Iterator[Logs]:
    with structlog.testing.capture_logs() as captured:
        yield captured


def cycle(
    engine: Engine,
    *sources: Source,
    now: datetime = NOW,
    lookups: worker.NvdLookups | None = None,
    ranking: worker.Ranking | None = None,
    retention: worker.Retention | None = None,
) -> None:
    asyncio.run(
        worker.run_cycle(
            engine,
            list(sources),
            now=now,
            lookups=lookups or quickly(),
            ranking=ranking,
            retention=retention,
        )
    )


class Clock:
    """A clock that a test sets. A wait moves it on and takes no time, so what a test
    says of a pace does not depend on how busy the machine is.
    """

    def __init__(self) -> None:
        self.now = 1000.0
        # Every wait that was asked for, in seconds.
        self.waits: list[float] = []

    def time(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.waits.append(seconds)
        self.now += seconds


def quickly(
    key: str | None = None, per_cycle: int = 5, spacing: float = 0.0, clock: Clock | None = None
) -> worker.NvdLookups:
    """Lookups that do not wait between requests: a test has no rate limit to keep. With
    a clock they keep their distance on that clock, and wait no real time for it.
    """
    if clock is None:
        return worker.NvdLookups(key=key, per_cycle=per_cycle, spacing=spacing)
    return worker.NvdLookups(
        key=key, per_cycle=per_cycle, spacing=spacing, clock=clock.time, sleep=clock.sleep
    )


# The shape of a key of NVD, and plain enough that no scanner for secrets takes it for one.
NVD_KEY = "11111111-2222-4333-8444-555555555555"
# A sources file with NVD and nothing else.
NVD_ALONE = "- {id: nvd, adapter: nvd_api, url: 'https://nvd.example/cves', category: vuln-data}\n"
NO_RECORD = json.dumps({"resultsPerPage": 0, "totalResults": 0, "vulnerabilities": []}).encode()


def nvd_source(**fields: object) -> Source:
    address = f"https://nvd.example/rest/json/cves/2.0?token={PRIVATE_VALUE}"
    values = {"id": "nvd", "adapter": "nvd_api", "url": address, "category": "vuln-data"}
    return Source.model_validate(values | fields)


def nvd_record(
    cve_id: str, *, score: float = 9.8, status: str = "Analyzed", published: str | None = None
) -> bytes:
    """An answer of the NVD API with the record of one CVE."""
    record = {
        "id": cve_id,
        "sourceIdentifier": "cna@example.com",
        "published": published or "2026-12-17T12:00:00.000",
        "vulnStatus": status,
        "descriptions": [{"lang": "en", "value": f"A flaw known as {cve_id}."}],
        "metrics": {
            "cvssMetricV31": [
                {"source": "nvd@nist.gov", "cvssData": {"version": "3.1", "baseScore": score}}
            ]
        },
    }
    return json.dumps({"totalResults": 1, "vulnerabilities": [{"cve": record}]}).encode()


class Nvd:
    """Stands in for the NVD API: answers by the CVE an address asks about."""

    def __init__(self) -> None:
        self.answers: dict[str, bytes | Exception] = {}
        self.asked: list[str] = []

    def __call__(self, url: str) -> bytes | Exception:
        query = dict(parse_qsl(urlsplit(url).query))
        self.asked.append(query["cveId"])
        return self.answers.get(query["cveId"], nvd_record(query["cveId"]))


@pytest.fixture
def nvd(feeds: Feeds) -> Nvd:
    api = Nvd()
    feeds.answers["nvd"] = api
    return api


def name_cves(
    engine: Engine, path: str, hours_ago: float, *numbers: int, now: datetime = NOW
) -> None:
    """Store an item, published that long before `now`, that names CVE-2026-<number> each."""
    entry = CleanEntry(
        title="Title",
        url=f"https://news.example/{path}",
        excerpt="",
        published_at=now - timedelta(hours=hours_ago),
        cves=tuple(f"CVE-2026-{number}" for number in numbers),
    )
    with engine.begin() as connection:
        store_entries(connection, source("news"), [entry], now=now)


def records(engine: Engine) -> dict[str, float | None]:
    """The CVSS score of every stored NVD record, by CVE."""
    with engine.connect() as connection:
        rows = connection.execute(select(NvdRecord).order_by(NvdRecord.cve_id))
        return {row.cve_id: row.cvss_score for row in rows}


def lookups_of(engine: Engine) -> dict[str, datetime]:
    """When each CVE that NVD was asked about is to be asked about again."""
    with engine.connect() as connection:
        rows = connection.execute(select(NvdLookup).order_by(NvdLookup.cve_id))
        return {row.cve_id: row.next_ask_at for row in rows}


def states(engine: Engine) -> dict[str, SourceState]:
    with engine.connect() as connection:
        return load_source_states(connection)


def remember(engine: Engine, name: str = "alpha", **fields: object) -> None:
    values: dict[str, object] = {
        "etag": None,
        "last_modified": None,
        "last_success_at": None,
        "consecutive_failures": 0,
        "next_poll_at": None,
        "kind": "items",
    }
    with engine.begin() as connection:
        save_source_state(connection, SourceState(source_id=name, **(values | fields)))


def kev_source(**fields: object) -> Source:
    address = f"https://kev.example/catalog.json?key={PRIVATE_VALUE}"
    values = {"id": "kev", "adapter": "kev_json", "url": address, "category": "vuln-data"}
    return Source.model_validate(values | fields)


def catalog(*numbers: int, count: int | None = None) -> bytes:
    """A KEV catalog that lists CVE-2026-<number> for each number."""
    entries = [
        {
            "cveID": f"CVE-2026-{number}",
            "vulnerabilityName": f"Flaw {number}",
            "dateAdded": "2026-12-01",
            "knownRansomwareCampaignUse": "Known" if number % 2 else "Unknown",
        }
        for number in numbers
    ]
    document = {"count": len(entries) if count is None else count, "vulnerabilities": entries}
    return json.dumps(document).encode()


def epss_source(**fields: object) -> Source:
    address = f"https://epss.example/scores.csv.gz?key={PRIVATE_VALUE}"
    values = {"id": "epss", "adapter": "epss_csv", "url": address, "category": "vuln-data"}
    return Source.model_validate(values | fields)


def scores(
    *numbers: int, comment: str = "#model_version:v4,score_date:2026-12-18T12:00:23Z"
) -> bytes:
    """The daily file of EPSS scores, packed, with a score for CVE-2026-<number> each."""
    rows = [f"CVE-2026-{number},0.{number % 9 + 1},0.5" for number in numbers]
    return gzip.compress("\n".join([comment, "cve,epss,percentile", *rows, ""]).encode())


def scored(engine: Engine) -> list[str]:
    with engine.connect() as connection:
        return list(connection.scalars(select(EpssScore.cve_id).order_by(EpssScore.cve_id)))


def exploited(engine: Engine) -> list[str]:
    with engine.connect() as connection:
        return list(connection.scalars(select(KevEntry.cve_id).order_by(KevEntry.cve_id)))


def links(engine: Engine) -> list[str]:
    with engine.connect() as connection:
        return list(connection.scalars(select(Item.url).order_by(Item.url)))


def mentions(engine: Engine) -> list[tuple[str, str]]:
    """Each mention as the item's address and the CVE, in the order an item names them."""
    query = (
        select(Item.url, ItemCve.cve_id)
        .join(ItemCve, ItemCve.item_id == Item.id)
        .order_by(Item.url, ItemCve.position)
    )
    with engine.connect() as connection:
        return [(row.url, row.cve_id) for row in connection.execute(query)]


CVE_FEED = b"""<rss><channel>
<item><title>Patch for CVE-2026-2000 is out</title><link>https://example.com/patch</link>
<description>&lt;p&gt;It also fixes &lt;b&gt;cve-2026-1000&lt;/b&gt;.&lt;/p&gt;</description></item>
<item><title>A quiet week</title><link>https://example.com/quiet</link></item>
</channel></rss>"""


def events(logs: Logs, name: str) -> Logs:
    return [event for event in logs if event["event"] == name]


def write_sources(settings: Settings, *names: str, text: str | None = None) -> None:
    lines = "".join(
        f"- {{id: {name}, adapter: rss, url: 'https://{name}.example/feed', category: news}}\n"
        for name in names
    )
    (settings.config_dir / "sources.yaml").write_text(text if text is not None else lines or "[]")


# One poll


def test_a_source_is_fetched_and_its_entries_are_stored(engine: Engine, feeds: Feeds) -> None:
    feeds.answers["alpha"] = feed("a", "b")

    cycle(engine, source(poll_minutes=30))

    assert links(engine) == ["https://example.com/a", "https://example.com/b"]
    with engine.connect() as connection:
        assert set(connection.scalars(select(Item.source_id))) == {"alpha"}
        assert set(connection.scalars(select(Item.first_seen_at))) == {NOW}


@pytest.mark.parametrize(
    ("name", "stored"),
    [
        (
            "blogger.atom",
            [
                (
                    "https://releases.example/2026/12/stable-channel-update-for-desktop.html",
                    "Stable Channel Update for Desktop",
                    "The Stable channel has been updated to 200.0.1000.10 for Windows, Mac and "
                    "Linux. This update includes 2 security fixes. [1000] High CVE-2026-1000: Use "
                    "after free in Example. Reported by a researcher on 2026-12-01",
                    ["CVE-2026-1000"],
                ),
                (
                    "https://releases.example/2026/12/dev-channel-update-for-exampleos.html",
                    "Dev Channel Update for ExampleOS / ExampleOS Flex",
                    "The Dev channel is being updated to OS version 16000.10.0 for most devices.",
                    [],
                ),
            ],
        ),
        (
            "jekyll.atom",
            [
                (
                    "https://research.example/2026/12/racing-the-scheduler.html",
                    # A title that the feed marks as html is read as html.
                    "Racing the scheduler: a flaw in Example & friends",
                    "The race condition CVE-2026-1000 can be triggered through two packets that "
                    "arrive at once.",
                    ["CVE-2026-1000"],
                ),
                (
                    "https://research.example/2026/12/testing-a-format.html",
                    "Testing a format that is everywhere, Part 1",
                    "A look at how a library that everything links against is tested.",
                    [],
                ),
            ],
        ),
    ],
)
def test_a_feed_in_a_form_that_a_site_of_the_catalog_sends_is_stored_as_plain_text(
    name: str, stored: list[tuple[str, str, str, list[str]]], engine: Engine, feeds: Feeds
) -> None:
    feeds.answers["alpha"] = (FEEDS / name).read_bytes()

    cycle(engine, source(), now=datetime(2026, 12, 31, 12, 0, tzinfo=UTC))

    with engine.connect() as connection:
        rows = connection.execute(
            select(Item.url, Item.title, Item.excerpt, Item.id).order_by(Item.published_at.desc())
        ).all()
        named = {
            item: list(
                connection.scalars(
                    select(ItemCve.cve_id).where(ItemCve.item_id == item).order_by(ItemCve.position)
                )
            )
            for _url, _title, _excerpt, item in rows
        }
    assert [(url, title, excerpt, named[item]) for url, title, excerpt, item in rows] == stored
    assert states(engine)["alpha"].consecutive_failures == 0


def test_a_poll_that_worked_is_remembered(engine: Engine, feeds: Feeds) -> None:
    feeds.answers["alpha"] = Fetched(
        body=feed("a"),
        etag='"v1"',
        last_modified="Fri, 18 Dec 2026 11:00:00 GMT",
        content_type=None,
    )

    cycle(engine, source(poll_minutes=30))

    state = states(engine)["alpha"]
    assert state.etag == '"v1"'
    assert state.last_modified == "Fri, 18 Dec 2026 11:00:00 GMT"
    assert state.last_success_at == NOW
    assert state.consecutive_failures == 0
    assert state.next_poll_at == NOW + timedelta(minutes=30)


def test_the_next_poll_asks_only_for_what_changed(engine: Engine, feeds: Feeds) -> None:
    remember(engine, etag='"v1"', last_modified="Fri, 18 Dec 2026 11:00:00 GMT")

    cycle(engine, source())

    assert feeds.calls == [("alpha", '"v1"', "Fri, 18 Dec 2026 11:00:00 GMT")]


def test_a_first_poll_has_nothing_to_compare_with(engine: Engine, feeds: Feeds) -> None:
    cycle(engine, source())

    assert feeds.calls == [("alpha", None, None)]


def test_an_unchanged_feed_is_a_poll_that_worked(engine: Engine, feeds: Feeds) -> None:
    remember(engine, etag='"v1"', last_modified="then", consecutive_failures=2)
    feeds.answers["alpha"] = NotModified()

    cycle(engine, source(poll_minutes=60))

    state = states(engine)["alpha"]
    assert links(engine) == []
    # What to compare with next time has not changed either.
    assert (state.etag, state.last_modified) == ('"v1"', "then")
    assert state.last_success_at == NOW
    assert state.consecutive_failures == 0
    assert state.next_poll_at == NOW + timedelta(minutes=60)


def test_a_feed_that_stops_sending_validators_is_not_asked_with_old_ones(
    engine: Engine, feeds: Feeds
) -> None:
    remember(engine, etag='"v1"', last_modified="then")

    cycle(engine, source())

    state = states(engine)["alpha"]
    assert (state.etag, state.last_modified) == (None, None)


def test_a_poll_says_what_it_found(engine: Engine, feeds: Feeds, logs: Logs) -> None:
    feeds.answers["alpha"] = (
        b"<rss><channel>"
        b"<item><link>https://example.com/a</link></item>"
        b"<item><link>https://example.com/b</link></item>"
        b"<item><link>https://example.com/c</link></item>"
        b"<item><link>http://example.com/not-https</link></item>"
        b"<item><link>https://192.168.1.1/admin</link></item>"
        b"</channel></rss>"
    )
    cycle(engine, source())
    cycle(engine, source(), now=NOW + timedelta(hours=2))

    first, second = events(logs, "source polled")
    assert first == {
        "event": "source polled",
        "log_level": "info",
        "source": "alpha",
        "read": 5,
        "dropped": 2,
        "old": 0,
        "new": 3,
        "not_modified": False,
    }
    assert (second["read"], second["dropped"], second["new"]) == (5, 2, 0)


def test_a_source_that_has_not_changed_says_so_and_counts_nothing(
    engine: Engine, feeds: Feeds, logs: Logs
) -> None:
    feeds.answers["alpha"] = NotModified()

    cycle(engine, source())

    assert events(logs, "source polled") == [
        {"event": "source polled", "log_level": "info", "source": "alpha", "not_modified": True}
    ]


# A source of vulnerability data


def test_the_kev_catalog_is_stored(engine: Engine, feeds: Feeds) -> None:
    feeds.answers["kev"] = Fetched(
        body=catalog(1000, 2001), etag='"v1"', last_modified=None, content_type=None
    )

    cycle(engine, kev_source(poll_minutes=120))

    assert exploited(engine) == ["CVE-2026-1000", "CVE-2026-2001"]
    with engine.connect() as connection:
        entry = connection.execute(select(KevEntry).order_by(KevEntry.cve_id)).all()[1]
    assert (entry.name, entry.ransomware, str(entry.date_added)) == (
        "Flaw 2001",
        True,
        "2026-12-01",
    )
    # It is remembered like any other source, and stores no items.
    state = states(engine)["kev"]
    assert (state.etag, state.consecutive_failures, state.kind) == ('"v1"', 0, "signals")
    assert state.last_success_at == NOW
    assert state.next_poll_at == NOW + timedelta(hours=2)
    assert links(engine) == []


def test_a_feed_and_a_catalog_are_each_remembered_as_what_they_are(
    engine: Engine, feeds: Feeds
) -> None:
    feeds.answers["kev"] = catalog(1000)
    feeds.answers["broken"] = FetchError("HTTP 503")

    cycle(engine, source("alpha"), kev_source(), source("broken"))

    assert {name: state.kind for name, state in states(engine).items()} == {
        "alpha": "items",
        "kev": "signals",
        "broken": "items",
    }
    assert links(engine) == ["https://example.com/alpha"]
    assert exploited(engine) == ["CVE-2026-1000"]


def test_a_poll_of_the_catalog_says_what_changed(engine: Engine, feeds: Feeds, logs: Logs) -> None:
    feeds.answers["kev"] = catalog(*range(1000, 1020))
    cycle(engine, kev_source())
    broken = json.loads(catalog(*range(1001, 1022)))
    broken["vulnerabilities"][0]["cveID"] = "not an id"
    feeds.answers["kev"] = json.dumps(broken).encode()
    cycle(engine, kev_source(), now=NOW + timedelta(hours=2))

    first, second = events(logs, "source polled")
    assert first == {
        "event": "source polled",
        "log_level": "info",
        "source": "kev",
        "read": 20,
        "skipped": 0,
        "added": 20,
        "removed": 0,
        "not_modified": False,
    }
    # CVE-2026-1000 was taken out, CVE-2026-1001 could not be read, and two are new.
    assert (second["read"], second["skipped"], second["added"], second["removed"]) == (20, 1, 2, 2)
    assert exploited(engine) == [f"CVE-2026-{number}" for number in range(1002, 1022)]


def test_a_catalog_that_has_not_changed_leaves_the_stored_one(
    engine: Engine, feeds: Feeds, logs: Logs
) -> None:
    feeds.answers["kev"] = Fetched(
        body=catalog(1000, 2000), etag='"v1"', last_modified=None, content_type=None
    )
    cycle(engine, kev_source())
    feeds.answers["kev"] = NotModified()

    cycle(engine, kev_source(), now=NOW + timedelta(hours=2))

    assert feeds.calls[-1] == ("kev", '"v1"', None)
    assert exploited(engine) == ["CVE-2026-1000", "CVE-2026-2000"]
    assert states(engine)["kev"].etag == '"v1"'
    assert events(logs, "source polled")[-1] == {
        "event": "source polled",
        "log_level": "info",
        "source": "kev",
        "not_modified": True,
    }


@pytest.mark.parametrize(
    ("answer", "reason"),
    [
        (b"<html>Access denied</html>", "not valid JSON"),
        (b'{"vulnerabilities": {}}', "not a catalog"),
        (catalog(1000, 2000, count=5), "the catalog does not hold as many entries as it says"),
        (catalog(*range(5000, 5030)), "the catalog lost 20 of its 20 entries"),
        (catalog(*range(1003, 1020)), "the catalog lost 3 of its 20 entries"),
        (FetchError("HTTP 503"), "HTTP 503"),
    ],
)
def test_a_catalog_that_cannot_be_used_leaves_the_stored_one(
    answer: bytes | Exception, reason: str, engine: Engine, feeds: Feeds, logs: Logs
) -> None:
    feeds.answers["kev"] = Fetched(
        body=catalog(*range(1000, 1020)), etag='"v1"', last_modified=None, content_type=None
    )
    cycle(engine, kev_source())
    feeds.answers["kev"] = answer

    cycle(engine, kev_source(), now=NOW + timedelta(hours=2))

    assert exploited(engine) == [f"CVE-2026-{number}" for number in range(1000, 1020)]
    [failed] = events(logs, "source failed")
    assert (failed["source"], failed["reason"], failed["failures"]) == ("kev", reason, 1)
    state = states(engine)["kev"]
    # The validator of the last good read is kept, and so is its time.
    assert (state.etag, state.consecutive_failures, state.kind) == ('"v1"', 1, "signals")
    assert state.last_success_at == NOW
    assert events(logs, "source failed unexpectedly") == []


def test_the_catalog_and_its_state_are_saved_together_or_not_at_all(
    engine: Engine, feeds: Feeds, monkeypatch: pytest.MonkeyPatch
) -> None:
    feeds.answers["kev"] = catalog(1000, 2000)
    saved: list[SourceState] = []

    def fail_once(connection: Any, state: SourceState) -> None:
        saved.append(state)
        if len(saved) == 1:
            raise RuntimeError("the disk is full")
        save_source_state(connection, state)

    monkeypatch.setattr(worker, "save_source_state", fail_once)

    cycle(engine, kev_source())

    assert exploited(engine) == []
    assert states(engine)["kev"].consecutive_failures == 1


def test_the_address_of_the_catalog_is_never_logged(
    engine: Engine, feeds: Feeds, logs: Logs
) -> None:
    feeds.answers["kev"] = catalog(1000)
    cycle(engine, kev_source())
    feeds.answers["kev"] = b"not json"
    cycle(engine, kev_source(), now=NOW + timedelta(hours=2))

    assert len(logs) == 2
    assert PRIVATE_VALUE not in repr(logs)
    assert "kev.example" not in repr(logs)


# EPSS scores


def test_the_epss_scores_are_stored(engine: Engine, feeds: Feeds) -> None:
    feeds.answers["epss"] = Fetched(
        body=scores(1000, 2001), etag='"day1"', last_modified=None, content_type=None
    )

    cycle(engine, epss_source(poll_minutes=120))

    assert scored(engine) == ["CVE-2026-1000", "CVE-2026-2001"]
    with engine.connect() as connection:
        row = connection.execute(select(EpssScore).order_by(EpssScore.cve_id)).all()[0]
    assert (row.epss, row.percentile) == (0.2, 0.5)
    state = states(engine)["epss"]
    assert (state.etag, state.consecutive_failures, state.kind) == ('"day1"', 0, "signals")
    assert state.next_poll_at == NOW + timedelta(hours=2)
    assert links(engine) == []


def test_the_file_of_scores_may_be_larger_and_slower_than_a_feed(
    engine: Engine, feeds: Feeds
) -> None:
    feeds.answers["epss"] = scores(1000)
    feeds.answers["kev"] = catalog(1000)

    cycle(engine, source("alpha"), kev_source(), epss_source())

    # The packed file is 3 MB in 2026, and 13 MB if a server has it unpacked on the way.
    assert feeds.limits["epss"] == Limits(max_bytes=32 * 1024 * 1024, total_seconds=60.0)
    assert feeds.limits["epss"].connect_seconds == DEFAULT_LIMITS.connect_seconds
    assert feeds.limits["epss"].max_redirects == DEFAULT_LIMITS.max_redirects
    # Nothing else gets more than a feed does.
    assert feeds.limits["alpha"] == DEFAULT_LIMITS
    assert feeds.limits["kev"] == DEFAULT_LIMITS
    assert DEFAULT_LIMITS.max_bytes == 5 * 1024 * 1024


def test_a_poll_of_the_scores_says_what_it_read(engine: Engine, feeds: Feeds, logs: Logs) -> None:
    rows = "".join(f"CVE-2026-{number},0.5,0.5\n" for number in range(1000, 1200))
    text = f"#model_version:v4,score_date:2026-12-18T12:00:23Z\ncve,epss,percentile\n{rows}oops\n"
    feeds.answers["epss"] = gzip.compress(text.encode())

    cycle(engine, epss_source())

    assert events(logs, "source polled") == [
        {
            "event": "source polled",
            "log_level": "info",
            "source": "epss",
            "read": 200,
            "skipped": 1,
            "score_date": "2026-12-18",
            "not_modified": False,
        }
    ]


def test_a_file_that_does_not_say_its_day_is_logged_without_one(
    engine: Engine, feeds: Feeds, logs: Logs
) -> None:
    feeds.answers["epss"] = scores(1000, comment="#")

    cycle(engine, epss_source())

    [polled] = events(logs, "source polled")
    assert "score_date" not in polled
    assert (polled["read"], polled["skipped"]) == (1, 0)


def test_scores_that_have_not_changed_leave_the_stored_ones(
    engine: Engine, feeds: Feeds, logs: Logs
) -> None:
    feeds.answers["epss"] = Fetched(
        body=scores(1000, 2000), etag='"day1"', last_modified=None, content_type=None
    )
    cycle(engine, epss_source())
    feeds.answers["epss"] = NotModified()

    cycle(engine, epss_source(), now=NOW + timedelta(hours=2))

    assert feeds.calls[-1] == ("epss", '"day1"', None)
    assert scored(engine) == ["CVE-2026-1000", "CVE-2026-2000"]
    assert events(logs, "source polled")[-1]["not_modified"] is True


@pytest.mark.parametrize(
    ("answer", "reason"),
    [
        (b"<html>Access denied</html>", "the columns are not cve, epss, percentile"),
        (scores(*range(1000, 1020))[:-12], "the gzip file is cut short"),
        (gzip.compress(b"cve,epss,percentile\n" + b"oops\n" * 30), "30 of 30 rows cannot be read"),
        (scores(*range(1000, 1017)), "the file has 17 scores where 20 are stored"),
        (FetchError("the response is too large"), "the response is too large"),
    ],
)
def test_a_file_of_scores_that_cannot_be_used_leaves_the_stored_ones(
    answer: bytes | Exception, reason: str, engine: Engine, feeds: Feeds, logs: Logs
) -> None:
    feeds.answers["epss"] = Fetched(
        body=scores(*range(1000, 1020)), etag='"day1"', last_modified=None, content_type=None
    )
    cycle(engine, epss_source())
    feeds.answers["epss"] = answer

    cycle(engine, epss_source(), now=NOW + timedelta(hours=2))

    assert scored(engine) == [f"CVE-2026-{number}" for number in range(1000, 1020)]
    [failed] = events(logs, "source failed")
    assert (failed["source"], failed["reason"], failed["failures"]) == ("epss", reason, 1)
    state = states(engine)["epss"]
    assert (state.etag, state.consecutive_failures, state.kind) == ('"day1"', 1, "signals")
    assert events(logs, "source failed unexpectedly") == []


def test_the_scores_and_their_state_are_saved_together_or_not_at_all(
    engine: Engine, feeds: Feeds, monkeypatch: pytest.MonkeyPatch
) -> None:
    feeds.answers["epss"] = scores(1000, 2000)
    saved: list[SourceState] = []

    def fail_once(connection: Any, state: SourceState) -> None:
        saved.append(state)
        if len(saved) == 1:
            raise RuntimeError("the disk is full")
        save_source_state(connection, state)

    monkeypatch.setattr(worker, "save_source_state", fail_once)

    cycle(engine, epss_source())

    assert scored(engine) == []
    assert states(engine)["epss"].consecutive_failures == 1


def test_the_file_of_scores_is_polled_when_nothing_else_is_being_fetched(
    engine: Engine, feeds: Feeds
) -> None:
    # Checking and storing it holds the worker for seconds, and a fetch that is in flight
    # meanwhile would run into its time limit.
    feeds.answers["epss"] = scores(1000)
    feeds.seconds = 0.01
    in_flight: dict[str, int] = {}
    feeds.on_call = lambda name: in_flight.update({name: feeds.in_flight})
    names = ["alpha", "beta", "gamma", "delta", "epsilon"]

    # Listed first, and still polled last.
    cycle(engine, epss_source(), *map(source, names))

    assert sorted(feeds.polled[:-1]) == sorted(names)
    assert feeds.polled[-1] == "epss"
    assert in_flight["epss"] == 0
    assert feeds.most_in_flight == worker.MAX_CONCURRENT
    assert scored(engine) == ["CVE-2026-1000"]


def test_two_files_of_scores_are_polled_one_after_the_other(engine: Engine, feeds: Feeds) -> None:
    feeds.answers["epss"] = scores(1000)
    feeds.answers["other"] = scores(1000)
    feeds.seconds = 0.01
    other = epss_source(id="other", url="https://other.example/scores.csv.gz")

    cycle(engine, epss_source(), other)

    assert feeds.polled == ["epss", "other"]
    assert feeds.most_in_flight == 1


def test_a_feed_that_fails_does_not_keep_the_scores_from_being_polled(
    engine: Engine, feeds: Feeds
) -> None:
    feeds.answers["epss"] = scores(1000)
    feeds.answers["alpha"] = FetchError("HTTP 503")
    feeds.answers["beta"] = RuntimeError("a bug nobody expected")

    cycle(engine, source("alpha"), source("beta"), epss_source())

    assert scored(engine) == ["CVE-2026-1000"]


def test_scores_that_are_not_due_are_not_polled_after_the_others(
    engine: Engine, feeds: Feeds
) -> None:
    remember(engine, "epss", kind="signals", next_poll_at=NOW + timedelta(hours=1))

    cycle(engine, source("alpha"), epss_source(), epss_source(id="off", enabled=False))

    assert feeds.polled == ["alpha"]


def test_the_three_kinds_of_source_do_not_touch_each_others_data(
    engine: Engine, feeds: Feeds
) -> None:
    feeds.answers["epss"] = scores(1000, 3000)
    feeds.answers["kev"] = catalog(1000, 2000)

    cycle(engine, source("alpha"), kev_source(), epss_source())

    assert links(engine) == ["https://example.com/alpha"]
    assert exploited(engine) == ["CVE-2026-1000", "CVE-2026-2000"]
    assert scored(engine) == ["CVE-2026-1000", "CVE-2026-3000"]
    assert {name: state.kind for name, state in states(engine).items()} == {
        "alpha": "items",
        "kev": "signals",
        "epss": "signals",
    }


# Asking NVD


def test_nvd_is_asked_about_the_cves_that_items_name(
    engine: Engine, feeds: Feeds, nvd: Nvd
) -> None:
    name_cves(engine, "a", 2, 1000, 2000)
    nvd.answers["CVE-2026-2000"] = nvd_record(
        "CVE-2026-2000", score=5.4, status="Awaiting Analysis"
    )

    cycle(engine, nvd_source())

    assert sorted(nvd.asked) == ["CVE-2026-1000", "CVE-2026-2000"]
    assert records(engine) == {"CVE-2026-1000": 9.8, "CVE-2026-2000": 5.4}
    with engine.connect() as connection:
        row = connection.execute(select(NvdRecord).where(NvdRecord.cve_id == "CVE-2026-2000")).one()
    assert (row.status, row.description, row.cvss_source) == (
        "Awaiting Analysis",
        "A flaw known as CVE-2026-2000.",
        "nvd",
    )
    # NVD is a source like the others in what is remembered about it, and stores no items.
    state = states(engine)["nvd"]
    assert (state.kind, state.consecutive_failures, state.last_success_at) == ("signals", 0, NOW)
    assert (state.etag, state.last_modified) == (None, None)
    assert links(engine) == ["https://news.example/a"]


def test_a_cve_named_by_an_item_of_this_very_cycle_is_asked_about_in_it(
    engine: Engine, feeds: Feeds, nvd: Nvd
) -> None:
    feeds.answers["alpha"] = CVE_FEED

    cycle(engine, nvd_source(), source("alpha"), kev_source(), epss_source())

    # After every other source, although it is listed first: only then are the items there.
    assert feeds.polled[-2:] == ["nvd", "nvd"]
    assert sorted(nvd.asked) == ["CVE-2026-1000", "CVE-2026-2000"]
    assert sorted(records(engine)) == ["CVE-2026-1000", "CVE-2026-2000"]


def test_a_lookup_asks_the_registry_address_for_one_cve(
    engine: Engine, feeds: Feeds, nvd: Nvd
) -> None:
    name_cves(engine, "a", 2, 1000)
    later = NOW + timedelta(hours=13)

    cycle(engine, nvd_source())
    # The record is a day old, so it is asked about again after half a day.
    cycle(engine, nvd_source(url="https://nvd.example/rest/json/cves/2.0"), now=later)
    name_cves(engine, "b", 1, 3000, now=later)
    cycle(engine, nvd_source(url="https://nvd.example/cves/2.0/#top"), now=later)

    assert [url for url, _headers in feeds.sent] == [
        # What the address already asks for stays, and the CVE is added to it.
        f"https://nvd.example/rest/json/cves/2.0?token={PRIVATE_VALUE}&cveId=CVE-2026-1000",
        "https://nvd.example/rest/json/cves/2.0?cveId=CVE-2026-1000",
        "https://nvd.example/cves/2.0/?cveId=CVE-2026-3000",
    ]
    # NVD sends nothing to compare a later answer with, so nothing is sent back.
    assert feeds.calls == [("nvd", None, None)] * 3
    assert feeds.limits["nvd"] == DEFAULT_LIMITS


def test_the_key_goes_to_nvd_in_a_header_and_nowhere_else(
    engine: Engine, feeds: Feeds, nvd: Nvd, logs: Logs
) -> None:
    feeds.answers["alpha"] = CVE_FEED
    feeds.answers["kev"] = catalog(1000)

    cycle(engine, source("alpha"), kev_source(), nvd_source(), lookups=quickly(key=NVD_KEY))

    for url, headers in feeds.sent:
        assert NVD_KEY not in url
        # The name NVD documents, in its own spelling.
        assert headers == ({"apiKey": NVD_KEY} if url.startswith("https://nvd.") else {})
    assert len([url for url, _headers in feeds.sent if "nvd." in url]) == 2
    assert NVD_KEY not in repr(logs)


def test_without_a_key_no_header_is_sent(engine: Engine, feeds: Feeds, nvd: Nvd) -> None:
    name_cves(engine, "a", 2, 1000)

    cycle(engine, nvd_source())

    assert [headers for _url, headers in feeds.sent] == [{}]


def test_the_key_is_not_shown_when_the_lookups_are_printed() -> None:
    lookups = worker.NvdLookups.with_key(NVD_KEY)

    assert NVD_KEY not in repr(lookups)
    assert NVD_KEY not in str(lookups)


def test_a_cycle_asks_about_a_few_cves_and_the_next_about_the_rest(
    engine: Engine, feeds: Feeds, nvd: Nvd, logs: Logs
) -> None:
    name_cves(engine, "older", 9, *range(1000, 1004))
    name_cves(engine, "newer", 1, *range(2000, 2004))
    nvd.answers["CVE-2026-2001"] = NO_RECORD
    api = nvd_source()

    cycle(engine, api, lookups=quickly(per_cycle=5))
    cycle(engine, api, now=NOW + timedelta(minutes=1), lookups=quickly(per_cycle=5))
    cycle(engine, api, now=NOW + timedelta(minutes=2), lookups=quickly(per_cycle=5))

    # The CVEs of the newer item first.
    assert sorted(nvd.asked[:4]) == [f"CVE-2026-{number}" for number in range(2000, 2004)]
    assert len(nvd.asked) == 8
    assert len(set(nvd.asked)) == 8
    assert events(logs, "source polled") == [
        {
            "event": "source polled",
            "log_level": "info",
            "source": "nvd",
            "asked": 5,
            "found": 4,
            "unknown": 1,
            "left": 3,
        },
        {
            "event": "source polled",
            "log_level": "info",
            "source": "nvd",
            "asked": 3,
            "found": 3,
            "unknown": 0,
            "left": 0,
        },
    ]


def test_a_cve_that_nvd_does_not_know_is_remembered_as_asked_about(
    engine: Engine, feeds: Feeds, nvd: Nvd
) -> None:
    name_cves(engine, "a", 2, 1000)
    nvd.answers["CVE-2026-1000"] = NO_RECORD

    cycle(engine, nvd_source())
    cycle(engine, nvd_source(), now=NOW + timedelta(minutes=1))

    # Once, and not on every cycle from now on.
    assert nvd.asked == ["CVE-2026-1000"]
    assert records(engine) == {}
    assert list(lookups_of(engine)) == ["CVE-2026-1000"]


def test_nothing_to_ask_about_is_no_request_and_no_word(
    engine: Engine, feeds: Feeds, nvd: Nvd, logs: Logs
) -> None:
    name_cves(engine, "plain", 2)

    cycle(engine, nvd_source())

    assert feeds.sent == []
    assert logs == []
    assert "nvd" not in states(engine)


@pytest.mark.parametrize("configured", [[], [nvd_source(enabled=False)]])
def test_nvd_is_not_asked_unless_it_is_a_source_that_is_switched_on(
    configured: list[Source], engine: Engine, feeds: Feeds, nvd: Nvd
) -> None:
    name_cves(engine, "a", 2, 1000)

    cycle(engine, *configured)

    assert feeds.sent == []


# When NVD is asked again


def test_a_fresh_cve_is_asked_about_again_soon_and_an_old_one_seldom(
    engine: Engine, feeds: Feeds, nvd: Nvd
) -> None:
    name_cves(engine, "a", 1, 1000, 2000, 3000, 4000)
    nvd.answers["CVE-2026-1000"] = nvd_record("CVE-2026-1000", published="2026-12-18T10:00:00.000")
    nvd.answers["CVE-2026-2000"] = nvd_record("CVE-2026-2000", published="2026-12-08T12:00:00.000")
    nvd.answers["CVE-2026-3000"] = nvd_record("CVE-2026-3000", published="2019-02-17T04:29:00.330")
    nvd.answers["CVE-2026-4000"] = NO_RECORD

    cycle(engine, nvd_source(poll_minutes=360))

    assert lookups_of(engine) == {
        # Published two hours ago: after the six hours of the source, the least it waits.
        "CVE-2026-1000": NOW + timedelta(hours=6),
        # Ten days old: after half its age.
        "CVE-2026-2000": NOW + timedelta(days=5),
        # Years old: after thirty days, the most it waits.
        "CVE-2026-3000": NOW + timedelta(days=30),
        # Not known to NVD: its age counts from this first question.
        "CVE-2026-4000": NOW + timedelta(hours=6),
    }


def test_a_cve_is_asked_about_again_when_its_time_has_come(
    engine: Engine, feeds: Feeds, nvd: Nvd
) -> None:
    name_cves(engine, "a", 1, 1000)
    fresh = "2026-12-18T10:00:00.000"
    nvd.answers["CVE-2026-1000"] = nvd_record(
        "CVE-2026-1000", score=0.0, status="Received", published=fresh
    )
    api = nvd_source(poll_minutes=360)
    cycle(engine, api)

    cycle(engine, api, now=NOW + timedelta(hours=5, minutes=59))
    assert nvd.asked == ["CVE-2026-1000"]

    # The vendor has scored it in the meantime.
    nvd.answers["CVE-2026-1000"] = nvd_record(
        "CVE-2026-1000", score=8.1, status="Analyzed", published=fresh
    )
    cycle(engine, api, now=NOW + timedelta(hours=6))

    assert nvd.asked == ["CVE-2026-1000", "CVE-2026-1000"]
    assert records(engine) == {"CVE-2026-1000": 8.1}


def test_a_cve_nvd_did_not_know_is_asked_about_later_by_its_age_since_the_first_question(
    engine: Engine, feeds: Feeds, nvd: Nvd
) -> None:
    name_cves(engine, "a", 1, 1000)
    nvd.answers["CVE-2026-1000"] = NO_RECORD
    api = nvd_source(poll_minutes=60)

    cycle(engine, api)
    assert lookups_of(engine) == {"CVE-2026-1000": NOW + timedelta(hours=1)}
    cycle(engine, api, now=NOW + timedelta(hours=1))
    assert lookups_of(engine) == {"CVE-2026-1000": NOW + timedelta(hours=2)}
    cycle(engine, api, now=NOW + timedelta(hours=2))
    assert lookups_of(engine) == {"CVE-2026-1000": NOW + timedelta(hours=3)}
    # Ten hours after the first question: half of that from now.
    cycle(engine, api, now=NOW + timedelta(hours=10))
    assert lookups_of(engine) == {"CVE-2026-1000": NOW + timedelta(hours=15)}


@pytest.mark.parametrize(
    ("age", "minutes", "wait"),
    [
        (timedelta(0), 60, timedelta(hours=1)),
        (timedelta(hours=1), 60, timedelta(hours=1)),
        (timedelta(hours=2), 60, timedelta(hours=1)),
        (timedelta(hours=3), 60, timedelta(hours=1, minutes=30)),
        (timedelta(days=2), 360, timedelta(days=1)),
        (timedelta(days=59), 360, timedelta(days=29, hours=12)),
        (timedelta(days=60), 360, timedelta(days=30)),
        (timedelta(days=4000), 360, timedelta(days=30)),
        # A date in the future is no age at all.
        (timedelta(days=-3), 360, timedelta(hours=6)),
        (timedelta(days=-4000), 5, timedelta(minutes=5)),
    ],
)
def test_the_wait_is_half_the_age_within_its_bounds(
    age: timedelta, minutes: int, wait: timedelta
) -> None:
    assert worker.next_ask(NOW, NOW - age, minutes) == NOW + wait


def test_a_cve_no_recent_item_names_is_not_asked_about_again(
    engine: Engine, feeds: Feeds, nvd: Nvd
) -> None:
    name_cves(engine, "a", 1, 1000)
    api = nvd_source(poll_minutes=60)
    cycle(engine, api)

    cycle(engine, api, now=NOW + timedelta(days=40))

    assert nvd.asked == ["CVE-2026-1000"]


# When NVD fails


@pytest.mark.parametrize(
    "failure", [FetchError("HTTP 403"), FetchError("HTTP 429"), FetchError("timed out")]
)
def test_a_lookup_that_failed_pauses_the_lookups(
    failure: Exception, engine: Engine, feeds: Feeds, nvd: Nvd, logs: Logs
) -> None:
    name_cves(engine, "a", 1, 1000, 2000)
    nvd.answers["CVE-2026-1000"] = failure
    nvd.answers["CVE-2026-2000"] = failure
    api = nvd_source(poll_minutes=360)

    cycle(engine, api)

    # One request, not one for every CVE: NVD has said no.
    assert nvd.asked == ["CVE-2026-1000"]
    assert records(engine) == {}
    state = states(engine)["nvd"]
    assert (state.consecutive_failures, state.kind) == (1, "signals")
    assert state.last_failure == str(failure)
    # Five minutes, and not the six hours of the source.
    assert state.next_poll_at == NOW + timedelta(minutes=5)
    assert events(logs, "source failed") == [
        {
            "event": "source failed",
            "log_level": "warning",
            "source": "nvd",
            "reason": str(failure),
            "failures": 1,
            "retry_minutes": 5,
            "asked": 0,
            "found": 0,
        }
    ]

    cycle(engine, api, now=NOW + timedelta(minutes=4, seconds=59))
    assert nvd.asked == ["CVE-2026-1000"]

    del nvd.answers["CVE-2026-1000"], nvd.answers["CVE-2026-2000"]
    cycle(engine, api, now=NOW + timedelta(minutes=5))
    assert nvd.asked == ["CVE-2026-1000", "CVE-2026-2000"]
    assert states(engine)["nvd"].consecutive_failures == 0


@pytest.mark.parametrize(
    "failure",
    [FetchError("the response is too large"), FetchError("HTTP 503"), RuntimeError("a bug")],
)
def test_a_cve_whose_lookup_keeps_failing_does_not_stand_in_front_of_the_others(
    failure: Exception, engine: Engine, feeds: Feeds, nvd: Nvd
) -> None:
    # The newest, so it is the first to be asked about, every time.
    name_cves(engine, "newest", 1, 3000)
    name_cves(engine, "older", 2, 2000)
    name_cves(engine, "oldest", 3, 1000)
    asked_before = {"CVE-2026-1000": NOW - timedelta(days=2)}
    with engine.begin() as connection:
        save_nvd_lookup(
            connection, "CVE-2026-1000", now=asked_before["CVE-2026-1000"], next_ask_at=NOW
        )
    nvd.answers["CVE-2026-3000"] = failure
    api = nvd_source(poll_minutes=360)

    cycle(engine, api)
    cycle(engine, api, now=NOW + timedelta(minutes=5))

    # It is set aside like a CVE that was asked about, and the next attempt goes on to the
    # one that was never asked about and to the one that is due again.
    assert nvd.asked == ["CVE-2026-3000", "CVE-2026-2000", "CVE-2026-1000"]
    assert sorted(records(engine)) == ["CVE-2026-1000", "CVE-2026-2000"]
    assert lookups_of(engine)["CVE-2026-3000"] == NOW + timedelta(hours=6)
    assert states(engine)["nvd"].consecutive_failures == 0

    # Its turn comes again after the wait of the source, and not before.
    cycle(engine, api, now=NOW + timedelta(hours=5, minutes=59))
    assert nvd.asked.count("CVE-2026-3000") == 1
    del nvd.answers["CVE-2026-3000"]
    cycle(engine, api, now=NOW + timedelta(hours=6))
    assert nvd.asked.count("CVE-2026-3000") == 2
    assert "CVE-2026-3000" in records(engine)


def test_while_nvd_answers_nothing_one_cve_is_set_aside_with_each_attempt(
    engine: Engine, feeds: Feeds, nvd: Nvd
) -> None:
    name_cves(engine, "a", 1, *range(1000, 1010))
    for number in range(1000, 1010):
        nvd.answers[f"CVE-2026-{number}"] = FetchError("HTTP 503")
    api, now = nvd_source(poll_minutes=360), NOW

    for _attempt in range(3):
        cycle(engine, api, now=now)
        now = states(engine)["nvd"].next_poll_at or now

    # Three attempts in thirty-five minutes, three CVEs that wait six hours, seven untouched.
    assert len(nvd.asked) == len(set(nvd.asked)) == 3
    assert len(lookups_of(engine)) == 3
    assert now == NOW + timedelta(minutes=35)


def test_the_pause_doubles_with_each_failure_in_a_row(
    engine: Engine, feeds: Feeds, nvd: Nvd
) -> None:
    name_cves(engine, "a", 1, *range(1000, 1004))
    for number in range(1000, 1004):
        nvd.answers[f"CVE-2026-{number}"] = FetchError("HTTP 403")
    api = nvd_source()
    now = NOW
    waits = []

    for _attempt in range(4):
        cycle(engine, api, now=now)
        state = states(engine)["nvd"]
        assert state.next_poll_at is not None
        waits.append(state.next_poll_at - now)
        now = state.next_poll_at

    assert waits == [timedelta(minutes=minutes) for minutes in (5, 10, 20, 40)]


def test_what_was_found_before_a_failure_is_kept(
    engine: Engine, feeds: Feeds, nvd: Nvd, logs: Logs
) -> None:
    name_cves(engine, "a", 3, 1000)
    name_cves(engine, "b", 2, 2000)
    name_cves(engine, "c", 1, 3000)
    nvd.answers["CVE-2026-1000"] = FetchError("HTTP 503")

    cycle(engine, nvd_source())

    # The newest first, so the two that worked are the two newer ones.
    assert nvd.asked == ["CVE-2026-3000", "CVE-2026-2000", "CVE-2026-1000"]
    assert sorted(records(engine)) == ["CVE-2026-2000", "CVE-2026-3000"]
    # The one that failed is set aside with them, to be asked about again later.
    assert sorted(lookups_of(engine)) == ["CVE-2026-1000", "CVE-2026-2000", "CVE-2026-3000"]
    [failed] = events(logs, "source failed")
    assert (failed["reason"], failed["asked"], failed["found"]) == ("HTTP 503", 2, 2)
    assert events(logs, "source polled") == []


@pytest.mark.parametrize(
    ("answer", "reason"),
    [
        (b"<html><body>Request forbidden by administrative rules.</body></html>", "not valid JSON"),
        (b'{"message": "Invalid apiKey."}', "not an answer of the NVD API"),
        (nvd_record("CVE-2026-9999"), "the answer is about another CVE"),
        (NotModified(), "the answer says nothing has changed, and nothing was sent to compare"),
    ],
)
def test_an_answer_that_cannot_be_read_pauses_the_lookups_and_moves_on_from_that_cve(
    answer: bytes | NotModified, reason: str, engine: Engine, feeds: Feeds, nvd: Nvd, logs: Logs
) -> None:
    name_cves(engine, "a", 2, 1000)
    name_cves(engine, "b", 1, 2000)
    nvd.answers["CVE-2026-2000"] = answer  # type: ignore[assignment]  # NotModified is an answer too
    api = nvd_source(poll_minutes=360)

    cycle(engine, api)

    assert nvd.asked == ["CVE-2026-2000"]
    [failed] = events(logs, "source failed")
    assert (failed["reason"], failed["failures"], failed["retry_minutes"]) == (reason, 1, 5)
    # Asked about and without a record: one bad answer must not stand in front of every
    # other CVE for ever.
    assert lookups_of(engine) == {"CVE-2026-2000": NOW + timedelta(hours=6)}
    assert records(engine) == {}

    cycle(engine, api, now=NOW + timedelta(minutes=5))

    assert nvd.asked == ["CVE-2026-2000", "CVE-2026-1000"]
    assert records(engine) == {"CVE-2026-1000": 9.8}


def test_an_unexpected_error_in_a_lookup_is_a_failure_with_a_traceback(
    engine: Engine, feeds: Feeds, nvd: Nvd, logs: Logs
) -> None:
    name_cves(engine, "a", 1, 1000)
    nvd.answers["CVE-2026-1000"] = RuntimeError("a bug nobody expected")

    cycle(engine, nvd_source(), source("alpha"))

    [unexpected] = events(logs, "source failed unexpectedly")
    assert (unexpected["source"], unexpected["exc_info"]) == ("nvd", True)
    [failed] = events(logs, "source failed")
    assert (failed["reason"], failed["retry_minutes"]) == ("unexpected error", 5)
    # The feeds were polled all the same.
    assert links(engine) == ["https://example.com/alpha", "https://news.example/a"]


def test_a_record_and_the_note_that_nvd_was_asked_are_saved_together_or_not_at_all(
    engine: Engine, feeds: Feeds, nvd: Nvd, monkeypatch: pytest.MonkeyPatch
) -> None:
    name_cves(engine, "a", 1, 1000)

    calls: list[str] = []

    def fail_once(connection: Any, cve_id: str, **options: Any) -> None:
        calls.append(cve_id)
        if len(calls) == 1:
            raise RuntimeError("the disk is full")
        save_nvd_lookup(connection, cve_id, **options)

    monkeypatch.setattr(worker, "save_nvd_lookup", fail_once)

    cycle(engine, nvd_source())

    # The record went with the note that failed. Then the CVE was set aside, on its own.
    assert records(engine) == {}
    assert list(lookups_of(engine)) == ["CVE-2026-1000"]
    assert states(engine)["nvd"].consecutive_failures == 1


def test_neither_the_address_nor_the_key_of_nvd_is_ever_logged(
    engine: Engine, feeds: Feeds, nvd: Nvd, logs: Logs
) -> None:
    name_cves(engine, "a", 4, 1000)
    name_cves(engine, "b", 3, 2000)
    name_cves(engine, "c", 2, 3000)
    name_cves(engine, "d", 1, 4000)
    nvd.answers["CVE-2026-3000"] = b"not json"
    nvd.answers["CVE-2026-2000"] = FetchError("HTTP 403")
    nvd.answers["CVE-2026-1000"] = RuntimeError("a bug nobody expected")
    api, now = nvd_source(), NOW

    for _attempt in range(4):
        cycle(engine, api, now=now, lookups=quickly(key=NVD_KEY))
        now += timedelta(hours=2)

    assert len(events(logs, "source failed")) >= 3
    for private in (PRIVATE_VALUE, NVD_KEY, "nvd.example"):
        assert private not in repr(logs)


# The pace of the questions


def test_lookups_keep_their_distance_within_a_cycle_and_from_one_cycle_to_the_next(
    engine: Engine, feeds: Feeds, nvd: Nvd
) -> None:
    name_cves(engine, "a", 1, *range(1000, 1006))
    clock = Clock()
    lookups = quickly(per_cycle=3, spacing=6.6, clock=clock)

    cycle(engine, nvd_source(), lookups=lookups)
    cycle(engine, nvd_source(), now=NOW + timedelta(minutes=1), lookups=lookups)

    assert len(feeds.sent) == 6
    # The first does not wait. Each of the others starts a whole distance after the start
    # of the one before it, and so does the first of the second cycle.
    assert clock.waits == pytest.approx([6.6] * 5)


def test_the_time_since_the_last_lookup_counts_towards_the_distance(
    engine: Engine, feeds: Feeds, nvd: Nvd
) -> None:
    name_cves(engine, "a", 1, 1000, 1001, 1002)
    clock = Clock()
    lookups = quickly(per_cycle=1, spacing=6.6, clock=clock)

    cycle(engine, nvd_source(), lookups=lookups)
    clock.now += 2.0
    cycle(engine, nvd_source(), now=NOW + timedelta(minutes=1), lookups=lookups)
    clock.now += 10.0
    cycle(engine, nvd_source(), now=NOW + timedelta(minutes=2), lookups=lookups)

    assert len(nvd.asked) == 3
    # The second waits for what is left of the distance. The third comes when more than
    # the distance has passed, and does not wait.
    assert clock.waits == pytest.approx([4.6])


def test_the_first_lookup_does_not_wait(engine: Engine, feeds: Feeds, nvd: Nvd) -> None:
    name_cves(engine, "a", 1, 1000)
    clock = Clock()

    cycle(engine, nvd_source(), lookups=quickly(spacing=5.0, clock=clock))

    assert clock.waits == []
    assert nvd.asked == ["CVE-2026-1000"]


@pytest.mark.parametrize(("key", "allowed"), [(None, 5), (NVD_KEY, 50)])
def test_the_pace_stays_under_what_nvd_allows(key: str | None, allowed: int) -> None:
    lookups = worker.NvdLookups.with_key(key)

    # NVD counts the requests of any thirty seconds. At this distance fewer than the limit
    # fit into them, with a tenth to spare.
    assert lookups.per_cycle == allowed
    assert lookups.spacing == pytest.approx(30 / allowed * 1.1)
    assert math.floor(30 / lookups.spacing) + 1 <= allowed
    assert lookups.key == key
    # On the clock that only runs forward, and with a real wait.
    assert lookups.clock is time.monotonic
    assert lookups.sleep is asyncio.sleep


def test_a_lookup_that_is_stopped_half_way_leaves_nothing_behind(
    settings: Settings, feeds: Feeds, nvd: Nvd, quick: None
) -> None:
    write_sources(
        settings,
        text=NVD_ALONE,
    )
    engine = create_database_engine(settings)
    name_cves(engine, "a", 1, 1000, now=datetime.now(UTC))
    feeds.seconds = 30

    async def scenario(stop: asyncio.Event) -> None:
        await until(lambda: feeds.in_flight == 1)
        stop.set()

    serving(settings, scenario)

    assert records(engine) == {}
    assert lookups_of(engine) == {}
    engine.dispose()


def test_the_worker_asks_nvd_with_the_key_of_its_settings(
    settings: Settings, feeds: Feeds, nvd: Nvd, monkeypatch: pytest.MonkeyPatch
) -> None:
    write_sources(
        settings,
        text=NVD_ALONE,
    )
    engine = create_database_engine(settings)
    name_cves(engine, "a", 1, 1000, now=datetime.now(UTC))
    engine.dispose()
    monkeypatch.setenv("TFA_NVD_API_KEY", NVD_KEY)

    worker.run(load_settings(), once=True)

    assert feeds.sent == [("https://nvd.example/cves?cveId=CVE-2026-1000", {"apiKey": NVD_KEY})]


# When a source is due


@pytest.mark.parametrize(
    ("next_poll_at", "polled"),
    [
        (None, True),
        (NOW - timedelta(days=30), True),
        (NOW - timedelta(seconds=1), True),
        (NOW, True),
        (NOW + timedelta(seconds=1), False),
        (NOW + timedelta(hours=1), False),
    ],
)
def test_a_source_is_polled_when_its_time_has_come(
    next_poll_at: datetime | None, polled: bool, engine: Engine, feeds: Feeds
) -> None:
    remember(engine, next_poll_at=next_poll_at)

    cycle(engine, source())

    assert feeds.polled == (["alpha"] if polled else [])


def test_a_source_is_not_polled_again_before_its_interval_has_passed(
    engine: Engine, feeds: Feeds
) -> None:
    alpha = source(poll_minutes=30)

    cycle(engine, alpha)
    cycle(engine, alpha, now=NOW + timedelta(minutes=29))
    cycle(engine, alpha, now=NOW + timedelta(minutes=30))

    assert feeds.polled == ["alpha", "alpha"]


def test_a_disabled_source_is_not_polled(engine: Engine, feeds: Feeds) -> None:
    cycle(engine, source("alpha", enabled=False), source("beta"))

    assert feeds.polled == ["beta"]
    assert states(engine).keys() == {"beta"}


def test_what_is_remembered_about_a_removed_source_does_no_harm(
    engine: Engine, feeds: Feeds
) -> None:
    remember(engine, "gone", next_poll_at=NOW - timedelta(days=1))

    cycle(engine, source("alpha"))

    assert feeds.polled == ["alpha"]


# Failures


@pytest.mark.parametrize(
    ("answer", "reason"),
    [
        (FetchError("HTTP 503"), "HTTP 503"),
        (FetchError("timed out"), "timed out"),
        (b"<rss><channel><item>", "invalid XML, line 1: no element found"),
        (b"<html>Sign in to continue</html>", "not an RSS or Atom feed"),
        (b'<!DOCTYPE rss [<!ENTITY x "y">]><rss/>', "a DOCTYPE is not allowed"),
    ],
)
def test_a_poll_that_failed_is_remembered(
    answer: Answer, reason: str, engine: Engine, feeds: Feeds, logs: Logs
) -> None:
    earlier = NOW - timedelta(hours=3)
    remember(engine, etag='"v1"', last_modified="then", last_success_at=earlier)
    feeds.answers["alpha"] = answer

    cycle(engine, source(poll_minutes=30))

    state = states(engine)["alpha"]
    assert state.consecutive_failures == 1
    assert state.next_poll_at == NOW + timedelta(minutes=30)
    # Everything else is as the last good poll left it.
    assert state.last_success_at == earlier
    assert (state.etag, state.last_modified) == ('"v1"', "then")
    assert links(engine) == []
    # An expected kind of failure: one line with the reason, and no traceback.
    assert [event["reason"] for event in logs] == [reason]
    # The same words are kept for the dashboard, which has no log to read.
    assert state.last_failure == reason


def test_a_poll_that_works_again_forgets_why_the_last_one_failed(
    engine: Engine, feeds: Feeds
) -> None:
    feeds.answers["alpha"] = FetchError("HTTP 503")
    cycle(engine, source())
    assert states(engine)["alpha"].last_failure == "HTTP 503"
    del feeds.answers["alpha"]

    cycle(engine, source(), now=NOW + timedelta(hours=2))

    state = states(engine)["alpha"]
    assert (state.consecutive_failures, state.last_failure) == (0, None)


def test_an_unchanged_feed_forgets_why_the_last_poll_failed_as_well(
    engine: Engine, feeds: Feeds
) -> None:
    remember(engine, etag='"v1"', consecutive_failures=2, last_failure="timed out")
    feeds.answers["alpha"] = NotModified()

    cycle(engine, source())

    assert states(engine)["alpha"].last_failure is None


def test_the_reason_that_is_kept_has_a_length(engine: Engine, feeds: Feeds, logs: Logs) -> None:
    # The name of a site that a feed redirects to is part of a reason, and as long as the
    # site likes.
    feeds.answers["alpha"] = FetchError("redirect to another site: " + "a" * 250 + ".example")

    cycle(engine, source())

    kept = states(engine)["alpha"].last_failure
    assert kept is not None
    assert len(kept) == worker.REASON_LENGTH == 200
    assert kept.startswith("redirect to another site: aaaa")
    # The log has it whole.
    assert len(events(logs, "source failed")[0]["reason"]) > 200


def test_an_error_nobody_expected_is_kept_without_its_words(engine: Engine, feeds: Feeds) -> None:
    feeds.answers["alpha"] = RuntimeError(f"something with {PRIVATE_VALUE} in it")

    cycle(engine, source())

    assert states(engine)["alpha"].last_failure == "unexpected error"


def test_a_failure_is_logged_with_its_reason(engine: Engine, feeds: Feeds, logs: Logs) -> None:
    remember(engine, consecutive_failures=2)
    feeds.answers["alpha"] = FetchError("HTTP 503")

    cycle(engine, source(poll_minutes=30))

    assert events(logs, "source failed") == [
        {
            "event": "source failed",
            "log_level": "warning",
            "source": "alpha",
            "reason": "HTTP 503",
            "failures": 3,
            "retry_minutes": 120,
        }
    ]


@pytest.mark.parametrize(
    ("poll_minutes", "failures", "expected"),
    [
        (30, 1, 30),
        (30, 2, 60),
        (30, 3, 120),
        (30, 4, 240),
        (30, 5, 480),
        (30, 6, 960),
        (30, 7, 1440),
        (30, 8, 1440),
        (30, 10_000, 1440),
        (5, 1, 5),
        (5, 3, 20),
        (1440, 1, 1440),
        (1440, 2, 1440),
    ],
)
def test_the_wait_doubles_with_each_failure_up_to_a_day(
    poll_minutes: int, failures: int, expected: int
) -> None:
    assert worker.retry_minutes(poll_minutes, failures) == expected


def test_each_failure_in_a_row_pushes_the_next_poll_further(engine: Engine, feeds: Feeds) -> None:
    alpha = source(poll_minutes=30)
    feeds.answers["alpha"] = FetchError("HTTP 503")
    now = NOW
    waits = []

    for _attempt in range(4):
        cycle(engine, alpha, now=now)
        state = states(engine)["alpha"]
        assert state.next_poll_at is not None
        waits.append(state.next_poll_at - now)
        now = state.next_poll_at

    assert waits == [timedelta(minutes=minutes) for minutes in (30, 60, 120, 240)]
    assert states(engine)["alpha"].consecutive_failures == 4


def test_a_poll_that_works_again_clears_the_failures(engine: Engine, feeds: Feeds) -> None:
    remember(engine, consecutive_failures=5)

    cycle(engine, source(poll_minutes=30))

    state = states(engine)["alpha"]
    assert state.consecutive_failures == 0
    assert state.next_poll_at == NOW + timedelta(minutes=30)


def test_one_failing_source_does_not_stop_the_others(engine: Engine, feeds: Feeds) -> None:
    feeds.answers["alpha"] = FetchError("HTTP 503")
    feeds.answers["beta"] = RuntimeError("a bug nobody expected")

    cycle(engine, source("alpha"), source("beta"), source("gamma"))

    assert sorted(feeds.polled) == ["alpha", "beta", "gamma"]
    assert links(engine) == ["https://example.com/gamma"]
    assert {name: state.consecutive_failures for name, state in states(engine).items()} == {
        "alpha": 1,
        "beta": 1,
        "gamma": 0,
    }


def test_an_unexpected_error_is_a_failure_of_that_source_with_a_traceback(
    engine: Engine, feeds: Feeds, logs: Logs
) -> None:
    feeds.answers["alpha"] = RuntimeError("a bug nobody expected")

    cycle(engine, source())

    [unexpected] = events(logs, "source failed unexpectedly")
    assert unexpected["source"] == "alpha"
    assert unexpected["log_level"] == "error"
    assert unexpected["exc_info"] is True
    [failed] = events(logs, "source failed")
    assert failed["reason"] == "unexpected error"


def test_the_cves_that_an_entry_names_are_stored_with_its_item(
    engine: Engine, feeds: Feeds
) -> None:
    feeds.answers["alpha"] = CVE_FEED

    cycle(engine, source())

    assert links(engine) == ["https://example.com/patch", "https://example.com/quiet"]
    assert mentions(engine) == [
        ("https://example.com/patch", "CVE-2026-2000"),
        ("https://example.com/patch", "CVE-2026-1000"),
    ]


def test_items_and_state_are_saved_together_or_not_at_all(
    engine: Engine, feeds: Feeds, monkeypatch: pytest.MonkeyPatch
) -> None:
    feeds.answers["alpha"] = CVE_FEED
    saved: list[SourceState] = []

    def fail_once(connection: Any, state: SourceState) -> None:
        saved.append(state)
        if len(saved) == 1:
            raise RuntimeError("the disk is full")
        save_source_state(connection, state)

    monkeypatch.setattr(worker, "save_source_state", fail_once)

    cycle(engine, source())

    assert links(engine) == []
    assert mentions(engine) == []
    assert states(engine)["alpha"].consecutive_failures == 1


def test_the_address_of_a_source_is_never_logged(engine: Engine, feeds: Feeds, logs: Logs) -> None:
    feeds.answers["beta"] = FetchError("HTTP 503")
    feeds.answers["gamma"] = RuntimeError("a bug nobody expected")

    cycle(engine, source("alpha"), source("beta"), source("gamma"))

    assert len(logs) == 4
    assert PRIVATE_VALUE not in repr(logs)


# Several sources at once


def test_sources_are_fetched_a_few_at_a_time(engine: Engine, feeds: Feeds) -> None:
    feeds.seconds = 0.01
    sources = [source(f"s{number}") for number in range(12)]

    cycle(engine, *sources)

    assert len(feeds.calls) == 12
    assert feeds.most_in_flight == worker.MAX_CONCURRENT == 4


# The loop


async def until(condition: Callable[[], bool], seconds: float = 5) -> None:
    deadline = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < deadline, "the worker did not get there in time"
        await asyncio.sleep(0.005)


def serving(settings: Settings, scenario: Callable[[asyncio.Event], Awaitable[None]]) -> None:
    """Run the worker loop, let the scenario act on it, then expect it to stop when asked."""

    async def main() -> None:
        stop = asyncio.Event()
        loop = asyncio.create_task(worker.serve(settings, once=False, stop=stop))
        try:
            await scenario(stop)
            stop.set()
            await asyncio.wait_for(loop, timeout=2)
        finally:
            loop.cancel()

    asyncio.run(main())


@pytest.fixture
def quick(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(worker, "TICK_SECONDS", 0.01)
    monkeypatch.setattr(worker, "HEARTBEAT_SECONDS", 0.01)


def test_one_round_polls_what_is_due_and_returns(settings: Settings, feeds: Feeds) -> None:
    write_sources(settings, "alpha", "beta")

    worker.run(settings, once=True)

    assert sorted(feeds.polled) == ["alpha", "beta"]


def test_it_reports_the_sources_it_starts_with(
    settings: Settings, feeds: Feeds, logs: Logs
) -> None:
    write_sources(
        settings,
        text=(
            "- {id: a, adapter: rss, url: 'https://a.example/', category: news}\n"
            "- {id: b, adapter: rss, url: 'https://b.example/', category: news, enabled: false}\n"
            "- {id: c, adapter: rss, url: 'https://c.example/', category: news}\n"
        ),
    )

    worker.run(settings, once=True)

    assert logs[0] == {"event": "sources loaded", "log_level": "info", "total": 3, "enabled": 2}


def test_it_keeps_what_a_page_may_say_of_every_source_of_the_file(
    settings: Settings, engine: Engine, feeds: Feeds
) -> None:
    write_sources(
        settings,
        text=(
            "- {id: a, adapter: rss, url: 'https://a.example/', category: news}\n"
            "- {id: b, adapter: rss, url: 'https://b.example/', category: gov, enabled: false}\n"
            "- {id: kev, adapter: kev_json, url: 'https://kev.example/', category: vuln-data}\n"
        ),
    )
    feeds.answers["kev"] = catalog(1)
    # Remembered from a time when the file listed it.
    remember(engine, "gone", last_success_at=NOW)

    worker.run(settings, once=True)

    kept = states(engine)
    assert {name: (one.kind, one.category, one.enabled) for name, one in kept.items()} == {
        "a": ("items", "news", True),
        # Switched off: never polled, and there all the same, as what it is.
        "b": ("items", "gov", False),
        "kev": ("signals", "vuln-data", True),
    }
    assert kept["b"].last_success_at is None
    assert kept["a"].last_success_at is not None
    assert "b" not in feeds.polled


def test_it_does_not_start_with_a_rejected_sources_file(settings: Settings, feeds: Feeds) -> None:
    with pytest.raises(SourcesError):
        worker.run(settings, once=True)

    assert feeds.calls == []


@pytest.mark.usefixtures("quick")
def test_the_loop_keeps_going_and_picks_up_a_changed_sources_file(
    settings: Settings, feeds: Feeds, logs: Logs
) -> None:
    write_sources(settings, "alpha")

    async def scenario(_stop: asyncio.Event) -> None:
        await until(lambda: "alpha" in feeds.polled)
        await asyncio.sleep(0.1)  # many turns of the loop with nothing to do
        write_sources(settings, "alpha", "beta")
        await until(lambda: "beta" in feeds.polled)

    serving(settings, scenario)

    # alpha was polled once: it is not due again for an hour, however often the loop turns.
    assert feeds.polled == ["alpha", "beta"]
    assert events(logs, "sources reloaded") == [
        {"event": "sources reloaded", "log_level": "info", "total": 2, "enabled": 2}
    ]


@pytest.mark.usefixtures("quick")
def test_a_source_that_leaves_the_file_leaves_what_a_page_can_say(
    settings: Settings, engine: Engine, feeds: Feeds
) -> None:
    write_sources(settings, "alpha", "beta")

    async def scenario(_stop: asyncio.Event) -> None:
        await until(lambda: states(engine).keys() == {"alpha", "beta"})
        await until(lambda: sorted(feeds.polled) == ["alpha", "beta"])
        address = "https://beta.example/feed"
        off = f"- {{id: beta, adapter: rss, url: '{address}', category: gov, enabled: false}}\n"
        write_sources(settings, text=off)
        await until(lambda: states(engine).keys() == {"beta"})

    serving(settings, scenario)

    beta = states(engine)["beta"]
    # What the file says of it now, and what was remembered of its one poll.
    assert (beta.category, beta.enabled) == ("gov", False)
    assert beta.last_success_at is not None


@pytest.mark.usefixtures("quick")
def test_a_broken_sources_file_is_reported_once_and_the_last_good_one_is_kept(
    settings: Settings, engine: Engine, feeds: Feeds, logs: Logs
) -> None:
    broken = "- id: Not An Id\n"
    write_sources(settings, "alpha")

    def rejections() -> int:
        return len(events(logs, "sources file rejected"))

    async def scenario(_stop: asyncio.Event) -> None:
        await until(lambda: "alpha" in feeds.polled)
        write_sources(settings, text=broken)
        await until(lambda: rejections() == 1)
        await asyncio.sleep(0.1)  # many more turns of the loop with the same broken file
        # The sources of the last good file are still polled when they are due.
        remember(engine, "alpha", next_poll_at=None)
        await until(lambda: feeds.polled.count("alpha") == 2)
        # The same problem is reported again when it comes back after a good file.
        write_sources(settings, "alpha", "beta")
        await until(lambda: "beta" in feeds.polled)
        write_sources(settings, text=broken)
        await until(lambda: rejections() == 2)
        # And so is another problem.
        (settings.config_dir / "sources.yaml").unlink()
        await until(lambda: rejections() == 3)

    serving(settings, scenario)

    first, again, missing = events(logs, "sources file rejected")
    assert first["log_level"] == "error"
    assert first["file"] == str(settings.config_dir / "sources.yaml")
    assert "source 1 url: required" in first["problems"]
    assert missing["problems"] == ["cannot read the file: No such file or directory"]
    assert again["problems"] == first["problems"]


@pytest.mark.usefixtures("quick")
def test_it_stops_at_once_even_in_the_middle_of_a_fetch(
    settings: Settings, engine: Engine, feeds: Feeds, logs: Logs
) -> None:
    write_sources(settings, "alpha")
    feeds.seconds = 30

    async def scenario(_stop: asyncio.Event) -> None:
        await until(lambda: feeds.in_flight == 1)

    started = time.monotonic()
    serving(settings, scenario)

    assert time.monotonic() - started < 2
    # Being interrupted is not a failure of the source: its row is the one it had before
    # the fetch, of a source that was never polled.
    [alpha] = states(engine).values()
    assert (alpha.last_success_at, alpha.consecutive_failures, alpha.last_failure) == (
        None,
        0,
        None,
    )
    assert logs[-1] == {"event": "worker stopped", "log_level": "info"}


def test_an_error_outside_a_poll_ends_the_worker(
    settings: Settings, feeds: Feeds, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Such as a database that cannot be read. Carrying on would hide it; the container restarts.
    write_sources(settings, "alpha")

    async def broken(*_arguments: object, **_options: object) -> None:
        raise RuntimeError("the database is gone")

    monkeypatch.setattr(worker, "run_cycle", broken)

    async def main() -> None:
        await worker.serve(settings, once=False, stop=asyncio.Event())

    with pytest.raises(RuntimeError, match="the database is gone"):
        asyncio.run(main())
    assert not worker.is_alive(settings)


# Health


def test_a_worker_that_never_ran_is_not_alive(settings: Settings) -> None:
    assert not worker.is_alive(settings)


@pytest.mark.usefixtures("quick")
def test_a_running_worker_keeps_saying_it_is_alive(settings: Settings, feeds: Feeds) -> None:
    write_sources(settings)
    heartbeat = settings.data_dir / worker.HEARTBEAT_FILE

    async def scenario(_stop: asyncio.Event) -> None:
        await until(lambda: worker.is_alive(settings))
        long_ago = time.time() - 3600
        os.utime(heartbeat, (long_ago, long_ago))
        await until(lambda: worker.is_alive(settings))

    serving(settings, scenario)


def test_a_worker_that_went_quiet_is_not_alive(settings: Settings) -> None:
    heartbeat = settings.data_dir / worker.HEARTBEAT_FILE
    heartbeat.touch()
    assert worker.is_alive(settings)

    for age, alive in [(worker.HEARTBEAT_MAX_AGE - 5, True), (worker.HEARTBEAT_MAX_AGE + 5, False)]:
        then = time.time() - age
        os.utime(heartbeat, (then, then))
        assert worker.is_alive(settings) is alive


def test_one_round_leaves_no_heartbeat_behind(settings: Settings, feeds: Feeds) -> None:
    write_sources(settings)

    worker.run(settings, once=True)

    assert not worker.is_alive(settings)


# The real process


def test_the_process_stops_cleanly_on_sigterm(settings: Settings) -> None:
    write_sources(settings)  # no sources, so the process needs no network
    environment = os.environ | {
        "TFA_DATA_DIR": str(settings.data_dir),
        "TFA_CONFIG_DIR": str(settings.config_dir),
    }
    command = [sys.executable, "-m", "threat_feed_aggregator", "worker"]

    # S603: the command is this interpreter and this package, nothing from outside.
    process = subprocess.Popen(command, env=environment, stderr=subprocess.PIPE, text=True)  # noqa: S603
    try:
        deadline = time.monotonic() + 20
        while not worker.is_alive(settings):
            assert process.poll() is None, process.stderr and process.stderr.read()
            assert time.monotonic() < deadline
            time.sleep(0.05)
        process.send_signal(signal.SIGTERM)
        _out, err = process.communicate(timeout=10)
    finally:
        process.kill()

    assert process.returncode == 0
    assert '"event": "worker stopped"' in err.splitlines()[-1]
    assert not worker.is_alive(settings)


# Scoring

# A made-up stack. The feeds of these tests call their items "Story <path>", so a product
# named after a path is found in the title of that item.
OWN_PRODUCT = "zephyrine"
STACK: dict[str, Any] = {
    "products": [{"name": "Terraform"}, {"name": OWN_PRODUCT}],
    "muted_keywords": ["webinar"],
}
FOUND = (40, "feed", ["stack: Terraform (title)"])
NOTHING: tuple[int, str, list[str]] = (0, "feed", [])


def ranking(**changes: Any) -> worker.Ranking:
    return worker.Ranking(Profile.model_validate({**STACK, **changes}))


def ranked(engine: Engine) -> dict[str, tuple[int, str, list[str]]]:
    """What each item scores, by the last part of its address."""
    with engine.connect() as connection:
        rows = connection.execute(select(Item.url, Item.score, Item.band, Item.reasons)).all()
    return {row.url.rpartition("/")[2]: (row.score, row.band, row.reasons) for row in rows}


def keep(
    engine: Engine, path: str, title: str = "Title", *numbers: int, now: datetime = NOW
) -> None:
    """Store an item of the feed alpha, as an earlier cycle would have, that names
    CVE-2026-<number> each.
    """
    entry = CleanEntry(
        title=title,
        url=f"https://example.com/{path}",
        excerpt="",
        published_at=now,
        cves=tuple(f"CVE-2026-{number}" for number in numbers),
    )
    with engine.begin() as connection:
        store_entries(connection, source(), [entry], now=now)


def passes(logs: Logs) -> list[tuple[int, int, bool]]:
    """Each pass of scoring: how many items it looked at, how many it wrote, and whether it
    took every item.
    """
    return [
        (line["scored"], line["changed"], line["all_items"])
        for line in events(logs, "items scored")
    ]


def test_a_new_item_is_scored_in_the_cycle_that_stores_it(
    engine: Engine, feeds: Feeds, logs: Logs
) -> None:
    feeds.answers["alpha"] = feed("terraform", "other")

    cycle(engine, source(), ranking=ranking())

    assert ranked(engine) == {"terraform": FOUND, "other": NOTHING}
    assert events(logs, "items scored") == [
        {
            "event": "items scored",
            "log_level": "info",
            "scored": 2,
            "changed": 1,
            "clustered": 0,
            "all_items": True,
        }
    ]


def test_a_cycle_that_is_given_no_ranking_scores_nothing(
    engine: Engine, feeds: Feeds, logs: Logs
) -> None:
    feeds.answers["alpha"] = feed("terraform")

    cycle(engine, source())

    assert ranked(engine) == {"terraform": NOTHING}
    assert events(logs, "items scored") == []


def test_the_first_cycle_scores_what_was_stored_before_it(
    engine: Engine, feeds: Feeds, logs: Logs
) -> None:
    # By an earlier run of the worker, or before there were scores at all.
    keep(engine, "old", "A flaw in Terraform", now=NOW - timedelta(days=3))
    feeds.answers["alpha"] = feed("new")

    cycle(engine, source(), ranking=ranking())

    assert ranked(engine) == {"old": FOUND, "new": NOTHING}
    assert passes(logs) == [(2, 1, True)]


def test_a_later_cycle_scores_what_it_brought_and_no_more(
    engine: Engine, feeds: Feeds, logs: Logs
) -> None:
    own = ranking()
    feeds.answers["alpha"] = feed("terraform")
    cycle(engine, source(), ranking=own)
    feeds.answers["alpha"] = feed("terraform", "webinar", "other")

    cycle(engine, source(), now=NOW + timedelta(hours=2), ranking=own)

    assert ranked(engine) == {
        "terraform": FOUND,
        "webinar": (-100, "stored", ["muted: webinar"]),
        "other": NOTHING,
    }
    # The two new ones were looked at, and the one that scores something was written.
    assert passes(logs) == [(1, 1, True), (2, 1, False)]


def test_a_cycle_that_brings_nothing_scores_nothing(
    engine: Engine, feeds: Feeds, logs: Logs
) -> None:
    own = ranking()
    cycle(engine, source(), ranking=own)

    # Not due, then due and unchanged, then due with what is stored already.
    cycle(engine, source(), now=NOW + timedelta(minutes=1), ranking=own)
    feeds.answers["alpha"] = NotModified()
    cycle(engine, source(), now=NOW + timedelta(hours=2), ranking=own)
    feeds.answers["alpha"] = feed("alpha")
    cycle(engine, source(), now=NOW + timedelta(hours=4), ranking=own)

    assert len(feeds.polled) == 3
    assert passes(logs) == [(1, 0, True)]


def test_a_changed_profile_scores_every_item_again(
    engine: Engine, feeds: Feeds, logs: Logs
) -> None:
    own = ranking()
    feeds.answers["alpha"] = feed("terraform", "vault")
    cycle(engine, source(), ranking=own)

    own.use(Profile.model_validate({"products": [{"name": "Vault"}]}))
    cycle(engine, source(), now=NOW + timedelta(minutes=1), ranking=own)

    assert ranked(engine) == {
        "terraform": NOTHING,
        "vault": (40, "feed", ["stack: Vault (title)"]),
    }
    assert passes(logs) == [(2, 1, True), (2, 2, True)]


def test_the_same_profile_again_is_no_reason_to_score(
    engine: Engine, feeds: Feeds, logs: Logs
) -> None:
    own = ranking()
    cycle(engine, source(), ranking=own)

    own.use(Profile.model_validate(STACK))
    cycle(engine, source(), now=NOW + timedelta(minutes=1), ranking=own)

    assert passes(logs) == [(1, 0, True)]


def test_a_changed_tier_scores_every_item_again(engine: Engine, feeds: Feeds, logs: Logs) -> None:
    own = ranking()
    feeds.answers["alpha"] = feed("terraform")
    cycle(engine, source(), ranking=own)

    # The operator marks the feed as official. Its items are not fetched again for that.
    cycle(engine, source(tier=1), now=NOW + timedelta(minutes=1), ranking=own)
    cycle(engine, source(tier=1), now=NOW + timedelta(minutes=2), ranking=own)

    assert feeds.polled == ["alpha"]
    assert ranked(engine) == {
        "terraform": (50, "feed", ["stack: Terraform (title)", "official source"])
    }
    assert passes(logs) == [(1, 1, True), (1, 1, True)]


def test_a_catalog_that_was_read_scores_every_item_again(
    engine: Engine, feeds: Feeds, logs: Logs
) -> None:
    keep(engine, "old", "Title", 1000, now=NOW - timedelta(days=1))
    keep(engine, "other", "Title", 2000, now=NOW - timedelta(days=1))
    own = ranking()
    remember(engine, "kev", next_poll_at=NOW + timedelta(minutes=30))
    cycle(engine, source(), kev_source(), ranking=own)
    feeds.answers["kev"] = catalog(1000)

    cycle(engine, source(), kev_source(), now=NOW + timedelta(hours=1), ranking=own)

    assert ranked(engine)["old"] == (30, "feed", ["CVE-2026-1000 in KEV"])
    assert ranked(engine)["other"] == NOTHING
    assert passes(logs)[1:] == [(3, 1, True)]


def test_a_catalog_that_has_not_changed_is_no_reason_to_score(
    engine: Engine, feeds: Feeds, logs: Logs
) -> None:
    keep(engine, "old", "Title", 1000)
    own = ranking()
    feeds.answers["kev"] = catalog(1000)
    cycle(engine, kev_source(), ranking=own)

    feeds.answers["kev"] = NotModified()
    cycle(engine, kev_source(), now=NOW + timedelta(hours=2), ranking=own)
    feeds.answers["kev"] = FetchError("HTTP 503")
    cycle(engine, kev_source(), now=NOW + timedelta(hours=4), ranking=own)

    assert feeds.polled == ["kev", "kev", "kev"]
    assert passes(logs) == [(1, 1, True)]


def test_scores_that_were_read_score_every_item_again(
    engine: Engine, feeds: Feeds, logs: Logs
) -> None:
    keep(engine, "old", "Title", 1003, now=NOW - timedelta(days=1))
    own = ranking()
    remember(engine, "epss", next_poll_at=NOW + timedelta(minutes=30))
    cycle(engine, epss_source(), ranking=own)
    # The stand-in file gives this CVE a score of 0.5.
    feeds.answers["epss"] = scores(1003)

    cycle(engine, epss_source(), now=NOW + timedelta(hours=1), ranking=own)

    assert ranked(engine)["old"] == (15, "feed", ["CVE-2026-1003 EPSS 50%"])
    assert passes(logs) == [(1, 0, True), (1, 1, True)]


def test_a_record_of_nvd_scores_the_items_that_name_its_cve(
    engine: Engine, feeds: Feeds, nvd: Nvd, logs: Logs
) -> None:
    keep(engine, "named", "Title", 1000, now=NOW - timedelta(hours=1))
    keep(engine, "other", "Title", now=NOW - timedelta(hours=1))
    own = ranking()
    remember(engine, "nvd", next_poll_at=NOW + timedelta(minutes=30))
    cycle(engine, nvd_source(), ranking=own)

    cycle(engine, nvd_source(), now=NOW + timedelta(hours=1), ranking=own)

    assert nvd.asked == ["CVE-2026-1000"]
    assert ranked(engine) == {"named": (10, "feed", ["CVE-2026-1000 CVSS 9.8"]), "other": NOTHING}
    # The one item that names the CVE, and not the other.
    assert passes(logs) == [(2, 0, True), (1, 1, False)]


def test_the_items_of_a_cycle_are_scored_before_nvd_is_asked(
    engine: Engine, feeds: Feeds, nvd: Nvd, logs: Logs
) -> None:
    # The questions to NVD take half a minute, and a new item should not wait that long.
    feeds.answers["alpha"] = (
        b"<rss><channel><item><title>Terraform and CVE-2026-1000</title>"
        b"<link>https://example.com/terraform</link></item></channel></rss>"
    )
    seen: list[tuple[int, str, list[str]]] = []
    feeds.on_call = lambda name: seen.append(ranked(engine)["terraform"]) if name == "nvd" else None

    cycle(engine, source(), nvd_source(), ranking=ranking())

    assert seen == [FOUND]
    # And again when NVD has answered, for what its record adds.
    assert ranked(engine)["terraform"] == (
        50,
        "feed",
        ["stack: Terraform (title)", "CVE-2026-1000 CVSS 9.8"],
    )
    assert passes(logs) == [(1, 1, True), (1, 1, False)]


def test_a_cve_that_nvd_does_not_know_is_no_reason_to_score(
    engine: Engine, feeds: Feeds, nvd: Nvd, logs: Logs
) -> None:
    keep(engine, "named", "Title", 1000, now=NOW - timedelta(hours=1))
    own = ranking()
    remember(engine, "nvd", next_poll_at=NOW + timedelta(minutes=30))
    cycle(engine, nvd_source(), ranking=own)
    nvd.answers["CVE-2026-1000"] = NO_RECORD

    cycle(engine, nvd_source(), now=NOW + timedelta(hours=1), ranking=own)

    assert nvd.asked == ["CVE-2026-1000"]
    assert passes(logs) == [(1, 0, True)]


def test_what_nvd_answered_before_it_failed_is_scored(
    engine: Engine, feeds: Feeds, nvd: Nvd, logs: Logs
) -> None:
    keep(engine, "first", "Title", 2000, now=NOW - timedelta(hours=1))
    keep(engine, "second", "Title", 1000, now=NOW - timedelta(hours=2))
    own = ranking()
    remember(engine, "nvd", next_poll_at=NOW + timedelta(minutes=30))
    cycle(engine, nvd_source(), ranking=own)
    nvd.answers["CVE-2026-1000"] = FetchError("HTTP 503")

    cycle(engine, nvd_source(), now=NOW + timedelta(hours=1), ranking=own)

    assert nvd.asked == ["CVE-2026-2000", "CVE-2026-1000"]
    assert ranked(engine) == {"first": (10, "feed", ["CVE-2026-2000 CVSS 9.8"]), "second": NOTHING}
    assert passes(logs)[1:] == [(1, 1, False)]


@pytest.mark.parametrize("everything", [True, False])
def test_scoring_that_fails_says_where_and_not_what_and_is_made_up_for(
    everything: bool,
    engine: Engine,
    feeds: Feeds,
    logs: Logs,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    own = ranking()
    if not everything:
        cycle(engine, source(), now=NOW - timedelta(hours=2), ranking=own)
    feeds.answers["alpha"] = feed("alpha", "terraform", OWN_PRODUCT)
    before = len(events(logs, "items scored"))

    def fail(*_arguments: object, **_options: object) -> None:
        # What a failure says can hold what it was about: a name, or a row of the database.
        raise RuntimeError(f"cannot score the item about {OWN_PRODUCT}")

    monkeypatch.setattr(worker, "score_all" if everything else "score_some", fail)
    cycle(engine, source(), ranking=own)

    # The cycle went on, and the items are stored with the score of nothing.
    assert ranked(engine)["terraform"] == NOTHING
    [failed] = events(logs, "scoring failed")
    assert failed == {
        "event": "scoring failed",
        "log_level": "error",
        "error": "RuntimeError",
        "at": failed["at"],
    }
    assert failed["at"].startswith("test_worker.py:")
    assert failed["at"].endswith(" in fail")
    assert OWN_PRODUCT not in str(logs)

    # The next cycle scores every item, whatever it brings itself.
    monkeypatch.setattr(worker, "score_all", score_all)
    monkeypatch.setattr(worker, "score_some", score_some)
    cycle(engine, source(), now=NOW + timedelta(minutes=1), ranking=own)

    assert ranked(engine)["terraform"] == FOUND
    assert ranked(engine)[OWN_PRODUCT] == (40, "feed", [f"stack: {OWN_PRODUCT} (title)"])
    assert passes(logs)[before:] == [(3, 2, True)]


def test_the_log_of_a_cycle_says_nothing_of_the_stack(
    engine: Engine, feeds: Feeds, logs: Logs
) -> None:
    feeds.answers["alpha"] = feed(OWN_PRODUCT, "webinar")

    cycle(engine, source(), ranking=ranking())

    assert ranked(engine)[OWN_PRODUCT] == (40, "feed", [f"stack: {OWN_PRODUCT} (title)"])
    assert OWN_PRODUCT not in str(logs)
    assert "webinar" not in str(logs)
    [scored_line] = events(logs, "items scored")
    assert set(scored_line) == {
        "event",
        "log_level",
        "scored",
        "changed",
        "clustered",
        "all_items",
    }


# The profile


def write_profile(settings: Settings, text: str) -> None:
    (settings.config_dir / "profile.yaml").write_text(text)


def test_the_worker_scores_with_the_profile_it_finds(
    settings: Settings, engine: Engine, feeds: Feeds, logs: Logs
) -> None:
    write_sources(settings, "alpha")
    write_profile(settings, f"products:\n  - name: Story\n  - name: {OWN_PRODUCT}\n")

    worker.run(settings, once=True)

    assert ranked(engine) == {"alpha": (40, "feed", ["stack: Story (title)"])}
    assert events(logs, "profile loaded") == [
        {"event": "profile loaded", "log_level": "info", "products": 2, "muted_keywords": 0}
    ]
    assert OWN_PRODUCT not in str(logs)


def test_without_a_profile_the_worker_scores_against_an_empty_one(
    settings: Settings, engine: Engine, feeds: Feeds, logs: Logs
) -> None:
    write_sources(settings, "alpha")

    worker.run(settings, once=True)

    assert ranked(engine) == {"alpha": NOTHING}
    # Said, so that a file under another name shows as a profile of nothing.
    assert events(logs, "profile loaded") == [
        {"event": "profile loaded", "log_level": "info", "products": 0, "muted_keywords": 0}
    ]
    assert passes(logs) == [(1, 0, True)]


def test_it_does_not_start_with_a_rejected_profile(settings: Settings, feeds: Feeds) -> None:
    write_sources(settings, "alpha")
    write_profile(settings, "products: 7\n")

    with pytest.raises(ProfileError):
        worker.run(settings, once=True)

    assert feeds.calls == []


@pytest.mark.usefixtures("quick")
def test_the_loop_picks_up_a_changed_profile(
    settings: Settings, engine: Engine, feeds: Feeds, logs: Logs
) -> None:
    write_sources(settings, "alpha")

    async def scenario(_stop: asyncio.Event) -> None:
        await until(lambda: len(passes(logs)) == 1)
        assert ranked(engine) == {"alpha": NOTHING}
        await asyncio.sleep(0.1)  # many turns of the loop with nothing to do
        write_profile(settings, "products:\n  - name: Story\nmuted_keywords: [webinar]\n")
        await until(lambda: ranked(engine)["alpha"][0] == 40)
        await asyncio.sleep(0.1)

    serving(settings, scenario)

    # Fetched once and scored twice: when the worker started, and with the new profile.
    assert feeds.polled == ["alpha"]
    assert passes(logs) == [(1, 0, True), (1, 1, True)]
    assert events(logs, "profile reloaded") == [
        {"event": "profile reloaded", "log_level": "info", "products": 1, "muted_keywords": 1}
    ]


@pytest.mark.usefixtures("quick")
def test_a_broken_profile_is_reported_once_and_the_last_good_one_is_kept(
    settings: Settings, engine: Engine, feeds: Feeds, logs: Logs
) -> None:
    write_sources(settings, "alpha")
    write_profile(settings, "products:\n  - name: Story\n")

    def rejections() -> int:
        return len(events(logs, "profile rejected"))

    async def scenario(_stop: asyncio.Event) -> None:
        await until(lambda: ranked(engine).get("alpha", NOTHING)[0] == 40)
        write_profile(settings, f"products:\n  - name: {OWN_PRODUCT}\n    alias: [x]\n")
        await until(lambda: rejections() == 1)
        await asyncio.sleep(0.1)  # many more turns of the loop with the same broken file
        # A new item is scored with the last good profile.
        feeds.answers["alpha"] = feed("alpha", "beta")
        remember(engine, "alpha", next_poll_at=None)
        await until(lambda: ranked(engine).get("beta", NOTHING)[0] == 40)
        # The same problem is reported again when it comes back after a good file.
        write_profile(settings, "products: []\n")
        await until(lambda: ranked(engine)["beta"][0] == 0)
        write_profile(settings, f"products:\n  - name: {OWN_PRODUCT}\n    alias: [x]\n")
        await until(lambda: rejections() == 2)
        # A file that is gone is no problem: it is an empty profile.
        (settings.config_dir / "profile.yaml").unlink()
        await asyncio.sleep(0.1)

    serving(settings, scenario)

    first, again = events(logs, "profile rejected")
    assert first == {
        "event": "profile rejected",
        "log_level": "error",
        "file": str(settings.config_dir / "profile.yaml"),
        "problems": ["product 1: unknown key; a product has name, aliases and cpe"],
    }
    assert again == first
    assert OWN_PRODUCT not in str(logs)


# Clusters


def clustered(engine: Engine) -> list[list[str]]:
    """The items of each cluster, by the last part of their address."""
    with engine.connect() as connection:
        rows = connection.execute(
            select(Item.url, Item.cluster_id).where(Item.cluster_id.is_not(None))
        ).all()
    groups: dict[str, list[str]] = {}
    for row in rows:
        groups.setdefault(row.cluster_id, []).append(row.url.rpartition("/")[2])
    return sorted(sorted(names) for names in groups.values())


def story(path: str, cve: int) -> bytes:
    """A feed with one item, which names CVE-2026-<cve>."""
    return (
        f"<rss><channel><item><title>Story about CVE-2026-{cve}</title>"
        f"<link>https://example.com/{path}</link></item></channel></rss>"
    ).encode()


def test_the_items_of_a_cycle_are_given_their_clusters(
    engine: Engine, feeds: Feeds, logs: Logs
) -> None:
    keep(engine, "old", "Title", 1000, now=NOW - timedelta(days=2))
    keep(engine, "other", "Title", 2000, now=NOW - timedelta(days=2))
    own = ranking()
    cycle(engine, source(), source("beta"), now=NOW - timedelta(days=1), ranking=own)
    assert clustered(engine) == [["old"], ["other"]]
    # A mark on a story that the next cycle has no reason to look at.
    with engine.begin() as connection:
        marked = update(Item).where(Item.url == "https://example.com/other")
        connection.execute(marked.values(cluster_id="left-alone"))
    feeds.answers["alpha"] = story("new", 1000)
    feeds.answers["beta"] = story("plain", 3000)

    cycle(engine, source(), source("beta"), now=NOW + timedelta(hours=2), ranking=own)

    # The new item joined the story that was there, and the other new one started its own.
    assert clustered(engine) == [["new", "old"], ["other"], ["plain"]]
    # The log says how many items were given a cluster, in each pass.
    assert [line["clustered"] for line in events(logs, "items scored")] == [2, 2]
    # Only the stories of the new items were worked out again.
    with engine.connect() as connection:
        assert "left-alone" in set(connection.scalars(select(Item.cluster_id)))


def test_the_first_cycle_gives_every_stored_item_its_cluster(engine: Engine, feeds: Feeds) -> None:
    # Stored by a release that had no clusters, or by a rule that has changed since.
    keep(engine, "a", "Title", 1000, now=NOW - timedelta(days=30))
    keep(engine, "b", "Title", 1000, now=NOW - timedelta(days=29))
    keep(engine, "c", "Title", 2000, now=NOW - timedelta(days=3))
    keep(engine, "plain", "Title", now=NOW - timedelta(days=3))
    assert clustered(engine) == []

    cycle(engine, ranking=ranking())

    assert clustered(engine) == [["a", "b"], ["c"]]


def test_a_cycle_without_a_ranking_gives_no_clusters(engine: Engine, feeds: Feeds) -> None:
    feeds.answers["alpha"] = story("new", 1000)

    cycle(engine, source())

    assert clustered(engine) == []


def test_clusters_that_fail_are_logged_like_scoring_and_made_up_for(
    engine: Engine, feeds: Feeds, logs: Logs, monkeypatch: pytest.MonkeyPatch
) -> None:
    own = ranking()
    feeds.answers["alpha"] = (
        b"<rss><channel><item><title>Terraform and CVE-2026-1000</title>"
        b"<link>https://example.com/terraform</link></item></channel></rss>"
    )

    def fail(*_arguments: object, **_options: object) -> None:
        raise RuntimeError(f"cannot cluster {OWN_PRODUCT}")

    monkeypatch.setattr(worker, "assign_clusters", fail)
    cycle(engine, source(), ranking=own)

    # Nothing of the pass was kept: the item has neither a cluster nor a score.
    assert clustered(engine) == []
    assert ranked(engine)["terraform"] == NOTHING
    [failed] = events(logs, "scoring failed")
    assert (failed["error"], failed["at"].endswith(" in fail")) == ("RuntimeError", True)
    assert OWN_PRODUCT not in str(logs)

    monkeypatch.setattr(worker, "assign_clusters", assign_clusters)
    cycle(engine, source(), now=NOW + timedelta(minutes=1), ranking=own)

    assert clustered(engine) == [["terraform"]]
    assert ranked(engine)["terraform"] == FOUND


# Retention


def dated(start: datetime, **days_before: float | None) -> bytes:
    """A feed that gives each entry its date, that many days before `start`, and no date to
    an entry that is given none here.
    """
    items = ""
    for path, days in days_before.items():
        date = "" if days is None else format_datetime(start - timedelta(days=days))
        items += (
            f"<item><title>Story {path}</title><link>https://example.com/{path}</link>"
            f"{f'<pubDate>{date}</pubDate>' if date else ''}</item>"
        )
    return f"<rss><channel>{items}</channel></rss>".encode()


def deleted(logs: Logs) -> list[int]:
    """How many items each pass over the old items said it deleted."""
    return [line["deleted"] for line in events(logs, "old items deleted")]


def test_an_entry_too_old_to_keep_is_not_stored(engine: Engine, feeds: Feeds, logs: Logs) -> None:
    feeds.answers["alpha"] = dated(NOW, archive=400, a_second_too_old=180 + 1 / 86400, last_day=180)

    cycle(engine, source())

    assert links(engine) == ["https://example.com/last_day"]
    [polled] = events(logs, "source polled")
    assert polled == {
        "event": "source polled",
        "log_level": "info",
        "source": "alpha",
        "read": 3,
        "dropped": 0,
        "old": 2,
        "new": 1,
        "not_modified": False,
    }


def test_old_items_are_deleted_once_a_day(engine: Engine, feeds: Feeds, logs: Logs) -> None:
    keep(engine, "old", now=NOW - timedelta(days=181))
    keep(engine, "older", now=NOW - timedelta(days=200))
    keep(engine, "old-by-tonight", now=NOW - timedelta(days=179, hours=12))
    retention = worker.Retention()

    # The first cycle of a worker deletes what is old, whenever it last ran.
    cycle(engine, source(), retention=retention)

    assert links(engine) == ["https://example.com/alpha", "https://example.com/old-by-tonight"]
    assert deleted(logs) == [2]

    # An item that turns old in the meantime waits for the next pass, a day after the last.
    cycle(engine, now=NOW + timedelta(hours=23, minutes=59), retention=retention)

    assert links(engine) == ["https://example.com/alpha", "https://example.com/old-by-tonight"]
    assert deleted(logs) == [2]

    cycle(engine, now=NOW + timedelta(days=1), retention=retention)

    assert links(engine) == ["https://example.com/alpha"]
    assert deleted(logs) == [2, 1]


def test_a_pass_over_the_old_items_says_how_many_went(
    engine: Engine, feeds: Feeds, logs: Logs
) -> None:
    keep(engine, "old", now=NOW - timedelta(days=181))
    retention = worker.Retention()

    cycle(engine, source(), retention=retention)
    # Also when none did: the line shows that the pass was made.
    cycle(engine, now=NOW + timedelta(days=1), retention=retention)

    assert events(logs, "old items deleted") == [
        {"event": "old items deleted", "log_level": "info", "deleted": 1},
        {"event": "old items deleted", "log_level": "info", "deleted": 0},
    ]


def test_a_cycle_that_is_not_told_to_deletes_nothing(
    engine: Engine, feeds: Feeds, logs: Logs
) -> None:
    keep(engine, "old", now=NOW - timedelta(days=181))

    cycle(engine, source())

    assert links(engine) == ["https://example.com/alpha", "https://example.com/old"]
    assert events(logs, "old items deleted") == []


def test_a_deleted_item_does_not_come_back_while_its_feed_carries_it(
    engine: Engine, feeds: Feeds, logs: Logs
) -> None:
    retention = worker.Retention()
    start = NOW - timedelta(days=181)
    # One entry says when it was published. The other does not, and is taken as published
    # when it is first seen.
    feeds.answers["alpha"] = dated(start, with_date=10, without_date=None)
    cycle(engine, source(), now=start, retention=retention)
    assert links(engine) == ["https://example.com/with_date", "https://example.com/without_date"]

    # Half a year on both are old. The feed is a slow one and carries them still.
    feeds.answers["beta"] = feed("fresh")
    cycle(engine, source(), source("beta"), retention=retention)

    assert links(engine) == ["https://example.com/fresh"]
    assert deleted(logs) == [0, 2]

    cycle(engine, source(), now=NOW + timedelta(hours=2), retention=retention)

    assert links(engine) == ["https://example.com/fresh"]
    polled = events(logs, "source polled")[-1]
    # The one with a date is told by its date. The other is remembered.
    assert (polled["read"], polled["dropped"], polled["old"], polled["new"]) == (2, 0, 1, 0)


def test_old_items_go_before_nvd_is_asked_about_their_cves(
    engine: Engine, feeds: Feeds, nvd: Nvd
) -> None:
    name_cves(engine, "old", 24 * 181, 1000)
    name_cves(engine, "young", 1, 2000)

    cycle(engine, nvd_source(), retention=worker.Retention())

    assert nvd.asked == ["CVE-2026-2000"]


def test_old_items_go_when_the_sources_have_been_read_and_no_fetch_is_in_flight(
    engine: Engine, feeds: Feeds, monkeypatch: pytest.MonkeyPatch
) -> None:
    keep(engine, "old", now=NOW - timedelta(days=181))
    feeds.answers["epss"] = scores(1000)
    feeds.seconds = 0.01
    seen: list[tuple[int, int]] = []

    def watched(connection: Connection, *, now: datetime) -> int:
        seen.append((feeds.in_flight, len(feeds.calls)))
        return delete_old(connection, now=now)

    monkeypatch.setattr(worker, "delete_old", watched)
    cycle(engine, source(), source("beta"), epss_source(), retention=worker.Retention())

    # The pass holds the loop, and a fetch in flight meanwhile would run into its time limit.
    assert seen == [(0, 3)]
    assert "https://example.com/old" not in links(engine)


def test_deleting_that_fails_says_where_and_not_what_and_is_tried_again(
    engine: Engine, feeds: Feeds, logs: Logs, monkeypatch: pytest.MonkeyPatch
) -> None:
    keep(engine, "old", now=NOW - timedelta(days=181))
    own, retention = ranking(), worker.Retention()
    feeds.answers["alpha"] = feed("terraform")

    def fail(connection: Connection, *, now: datetime) -> int:
        delete_old(connection, now=now)
        # What a failure says can hold what it was about: a row of the database.
        raise RuntimeError(f"cannot delete the item about {OWN_PRODUCT}")

    monkeypatch.setattr(worker, "delete_old", fail)
    cycle(engine, source(), ranking=own, retention=retention)

    # Nothing of the pass was kept, and the cycle went on: the new item has its score.
    assert links(engine) == ["https://example.com/old", "https://example.com/terraform"]
    assert ranked(engine)["terraform"] == FOUND
    [failed] = events(logs, "deleting old items failed")
    assert failed == {
        "event": "deleting old items failed",
        "log_level": "error",
        "error": "RuntimeError",
        "at": failed["at"],
    }
    assert failed["at"].startswith("test_worker.py:")
    assert failed["at"].endswith(" in fail")
    assert OWN_PRODUCT not in str(logs)
    assert deleted(logs) == []

    # The next cycle tries again, and not the one a day later.
    monkeypatch.setattr(worker, "delete_old", delete_old)
    cycle(engine, now=NOW + timedelta(minutes=1), ranking=own, retention=retention)

    assert links(engine) == ["https://example.com/terraform"]
    assert deleted(logs) == [1]


def test_one_round_deletes_what_is_old(
    settings: Settings, engine: Engine, feeds: Feeds, logs: Logs
) -> None:
    write_sources(settings, "alpha")
    keep(engine, "old", now=datetime.now(UTC) - timedelta(days=181))

    worker.run(settings, once=True)

    assert links(engine) == ["https://example.com/alpha"]
    assert deleted(logs) == [1]


@pytest.mark.usefixtures("quick")
def test_the_loop_deletes_old_items_once_and_not_with_every_cycle(
    settings: Settings, engine: Engine, feeds: Feeds, logs: Logs
) -> None:
    write_sources(settings, "alpha")
    keep(engine, "old", now=datetime.now(UTC) - timedelta(days=181))

    async def scenario(_stop: asyncio.Event) -> None:
        await until(lambda: bool(deleted(logs)))
        await asyncio.sleep(0.1)  # many turns of the loop

    serving(settings, scenario)

    assert deleted(logs) == [1]
