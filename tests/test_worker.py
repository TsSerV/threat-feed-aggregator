import asyncio
import os
import signal
import subprocess
import sys
import time
from collections.abc import Awaitable, Callable, Iterator, MutableMapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import structlog
from sqlalchemy import Engine, select

from threat_feed_aggregator import worker
from threat_feed_aggregator.database import create_database_engine, migrate
from threat_feed_aggregator.fetcher import Fetched, FetchError, NotModified
from threat_feed_aggregator.models import Item, ItemCve, SourceState
from threat_feed_aggregator.settings import Settings, load_settings
from threat_feed_aggregator.sources import Source, SourcesError
from threat_feed_aggregator.store import load_source_states, save_source_state

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
PRIVATE_VALUE = "hunter2"

type Answer = bytes | Fetched | NotModified | Exception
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
        self.seconds = 0.0
        self.in_flight = 0
        self.most_in_flight = 0
        self.on_call: Callable[[str], None] = lambda _name: None

    @property
    def polled(self) -> list[str]:
        return [name for name, _etag, _last_modified in self.calls]

    async def __call__(
        self, url: str, *, etag: str | None = None, last_modified: str | None = None
    ) -> Fetched | NotModified:
        name = url.removeprefix("https://").partition(".")[0]
        self.calls.append((name, etag, last_modified))
        self.on_call(name)
        self.in_flight += 1
        self.most_in_flight = max(self.most_in_flight, self.in_flight)
        try:
            await asyncio.sleep(self.seconds)
        finally:
            self.in_flight -= 1
        answer = self.answers.get(name, feed(name))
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


def cycle(engine: Engine, *sources: Source, now: datetime = NOW) -> None:
    asyncio.run(worker.run_cycle(engine, list(sources), now=now))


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
    }
    with engine.begin() as connection:
        save_source_state(connection, SourceState(source_id=name, **(values | fields)))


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
        "new": 3,
        "not_modified": False,
    }
    assert (second["read"], second["dropped"], second["new"]) == (5, 2, 0)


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
    # Being interrupted is not a failure of the source.
    assert states(engine) == {}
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
