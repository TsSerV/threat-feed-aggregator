"""The worker role: polls every enabled source when it is due, for as long as it runs.

One poll is fetch, read, clean and store. A feed gives items, and a catalog of vulnerability
data gives signals about CVEs: each is read by its adapter and stored in its own place. A
source that fails waits longer before each further attempt and never holds up the others. The
sources file is read again on every turn of the loop, so a source can be added or switched
off without a restart.
"""

import asyncio
import signal
import time
from collections.abc import Awaitable, Callable, Sequence
from datetime import UTC, datetime, timedelta

import structlog
from sqlalchemy import Connection, Engine

from threat_feed_aggregator import epss, kev, rss
from threat_feed_aggregator.database import create_database_engine
from threat_feed_aggregator.fetcher import DEFAULT_LIMITS, FetchError, Limits, NotModified, fetch
from threat_feed_aggregator.models import SourceState
from threat_feed_aggregator.normalise import normalise
from threat_feed_aggregator.settings import Settings
from threat_feed_aggregator.signals import Refused, replace_epss, replace_kev
from threat_feed_aggregator.sources import Source, SourcesError, load_sources
from threat_feed_aggregator.store import load_source_states, save_source_state, store_entries

log = structlog.stdlib.get_logger()

# How many sources are fetched at the same time.
MAX_CONCURRENT = 4
# How often the loop looks for sources that are due, and for a changed sources file.
TICK_SECONDS = 30.0
# After repeated failures a source is still tried once a day.
MAX_RETRY_MINUTES = 24 * 60

# The worker has no port to ask. It touches this file in the data folder while its loop turns,
# and `tfa health worker` looks at how old the file is.
HEARTBEAT_FILE = "worker.alive"
HEARTBEAT_SECONDS = 15.0
HEARTBEAT_MAX_AGE = 90

# What a source can do wrong without it being a fault of this program. Each says why in
# words that are safe to log.
SOURCE_ERRORS = (FetchError, rss.FeedError, kev.KevError, epss.EpssError, Refused)

# What a reader hands back: the part of a poll that writes, to run inside the transaction
# that also saves the state of the source. It returns the counts for the log line.
type Save = Callable[[Connection], dict[str, int | str]]


def _read_feed(body: bytes, source: Source, now: datetime) -> Save:
    entries = rss.parse(body)
    clean = [entry for raw in entries if (entry := normalise(raw, now=now)) is not None]

    def save(connection: Connection) -> dict[str, int | str]:
        new = store_entries(connection, source, clean, now=now)
        return {"read": len(entries), "dropped": len(entries) - len(clean), "new": new}

    return save


def _read_kev(body: bytes, _source: Source, _now: datetime) -> Save:
    catalog = kev.parse(body)

    def save(connection: Connection) -> dict[str, int | str]:
        change = replace_kev(connection, catalog.entries)
        return {
            "read": len(catalog.entries),
            "skipped": catalog.skipped,
            "added": change.added,
            "removed": change.removed,
        }

    return save


def _read_epss(body: bytes, _source: Source, _now: datetime) -> Save:
    scores = epss.parse(body)

    def save(connection: Connection) -> dict[str, int | str]:
        replace_epss(connection, scores)
        counts: dict[str, int | str] = {"read": scores.count, "skipped": scores.skipped}
        if scores.score_date is not None:
            counts["score_date"] = scores.score_date.isoformat()
        return counts

    return save


# Reading happens before the transaction opens, so nothing is held while a document is parsed.
READERS: dict[str, Callable[[bytes, Source, datetime], Save]] = {
    "rss": _read_feed,
    "kev_json": _read_kev,
    "epss_csv": _read_epss,
}

# The adapters whose document takes seconds to check and store. That work holds the loop, and
# a fetch that is in flight meanwhile would run into its time limit, so a source of this
# kind is polled when the other polls of the cycle are over, and one at a time.
POLLED_ALONE = frozenset({"epss_csv"})

# What a fetch may take, for the adapters whose document is larger than a feed may be. The
# file of EPSS scores is 3 MB packed in 2026, and 13 MB when a server has it unpacked on the
# way, where the limit holds for what comes out.
LIMITS: dict[str, Limits] = {
    "epss_csv": Limits(max_bytes=32 * 1024 * 1024, total_seconds=60.0),
}


def run(settings: Settings, *, once: bool = False) -> None:
    """Run the worker until it is told to stop, or for one round with `once`."""
    asyncio.run(_run(settings, once))


async def _run(settings: Settings, once: bool) -> None:
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    # SIGTERM is what `docker stop` sends, SIGINT what Ctrl+C does.
    for stop_signal in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(stop_signal, stop.set)
    await serve(settings, once=once, stop=stop)


async def serve(settings: Settings, *, once: bool, stop: asyncio.Event) -> None:
    # A sources file that is wrong at the start stops the worker. Later it only keeps the
    # worker on the last good one: see _reload.
    sources: Sequence[Source] = load_sources(settings.config_dir)
    log.info("sources loaded", **_count(sources))
    engine = create_database_engine(settings)
    try:
        if once:
            await run_cycle(engine, sources, now=datetime.now(UTC))
            return
        heartbeat = asyncio.create_task(_beat(settings))
        try:
            reported: list[str] = []
            while True:
                if await _stopped_during(run_cycle(engine, sources, now=datetime.now(UTC)), stop):
                    break
                if await _stopped_during(asyncio.sleep(TICK_SECONDS), stop):
                    break
                sources = _reload(settings, sources, reported)
        finally:
            heartbeat.cancel()
        log.info("worker stopped")
    finally:
        engine.dispose()


async def _stopped_during(work: Awaitable[None], stop: asyncio.Event) -> bool:
    """Do the work, unless the worker is told to stop first: then drop it and say so."""
    working = asyncio.ensure_future(work)
    stopping = asyncio.ensure_future(stop.wait())
    try:
        await asyncio.wait({working, stopping}, return_when=asyncio.FIRST_COMPLETED)
        if not working.done():
            return True
        working.result()  # raises what the work raised
        return stop.is_set()
    finally:
        # A fetch that is cut off here leaves nothing behind: what a poll saves, it saves in
        # one transaction at its end.
        for task in (working, stopping):
            task.cancel()
        await asyncio.gather(working, stopping, return_exceptions=True)


def _reload(settings: Settings, current: Sequence[Source], reported: list[str]) -> Sequence[Source]:
    """Read the sources file again. A file that is rejected leaves the worker on what it has."""
    try:
        sources = load_sources(settings.config_dir)
    except SourcesError as error:
        # Said once, not on every turn of the loop.
        if error.problems != reported:
            reported[:] = error.problems
            log.error("sources file rejected", file=str(error.path), problems=error.problems)
        return current
    reported.clear()
    if sources != current:
        log.info("sources reloaded", **_count(sources))
    return sources


def _count(sources: Sequence[Source]) -> dict[str, int]:
    return {"total": len(sources), "enabled": sum(source.enabled for source in sources)}


async def run_cycle(engine: Engine, sources: Sequence[Source], *, now: datetime) -> None:
    """Poll every enabled source that is due at `now`, a few at a time.

    The sources whose document is large come last, one by one: see POLLED_ALONE.
    """
    with engine.connect() as connection:
        states = load_source_states(connection)
    limit = asyncio.Semaphore(MAX_CONCURRENT)

    async def poll_in_turn(source: Source) -> None:
        async with limit:
            await poll(engine, source, states.get(source.id), now=now)

    due = [source for source in sources if source.enabled and _is_due(states.get(source.id), now)]
    await asyncio.gather(
        *(poll_in_turn(source) for source in due if source.adapter not in POLLED_ALONE)
    )
    for source in due:
        if source.adapter in POLLED_ALONE:
            await poll(engine, source, states.get(source.id), now=now)


def _is_due(state: SourceState | None, now: datetime) -> bool:
    return state is None or state.next_poll_at is None or state.next_poll_at <= now


async def poll(engine: Engine, source: Source, state: SourceState | None, *, now: datetime) -> None:
    """Poll one source and remember how it went. A failure is recorded here, never raised."""
    previous = state or SourceState(source_id=source.id, consecutive_failures=0)
    try:
        fetched = await fetch(
            str(source.url),
            etag=previous.etag,
            last_modified=previous.last_modified,
            limits=LIMITS.get(source.adapter, DEFAULT_LIMITS),
        )
        if isinstance(fetched, NotModified):
            save: Save = _save_nothing
            etag, last_modified = previous.etag, previous.last_modified
        else:
            save = READERS[source.adapter](fetched.body, source, now)
            etag, last_modified = fetched.etag, fetched.last_modified
        # What was read and what is remembered about the source are saved together, so a
        # source is never marked as read without what it gave, or the other way round.
        with engine.begin() as connection:
            counts = save(connection)
            save_source_state(
                connection,
                SourceState(
                    source_id=source.id,
                    etag=etag,
                    last_modified=last_modified,
                    last_success_at=now,
                    consecutive_failures=0,
                    next_poll_at=now + timedelta(minutes=source.poll_minutes),
                    kind=source.kind,
                ),
            )
    except SOURCE_ERRORS as error:
        _record_failure(engine, source, previous, str(error), now)
        return
    except Exception:
        # One source must not stop the others, whatever went wrong with it.
        log.exception("source failed unexpectedly", source=source.id)
        _record_failure(engine, source, previous, "unexpected error", now)
        return
    # The source is named by its id. Its address can carry a token, and is never logged.
    log.info(
        "source polled", source=source.id, **counts, not_modified=isinstance(fetched, NotModified)
    )


def _save_nothing(_connection: Connection) -> dict[str, int | str]:
    """For a source that has not changed since it was last read: there is nothing to count."""
    return {}


def _record_failure(
    engine: Engine, source: Source, previous: SourceState, reason: str, now: datetime
) -> None:
    failures = previous.consecutive_failures + 1
    wait = retry_minutes(source.poll_minutes, failures)
    with engine.begin() as connection:
        save_source_state(
            connection,
            SourceState(
                source_id=source.id,
                etag=previous.etag,
                last_modified=previous.last_modified,
                last_success_at=previous.last_success_at,
                consecutive_failures=failures,
                next_poll_at=now + timedelta(minutes=wait),
                kind=source.kind,
            ),
        )
    log.warning(
        "source failed", source=source.id, reason=reason, failures=failures, retry_minutes=wait
    )


def retry_minutes(poll_minutes: int, failures: int) -> int:
    """How long to wait after the given number of failures in a row: twice as long each time."""
    doublings = min(failures - 1, 16)  # more would only make a huge number, far past the limit
    return min(poll_minutes << doublings, MAX_RETRY_MINUTES)


async def _beat(settings: Settings) -> None:
    heartbeat = settings.data_dir / HEARTBEAT_FILE
    try:
        while True:
            heartbeat.touch()
            await asyncio.sleep(HEARTBEAT_SECONDS)
    finally:
        # A worker that has stopped is not alive, and must not look it for another minute.
        heartbeat.unlink(missing_ok=True)


def is_alive(settings: Settings) -> bool:
    """Whether a worker is running on this data folder and its loop is turning."""
    try:
        age = time.time() - (settings.data_dir / HEARTBEAT_FILE).stat().st_mtime
    except OSError:
        return False
    return age <= HEARTBEAT_MAX_AGE
