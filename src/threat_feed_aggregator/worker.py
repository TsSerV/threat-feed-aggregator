"""The worker role: polls every enabled source when it is due, for as long as it runs.

One poll is fetch, read, clean and store. A feed gives items, and a catalog of vulnerability
data gives signals about CVEs: each is read by its adapter and stored in its own place. A
source that fails waits longer before each further attempt and never holds up the others. The
sources file is read again on every turn of the loop, so a source can be added or switched
off without a restart.

NVD is not polled as a whole. At the end of a cycle it is asked about a few of the CVEs that
items name, one request for each, at a pace that stays under the limit of its API.

Last in a cycle the items are given their clusters and scored against the profile: the new
ones, and those whose score can have changed. Every item is looked at again when the worker
starts, when the profile or the tier of a source changes, and when a catalog of
vulnerability data was read anew.
The profile is read again on every turn of the loop, like the sources file.

Once a day the items that are too old to keep are deleted (retention.py).
"""

import asyncio
import signal
import time
import traceback
from collections.abc import Awaitable, Callable, Collection, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import structlog
from sqlalchemy import Connection, Engine

from threat_feed_aggregator import epss, kev, nvd, rss
from threat_feed_aggregator.clusters import assign_clusters
from threat_feed_aggregator.database import create_database_engine
from threat_feed_aggregator.fetcher import (
    DEFAULT_LIMITS,
    Fetched,
    FetchError,
    Limits,
    NotModified,
    fetch,
)
from threat_feed_aggregator.models import SourceState
from threat_feed_aggregator.normalise import normalise
from threat_feed_aggregator.profile import Profile, ProfileError, load_profile
from threat_feed_aggregator.ranking import score_all, score_some
from threat_feed_aggregator.retention import delete_old, is_old
from threat_feed_aggregator.scoring import Scorer
from threat_feed_aggregator.settings import Settings
from threat_feed_aggregator.signals import (
    Due,
    Refused,
    due_nvd_lookups,
    replace_epss,
    replace_kev,
    save_nvd,
    save_nvd_lookup,
)
from threat_feed_aggregator.sources import LOOKUP_ADAPTER, Source, SourcesError, load_sources
from threat_feed_aggregator.store import (
    keep_sources,
    load_source_states,
    save_source_state,
    store_entries,
)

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

# How much of the reason of a failure is kept for the dashboard. A reason can end with the
# name of the site that a feed redirects to, which is as long as that site likes.
REASON_LENGTH = 200

# What a source can do wrong without it being a fault of this program. Each says why in
# words that are safe to log.
SOURCE_ERRORS = (FetchError, rss.FeedError, kev.KevError, epss.EpssError, nvd.NvdError, Refused)

# What a reader hands back: the part of a poll that writes, to run inside the transaction
# that also saves the state of the source. It returns the counts for the log line.
type Save = Callable[[Connection], dict[str, int | str]]


def _read_feed(body: bytes, source: Source, now: datetime) -> Save:
    entries = rss.parse(body)
    clean = [entry for raw in entries if (entry := normalise(raw, now=now)) is not None]
    # An entry that is too old to keep is not stored. Its item would be deleted with the
    # next pass over the old items, and stored again with the next poll, for as long as the
    # feed carries it.
    kept = [entry for entry in clean if not is_old(entry.published_at, now=now)]

    def save(connection: Connection) -> dict[str, int | str]:
        new = store_entries(connection, source, kept, now=now)
        return {
            "read": len(entries),
            "dropped": len(entries) - len(clean),
            "old": len(clean) - len(kept),
            "new": new,
        }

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

# How long after a pass over the items that are too old to keep the next one is made.
RETENTION_EVERY = timedelta(days=1)

# What a fetch may take, for the adapters whose document is larger than a feed may be. The
# file of EPSS scores is 3 MB packed in 2026, and 13 MB when a server has it unpacked on the
# way, where the limit holds for what comes out.
LIMITS: dict[str, Limits] = {
    "epss_csv": Limits(max_bytes=32 * 1024 * 1024, total_seconds=60.0),
}


# The NVD API answers this many requests in any thirty seconds: a few without a key, ten
# times as many with one. Past that it refuses, and it may block whoever keeps asking.
NVD_WINDOW_SECONDS = 30.0
NVD_REQUESTS = 5
NVD_REQUESTS_WITH_KEY = 50
# Requests are a tenth further apart than the limit asks, so that a clock that runs a little
# differently at NVD does not count one more.
NVD_MARGIN = 1.1
# After a lookup failed, how long the lookups pause, twice as long with each further failure.
# Much shorter than the interval of the source, which is how soon one CVE is asked about again.
NVD_RETRY_MINUTES = 5
# A CVE is asked about again only while an item published within this time names it.
NVD_ACTIVE = timedelta(days=30)
# The longest wait before a CVE that is still named is asked about again.
NVD_MAX_WAIT = timedelta(days=30)


@dataclass
class NvdLookups:
    """How NVD is asked, and when it was asked last. One of these lives as long as the worker,
    so the pace holds from one cycle to the next.
    """

    # Sent in a request header. Kept out of what a log or an error could print.
    key: str | None = field(repr=False)
    # How many CVEs one cycle asks about: as many as NVD answers in thirty seconds.
    per_cycle: int
    # Seconds from the start of one request to the start of the next.
    spacing: float
    # On the clock below, or nothing before the first request.
    last_request: float | None = None
    # The clock that only runs forward, in seconds, and the wait for a turn. A test sets
    # both, so that what it says of the pace depends on no real time.
    clock: Callable[[], float] = field(default=time.monotonic, repr=False)
    sleep: Callable[[float], Awaitable[object]] = field(default=asyncio.sleep, repr=False)

    @classmethod
    def with_key(cls, key: str | None) -> NvdLookups:
        requests = NVD_REQUESTS_WITH_KEY if key else NVD_REQUESTS
        return cls(key=key, per_cycle=requests, spacing=NVD_WINDOW_SECONDS / requests * NVD_MARGIN)

    async def wait_for_turn(self) -> None:
        """Wait until the next request may start, and take the turn."""
        if self.last_request is not None:
            wait = self.last_request + self.spacing - self.clock()
            if wait > 0:
                await self.sleep(wait)
        self.last_request = self.clock()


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
    # The same holds for the profile. How much it holds is said, and never what: a file under
    # another name reads as a profile of nothing, and this line is where that shows.
    ranking = Ranking(load_profile(settings.config_dir))
    log.info("profile loaded", **_size(ranking.profile))
    engine = create_database_engine(settings)
    key = settings.nvd_api_key.get_secret_value() if settings.nvd_api_key else None
    lookups = NvdLookups.with_key(key)
    retention = Retention()

    def cycle() -> Awaitable[None]:
        return run_cycle(
            engine,
            sources,
            now=datetime.now(UTC),
            lookups=lookups,
            ranking=ranking,
            retention=retention,
        )

    try:
        _keep(engine, sources)
        if once:
            await cycle()
            return
        heartbeat = asyncio.create_task(_beat(settings))
        try:
            reported: list[str] = []
            rejected: list[str] = []
            while True:
                if await _stopped_during(cycle(), stop):
                    break
                if await _stopped_during(asyncio.sleep(TICK_SECONDS), stop):
                    break
                reloaded = _reload(settings, sources, reported)
                if reloaded != sources:
                    _keep(engine, reloaded)
                sources = reloaded
                ranking.use(_reload_profile(settings, ranking.profile, rejected))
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


def _keep(engine: Engine, sources: Sequence[Source]) -> None:
    """Write down what a page may say of each source of the file, and forget the sources
    that left it. The dashboard never reads the file: what it shows of a source is here.
    """
    with engine.begin() as connection:
        keep_sources(connection, sources)


def _count(sources: Sequence[Source]) -> dict[str, int]:
    return {"total": len(sources), "enabled": sum(source.enabled for source in sources)}


def _reload_profile(settings: Settings, current: Profile, reported: list[str]) -> Profile:
    """Read the profile again. A file that is rejected leaves the worker on what it has."""
    try:
        profile = load_profile(settings.config_dir)
    except ProfileError as error:
        # Said once, not on every turn of the loop. The problems name places in the file and
        # repeat nothing of it.
        if error.problems != reported:
            reported[:] = error.problems
            log.error("profile rejected", file=str(error.path), problems=error.problems)
        return current
    reported.clear()
    if profile != current:
        log.info("profile reloaded", **_size(profile))
    return profile


def _size(profile: Profile) -> dict[str, int]:
    return {"products": len(profile.products), "muted_keywords": len(profile.muted_keywords)}


class Ranking:
    """What the worker keeps about scoring: the profile it read last, and what the last pass
    over every item was made with.
    """

    def __init__(self, profile: Profile) -> None:
        self.profile = profile
        self._scorer = Scorer(profile)
        # The tier of each source at the last pass over every item. Nothing before the first
        # such pass of this process, and after a pass that failed: every item is then due.
        # A release can change the rules, and a start of the worker is when that shows.
        self._tiers: dict[str, int] | None = None

    def use(self, profile: Profile) -> None:
        """Score with this profile from now on. Another profile than before makes every item
        due again.
        """
        if profile != self.profile:
            self.profile, self._scorer, self._tiers = profile, Scorer(profile), None

    def score(
        self,
        engine: Engine,
        sources: Sequence[Source],
        *,
        now: datetime,
        fresh_signals: bool,
        cves: Collection[str],
    ) -> None:
        """Score what a cycle can have changed: the items it stored, which were first seen at
        `now`, and the items that name one of `cves`. Every item where the cycle read a
        catalog of vulnerability data anew, or where the tiers are not what they were.

        A failure is logged here, never raised, and made up for with the next cycle.
        """
        tiers = {source.id: source.tier for source in sources}
        all_items = fresh_signals or tiers != self._tiers
        try:
            with engine.begin() as connection:
                # In one transaction with the scores: a pass is kept whole or not at all.
                if all_items:
                    clustered = assign_clusters(connection)
                    done = score_all(connection, self._scorer, tiers)
                else:
                    clustered = assign_clusters(connection, since=now)
                    done = score_some(connection, self._scorer, tiers, since=now, cves=cves)
        except Exception as error:
            # Where it happened and what kind of error it was, and not what it said: the
            # message of an error can hold what it was about, and a statement that failed
            # holds the row. Both name the operator's products here.
            self._tiers = None
            log.error("scoring failed", error=type(error).__name__, at=_where(error))
            return
        self._tiers = tiers
        if done.scored:
            log.info(
                "items scored",
                scored=done.scored,
                changed=done.changed,
                clustered=clustered,
                all_items=all_items,
            )


class Retention:
    """When the worker last deleted the items that are too old to keep. One of these lives
    as long as the worker, so the pass is made once a day and not with every cycle.
    """

    def __init__(self) -> None:
        # Nothing before the first pass of this process: a start of the worker makes one.
        self._last: datetime | None = None

    def run(self, engine: Engine, *, now: datetime) -> None:
        """Delete the items that are too old to keep at `now`, unless that was done within
        the last day.

        A failure is logged here, never raised, and the next cycle tries again.
        """
        if self._last is not None and now - self._last < RETENTION_EVERY:
            return
        try:
            # In one transaction: a pass is kept whole or not at all.
            with engine.begin() as connection:
                deleted = delete_old(connection, now=now)
        except Exception as error:
            # As with scoring: where it happened and what kind of error it was, and not
            # what it said. A statement that failed holds a row.
            log.error("deleting old items failed", error=type(error).__name__, at=_where(error))
            return
        self._last = now
        log.info("old items deleted", deleted=deleted)


def _where(error: BaseException) -> str:
    """The place in the code where an error was raised, as `file.py:12 in function`."""
    frames = traceback.extract_tb(error.__traceback__)
    if not frames:
        return "unknown"
    return f"{Path(frames[-1].filename).name}:{frames[-1].lineno} in {frames[-1].name}"


async def run_cycle(
    engine: Engine,
    sources: Sequence[Source],
    *,
    now: datetime,
    lookups: NvdLookups | None = None,
    ranking: Ranking | None = None,
    retention: Retention | None = None,
) -> None:
    """Poll every enabled source that is due at `now`, a few at a time.

    The sources whose document is large come after those, one by one: see POLLED_ALONE. Then
    the items that are too old to keep are deleted, once a day, and the items are scored,
    both when no fetch is in flight that the work could hold up. Last of all NVD is asked
    about the CVEs that items name, the items of this cycle among them, and the items that
    name a CVE it answered about are scored once more.
    `lookups` is what the worker keeps about its questions to NVD; without it they start
    anew. `ranking` is what it keeps about scoring; without it nothing is scored.
    `retention` is what it keeps about deleting; without it nothing is deleted.
    """
    with engine.connect() as connection:
        states = load_source_states(connection)
    limit = asyncio.Semaphore(MAX_CONCURRENT)

    async def poll_in_turn(source: Source) -> bool:
        async with limit:
            return await poll(engine, source, states.get(source.id), now=now)

    due = [source for source in sources if source.enabled and _is_due(states.get(source.id), now)]
    apart = POLLED_ALONE | {LOOKUP_ADAPTER}
    together = [source for source in due if source.adapter not in apart]
    read = await asyncio.gather(*(poll_in_turn(source) for source in together))
    # A catalog of vulnerability data that was read anew can change the score of any item.
    fresh_signals = any(
        fresh and source.kind == "signals" for source, fresh in zip(together, read, strict=True)
    )
    for source in due:
        if source.adapter in POLLED_ALONE:
            fresh = await poll(engine, source, states.get(source.id), now=now)
            fresh_signals = fresh_signals or (fresh and source.kind == "signals")
    # Before the items are scored, so that none is scored that goes, and before NVD is
    # asked, so that it is not asked about a CVE whose last item goes.
    if retention is not None:
        retention.run(engine, now=now)
    # Before NVD is asked: its questions take half a minute, and a new item should not be
    # without a score for that long.
    if ranking is not None:
        ranking.score(engine, sources, now=now, fresh_signals=fresh_signals, cves=())
    found: list[str] = []
    for source in due:
        if source.adapter == LOOKUP_ADAPTER:
            lookups = lookups or NvdLookups.with_key(None)
            found += await look_up(engine, source, states.get(source.id), lookups, now=now)
    if ranking is not None and found:
        ranking.score(engine, sources, now=now, fresh_signals=False, cves=found)


def _is_due(state: SourceState | None, now: datetime) -> bool:
    return state is None or state.next_poll_at is None or state.next_poll_at <= now


async def poll(engine: Engine, source: Source, state: SourceState | None, *, now: datetime) -> bool:
    """Poll one source and remember how it went, and say whether it gave something to store:
    not when it failed, and not when it had not changed. A failure is recorded here, never
    raised.
    """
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
        return False
    except Exception:
        # One source must not stop the others, whatever went wrong with it.
        log.exception("source failed unexpectedly", source=source.id)
        _record_failure(engine, source, previous, "unexpected error", now)
        return False
    not_modified = isinstance(fetched, NotModified)
    # The source is named by its id. Its address can carry a token, and is never logged.
    log.info("source polled", source=source.id, **counts, not_modified=not_modified)
    return not not_modified


def _save_nothing(_connection: Connection) -> dict[str, int | str]:
    """For a source that has not changed since it was last read: there is nothing to count."""
    return {}


async def look_up(
    engine: Engine,
    source: Source,
    state: SourceState | None,
    lookups: NvdLookups,
    *,
    now: datetime,
) -> list[str]:
    """Ask NVD about the CVEs that are due, as many as one cycle may, and give the CVEs whose
    record was stored. A failure is recorded here, never raised.

    Each answer is saved by itself, with the note that NVD was asked, so what was found
    before a failure stays. A failure ends the questions of this cycle and pauses them. The
    CVE it happened with is set aside as if it had been asked about: whether the fault lies
    with NVD or with that one CVE cannot be told, and a CVE that fails every time must not
    stand in front of all the others for ever.
    """
    previous = state or SourceState(source_id=source.id, consecutive_failures=0)
    with engine.connect() as connection:
        due, waiting = due_nvd_lookups(
            connection, now=now, active_since=now - NVD_ACTIVE, limit=lookups.per_cycle
        )
    if not due:
        return []
    headers = {"apiKey": lookups.key} if lookups.key else None
    found: list[str] = []
    unknown = 0
    asking = due[0]
    try:
        for cve in due:
            asking = cve
            await lookups.wait_for_turn()
            # No validators: NVD sends none, so there is nothing to compare a later answer with.
            fetched = await fetch(_lookup_address(str(source.url), cve.cve_id), headers=headers)
            if _read_answer(engine, source, cve, fetched, now) is None:
                unknown += 1
            else:
                found.append(cve.cve_id)
    except SOURCE_ERRORS as error:
        _set_aside(engine, source, asking, now)
        _record_failure(
            engine,
            source,
            previous,
            str(error),
            now,
            first_wait=NVD_RETRY_MINUTES,
            asked=len(found) + unknown,
            found=len(found),
        )
        return found
    except Exception:
        log.exception("source failed unexpectedly", source=source.id)
        _set_aside(engine, source, asking, now)
        _record_failure(
            engine, source, previous, "unexpected error", now, first_wait=NVD_RETRY_MINUTES
        )
        return found
    with engine.begin() as connection:
        save_source_state(
            connection,
            SourceState(
                source_id=source.id,
                etag=None,
                last_modified=None,
                last_success_at=now,
                consecutive_failures=0,
                # Due again with the next cycle: the interval of this source is not how often
                # NVD is asked, but how soon it is asked about the same CVE again.
                next_poll_at=now,
                kind=source.kind,
            ),
        )
    # The source is named by its id. Its address can carry a token, and is never logged.
    log.info(
        "source polled",
        source=source.id,
        asked=len(found) + unknown,
        found=len(found),
        unknown=unknown,
        left=waiting - len(found) - unknown,
    )
    return found


def _read_answer(
    engine: Engine,
    source: Source,
    cve: Due,
    fetched: Fetched | NotModified,
    now: datetime,
) -> nvd.Record | None:
    """Store what NVD answered about one CVE, and that it was asked. The record, or None when
    NVD has none.
    """
    if isinstance(fetched, NotModified):
        raise nvd.NvdError("the answer says nothing has changed, and nothing was sent to compare")
    record = nvd.parse(fetched.body, cve.cve_id)
    # The age of a CVE counts from the day it was published, or, as long as NVD gives none,
    # from the first time it was asked about.
    known_since = (record.published_at if record else None) or cve.first_asked_at or now
    with engine.begin() as connection:
        if record is not None:
            save_nvd(connection, record)
        save_nvd_lookup(
            connection,
            cve.cve_id,
            now=now,
            next_ask_at=next_ask(now, known_since, source.poll_minutes),
        )
    return record


def _set_aside(engine: Engine, source: Source, cve: Due, now: datetime) -> None:
    """Note a CVE whose lookup failed as asked about, so that the next attempt starts with
    another. It is asked about again like a CVE that NVD does not know yet.
    """
    with engine.begin() as connection:
        save_nvd_lookup(
            connection,
            cve.cve_id,
            now=now,
            next_ask_at=next_ask(now, cve.first_asked_at or now, source.poll_minutes),
        )


def next_ask(now: datetime, known_since: datetime, least_minutes: int) -> datetime:
    """When NVD is asked about a CVE again: after half its age. A record changes most in its
    first days, when the vendor and NVD add to it, and hardly at all after months. Not sooner
    than the interval of the source, and not later than thirty days.
    """
    # A date in the future gives an age below nothing, and with it the least wait.
    age = now - known_since
    return now + min(max(age / 2, timedelta(minutes=least_minutes)), NVD_MAX_WAIT)


def _lookup_address(address: str, cve_id: str) -> str:
    """The registry address with the question about one CVE added to what it already asks."""
    parts = urlsplit(address)
    query = [*parse_qsl(parts.query, keep_blank_values=True), ("cveId", cve_id)]
    return urlunsplit(parts._replace(query=urlencode(query), fragment=""))


def _record_failure(
    engine: Engine,
    source: Source,
    previous: SourceState,
    reason: str,
    now: datetime,
    *,
    first_wait: int | None = None,
    **counts: int,
) -> None:
    """Remember that a source failed, and say so. `first_wait` is the wait after one failure,
    in minutes, where it is not the interval of the source; `counts` go into the log line.
    """
    failures = previous.consecutive_failures + 1
    wait = retry_minutes(first_wait or source.poll_minutes, failures)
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
                # For the dashboard, which has no log to read. The log has it whole.
                last_failure=reason[:REASON_LENGTH],
            ),
        )
    log.warning(
        "source failed",
        source=source.id,
        reason=reason,
        failures=failures,
        retry_minutes=wait,
        **counts,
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
