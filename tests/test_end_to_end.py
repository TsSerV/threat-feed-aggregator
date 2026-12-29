"""One entry, followed from a feed to the page, through the commands an operator runs.

Only the network is replaced. Everything else is the real thing: the sources file, the
commands, the database file and the pages.
"""

import asyncio
import gzip
import json
import re
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from pathlib import Path

import httpx
import pytest
from sqlalchemy import select

from threat_feed_aggregator import web, worker
from threat_feed_aggregator.cli import main
from threat_feed_aggregator.database import create_database_engine
from threat_feed_aggregator.fetcher import Fetched, NotModified
from threat_feed_aggregator.models import Item
from threat_feed_aggregator.settings import load_settings

FIXTURES = Path(__file__).parent / "fixtures"

SOURCES = """\
- id: example-news
  adapter: rss
  url: https://news.example/feed
  category: news
"""

# The three sources of vulnerability data, each with its own adapter, in front of the feed
# whose CVEs they are about: the order of the work is the worker's, not the file's.
SOURCES_WITH_SIGNALS = (
    """\
- id: nvd
  adapter: nvd_api
  url: https://nvd.example/rest/json/cves/2.0
  category: vuln-data
- id: first-epss
  adapter: epss_csv
  url: https://epss.example/epss_scores-current.csv.gz
  category: vuln-data
- id: cisa-kev
  adapter: kev_json
  url: https://kev.example/known_exploited_vulnerabilities.json
  category: vuln-data
"""
    + SOURCES
)

# A made-up stack of one product, the one that the feed below writes about.
PROFILE = """\
products:
  - name: Email Security Gateway
    aliases: [Barracuda]
"""

# In the three fixtures: in the catalog of CISA, with a score of FIRST and a record at NVD.
KNOWN = "CVE-2026-151754"
# In none of them, and NVD answers that it has no such record.
UNKNOWN = "CVE-2026-9999999"
# The shape of a key of NVD, and plain enough that no scanner for secrets takes it for one.
KEY = "11111111-2222-4333-8444-555555555555"


def entry(now: datetime, title: str, link: str, description: str, hours_ago: float) -> str:
    date = format_datetime(now - timedelta(hours=hours_ago))
    return (
        f"<item><title>{title}</title><link>{link}</link>"
        f"<description><![CDATA[{description}]]></description><pubDate>{date}</pubDate></item>"
    )


def rss(*entries: str) -> bytes:
    return f'<rss version="2.0"><channel>{"".join(entries)}</channel></rss>'.encode()


def feed(now: datetime) -> bytes:
    return rss(
        entry(
            now,
            "Attackers exploit a flaw in Example Server",
            "https://News.Example/2026/flaw?utm_source=rss#comments",
            "<p>A <b>critical</b> flaw is exploited in the wild.</p><script>alert(1)</script>",
            hours_ago=2,
        ),
        entry(now, "An older story", "https://news.example/2026/older", "From this morning.", 9),
        entry(now, "Last week's story", "https://news.example/2026/last-week", "Old news.", 168),
        entry(now, "A link into someone's network", "https://192.168.1.1/admin", "No article.", 1),
        entry(now, "Not https", "http://news.example/2026/plain", "Left out.", 1),
    )


def feed_that_names_cves(now: datetime) -> bytes:
    return rss(
        entry(
            now,
            f"Attackers exploit {KNOWN} in Barracuda gateways",
            "https://news.example/2026/barracuda",
            "<p>A command injection (<b>CWE-78</b>). Patch now.</p>",
            hours_ago=2,
        ),
        # Named in the text alone, the unknown one first, in lower case and with the hyphen
        # that does not break a line, as a page that was typeset writes it.
        entry(
            now,
            "Patch round-up",
            "https://news.example/2026/round-up",
            f"<p>Fixes for cve\u20112026\u20119999999 and for <code>{KNOWN}</code>.</p>",
            hours_ago=5,
        ),
        entry(now, "A story without a CVE", "https://news.example/2026/plain", "No id.", 6),
    )


def get(path: str) -> httpx.Response:
    app = web.create_app(load_settings())

    async def ask() -> httpx.Response:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://127.0.0.1:8000"
        ) as client:
            return await client.get(path)

    try:
        return asyncio.run(ask())
    finally:
        app.state.engine.dispose()


def page(path: str = "/") -> str:
    return get(path).text


def without_its_moment(html: str) -> str:
    """A page of Today without the one thing that differs each time it is made: the moment
    that its form to mark the day as read carries.
    """
    return re.sub(r'(action="/today/read\?at=)[0-9]+', r"\1", html)


def rated() -> dict[str, tuple[int, str, list[str]]]:
    """What each stored item scores, by its title."""
    engine = create_database_engine(load_settings())
    try:
        with engine.connect() as connection:
            rows = connection.execute(select(Item.title, Item.score, Item.band, Item.reasons))
            return {row.title: (row.score, row.band, row.reasons) for row in rows}
    finally:
        engine.dispose()


def card(html: str, cve_id: str) -> str:
    """What the list of vulnerabilities says about one CVE."""
    start = html.index(f'<h2 class="cve-title"><a href="/vulnerabilities/{cve_id}">')
    end = html.find('<li class="cve">', start)
    return html[start:] if end == -1 else html[start:end]


def test_an_entry_goes_from_the_feed_to_the_page(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = tmp_path / "config"
    config.mkdir()
    (config / "sources.yaml").write_text(SOURCES)
    monkeypatch.setenv("TFA_CONFIG_DIR", str(config))
    asked: list[str | None] = []

    async def fetch(
        url: str, *, etag: str | None = None, last_modified: str | None = None, **_limits: object
    ) -> Fetched | NotModified:
        assert url == "https://news.example/feed"
        asked.append(etag)
        if etag == '"v1"':
            return NotModified()
        return Fetched(
            body=feed(datetime.now(UTC)), etag='"v1"', last_modified=None, content_type=None
        )

    monkeypatch.setattr(worker, "fetch", fetch)

    # Before anything has run, the page says what to expect.
    assert main(["migrate"]) == 0
    assert "No source has been read yet." in page()

    assert main(["worker", "--once"]) == 0

    html = page()
    # The two stories of the last 24 hours, the newer one first, each cleaned on the way.
    first = html.index("Attackers exploit a flaw in Example Server")
    second = html.index("An older story")
    assert first < second
    assert (
        '<a href="https://news.example/2026/flaw" target="_blank" rel="noopener noreferrer">'
        in html
    )
    assert '<p class="item-excerpt">A critical flaw is exploited in the wild.</p>' in html
    assert '<span class="item-host">news.example</span> · example-news · news · ' in html
    assert ">2 h ago</time>" in html
    assert "2 items from the last 24 hours." in html
    # Left out: too old for today, a link into a private network, and a link that is not https.
    for absent in ("Last week", "192.168.1.1", "Not https", "alert(1)", "utm_source"):
        assert absent not in html

    lines = [json.loads(line) for line in capsys.readouterr().err.splitlines()]
    [polled] = [line for line in lines if line["event"] == "source polled"]
    assert (polled["source"], polled["read"], polled["dropped"], polled["new"]) == (
        "example-news",
        5,
        2,
        3,
    )

    # A second round is not due yet, so it asks nothing and changes nothing.
    assert main(["worker", "--once"]) == 0
    assert asked == [None]
    assert without_its_moment(page()) == without_its_moment(html)


def test_a_cve_goes_from_a_feed_to_a_card_with_its_three_signals(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = tmp_path / "config"
    config.mkdir()
    (config / "sources.yaml").write_text(SOURCES_WITH_SIGNALS)
    (config / "profile.yaml").write_text(PROFILE)
    monkeypatch.setenv("TFA_CONFIG_DIR", str(config))
    # With a key the second question to NVD waits two thirds of a second, and not seven.
    monkeypatch.setenv("TFA_NVD_API_KEY", KEY)
    news = "https://news.example/feed"
    catalog = "https://kev.example/known_exploited_vulnerabilities.json"
    scores = "https://epss.example/epss_scores-current.csv.gz"
    record = "https://nvd.example/rest/json/cves/2.0?cveId="
    # What each address answers: the files as CISA, FIRST and NVD sent them.
    answers = {
        news: lambda: feed_that_names_cves(datetime.now(UTC)),
        catalog: (FIXTURES / "kev" / "catalog.json").read_bytes,
        scores: lambda: gzip.compress((FIXTURES / "epss" / "scores.csv").read_bytes()),
        record + KNOWN: (FIXTURES / "nvd" / f"{KNOWN}.json").read_bytes,
        record + UNKNOWN: (FIXTURES / "nvd" / f"{UNKNOWN}.json").read_bytes,
    }
    asked: list[tuple[str, Mapping[str, str] | None]] = []

    async def fetch(
        url: str, *, headers: Mapping[str, str] | None = None, **_options: object
    ) -> Fetched | NotModified:
        asked.append((url, headers))
        return Fetched(body=answers[url](), etag=None, last_modified=None, content_type=None)

    monkeypatch.setattr(worker, "fetch", fetch)

    assert main(["migrate"]) == 0
    assert main(["worker", "--once"]) == 0

    # One round is enough. The feed and the catalog come first, then the scores, alone, and
    # NVD last, about the CVEs that the feed named in this same round, the newest mention
    # first. The key goes to NVD and to nobody else.
    assert sorted(asked[:2]) == [(catalog, None), (news, None)]
    assert asked[2:] == [
        (scores, None),
        (record + KNOWN, {"apiKey": KEY}),
        (record + UNKNOWN, {"apiKey": KEY}),
    ]

    # Today: the CVEs of an item lead to their pages. The one that is known to be exploited
    # is marked and comes first, though the item names it second.
    exploited = (
        f'<a class="chip chip-kev" href="/vulnerabilities/{KNOWN}">'
        f'{KNOWN} <span class="chip-mark">KEV</span></a>'
    )
    plain = f'<a class="chip" href="/vulnerabilities/{UNKNOWN}">{UNKNOWN}</a>'
    today = page()
    assert f'<p class="chips">{exploited}</p>' in today
    assert f'<p class="chips">{exploited} {plain}</p>' in today
    assert today.count('<p class="chips">') == 2
    # And the weakness that the first one names is its tag, which leads to the Feed view of
    # the items that have it.
    assert '<p class="tags"><a class="tag" href="/feed?tag=CWE-78">CWE-78</a></p>' in today
    assert today.count('<p class="tags">') == 1
    tagged = page("/feed?tag=CWE-78")
    assert tagged.count('class="item-title"') == 1
    assert f"Attackers exploit {KNOWN} in Barracuda gateways" in tagged
    # The Feed view has every item of the round, and finds one by words of its title.
    assert page("/feed").count('class="item-title"') == 3
    found = page("/feed?q=ROUND-UP+patch")
    assert found.count('class="item-title"') == 1
    assert "Patch round-up" in found

    # Vulnerabilities: both CVEs, the one named last first, each with what is known about it.
    listed = page("/vulnerabilities")
    assert "2 CVEs named in the last 7 days." in listed
    assert listed.index(f">{KNOWN}</a></h2>") < listed.index(f">{UNKNOWN}</a></h2>")
    signals = (
        '<p class="cve-name">Barracuda Email Security Gateway OS Command Injection'
        " Vulnerability</p>",
        '<p class="cve-kev"><strong class="kev">Known exploited</strong> · in CISA KEV since'
        ' <time datetime="2026-12-17">2026-12-17</time></p>',
        '<p class="cve-epss">EPSS 2.2% · 84th percentile</p>',
        '<p class="cve-cvss">CVSS 9.8 critical · v3.1 · NVD</p>',
    )
    known = card(listed, KNOWN)
    for line in signals:
        assert line in known
    assert "2 items · last named" in known
    assert "Attackers exploit" in known
    assert "Patch round-up" in known
    # Nothing is said about a CVE that none of the three knows.
    unknown = card(listed, UNKNOWN)
    for name in ("cve-name", "cve-kev", "cve-epss", "cve-cvss", "Attackers exploit"):
        assert name not in unknown
    assert "1 item · last named" in unknown
    assert "Patch round-up" in unknown

    # The page of the CVE: the same, and what NVD says about it beyond the score.
    detail = page(f"/vulnerabilities/{KNOWN}")
    for line in signals:
        assert line in detail
    assert '<p class="cve-description">Improper neutralization of special elements' in detail
    assert (
        '<p class="cve-facts">Published <time datetime="2026-12-16">2026-12-16</time> · '
        '<span class="cve-vector">CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H</span></p>'
    ) in detail
    assert "2 items name it." in detail
    assert detail.index("Attackers exploit") < detail.index("Patch round-up")
    # A CVE that an item names has a page whatever is known about it. One that only the
    # catalog names has none.
    bare = get(f"/vulnerabilities/{UNKNOWN}")
    assert bare.status_code == 200
    assert "1 item names it." in bare.text
    for name in ("cve-name", "cve-kev", "cve-epss", "cve-cvss", "cve-description", "cve-facts"):
        assert name not in bare.text
    assert get("/vulnerabilities/CVE-2019-8394").status_code == 404

    # The log says what each source gave, and the key is in no line of it and on no page.
    log = capsys.readouterr().err
    polled = {
        line["source"]: line
        for line in map(json.loads, log.splitlines())
        if line["event"] == "source polled"
    }
    assert list(polled)[2:] == ["first-epss", "nvd"]
    assert {key: polled["example-news"][key] for key in ("read", "dropped", "new")} == {
        "read": 3,
        "dropped": 0,
        "new": 3,
    }
    assert {key: polled["cisa-kev"][key] for key in ("read", "skipped", "added")} == {
        "read": 9,
        "skipped": 0,
        "added": 9,
    }
    assert {key: polled["first-epss"][key] for key in ("read", "skipped", "score_date")} == {
        "read": 12,
        "skipped": 0,
        "score_date": "2026-12-18",
    }
    assert {key: polled["nvd"][key] for key in ("asked", "found", "unknown", "left")} == {
        "asked": 2,
        "found": 1,
        "unknown": 1,
        "left": 0,
    }
    for text in (log, today, listed, detail, bare.text):
        assert KEY not in text

    # The worker read the profile and scored the items of the round at its end, with what
    # the three sources had said by then. The stack is named in the title of one item, and a
    # CVE that both items name affects it by the words of its vendor in NVD's record.
    affects = [f"{KNOWN} affects Email Security Gateway", f"{KNOWN} in KEV", f"{KNOWN} CVSS 9.8"]
    assert rated() == {
        f"Attackers exploit {KNOWN} in Barracuda gateways": (
            40 + 40 + 30 + 10,
            "priority",
            ["stack: Email Security Gateway (title)", *affects],
        ),
        "Patch round-up": (40 + 30 + 10, "priority", affects),
        # News is in the feed whatever it scores.
        "A story without a CVE": (0, "feed", []),
    }
    # And Today shows it: the two priorities first, the higher score before the other, each
    # with its reasons, and the story that names nothing in the feed below them.
    assert (
        today.index('id="group-priority"')
        < today.index("Attackers exploit")
        < today.index("Patch round-up")
        < today.index('id="group-feed"')
        < today.index("A story without a CVE")
    )
    assert (
        '<p class="reasons"><span class="score">Score 80</span> '
        f'<span class="reason">{affects[0]}</span> <span class="reason">{affects[1]}</span> '
        f'<span class="reason">{affects[2]}</span></p>'
    ) in today
    assert '<span class="score">Score 120</span>' in today
    # The round-up names another CVE first, so it is a story of its own: the two that name
    # the same CVE are two rows, and neither is listed under the other.
    assert 'class="also"' not in today
    assert today.count('class="item-title"') == 3
    assert today.count('<p class="reasons">') == 2
    lines = [json.loads(line) for line in log.splitlines()]
    [profile] = [line for line in lines if line["event"] == "profile loaded"]
    assert (profile["products"], profile["muted_keywords"]) == (1, 0)
    # Twice in this round: when the items were stored, with what KEV and EPSS say, and when
    # NVD had answered, for what its record adds.
    passes = [line for line in lines if line["event"] == "items scored"]
    assert [(line["scored"], line["changed"], line["all_items"]) for line in passes] == [
        (3, 2, True),
        (3, 2, False),
    ]
    # What was scored is in the database, for the dashboard. The log has none of the stack.
    assert "Security Gateway" not in log
    assert "Barracuda" not in log

    # A second round has nothing that is due: it asks nobody and changes no page.
    before = rated()
    assert main(["worker", "--once"]) == 0
    assert len(asked) == 5
    assert page("/vulnerabilities") == listed
    assert page(f"/vulnerabilities/{KNOWN}") == detail
    assert rated() == before
