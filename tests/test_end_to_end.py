"""What an operator does, followed through the commands an operator runs: an entry from a
feed to the page, a password from the command that hashes it to a dashboard behind the
login, and a stranger from the example files as they ship to the state of every source.

Only the network is replaced. Everything else is the real thing: the sources file, the
profile, the commands, the database file and the pages.
"""

import asyncio
import getpass
import gzip
import hashlib
import io
import json
import re
import shutil
import sys
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from html import unescape
from pathlib import Path

import httpx
import pytest
import yaml
from sqlalchemy import select

from threat_feed_aggregator import web, worker
from threat_feed_aggregator.cli import main
from threat_feed_aggregator.database import create_database_engine
from threat_feed_aggregator.fetcher import Fetched, FetchError, NotModified
from threat_feed_aggregator.models import Item, LoginSession
from threat_feed_aggregator.settings import load_settings

FIXTURES = Path(__file__).parent / "fixtures"
# The two files that the quick start copies, as the repository ships them.
EXAMPLES = Path(__file__).parent.parent / "config.example"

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

# The same sources, and the bulletins of a vendor about its own products.
SOURCES_WITH_A_VENDOR = (
    SOURCES_WITH_SIGNALS
    + """\
- id: vendor-bulletins
  adapter: rss
  url: https://vendor.example/bulletins
  category: vendor
  tier: 1
"""
)

# A made-up stack of two products. The first goes by names of the operator's own, which the
# record of NVD does not have: a CVE affects it by the name that NVD files it under, and by
# no word of the record or of an article.
STACK = """\
products:
  - name: Mail Appliance
    aliases: [mailgate]
    cpe: [barracuda:email_security_gateway_300_firmware]
  - name: Terraform
muted_keywords: [webinar]
"""

# In the three fixtures: in the catalog of CISA, with a score of FIRST and a record at NVD.
KNOWN = "CVE-2026-151754"
# In none of them, and NVD answers that it has no such record.
UNKNOWN = "CVE-2026-9999999"
# The shape of a key of NVD, and plain enough that no scanner for secrets takes it for one.
KEY = "11111111-2222-4333-8444-555555555555"
# The passwords of an operator, made up for the tests: the first, and the one that takes its
# place.
PHRASE = "a phrase that only the operator knows"
NEW_PHRASE = "another phrase, after the first got out"


@pytest.fixture(autouse=True)
def without_a_login(monkeypatch: pytest.MonkeyPatch) -> None:
    """The dashboard as the quick start has it: `.env.example` switches the login off."""
    monkeypatch.setenv("TFA_AUTH_MODE", "none")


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


def bulletins(now: datetime) -> bytes:
    return rss(
        entry(
            now,
            f"Mail Appliance: update for {KNOWN}",
            "https://vendor.example/bulletins/mail-appliance",
            "<p>The mailgate series before 9.4.0 is affected. A command injection (CWE-78).</p>",
            hours_ago=3,
        ),
        entry(
            now,
            "Update for a product nobody here runs",
            "https://vendor.example/bulletins/display",
            "Firmware 2.1 fixes a display issue.",
            hours_ago=1,
        ),
    )


def news_about_the_stack(now: datetime) -> bytes:
    return rss(
        # About the CVE of the bulletin, and without a word that the profile has.
        entry(
            now,
            f"Attackers exploit {KNOWN} in the wild",
            "https://news.example/2026/exploited",
            "Seen since November.",
            hours_ago=2,
        ),
        entry(
            now,
            "Terraform 2.0 is out",
            "https://news.example/2026/terraform",
            "A release with breaking changes.",
            hours_ago=4,
        ),
        entry(
            now,
            "Webinar: Terraform in production",
            "https://news.example/2026/webinar",
            "Register today.",
            hours_ago=5,
        ),
        entry(
            now,
            "Lessons learned from a week without mail",
            "https://news.example/2026/lessons",
            "What went wrong, hour by hour.",
            hours_ago=6,
        ),
        entry(now, "A quiet story", "https://news.example/2026/quiet", "Nothing of note.", 7),
        # Still in the feed after most of a year, and too old to keep.
        entry(now, "From the archive", "https://news.example/2026/archive", "Old.", 200 * 24),
    )


def ask(
    method: str,
    path: str,
    headers: Mapping[str, str] | None = None,
    form: Mapping[str, str] | None = None,
) -> httpx.Response:
    """Ask the dashboard, started anew for every request, as after a restart: what holds
    from one request to the next is in the database or in the browser.
    """
    app = web.create_app(load_settings())

    async def send() -> httpx.Response:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://127.0.0.1:8000"
        ) as client:
            return await client.request(method, path, headers=headers, data=form)

    try:
        return asyncio.run(send())
    finally:
        web.close(app)


def get(path: str, session: str | None = None) -> httpx.Response:
    """Ask for a page, with the cookie of a session where the browser has one."""
    return ask("GET", path, {"cookie": session} if session else None)


def press(
    address: str, *, from_the_dashboard: bool = True, session: str | None = None
) -> httpx.Response:
    """Send the form of a button, as a browser does: with nothing but its address, with the
    word of the browser on whether a page of the dashboard sent it, and with the cookie of
    a session where the browser has one.
    """
    site = "same-origin" if from_the_dashboard else "cross-site"
    return ask("POST", address, {"sec-fetch-site": site} | ({"cookie": session} if session else {}))


def sign_in(password: str) -> httpx.Response:
    """Send the form of the login page, as a browser does."""
    return ask("POST", "/login", {"sec-fetch-site": "same-origin"}, {"password": password})


def session_of(answer: httpx.Response) -> str:
    """The cookie that an answer sets, as a browser sends it back: its name and its value."""
    return answer.headers["set-cookie"].split(";")[0]


def button(html: str, label: str) -> str:
    """The address that the button with this label sends its form to."""
    found = re.search(
        r'action="([^"]+)"><button type="submit" data-other="[^"]*" aria-label="'
        + re.escape(label)
        + '"',
        html,
    )
    assert found, label
    return unescape(found[1])


def row(html: str, title: str) -> str:
    """The row of the item with this title, from its opening tag to its end."""
    heading = html.index(f">{title}</a></h2>")
    start = html.rindex("<li ", 0, heading)
    return html[start : html.index("</li>", heading)]


def titles(html: str) -> list[str]:
    """The titles of the rows of a page, in its order."""
    return re.findall(r'<h2 class="item-title"><a [^>]*>([^<]*)</a></h2>', html)


def page(path: str = "/", session: str | None = None) -> str:
    return get(path, session).text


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


def test_an_entry_about_the_stack_goes_to_the_priority_group_with_its_reasons(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = tmp_path / "config"
    config.mkdir()
    (config / "sources.yaml").write_text(SOURCES_WITH_A_VENDOR)
    (config / "profile.yaml").write_text(STACK)
    monkeypatch.setenv("TFA_CONFIG_DIR", str(config))
    news = "https://news.example/feed"
    vendor = "https://vendor.example/bulletins"
    catalog = "https://kev.example/known_exploited_vulnerabilities.json"
    scores = "https://epss.example/epss_scores-current.csv.gz"
    record = "https://nvd.example/rest/json/cves/2.0?cveId=" + KNOWN
    answers = {
        news: lambda: news_about_the_stack(datetime.now(UTC)),
        vendor: lambda: bulletins(datetime.now(UTC)),
        catalog: (FIXTURES / "kev" / "catalog.json").read_bytes,
        scores: lambda: gzip.compress((FIXTURES / "epss" / "scores.csv").read_bytes()),
        record: (FIXTURES / "nvd" / f"{KNOWN}.json").read_bytes,
    }
    asked: list[str] = []

    async def fetch(url: str, **_options: object) -> Fetched | NotModified:
        asked.append(url)
        return Fetched(body=answers[url](), etag=None, last_modified=None, content_type=None)

    monkeypatch.setattr(worker, "fetch", fetch)

    assert main(["migrate"]) == 0
    assert main(["worker", "--once"]) == 0

    assert sorted(asked[:3]) == [catalog, news, vendor]
    assert asked[3:] == [scores, record]

    # What each item scores, with the weights and the thresholds that the profile left at
    # their defaults.
    bulletin = f"Mail Appliance: update for {KNOWN}"
    exploited = f"Attackers exploit {KNOWN} in the wild"
    affects = f"{KNOWN} affects Mail Appliance"
    signals = [f"{KNOWN} in KEV", f"{KNOWN} CVSS 9.8"]
    named = "stack: Mail Appliance (title and excerpt)"
    assert rated() == {
        # The name in the title, the alias in the excerpt, a CVE that affects the product
        # and is exploited and critical, from a source that speaks officially.
        bulletin: (
            40 + 20 + 40 + 30 + 10 + 10,
            "priority",
            [named, affects, *signals, "official source"],
        ),
        # No name of the stack in it: the CVE it names affects the product, by the name
        # that NVD files the product under and the profile gives.
        exploited: (40 + 30 + 10, "priority", [affects, *signals]),
        "Terraform 2.0 is out": (40, "feed", ["stack: Terraform (title)"]),
        # A muted keyword takes more than the name gives, and the floor of news with it.
        "Webinar: Terraform in production": (
            40 - 100,
            "stored",
            ["stack: Terraform (title)", "muted: webinar"],
        ),
        # News is in the feed whatever it scores, and a post-mortem is one by its title.
        "Lessons learned from a week without mail": (10, "feed", ["post-mortem"]),
        "A quiet story": (0, "feed", []),
        # A bulletin has to earn its place, and being official is not enough.
        "Update for a product nobody here runs": (10, "stored", ["official source"]),
    }

    # The dashboard is given neither file of the operator: Compose mounts the configuration
    # into the worker alone. What a page says about the stack, it reads from the database.
    config.rename(tmp_path / "out-of-reach")

    # Today: the story about the stack stands in the Priority group, once. The bulletin
    # scores more, so it stands for the two items, and the article is listed under it.
    today = page()
    assert titles(today) == [
        bulletin,
        "Terraform 2.0 is out",
        "Lessons learned from a week without mail",
        "A quiet story",
    ]
    assert (
        today.index('id="group-priority"')
        < today.index(bulletin)
        < today.index('id="group-feed"')
        < today.index("Terraform 2.0 is out")
    )
    assert "5 items from the last 24 hours. 2 more score too low to be shown." in today
    assert '<span id="unread">5</span> unread' in today
    story = row(today, bulletin)
    assert (
        '<p class="reasons"><span class="score">Score 150</span> '
        f'<span class="reason">{named}</span> <span class="reason">{affects}</span> '
        f'<span class="reason">{signals[0]}</span> <span class="reason">{signals[1]}</span> '
        '<span class="reason">official source</span></p>'
    ) in story
    assert '<p class="tags"><a class="tag" href="/feed?tag=CWE-78">CWE-78</a></p>' in story
    assert (
        f'<p class="chips"><a class="chip chip-kev" href="/vulnerabilities/{KNOWN}">{KNOWN} '
        '<span class="chip-mark">KEV</span></a></p>'
    ) in story
    assert (
        '<p class="also">+1 source: <a href="https://news.example/2026/exploited" '
        f'target="_blank" rel="noopener noreferrer" title="{exploited}" '
        f'aria-label="news.example: {exploited}">news.example</a></p>'
    ) in story
    assert (
        '<p class="reasons"><span class="score">Score 40</span> '
        '<span class="reason">stack: Terraform (title)</span></p>'
    ) in row(today, "Terraform 2.0 is out")
    assert ('<a class="tag" href="/feed?tag=postmortem">postmortem</a>') in row(
        today, "Lessons learned from a week without mail"
    )
    assert '<p class="reasons">' not in row(today, "A quiet story")
    # Neither of the two that score too low is on the page, and the entry from the archive
    # is nowhere: it was not stored.
    for absent in ("Webinar", "nobody here runs", "From the archive"):
        assert absent not in today

    # The Feed view: what matches the stack, newest first, each item a row of its own.
    matching = page("/feed?stack=1")
    assert titles(matching) == [exploited, bulletin, "Terraform 2.0 is out"]
    assert "3 items. 1 more is below the feed threshold." in matching
    # The one below the threshold is listed when it is asked for, and its row says so.
    with_low = page("/feed?stack=1&low=1")
    assert titles(with_low) == [
        exploited,
        bulletin,
        "Terraform 2.0 is out",
        "Webinar: Terraform in production",
    ]
    assert " · below the feed threshold</p>" in row(with_low, "Webinar: Terraform in production")
    assert "below the feed threshold" not in row(with_low, "Terraform 2.0 is out")
    assert '<span class="reason">muted: webinar</span>' in with_low
    everything = page("/feed?low=1")
    assert len(titles(everything)) == 7
    assert "From the archive" not in everything

    # The reader marks one item as read and bookmarks another. A button is a form that is
    # sent with POST, and the answer leads back to the row.
    marked = press(button(today, "Mark read: Terraform 2.0 is out"))
    assert marked.status_code == 303
    assert re.fullmatch("/#item-[0-9a-f]{64}", marked.headers["location"])
    kept = press(button(today, f"Bookmark: {bulletin}"))
    assert kept.status_code == 303
    today = page()
    assert '<li class="item read" id="item-' in row(today, "Terraform 2.0 is out")
    assert '<li class="item bookmarked" id="item-' in row(today, bulletin)
    assert '<span id="unread">4</span> unread' in today
    assert titles(page("/feed?bookmarked=1")) == [bulletin]
    assert "Terraform 2.0 is out" not in titles(page("/feed?unread=1"))
    # A page of another site cannot press a button of the dashboard.
    refused = press(button(today, "Mark read: A quiet story"), from_the_dashboard=False)
    assert refused.status_code == 403
    assert '<span id="unread">4</span> unread' in page()

    # One button marks the day: the items that the page showed, the one under another
    # row among them, and not the two that it left out.
    day = re.search(r'action="(/today/read\?at=[0-9]+&amp;last=[0-9]+)"', today)
    assert day
    assert press(unescape(day[1])).status_code == 303
    today = page()
    assert 'class="day"' not in today
    # Every row is read now, and one of them is bookmarked too.
    assert today.count('<li class="item read') == 4
    assert today.count('<li class="item read bookmarked"') == 1
    left = page("/feed?unread=1")
    assert titles(left) == []
    assert ("Nothing above the feed threshold matches: 2 items score too low to be shown.") in left
    assert sorted(titles(page("/feed?unread=1&low=1"))) == [
        "Update for a product nobody here runs",
        "Webinar: Terraform in production",
    ]

    # The log says how much the profile holds and what each pass did, and nothing of the
    # stack: no name, no alias, no muted keyword.
    log = capsys.readouterr().err
    lines = [json.loads(line) for line in log.splitlines()]
    [profile] = [line for line in lines if line["event"] == "profile loaded"]
    assert (profile["products"], profile["muted_keywords"]) == (2, 1)
    polled = {line["source"]: line for line in lines if line["event"] == "source polled"}
    counts = ("read", "dropped", "old", "new")
    assert [polled["vendor-bulletins"][key] for key in counts] == [2, 0, 0, 2]
    assert [polled["example-news"][key] for key in counts] == [6, 0, 1, 5]
    # When the sources were read, with what KEV says, and when NVD had answered, for the
    # product its record names and for its score.
    passes = [line for line in lines if line["event"] == "items scored"]
    assert [
        (line["scored"], line["changed"], line["clustered"], line["all_items"]) for line in passes
    ] == [(7, 6, 2, True), (7, 2, 0, False)]
    [deleted] = [line for line in lines if line["event"] == "old items deleted"]
    assert deleted["deleted"] == 0
    for private in ("Terraform", "Mail Appliance", "mailgate", "webinar", "barracuda"):
        assert private not in log

    # The operator takes the profile away. The next start of the worker scores every item
    # anew, and the dashboard is a plain reader: nothing of a stack is found, so none of
    # these items is a priority, and what is known about a CVE still counts.
    (tmp_path / "out-of-reach").rename(config)
    (config / "profile.yaml").unlink()
    assert main(["worker", "--once"]) == 0

    # Nothing was due, so nobody was asked.
    assert len(asked) == 5
    assert rated() == {
        bulletin: (30 + 10 + 10, "feed", [*signals, "official source"]),
        exploited: (30 + 10, "feed", signals),
        "Terraform 2.0 is out": (0, "feed", []),
        "Webinar: Terraform in production": (0, "feed", []),
        "Lessons learned from a week without mail": (10, "feed", ["post-mortem"]),
        "A quiet story": (0, "feed", []),
        "Update for a product nobody here runs": (10, "stored", ["official source"]),
    }
    plain = page()
    assert 'id="group-priority"' not in plain
    assert 'id="group-feed"' not in plain
    # By score, and of equal scores the newer first. The bulletin still stands for its story.
    assert titles(plain) == [
        bulletin,
        "Lessons learned from a week without mail",
        "Terraform 2.0 is out",
        "Webinar: Terraform in production",
        "A quiet story",
    ]
    assert "6 items from the last 24 hours. 1 more scores too low to be shown." in plain
    # What the reader marked is kept, and the item that no page had shown is unread.
    assert '<span id="unread">1</span> unread' in plain
    assert '<li class="item" id="item-' in row(plain, "Webinar: Terraform in production")
    assert '<li class="item read bookmarked" id="item-' in row(plain, bulletin)
    log = capsys.readouterr().err
    lines = [json.loads(line) for line in log.splitlines()]
    [profile] = [line for line in lines if line["event"] == "profile loaded"]
    assert (profile["products"], profile["muted_keywords"]) == (0, 0)
    [again] = [line for line in lines if line["event"] == "items scored"]
    assert (again["scored"], again["changed"], again["all_items"]) == (7, 4, True)


def signed_in() -> list[str]:
    """What the database holds of the sessions: one value for each."""
    engine = create_database_engine(load_settings())
    try:
        with engine.connect() as connection:
            return list(connection.execute(select(LoginSession.id_hash)).scalars())
    finally:
        engine.dispose()


class Terminal(io.StringIO):
    """Standard input where someone sits at a keyboard."""

    def isatty(self) -> bool:
        return True


def test_an_operator_sets_a_password_and_reads_the_dashboard_behind_the_login(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = tmp_path / "config"
    config.mkdir()
    (config / "sources.yaml").write_text(SOURCES)
    monkeypatch.setenv("TFA_CONFIG_DIR", str(config))

    async def fetch(url: str, **_options: object) -> Fetched | NotModified:
        assert url == "https://news.example/feed"
        return Fetched(
            body=feed(datetime.now(UTC)), etag=None, last_modified=None, content_type=None
        )

    monkeypatch.setattr(worker, "fetch", fetch)
    story = "Attackers exploit a flaw in Example Server"

    # A copy whose `.env` says nothing about the login, as one from before there was a
    # login: the program asks for a password, and none is set.
    monkeypatch.delenv("TFA_AUTH_MODE")
    assert main(["migrate"]) == 0
    assert main(["worker", "--once"]) == 0

    # The dashboard runs and is locked: every page says how to go on, and nothing of what
    # is stored. It is healthy all the same, so the container is not started over and over.
    for path in ("/", "/feed", "/vulnerabilities", "/login"):
        locked = get(path)
        assert locked.status_code == 503
        assert "The dashboard is locked" in locked.text
        assert "docker compose run --rm web tfa hash-password" in locked.text
        assert "TFA_AUTH_MODE=none" in locked.text
        assert story not in locked.text
    assert get("/health").status_code == 200
    assert get("/static/app.css").status_code == 200

    # The operator runs the command that the page names and types a password, twice, at a
    # terminal that does not show it.
    typed = [PHRASE, PHRASE]
    asked: list[str] = []

    def answer(question: str) -> str:
        asked.append(question)
        return typed.pop(0)

    monkeypatch.setattr(getpass, "getpass", answer)
    monkeypatch.setattr(sys, "stdin", Terminal())
    capsys.readouterr()
    assert main(["hash-password"]) == 0
    printed = capsys.readouterr()
    assert asked == ["Password: ", "Again: "]
    # One line comes out, for `.env`: the name of the setting and the hash, in the single
    # quotes without which Compose would take the $ signs of a hash for variables.
    line = re.fullmatch(r"TFA_PASSWORD_HASH='(\$argon2id\$[^'\n]+)'\n", printed.out)
    assert line
    password_hash = line[1]
    assert PHRASE not in printed.out + printed.err
    # Into `.env` it goes, with the login switched on, and the dashboard is started again.
    # A role is given what stands between the quotes.
    monkeypatch.setenv("TFA_AUTH_MODE", "password")
    monkeypatch.setenv("TFA_PASSWORD_HASH", password_hash)

    # Every address leads to the login now, whether or not there is a page at it, and the
    # login page says nothing of what is stored.
    for path in ("/", "/feed", "/vulnerabilities", "/vulnerabilities/CVE-2026-1", "/nothing"):
        turned_away = get(path)
        assert (turned_away.status_code, turned_away.headers["location"]) == (303, "/login")
    login = get("/login")
    assert login.status_code == 200
    assert '<input type="password" id="password" name="password"' in login.text
    assert story not in login.text
    assert "set-cookie" not in login.headers

    # A wrong password opens nothing and says no more than that it is wrong.
    wrong = sign_in("not the phrase")
    assert wrong.status_code == 401
    assert "That is not the password." in wrong.text
    assert "set-cookie" not in wrong.headers
    # The right one starts a session and leads to Today.
    right = sign_in(PHRASE)
    assert (right.status_code, right.headers["location"]) == (303, "/")
    session = session_of(right)
    name, _, session_id = session.partition("=")
    assert name == "tfa_session"
    assert len(session_id) >= 43
    flags = right.headers["set-cookie"].lower()
    assert "httponly" in flags
    assert "samesite=strict" in flags

    # With the cookie of the session the pages are there, each with the way out.
    today = page("/", session)
    assert titles(today) == [story, "An older story"]
    assert '<form class="sign-out" method="post" action="/logout">' in today
    # The Feed view lists everything that is stored, the story of last week too.
    assert len(titles(page("/feed", session))) == 3
    assert get("/vulnerabilities", session).status_code == 200
    # Someone else's browser, which has no session, still gets the login.
    assert get("/").status_code == 303

    # A mark needs the session as a page does. Without it a button is told so with a page,
    # and not with a redirect, which the script of a page would take for a mark that is made.
    mark = button(today, f"Mark read: {story}")
    refused = press(mark)
    assert refused.status_code == 401
    assert "You are signed out" in refused.text
    assert "location" not in refused.headers
    assert '<span id="unread">2</span> unread' in page("/", session)
    # With it the mark is made, by a page of the dashboard and by no page of another site.
    assert press(mark, from_the_dashboard=False, session=session).status_code == 403
    made = press(mark, session=session)
    assert made.status_code == 303
    assert made.headers["location"].startswith("/#item-")
    today = page("/", session)
    assert '<li class="item read" id="item-' in row(today, story)
    assert '<span id="unread">1</span> unread' in today

    # Of the session the database holds the SHA-256 of its id. Neither the id, nor the
    # password, nor its hash is in any file of the data folder, so a backup signs nobody in.
    assert signed_in() == [hashlib.sha256(session_id.encode()).hexdigest()]
    files = [file for file in tmp_path.iterdir() if file.is_file()]
    assert "tfa.db" in {file.name for file in files}
    for file in files:
        held = file.read_bytes()
        for secret in (session_id, PHRASE, password_hash):
            assert secret.encode() not in held, file.name

    # Signing out ends the session: the browser is told to drop the cookie, and the cookie
    # opens nothing where someone kept it.
    out = ask("POST", "/logout", {"sec-fetch-site": "same-origin", "cookie": session})
    assert (out.status_code, out.headers["location"]) == (303, "/login")
    assert out.headers["set-cookie"].startswith('tfa_session="";')
    assert "max-age=0" in out.headers["set-cookie"].lower()
    assert get("/", session).status_code == 303
    assert press(mark.replace("/read", "/unread"), session=session).status_code == 401

    # Signed in again, the reader finds the mark as it was left: what is marked belongs to
    # the dashboard and not to a session.
    again = session_of(sign_in(PHRASE))
    assert again != session
    assert '<li class="item read" id="item-' in row(page("/", again), story)

    # The password got out, so the operator makes a new hash, this time from a pipe, and
    # starts the dashboard with it. The session from before the new password has ended, the
    # old password opens nothing, and the new one does.
    monkeypatch.setattr(sys, "stdin", io.StringIO(NEW_PHRASE + "\n"))
    log = capsys.readouterr().err
    assert main(["hash-password", "--stdin", "--bare"]) == 0
    new_hash = capsys.readouterr().out.removesuffix("\n")
    assert new_hash.startswith("$argon2id$")
    assert new_hash != password_hash
    monkeypatch.setenv("TFA_PASSWORD_HASH", new_hash)
    assert get("/", again).status_code == 303
    assert sign_in(PHRASE).status_code == 401
    newest = session_of(sign_in(NEW_PHRASE))
    assert get("/", newest).status_code == 200
    # A login clears away the sessions that have ended, so the table holds the one browser
    # that is signed in.
    assert signed_in() == [hashlib.sha256(newest.partition("=")[2].encode()).hexdigest()]

    # The operator switches the login off again, for a dashboard that only this machine
    # reaches: a plain reader, with the mark as it was, no login page and no way out to
    # press. A cookie that a browser still has does nothing.
    monkeypatch.setenv("TFA_AUTH_MODE", "none")
    plain = get("/", again)
    assert plain.status_code == 200
    assert '<li class="item read" id="item-' in row(plain.text, story)
    assert 'action="/logout"' not in plain.text
    assert get("/login").status_code == 404
    assert sign_in(NEW_PHRASE).status_code == 404
    assert press("/logout", session=again).status_code == 404

    # The log names what happened at the login, with the address it came from, and nothing
    # that was typed, no hash and no id of a session.
    log += capsys.readouterr().err
    events = [json.loads(line) for line in log.splitlines()]
    said = [(event["event"], event.get("client")) for event in events]
    assert said == [
        ("sign-in failed", "127.0.0.1"),
        ("signed in", "127.0.0.1"),
        ("signed out", None),
        ("signed in", "127.0.0.1"),
        ("sign-in failed", "127.0.0.1"),
        ("signed in", "127.0.0.1"),
    ]
    for secret in (PHRASE, NEW_PHRASE, "not the phrase", password_hash, new_hash, session_id):
        assert secret not in log
    assert again.partition("=")[2] not in log


def test_a_stranger_starts_from_the_example_files_and_reads_how_every_source_is_doing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # The copy that the quick start makes: the sources and the profile as they ship.
    config = tmp_path / "config"
    shutil.copytree(EXAMPLES, config)
    monkeypatch.setenv("TFA_CONFIG_DIR", str(config))
    listed = yaml.safe_load((config / "sources.yaml").read_text())
    switched_on = {source["url"]: source for source in listed if source["enabled"]}
    assert (len(listed), len(switched_on)) == (25, 12)
    records = next(source["url"] for source in listed if source["adapter"] == "nvd_api")
    # One of the news sites does not answer this evening.
    down = "the-record"
    # What a feed says, so that the example profile has something to find: a product of it
    # in two titles, and in a third a CVE that CISA knows to be exploited.
    says = {
        "kubernetes-cves": "A flaw in Kubernetes lets a pod read the secrets of its node",
        "hashicorp-security": "Terraform writes a token of its provider into the state",
        "aws-bulletins": f"A bulletin about {KNOWN}",
    }
    asked: list[str] = []

    async def fetch(url: str, **_options: object) -> Fetched | NotModified:
        asked.append(url)
        if url.startswith(records + "?"):
            body = (FIXTURES / "nvd" / f"{url.rpartition('=')[2]}.json").read_bytes()
            return Fetched(body=body, etag=None, last_modified=None, content_type=None)
        # An address that is switched off is not in this table, and asking it fails here.
        source = switched_on[url]
        name = source["id"]
        if name == down:
            raise FetchError("timed out")
        if source["adapter"] == "kev_json":
            body = (FIXTURES / "kev" / "catalog.json").read_bytes()
        elif source["adapter"] == "epss_csv":
            body = gzip.compress((FIXTURES / "epss" / "scores.csv").read_bytes())
        else:
            title = says.get(name, f"A report from {name}")
            link = f"https://{name}.example/2027/report"
            body = rss(entry(datetime.now(UTC), title, link, "What happened, in a few words.", 3))
        return Fetched(body=body, etag=None, last_modified=None, content_type=None)

    monkeypatch.setattr(worker, "fetch", fetch)

    assert main(["migrate"]) == 0
    assert main(["worker", "--once"]) == 0
    log = capsys.readouterr().err

    # Every source that is switched on was asked, NVD once about the one CVE that an
    # article names, and nothing that is switched off.
    assert sorted(asked) == sorted([*(set(switched_on) - {records}), f"{records}?cveId={KNOWN}"])

    # Today: the first articles. The news and the alerts of the two CERTs are there whatever
    # their score. An article of a vendor is there because the example profile finds a
    # product in it, or a CVE that is exploited, and the row says so.
    today = page()
    feeds = [
        source["id"]
        for source in switched_on.values()
        if source["adapter"] == "rss" and source["id"] != down
    ]
    assert len(feeds) == 8
    assert sorted(titles(today)) == sorted(
        says.get(name, f"A report from {name}") for name in feeds
    )
    assert "8 items from the last 24 hours." in today
    for name, product in (("kubernetes-cves", "Kubernetes"), ("hashicorp-security", "Terraform")):
        shown = row(today, says[name])
        assert '<p class="reasons">' in shown
        assert product in shown.partition('<p class="reasons">')[2]
    assert "KEV" in row(today, says["aws-bulletins"])
    # Vulnerabilities: the one CVE, with what the three catalogs know of it.
    cves = page("/vulnerabilities")
    assert "1 CVE named in the last 7 days." in cves
    for line in ('class="cve-kev"', 'class="cve-epss"', 'class="cve-cvss"'):
        assert line in card(cves, KNOWN)

    # Sources: all twenty-five, and what needs a look stands first, with the reason.
    sources = page("/sources")
    assert "25 sources. 1 is failing. 13 are switched off." in sources
    ids = re.findall(r'<h2 class="source-id">([^<]+)</h2>', sources)
    assert sorted(ids) == sorted(source["id"] for source in listed)
    assert ids[0] == down
    start = sources.index('<li class="source failing">')
    failing = sources[start : sources.index("</li>", start)]
    assert f'<h2 class="source-id">{down}</h2>' in failing
    assert '<strong class="failing">The last poll failed</strong>: timed out.' in failing
    assert "Never read." in failing
    # The eleven that answered were read, a feed with the one article it gave, and the
    # thirteen that are switched off say so, last on the page.
    assert sources.count('<p class="source-state">Read <time') == 11
    assert "news · 1 item in the last 7 days" in sources
    assert sources.count('<p class="source-state">Switched off. Never read.</p>') == 13
    assert {"switched_off"} == {
        "switched_off" if source["url"] not in switched_on else "on"
        for source in listed
        if source["id"] in ids[-13:]
    }
    # Neither the page nor the log has the address of a source: one can carry a token.
    for source in listed:
        assert source["url"] not in sources
        assert source["url"] not in log
    assert "https://" not in sources
    # Of the example profile the log says how much it holds, and not what.
    lines = [json.loads(line) for line in log.splitlines()]
    [profile] = [line for line in lines if line["event"] == "profile loaded"]
    assert profile["products"] == 6
    for product in ("Kubernetes", "Terraform", "PostgreSQL"):
        assert product not in log

    # Then the login, as the README says: the command that makes the hash, the line in
    # `.env`, and the word `password`. The same page is there, behind the session.
    monkeypatch.setattr(sys, "stdin", io.StringIO(PHRASE + "\n"))
    assert main(["hash-password", "--stdin", "--bare"]) == 0
    monkeypatch.setenv("TFA_PASSWORD_HASH", capsys.readouterr().out.strip())
    monkeypatch.setenv("TFA_AUTH_MODE", "password")
    turned_away = get("/sources")
    assert (turned_away.status_code, turned_away.headers["location"]) == (303, "/login")
    assert down not in turned_away.text
    session = session_of(sign_in(PHRASE))
    behind = page("/sources", session)
    assert "25 sources. 1 is failing. 13 are switched off." in behind
    assert re.findall(r'<h2 class="source-id">([^<]+)</h2>', behind) == ids
