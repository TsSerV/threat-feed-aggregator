"""One entry, followed from a feed to the page, through the commands an operator runs.

Only the network is replaced. Everything else is the real thing: the sources file, the
commands, the database file and the page.
"""

import asyncio
import json
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from pathlib import Path

import httpx
import pytest

from threat_feed_aggregator import web, worker
from threat_feed_aggregator.cli import main
from threat_feed_aggregator.fetcher import Fetched, NotModified
from threat_feed_aggregator.settings import load_settings

SOURCES = """\
- id: example-news
  adapter: rss
  url: https://news.example/feed
  category: news
"""


def feed(now: datetime) -> bytes:
    def item(title: str, link: str, description: str, hours_ago: float) -> str:
        date = format_datetime(now - timedelta(hours=hours_ago))
        return (
            f"<item><title>{title}</title><link>{link}</link>"
            f"<description><![CDATA[{description}]]></description><pubDate>{date}</pubDate></item>"
        )

    items = [
        item(
            "Attackers exploit a flaw in Example Server",
            "https://News.Example/2026/flaw?utm_source=rss#comments",
            "<p>A <b>critical</b> flaw is exploited in the wild.</p><script>alert(1)</script>",
            hours_ago=2,
        ),
        item("An older story", "https://news.example/2026/older", "From this morning.", 9),
        item("Last week's story", "https://news.example/2026/last-week", "Old news.", 7 * 24),
        item("A link into someone's network", "https://192.168.1.1/admin", "Not an article.", 1),
        item("Not https", "http://news.example/2026/plain", "Left out.", 1),
    ]
    return f'<rss version="2.0"><channel>{"".join(items)}</channel></rss>'.encode()


def page(path: str = "/") -> str:
    app = web.create_app(load_settings())

    async def get() -> str:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://127.0.0.1:8000"
        ) as client:
            return (await client.get(path)).text

    try:
        return asyncio.run(get())
    finally:
        app.state.engine.dispose()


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
    assert page() == html
