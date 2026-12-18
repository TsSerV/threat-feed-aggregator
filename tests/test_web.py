import asyncio
import json
import os
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
import uvicorn
from fastapi import FastAPI

from threat_feed_aggregator import web
from threat_feed_aggregator.database import migrate
from threat_feed_aggregator.settings import Settings, load_settings

# The policy of docs/architecture.md, section 9, word for word.
CONTENT_SECURITY_POLICY = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
    "connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)
SECURITY_HEADERS = {
    "content-security-policy": CONTENT_SECURITY_POLICY,
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "cross-origin-opener-policy": "same-origin",
    "cross-origin-resource-policy": "same-origin",
    "x-frame-options": "DENY",
    "permissions-policy": (
        "camera=(), geolocation=(), microphone=(), payment=(), usb=(), browsing-topics=()"
    ),
}


@pytest.fixture
def settings() -> Settings:
    settings = load_settings()
    migrate(settings)
    return settings


class Browser:
    """Sends requests to the application as a browser on this machine would.

    Straight into the application, without a server or a socket in between.
    """

    def __init__(self, app: FastAPI, *, show_errors_as_pages: bool = False) -> None:
        self.app = app
        self.show_errors_as_pages = show_errors_as_pages

    def request(self, method: str, path: str, *, host: str | None = None) -> httpx.Response:
        async def send() -> httpx.Response:
            transport = httpx.ASGITransport(
                app=self.app, raise_app_exceptions=not self.show_errors_as_pages
            )
            # The address a browser on this machine uses. Any other host name is refused.
            async with httpx.AsyncClient(
                transport=transport, base_url="http://127.0.0.1:8000"
            ) as client:
                headers = {} if host is None else {"host": host}
                return await client.request(method, path, headers=headers)

        return asyncio.run(send())

    def get(self, path: str, *, host: str | None = None) -> httpx.Response:
        return self.request("GET", path, host=host)


@pytest.fixture
def app(settings: Settings) -> Iterator[FastAPI]:
    app = web.create_app(settings)
    yield app
    app.state.engine.dispose()


@pytest.fixture
def client(app: FastAPI) -> Browser:
    return Browser(app)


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


def test_pages_have_nothing_inline_and_nothing_from_elsewhere(client: Browser) -> None:
    # The content security policy would block it, and something blocked is something broken.
    for path in ("/", "/no-such-page"):
        page = client.get(path).text.lower()

        assert "<style" not in page
        assert " style=" not in page
        assert "<script" not in page
        assert "javascript:" not in page
        assert " onclick=" not in page
        assert " onload=" not in page
        assert "http://" not in page
        assert "https://" not in page
        assert 'src="//' not in page


def test_a_private_dashboard_asks_not_to_be_indexed(client: Browser) -> None:
    assert '<meta name="robots" content="noindex, nofollow">' in client.get("/").text


# Security headers


@pytest.mark.parametrize(
    "path", ["/", "/health", "/static/app.css", "/no-such-page", "/static/no-such-file", "/docs"]
)
def test_every_response_carries_the_security_headers(path: str, client: Browser) -> None:
    response = client.get(path)

    assert {name: response.headers.get(name) for name in SECURITY_HEADERS} == SECURITY_HEADERS


def test_a_refused_request_carries_the_security_headers_too(client: Browser) -> None:
    refused = client.get("/", host="attacker.example")
    not_allowed = client.request("POST", "/")

    for response in (refused, not_allowed):
        assert {name: response.headers.get(name) for name in SECURITY_HEADERS} == SECURITY_HEADERS


@pytest.mark.parametrize("path", ["/", "/health", "/no-such-page"])
def test_pages_are_not_kept_by_the_browser_or_anything_in_between(
    path: str, client: Browser
) -> None:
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


def raw_status(app: FastAPI, headers: list[tuple[bytes, bytes]]) -> object:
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
        "method": "GET",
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
    for path in ("/", "/health"):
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
