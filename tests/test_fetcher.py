import ast
import asyncio
import gzip
import inspect
import ipaddress
import ssl
import time
import tracemalloc
from collections.abc import AsyncIterator, Awaitable, Callable
from pathlib import Path
from typing import Any

import httpx
import pytest

import threat_feed_aggregator
from threat_feed_aggregator.fetcher import (
    Address,
    Fetched,
    FetchError,
    Limits,
    NotModified,
    fetch,
    is_public,
)

URL = "https://feeds.example.com/feed.xml"
PUBLIC = "93.184.216.34"
PRIVATE_VALUE = "hunter2"
FAST = Limits(total_seconds=0.05)

type Handler = Callable[[httpx.Request], httpx.Response | Awaitable[httpx.Response]]


async def stream(content: bytes) -> AsyncIterator[bytes]:
    yield content


def page(content: bytes = b"<rss/>", headers: dict[str, str] | None = None) -> httpx.Response:
    """A response whose body arrives as a stream, as it does from a real server.

    Given the bytes directly, httpx would read and decode them before the fetcher sees them.
    """
    return httpx.Response(200, headers=headers, content=stream(content))


def feed(_request: httpx.Request) -> httpx.Response:
    return page()


def unreachable(request: httpx.Request) -> httpx.Response:
    raise AssertionError(f"a request was sent to {request.url.host}")


def redirect(location: str, status: int = 302) -> httpx.Response:
    return httpx.Response(status, headers={"location": location})


class Network:
    """Stands in for DNS and the servers behind it, and records every request that is sent."""

    def __init__(
        self,
        handler: Handler = feed,
        hosts: dict[str, list[str]] | None = None,
        lookup_seconds: float = 0,
    ) -> None:
        self.handler = handler
        self.hosts = {"feeds.example.com": [PUBLIC]} | (hosts or {})
        self.lookup_seconds = lookup_seconds
        self.requests: list[httpx.Request] = []

    async def resolve(self, host: str, _port: int) -> list[Address]:
        await asyncio.sleep(self.lookup_seconds)
        if host not in self.hosts:
            raise OSError(f"unknown host {host}")
        return [ipaddress.ip_address(address) for address in self.hosts[host]]

    async def respond(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        response = self.handler(request)
        return await response if inspect.isawaitable(response) else response

    def get(self, url: str = URL, **options: Any) -> Fetched | NotModified:
        return asyncio.run(
            fetch(url, transport=httpx.MockTransport(self.respond), resolve=self.resolve, **options)
        )

    def refuse(self, url: str = URL, **options: Any) -> str:
        with pytest.raises(FetchError) as error:
            self.get(url, **options)
        # The original error can quote the address, and an address can carry a token.
        assert error.value.__cause__ is None
        assert error.value.__context__ is None or error.value.__suppress_context__
        return str(error.value)


# What a fetch returns


def test_it_returns_the_body_with_what_the_next_request_needs() -> None:
    headers = {
        "etag": '"abc"',
        "last-modified": "Wed, 16 Dec 2026 10:00:00 GMT",
        "content-type": "application/rss+xml; charset=utf-8",
    }
    network = Network(lambda _request: page(headers=headers))

    assert network.get() == Fetched(
        body=b"<rss/>",
        etag='"abc"',
        last_modified="Wed, 16 Dec 2026 10:00:00 GMT",
        content_type="application/rss+xml; charset=utf-8",
    )


def test_a_response_without_validators_has_none() -> None:
    assert Network().get() == Fetched(
        body=b"<rss/>", etag=None, last_modified=None, content_type=None
    )


def test_an_overlong_validator_is_dropped() -> None:
    network = Network(lambda _request: page(headers={"etag": "x" * 2000}))

    result = network.get()

    assert isinstance(result, Fetched)
    assert result.etag is None


def test_it_asks_only_for_what_changed() -> None:
    network = Network(lambda _request: httpx.Response(304))

    result = network.get(etag='"abc"', last_modified="Wed, 16 Dec 2026 10:00:00 GMT")

    assert result == NotModified()
    [request] = network.requests
    assert request.headers["if-none-match"] == '"abc"'
    assert request.headers["if-modified-since"] == "Wed, 16 Dec 2026 10:00:00 GMT"


def test_a_first_request_is_unconditional() -> None:
    network = Network()

    network.get()

    assert "if-none-match" not in network.requests[0].headers
    assert "if-modified-since" not in network.requests[0].headers


def test_it_says_who_is_asking_and_accepts_only_gzip() -> None:
    network = Network()

    network.get()

    [request] = network.requests
    assert request.method == "GET"
    assert request.headers["user-agent"].startswith(
        f"threat-feed-aggregator/{threat_feed_aggregator.__version__} "
    )
    assert request.headers["accept-encoding"] == "gzip"
    assert "cookie" not in request.headers
    assert "authorization" not in request.headers


# Headers of the caller's own


def test_a_header_of_the_callers_is_sent_with_the_request() -> None:
    network = Network()

    network.get(headers={"apiKey": PRIVATE_VALUE}, etag='"abc"')

    [request] = network.requests
    assert request.headers["apikey"] == PRIVATE_VALUE
    # Next to what the fetcher sends itself, not in its place.
    assert request.headers["if-none-match"] == '"abc"'
    assert request.headers["accept-encoding"] == "gzip"
    assert request.headers["host"] == "feeds.example.com"


@pytest.mark.parametrize(
    "location",
    [
        "/moved",
        "https://feeds.example.com/moved",
        "https://www.feeds.example.com/moved",
        "https://example.com/moved",
    ],
)
def test_a_header_of_the_callers_is_not_sent_on_after_a_redirect(location: str) -> None:
    # It can be a key, and it was meant for the address in the registry and for no other,
    # not even one on the same host.
    def handler(request: httpx.Request) -> httpx.Response:
        return redirect(location) if request.url.path == "/feed.xml" else feed(request)

    network = Network(handler, {"www.feeds.example.com": ["8.8.8.8"], "example.com": ["8.8.4.4"]})

    network.get(headers={"apiKey": PRIVATE_VALUE}, etag='"abc"')

    first, second = network.requests
    assert first.headers["apikey"] == PRIVATE_VALUE
    assert "apikey" not in second.headers
    assert PRIVATE_VALUE not in repr(second.headers.raw)
    # What says which copy the caller has still goes along.
    assert second.headers["if-none-match"] == '"abc"'


@pytest.mark.parametrize(
    "name",
    [
        "Host",
        "host",
        "User-Agent",
        "Accept",
        "Accept-Encoding",
        "If-None-Match",
        "If-Modified-Since",
        "Connection",
        "Content-Length",
        "Transfer-Encoding",
        "Cookie",
        "",
        "api key",
        "api:key",
        "api\nkey",
        "ключ",
    ],
)
def test_a_header_the_fetcher_sets_itself_or_cannot_send_is_a_mistake_of_the_caller(
    name: str,
) -> None:
    network = Network(unreachable)

    with pytest.raises(ValueError, match="not a header a caller can add"):
        network.get(headers={name: "value"})

    assert network.requests == []


@pytest.mark.parametrize(
    "value",
    ["", "two words", "line\nbreak", "carriage\rreturn", "null\x00byte", "ключ", "x" * 1001],
)
def test_a_header_value_that_cannot_be_sent_is_a_mistake_of_the_caller(value: str) -> None:
    network = Network(unreachable)

    with pytest.raises(ValueError, match="not a header a caller can add") as error:
        network.get(headers={"apiKey": value})

    # The value can be a key that was pasted wrongly. It is not repeated.
    assert value == "" or value not in str(error.value)
    assert network.requests == []


@pytest.mark.parametrize(
    "handler",
    [
        lambda _request: httpx.Response(403, headers={"message": "Invalid apiKey."}),
        lambda _request: redirect("https://other.example/feed.xml"),
        lambda _request: page(b"x" * 6_000_000),
    ],
)
def test_a_failure_never_repeats_a_header_of_the_callers(handler: Handler) -> None:
    network = Network(handler)

    assert PRIVATE_VALUE not in network.refuse(headers={"apiKey": PRIVATE_VALUE})


def test_a_fetch_without_headers_of_the_callers_sends_none() -> None:
    network = Network()

    network.get()
    network.get(headers={})

    for request in network.requests:
        # "connection" is the HTTP library's own.
        assert sorted(request.headers) == [
            "accept",
            "accept-encoding",
            "connection",
            "host",
            "user-agent",
        ]


@pytest.mark.parametrize("status", [201, 204, 206, 400, 401, 403, 404, 410, 429, 500, 503])
def test_any_other_status_is_a_failure(status: int) -> None:
    network = Network(lambda _request: httpx.Response(status, content=b"<rss/>"))

    assert network.refuse() == f"HTTP {status}"


# Where a request may go


def test_it_connects_to_the_address_it_checked() -> None:
    # Resolving the name again to connect would let DNS answer differently the second time.
    network = Network()

    network.get(URL + "?page=2")

    [request] = network.requests
    assert str(request.url) == f"https://{PUBLIC}/feed.xml?page=2"
    assert request.headers["host"] == "feeds.example.com"
    assert request.extensions["sni_hostname"] == "feeds.example.com"


def test_an_ipv6_address_and_a_port_are_kept() -> None:
    network = Network(hosts={"feeds.example.com": ["2606:4700::1111"]})

    network.get("https://feeds.example.com:8443/feed.xml")

    [request] = network.requests
    assert str(request.url) == "https://[2606:4700::1111]:8443/feed.xml"
    assert request.headers["host"] == "feeds.example.com:8443"


def test_a_name_outside_ascii_is_sent_in_its_dns_form() -> None:
    network = Network(hosts={"xn--bcher-kva.example": [PUBLIC]})

    network.get("https://bücher.example/feed.xml")

    [request] = network.requests
    assert request.headers["host"] == "xn--bcher-kva.example"
    assert request.extensions["sni_hostname"] == "xn--bcher-kva.example"


NOT_PUBLIC = [
    "127.0.0.1",
    "127.8.8.8",
    "10.0.0.5",
    "172.16.0.1",
    "172.31.255.255",
    "192.168.1.1",
    "169.254.169.254",  # cloud metadata
    "169.254.0.1",
    "100.64.0.1",  # carrier-grade NAT
    "100.100.100.200",  # cloud metadata
    "0.0.0.0",  # noqa: S104 - an address to refuse, not one to listen on
    "192.0.2.1",
    "198.18.0.1",
    "224.0.0.1",
    "240.0.0.1",
    "255.255.255.255",
    "::1",
    "::",
    "fe80::1",
    "fe80::1%en0",
    "fc00::1",
    "fd00:ec2::254",  # cloud metadata
    "fec0::1",
    "ff02::1",
    "2001:db8::1",
    "2001::1",  # Teredo
    "2002:a00:1::1",  # 6to4 around 10.0.0.1
    "::ffff:127.0.0.1",
    "::ffff:10.0.0.1",
    "::ffff:169.254.169.254",
    "64:ff9b::a00:1",  # NAT64 around 10.0.0.1
    "64:ff9b::7f00:1",  # NAT64 around 127.0.0.1
    "64:ff9b:1::1",
]


@pytest.mark.parametrize("address", NOT_PUBLIC)
def test_an_address_that_is_not_public_is_recognised(address: str) -> None:
    assert not is_public(ipaddress.ip_address(address))


@pytest.mark.parametrize(
    "address",
    [PUBLIC, "8.8.8.8", "1.1.1.1", "2606:4700::1111", "::ffff:8.8.8.8", "64:ff9b::808:808"],
)
def test_a_public_address_is_recognised(address: str) -> None:
    assert is_public(ipaddress.ip_address(address))


@pytest.mark.parametrize(
    "addresses",
    [
        ["10.0.0.5"],
        ["169.254.169.254"],
        ["::1"],
        [PUBLIC, "10.0.0.5"],  # one bad answer among good ones
        ["2606:4700::1111", "::ffff:127.0.0.1"],
    ],
)
def test_a_host_with_an_address_that_is_not_public_is_never_contacted(
    addresses: list[str],
) -> None:
    network = Network(unreachable, {"feeds.example.com": addresses})

    assert network.refuse() == "the host resolves to an address that is not public"
    assert network.requests == []


@pytest.mark.parametrize(
    "url",
    [
        "https://localhost/feed.xml",
        "https://127.0.0.1/feed.xml",
        "https://[::1]/feed.xml",
        "https://[::ffff:127.0.0.1]/feed.xml",
        "https://169.254.169.254/latest/meta-data/",
        "https://2130706433/feed.xml",  # 127.0.0.1 as one number
        "https://0x7f.0.0.1/feed.xml",  # 127.0.0.1 in hexadecimal
        "https://127.1/feed.xml",
    ],
)
def test_the_real_resolver_does_not_let_a_local_address_through(url: str) -> None:
    with pytest.raises(FetchError) as error:
        asyncio.run(fetch(url, transport=httpx.MockTransport(unreachable)))

    assert str(error.value) in {
        "the host resolves to an address that is not public",
        "the host cannot be resolved",
    }


def test_a_host_that_does_not_resolve_is_a_failure() -> None:
    network = Network(unreachable)

    assert network.refuse("https://nowhere.example/feed.xml") == "the host cannot be resolved"


def test_a_host_without_addresses_is_a_failure() -> None:
    network = Network(unreachable, {"feeds.example.com": []})

    assert network.refuse() == "the host cannot be resolved"


@pytest.mark.parametrize(
    ("url", "reason"),
    [
        ("http://feeds.example.com/feed.xml", "only https addresses are fetched"),
        ("ftp://feeds.example.com/feed.xml", "only https addresses are fetched"),
        ("file:///etc/passwd", "only https addresses are fetched"),
        ("//feeds.example.com/feed.xml", "only https addresses are fetched"),
        ("feeds.example.com/feed.xml", "only https addresses are fetched"),
        ("https:///feed.xml", "the address has no host"),
        ("https://user:pass@feeds.example.com/", "the address contains a user name or a password"),
        ("https://token@feeds.example.com/", "the address contains a user name or a password"),
        ("https://feeds.example.com:99999/", "the address is not valid"),
    ],
)
def test_only_a_plain_https_address_is_fetched(url: str, reason: str) -> None:
    network = Network(unreachable)

    assert network.refuse(url) == reason
    assert network.requests == []


# Connecting


def test_the_next_address_is_tried_when_one_does_not_answer() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "2606:4700::1111":
            raise httpx.ConnectError("network is unreachable")
        if request.url.host == "8.8.8.8":
            raise httpx.ConnectTimeout("timed out")
        return feed(request)

    network = Network(handler, {"feeds.example.com": ["2606:4700::1111", "8.8.8.8", PUBLIC]})

    assert isinstance(network.get(), Fetched)
    assert [request.url.host for request in network.requests] == [
        "2606:4700::1111",
        "8.8.8.8",
        PUBLIC,
    ]


def test_no_address_answering_is_a_failure() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"all attempts failed for {URL}?key={PRIVATE_VALUE}")

    network = Network(handler, {"feeds.example.com": ["8.8.8.8", PUBLIC]})

    assert network.refuse() == "cannot connect to the host"
    assert len(network.requests) == 2


def test_a_certificate_that_does_not_verify_ends_the_fetch() -> None:
    # Another address of the same host must not get a second chance with a bad certificate.
    def handler(_request: httpx.Request) -> httpx.Response:
        try:
            raise ssl.SSLCertVerificationError("certificate verify failed")
        except ssl.SSLError as error:
            raise httpx.ConnectError("certificate verify failed") from error

    network = Network(handler, {"feeds.example.com": ["8.8.8.8", PUBLIC]})

    assert network.refuse() == "the secure connection failed"
    assert len(network.requests) == 1


def test_a_connection_that_breaks_is_a_failure() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.RemoteProtocolError(f"malformed response from {URL}?key={PRIVATE_VALUE}")

    assert Network(handler).refuse() == "the connection failed"


# Redirects


@pytest.mark.parametrize(
    ("location", "host", "path"),
    [
        ("/new/feed.xml", "feeds.example.com", "/new/feed.xml"),
        ("other.xml", "feeds.example.com", "/other.xml"),
        ("https://feeds.example.com/new", "feeds.example.com", "/new"),
        ("https://www.feeds.example.com/feed", "www.feeds.example.com", "/feed"),  # sub-domain
        ("https://example.com/feed", "example.com", "/feed"),  # parent domain
        ("https://FEEDS.example.com./new", "feeds.example.com.", "/new"),
    ],
)
@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_a_redirect_within_the_site_is_followed(
    status: int, location: str, host: str, path: str
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return redirect(location, status) if request.url.path == "/feed.xml" else feed(request)

    network = Network(
        handler,
        {
            "www.feeds.example.com": ["8.8.8.8"],
            "example.com": ["8.8.4.4"],
            "feeds.example.com.": [PUBLIC],
        },
    )

    assert isinstance(network.get(etag='"abc"'), Fetched)
    first, second = network.requests
    assert second.headers["host"] == host
    assert second.url.path == path
    assert second.url.host == network.hosts[host][0]
    assert second.headers["if-none-match"] == first.headers["if-none-match"] == '"abc"'


@pytest.mark.parametrize(
    "location",
    [
        "https://other.example/feed.xml",
        "https://example.org/feed.xml",
        "https://feeds.example.com.evil.example/feed.xml",
        "https://evilfeeds.example.com/feed.xml",  # ends the same, but is another host
        "https://notexample.com/feed.xml",
        "https://cdn.example.com/feed.xml",  # a sibling, which could belong to someone else
        "//other.example/feed.xml",
        f"https://{PUBLIC}/feed.xml",
    ],
)
def test_a_redirect_to_another_site_is_not_followed(location: str) -> None:
    network = Network(lambda _request: redirect(location))

    assert network.refuse().startswith("redirect to another site: ")
    assert len(network.requests) == 1


def test_a_numeric_address_is_only_the_same_site_as_itself() -> None:
    # "34" is not a parent domain of 93.184.216.34.
    network = Network(lambda _request: redirect("https://34/feed.xml"), {PUBLIC: [PUBLIC]})

    assert network.refuse(f"https://{PUBLIC}/feed.xml") == "redirect to another site: 34"
    assert "sni_hostname" not in network.requests[0].extensions


@pytest.mark.parametrize(
    ("location", "reason"),
    [
        ("http://feeds.example.com/feed.xml", "redirect: only https addresses are fetched"),
        ("ftp://feeds.example.com/feed.xml", "redirect: only https addresses are fetched"),
        (
            "https://user:pass@feeds.example.com/feed.xml",
            "redirect: the address contains a user name or a password",
        ),
        ("https://feeds.example.com:99999/", "redirect: the address is not valid"),
        ("", "redirect without a location"),
    ],
)
def test_a_redirect_must_lead_to_a_plain_https_address(location: str, reason: str) -> None:
    network = Network(lambda _request: redirect(location))

    assert network.refuse() == reason
    assert len(network.requests) == 1


def test_a_redirect_to_a_host_that_is_not_public_is_not_followed() -> None:
    # The classic way into a private network: a public name that points inwards.
    network = Network(
        lambda _request: redirect("https://intranet.feeds.example.com/admin"),
        {"intranet.feeds.example.com": ["10.0.0.5"]},
    )

    assert network.refuse() == "the host resolves to an address that is not public"
    assert len(network.requests) == 1


def test_three_redirects_are_followed_and_a_fourth_is_not() -> None:
    def chain(length: int) -> Network:
        def handler(request: httpx.Request) -> httpx.Response:
            step = int(request.url.path.strip("/") or 0)
            return redirect(f"/{step + 1}") if step < length else feed(request)

        return Network(handler)

    three, four = chain(3), chain(4)

    assert isinstance(three.get("https://feeds.example.com/0"), Fetched)
    assert len(three.requests) == 4
    assert four.refuse("https://feeds.example.com/0") == "too many redirects"
    assert len(four.requests) == 4


def test_a_cookie_is_not_carried_to_the_next_request() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/feed.xml":
            return httpx.Response(302, headers={"location": "/new", "set-cookie": "id=1; Path=/"})
        return feed(request)

    network = Network(handler)

    network.get()

    assert "cookie" not in network.requests[1].headers


# Size


def test_a_declared_size_over_the_limit_is_refused_before_reading() -> None:
    async def body() -> AsyncIterator[bytes]:
        raise AssertionError("the body was read")
        yield b""

    network = Network(
        lambda _request: httpx.Response(200, headers={"content-length": "5242881"}, content=body())
    )

    assert network.refuse() == "the response is too large"


def test_a_body_of_exactly_the_limit_is_accepted() -> None:
    network = Network(lambda _request: page(bytes(1000)))

    result = network.get(limits=Limits(max_bytes=1000))

    assert isinstance(result, Fetched)
    assert len(result.body) == 1000


def test_reading_stops_when_the_body_passes_the_limit() -> None:
    sent = 0

    async def endless() -> AsyncIterator[bytes]:
        nonlocal sent
        while True:
            sent += 1
            yield bytes(100)

    network = Network(lambda _request: httpx.Response(200, content=endless()))

    assert network.refuse(limits=Limits(max_bytes=1000)) == "the response is too large"
    assert sent == 11


def test_a_gzip_body_is_decompressed() -> None:
    body = b"<rss>" + b"item" * 1000 + b"</rss>"

    async def in_pieces() -> AsyncIterator[bytes]:
        packed = gzip.compress(body)
        for start in range(0, len(packed), 7):
            yield packed[start : start + 7]

    network = Network(
        lambda _request: httpx.Response(
            200, headers={"content-encoding": "gzip"}, content=in_pieces()
        )
    )

    result = network.get()

    assert isinstance(result, Fetched)
    assert result.body == body


def test_a_small_gzip_body_cannot_grow_past_the_limit_in_memory() -> None:
    bomb = gzip.compress(bytes(64 * 1024 * 1024))
    assert len(bomb) < 100_000
    network = Network(
        lambda _request: httpx.Response(
            200, headers={"content-encoding": "gzip"}, content=stream(bomb)
        )
    )

    tracemalloc.start()
    try:
        reason = network.refuse()
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert reason == "the response is too large"
    assert peak < 16 * 1024 * 1024


@pytest.mark.parametrize(
    ("encoding", "content", "reason"),
    [
        ("br", b"anything", "the response encoding is not supported"),
        ("deflate", b"anything", "the response encoding is not supported"),
        ("gzip, gzip", b"anything", "the response encoding is not supported"),
        ("gzip", b"this is not gzip", "the response is not valid gzip"),
        ("gzip", gzip.compress(b"<rss/>" * 100)[:-12], "the response ended early"),
    ],
)
def test_a_body_that_cannot_be_decoded_is_a_failure(
    encoding: str, content: bytes, reason: str
) -> None:
    network = Network(
        lambda _request: httpx.Response(
            200, headers={"content-encoding": encoding}, content=stream(content)
        )
    )

    assert network.refuse() == reason


# Time


def refused_quickly(network: Network, **options: Any) -> str:
    started = time.monotonic()
    reason = network.refuse(limits=FAST, **options)
    assert time.monotonic() - started < 2
    return reason


def test_a_body_that_trickles_in_is_cut_off() -> None:
    async def trickle() -> AsyncIterator[bytes]:
        while True:
            yield b"<"
            await asyncio.sleep(0.01)

    network = Network(lambda _request: httpx.Response(200, content=trickle()))

    assert refused_quickly(network) == "timed out"


def test_a_server_that_does_not_answer_is_cut_off() -> None:
    async def silent(_request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(30)
        return httpx.Response(200)

    assert refused_quickly(Network(silent)) == "timed out"


def test_a_name_lookup_that_hangs_is_cut_off() -> None:
    assert refused_quickly(Network(unreachable, lookup_seconds=30)) == "timed out"


def test_redirects_share_one_time_limit() -> None:
    async def slow_redirect(request: httpx.Request) -> httpx.Response:
        # More than half of the time that a fetch has, so that two answers use it up.
        await asyncio.sleep(0.6 * FAST.total_seconds)
        return redirect(f"/{len(request.url.path)}{request.url.path}")

    network = Network(slow_redirect)

    # No answer took the time of a fetch by itself. A limit for each answer would let
    # them all pass, and the fetch would end with one redirect too many.
    assert refused_quickly(network) == "timed out"
    # A third request would start after the time is up. How many were sent before that
    # is not said to be two: on a busy machine a wait is longer, never shorter, and the
    # first answer may take all the time there is.
    assert 1 <= len(network.requests) <= 2


def test_a_read_that_times_out_is_reported_the_same_way() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out")

    assert Network(handler).refuse() == "timed out"


# What an error says


@pytest.mark.parametrize(
    "handler",
    [
        lambda _request: httpx.Response(404, content=PRIVATE_VALUE),
        lambda _request: redirect(f"https://other.example/{PRIVATE_VALUE}?key={PRIVATE_VALUE}"),
        lambda _request: redirect(f"http://feeds.example.com/{PRIVATE_VALUE}"),
        lambda _request: page(headers={"content-encoding": PRIVATE_VALUE}),
    ],
)
def test_an_error_does_not_repeat_the_address_or_the_response(handler: Handler) -> None:
    network = Network(handler)

    assert PRIVATE_VALUE not in network.refuse(f"{URL}?key={PRIVATE_VALUE}")


# The rest of the package


def test_nothing_else_in_the_package_opens_connections() -> None:
    network_modules = {
        "aiohttp",
        "ftplib",
        "http.client",
        "httpcore",
        "httpx",
        "requests",
        "smtplib",
        "socket",
        "urllib.request",
        "urllib3",
    }
    package = Path(threat_feed_aggregator.__file__).parent
    offenders = []
    for path in package.rglob("*.py"):
        if path.name == "fetcher.py":
            continue
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            else:
                continue
            offenders += [
                f"{path.name}: {name}"
                for name in names
                if any(
                    name == module or name.startswith(module + ".") for module in network_modules
                )
            ]

    assert offenders == []
