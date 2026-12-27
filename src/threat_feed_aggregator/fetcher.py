"""The safe fetcher: the only code in the package that opens a connection.

Call it with addresses from the source registry and nothing else. A link found inside a feed
is never fetched.

A feed server is not trusted, and neither is DNS. So a fetch:

- uses https only, and verifies the certificate;
- resolves the host itself, refuses it if any of its addresses is not public, and connects to
  an address that passed, so the name cannot point somewhere else on a second lookup;
- follows redirects by hand, each one checked the same way and only within the same site;
- sends a header of the caller's, such as an API key, to the registry address alone and
  never on after a redirect;
- stops reading at a size limit, which also holds for a compressed body after decompression;
- gives up after a time limit that covers everything from the name lookup to the last byte.

docs/architecture.md, section 9, has the threats these rules answer.
"""

import asyncio
import ipaddress
import re
import socket
import ssl
import zlib
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass

import httpx

from threat_feed_aggregator import __version__

type Address = ipaddress.IPv4Address | ipaddress.IPv6Address
type Resolver = Callable[[str, int], Awaitable[list[Address]]]

USER_AGENT = (
    f"threat-feed-aggregator/{__version__} (+https://github.com/TsSerV/threat-feed-aggregator)"
)
REDIRECTS = frozenset({301, 302, 303, 307, 308})
# An ETag or a date longer than this is not one. It would be stored and sent back.
MAX_VALIDATOR_LENGTH = 1024
# What the fetcher sets itself, and what says how a request is framed. A caller adds none
# of these.
RESERVED_HEADERS = frozenset(
    {
        "accept",
        "accept-encoding",
        "connection",
        "content-length",
        "cookie",
        "host",
        "if-modified-since",
        "if-none-match",
        "transfer-encoding",
        "user-agent",
    }
)
# The characters a header name is written in, and one word of visible ASCII for its value:
# enough for a key, and nothing that could start a second header.
_HEADER_NAME = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]+")
_HEADER_VALUE = re.compile(r"[!-~]{1,1000}")
# The prefix that carries an IPv4 address inside an IPv6 one for a NAT64 gateway.
NAT64 = ipaddress.IPv6Network("64:ff9b::/96")


@dataclass(frozen=True)
class Limits:
    max_bytes: int = 5 * 1024 * 1024
    connect_seconds: float = 5.0
    total_seconds: float = 20.0
    max_redirects: int = 3


DEFAULT_LIMITS = Limits()


@dataclass(frozen=True)
class Fetched:
    body: bytes
    # Sent back with the next request, so an unchanged feed answers "not modified".
    etag: str | None
    last_modified: str | None
    content_type: str | None


@dataclass(frozen=True)
class NotModified:
    """The feed has not changed since the fetch whose validators were sent with this one."""


class FetchError(Exception):
    """The fetch failed. The message is safe to log.

    It never includes the address, which can carry a token, or text from the response.
    """


def is_public(address: Address) -> bool:
    """Whether an address is on the public internet, and not on this host or a private network."""
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            return is_public(address.ipv4_mapped)
        if address in NAT64:
            # A gateway would deliver this to the IPv4 address in the last 32 bits.
            return is_public(ipaddress.IPv4Address(int(address) & 0xFFFFFFFF))
        if address.is_site_local:
            return False
    # is_global is false for private, loopback, link-local, shared and reserved ranges, which
    # include the cloud metadata addresses. It does not rule out multicast.
    return address.is_global and not address.is_multicast


async def resolve_host(host: str, port: int) -> list[Address]:
    """Every address of a host, in the order the system prefers them."""
    found = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(ipaddress.ip_address(str(info[4][0])) for info in found))


async def fetch(
    url: str,
    *,
    etag: str | None = None,
    last_modified: str | None = None,
    headers: Mapping[str, str] | None = None,
    limits: Limits = DEFAULT_LIMITS,
    resolve: Resolver = resolve_host,
    transport: httpx.AsyncBaseTransport | None = None,
) -> Fetched | NotModified:
    """Fetch a registry address. `resolve` and `transport` exist for tests.

    `headers` go to that address with the first request and to no other: a redirect, even
    one within the same host, is followed without them.
    """
    extra = dict(headers or {})
    for name, value in extra.items():
        if (
            name.lower() in RESERVED_HEADERS
            or not _HEADER_NAME.fullmatch(name)
            or not _HEADER_VALUE.fullmatch(value)
        ):
            # The value is not repeated: it can be a key.
            raise ValueError("not a header a caller can add")
    # from None throughout: the original errors can quote the address.
    try:
        async with asyncio.timeout(limits.total_seconds):
            return await _fetch(url, etag, last_modified, extra, limits, resolve, transport)
    except TimeoutError, httpx.TimeoutException:
        raise FetchError("timed out") from None
    except httpx.HTTPError:
        raise FetchError("the connection failed") from None


async def _fetch(
    url: str,
    etag: str | None,
    last_modified: str | None,
    extra: dict[str, str],
    limits: Limits,
    resolve: Resolver,
    transport: httpx.AsyncBaseTransport | None,
) -> Fetched | NotModified:
    start = current = _parse(url)
    headers = {"User-Agent": USER_AGENT, "Accept": "*/*", "Accept-Encoding": "gzip"}
    if etag is not None:
        headers["If-None-Match"] = etag
    if last_modified is not None:
        headers["If-Modified-Since"] = last_modified

    # A client per fetch: nothing, such as a cookie or an open connection, outlives it.
    async with httpx.AsyncClient(
        transport=transport,
        headers=headers,
        timeout=httpx.Timeout(limits.total_seconds, connect=limits.connect_seconds),
        follow_redirects=False,
        # No proxy and no credentials from the environment or from ~/.netrc.
        trust_env=False,
    ) as client:
        for request in range(limits.max_redirects + 1):
            response = await _send(
                client,
                current,
                await _public_addresses(current, resolve),
                # To the registry address alone. What follows a redirect gets none of them.
                extra if request == 0 else {},
            )
            try:
                # Within a fetch too: a cookie set by one response must not reach the next.
                client.cookies.clear()
                if response.status_code in REDIRECTS:
                    current = _redirect_target(start, current, response)
                    continue
                if response.status_code == httpx.codes.NOT_MODIFIED:
                    return NotModified()
                if response.status_code != httpx.codes.OK:
                    raise FetchError(f"HTTP {response.status_code}")
                return Fetched(
                    body=await _read(response, limits.max_bytes),
                    etag=_validator(response, "etag"),
                    last_modified=_validator(response, "last-modified"),
                    content_type=response.headers.get("content-type"),
                )
            finally:
                await response.aclose()
    raise FetchError("too many redirects")


def _parse(text: str) -> httpx.URL:
    try:
        url = httpx.URL(text)
    except httpx.InvalidURL:
        raise FetchError("the address is not valid") from None
    if url.scheme != "https":
        raise FetchError("only https addresses are fetched")
    if not url.host:
        raise FetchError("the address has no host")
    if url.userinfo:
        raise FetchError("the address contains a user name or a password")
    if url.port is not None and not 0 < url.port < 65536:
        raise FetchError("the address is not valid")
    return url


def _host(url: httpx.URL) -> str:
    """The host as DNS and TLS know it: ASCII, with a name outside ASCII in its xn-- form."""
    return url.raw_host.decode("ascii")


async def _public_addresses(url: httpx.URL, resolve: Resolver) -> list[Address]:
    try:
        addresses = await resolve(_host(url), url.port or 443)
    except OSError, UnicodeError:
        addresses = []
    if not addresses:
        raise FetchError("the host cannot be resolved")
    # One bad address is enough. A name that answers with both public and private addresses
    # is either misconfigured or an attack, and the connection could land on either.
    if not all(is_public(address) for address in addresses):
        raise FetchError("the host resolves to an address that is not public")
    return addresses


async def _send(
    client: httpx.AsyncClient, url: httpx.URL, addresses: list[Address], extra: dict[str, str]
) -> httpx.Response:
    """Send the request to the first address that accepts a connection."""
    host = _host(url)
    # The connection goes to the address, and the name travels in the Host header and, for
    # TLS, as the server name, which is also the name the certificate is verified against.
    extensions = {} if _is_address(host) else {"sni_hostname": host.rstrip(".")}
    for address in addresses:
        request = client.build_request(
            "GET",
            url.copy_with(host=str(address)),
            headers={"Host": url.netloc.decode("ascii"), **extra},
            extensions=extensions,
        )
        try:
            return await client.send(request, stream=True)
        except (httpx.ConnectError, httpx.ConnectTimeout) as error:
            if _caused_by_tls(error):
                # Not a reason to try the next address: the host failed to prove who it is.
                raise FetchError("the secure connection failed") from None
    raise FetchError("cannot connect to the host")


def _caused_by_tls(error: BaseException | None) -> bool:
    while error is not None:
        if isinstance(error, ssl.SSLError):
            return True
        error = error.__cause__ or error.__context__
    return False


def _redirect_target(start: httpx.URL, current: httpx.URL, response: httpx.Response) -> httpx.URL:
    location = response.headers.get("location")
    if not location:
        raise FetchError("redirect without a location")
    try:
        target = _parse(str(current.join(location)))
    except httpx.InvalidURL:
        raise FetchError("redirect: the address is not valid") from None
    except FetchError as error:
        raise FetchError(f"redirect: {error}") from None
    if not _same_site(_host(start), _host(target)):
        # The host alone, in ASCII: enough to put the new address into the registry.
        raise FetchError(f"redirect to another site: {_host(target)}")
    return target


def _same_site(first: str, second: str) -> bool:
    """The same host, or one a sub-domain of the other, as in example.com and www.example.com.

    Stricter than "the same registrable domain": two sub-domains of one parent can belong to
    different owners, and telling when they do not needs the public suffix list.
    """
    first, second = first.rstrip(".").lower(), second.rstrip(".").lower()
    if first == second:
        return True
    if _is_address(first) or _is_address(second):
        return False
    return first.endswith("." + second) or second.endswith("." + first)


def _is_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _validator(response: httpx.Response, header: str) -> str | None:
    value = response.headers.get(header)
    return value if value and len(value) <= MAX_VALIDATOR_LENGTH else None


async def _read(response: httpx.Response, max_bytes: int) -> bytes:
    too_large = FetchError("the response is too large")
    declared = response.headers.get("content-length", "")
    if declared.isascii() and declared.isdigit() and int(declared) > max_bytes:
        raise too_large

    # Decompression is done here and not by httpx, which inflates a chunk without a limit:
    # 60 kB on the wire can be 60 MB in memory.
    encoding = response.headers.get("content-encoding", "identity").strip().lower()
    if encoding in {"gzip", "x-gzip"}:
        inflater = zlib.decompressobj(wbits=16 + zlib.MAX_WBITS)
    elif encoding in {"", "identity"}:
        inflater = None
    else:
        raise FetchError("the response encoding is not supported")

    body = bytearray()
    received = 0
    async for chunk in response.aiter_raw():
        received += len(chunk)
        if received > max_bytes:
            raise too_large
        if inflater is None:
            body += chunk
            continue
        try:
            while chunk and not inflater.eof:
                # One byte over the limit is all that is needed to know it was passed.
                body += inflater.decompress(chunk, max_bytes + 1 - len(body))
                if len(body) > max_bytes:
                    raise too_large
                chunk = inflater.unconsumed_tail
        except zlib.error:
            raise FetchError("the response is not valid gzip") from None
    if inflater is not None and not inflater.eof:
        raise FetchError("the response ended early")
    return bytes(body)
