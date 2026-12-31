from ipaddress import ip_network

import pytest

from threat_feed_aggregator.proxies import (
    Rejected,
    TrustedProxies,
    name_in,
    read_header,
    read_proxies,
    read_users,
)


def networks(*written: str) -> TrustedProxies:
    return TrustedProxies(tuple(ip_network(text) for text in written))


def forwarded(*lines: str) -> list[tuple[bytes, bytes]]:
    """The headers of a request that carries these lines of X-Forwarded-For, among others."""
    sent = [(b"host", b"tfa.example.net"), (b"accept", b"text/html")]
    return sent + [(b"x-forwarded-for", line.encode("latin-1")) for line in lines]


# The addresses of the proxies, as the operator writes them


@pytest.mark.parametrize(
    ("written", "read"),
    [
        ("172.18.0.5", ["172.18.0.5/32"]),
        ("172.18.0.0/16", ["172.18.0.0/16"]),
        ("172.18.0.5/32", ["172.18.0.5/32"]),
        ("fd00:1::5", ["fd00:1::5/128"]),
        ("FD00:1::/64", ["fd00:1::/64"]),
        ("::1", ["::1/128"]),
        ("172.18.0.5, 10.0.0.0/8", ["172.18.0.5/32", "10.0.0.0/8"]),
        ("172.18.0.5,10.0.0.0/8", ["172.18.0.5/32", "10.0.0.0/8"]),
        ("172.18.0.5 10.0.0.0/8", ["172.18.0.5/32", "10.0.0.0/8"]),
        ("  172.18.0.5 ,\n fd00:1::/64  ", ["172.18.0.5/32", "fd00:1::/64"]),
        # An IPv4 address in the form a server that listens on both kinds gives it.
        ("::ffff:172.18.0.5", ["172.18.0.5/32"]),
        ("::ffff:172.18.0.0/112", ["172.18.0.0/16"]),
        ("0.0.0.0/1", ["0.0.0.0/1"]),
    ],
)
def test_addresses_and_networks_are_read_from_a_list(written: str, read: list[str]) -> None:
    assert read_proxies(written) == networks(*read)


NO_ADDRESS = "an entry is neither an address nor a network, such as 172.18.0.5 or 172.18.0.0/16"
EVERYONE = (
    "a network of every address trusts whoever reaches the port: name the addresses of the proxy"
)
NOTHING = "the list names no address"


@pytest.mark.parametrize(
    ("written", "reason"),
    [
        ("", NOTHING),
        ("  ", NOTHING),
        (",", NOTHING),
        (" , , ", NOTHING),
        ("proxy", NO_ADDRESS),
        ("caddy.internal", NO_ADDRESS),
        ("localhost", NO_ADDRESS),
        ("*", NO_ADDRESS),
        ("172.18.0.5:8080", NO_ADDRESS),
        ("[fd00:1::5]", NO_ADDRESS),
        ("172.18.0", NO_ADDRESS),
        ("172.18.0.256", NO_ADDRESS),
        ("0172.18.0.5", NO_ADDRESS),
        ("172.18.0.5/33", NO_ADDRESS),
        ("172.18.0.5/", NO_ADDRESS),
        ("172.18.0.5/-1", NO_ADDRESS),
        # The number of bits as a number is written: no zero in front, three digits at most.
        ("172.18.0.0/016", NO_ADDRESS),
        ("172.18.0.0/0016", NO_ADDRESS),
        ("fd00:1::/064", NO_ADDRESS),
        ("172.18.0.0/+16", NO_ADDRESS),
        ("fd00:1::/129", NO_ADDRESS),
        # The network of that address, or the address? Neither is guessed.
        ("172.18.0.5/16", NO_ADDRESS),
        ("fd00:1::5/64", NO_ADDRESS),
        # Other ways to write a network than with the number of its bits.
        ("172.18.0.0/255.255.0.0", NO_ADDRESS),
        ("172.18.0.0/0.0.255.255", NO_ADDRESS),
        ("172.18.0.0-172.18.0.9", NO_ADDRESS),
        # An address that holds for one network card of one machine.
        ("fe80::1%eth0", NO_ADDRESS),
        ("fe80::1%1", NO_ADDRESS),
        ("fd00:1::5%5", NO_ADDRESS),
        ("172.18.0.5;10.0.0.1", NO_ADDRESS),
        ("172.18.0.5, proxy", NO_ADDRESS),
        ('["172.18.0.5"]', NO_ADDRESS),
        ('{"networks": ["172.18.0.5/32"]}', NO_ADDRESS),
        ("\u0661\u0667\u0662.18.0.5", NO_ADDRESS),
        ("0.0.0.0/0", EVERYONE),
        ("::/0", EVERYONE),
        ("172.18.0.5, 0.0.0.0/0", EVERYONE),
        ("::ffff:0.0.0.0/96", EVERYONE),
    ],
)
def test_what_is_no_list_of_addresses_is_refused(written: str, reason: str) -> None:
    with pytest.raises(Rejected) as refusal:
        read_proxies(written)

    assert str(refusal.value) == reason


def test_a_refusal_repeats_nothing_of_the_list() -> None:
    with pytest.raises(Rejected) as refusal:
        read_proxies("172.18.0.5, hunter2.internal")

    assert "hunter2" not in str(refusal.value)
    assert "172.18.0.5," not in str(refusal.value)


def test_there_is_no_way_to_trusted_proxies_but_through_the_check() -> None:
    # Whatever builds one from its parts.
    for everyone in ("0.0.0.0/0", "::/0"):
        with pytest.raises(Rejected):
            networks("172.18.0.5", everyone)
    with pytest.raises(Rejected):
        TrustedProxies(("172.18.0.5",))  # type: ignore[arg-type]  # the wrong type is the test
    with pytest.raises(Rejected):
        TrustedProxies((ip_network("::ffff:172.18.0.5"),))


def test_without_a_list_nobody_is_trusted() -> None:
    nobody = TrustedProxies()

    assert nobody.networks == ()
    for peer in ("127.0.0.1", "172.18.0.5", "::1", None, ""):
        assert nobody.trusts(peer) is False


# Whether a request comes from a proxy


@pytest.mark.parametrize(
    "peer",
    [
        "172.18.0.5",
        "10.0.0.1",
        "10.255.255.255",
        "fd00:1::5",
        "fd00:1::ffff",
        "FD00:1::5",
        # The same IPv4 address, as a server that listens on both kinds names it.
        "::ffff:172.18.0.5",
        "::ffff:10.9.8.7",
    ],
)
def test_a_peer_at_a_named_address_or_in_a_named_network_is_a_proxy(peer: str) -> None:
    proxies = read_proxies("172.18.0.5, 10.0.0.0/8, fd00:1::/64")

    assert proxies.trusts(peer) is True


@pytest.mark.parametrize(
    "peer",
    [
        "172.18.0.4",
        "172.18.0.6",
        "172.18.0.50",
        "11.0.0.1",
        "9.255.255.255",
        "127.0.0.1",
        "fd00:2::5",
        "fd00:1:0:1::5",
        "::1",
        "::ffff:172.18.0.6",
        # No address: a server that cannot tell, or another kind of socket.
        None,
        "",
        "unix",
        "172.18.0.5:50000",
        "172.18.0.5 ",
        "172.18.0.5, 172.18.0.5",
        "[fd00:1::5]",
        "fd00:1::5%eth0",
        "fd00:1::5%5",
        "0172.18.0.5",
        "172.18.0.5\n",
    ],
)
def test_any_other_peer_is_no_proxy(peer: str | None) -> None:
    proxies = read_proxies("172.18.0.5, 10.0.0.0/8, fd00:1::/64")

    assert proxies.trusts(peer) is False


# The address a request comes from

PROXIES = "172.18.0.5, 10.0.0.0/8"
CLIENT = "203.0.113.7"


@pytest.mark.parametrize("peer", ["203.0.113.7", "172.18.0.4", "127.0.0.1"])
@pytest.mark.parametrize(
    "lines",
    [(), ("198.51.100.1",), ("198.51.100.1, 172.18.0.5",), ("198.51.100.1", "198.51.100.2")],
)
def test_a_peer_that_is_no_proxy_is_the_client_whatever_it_says(
    peer: str, lines: tuple[str, ...]
) -> None:
    # Whoever reaches the port can write the header, and would take any address it likes.
    assert read_proxies(PROXIES).client(peer, forwarded(*lines)) == peer


@pytest.mark.parametrize(
    ("peer", "lines", "client"),
    [
        ("172.18.0.5", ("203.0.113.7",), CLIENT),
        ("172.18.0.5", (" 203.0.113.7 ",), CLIENT),
        ("172.18.0.5", ("2001:db8::7",), "2001:db8::7"),
        ("172.18.0.5", ("2001:DB8:0:0::7",), "2001:db8::7"),
        ("172.18.0.5", ("::ffff:203.0.113.7",), CLIENT),
        # What stands before the address that the proxy added came with the request, and
        # anyone can have written it.
        ("172.18.0.5", ("198.51.100.1, 203.0.113.7",), CLIENT),
        ("172.18.0.5", ("198.51.100.1,203.0.113.7",), CLIENT),
        ("172.18.0.5", ("not an address, 172.18.0.5, 203.0.113.7",), CLIENT),
        ("172.18.0.5", ("172.18.0.5, 203.0.113.7",), CLIENT),
        # Two proxies in a row: the one in front added the client, the next one added it.
        ("172.18.0.5", ("203.0.113.7, 10.0.0.9",), CLIENT),
        ("172.18.0.5", ("198.51.100.1, 203.0.113.7, 10.0.0.9, 10.0.0.8",), CLIENT),
        # Each on a line of its own, in the order they were added.
        ("172.18.0.5", ("198.51.100.1", "203.0.113.7"), CLIENT),
        ("172.18.0.5", ("198.51.100.1, 203.0.113.7", "10.0.0.9"), CLIENT),
        ("10.1.2.3", ("203.0.113.7",), CLIENT),
        ("::ffff:172.18.0.5", ("203.0.113.7",), CLIENT),
    ],
)
def test_behind_a_proxy_the_client_is_the_last_address_that_is_no_proxy(
    peer: str, lines: tuple[str, ...], client: str
) -> None:
    assert read_proxies(PROXIES).client(peer, forwarded(*lines)) == client


@pytest.mark.parametrize(
    ("lines", "client"),
    [
        # The proxy says nothing: all that is known is the proxy.
        ((), "172.18.0.5"),
        # Every address is a proxy: the request began at the first of them.
        (("10.0.0.9",), "10.0.0.9"),
        (("10.0.0.7, 10.0.0.9",), "10.0.0.7"),
        (("172.18.0.5",), "172.18.0.5"),
    ],
)
def test_a_request_that_began_at_a_proxy_comes_from_that_proxy(
    lines: tuple[str, ...], client: str
) -> None:
    assert read_proxies(PROXIES).client("172.18.0.5", forwarded(*lines)) == client


@pytest.mark.parametrize(
    "lines",
    [
        ("",),
        ("unknown",),
        ("203.0.113.7:50000",),
        ("[2001:db8::7]",),
        ("[2001:db8::7]:50000",),
        ("fe80::7%eth0",),
        ("2001:db8::7%7",),
        # A space of another kind than the one between the entries of a header.
        ("203.0.113.7\u00a0",),
        ("\u00a0203.0.113.7",),
        ("203.0.113.7;198.51.100.1",),
        ("203.0.113.7 198.51.100.1",),
        ("203.0.113.7,",),
        ("203.0.113.7, ",),
        ("203.0.113.7, , 10.0.0.9",),
        ("0203.0.113.7",),
        ("203.0.113.7", ""),
        ("203.0.113.7, unknown, 10.0.0.9",),
        # Bytes that are no plain letters or digits.
        ("203.0.113.\u00b9",),
    ],
)
def test_where_the_proxy_names_no_address_the_client_is_not_known(lines: tuple[str, ...]) -> None:
    # Not the address of the proxy, which every client behind it would then share.
    assert read_proxies(PROXIES).client("172.18.0.5", forwarded(*lines)) is None


@pytest.mark.parametrize("peer", [None, "", "unix", "172.18.0.5:50000"])
def test_a_peer_without_an_address_is_not_known(peer: str | None) -> None:
    assert read_proxies(PROXIES).client(peer, forwarded("203.0.113.7")) is None


def test_the_address_of_a_client_is_written_in_one_form() -> None:
    proxies = read_proxies(PROXIES)

    assert proxies.client("::ffff:203.0.113.7", []) == CLIENT
    assert proxies.client("2001:DB8:0:0:0:0:0:7", []) == "2001:db8::7"
    assert proxies.client("203.0.113.7", []) == CLIENT


def test_a_very_long_header_is_read_from_its_end() -> None:
    line = ", ".join(["198.51.100.1"] * 100_000 + [CLIENT])

    assert read_proxies(PROXIES).client("172.18.0.5", forwarded(line)) == CLIENT


def test_only_that_header_says_where_a_request_comes_from() -> None:
    headers = [
        (b"x-real-ip", b"198.51.100.1"),
        (b"forwarded", b"for=198.51.100.1"),
        (b"cf-connecting-ip", b"198.51.100.1"),
        (b"x-forwarded-for-original", b"198.51.100.1"),
        (b"x-forwarded-for", b"203.0.113.7"),
    ]

    assert read_proxies(PROXIES).client("172.18.0.5", headers) == CLIENT


# The header in which a proxy names the reader


@pytest.mark.parametrize(
    ("written", "header"),
    [
        ("Remote-User", "remote-user"),
        ("X-Forwarded-User", "x-forwarded-user"),
        ("X-Forwarded-Email", "x-forwarded-email"),
        ("Tailscale-User-Login", "tailscale-user-login"),
        ("remote-user", "remote-user"),
        ("REMOTE-USER", "remote-user"),
        ("  Remote-User\n", "remote-user"),
        ("X-User", "x-user"),
        ("User2", "user2"),
        ("a", "a"),
        ("a" * 64, "a" * 64),
    ],
)
def test_the_name_of_a_header_is_read_in_small_letters(written: str, header: str) -> None:
    # As a server gives the names of the headers of a request.
    assert read_header(written) == header


NO_HEADER = "the name of a header is letters, digits and hyphens, such as Remote-User"


@pytest.mark.parametrize(
    "written",
    [
        "",
        "  ",
        "Remote User",
        "Remote-User:",
        "Remote-User: alice",
        "Remote_User",
        "-Remote-User",
        "Remote-User-",
        "Remote--User",
        "2User",
        "Remote-User, X-Forwarded-User",
        "Remote-User\r\nX-Injected: 1",
        "R\u00e9mote-User",
        "a" * 65,
    ],
)
def test_what_is_no_name_of_a_header_is_refused(written: str) -> None:
    with pytest.raises(Rejected) as refusal:
        read_header(written)

    assert str(refusal.value) == NO_HEADER


# The names of the readers that are let in


@pytest.mark.parametrize(
    ("written", "users"),
    [
        ("alice", {"alice"}),
        ("alice@example.com", {"alice@example.com"}),
        ("alice, bob", {"alice", "bob"}),
        ("alice,bob", {"alice", "bob"}),
        ("alice bob", {"alice", "bob"}),
        ("  alice ,\n bob@example.com  ", {"alice", "bob@example.com"}),
        ("alice, alice", {"alice"}),
        # A name is taken as it is written: the proxy sends it in one way.
        ("Alice, alice", {"Alice", "alice"}),
        ("EXAMPLE\\alice", {"EXAMPLE\\alice"}),
        ("a" * 254, {"a" * 254}),
    ],
)
def test_the_names_of_the_readers_are_read_from_a_list(written: str, users: set[str]) -> None:
    assert read_users(written) == users


NO_USER = "a name is one word of plain letters, digits and signs, of 254 characters at most"
NOBODY = "the list names nobody"


@pytest.mark.parametrize(
    ("written", "reason"),
    [
        ("", NOBODY),
        (" , ", NOBODY),
        ("alice, b\u00f6b", NO_USER),
        ("\u0430\u043b\u0438\u0441\u0430", NO_USER),
        ("alice\x00", NO_USER),
        ("alice\x7f", NO_USER),
        ("a" * 255, NO_USER),
    ],
)
def test_what_is_no_list_of_names_is_refused(written: str, reason: str) -> None:
    with pytest.raises(Rejected) as refusal:
        read_users(written)

    assert str(refusal.value) == reason
    assert "alice" not in str(refusal.value)


# What a proxy says of the reader


def named(*lines: str, header: bytes = b"remote-user") -> list[tuple[bytes, bytes]]:
    sent = [(b"host", b"tfa.example.net"), (b"accept", b"text/html")]
    return sent + [(header, line.encode("latin-1")) for line in lines]


@pytest.mark.parametrize(
    "name", ["alice", "alice@example.com", "Alice", "EXAMPLE\\alice", "a" * 254, "~"]
)
def test_the_name_is_read_from_the_header_as_the_proxy_wrote_it(name: str) -> None:
    assert name_in(named(name), "remote-user") == name


def test_the_name_is_read_from_the_header_that_was_named_and_from_no_other() -> None:
    headers = [
        (b"x-forwarded-user", b"mallory"),
        (b"remote-user-2", b"mallory"),
        (b"x-remote-user", b"mallory"),
        (b"remote-user", b"alice"),
    ]

    assert name_in(headers, "remote-user") == "alice"
    assert name_in(headers, "x-forwarded-user") == "mallory"
    assert name_in(headers, "x-forwarded-email") is None


@pytest.mark.parametrize(
    "lines",
    [
        (),
        # Twice: a proxy that added its line to the one that came with the request. Which
        # of the two is the proxy's cannot be told.
        ("alice", "alice"),
        ("mallory", "alice"),
        ("alice", "mallory"),
        ("",),
        (" ",),
        ("alice, mallory",),
        ("alice mallory",),
        ("alice,",),
        ("b\u00f6b",),
        ("=?utf-8?q?B=C3=B6b?= x",),
        ("alice\x00",),
        ("a" * 255,),
    ],
)
def test_a_header_that_names_no_one_reader_names_nobody(lines: tuple[str, ...]) -> None:
    assert name_in(named(*lines), "remote-user") is None


def test_without_a_header_to_read_nobody_is_named() -> None:
    assert name_in(named("alice"), None) is None
