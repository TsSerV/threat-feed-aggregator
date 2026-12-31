"""The proxies in front of the dashboard, and what they are trusted to say.

A proxy that the operator names by its address may say two things of a request. Who its
reader is, in a header of the operator's choice: that is the proxy mode of the login. And
which address it came from, in `X-Forwarded-For`: that serves the limits on attempts to
sign in. From any other address neither is read, because whoever reaches the port can write
both.

Nothing here asks the network: a proxy is named by its address and never by its name.
"""

import re
from collections.abc import Iterable
from dataclasses import dataclass
from ipaddress import (
    IPv4Address,
    IPv4Network,
    IPv6Address,
    IPv6Network,
    ip_address,
    ip_network,
)

type Network = IPv4Network | IPv6Network

# The header in which a proxy says where a request came from, as a server names it.
_FORWARDED_FOR = b"x-forwarded-for"
# What follows an IPv6 address to name a network card. Such an address holds on one
# machine only, and it is the one form that the reader of addresses takes and this does not.
_CARD = "%"
# An address, or a network as an address with the number of its bits, as a number is
# written, and in no other way to write a network.
_NETWORK = re.compile(r"[0-9a-fA-F:.]+(/(0|[1-9][0-9]{0,2}))?")
# The 96 bits before an IPv4 address that is written as an IPv6 address.
_MAPPED_BITS = 96
# What separates the entries of a list of the operator.
_BETWEEN = re.compile(r"[,\s]+")
# The name of a header: words of letters and digits with hyphens between them.
_HEADER = re.compile(r"[A-Za-z][A-Za-z0-9]*(-[A-Za-z0-9]+)*")
_MAX_HEADER = 64
# The name of a reader as a proxy sends it, a login or an address of mail: one word of
# visible ASCII without a comma, which separates names.
_NAME = re.compile(r"[!-+\--~]{1,254}")


class Rejected(ValueError):
    """What the operator wrote of a proxy cannot be used. The message says why and repeats
    nothing of it.
    """


@dataclass(frozen=True)
class TrustedProxies:
    """The addresses from which a proxy is believed. Without any, nobody is.

    There is no other way to one than through the check, so a network of every address is
    never among them.
    """

    networks: tuple[Network, ...] = ()

    def __post_init__(self) -> None:
        for network in self.networks:
            if not isinstance(network, IPv4Network | IPv6Network) or _as_ipv4(network) != network:
                raise Rejected("an entry is not a network in the form it is kept in")
            if network.prefixlen == 0:
                raise Rejected(
                    "a network of every address trusts whoever reaches the port: "
                    "name the addresses of the proxy"
                )

    def trusts(self, peer: str | None) -> bool:
        """Whether a request whose connection comes from that address comes from a proxy."""
        address = _address(peer)
        return address is not None and self._holds(address)

    def client(self, peer: str | None, headers: Iterable[tuple[bytes, bytes]]) -> str | None:
        """The address a request comes from, or None where that cannot be said.

        That is the peer of its connection. Where the peer is a proxy, it is the address the
        proxy says it got the request from: each proxy adds the one it saw to the end of
        `X-Forwarded-For`, so the last address that is no proxy is the client. What stands
        before it came with the request, and anyone can have written it.
        """
        client = _address(peer)
        if client is None or not self._holds(client):
            return None if client is None else str(client)
        lines = [value.decode("latin-1") for name, value in headers if name == _FORWARDED_FOR]
        for entry in reversed(",".join(lines).split(",") if lines else []):
            hop = _address(entry.strip(" \t"))
            if hop is None:
                # Not the address of the proxy in its place: every client would share it.
                return None
            client = hop
            if not self._holds(hop):
                break
        return str(client)

    def _holds(self, address: IPv4Address | IPv6Address) -> bool:
        return any(address in network for network in self.networks)


def read_proxies(text: str) -> TrustedProxies:
    """The addresses and networks in a list of the operator, or `Rejected` with the reason."""
    entries = [entry for entry in _BETWEEN.split(text) if entry]
    if not entries:
        raise Rejected("the list names no address")
    return TrustedProxies(tuple(_network(entry) for entry in entries))


def read_header(text: str) -> str:
    """The name of the header in which a proxy names the reader, in small letters, as a
    server gives the names of the headers of a request. Or `Rejected` with the reason.
    """
    name = text.strip()
    if len(name) > _MAX_HEADER or not _HEADER.fullmatch(name):
        raise Rejected("the name of a header is letters, digits and hyphens, such as Remote-User")
    return name.lower()


def read_users(text: str) -> frozenset[str]:
    """The names of the readers in a list of the operator, as a proxy writes them, or
    `Rejected` with the reason.
    """
    names = [name for name in _BETWEEN.split(text) if name]
    if not names:
        raise Rejected("the list names nobody")
    if not all(_NAME.fullmatch(name) for name in names):
        raise Rejected(
            "a name is one word of plain letters, digits and signs, of 254 characters at most"
        )
    return frozenset(names)


def name_in(headers: Iterable[tuple[bytes, bytes]], header: str | None) -> str | None:
    """The name that a request gives its reader in that header, or None where it gives no
    one name: no such header, or more than one, or a value that is no name.

    A proxy that adds its line to one that came with the request sends two. Which of them
    is the proxy's cannot be told, so two are none.
    """
    if header is None:
        return None
    values = [value for name, value in headers if name == header.encode("ascii")]
    if len(values) != 1:
        return None
    name = values[0].decode("latin-1")
    return name if _NAME.fullmatch(name) else None


def _address(text: str | None) -> IPv4Address | IPv6Address | None:
    """An address in the one form it is compared in, or None for what is none: no
    brackets, no port, no space, and no network card.
    """
    if text is None or _CARD in text:
        return None
    try:
        address = ip_address(text)
    except ValueError:
        return None
    if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
        # An IPv4 client, as a server that listens on both kinds of address names it.
        return address.ipv4_mapped
    return address


def _network(entry: str) -> Network:
    no_address = Rejected(
        "an entry is neither an address nor a network, such as 172.18.0.5 or 172.18.0.0/16"
    )
    if not _NETWORK.fullmatch(entry):
        raise no_address
    try:
        # Strict: an address with bits set beyond its network is neither the one nor the
        # other, and which was meant is not guessed.
        return _as_ipv4(ip_network(entry, strict=True))
    except ValueError:
        raise no_address from None


def _as_ipv4(network: Network) -> Network:
    """A network of IPv4 addresses that is written as one of IPv6 addresses, as the IPv4
    network it is: the peer of a connection is compared as an IPv4 address.
    """
    if not isinstance(network, IPv6Network):
        return network
    mapped = network.network_address.ipv4_mapped
    if mapped is None:
        return network
    # Such a network has those 96 bits and more: with fewer, its first address is no
    # IPv4 address.
    return IPv4Network((mapped, network.prefixlen - _MAPPED_BITS))
