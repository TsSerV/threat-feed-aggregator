"""The base URL: the address by which a browser reaches the dashboard.

The dashboard speaks plain HTTP and sees nothing of what stands in front of it: a proxy that
ends TLS, a tunnel, another port. So the operator says where it lives, as a browser sees it,
and from that follow the name that a request may be for, the origin that a request which
changes something has to come from, and whether the cookie of a session is one of `https`.

Without a base URL the dashboard lives on this machine and answers to its names alone.
"""

import re
from dataclasses import dataclass
from ipaddress import AddressValueError, IPv4Address, IPv6Address

# The names this machine has for itself.
_THIS_MACHINE = ("localhost", "127.0.0.1", "[::1]")
# One of them as a request names it, with an optional port.
LOOPBACK_HOST = re.compile(
    "(" + "|".join(re.escape(name) for name in _THIS_MACHINE) + r")(:[0-9]{1,5})?",
    # In any case, and of the letters of ASCII alone.
    re.IGNORECASE | re.ASCII,
)

# The port that a browser leaves out of an address, and of what it says about one.
_USUAL_PORT = {"http": 80, "https": 443}
# A name as DNS has it: parts of letters, digits and hyphens, none of which begins or ends
# with a hyphen. A name in another script is written in these letters too, which is how a
# browser sends it.
_NAME = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*")
_MAX_NAME = 253
# What is read as an IPv4 address and not as a name, and what an IPv6 address is made of.
# The second leaves out the % that names a network card: such an address holds on one
# machine only.
_DIGITS_AND_DOTS = re.compile(r"[0-9.]+")
_IPV6 = re.compile(r"[0-9a-f:.]+")
# An IPv6 address in its brackets, and what follows a colon after them.
_BRACKETED = re.compile(r"\[([^\]]*)\](?::(.*))?")
# No sign, no leading zero, and the digits of ASCII alone.
_PORT = re.compile(r"[1-9][0-9]{0,4}")
_MAX_PORT = 65535


class Rejected(ValueError):
    """A base URL cannot be used. The message says why and repeats nothing of it."""


@dataclass(frozen=True)
class BaseUrl:
    """Where the dashboard lives, in the one form a browser writes it in.

    There is no other way to one than through the check, so a request is never compared
    with parts that were not looked at.
    """

    # http or https.
    scheme: str
    # In small letters; an IPv6 address in its brackets.
    host: str
    # None where it is the usual port of the scheme, which a browser leaves out.
    port: int | None

    def __post_init__(self) -> None:
        usual = _USUAL_PORT.get(self.scheme)
        # Read anew, the parts are what they were: nothing in them is in another form.
        if (
            usual is None
            or self.port == usual
            or _host_and_port(self._authority) != (self.host, self.port)
        ):
            raise Rejected("the parts are not those of an address as a browser writes it")

    @property
    def origin(self) -> str:
        """What a browser says a request comes from when a page of the dashboard sent it."""
        return self.scheme + "://" + self._authority

    @property
    def names(self) -> frozenset[str]:
        """The names by which a request may ask for the dashboard, as its Host header gives
        them. With the usual port of the scheme a browser names the host alone; a proxy in
        front may add that port, and means the same.
        """
        if self.port is None:
            return frozenset({self.host, f"{self.host}:{_USUAL_PORT[self.scheme]}"})
        return frozenset({self._authority})

    @property
    def secure(self) -> bool:
        """Whether a browser reaches the dashboard with TLS."""
        return self.scheme == "https"

    @property
    def local(self) -> bool:
        """Whether the host is a name of this machine, which the dashboard answers to
        whatever it is told.
        """
        return self.host in _THIS_MACHINE

    @property
    def _authority(self) -> str:
        return self.host if self.port is None else f"{self.host}:{self.port}"


def read(text: str) -> BaseUrl:
    """The base URL in a text that comes from outside, or `Rejected` with the reason.

    Only a scheme, a host and a port are taken, and nothing is guessed: what a browser would
    make of a sloppy address is not what the operator checked.
    """
    # A pasted value has a space at its end.
    scheme, separator, rest = text.strip().partition("://")
    scheme = scheme.lower()
    if not separator or scheme not in _USUAL_PORT:
        raise Rejected("an address of the dashboard starts with http:// or https://")
    authority = re.split("[/?#]", rest, maxsplit=1)[0]
    after = rest[len(authority) :]
    if "@" in authority:
        raise Rejected("an address of the dashboard names no user and no password")
    if "?" in after or "#" in after:
        raise Rejected("an address of the dashboard has no ? and no # in it")
    if after not in ("", "/"):
        raise Rejected(
            "the dashboard cannot live under a path: the address ends after the host and its port"
        )
    host, port = _host_and_port(authority)
    return BaseUrl(scheme, host, None if port == _USUAL_PORT[scheme] else port)


def _host_and_port(authority: str) -> tuple[str, int | None]:
    bracketed = _BRACKETED.fullmatch(authority)
    if bracketed:
        host, port = _ipv6(bracketed[1]), bracketed[2]
        return host, None if port is None else _port(port)
    name, colon, port = authority.rpartition(":")
    if not colon:
        return _name_or_ipv4(authority), None
    return _name_or_ipv4(name), _port(port)


def _name_or_ipv4(written: str) -> str:
    host = written.lower()
    if len(host) > _MAX_NAME or not _NAME.fullmatch(host):
        raise _no_host()
    if _DIGITS_AND_DOTS.fullmatch(host):
        # A browser reads such a host as an address, so it has to be one, in the one form
        # that an IPv4 address is taken in.
        try:
            IPv4Address(host)
        except AddressValueError:
            raise _no_host() from None
    return host


def _ipv6(written: str) -> str:
    if not _IPV6.fullmatch(written.lower()):
        raise _no_host()
    try:
        # In the one form that a browser writes an address in.
        return f"[{IPv6Address(written).compressed}]"
    except AddressValueError:
        raise _no_host() from None


def _port(written: str) -> int:
    if not _PORT.fullmatch(written) or int(written) > _MAX_PORT:
        raise Rejected("the port is not a number from 1 to 65535")
    return int(written)


def _no_host() -> Rejected:
    return Rejected(
        "the host is not a name of plain letters, digits, hyphens and dots, or an address"
    )
