"""How often a password may be tried: the limits on attempts to sign in.

Verifying a password costs memory by design, 64 MiB for a hash that is made here, so one is
verified at a time. A few attempts wait for their turn, and more than those are refused at
once: attempts in parallel cannot use up the container.

After wrong passwords the wait before the next attempt grows. It grows for the address that
the wrong passwords came from, and for everyone together, because whoever guesses can have
many addresses. The wait of everyone stays short, so that whoever knows the password still
gets a turn while someone else keeps failing.

All of it is kept in memory: a wrong password writes nothing to the database, and a restart
forgets every count. A browser that is signed in is not asked for a password, so no wait
reaches it.
"""

import math
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from ipaddress import IPv6Address, ip_address

# An address may send this many wrong passwords without a wait: people mistype. The next
# attempt then waits a second, and twice as long after every further wrong password, up to
# the longest wait. At that an address tries four passwords an hour.
FREE = 5
LONGEST = 15 * 60
# The same for everyone together, whatever the address: more wrong passwords before the
# first wait, and a longest wait that whoever knows the password can sit out.
FREE_FOR_ALL = 20
LONGEST_FOR_ALL = 60
# Wrong passwords are forgotten when none has come for this long, in seconds. Longer than
# the longest wait, so no wait ends by being forgotten.
FORGOTTEN_AFTER = 60 * 60
# How many attempts wait for their turn while a password is being verified. A verification
# takes 0.3 s on half a core, so the last in the line waits a second or two.
WAITING = 4
# What an attempt is told that found the line full, in seconds.
BUSY = 1

# The name under which the wrong passwords of everyone are counted: no address is empty.
_EVERYONE = ""


class TooSoon(Exception):
    """An attempt is not taken now. `seconds` says when one will be: whole seconds, and one
    at the least.
    """

    def __init__(self, seconds: int) -> None:
        super().__init__()
        self.seconds = seconds


@dataclass(frozen=True)
class _Limit:
    """Whose wrong passwords are counted together, how many of them go without a wait, and
    the longest wait after more.
    """

    name: str
    free: int
    longest: int


@dataclass(frozen=True)
class _Failures:
    """The wrong passwords in a row, and when the last of them came."""

    count: int
    last: float


class Attempts:
    """Takes the attempts to sign in, one at a time, and remembers the wrong ones."""

    def __init__(self, timer: Callable[[], float] = time.monotonic) -> None:
        # Seconds that only go forward. The clock of the day can be set back, and a wait
        # would then last as long as it was set back.
        self._timer = timer
        self._turn = threading.Lock()
        # Written only by the attempt whose turn it is, so the turn is its lock as well.
        self._failures: dict[str, _Failures] = {}
        # A place for the one that is being verified, and one for each that waits.
        self._places = threading.BoundedSemaphore(WAITING + 1)

    def take(self, client: str | None, is_right: Callable[[], bool]) -> bool:
        """Whether the password of an attempt is right, as `is_right` finds out when the
        turn of the attempt has come. `TooSoon` if it is not taken: its address has to
        wait, or everyone has, or the line is full. Nothing is verified then.

        `client` is the address the attempt comes from, or None where that is not known.
        """
        address = _address_of(client)
        # An attempt is counted with everyone, and with its address where it has one.
        limits = [_Limit(_EVERYONE, FREE_FOR_ALL, LONGEST_FOR_ALL)]
        if address is not None:
            limits.append(_Limit(address, FREE, LONGEST))
        self._refuse_while_waiting(limits)
        if not self._places.acquire(blocking=False):
            raise TooSoon(BUSY)
        try:
            with self._turn:
                # Again: the ones that were verified in the meantime may have been wrong.
                self._refuse_while_waiting(limits)
                if is_right():
                    if address is not None:
                        self._failures.pop(address, None)
                    return True
                self._count(limits)
                return False
        finally:
            self._places.release()

    def _refuse_while_waiting(self, limits: list[_Limit]) -> None:
        now = self._timer()
        left = max(self._left(limit, now) for limit in limits)
        if left > 0:
            raise TooSoon(math.ceil(left))

    def _left(self, limit: _Limit, now: float) -> float:
        """How many seconds are left of the wait of an address, or of everyone."""
        failures = self._failures.get(limit.name)
        if failures is None:
            return 0
        return failures.last + _wait_after(failures.count, limit) - now

    def _count(self, limits: list[_Limit]) -> None:
        """Count a wrong password, and let go of the ones that are forgotten."""
        now = self._timer()
        kept = {
            name: failures
            for name, failures in self._failures.items()
            if now - failures.last < FORGOTTEN_AFTER
        }
        for limit in limits:
            before = kept.get(limit.name)
            kept[limit.name] = _Failures(1 if before is None else before.count + 1, last=now)
        self._failures = kept


def _wait_after(failures: int, limit: _Limit) -> int:
    """How many seconds the next attempt waits after that many wrong passwords in a row."""
    doublings = failures - limit.free
    if doublings < 0:
        return 0
    # A number is below two to the power of its length in bits, and not below any smaller
    # power of two: the powers up to there are waits, and from there on the longest is.
    return limit.longest if doublings >= limit.longest.bit_length() else 1 << doublings


def _address_of(client: str | None) -> str | None:
    """The name under which the wrong passwords of a client are counted, or None for a
    client that has no address.

    An IPv4 address is counted by itself. An IPv6 address is counted with its network of
    64 bits: one subscriber is given such a network whole, and can take any address in it.
    """
    try:
        address = ip_address(client or "")
    except ValueError:
        return None
    if isinstance(address, IPv6Address):
        # An IPv4 client, as a server that listens on both kinds of address names it.
        if address.ipv4_mapped is not None:
            return str(address.ipv4_mapped)
        return str(IPv6Address(int(address) >> 64 << 64))
    return str(address)
