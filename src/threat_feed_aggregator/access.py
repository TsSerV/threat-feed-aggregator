"""Who may use the dashboard: the door that every request passes while the login is on.

Everything is behind the door unless it is named here as open, so a page that is added later
is guarded without anyone remembering to guard it. A browser that signed in carries the id
of its session in a cookie, and nothing else says who it is.

Where a proxy in front has already asked who the reader is, the door is another one: it
believes what the proxy says, and only the proxy.

The form of the login is the one request of the dashboard that carries a body: a password
cannot stand in an address, which the history of the browser keeps. This module reads it.

How often a password may be tried is the matter of `attempts`, and the door verifies none
that was not taken there.
"""

from collections.abc import Callable, Iterable
from datetime import datetime
from enum import Enum
from urllib.parse import parse_qsl

from sqlalchemy import Engine
from sqlalchemy.exc import OperationalError

from threat_feed_aggregator import sessions
from threat_feed_aggregator.attempts import Attempts
from threat_feed_aggregator.database import is_busy
from threat_feed_aggregator.passwords import Hash, matches
from threat_feed_aggregator.proxies import TrustedProxies, name_in

# The cookie that holds the id of a session.
COOKIE = "tfa_session"
# Its name where a browser reaches the dashboard with https. A browser takes a cookie whose
# name starts like this only from the host itself, over TLS, for every path and for no
# domain, so a site next to the dashboard can neither set one nor put one in front of it.
SECURE_COOKIE = "__Host-" + COOKIE
LOGIN = "/login"
LOGOUT = "/logout"
# What needs no session. The health check of the container asks without one, and the page
# that turns a visitor away wants its style: neither says anything of what is stored.
HEALTH = "/health"
STATIC = "/static/"
# The form of the login may be this long: a password of 1,024 characters of four bytes
# each, every byte written as %XX, is 12 KiB.
MAX_FORM_BYTES = 16 * 1024


class Refusal(Enum):
    """Why the door does not let a request in."""

    # The login is on and no password is set: there is nothing to sign in with.
    LOCKED = "locked"
    # The request carries no session that is alive.
    SIGNED_OUT = "signed out"
    # In the proxy mode: the request does not come from an address of the proxy.
    NOT_THE_PROXY = "not the proxy"
    # It comes from the proxy, which names no one reader.
    UNNAMED = "unnamed"
    # The proxy names a reader that is not among those the dashboard lets in.
    NOT_LET_IN = "not let in"


def session_id_in(headers: Iterable[tuple[bytes, bytes]], cookie: str) -> str | None:
    """The id in the session cookie of a request, or None where it has no cookie of that
    name, or more than one.

    A site next to the dashboard can put a cookie of the plain name in front of the real
    one. Which of two is the dashboard's cannot be told, so two are none.
    """
    values = [
        value
        for name, line in headers
        if name == b"cookie"
        for pair in line.decode("latin-1").split(";")
        for key, _, value in [pair.strip().partition("=")]
        if key == cookie
    ]
    if len(values) != 1 or not sessions.is_id(values[0]):
        return None
    return values[0]


def password_in(body: bytes) -> str | None:
    """The password in the body of the login form, as a browser encodes a form, or None for
    a body that is not that form: the one field, named `password`, and nothing else.
    """
    try:
        fields = parse_qsl(
            # A browser writes every byte that is no plain letter as %XX.
            body.decode("ascii"),
            keep_blank_values=True,
            strict_parsing=True,
            errors="strict",
        )
    except ValueError:
        return None
    if len(fields) != 1 or fields[0][0] != "password":
        return None
    return fields[0][1]


class Door:
    """What the login needs to know: the password that is set, and who is signed in."""

    def __init__(
        self,
        engine: Engine,
        impatient: Engine,
        known: Hash | None,
        clock: Callable[[], datetime],
        attempts: Attempts,
        cookie: str,
    ) -> None:
        self._engine = engine
        # For the one write that can be left out: it does not wait for a lock.
        self._impatient = impatient
        self._known = known
        self._mark = sessions.mark_of(known) if known is not None else ""
        self._clock = clock
        self._attempts = attempts
        # The name of the cookie that holds the id of a session: the one that is set, and
        # the only one that is read.
        self.cookie = cookie

    def refusal(
        self, path: str, headers: Iterable[tuple[bytes, bytes]], peer: str | None
    ) -> Refusal | None:
        """Why a request for that path is not let in, or None if it is. Where its
        connection comes from, `peer`, opens nothing here: a session does.
        """
        if path == HEALTH or path.startswith(STATIC):
            return None
        if self._known is None:
            return Refusal.LOCKED
        if path == LOGIN or self.signed_in(headers):
            return None
        return Refusal.SIGNED_OUT

    def signed_in(self, headers: Iterable[tuple[bytes, bytes]]) -> bool:
        """Whether a request carries a session that is alive."""
        session_id = session_id_in(headers, self.cookie)
        if session_id is None or self._known is None:
            return False
        now = self._clock()
        with self._engine.connect() as connection:
            found = sessions.find(connection, session_id, made_with=self._mark, now=now)
        if found is None:
            return False
        if found.due:
            self._note_visit(session_id, now)
        return True

    def sign_in(self, password: str, client: str | None) -> str | None:
        """Start a session if the password is the one that is set, and return its id.

        `client` is the address the attempt comes from, where that is known. An attempt
        that comes too soon after wrong ones, or while too many others wait, is not
        verified: `attempts.TooSoon` says how long to wait.
        """
        known = self._known
        if known is None or not self._attempts.take(client, lambda: matches(known, password)):
            return None
        with self._engine.begin() as connection:
            return sessions.start(connection, made_with=self._mark, now=self._clock())

    def sign_out(self, headers: Iterable[tuple[bytes, bytes]]) -> None:
        """End the session that a request carries."""
        session_id = session_id_in(headers, self.cookie)
        if session_id is not None:
            with self._engine.begin() as connection:
                sessions.end(connection, session_id)

    def _note_visit(self, session_id: str, now: datetime) -> None:
        """Write down that a session was used, unless the worker holds the lock: no page
        waits for this. A later page writes it then.
        """
        try:
            with self._impatient.begin() as connection:
                sessions.touch(connection, session_id, now=now)
        except OperationalError as error:
            if not is_busy(error):
                raise


class ProxyDoor:
    """The door where a proxy in front of the dashboard has asked who the reader is.

    A request is let in when its connection comes from an address of the proxy and the
    header that the operator named gives a reader who is on the operator's list. From any
    other address a request is refused whatever its headers say: whoever reaches the port
    can write them. There is no session, no cookie and no page to sign in on.
    """

    def __init__(self, proxies: TrustedProxies, header: str | None, users: frozenset[str]) -> None:
        self._proxies = proxies
        self._header = header
        self._users = users

    def refusal(
        self, path: str, headers: Iterable[tuple[bytes, bytes]], peer: str | None
    ) -> Refusal | None:
        """Why a request for that path is not let in, or None if it is. `peer` is the
        address its connection comes from.
        """
        if path == HEALTH or path.startswith(STATIC):
            return None
        if not self._proxies.trusts(peer):
            return Refusal.NOT_THE_PROXY
        name = self.named(headers)
        if name is None:
            return Refusal.UNNAMED
        return None if name in self._users else Refusal.NOT_LET_IN

    def named(self, headers: Iterable[tuple[bytes, bytes]]) -> str | None:
        """The name that a request gives its reader, or None where it gives no one name.
        It is the word of a proxy only where the request came from one.
        """
        return name_in(headers, self._header)
