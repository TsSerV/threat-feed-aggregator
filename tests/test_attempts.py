import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager

import pytest

from threat_feed_aggregator import attempts
from threat_feed_aggregator.attempts import Attempts, TooSoon

HERE = "192.0.2.1"
THERE = "198.51.100.7"
# How long a test waits for a thread before it calls the thread stuck.
SOON = 5.0


class Timer:
    """A timer that a test sets, in seconds."""

    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def timer() -> Timer:
    return Timer()


@pytest.fixture
def limits(timer: Timer) -> Attempts:
    return Attempts(timer)


def right() -> bool:
    return True


def wrong() -> bool:
    return False


def never() -> bool:
    raise AssertionError("a password was verified that should not have been")


def fail(limits: Attempts, timer: Timer, client: str | None, times: int = 1) -> None:
    """Try wrong passwords from an address, each as soon as it is taken."""
    for _ in range(times):
        while True:
            try:
                assert limits.take(client, wrong) is False
            except TooSoon as early:
                timer.now += early.seconds
            else:
                break


def wait_of(limits: Attempts, client: str | None) -> int:
    """How many seconds an attempt from an address is told to wait: it is refused."""
    with pytest.raises(TooSoon) as early:
        limits.take(client, never)
    return early.value.seconds


def others(count: int) -> list[str]:
    """That many addresses, each with no failure of its own."""
    return [f"203.0.113.{number}" for number in range(1, count + 1)]


# What an attempt is told


def test_an_attempt_is_right_or_wrong_as_the_check_says(limits: Attempts) -> None:
    assert limits.take(HERE, right) is True
    assert limits.take(HERE, wrong) is False


def test_the_numbers_are_the_ones_that_were_chosen() -> None:
    # Five wrong passwords at once, then a second, doubled each time up to a quarter of an
    # hour. For everyone together twenty, and up to a minute.
    assert (attempts.FREE, attempts.LONGEST) == (5, 900)
    assert (attempts.FREE_FOR_ALL, attempts.LONGEST_FOR_ALL) == (20, 60)
    assert attempts.FORGOTTEN_AFTER == 3600
    assert (attempts.WAITING, attempts.BUSY) == (4, 1)
    # A wait is over long before its failures are forgotten.
    assert attempts.FORGOTTEN_AFTER > attempts.LONGEST > attempts.LONGEST_FOR_ALL


def test_a_refusal_says_how_long_and_nothing_else() -> None:
    early = TooSoon(4)

    assert early.seconds == 4
    assert str(early) == ""


# The wait of one address


def test_five_wrong_passwords_are_taken_without_a_wait(limits: Attempts) -> None:
    for _ in range(5):
        assert limits.take(HERE, wrong) is False


def test_after_five_wrong_passwords_the_next_attempt_waits_a_second(
    limits: Attempts, timer: Timer
) -> None:
    fail(limits, timer, HERE, 5)
    failed = timer.now

    assert wait_of(limits, HERE) == 1
    timer.now = failed + 0.999
    assert wait_of(limits, HERE) == 1
    timer.now = failed + 1
    assert limits.take(HERE, wrong) is False


@pytest.mark.parametrize(
    ("failures", "seconds"),
    [
        (5, 1),
        (6, 2),
        (7, 4),
        (8, 8),
        (9, 16),
        (10, 32),
        (11, 64),
        (12, 128),
        (13, 256),
        (14, 512),
        (15, 900),
        (16, 900),
        (40, 900),
    ],
)
def test_the_wait_doubles_with_every_wrong_password_up_to_a_quarter_of_an_hour(
    limits: Attempts, timer: Timer, failures: int, seconds: int
) -> None:
    fail(limits, timer, HERE, failures)

    assert wait_of(limits, HERE) == seconds
    timer.now += seconds - 0.5
    assert wait_of(limits, HERE) == 1
    timer.now += 0.5
    assert limits.take(HERE, wrong) is False


def test_what_is_left_of_a_wait_is_said_in_whole_seconds_rounded_up(
    limits: Attempts, timer: Timer
) -> None:
    fail(limits, timer, HERE, 7)

    timer.now += 0.25
    assert wait_of(limits, HERE) == 4
    timer.now += 0.75
    assert wait_of(limits, HERE) == 3
    timer.now += 2.5
    assert wait_of(limits, HERE) == 1


def test_an_attempt_that_is_refused_is_not_verified_and_does_not_lengthen_the_wait(
    limits: Attempts, timer: Timer
) -> None:
    fail(limits, timer, HERE, 6)
    failed = timer.now

    for step in range(100):
        timer.now = failed + step * 0.019
        assert wait_of(limits, HERE) in (1, 2)
    timer.now = failed + 2

    assert limits.take(HERE, wrong) is False


def test_the_right_password_is_not_taken_during_a_wait_either(
    limits: Attempts, timer: Timer
) -> None:
    fail(limits, timer, HERE, 5)

    with pytest.raises(TooSoon):
        limits.take(HERE, right)
    timer.now += 1

    assert limits.take(HERE, right) is True


def test_the_right_password_forgets_the_failures_of_its_address(
    limits: Attempts, timer: Timer
) -> None:
    fail(limits, timer, HERE, 7)
    timer.now += 4

    assert limits.take(HERE, right) is True

    # Five again without a wait, and then the wait starts at a second.
    for _ in range(5):
        assert limits.take(HERE, wrong) is False
    assert wait_of(limits, HERE) == 1


def test_an_address_starts_anew_after_an_hour_without_a_wrong_password(
    limits: Attempts, timer: Timer
) -> None:
    fail(limits, timer, HERE, 7)
    timer.now += 3600

    for _ in range(5):
        assert limits.take(HERE, wrong) is False
    assert wait_of(limits, HERE) == 1


def test_an_address_that_fails_within_the_hour_goes_on_where_it_was(
    limits: Attempts, timer: Timer
) -> None:
    fail(limits, timer, HERE, 7)
    timer.now += 3599.5

    assert limits.take(HERE, wrong) is False

    assert wait_of(limits, HERE) == 8


def test_each_address_waits_for_its_own_failures(limits: Attempts, timer: Timer) -> None:
    fail(limits, timer, HERE, 9)

    assert wait_of(limits, HERE) == 16
    assert limits.take(THERE, wrong) is False
    assert limits.take(THERE, right) is True
    # And the right password from elsewhere ends no wait here.
    assert wait_of(limits, HERE) == 16


# Which addresses are one


@pytest.mark.parametrize(
    "neighbour",
    [
        "2001:db8:1:2::1",
        "2001:db8:1:2:ffff:ffff:ffff:ffff",
        "2001:DB8:1:2:0:0:0:9",
        "2001:db8:1:2::",
    ],
)
def test_the_addresses_of_one_ipv6_network_wait_together(
    limits: Attempts, timer: Timer, neighbour: str
) -> None:
    # One subscriber is given a network of 64 bits, and can take any address in it.
    fail(limits, timer, "2001:db8:1:2:aaaa:bbbb:cccc:dddd", 5)

    assert wait_of(limits, neighbour) == 1


@pytest.mark.parametrize("stranger", ["2001:db8:1:3::1", "2001:db8:1::2", "2001:db9:1:2::1", "::1"])
def test_another_ipv6_network_does_not_wait_with_it(
    limits: Attempts, timer: Timer, stranger: str
) -> None:
    fail(limits, timer, "2001:db8:1:2:aaaa:bbbb:cccc:dddd", 5)

    assert limits.take(stranger, wrong) is False


def test_an_ipv4_address_is_itself_and_not_its_network(limits: Attempts, timer: Timer) -> None:
    fail(limits, timer, "192.0.2.1", 5)

    assert limits.take("192.0.2.2", wrong) is False
    assert wait_of(limits, "192.0.2.1") == 1


def test_an_ipv4_address_written_as_ipv6_is_the_same_address(
    limits: Attempts, timer: Timer
) -> None:
    # As a server that listens on both kinds of address names an IPv4 client.
    fail(limits, timer, "::ffff:192.0.2.1", 5)

    assert wait_of(limits, "192.0.2.1") == 1
    assert wait_of(limits, "::ffff:c000:201") == 1
    assert limits.take("::ffff:192.0.2.2", wrong) is False


def test_an_address_with_the_name_of_its_interface_is_that_address(
    limits: Attempts, timer: Timer
) -> None:
    fail(limits, timer, "fe80::1%eth0", 5)

    assert wait_of(limits, "fe80::2%eth1") == 1


# Without an address


@pytest.mark.parametrize("client", [None, "", "localhost", "unix:/run/tfa.sock", "192.0.2", "1"])
def test_without_an_address_only_the_limit_for_everyone_counts(
    limits: Attempts, timer: Timer, client: str | None
) -> None:
    for _ in range(20):
        assert limits.take(client, wrong) is False

    # It did not wait after five, as an address does. Now everyone waits.
    assert wait_of(limits, client) == 1
    assert wait_of(limits, HERE) == 1


def test_the_right_password_without_an_address_forgets_nobodys_failures(
    limits: Attempts, timer: Timer
) -> None:
    fail(limits, timer, None, 20)
    timer.now += 1

    assert limits.take(None, right) is True
    assert limits.take(None, wrong) is False

    # The twenty-first failure of everyone, and not the first.
    assert wait_of(limits, None) == 2


# The wait of everyone together


def test_everyone_waits_after_twenty_wrong_passwords_whoever_tried_them(
    limits: Attempts, timer: Timer
) -> None:
    for address in others(20):
        assert limits.take(address, wrong) is False

    # An address that never failed waits too.
    assert wait_of(limits, HERE) == 1
    timer.now += 1
    assert limits.take(HERE, right) is True


def test_nineteen_wrong_passwords_make_nobody_else_wait(limits: Attempts) -> None:
    for address in others(19):
        assert limits.take(address, wrong) is False

    assert limits.take(HERE, right) is True


@pytest.mark.parametrize(
    ("failures", "seconds"),
    [(20, 1), (21, 2), (22, 4), (23, 8), (24, 16), (25, 32), (26, 60), (27, 60), (120, 60)],
)
def test_the_wait_of_everyone_doubles_up_to_a_minute(
    limits: Attempts, timer: Timer, failures: int, seconds: int
) -> None:
    # Each from an address of its own, as someone with many addresses tries.
    for address in others(failures):
        fail(limits, timer, address)

    assert wait_of(limits, HERE) == seconds
    timer.now += seconds
    # So whoever knows the password gets a turn every minute, however long the others go on.
    assert limits.take(HERE, right) is True


def test_the_right_password_does_not_end_the_wait_of_everyone(
    limits: Attempts, timer: Timer
) -> None:
    for address in others(20):
        fail(limits, timer, address)
    timer.now += 1

    assert limits.take(HERE, right) is True
    assert limits.take(THERE, wrong) is False

    # The twenty-first failure of everyone: only time takes that count back.
    assert wait_of(limits, HERE) == 2


def test_everyone_starts_anew_after_an_hour_without_a_wrong_password(
    limits: Attempts, timer: Timer
) -> None:
    for address in others(22):
        fail(limits, timer, address)
    timer.now += 3600

    for address in others(20):
        assert limits.take(address, wrong) is False
    assert wait_of(limits, HERE) == 1


def test_the_longer_of_the_two_waits_is_the_one_that_counts(limits: Attempts, timer: Timer) -> None:
    # Nine from one address, and eleven more from others: twenty in all.
    fail(limits, timer, HERE, 9)
    for address in others(11):
        fail(limits, timer, address)

    # Sixteen seconds for the address with nine, and one second for everyone.
    assert wait_of(limits, HERE) == 16
    assert wait_of(limits, THERE) == 1


# One at a time


class Slow:
    """A check that takes as long as a test lets it, and counts who is in it."""

    def __init__(self, *, answer: bool = False) -> None:
        self.answer = answer
        self.go = threading.Event()
        self.entered = threading.Semaphore(0)
        self.calls = 0
        self.inside = 0
        self.most = 0
        self._lock = threading.Lock()

    def __call__(self) -> bool:
        with self._lock:
            self.calls += 1
            self.inside += 1
            self.most = max(self.most, self.inside)
        self.entered.release()
        assert self.go.wait(SOON)
        with self._lock:
            self.inside -= 1
        return self.answer


class Caller(threading.Thread):
    """One attempt, made in a thread of its own."""

    def __init__(self, limits: Attempts, client: str | None, check: Callable[[], bool]) -> None:
        super().__init__(daemon=True)
        self.limits = limits
        self.client = client
        self.check = check
        self.before = threading.Event()
        self.answer: bool | None = None
        self.refused: int | None = None

    def run(self) -> None:
        self.before.set()
        try:
            self.answer = self.limits.take(self.client, self.check)
        except TooSoon as early:
            self.refused = early.seconds


@contextmanager
def a_line(limits: Attempts, slow: Slow, clients: list[str]) -> Iterator[list[Caller]]:
    """One attempt that is being verified and the others behind it, waiting for their turn.
    The check is let go when the block ends, and every attempt is over then.
    """
    callers = [Caller(limits, client, slow) for client in clients]
    try:
        callers[0].start()
        assert slow.entered.acquire(timeout=SOON)
        for caller in callers[1:]:
            caller.start()
            assert caller.before.wait(SOON)
        # Each of them is at the line now, or will be before the test goes on.
        time.sleep(0.05)
        yield callers
    finally:
        slow.go.set()
        for caller in callers:
            if caller.ident is not None:
                caller.join(SOON)
    assert not any(caller.is_alive() for caller in callers)


def test_two_passwords_are_never_verified_at_the_same_time(limits: Attempts) -> None:
    slow = Slow()

    with a_line(limits, slow, others(5)) as callers:
        # One is in the check and four wait for it.
        assert (slow.calls, slow.inside) == (1, 1)

    assert [caller.answer for caller in callers] == [False] * 5
    assert slow.calls == 5
    assert slow.most == 1


def test_a_sixth_attempt_at_once_is_refused_without_waiting(limits: Attempts) -> None:
    slow = Slow()

    with a_line(limits, slow, others(5)) as callers:
        began = time.monotonic()
        assert wait_of(limits, HERE) == 1
        assert wait_of(limits, THERE) == 1
        assert time.monotonic() - began < 1

    # The five that were in the line were all taken.
    assert [caller.refused for caller in callers] == [None] * 5
    assert slow.calls == 5


def test_the_line_has_room_again_when_it_has_moved_on(limits: Attempts) -> None:
    slow = Slow()
    with a_line(limits, slow, others(5)):
        assert wait_of(limits, HERE) == 1

    again = Slow()
    with a_line(limits, again, others(5)) as callers:
        assert wait_of(limits, HERE) == 1

    assert [caller.answer for caller in callers] == [False] * 5


def test_an_address_that_has_to_wait_takes_no_place_in_the_line(
    limits: Attempts, timer: Timer
) -> None:
    fail(limits, timer, HERE, 7)
    slow = Slow()

    with a_line(limits, slow, others(1)):
        # While another password is verified, it is told its own wait at once, and does
        # not stand in the line to hear it.
        hasty = [Caller(limits, HERE, never) for _ in range(8)]
        for caller in hasty:
            caller.start()
        for caller in hasty:
            caller.join(1)
        stuck = [caller for caller in hasty if caller.is_alive()]
        told = [caller.refused for caller in hasty]

    assert stuck == []
    assert told == [4] * 8


def test_an_attempt_that_waited_for_its_turn_is_refused_if_its_address_has_to_wait_by_then(
    limits: Attempts, timer: Timer
) -> None:
    # Four wrong passwords so far, so one more is taken without a wait. Five come at once.
    fail(limits, timer, HERE, 4)
    slow = Slow()

    with a_line(limits, slow, [HERE] * 5) as callers:
        pass

    # The first was verified and was wrong. The four behind it were not verified at all.
    assert slow.calls == 1
    assert callers[0].answer is False
    assert [caller.refused for caller in callers[1:]] == [1] * 4


def test_the_right_password_lets_those_behind_it_have_their_turn(
    limits: Attempts, timer: Timer
) -> None:
    fail(limits, timer, HERE, 4)
    slow = Slow(answer=True)

    with a_line(limits, slow, [HERE] * 3) as callers:
        pass

    assert [caller.answer for caller in callers] == [True] * 3


def test_a_check_that_breaks_gives_up_its_turn_and_counts_as_nothing(limits: Attempts) -> None:
    def broken() -> bool:
        raise RuntimeError("the library gave up")

    # More often than the line is long, and more often than an address may fail.
    for _ in range(12):
        with pytest.raises(RuntimeError):
            limits.take(HERE, broken)

    assert limits.take(HERE, wrong) is False
    assert limits.take(HERE, right) is True
