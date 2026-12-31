"""Passwords: making the hash of one, and telling whether a password is the one that was hashed.

The hash is Argon2id, which costs memory as well as time, so that guessing is dear on any
hardware. The only module in the package that hashes a password.

A hash can also come from outside: the operator supplies it, and may have made it with
another tool. It says how much memory and time verifying it takes, and the library does what
it says. So a hash is checked before anything is verified against it: one that asks for too
little is too cheap to guess at, and one that asks for more than the container has would
end the dashboard with the first attempt to sign in.

Nothing here prints a password or a hash. A hash can be guessed at by whoever holds it.
"""

import re
import unicodedata
from dataclasses import dataclass, field

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

# What a hash that is made here costs to verify: the second recommended option of RFC 9106,
# for where memory is limited. Measured in the image under the limits of compose.yaml
# (512 MB): 35 ms with eight cores, 0.1 s with one and 0.3 s with half of one, and 64 MiB,
# whatever the cores. Eight at the same time reach the limit of the container.
MEMORY_KIB = 64 * 1024
TIME_COST = 3
PARALLELISM = 4
SALT_BYTES = 16
HASH_BYTES = 32

# What a hash from outside may ask for. Below the least, a guess is cheap: 19 MiB with two
# passes is the least that OWASP names for Argon2id. Above the most, verifying one hash
# takes more than half of what the container may use, or seconds of a core.
MIN_MEMORY_KIB = 19 * 1024
MAX_MEMORY_KIB = 256 * 1024
MIN_TIME_COST = 2
MAX_TIME_COST = 10
MAX_PARALLELISM = 16
# The least that the reference implementation takes for a salt, and 128 bits of hash.
MIN_SALT_BYTES = 8
MIN_HASH_BYTES = 16
# No hash with parameters in range is longer than this.
MAX_HASH_TEXT = 512

# A password that is set here. No rule about which characters: length is what counts.
MIN_LENGTH = 12
MAX_LENGTH = 1024

# The form in which Argon2 writes a hash: the kind, the version, the three costs, the salt
# and the hash, each after a dollar sign. The last two are base64 without its padding.
_FORM = re.compile(
    r"\$(argon2id|argon2i|argon2d)\$v=19"
    r"\$m=([1-9][0-9]{0,9}),t=([1-9][0-9]{0,9}),p=([1-9][0-9]{0,9})"
    r"\$([A-Za-z0-9+/]+)\$([A-Za-z0-9+/]+)"
)
_NO_HASH = (
    "not an Argon2id hash as `tfa hash-password` prints it. In .env the hash stands in "
    "single quotes: outside them Compose reads a $ as the start of a variable"
)

_hasher = PasswordHasher(
    time_cost=TIME_COST,
    memory_cost=MEMORY_KIB,
    parallelism=PARALLELISM,
    hash_len=HASH_BYTES,
    salt_len=SALT_BYTES,
)


class Rejected(ValueError):
    """A hash cannot be used. The message says why and repeats nothing of the hash."""


class Unusable(ValueError):
    """A password cannot be set. The message says why and repeats nothing of the password."""


@dataclass(frozen=True)
class Hash:
    """The hash of a password, checked: it is Argon2id, and what it asks for is in range.

    There is no other way to one than through the check, so `matches` never verifies
    against a hash that was not looked at.
    """

    # Not shown when the hash is printed.
    text: str = field(repr=False)

    def __post_init__(self) -> None:
        _check(self.text)


def read_hash(text: str) -> Hash:
    """The hash in a text that comes from outside, or `Rejected` with the reason."""
    # A file ends with a line break, and a pasted value has a space at its end.
    return Hash(text.strip())


def hash_password(password: str) -> Hash:
    """The hash of a password that is being set, or `Unusable` if it cannot be one."""
    check_password(password)
    return Hash(_hasher.hash(_composed(password)))


def matches(known: Hash, password: str) -> bool:
    """Whether a password is the one that was hashed."""
    composed = _composed(password)
    # Another tool hashes a password as it was typed. Where bringing it into one form
    # changed it, the typed one is tried as well.
    return any(
        _verifies(known.text, candidate) for candidate in dict.fromkeys((composed, password))
    )


def check_password(password: str) -> None:
    """Raise `Unusable` for a password that cannot be set here."""
    length = len(_composed(password))
    if length < MIN_LENGTH:
        raise Unusable(f"a password has at least {MIN_LENGTH} characters")
    if length > MAX_LENGTH:
        raise Unusable(f"a password has at most {MAX_LENGTH:,} characters")
    # What cannot be typed into the field of a login, and comes from a pipe by mistake.
    if any(unicodedata.category(character) == "Cc" for character in password):
        raise Unusable("a password holds no control character, such as a line break or a tab")


def _composed(password: str) -> str:
    """A password in the one form it is hashed in. A letter with an accent is one character
    on one keyboard and two on another, and both are the same password.
    """
    return unicodedata.normalize("NFKC", password)


def _verifies(text: str, password: str) -> bool:
    try:
        return _hasher.verify(text, password)
    except VerifyMismatchError:
        return False


def _check(text: str) -> None:
    """Raise `Rejected` unless a text is an Argon2id hash that is safe to verify against."""
    if not text:
        raise Rejected("empty")
    found = _FORM.fullmatch(text) if len(text) <= MAX_HASH_TEXT else None
    if found is None:
        raise Rejected(_NO_HASH)
    kind, memory, time, parallelism, salt, digest = found.groups()
    if kind != "argon2id":
        raise Rejected("a hash of another kind of Argon2: only Argon2id is taken")
    if int(memory) < MIN_MEMORY_KIB:
        raise Rejected(f"the memory cost is below {MIN_MEMORY_KIB // 1024} MiB")
    if int(memory) > MAX_MEMORY_KIB:
        raise Rejected(f"the memory cost is above {MAX_MEMORY_KIB // 1024} MiB")
    if int(time) < MIN_TIME_COST:
        raise Rejected(f"the time cost is below {MIN_TIME_COST}")
    if int(time) > MAX_TIME_COST:
        raise Rejected(f"the time cost is above {MAX_TIME_COST}")
    if int(parallelism) > MAX_PARALLELISM:
        raise Rejected(f"the parallelism is above {MAX_PARALLELISM}")
    if _size(salt) < MIN_SALT_BYTES:
        raise Rejected(f"the salt is shorter than {MIN_SALT_BYTES} bytes")
    if _size(digest) < MIN_HASH_BYTES:
        raise Rejected(f"the hash is shorter than {MIN_HASH_BYTES} bytes")


def _size(encoded: str) -> int:
    """How many bytes a part of a hash holds: it is base64, four characters for three bytes,
    without the padding that fills up the last four.
    """
    # One character more than a multiple of four encodes no whole byte.
    if len(encoded) % 4 == 1:
        raise Rejected(_NO_HASH)
    return len(encoded) * 3 // 4
