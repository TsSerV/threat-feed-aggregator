import ast
import base64
import re
from pathlib import Path

import pytest
from argon2 import PasswordHasher, Type

import threat_feed_aggregator
from threat_feed_aggregator import passwords
from threat_feed_aggregator.passwords import (
    Hash,
    Rejected,
    Unusable,
    check_password,
    hash_password,
    matches,
    read_hash,
)

PHRASE = "correct horse battery staple"
# The shape of what the module makes: Argon2id, version 19, then the three costs, the salt and
# the hash, each part after a dollar sign.
MADE = re.compile(r"\$argon2id\$v=19\$m=(\d+),t=(\d+),p=(\d+)\$([A-Za-z0-9+/]+)\$([A-Za-z0-9+/]+)")


def made_elsewhere(
    password: str = PHRASE,
    *,
    memory: int = 65536,
    time: int = 3,
    parallelism: int = 4,
    salt: int = 16,
    length: int = 32,
    kind: Type = Type.ID,
) -> str:
    """A hash as another tool makes it, with the parameters that tool was given."""
    hasher = PasswordHasher(
        time_cost=time,
        memory_cost=memory,
        parallelism=parallelism,
        hash_len=length,
        salt_len=salt,
        type=kind,
    )
    return hasher.hash(password)


def size(encoded: str) -> int:
    """How many bytes a part of a hash holds. It is written without its padding."""
    return len(base64.b64decode(encoded + "=" * (-len(encoded) % 4)))


def with_part(hash_text: str, name: str, value: str) -> str:
    """A hash with its salt or its digest replaced: the last two parts of it."""
    parts = hash_text.split("$")
    parts[{"salt": 4, "digest": 5}[name]] = value
    return "$".join(parts)


@pytest.fixture(scope="module")
def made() -> Hash:
    return hash_password(PHRASE)


# Making a hash


def test_a_hash_is_an_argon2id_hash_with_the_parameters_that_were_measured(made: Hash) -> None:
    found = MADE.fullmatch(made.text)

    assert found
    memory, time, parallelism, salt, digest = found.groups()
    # RFC 9106, the second recommended option: 64 MiB, three passes, four lanes.
    assert (int(memory), int(time), int(parallelism)) == (65536, 3, 4)
    assert (size(salt), size(digest)) == (16, 32)
    assert (passwords.MEMORY_KIB, passwords.TIME_COST, passwords.PARALLELISM) == (65536, 3, 4)


def test_one_password_hashed_twice_gives_two_hashes(made: Hash) -> None:
    again = hash_password(PHRASE)

    assert again.text != made.text
    assert matches(again, PHRASE)


def test_a_hash_does_not_show_itself_when_it_is_printed(made: Hash) -> None:
    assert made.text not in repr(made)
    assert made.text not in str(made)
    assert "argon2" not in repr(made)


# Verifying


def test_the_password_matches_its_hash_and_no_other_does(made: Hash) -> None:
    assert matches(made, PHRASE) is True
    assert matches(made, PHRASE + " ") is False
    assert matches(made, " " + PHRASE) is False
    assert matches(made, PHRASE.upper()) is False
    assert matches(made, PHRASE[:-1]) is False
    assert matches(made, "") is False


def test_a_password_is_the_same_however_its_letters_are_composed() -> None:
    # One letter, or the plain letter and its accent after it: what a keyboard sends
    # differs from one device to the next.
    composed, decomposed = "caf\u00e9 au lait, deux", "cafe\u0301 au lait, deux"
    assert composed != decomposed

    assert matches(hash_password(composed), decomposed)
    assert matches(hash_password(decomposed), composed)


def test_a_hash_made_elsewhere_matches_the_password_as_it_was_typed_there() -> None:
    # Another tool hashes the characters as they are. This one has a ligature, which the
    # form that this module brings a password into would spell as two letters.
    typed = "of\ufb01ce door, third floor"
    elsewhere = read_hash(made_elsewhere(typed))

    assert matches(elsewhere, typed)
    assert not matches(elsewhere, typed + "!")


def test_a_password_of_any_length_is_checked_against_a_hash_made_elsewhere() -> None:
    # The rule about the length is for a password that is set here. What another tool
    # hashed is verified as it is.
    short = read_hash(made_elsewhere("short"))

    assert matches(short, "short")
    assert not matches(short, "shor")


# A hash that comes from outside


def test_a_hash_that_was_made_here_is_taken(made: Hash) -> None:
    assert read_hash(made.text) == made
    assert matches(read_hash(made.text), PHRASE)


def test_the_space_around_a_hash_is_not_part_of_it(made: Hash) -> None:
    # A file ends with a line break.
    assert read_hash(f"  {made.text}\n") == made


@pytest.mark.parametrize(
    ("memory", "time", "parallelism"),
    [
        (19456, 2, 1),  # the least that is taken
        (262144, 2, 1),  # the most memory
        (19456, 10, 16),  # the most passes and lanes
    ],
)
def test_a_hash_made_elsewhere_with_parameters_in_range_is_taken(
    memory: int, time: int, parallelism: int
) -> None:
    elsewhere = made_elsewhere(memory=memory, time=time, parallelism=parallelism)

    assert matches(read_hash(elsewhere), PHRASE)


def test_a_hash_made_elsewhere_with_a_longer_salt_and_digest_is_taken() -> None:
    longer = made_elsewhere(salt=32, length=64)

    assert len(longer) > 150
    assert matches(read_hash(longer), PHRASE)


@pytest.mark.parametrize(
    ("memory", "time", "reason"),
    [
        (19455, 3, "the memory cost is below 19 MiB"),
        # What the command line tool of Argon2 takes when it is told nothing.
        (4096, 3, "the memory cost is below 19 MiB"),
        (65536, 1, "the time cost is below 2"),
    ],
)
def test_a_hash_that_is_too_cheap_to_try_is_refused(memory: int, time: int, reason: str) -> None:
    with pytest.raises(Rejected) as refusal:
        read_hash(made_elsewhere(memory=memory, time=time))

    assert str(refusal.value) == reason


@pytest.mark.parametrize(
    ("costs", "reason"),
    [
        # Verifying it would take more memory than the container has to give.
        ("m=262145,t=3,p=4", "the memory cost is above 256 MiB"),
        ("m=4194304,t=3,p=4", "the memory cost is above 256 MiB"),
        ("m=65536,t=11,p=4", "the time cost is above 10"),
        ("m=65536,t=3,p=17", "the parallelism is above 16"),
    ],
)
def test_a_hash_that_costs_too_much_to_verify_is_refused_and_not_tried(
    made: Hash, costs: str, reason: str
) -> None:
    costly = made.text.replace("m=65536,t=3,p=4", costs)

    with pytest.raises(Rejected) as refusal:
        read_hash(costly)

    assert str(refusal.value) == reason


def test_a_hash_with_a_short_salt_or_a_short_digest_is_refused(made: Hash) -> None:
    # Seven bytes of salt, and fifteen of digest.
    with pytest.raises(Rejected) as salt:
        read_hash(with_part(made.text, "salt", "c2FsdHNhbA"))
    with pytest.raises(Rejected) as digest:
        read_hash(with_part(made.text, "digest", "A" * 20))

    assert str(salt.value) == "the salt is shorter than 8 bytes"
    assert str(digest.value) == "the hash is shorter than 16 bytes"
    # The least of each is taken.
    assert matches(read_hash(made_elsewhere(salt=8, length=16)), PHRASE)


def test_a_hash_is_checked_however_it_is_made(made: Hash) -> None:
    assert Hash(made.text) == made

    with pytest.raises(Rejected):
        Hash("correct horse battery staple")


@pytest.mark.parametrize("kind", [Type.I, Type.D])
def test_another_kind_of_argon2_is_refused(kind: Type) -> None:
    with pytest.raises(Rejected) as refusal:
        read_hash(made_elsewhere(kind=kind))

    assert str(refusal.value) == "a hash of another kind of Argon2: only Argon2id is taken"


NO_HASH = (
    "not an Argon2id hash as `tfa hash-password` prints it. In .env the hash stands in "
    "single quotes: outside them Compose reads a $ as the start of a variable"
)


@pytest.mark.parametrize(
    "text",
    [
        # The password itself, where its hash belongs.
        "correct horse battery staple",
        # What Compose leaves of a hash that stands in .env without single quotes.
        "=19=65536,t=3,p=4",
        # The quotes written twice, so that they arrive as part of the value.
        "'$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHRzYWx0c2FsdA$" + "A" * 43 + "'",
        # Hashes of other functions.
        "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW",
        "$scrypt$ln=16,r=8,p=1$c2FsdHNhbHQ$" + "A" * 43,
        # An older version of Argon2, and none.
        "$argon2id$v=16$m=65536,t=3,p=4$c2FsdHNhbHRzYWx0c2FsdA$" + "A" * 43,
        "$argon2id$m=65536,t=3,p=4$c2FsdHNhbHRzYWx0c2FsdA$" + "A" * 43,
        # Parts that are missing, in another order, or too many.
        "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHRzYWx0c2FsdA",
        "$argon2id$v=19$t=3,m=65536,p=4$c2FsdHNhbHRzYWx0c2FsdA$" + "A" * 43,
        "$argon2id$v=19$m=65536,t=3,p=4,keyid=abc$c2FsdHNhbHRzYWx0c2FsdA$" + "A" * 43,
        "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHRzYWx0c2FsdA$" + "A" * 43 + "$more",
        # Numbers that are none: a sign, a leading zero, nothing, digits of another script.
        "$argon2id$v=19$m=-65536,t=3,p=4$c2FsdHNhbHRzYWx0c2FsdA$" + "A" * 43,
        "$argon2id$v=19$m=065536,t=3,p=4$c2FsdHNhbHRzYWx0c2FsdA$" + "A" * 43,
        "$argon2id$v=19$m=,t=3,p=4$c2FsdHNhbHRzYWx0c2FsdA$" + "A" * 43,
        "$argon2id$v=19$m=65536,t=\u0663,p=4$c2FsdHNhbHRzYWx0c2FsdA$" + "A" * 43,
        "$argon2id$v=19$m=65536,t=3,p=0$c2FsdHNhbHRzYWx0c2FsdA$" + "A" * 43,
        # A salt or a hash that is no base64: a sign of another alphabet, padding, a length
        # that no bytes encode to.
        "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHRzYWx0c2Fs_A$" + "A" * 43,
        "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHRzYWx0c2FsdA==$" + "A" * 43,
        "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHRzYWx0c2FsdA$" + "A" * 45,
        # A line break inside it.
        "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHRz\nYWx0c2FsdA$" + "A" * 43,
        # In capitals.
        "$ARGON2ID$v=19$m=65536,t=3,p=4$c2FsdHNhbHRzYWx0c2FsdA$" + "A" * 43,
    ],
)
def test_what_is_no_hash_of_this_kind_is_refused(text: str) -> None:
    with pytest.raises(Rejected) as refusal:
        read_hash(text)

    assert str(refusal.value) == NO_HASH


@pytest.mark.parametrize("text", ["", "   ", "\n"])
def test_a_hash_that_is_missing_is_refused(text: str) -> None:
    with pytest.raises(Rejected) as refusal:
        read_hash(text)

    assert str(refusal.value) == "empty"


def test_a_very_long_text_is_refused() -> None:
    endless = "$argon2id$v=19$m=65536,t=3,p=4$" + "A" * 1_000_000 + "$" + "A" * 43

    with pytest.raises(Rejected) as refusal:
        read_hash(endless)

    assert str(refusal.value) == NO_HASH


@pytest.mark.parametrize(
    "text",
    [
        "hunter2-is-the-password",
        "$argon2id$v=19$m=4096,t=3,p=4$aHVudGVyMmh1bnRlcjI$" + "h" * 43,
        "$argon2i$v=19$m=65536,t=3,p=4$aHVudGVyMmh1bnRlcjI$" + "h" * 43,
        "$argon2id$v=19$m=65536,t=99,p=4$aHVudGVyMmh1bnRlcjI$" + "h" * 43,
    ],
)
def test_a_refusal_repeats_nothing_of_what_was_refused(text: str) -> None:
    with pytest.raises(Rejected) as refusal:
        read_hash(text)

    said = f"{refusal.value} {refusal.value!r}"
    for part in ("hunter2", "aHVudGVy", "hhhh"):
        assert part not in said
    # Nor does the error bring along the one it came from, which could.
    assert refusal.value.__cause__ is None
    assert refusal.value.__suppress_context__ or refusal.value.__context__ is None


# A password that is set here


def test_a_password_has_at_least_12_characters() -> None:
    check_password("a" * 12)

    with pytest.raises(Unusable) as refusal:
        check_password("a" * 11)

    assert str(refusal.value) == "a password has at least 12 characters"
    assert passwords.MIN_LENGTH == 12


def test_a_password_has_at_most_1024_characters() -> None:
    check_password("a" * 1024)

    with pytest.raises(Unusable) as refusal:
        check_password("a" * 1025)

    assert str(refusal.value) == "a password has at most 1,024 characters"


def test_the_length_counts_characters_and_not_bytes() -> None:
    # Twelve signs of four bytes each, and eleven of them.
    check_password("\U0001f511" * 12)

    with pytest.raises(Unusable):
        check_password("\U0001f511" * 11)


def test_the_length_counts_the_password_as_it_is_hashed() -> None:
    # Six ligatures are twelve letters once they are spelt out.
    check_password("\ufb01" * 6)
    # Eleven letters, each with an accent after it, are eleven once the two are one.
    with pytest.raises(Unusable):
        check_password("e\u0301" * 11)


@pytest.mark.parametrize("sign", ["\n", "\r", "\t", "\x00", "\x1b", "\x7f", "\x85"])
def test_a_password_holds_no_control_character(sign: str) -> None:
    with pytest.raises(Unusable) as refusal:
        check_password(f"correct horse{sign}battery staple")

    assert str(refusal.value) == (
        "a password holds no control character, such as a line break or a tab"
    )


def test_a_space_and_any_letter_or_sign_may_stand_in_a_password() -> None:
    for password in (
        " leading and trailing ",
        "p\u0430\u0440\u043e\u043b\u044c \u0437 \u043b\u0456\u0442\u0435\u0440",
        "\u5bc6\u7801" * 6,
        "'quotes' \"and\" $dollars$ \\ `",
        "\U0001f511" * 12,
    ):
        check_password(password)
        assert matches(hash_password(password), password)


def test_a_password_that_cannot_be_used_is_not_hashed() -> None:
    with pytest.raises(Unusable):
        hash_password("too short")


def test_a_refusal_of_a_password_repeats_nothing_of_it() -> None:
    with pytest.raises(Unusable) as refusal:
        check_password("hunter2")

    assert "hunter2" not in f"{refusal.value} {refusal.value!r}"


# The rest of the package


def test_nothing_else_in_the_package_hashes_a_password() -> None:
    hashing = {"argon2", "bcrypt", "passlib", "crypt", "scrypt", "nacl"}
    package = Path(threat_feed_aggregator.__file__).parent
    offenders = []
    for path in package.rglob("*.py"):
        if path.name == "passwords.py":
            continue
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                names = [node.module or ""]
            else:
                continue
            offenders += [f"{path.name}: {name}" for name in names if name.split(".")[0] in hashing]

    assert offenders == []
