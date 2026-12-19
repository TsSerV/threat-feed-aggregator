import time

import pytest

from threat_feed_aggregator.cve import MAX_PER_TEXT, find, is_id


def test_an_id_is_found_in_a_sentence() -> None:
    assert find("Attackers exploit CVE-2026-1234 in Example Server.") == ("CVE-2026-1234",)


def test_text_without_an_id_has_none() -> None:
    assert find("") == ()
    assert find("No identifier was assigned. See CVE for details, or CVE-2026.") == ()


def test_ids_come_in_the_order_they_first_appear_each_once() -> None:
    text = "CVE-2026-2000 and CVE-2025-1000, then CVE-2026-2000 again, and cve-2025-1000."

    assert find(text) == ("CVE-2026-2000", "CVE-2025-1000")


@pytest.mark.parametrize(
    "written",
    [
        "cve-2026-1234",
        "Cve-2026-1234",
        "CVE\u20102026\u20101234",  # hyphen
        "CVE\u20112026\u20111234",  # non-breaking hyphen, which keeps an id on one line
        "CVE\u20122026\u20121234",  # figure dash
        "CVE\u20132026\u20131234",  # en dash
        "CVE\u22122026\u22121234",  # minus sign
        "CVE-2026\u20131234",
    ],
)
def test_an_id_is_stored_in_one_form_however_it_was_written(written: str) -> None:
    assert find(f"Fixed in ({written}).") == ("CVE-2026-1234",)


@pytest.mark.parametrize(
    "text",
    [
        "CVE-2026-1234,",
        "(CVE-2026-1234)",
        "CVE-2026-1234's impact",
        "CVE-2026-1234-poc.zip",
        "pre-CVE-2026-1234",
        "https://example.com/cve-2026-1234/",
        "CVE-2026-1234/CVE-2026-1235",
    ],
)
def test_punctuation_around_an_id_does_not_hide_it(text: str) -> None:
    assert find(text)[0] == "CVE-2026-1234"


@pytest.mark.parametrize(
    "text",
    [
        "CVE-2026-123",  # too short
        "CVE-2026-12345678901234567890",  # twenty digits: longer than an id can be
        "CVE-26-1234",
        "CVE-20261-1234",
        "XCVE-2026-1234",
        "9CVE-2026-1234",
        "CVE-2026-01234",  # five digits never start with a zero
        "CVE-1998-1234",  # the list starts in 1999
        "CVE-0000-0000",
        "CVE 2026 1234",
        "CVE_2026_1234",
        "CVE--2026-1234",
        "CVE-2026-\u0661\u0662\u0663\u0664",  # digits of another script
        "CVE-\uff12\uff10\uff12\uff16-1234",  # full-width digits
        "CWE-2026-1234",
    ],
)
def test_what_only_looks_like_an_id_is_not_one(text: str) -> None:
    assert find(f"See {text} for details.") == ()


def test_a_short_id_keeps_its_zeros_and_a_long_one_is_whole() -> None:
    assert find(
        "CVE-2026-0001, CVE-1999-0001, CVE-2026-123456 and CVE-2026-1234567890123456789"
    ) == (
        "CVE-2026-0001",
        "CVE-1999-0001",
        "CVE-2026-123456",
        "CVE-2026-1234567890123456789",
    )


def test_every_id_found_is_plain_ascii_in_capitals() -> None:
    for cve in find("cve\u20132026\u20131234 Cve-2025-99999 CVE-2024-4321"):
        assert cve.isascii()
        assert cve == cve.upper()


def test_one_text_gives_a_bounded_number_of_ids() -> None:
    text = " ".join(f"CVE-2026-{number}" for number in range(1000, 2000))

    found = find(text)

    assert found == tuple(f"CVE-2026-{number}" for number in range(1000, 1000 + MAX_PER_TEXT))


def test_repeats_do_not_use_up_the_bound() -> None:
    text = "CVE-2026-1000 " * 500 + "CVE-2026-2000"

    assert find(text) == ("CVE-2026-1000", "CVE-2026-2000")


@pytest.mark.parametrize(
    "text",
    [
        "CVE-" * 200_000,
        "CVE-2026-" * 100_000,
        "CVE-2026-" + "1" * 1_000_000,
        ("CVE-2026-" + "1" * 30 + " ") * 30_000,
        "-" * 1_000_000,
    ],
)
def test_a_long_hostile_text_is_read_quickly(text: str) -> None:
    started = time.perf_counter()

    assert find(text) == ()

    assert time.perf_counter() - started < 1


@pytest.mark.parametrize(
    "text", ["CVE-2026-1234", "CVE-1999-0001", "CVE-2026-123456", "CVE-2026-1234567890123456789"]
)
def test_an_id_in_the_form_it_is_stored_in_is_an_id(text: str) -> None:
    assert is_id(text)


@pytest.mark.parametrize(
    "text",
    [
        "",
        "CVE",
        "cve-2026-1234",
        "CVE\u20132026\u20131234",
        " CVE-2026-1234",
        "CVE-2026-1234 ",
        "CVE-2026-1234\n",
        "CVE-2026-1234 CVE-2026-1234",
        "CVE-2026-1234, CVE-2026-1235",
        "CVE-2026-1234-poc",
        "CVE-2026-123",
        "CVE-2026-01234",
        "CVE-1998-1234",
        "See CVE-2026-1234",
    ],
)
def test_anything_else_is_not_an_id(text: str) -> None:
    assert not is_id(text)
