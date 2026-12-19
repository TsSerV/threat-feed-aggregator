import contextlib
import json
import time
from datetime import date
from pathlib import Path
from typing import Any

import pytest

from threat_feed_aggregator.kev import (
    MAX_ENTRIES,
    MAX_NAME,
    Catalog,
    KevError,
    KnownExploited,
    parse,
)

# A copy of the catalog as CISA published it on 2026-12-18, cut down to nine of its 1,861
# entries, with `count` changed to match. Each entry is whole.
RECORDED = Path(__file__).parent / "fixtures" / "kev" / "catalog.json"


def catalog(*entries: Any, **top: Any) -> bytes:
    document = {"title": "A catalog", "count": len(entries), "vulnerabilities": list(entries)}
    return json.dumps(document | top).encode()


def listed(cve_id: str = "CVE-2026-1000", **fields: Any) -> dict[str, Any]:
    entry = {
        "cveID": cve_id,
        "vendorProject": "Example",
        "product": "Server",
        "vulnerabilityName": "Example Server Code Injection Vulnerability",
        "dateAdded": "2026-12-01",
        "knownRansomwareCampaignUse": "Unknown",
    }
    return entry | fields


def one(**fields: Any) -> KnownExploited:
    [entry] = parse(catalog(listed(**fields))).entries
    return entry


def refusal(body: bytes) -> str:
    with pytest.raises(KevError) as refused:
        parse(body)
    return str(refused.value)


# The catalog as it is published


def test_the_recorded_catalog_is_read() -> None:
    result = parse(RECORDED.read_bytes())

    assert result.skipped == 0
    assert [entry.cve_id for entry in result.entries] == [
        "CVE-2026-152070",
        "CVE-2026-152079",
        "CVE-2026-146888",
        "CVE-2026-142748",
        "CVE-2026-41940",
        "CVE-2025-54236",
        "CVE-2026-151754",
        "CVE-2019-8394",
        "CVE-2020-29583",
    ]
    assert result.entries[0] == KnownExploited(
        cve_id="CVE-2026-152070",
        date_added=date(2026, 12, 18),
        name="Acronis Backup Improper Authorization Vulnerability",
        ransomware=False,
    )
    assert result.entries[-1].date_added == date(2021, 11, 3)
    assert [entry.cve_id for entry in result.entries if entry.ransomware] == [
        "CVE-2026-142748",
        "CVE-2026-41940",
    ]


def test_a_name_is_kept_as_the_text_it_is() -> None:
    names = {entry.cve_id: entry.name for entry in parse(RECORDED.read_bytes()).entries}

    # An ampersand is an ampersand: the name is text, and nothing in it is read as markup.
    assert names["CVE-2026-41940"].startswith("WebPros cPanel & WHM and WP2 (WordPress Squared) ")
    # CISA wrote this one with a narrow no-break space.
    assert names["CVE-2025-54236"] == (
        "Adobe Commerce and Magento Improper Input Validation Vulnerability"
    )


def test_fields_that_are_not_used_and_fields_not_seen_before_are_ignored() -> None:
    body = catalog(listed(forensicTriage="No", somethingNew={"a": [1, 2]}), catalogVersion="1")

    assert parse(body) == Catalog(
        entries=[
            KnownExploited(
                cve_id="CVE-2026-1000",
                date_added=date(2026, 12, 1),
                name="Example Server Code Injection Vulnerability",
                ransomware=False,
            )
        ],
        skipped=0,
    )


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("Known", True),
        ("known", True),
        (" Known ", True),
        ("Unknown", False),
        ("", False),
        ("Yes", False),
        (True, False),
        (None, False),
    ],
)
def test_use_in_ransomware_is_known_only_when_the_catalog_says_known(
    value: object, expected: bool
) -> None:
    assert one(knownRansomwareCampaignUse=value).ransomware is expected


def test_an_entry_without_the_ransomware_field_is_not_known_for_it() -> None:
    entry = listed()
    del entry["knownRansomwareCampaignUse"]

    assert parse(catalog(entry)).entries[0].ransomware is False


# Names


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("  Spaces   and\ttabs\n", "Spaces and tabs"),
        ("<script>alert(1)</script>", "<script>alert(1)</script>"),
        ("Bell\x07 and\x1b[31m colour", "Bell and[31m colour"),
        ("Right\u202eto left", "Rightto left"),
        (42, ""),
        (None, ""),
        (["a", "list"], ""),
    ],
)
def test_a_name_is_one_line_of_plain_text_or_nothing(raw: object, expected: str) -> None:
    assert one(vulnerabilityName=raw).name == expected


def test_a_missing_name_is_an_empty_one() -> None:
    entry = listed()
    del entry["vulnerabilityName"]

    assert parse(catalog(entry)).entries[0].name == ""


def test_a_long_name_is_cut() -> None:
    name = one(vulnerabilityName="word " * 200).name

    assert len(name) <= MAX_NAME
    assert name.endswith("\u2026")


# Entries that cannot be read


@pytest.mark.parametrize(
    "broken",
    [
        {"cveID": "cve-2026-2000"},
        {"cveID": "CVE-2026-200"},
        {"cveID": "CVE-2026-2000 "},
        {"cveID": "CVE-2026-2000, CVE-2026-2001"},
        {"cveID": "GHSA-xxxx-yyyy-zzzz"},
        {"cveID": ""},
        {"cveID": 20262000},
        {"cveID": None},
        {"cveID": ["CVE-2026-2000"]},
        {"dateAdded": "2026-13-01"},
        {"dateAdded": "2026-02-30"},
        {"dateAdded": "20261201"},
        {"dateAdded": "2026-W49-2"},
        {"dateAdded": "2026-12-01T10:00:00Z"},
        {"dateAdded": "01/12/2026"},
        {"dateAdded": "\u0662\u0660\u0662\u0666-12-01"},
        {"dateAdded": ""},
        {"dateAdded": 20261201},
        {"dateAdded": None},
    ],
)
def test_an_entry_without_a_usable_id_or_date_is_skipped_and_counted(
    broken: dict[str, object],
) -> None:
    good = [listed(f"CVE-2026-{number}") for number in range(1000, 1010)]

    result = parse(catalog(*good, listed("CVE-2026-2000") | broken))

    assert [entry.cve_id for entry in result.entries] == [entry["cveID"] for entry in good]
    assert result.skipped == 1


@pytest.mark.parametrize("missing", ["cveID", "dateAdded"])
def test_an_entry_without_its_id_or_its_date_is_skipped(missing: str) -> None:
    good = [listed(f"CVE-2026-{number}") for number in range(1000, 1010)]
    broken = listed("CVE-2026-2000")
    del broken[missing]

    assert parse(catalog(*good, broken)).skipped == 1


@pytest.mark.parametrize("entry", ["CVE-2026-2000", 7, None, ["cveID", "CVE-2026-2000"], True])
def test_an_entry_that_is_not_an_object_is_skipped(entry: object) -> None:
    good = [listed(f"CVE-2026-{number}") for number in range(1000, 1010)]

    result = parse(catalog(*good, entry))

    assert len(result.entries) == 10
    assert result.skipped == 1


def test_a_cve_listed_twice_is_kept_once_as_it_was_listed_first() -> None:
    first = listed("CVE-2026-1000", vulnerabilityName="First", dateAdded="2026-01-01")
    again = listed("CVE-2026-1000", vulnerabilityName="Second", dateAdded="2026-02-02")

    result = parse(catalog(first, listed("CVE-2026-2000"), again))

    assert [(entry.cve_id, entry.name) for entry in result.entries] == [
        ("CVE-2026-1000", "First"),
        ("CVE-2026-2000", "Example Server Code Injection Vulnerability"),
    ]
    assert result.skipped == 1


def test_a_catalog_with_a_tenth_of_its_entries_unreadable_is_still_read() -> None:
    good = [listed(f"CVE-2026-{number}") for number in range(1000, 1090)]
    bad = [listed(f"not-an-id-{number}") for number in range(10)]

    result = parse(catalog(*good, *bad))

    assert len(result.entries) == 90
    assert result.skipped == 10


def test_a_catalog_with_more_than_a_tenth_unreadable_is_refused() -> None:
    # A changed format, more likely than a hundred slips of the pen. Reading on would take
    # the mark from every entry that could not be read.
    good = [listed(f"CVE-2026-{number}") for number in range(1000, 1089)]
    bad = [listed(f"not-an-id-{number}") for number in range(11)]

    assert refusal(catalog(*good, *bad)) == "11 of 100 entries cannot be read"


# Documents that are not the catalog


@pytest.mark.parametrize(
    ("body", "reason"),
    [
        (b"", "not valid JSON"),
        (b"   ", "not valid JSON"),
        (b"<html><body>Access denied</body></html>", "not valid JSON"),
        (b'{"vulnerabilities": [', "not valid JSON"),
        (b'{"vulnerabilities": []} trailing', "not valid JSON"),
        (b"\xff\xfe\xfd", "not valid JSON"),
        (b'{"count": ' + b"9" * 5000 + b', "vulnerabilities": []}', "not valid JSON"),
        (b"[]", "not a catalog"),
        (b'"a string"', "not a catalog"),
        (b"null", "not a catalog"),
        (b"{}", "not a catalog"),
        (b'{"vulnerabilities": {}}', "not a catalog"),
        (b'{"vulnerabilities": "CVE-2026-1000"}', "not a catalog"),
        (b'{"vulnerabilities": null}', "not a catalog"),
        (b'{"count": 0, "vulnerabilities": []}', "the catalog is empty"),
        (b'{"vulnerabilities": []}', "the catalog is empty"),
    ],
)
def test_a_document_that_is_not_the_catalog_is_refused(body: bytes, reason: str) -> None:
    assert refusal(body) == reason


@pytest.mark.parametrize(("opening", "closing"), [(b"[", b"]"), (b'{"a":', b"}")])
def test_a_document_nested_deeper_than_the_reader_can_follow_is_refused(
    opening: bytes, closing: bytes
) -> None:
    # Python stops when the nesting has used up the stack, long before this depth.
    body = opening * 2_000_000 + b"1" + closing * 2_000_000

    assert refusal(body) == "nested too deeply"


@pytest.mark.parametrize("depth", [100, 10_000, 100_000])
def test_a_deep_document_is_refused_whether_or_not_the_reader_gets_through_it(depth: int) -> None:
    # How deep the reader gets depends on the stack of the machine. Either way it is no catalog.
    assert refusal(b"[" * depth + b"]" * depth) in {"not a catalog", "nested too deeply"}


def test_deep_nesting_in_a_field_that_is_not_used_does_no_harm() -> None:
    entry = listed(notes=json.loads("[" * 5_000 + "]" * 5_000))

    assert [found.cve_id for found in parse(catalog(entry)).entries] == ["CVE-2026-1000"]


def test_a_catalog_in_which_nothing_can_be_read_is_refused() -> None:
    assert refusal(catalog({"id": "CVE-2026-1000"})) == "1 of 1 entries cannot be read"


@pytest.mark.parametrize("count", [0, 1, 3, 1861, -1])
def test_a_catalog_that_counts_its_entries_wrongly_is_refused(count: int) -> None:
    # The file was cut short, or put together from two versions.
    body = catalog(listed("CVE-2026-1000"), listed("CVE-2026-2000"), count=count)

    assert refusal(body) == "the catalog does not hold as many entries as it says"


@pytest.mark.parametrize("count", ["2", 2.0, None, True, [2], float("nan")])
def test_a_count_that_is_not_a_whole_number_is_refused(count: object) -> None:
    body = catalog(listed("CVE-2026-1000"), listed("CVE-2026-2000"), count=count)

    assert refusal(body) == "the catalog does not hold as many entries as it says"


def test_a_catalog_without_a_count_is_read() -> None:
    document = {"vulnerabilities": [listed()]}

    assert len(parse(json.dumps(document).encode()).entries) == 1


def test_a_catalog_longer_than_any_real_one_is_refused() -> None:
    entries = [{"cveID": f"CVE-2026-{number}"} for number in range(10_000, 10_001 + MAX_ENTRIES)]

    assert refusal(catalog(*entries)) == "too many entries"


def test_a_catalog_of_the_largest_size_is_read() -> None:
    entries = [listed(f"CVE-2026-{number}") for number in range(10_000, 10_000 + MAX_ENTRIES)]

    assert len(parse(catalog(*entries)).entries) == MAX_ENTRIES


def test_a_catalog_in_another_encoding_of_unicode_is_read() -> None:
    text = catalog(listed(vulnerabilityName="Caf\u00e9 Server")).decode()

    for body in (b"\xef\xbb\xbf" + text.encode(), text.encode("utf-16"), text.encode("utf-32")):
        assert parse(body).entries[0].name == "Caf\u00e9 Server"


def test_the_reason_for_a_refusal_never_repeats_the_document() -> None:
    private = "hunter2"
    bodies = [
        f'{{"vulnerabilities": "{private}"}}'.encode(),
        f"<html>{private}</html>".encode(),
        catalog({"cveID": private}, {"cveID": private}),
        catalog(listed(), count=private),
    ]

    for body in bodies:
        assert private not in refusal(body)


@pytest.mark.parametrize(
    "body",
    [
        b"[" * 2_000_000,
        b'{"vulnerabilities": [' + b'{"cveID": "CVE-2026-1000"},' * 150_000 + b"{}]}",
        b'{"vulnerabilities": [' + b"0," * 2_000_000 + b"0]}",
        catalog(listed(vulnerabilityName="<" * 4_000_000)),
        catalog(listed(cveID="CVE-2026-" + "1" * 4_000_000)),
        catalog(listed(dateAdded="2" * 4_000_000)),
    ],
)
def test_a_large_hostile_document_is_dealt_with_quickly(body: bytes) -> None:
    started = time.perf_counter()

    with contextlib.suppress(KevError):
        parse(body)

    assert time.perf_counter() - started < 3
