import json
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from threat_feed_aggregator.nvd import (
    MAX_DESCRIPTION,
    MAX_NAME,
    MAX_PRODUCTS,
    Cvss,
    NvdError,
    Product,
    Record,
    parse,
)

# Answers of the NVD API to `?cveId=...`, whole, as it gave them on 2026-12-19.
RECORDED = Path(__file__).parent / "fixtures" / "nvd"

NVD = "nvd@nist.gov"
CNA = "psirt@example.com"
ADP = "134c704f-9b21-4f2e-91b3-4a467353bcc0"
VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def recorded(cve_id: str) -> Record | None:
    return parse((RECORDED / f"{cve_id}.json").read_bytes(), cve_id)


def metric(score: Any, source: Any = NVD, version: Any = "3.1", **data: Any) -> dict[str, Any]:
    cvss = {"version": version, "vectorString": VECTOR, "baseScore": score} | data
    return {"source": source, "type": "Primary", "cvssData": cvss}


def cve(cve_id: str = "CVE-2026-1000", **fields: Any) -> dict[str, Any]:
    record = {
        "id": cve_id,
        "sourceIdentifier": CNA,
        "published": "2026-12-16T21:22:07.210",
        "lastModified": "2026-12-17T10:00:00.000",
        "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "en", "value": "A flaw in Example Server."}],
        "metrics": {},
    }
    return record | fields


def answer(*records: Any, **top: Any) -> bytes:
    document = {
        "resultsPerPage": len(records),
        "startIndex": 0,
        "totalResults": len(records),
        "format": "NVD_CVE",
        "version": "2.0",
        "vulnerabilities": [{"cve": record} for record in records],
    }
    return json.dumps(document | top).encode()


def one(**fields: Any) -> Record:
    record = parse(answer(cve(**fields)), "CVE-2026-1000")
    assert record is not None
    return record


def cvss_of(**metrics: Any) -> Cvss | None:
    return one(metrics=metrics).cvss


def refusal(body: bytes, cve_id: str = "CVE-2026-1000") -> str:
    with pytest.raises(NvdError) as refused:
        parse(body, cve_id)
    return str(refused.value)


# Answers as the API gives them


def test_a_record_that_nvd_has_analysed_is_read() -> None:
    assert recorded("CVE-2026-151754") == Record(
        cve_id="CVE-2026-151754",
        status="Analyzed",
        published_at=datetime(2026, 12, 16, 21, 22, 7, 210000, tzinfo=UTC),
        description=(
            "Improper neutralization of special elements used in an OS command in a mail "
            "log-related web endpoint in Barracuda Email Security Gateway builds before "
            "9.4.0.033 allows unauthenticated remote attackers to execute operating-system "
            "commands with the privileges of the web service via causing crafted mail "
            "metadata to appear in a log processed by this endpoint. Exploitation requires "
            "the crafted log entry to be accepted and processed."
        ),
        # NVD's own score, although the vendor gives one by the newer standard.
        cvss=Cvss(score=9.8, version="3.1", vector=VECTOR, source="nvd"),
        products=(
            Product("barracuda", "email_security_gateway_300_firmware", cpe=True),
            Product("barracuda", "email_security_gateway_400_firmware", cpe=True),
            Product("barracuda", "email_security_gateway_600_firmware", cpe=True),
            Product("barracuda", "email_security_gateway_800_firmware", cpe=True),
            Product("barracuda", "email_security_gateway_900_firmware", cpe=True),
            # The appliances the firmware runs on are named too, and are not the vulnerable part.
            Product("Barracuda Networks", "Email Security Gateway (ESG)", cpe=False),
        ),
    )


def test_a_record_that_nvd_has_not_looked_at_gives_the_score_of_the_vendor() -> None:
    record = recorded("CVE-2026-152158")

    assert record is not None
    assert record.status == "Deferred"
    # The vendor scored it three times. The newest standard is taken, not the highest score.
    assert record.cvss is not None
    assert (record.cvss.score, record.cvss.version, record.cvss.source) == (9.3, "4.0", "cna")
    assert record.cvss.vector.startswith("CVSS:4.0/AV:N/")
    # NVD has given it no CPE names, so the product is known in the vendor's words alone.
    assert record.products == (Product("Netis", "NC63", cpe=False),)


def test_an_old_record_with_a_score_by_the_first_standard_is_read() -> None:
    record = recorded("CVE-1999-0001")

    assert record is not None
    assert record.status == "Modified"
    assert record.published_at == datetime(1999, 12, 30, 5, 0, tzinfo=UTC)
    assert record.cvss == Cvss(
        score=5.0, version="2.0", vector="AV:N/AC:L/Au:N/C:N/I:N/A:P", source="nvd"
    )
    # The vendor and product "n/a" of the CVE record are no names.
    assert record.products == (
        Product("bsdi", "bsd_os", cpe=True),
        Product("freebsd", "freebsd", cpe=True),
        Product("openbsd", "openbsd", cpe=True),
    )


def test_nvd_is_preferred_to_another_party_that_scores_higher() -> None:
    record = recorded("CVE-2019-8394")

    assert record is not None
    # NVD says 6.5 and CISA says 7.5, both by the same standard.
    assert record.cvss is not None
    assert (record.cvss.score, record.cvss.version, record.cvss.source) == (6.5, "3.1", "nvd")
    assert record.products == (Product("zohocorp", "manageengine_servicedesk_plus", cpe=True),)


def test_a_rejected_record_is_read_and_has_no_score() -> None:
    assert recorded("CVE-2026-75075") == Record(
        cve_id="CVE-2026-75075",
        status="Rejected",
        published_at=datetime(2026, 12, 15, 16, 19, 12, 187000, tzinfo=UTC),
        description=(
            "Rejected reason: This CVE ID has been rejected or withdrawn by its CVE "
            "Numbering Authority."
        ),
        cvss=None,
        products=(),
    )


def test_a_cve_that_nvd_does_not_know_is_no_record_and_no_error() -> None:
    assert recorded("CVE-2026-9999999") is None


# Which score


def test_the_order_is_nvd_then_the_vendor_then_anyone_else() -> None:
    by_all = {
        "cvssMetricV31": [metric(5.0, ADP), metric(6.0, CNA), metric(7.0, NVD)],
        "cvssMetricV40": [metric(9.9, ADP, "4.0")],
    }
    by_two = {"cvssMetricV31": [metric(5.0, ADP), metric(6.0, CNA)]}
    by_one = {"cvssMetricV31": [metric(5.0, ADP)]}

    assert cvss_of(**by_all) == Cvss(7.0, "3.1", VECTOR, "nvd")
    assert cvss_of(**by_two) == Cvss(6.0, "3.1", VECTOR, "cna")
    assert cvss_of(**by_one) == Cvss(5.0, "3.1", VECTOR, "other")


@pytest.mark.parametrize(
    ("present", "taken"),
    [
        (["4.0", "3.1", "3.0", "2.0"], "4.0"),
        (["3.1", "3.0", "2.0"], "3.1"),
        (["3.0", "2.0"], "3.0"),
        (["2.0"], "2.0"),
        (["2.0", "4.0"], "4.0"),
    ],
)
def test_of_the_scores_of_one_party_the_newest_standard_is_taken(
    present: list[str], taken: str
) -> None:
    keys = {
        "4.0": "cvssMetricV40",
        "3.1": "cvssMetricV31",
        "3.0": "cvssMetricV30",
        "2.0": "cvssMetricV2",
    }
    scores = {"4.0": 1.0, "3.1": 9.0, "3.0": 8.0, "2.0": 10.0}
    metrics = {keys[version]: [metric(scores[version], CNA, version)] for version in present}

    found = cvss_of(**metrics)

    assert found is not None
    assert (found.version, found.score) == (taken, scores[taken])


def test_of_two_scores_by_one_standard_from_other_parties_the_higher_is_taken() -> None:
    metrics = {
        "cvssMetricV31": [metric(5.0, ADP), metric(8.1, "someone@else.example"), metric(7.0, ADP)]
    }

    found = cvss_of(**metrics)

    assert found is not None
    assert (found.score, found.source) == (8.1, "other")


def test_a_record_without_a_score_has_none() -> None:
    assert cvss_of() is None
    assert one(metrics={"ssvcV203": [{"source": ADP}]}).cvss is None
    assert one(metrics={"cvssMetricV31": []}).cvss is None


@pytest.mark.parametrize("score", [0, 0.0, 10, 10.0, 9.8, 1])
def test_a_score_from_0_to_10_is_taken(score: float) -> None:
    found = cvss_of(cvssMetricV31=[metric(score)])

    assert found is not None
    assert found.score == score
    assert isinstance(found.score, float)


@pytest.mark.parametrize(
    "broken",
    [
        metric(10.1),
        metric(-0.1),
        metric(98),
        metric("9.8"),
        metric(None),
        metric(True),
        metric([9.8]),
        metric(float("nan")),
        metric(float("inf")),
        # A whole number too large to be a float at all.
        metric(10**400),
        metric(-(10**400)),
        metric(9.8, version="3.0"),
        metric(9.8, version="4.0"),
        metric(9.8, version=3.1),
        metric(9.8, version=None),
        metric(9.8, source=None),
        metric(9.8, source=7),
        {"source": NVD, "type": "Primary"},
        {"source": NVD, "cvssData": "9.8"},
        {"source": NVD, "cvssData": [9.8]},
        "9.8",
        9.8,
        None,
        [metric(9.8)],
    ],
)
def test_an_entry_that_cannot_be_read_is_passed_over(broken: object) -> None:
    good = metric(4.3, ADP)

    # Although it stands first, and although it would be NVD's own.
    assert cvss_of(cvssMetricV31=[broken, good]) == Cvss(4.3, "3.1", VECTOR, "other")
    assert cvss_of(cvssMetricV31=[broken]) is None


@pytest.mark.parametrize(
    "metrics", ["9.8", 9.8, None, [metric(9.8)], {"cvssMetricV31": metric(9.8)}]
)
def test_metrics_in_another_shape_are_no_score(metrics: object) -> None:
    assert one(metrics=metrics).cvss is None


def test_a_record_without_the_metrics_field_has_no_score() -> None:
    record = cve()
    del record["metrics"]

    found = parse(answer(record), "CVE-2026-1000")

    assert found is not None
    assert found.cvss is None


@pytest.mark.parametrize(
    ("vector", "kept"),
    [
        (VECTOR, VECTOR),
        ("AV:N/AC:L/Au:N/C:N/I:N/A:P", "AV:N/AC:L/Au:N/C:N/I:N/A:P"),
        ("", ""),
        ("CVSS:3.1/AV:N <script>", ""),
        ("CVSS:3.1/AV:N\nAC:L", ""),
        ("CVSS:3.1/\u0410V:N", ""),
        ("A" * 301, ""),
        ("A" * 300, "A" * 300),
        (None, ""),
        (42, ""),
    ],
)
def test_a_vector_is_kept_only_in_the_letters_a_vector_is_written_in(
    vector: object, kept: str
) -> None:
    found = cvss_of(cvssMetricV31=[metric(9.8, vectorString=vector)])

    # The score stands without its vector.
    assert found == Cvss(9.8, "3.1", kept, "nvd")


def test_the_vendor_is_known_by_the_source_of_the_record() -> None:
    by_vendor = [metric(6.0, "other@party.example"), metric(5.0, "vendor@example.com")]

    found = one(sourceIdentifier="vendor@example.com", metrics={"cvssMetricV31": by_vendor}).cvss
    unknown = one(sourceIdentifier=None, metrics={"cvssMetricV31": by_vendor}).cvss

    assert found == Cvss(5.0, "3.1", VECTOR, "cna")
    # Without it, nobody is the vendor, and the higher score of the two is taken.
    assert unknown == Cvss(6.0, "3.1", VECTOR, "other")


# Text and dates


@pytest.mark.parametrize(
    ("descriptions", "expected"),
    [
        ([{"lang": "en", "value": "  Two  spaces\nand a line  "}], "Two spaces and a line"),
        ([{"lang": "es", "value": "Un fallo."}, {"lang": "en", "value": "A flaw."}], "A flaw."),
        ([{"lang": "en", "value": "First."}, {"lang": "en", "value": "Second."}], "First."),
        ([{"lang": "es", "value": "Un fallo."}], ""),
        (
            [{"lang": "en", "value": "<script>alert(1)</script> & more"}],
            "<script>alert(1)</script> & more",
        ),
        ([{"lang": "en", "value": "bell\x07 and\x1b[31m colour"}], "bell and[31m colour"),
        ([{"lang": "en", "value": 42}], ""),
        ([{"lang": "en"}], ""),
        (["A flaw."], ""),
        ([], ""),
        ("A flaw.", ""),
        (None, ""),
    ],
)
def test_the_description_is_the_first_english_one_as_plain_text(
    descriptions: object, expected: str
) -> None:
    assert one(descriptions=descriptions).description == expected


def test_a_long_description_is_cut() -> None:
    description = one(descriptions=[{"lang": "en", "value": "word " * 1000}]).description

    assert len(description) <= MAX_DESCRIPTION
    assert description.endswith("\u2026")


@pytest.mark.parametrize(
    ("published", "expected"),
    [
        ("2026-12-16T21:22:07.210", datetime(2026, 12, 16, 21, 22, 7, 210000, tzinfo=UTC)),
        ("2026-12-16T21:22:07", datetime(2026, 12, 16, 21, 22, 7, tzinfo=UTC)),
        ("2026-12-16T21:22:07Z", datetime(2026, 12, 16, 21, 22, 7, tzinfo=UTC)),
        ("2026-12-16T23:22:07+02:00", datetime(2026, 12, 16, 21, 22, 7, tzinfo=UTC)),
        ("2026-12-16", datetime(2026, 12, 16, tzinfo=UTC)),
        ("0001-01-01T00:00:00", datetime(1, 1, 1, tzinfo=UTC)),
        ("9999-12-31T23:59:59", datetime(9999, 12, 31, 23, 59, 59, tzinfo=UTC)),
        # The same days in a zone that puts them before the first year, or after the last.
        ("0001-01-01T00:00:00+05:00", None),
        ("9999-12-31T23:59:59-05:00", None),
        ("yesterday", None),
        ("2026-13-45T00:00:00", None),
        ("", None),
        (None, None),
        (1765920127, None),
    ],
)
def test_the_day_of_publication_is_read_as_utc(
    published: object, expected: datetime | None
) -> None:
    found = one(published=published).published_at

    assert found == expected
    # In UTC itself, and not only the same moment in the zone the record wrote it in.
    assert found is None or found.tzinfo is UTC


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        ("Awaiting Analysis", "Awaiting Analysis"),
        ("  Undergoing   Analysis ", "Undergoing Analysis"),
        ("A status not seen before", "A status not seen before"),
        ("x" * 200, "x" * 39 + "\u2026"),
        ("<b>Analyzed</b>", "<b>Analyzed</b>"),
        (None, ""),
        (7, ""),
    ],
)
def test_the_status_is_kept_as_nvd_words_it(status: object, expected: str) -> None:
    assert one(vulnStatus=status).status == expected


# Products


def configurations(*criteria: Any, vulnerable: Any = True) -> list[dict[str, Any]]:
    matches = [{"vulnerable": vulnerable, "criteria": criterion} for criterion in criteria]
    return [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": matches}]}]


def cpe(vendor: str, product: str, part: str = "a") -> str:
    return f"cpe:2.3:{part}:{vendor}:{product}:1.0:*:*:*:*:*:*:*"


def test_products_come_from_the_cpe_names_first_and_then_from_the_vendors_words() -> None:
    record = one(
        configurations=configurations(
            cpe("apache", "log4j"), cpe("apache", "log4j"), cpe("cisco", "ios", "o")
        ),
        affected=[
            {"source": CNA, "affectedData": [{"vendor": "Apache", "product": "Log4j2"}]},
            {
                "source": ADP,
                "affectedData": [
                    {"vendor": "Apache", "product": "Log4j2"},
                    {"vendor": "Cisco", "product": "IOS XE"},
                ],
            },
        ],
    )

    assert record.products == (
        Product("apache", "log4j", cpe=True),
        Product("cisco", "ios", cpe=True),
        Product("Apache", "Log4j2", cpe=False),
        Product("Cisco", "IOS XE", cpe=False),
    )


def test_a_product_named_again_later_keeps_its_first_place() -> None:
    again = configurations(cpe("a", "one"), cpe("b", "two"), cpe("a", "one"), cpe("c", "three"))
    words = [{"affectedData": [{"product": "One"}, {"product": "Two"}, {"product": "One"}]}]

    found = one(configurations=again, affected=words).products

    assert [(product.product, product.cpe) for product in found] == [
        ("one", True),
        ("two", True),
        ("three", True),
        ("One", False),
        ("Two", False),
    ]


def test_products_are_read_from_every_node_of_every_configuration() -> None:
    nested = [
        {
            "nodes": [
                {"cpeMatch": [{"vulnerable": True, "criteria": cpe("a", "one")}]},
                {"cpeMatch": [{"vulnerable": True, "criteria": cpe("a", "two")}]},
            ]
        },
        {"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": cpe("b", "three")}]}]},
    ]

    assert [found.product for found in one(configurations=nested).products] == [
        "one",
        "two",
        "three",
    ]


@pytest.mark.parametrize("vulnerable", [False, None, "true", 1])
def test_only_what_a_configuration_marks_as_vulnerable_is_a_product(vulnerable: object) -> None:
    # A configuration also names what the vulnerable product runs on.
    assert (
        one(
            configurations=configurations(cpe("microsoft", "windows", "o"), vulnerable=vulnerable)
        ).products
        == ()
    )


@pytest.mark.parametrize(
    ("criterion", "expected"),
    [
        (r"cpe:2.3:a:gnu:c\+\+:*:*:*:*:*:*:*:*", Product("gnu", "c++", cpe=True)),
        (r"cpe:2.3:a:some\:vendor:a\:b:*:*:*:*:*:*:*:*", Product("some:vendor", "a:b", cpe=True)),
        (r"cpe:2.3:a:back\\slash:tool:*:*:*:*:*:*:*:*", Product("back\\slash", "tool", cpe=True)),
        ("cpe:2.3:a:*:tool:*:*:*:*:*:*:*:*", Product("", "tool", cpe=True)),
        ("cpe:2.3:a:-:tool:*:*:*:*:*:*:*:*", Product("", "tool", cpe=True)),
        ("cpe:2.3:h:acme:router", Product("acme", "router", cpe=True)),
    ],
)
def test_a_cpe_name_gives_its_vendor_and_product(criterion: str, expected: Product) -> None:
    assert one(configurations=configurations(criterion)).products == (expected,)


@pytest.mark.parametrize(
    "criterion",
    [
        "cpe:2.3:a:acme:*:*:*:*:*:*:*:*:*",
        "cpe:2.3:a:acme:-:*:*:*:*:*:*:*:*",
        "cpe:2.3:a:acme",
        "cpe:2.3:a:acme:",
        "cpe:/a:acme:tool:1.0",
        "cpe:2.2:a:acme:tool:1.0:*:*:*:*:*:*:*",
        "acme:tool",
        "",
        "cpe:2.3:a:acme:tool:" + "x" * 1000,
        None,
        42,
        ["cpe:2.3:a:acme:tool:*"],
    ],
)
def test_what_is_not_a_cpe_name_with_a_product_is_passed_over(criterion: object) -> None:
    found = one(configurations=configurations(criterion, cpe("good", "one"))).products

    assert found == (Product("good", "one", cpe=True),)


@pytest.mark.parametrize(
    ("entry", "expected"),
    [
        (
            {"vendor": "Red Hat", "product": "OpenShift Serverless"},
            [Product("Red Hat", "OpenShift Serverless", cpe=False)],
        ),
        (
            {"vendor": "  Red   Hat ", "product": " Open\tShift "},
            [Product("Red Hat", "Open Shift", cpe=False)],
        ),
        ({"vendor": "n/a", "product": "Tool"}, [Product("", "Tool", cpe=False)]),
        ({"vendor": "N/A", "product": "Tool"}, [Product("", "Tool", cpe=False)]),
        ({"product": "Tool"}, [Product("", "Tool", cpe=False)]),
        ({"vendor": 7, "product": "Tool"}, [Product("", "Tool", cpe=False)]),
        ({"vendor": "Acme", "product": "n/a"}, []),
        ({"vendor": "Acme", "product": ""}, []),
        ({"vendor": "Acme", "product": "   "}, []),
        ({"vendor": "Acme"}, []),
        ({"vendor": "Acme", "product": 7}, []),
        (
            {"vendor": "Acme", "product": "<b>Tool</b> & more"},
            [Product("Acme", "<b>Tool</b> & more", cpe=False)],
        ),
        (
            {"vendor": "v" * 500, "product": "p" * 500},
            [Product("v" * (MAX_NAME - 1) + "\u2026", "p" * (MAX_NAME - 1) + "\u2026", cpe=False)],
        ),
        ("Acme Tool", []),
        (None, []),
    ],
)
def test_the_vendors_words_for_a_product_are_plain_text(
    entry: object, expected: list[Product]
) -> None:
    affected = [{"source": CNA, "affectedData": [entry]}]

    assert list(one(affected=affected).products) == expected


@pytest.mark.parametrize(
    "field",
    [
        {"configurations": "cpe:2.3:a:acme:tool"},
        {
            "configurations": [
                None,
                7,
                "x",
                {"nodes": "x"},
                {"nodes": [None, {"cpeMatch": "x"}, {"cpeMatch": [None, 7]}]},
            ]
        },
        {"configurations": None},
        {"affected": "Acme Tool"},
        {"affected": [None, 7, {"affectedData": "x"}, {"affectedData": [None, 7]}, {}]},
        {"affected": None},
    ],
)
def test_products_in_another_shape_are_no_products(field: dict[str, object]) -> None:
    assert one(**field).products == ()


def test_a_record_names_a_bounded_number_of_products() -> None:
    record = one(
        configurations=configurations(*(cpe("acme", f"tool{number}") for number in range(500))),
        affected=[
            {
                "affectedData": [
                    {"vendor": "Acme", "product": f"Tool {number}"} for number in range(500)
                ]
            }
        ],
    )

    assert len(record.products) == MAX_PRODUCTS
    assert record.products[0] == Product("acme", "tool0", cpe=True)
    assert record.products[-1] == Product("acme", f"tool{MAX_PRODUCTS - 1}", cpe=True)


def test_the_vendors_words_are_kept_when_the_cpe_names_leave_room() -> None:
    record = one(
        configurations=configurations(
            *(cpe("acme", f"tool{number}") for number in range(MAX_PRODUCTS - 1))
        ),
        affected=[
            {
                "affectedData": [
                    {"vendor": "Acme", "product": "One"},
                    {"vendor": "Acme", "product": "Two"},
                ]
            }
        ],
    )

    assert len(record.products) == MAX_PRODUCTS
    assert record.products[-1] == Product("Acme", "One", cpe=False)


# Answers that are not about the CVE that was asked for


def test_an_answer_about_another_cve_is_refused() -> None:
    assert refusal(answer(cve("CVE-2026-2000"))) == "the answer is about another CVE"


@pytest.mark.parametrize(
    "cve_id",
    ["cve-2026-1000", "CVE-2026-1000 ", "CVE-2026-100", "", None, 20261000, ["CVE-2026-1000"]],
)
def test_a_record_without_a_usable_id_is_refused(cve_id: object) -> None:
    assert refusal(answer(cve() | {"id": cve_id})) == "the answer is about another CVE"


def test_an_answer_with_more_than_one_record_is_refused() -> None:
    assert refusal(answer(cve(), cve())) == "more than one record in the answer"
    assert refusal(answer(cve(), cve("CVE-2026-2000"))) == "more than one record in the answer"


@pytest.mark.parametrize(
    ("body", "reason"),
    [
        (b"", "not valid JSON"),
        (b"<html><body>Request forbidden by administrative rules.</body></html>", "not valid JSON"),
        (b'{"vulnerabilities": [', "not valid JSON"),
        (b"[]", "not an answer of the NVD API"),
        (b"null", "not an answer of the NVD API"),
        (b"{}", "not an answer of the NVD API"),
        (b'{"message": "Invalid apiKey."}', "not an answer of the NVD API"),
        (b'{"vulnerabilities": {}}', "not an answer of the NVD API"),
        (b'{"vulnerabilities": "CVE-2026-1000"}', "not an answer of the NVD API"),
        (b'{"vulnerabilities": [7]}', "not a CVE record"),
        (b'{"vulnerabilities": [{}]}', "not a CVE record"),
        (b'{"vulnerabilities": [{"cve": "CVE-2026-1000"}]}', "not a CVE record"),
        (b'{"vulnerabilities": [{"cve": null}]}', "not a CVE record"),
    ],
)
def test_a_document_that_is_not_an_answer_is_refused(body: bytes, reason: str) -> None:
    assert refusal(body) == reason


def test_an_answer_nested_deeper_than_the_reader_can_follow_is_refused() -> None:
    assert refusal(b"[" * 2_000_000 + b"]" * 2_000_000) == "nested too deeply"


def test_no_record_is_no_record_whatever_else_the_answer_says() -> None:
    assert parse(b'{"vulnerabilities": []}', "CVE-2026-1000") is None
    assert parse(answer(totalResults=5), "CVE-2026-1000") is None


def test_the_cve_that_is_asked_for_has_to_be_an_id() -> None:
    # A mistake of the caller, not of the server.
    for asked in ("cve-2026-1000", "CVE-2026-1000 ", ""):
        with pytest.raises(ValueError, match="not a CVE id"):
            parse(answer(cve()), asked)


def test_the_reason_for_a_refusal_never_repeats_the_document() -> None:
    private = "hunter2"
    bodies = [
        f'{{"vulnerabilities": "{private}"}}'.encode(),
        f"<html>{private}</html>".encode(),
        answer(cve(private)),
        answer({"id": private}),
        f'{{"vulnerabilities": [{{"cve": "{private}"}}]}}'.encode(),
    ]

    for body in bodies:
        assert private not in refusal(body)


@pytest.mark.parametrize(
    "record",
    [
        cve(configurations=configurations(*["cpe:2.3:a:" + "\\:" * 200 + ":tool"] * 7_000)),
        cve(configurations=configurations(*(cpe("v" * 90 + str(n), "*") for n in range(30_000)))),
        cve(
            configurations=[
                {
                    "nodes": [
                        {"cpeMatch": [{"vulnerable": True, "criteria": cpe("a", "b")}] * 60_000}
                    ]
                }
            ]
        ),
        cve(affected=[{"affectedData": [{"vendor": "v" * 100, "product": "p" * 100}] * 20_000}]),
        cve(
            affected=[
                {
                    "affectedData": [
                        {"vendor": "v" * 90 + str(n), "product": "n/a"} for n in range(30_000)
                    ]
                }
            ]
        ),
        cve(descriptions=[{"lang": "en", "value": "<" * 4_000_000}]),
        cve(metrics={"cvssMetricV31": [metric(9.8, ADP)] * 25_000}),
        cve(vulnStatus="x" * 4_000_000),
    ],
)
def test_a_large_hostile_answer_is_dealt_with_quickly(record: dict[str, Any]) -> None:
    body = answer(record)
    # As large as the fetcher lets an answer be, and no larger.
    assert 2 * 2**20 < len(body) <= 5 * 2**20
    started = time.perf_counter()

    parse(body, "CVE-2026-1000")

    assert time.perf_counter() - started < 2
