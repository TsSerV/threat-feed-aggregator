"""The nvd_api adapter: reads the answer of the NVD API 2.0 to a question about one CVE.

NVD is asked about the CVEs that items name, one at a time (`?cveId=`), so an answer holds
one record or none. From a record this keeps the status NVD gives it, the day it was
published, the description, one CVSS score and the products it names.

A record can carry several CVSS scores: by NVD itself, by the vendor that assigned the CVE
(its CNA), and by others such as CISA, each by one or more versions of the standard, and
they often disagree. One is taken, by a fixed rule, and it is kept with its version and
with whose it is:

1. NVD's own, then the vendor's, then anyone else's. NVD scores every CVE it analyses the
   same way, so its scores can be compared with each other. Since 2024 it analyses few new
   CVEs, and most of them have a score from the vendor alone.
2. Of one party's scores, the one by the newest version of the standard.
3. Of several that are left, the highest.

Nothing here is stored. A field that cannot be read is left out, and the record stands.
"""

import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from threat_feed_aggregator import cve, safe_json
from threat_feed_aggregator.normalise import tidy_text

MAX_DESCRIPTION = 1000
MAX_STATUS = 40
# Vendor and product pairs kept for one CVE. A record can list thousands of CPE names, most
# of them versions of a few products.
MAX_PRODUCTS = 100
MAX_NAME = 100
MAX_CPE_LENGTH = 500
MAX_VECTOR_LENGTH = 300

NVD_SOURCE = "nvd@nist.gov"
# The field of each version of the standard, the newest first.
VERSIONS = {
    "cvssMetricV40": "4.0",
    "cvssMetricV31": "3.1",
    "cvssMetricV30": "3.0",
    "cvssMetricV2": "2.0",
}
# Whose score it is, in the order of preference.
SOURCES = ("nvd", "cna", "other")
# What stands in a CVE record where a name is not given, and in a CPE name for "any".
NO_NAME = frozenset({"", "n/a", "*", "-"})

# A vector such as CVSS:3.1/AV:N/AC:L or AV:N/AC:L/Au:N.
_VECTOR = re.compile(r"[A-Za-z0-9:/.]+")


class NvdError(Exception):
    """The document is not an answer that can be read. The message is safe to log."""


@dataclass(frozen=True)
class Cvss:
    # From 0 to 10.
    score: float
    # The version of the standard: "4.0", "3.1", "3.0" or "2.0".
    version: str
    # Empty when the record gives none in the letters a vector is written in.
    vector: str
    # Whose score it is: "nvd", "cna" for the vendor that assigned the CVE, or "other".
    source: str


@dataclass(frozen=True)
class Product:
    # Empty when the record does not name the vendor.
    vendor: str
    product: str
    # True for the names of a CPE that NVD assigned, such as "apache" and "log4j". False for
    # the vendor's own words, such as "Apache Software Foundation" and "Apache Log4j2".
    cpe: bool


@dataclass(frozen=True)
class Record:
    cve_id: str
    # As NVD words it, such as "Analyzed", "Awaiting Analysis" or "Rejected".
    status: str
    published_at: datetime | None
    # The English description, as plain text.
    description: str
    cvss: Cvss | None
    # The CPE names first, then the vendor's words, each pair once.
    products: tuple[Product, ...]


def parse(body: bytes, cve_id: str) -> Record | None:
    """The record of the CVE that was asked for, or None when NVD has none."""
    if not cve.is_id(cve_id):
        raise ValueError("not a CVE id")
    try:
        document = safe_json.parse(body)
    except safe_json.JsonError as error:
        raise NvdError(str(error)) from None

    found = document.get("vulnerabilities") if isinstance(document, dict) else None
    if not isinstance(found, list):
        raise NvdError("not an answer of the NVD API")
    if not found:
        return None
    if len(found) > 1:
        raise NvdError("more than one record in the answer")
    record = found[0].get("cve") if isinstance(found[0], dict) else None
    if not isinstance(record, dict):
        raise NvdError("not a CVE record")
    # Compared with what was asked, so the record of one CVE is never stored as another's.
    if record.get("id") != cve_id:
        raise NvdError("the answer is about another CVE")

    status = record.get("vulnStatus")
    return Record(
        cve_id=cve_id,
        status=tidy_text(status, limit=MAX_STATUS) if isinstance(status, str) else "",
        published_at=_moment(record.get("published")),
        description=_description(record.get("descriptions")),
        cvss=_cvss(record.get("metrics"), record.get("sourceIdentifier")),
        products=_products(record.get("configurations"), record.get("affected")),
    )


def _moment(text: object) -> datetime | None:
    if not isinstance(text, str):
        return None
    try:
        moment = datetime.fromisoformat(text)
        # NVD writes its times without a zone, and they are UTC.
        return (moment if moment.tzinfo else moment.replace(tzinfo=UTC)).astimezone(UTC)
    except ValueError, OverflowError:
        # Not a date, or one that its zone puts before the first year or after the last.
        return None


def _description(descriptions: object) -> str:
    for description in _dicts(descriptions):
        text = description.get("value")
        if description.get("lang") == "en" and isinstance(text, str):
            return tidy_text(text, limit=MAX_DESCRIPTION)
    return ""


def _cvss(metrics: object, assigner: object) -> Cvss | None:
    if not isinstance(metrics, dict):
        return None
    found = [
        score
        for field, version in VERSIONS.items()
        for entry in _dicts(metrics.get(field))
        if (score := _score(entry, version, assigner)) is not None
    ]
    # The first in the order of the rule: whose it is, then the version, then the height.
    order = list(VERSIONS.values())
    return min(
        found,
        key=lambda score: (SOURCES.index(score.source), order.index(score.version), -score.score),
        default=None,
    )


def _score(entry: dict[str, Any], version: str, assigner: object) -> Cvss | None:
    source, data = entry.get("source"), entry.get("cvssData")
    if not isinstance(source, str) or not isinstance(data, dict):
        return None
    score = data.get("baseScore")
    # True is a number to Python.
    if isinstance(score, bool) or not isinstance(score, int | float):
        return None
    # False for nan and for infinity too, which JSON as Python reads it can hold. Nothing
    # here turns the number into a float first: a whole number can be too large for that.
    if not 0 <= score <= 10:
        return None
    # A score filed under one version that says it is by another is not relied on.
    if data.get("version") != version:
        return None
    return Cvss(
        score=float(score),
        version=version,
        vector=_vector(data.get("vectorString")),
        source=_whose(source, assigner),
    )


def _vector(text: object) -> str:
    usable = isinstance(text, str) and len(text) <= MAX_VECTOR_LENGTH and _VECTOR.fullmatch(text)
    return text if isinstance(text, str) and usable else ""


def _whose(source: str, assigner: object) -> str:
    if source == NVD_SOURCE:
        return "nvd"
    return "cna" if source == assigner else "other"


def _products(configurations: object, affected: object) -> tuple[Product, ...]:
    named = [
        (*pair, True)
        for configuration in _dicts(configurations)
        for node in _dicts(configuration.get("nodes"))
        for match in _dicts(node.get("cpeMatch"))
        # A configuration also names what the vulnerable product runs on.
        if match.get("vulnerable") is True and (pair := _cpe_names(match.get("criteria")))
    ] + [
        (vendor if isinstance(vendor, str) else "", product, False)
        for source in _dicts(affected)
        for words in _dicts(source.get("affectedData"))
        if isinstance(product := words.get("product"), str)
        for vendor in [words.get("vendor")]
    ]
    # A dict keeps each product once, in the order it was first named. A record can name one
    # product thousands of times, once for each version, so a pair of names is tidied once.
    products: dict[Product, None] = {}
    for vendor, product, cpe in dict.fromkeys(named):
        if len(products) == MAX_PRODUCTS:
            break
        vendor, product = tidy_text(vendor, limit=MAX_NAME), tidy_text(product, limit=MAX_NAME)
        if product.lower() not in NO_NAME:
            products[Product("" if vendor.lower() in NO_NAME else vendor, product, cpe)] = None
    return tuple(products)


def _cpe_names(name: object) -> tuple[str, str] | None:
    """The vendor and product of a CPE 2.3 name, such as cpe:2.3:a:apache:log4j:2.0:..."""
    if not isinstance(name, str) or len(name) > MAX_CPE_LENGTH:
        return None
    parts = _cpe_parts(name)
    if len(parts) < 5 or parts[:2] != ["cpe", "2.3"]:
        return None
    return parts[3], parts[4]


def _cpe_parts(name: str) -> list[str]:
    """The parts of a CPE name, which colons separate. A backslash takes the next
    character as it is: `c\\+\\+` is c++, and `\\:` is a colon inside a part.
    """
    parts, part, escaped = [], [], False
    for char in name:
        if escaped:
            part.append(char)
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == ":":
            parts.append("".join(part))
            part = []
        else:
            part.append(char)
    parts.append("".join(part))
    return parts


def _dicts(value: object) -> list[dict[str, Any]]:
    """The objects in a list, or nothing when the value is not a list."""
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []
