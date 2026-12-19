"""The kev_json adapter: reads the CISA catalog of Known Exploited Vulnerabilities.

The catalog is one JSON document that lists every entry. It reads and checks, and stores
nothing: an entry is kept only if it has a CVE id in the form ids are stored in and a date.
Fields that are not used, and fields that did not exist when this was written, are ignored.
"""

import json
import re
from dataclasses import dataclass
from datetime import date

from threat_feed_aggregator import cve
from threat_feed_aggregator.normalise import tidy_text

# Ten times the catalog of 2026. A document that lists more is something else.
MAX_ENTRIES = 20_000
MAX_NAME = 300
# A few entries that cannot be read are skipped. More than this share of them means that the
# format has changed, and reading on would take the mark from every entry that was skipped.
MAX_SKIPPED_SHARE = 0.1

# ASCII digits only: \d would also take the digits of every other script.
_DATE = re.compile("[0-9]{4}-[0-9]{2}-[0-9]{2}")


class KevError(Exception):
    """The document is not a catalog that can be read. The message is safe to log."""


@dataclass(frozen=True)
class KnownExploited:
    """One vulnerability as the catalog lists it."""

    cve_id: str
    # The day CISA put it into the catalog.
    date_added: date
    # CISA's name for it, as plain text. Empty when the catalog gives none.
    name: str
    # CISA knows of ransomware campaigns that use it.
    ransomware: bool


@dataclass(frozen=True)
class Catalog:
    # Each CVE once, in the order of the catalog.
    entries: list[KnownExploited]
    # How many entries could not be read, or listed a CVE a second time.
    skipped: int


def parse(body: bytes) -> Catalog:
    try:
        document = json.loads(body)
    except RecursionError:
        raise KevError("nested too deeply") from None
    except ValueError:
        # Not JSON, not text in an encoding of Unicode, or a number too long to be one.
        raise KevError("not valid JSON") from None

    listed = document.get("vulnerabilities") if isinstance(document, dict) else None
    if not isinstance(listed, list):
        raise KevError("not a catalog")
    # A file cut short, or put together from two versions, does not add up.
    if "count" in document and not _is_count_of(document["count"], listed):
        raise KevError("the catalog does not hold as many entries as it says")
    if not listed:
        raise KevError("the catalog is empty")
    if len(listed) > MAX_ENTRIES:
        raise KevError("too many entries")

    entries: dict[str, KnownExploited] = {}
    unread = 0
    for raw in listed:
        entry = _entry(raw)
        if entry is None:
            unread += 1
        else:
            # Of a CVE listed twice, the first entry is kept.
            entries.setdefault(entry.cve_id, entry)
    if unread > len(listed) * MAX_SKIPPED_SHARE:
        raise KevError(f"{unread} of {len(listed)} entries cannot be read")
    return Catalog(entries=list(entries.values()), skipped=len(listed) - len(entries))


def _is_count_of(count: object, listed: list[object]) -> bool:
    # True and 1.0 are equal to 1, and neither is a count.
    return type(count) is int and count == len(listed)


def _entry(raw: object) -> KnownExploited | None:
    if not isinstance(raw, dict):
        return None
    cve_id, added = raw.get("cveID"), raw.get("dateAdded")
    if not isinstance(cve_id, str) or not cve.is_id(cve_id):
        return None
    if not isinstance(added, str) or not _DATE.fullmatch(added):
        return None
    try:
        date_added = date.fromisoformat(added)
    except ValueError:
        return None
    name, ransomware = raw.get("vulnerabilityName"), raw.get("knownRansomwareCampaignUse")
    return KnownExploited(
        cve_id=cve_id,
        date_added=date_added,
        name=tidy_text(name, limit=MAX_NAME) if isinstance(name, str) else "",
        ransomware=isinstance(ransomware, str) and ransomware.strip().lower() == "known",
    )
