"""Scoring: how much an item matters to the operator, and why.

A score is a sum of independent signals, each with a weight from the profile. A signal counts
once, however often it is met: an article that names three products of the stack is no more
about the stack than one that names one. Every signal that was met is also a reason, a short
line the dashboard shows, so that a score can be read and not only trusted.

The score puts an item into a band. At or above the priority threshold it is pinned; at or
above the feed threshold it is shown; below that it is stored and nothing more. The items of
some categories are shown whatever their score, because reading the news is half of what the
dashboard is for. A muted keyword takes that away again: muting would otherwise do nothing
for the very items that are always shown.

Nothing here reads a clock, a file or the database. The same item, the same knowledge about
its CVEs and the same profile give the same score and the same reasons in the same order.

The reasons name products of the profile, so they are as private as the profile is. They are
stored for the dashboard and never logged.
"""

import math
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from decimal import ROUND_DOWN, Decimal

from threat_feed_aggregator.matching import Matcher
from threat_feed_aggregator.profile import Profile
from threat_feed_aggregator.tags import POSTMORTEM

# The bands of an item.
PRIORITY = "priority"
FEED = "feed"
STORED = "stored"

# The categories whose items are in the feed whatever their score: the news use, and the
# alerts of CERTs, which are few and worth a look even when they name nothing of the stack.
# A bulletin of a vendor has to earn its place, since most are about products nobody here runs.
FLOOR = frozenset({"news", "analysis", "postmortem", "gov"})
# From this EPSS score on a CVE counts as likely to be exploited: an even chance in 30 days.
EPSS_LIKELY = 0.5
# From this CVSS score on a CVE counts as critical, the top band of the standard.
CVSS_CRITICAL = 9.0
# The tier of a source that speaks officially.
OFFICIAL_TIER = 1


@dataclass(frozen=True)
class Subject:
    """What of an item its score depends on."""

    title: str
    excerpt: str
    category: str
    tags: Sequence[str]
    # The tier of the source it came from.
    tier: int
    # The CVE ids it names, in the order it names them.
    cves: Sequence[str]


@dataclass(frozen=True)
class Known:
    """What is known about one CVE. Everything is missing for a CVE that no source of
    vulnerability data has said anything about.
    """

    # It is in the CISA catalog of Known Exploited Vulnerabilities.
    kev: bool = False
    # Its EPSS score, from 0 to 1.
    epss: float | None = None
    # Its CVSS score, from 0 to 10, whatever the version of the standard.
    cvss: float | None = None
    # The products its record at NVD names, as `nvd_records.products` holds them.
    products: Sequence[object] = ()


@dataclass(frozen=True)
class Score:
    value: int
    # PRIORITY, FEED or STORED.
    band: str
    # A product of the profile is named in the item, or affected by a CVE that it names.
    stack: bool
    # Why, one line for every signal that was met, in a fixed order. Left out when a score is
    # printed: the lines name the operator's products.
    reasons: tuple[str, ...] = field(repr=False)


class Scorer:
    """Scores items against one profile."""

    def __init__(self, profile: Profile) -> None:
        self._matcher = Matcher(profile)
        self._products = tuple(product.name for product in profile.products)
        self._weights = profile.weights
        self._thresholds = profile.thresholds

    def score(self, subject: Subject, known: Mapping[str, Known]) -> Score:
        """The score of an item, given what is known about the CVEs it names."""
        weights = self._weights
        value = 0
        reasons: list[str] = []

        # The stack in the text of the item.
        in_title = self._matcher.products_in(subject.title)
        in_excerpt = self._matcher.products_in(subject.excerpt)
        if in_title:
            value += weights.alias_in_title
        if in_excerpt:
            value += weights.alias_in_excerpt
        for product in self._products:
            places = [
                place
                for place, found in (("title", in_title), ("excerpt", in_excerpt))
                if product in found
            ]
            if places:
                reasons.append(f"stack: {product} ({' and '.join(places)})")

        # What is known about the CVEs it names. A CVE that an item names twice is one CVE,
        # and the order is the item's.
        cves = [(cve, known[cve]) for cve in dict.fromkeys(subject.cves) if cve in known]

        affected: dict[str, list[str]] = {}
        for cve, facts in cves:
            for product in self._matcher.products_affected(facts.products):
                affected.setdefault(product, []).append(cve)
        if affected:
            value += weights.affected_product
        for product in self._products:
            if product in affected:
                verb = "affects" if len(affected[product]) == 1 else "affect"
                reasons.append(f"{_some(affected[product])} {verb} {product}")

        exploited = [cve for cve, facts in cves if facts.kev]
        if exploited:
            value += weights.kev
            reasons.append(f"{_some(exploited)} in KEV")

        likely = _highest((cve, facts.epss) for cve, facts in cves)
        if likely and likely[1] >= EPSS_LIKELY:
            value += weights.epss
            reasons.append(f"{likely[0]} EPSS {_per_cent(likely[1])}")

        critical = _highest((cve, facts.cvss) for cve, facts in cves)
        if critical and critical[1] >= CVSS_CRITICAL:
            value += weights.cvss
            reasons.append(f"{critical[0]} CVSS {critical[1]:.1f}")

        # Where the item comes from, and what kind of article it is.
        if subject.tier == OFFICIAL_TIER:
            value += weights.tier_1
            reasons.append("official source")

        # A source of post-mortems says with its category what a title says with a word.
        if POSTMORTEM in subject.tags or subject.category == "postmortem":
            value += weights.postmortem_or_analysis
            reasons.append("post-mortem")
        elif subject.category == "analysis":
            value += weights.postmortem_or_analysis
            reasons.append("analysis")

        muted = self._matcher.muted_in(subject.title, subject.excerpt)
        if muted:
            value += weights.muted
            reasons += [f"muted: {keyword}" for keyword in muted]

        if value >= self._thresholds.priority:
            band = PRIORITY
        elif value >= self._thresholds.feed or (subject.category in FLOOR and not muted):
            band = FEED
        else:
            band = STORED
        return Score(
            value=value,
            band=band,
            stack=bool(in_title or in_excerpt or affected),
            reasons=tuple(reasons),
        )


def _some(cves: Sequence[str]) -> str:
    """The first of some CVEs, and how many more there are."""
    return cves[0] if len(cves) == 1 else f"{cves[0]} and {len(cves) - 1} more"


def _highest(scores: Iterable[tuple[str, float | None]]) -> tuple[str, float] | None:
    """The CVE with the highest score, the first of them where several are equal, or nothing
    where no CVE has a score. A score that is no number is none.
    """
    best: tuple[str, float] | None = None
    for cve, score in scores:
        if score is not None and not math.isnan(score) and (best is None or score > best[1]):
            best = (cve, score)
    return best


def _per_cent(share: float) -> str:
    # Cut and not rounded, so that 99.999% is not said to be 100%. Through the decimal form the
    # number was written in: 0.57 times 100 is 56.99999999999999 as a float.
    return f"{(Decimal(str(share)) * 100).quantize(Decimal(1), rounding=ROUND_DOWN)}%"
