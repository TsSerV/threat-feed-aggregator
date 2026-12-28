"""Matching: whether a text, or a CVE, is about a product of the profile.

Two questions, both answered by fixed rules and nothing learned.

A product is named in a text when its name or one of its aliases stands there as a whole
word, whatever its case. A name is plain text and never a pattern. It starts a word, so
`.NET` is not found in "example.net", and it ends one unless it ends in a sign itself, so
`C++` is found in "C++20" and `Java` is not found in "JavaScript". A hyphen between the
words of a name is as good as a space, either way round: a package is called argo-cd where
its makers write Argo CD.

A CVE affects a product by what its record at NVD says it is about. A record names products
in two ways: by the CPE names that NVD assigned, and in the vendor's own words. Where the
profile gives CPE names for a product and the record has CPE names, those are compared and
nothing else: that is the exact answer. Otherwise the names of the product are looked for in
the names of the record, vendor and product together, since NVD has analysed few of the new
records and many a product of the profile has no CPE name written down.

Matching by name has limits that only a better name avoids. A bare word such as "Vault"
also matches "Azure Key Vault", and a name the vendor writes with a version in it, such as
"Log4j2", is not found by "Log4j".

What is found here names the operator's stack, so it is never logged.
"""

import re
import unicodedata
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass

from threat_feed_aggregator.profile import Profile

# The plain hyphen, and what publishing software puts in its place: the hyphen and the
# non-breaking hyphen of Unicode, the figure dash, the en dash and the minus sign. Each of
# them parts two words like a space.
_HYPHENS = str.maketrans(dict.fromkeys("-\u2010\u2011\u2012\u2013\u2212", " "))


def _fold(text: str) -> str:
    """A text in the one form in which texts are compared: composed letters, no case, and
    one space wherever there is a hyphen or any space.
    """
    folded = text.translate(_HYPHENS).casefold()
    # Composed after the case is folded: folding can leave letters that compose again.
    return " ".join(unicodedata.normalize("NFC", folded).split())


def _in_a_word(char: str) -> bool:
    return char.isalnum() or char == "_"


@dataclass(frozen=True)
class _Name:
    """A name to look for, folded, and whose it is."""

    folded: str
    owner: int
    # A name that ends in a letter or a digit must not run on into a longer word. One that
    # ends in a sign, such as c++, has ended there.
    ends_a_word: bool


class _Names:
    """Names to look for in a text, kept by their first word, so that a text is read once
    and each of its words is compared with the few names that start with it, however many
    names there are.
    """

    def __init__(self, names: Iterable[tuple[str, int]]) -> None:
        self._by_first_word: dict[str, list[_Name]] = {}
        # A name that is also an alias, or written twice in another case, is looked for once.
        for folded, owner in dict.fromkeys((_fold(name), owner) for name, owner in names):
            if folded:
                name = _Name(folded, owner, ends_a_word=_in_a_word(folded[-1]))
                _start, first_word = next(_words(folded))
                self._by_first_word.setdefault(first_word, []).append(name)
        self._first_words = frozenset(self._by_first_word)

    def owners_in(self, folded: str) -> set[int]:
        """Whose names stand in a folded text as whole words."""
        found: set[int] = set()
        # Most texts hold the first word of no name at all, and that is told without looking
        # at the words one by one.
        if self._first_words.isdisjoint(_STARTS.findall(folded)):
            return found
        for start, word in _words(folded):
            for name in self._by_first_word.get(word, ()):
                end = start + len(name.folded)
                if (
                    name.owner not in found
                    and folded.startswith(name.folded, start)
                    and not (name.ends_a_word and end < len(folded) and _in_a_word(folded[end]))
                ):
                    found.add(name.owner)
        return found


# Where a name can start, and what starts there: a word, or one sign that does not stand right
# after a word. In a pattern a word character is a letter or a digit of any script or an
# underscore, which is what _in_a_word says. The pattern is fixed: no name is ever part of one.
_STARTS = re.compile(r"\w+|(?<!\w)[^\w\s]")


def _words(folded: str) -> Iterator[tuple[int, str]]:
    """Every place where a name can start, with what starts there: a word, or one sign. A
    name starts where the character before is not part of a word, so a sign right after a
    word starts nothing, or .net would be found in "example.net".
    """
    for found in _STARTS.finditer(folded):
        yield found.start(), found.group()


class Matcher:
    """The products and the muted keywords of a profile, ready to be looked for."""

    def __init__(self, profile: Profile) -> None:
        self._products = tuple(product.name for product in profile.products)
        self._names = _Names(
            (name, number)
            for number, product in enumerate(profile.products)
            for name in (product.name, *product.aliases)
        )
        # The vendor and the product of each CPE name. The first colon parts them.
        self._cpe_names = tuple(
            frozenset(_cpe_name(*name.partition(":")[::2]) for name in product.cpe)
            for product in profile.products
        )
        # A keyword that is written twice, in whatever case, is one keyword: the first.
        written: dict[str, str] = {}
        for keyword in profile.muted_keywords:
            written.setdefault(_fold(keyword), keyword)
        self._muted_keywords = tuple(written.values())
        self._muted = _Names(
            (keyword, number) for number, keyword in enumerate(self._muted_keywords)
        )

    def __repr__(self) -> str:
        # How much it looks for, and not what: the names are the operator's stack.
        muted = len(self._muted_keywords)
        return f"Matcher(products={len(self._products)}, muted_keywords={muted})"

    def products_in(self, *texts: str) -> tuple[str, ...]:
        """The products that a text names, each once, in the order of the profile. Of several
        texts, the products that any of them names: each text is read by itself, so the end
        of one and the start of the next make no name.
        """
        return _chosen(self._products, _in_any(self._names, texts))

    def muted_in(self, *texts: str) -> tuple[str, ...]:
        """The muted keywords that a text has in it, or any of several texts, each once, in
        the order of the profile.
        """
        return _chosen(self._muted_keywords, _in_any(self._muted, texts))

    def products_affected(self, products: Iterable[object]) -> tuple[str, ...]:
        """The products of the profile among those that the record of a CVE names, each
        once, in the order of the profile. `products` is what `nvd_records.products` holds.
        """
        cpe_names: set[tuple[str, str]] = set()
        named: set[int] = set()
        for entry in products:
            # NVD's record, kept as it came. An entry that is no product is passed over.
            if not isinstance(entry, Mapping) or not isinstance(
                product := entry.get("product"), str
            ):
                continue
            vendor = entry.get("vendor")
            vendor = vendor if isinstance(vendor, str) else ""
            if not product:
                continue
            if entry.get("cpe") is True:
                cpe_names.add(_cpe_name(vendor, product))
                # The names of a CPE are words joined by underscores.
                vendor, product = vendor.replace("_", " "), product.replace("_", " ")
            named |= self._names.owners_in(_fold(f"{vendor} {product}"))
        affected = {
            number
            for number, own in enumerate(self._cpe_names)
            # Where both sides have CPE names they decide alone: the exact answer.
            if (own & cpe_names if own and cpe_names else number in named)
        }
        return _chosen(self._products, affected)


def _in_any(names: _Names, texts: Iterable[str]) -> set[int]:
    found: set[int] = set()
    for text in texts:
        found |= names.owners_in(_fold(text))
    return found


def _chosen(names: tuple[str, ...], numbers: set[int]) -> tuple[str, ...]:
    return tuple(name for number, name in enumerate(names) if number in numbers)


def _cpe_name(vendor: str, product: str) -> tuple[str, str]:
    return vendor.casefold(), product.casefold()
