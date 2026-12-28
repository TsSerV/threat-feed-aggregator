"""The tags of an item: what kind of article it is, and the weaknesses it names.

Two kinds, both found by fixed rules in the text of the item. A keyword rule reads the title
and says what the article is: a post-mortem. A CWE id, such as CWE-79, names a kind of
weakness, and is found in the title and in the text like a CVE id. Ranking and the filters
of the dashboard read the tags.
"""

import re
from itertools import islice

# A list of the top weaknesses of a year names dozens. Past this many, the rest are left out.
MAX_PER_ITEM = 30

POSTMORTEM = "postmortem"

# The plain hyphen, and what publishing software puts in its place: the hyphen and the
# non-breaking hyphen of Unicode, the figure dash, the en dash and the minus sign.
_DASH = "[-\u2010-\u2013\u2212]"
# An id is "CWE" and a number from 1 on, without leading zeros. The list has four digits at
# most, and a longer number is another thing. Digits are named one by one: \d would also
# take the digits of every other script.
_CWE_ID = re.compile(f"(?<![0-9A-Za-z])[Cc][Ww][Ee]{_DASH}([1-9][0-9]{{0,3}})(?![0-9])")
# What joins the words of a phrase in a headline: a space or a hyphen.
_JOIN = f"(?:{_DASH}| )"
# A rule reads the title alone: any article can say "root cause" somewhere in its text. The
# words stand by themselves, so "incident reported" and "postmortal" are not among them.
_KEYWORD_RULES = (
    (
        POSTMORTEM,
        re.compile(
            "(?<![0-9A-Za-z])(?:"
            f"post{_JOIN}?mortems?"
            f"|incident{_JOIN}reports?"
            f"|root{_JOIN}causes?"
            "|what happened"
            f"|lessons?{_JOIN}learned"
            ")(?![0-9A-Za-z])",
            re.IGNORECASE,
        ),
    ),
)


def find(title: str, text: str) -> tuple[str, ...]:
    """The tags of an item with this title and text, each once: first what the title says the
    article is, then the CWE ids in the order they first appear, those of the title first.
    """
    kinds = (tag for tag, rule in _KEYWORD_RULES if rule.search(title))
    # The line break keeps the end of the title and the start of the text from reading as
    # one id.
    ids = (f"CWE-{match[1]}" for match in _CWE_ID.finditer(f"{title}\n{text}"))
    # A dict keeps the order of its keys and each key once.
    return tuple(islice(dict.fromkeys((*kinds, *ids)), MAX_PER_ITEM))
