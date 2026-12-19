"""CVE ids: finding them in text, and telling whether a text is one.

An id is "CVE", the year it was assigned in, and a number of four digits or more. The list
started in 1999. A number of five digits or more never starts with a zero, so each
vulnerability has one id, and it is stored in one form: capitals, ASCII digits, plain hyphens.
"""

import re
from itertools import islice

# One article can name a whole month of fixes. Past this many, the rest are left out.
MAX_PER_TEXT = 50

# The plain hyphen, and what publishing software puts in its place: the hyphen and the
# non-breaking hyphen of Unicode, the figure dash, the en dash and the minus sign.
_DASH = "[-\u2010-\u2013\u2212]"
# Digits are named one by one: \d would also take the digits of every other script.
_ID = re.compile(
    "(?<![0-9A-Za-z])[Cc][Vv][Ee]"
    f"{_DASH}(1999|2[0-9]{{3}})"
    f"{_DASH}([0-9]{{4}}|[1-9][0-9]{{4,18}})(?![0-9])"
)


def is_id(text: str) -> bool:
    """Whether a text is one CVE id, in the form ids are stored in, and nothing else."""
    return find(text) == (text,)


def find(text: str) -> tuple[str, ...]:
    """The CVE ids in a text, each once, in the order they first appear."""
    ids = (f"CVE-{match[1]}-{match[2]}" for match in _ID.finditer(text))
    # A dict keeps the order of its keys and each key once.
    return tuple(islice(dict.fromkeys(ids), MAX_PER_TEXT))
