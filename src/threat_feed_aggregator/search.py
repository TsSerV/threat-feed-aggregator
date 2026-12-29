"""The search of the Feed view: which items hold the words that the reader typed.

An item is found when its title and its excerpt together hold every word, whatever the case
of the letters and wherever the word stands, also inside a longer one.

SQLite cannot be asked for that by itself. Its LIKE and its lower() know the case of the 26
letters of ASCII and of no other: "фішинг" would not find "Фішинг". So the comparison is
made here, in a function that every connection of the package gives to SQLite under a name
(`register`), and SQLite calls it for each row that the other filters leave.

Nothing that the reader typed is read as a pattern. A word is looked for as the text it is,
a per cent sign like any letter, and it reaches SQLite as a bound value.
"""

import sqlite3
import unicodedata
from collections.abc import Sequence

from sqlalchemy import Boolean, ColumnElement
from sqlalchemy.sql.functions import Function

from threat_feed_aggregator.models import Item

# More than a search of titles needs, and little enough to read through every row with.
MAX_LENGTH = 100
# The name under which SQLite knows `holds`.
FUNCTION = "tfa_holds"
# What joins the words on their way to SQLite, which takes one value. No word holds it:
# every kind of space parts words.
_JOIN = "\n"


def fold(text: str) -> str:
    """A text in the form in which texts are compared: composed letters, without case."""
    return unicodedata.normalize("NFC", text).casefold()


def words(query: str) -> tuple[str, ...]:
    """The words of what the reader typed, folded, each once, in the order they were typed."""
    return tuple(dict.fromkeys(fold(query).split()))


def holds(title: str, excerpt: str, joined: str) -> bool:
    """Whether a title and an excerpt together hold every one of the words, which come
    folded and joined as `naming` joins them.
    """
    # The line break keeps the end of the title and the start of the excerpt from reading
    # as one word.
    text = fold(title + _JOIN + excerpt)
    return all(word in text for word in joined.split(_JOIN))


def register(connection: sqlite3.Connection) -> None:
    """Give a connection the function that `naming` asks for."""
    # Deterministic: the same text and the same words give the same answer, which lets
    # SQLite call it as rarely as it can.
    connection.create_function(FUNCTION, 3, holds, deterministic=True)


def naming(found: Sequence[str]) -> ColumnElement[bool]:
    """The items whose title and excerpt hold every one of the words that `words` gave."""
    return Function(FUNCTION, Item.title, Item.excerpt, _JOIN.join(found), type_=Boolean)
