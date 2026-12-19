"""Reading a JSON document from a server that is not trusted.

The reader of the standard library has none of the dangers that XML has: it builds plain
lists, dicts, strings and numbers, and fetches nothing. What is left is a document that is
not JSON at all, and one nested so deep that reading it uses up the stack. Both become one
kind of error here, so that every adapter treats them alike.
"""

import json
from typing import Any


class JsonError(Exception):
    """The document cannot be read as JSON. The message is safe to log."""


def parse(body: bytes) -> Any:
    """The document as lists, dicts, strings, numbers, True, False and None."""
    try:
        return json.loads(body)
    except RecursionError:
        # How deep is too deep depends on the stack of the machine. It is never a crash.
        raise JsonError("nested too deeply") from None
    except ValueError:
        # Not JSON, not text in an encoding of Unicode, or a number too long to be one.
        raise JsonError("not valid JSON") from None
