"""Reading a YAML file of the operator's: the sources and the profile.

The files are the operator's own, so they are trusted. Two things still need care. YAML can
build any Python object when it is read with the wrong loader, so there is one reader here
and it builds plain data only. And what PyYAML says about a mistake quotes the file, which
can hold the token of a feed or the name of a product the operator runs, so a message from
here names the line and repeats nothing of it.
"""

from collections.abc import Hashable
from typing import Any

import yaml


class YamlError(Exception):
    """The text cannot be read as YAML. The message repeats nothing of it."""


def parse(text: str) -> object:
    """The one document of the text as plain data: dicts, lists, strings, numbers, dates,
    True, False and None. None for a text that holds nothing but comments.
    """
    # from None below: the original errors quote the file.
    try:
        loader = _Loader(text)
        try:
            return loader.get_single_data()
        finally:
            loader.dispose()
    except yaml.YAMLError as error:
        raise YamlError(_describe(error)) from None
    except RecursionError:
        # How deep is too deep depends on the stack of the machine. It is never a crash.
        raise YamlError("nested too deeply") from None
    except Exception:
        # A value that does not fit the type its tag gives it. PyYAML then raises whatever
        # the conversion raised: ValueError for `!!int word`, AttributeError for
        # `!!timestamp word`. Whatever it is, the file cannot be read, and that is all the
        # caller can do anything about.
        raise YamlError("not valid YAML") from None


class _Loader(yaml.SafeLoader):
    """Builds plain data only, like SafeLoader, and refuses a key that is given twice.

    YAML keeps the last of two equal keys. A second `enabled: true` further down an entry
    would switch a source back on without anyone noticing.
    """

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Hashable, Any]:
        seen: set[Hashable] = set()
        for key_node, _value_node in node.value:
            key = self.construct_object(key_node, deep=True)
            # A key that cannot be hashed is rejected by SafeLoader itself, in the call below.
            if isinstance(key, Hashable):
                if key in seen:
                    raise yaml.constructor.ConstructorError(None, None, _TWICE, key_node.start_mark)
                seen.add(key)
        return super().construct_mapping(node, deep)


_TWICE = "a key appears twice in one entry"


def _describe(error: yaml.YAMLError) -> str:
    if not isinstance(error, yaml.MarkedYAMLError) or error.problem_mark is None:
        return "not valid YAML"
    problem = error.problem or ""
    # PyYAML puts what it repeats from the file in quotes: an alias, a tag, a character.
    # Its wording is kept only where it has none of that.
    if not problem or "'" in problem or '"' in problem:
        problem = "not valid YAML"
    return f"line {error.problem_mark.line + 1}: {problem}"
