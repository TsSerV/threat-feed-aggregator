import ast
from datetime import date
from pathlib import Path

import pytest

import threat_feed_aggregator
from threat_feed_aggregator.safe_yaml import YamlError, parse

PRIVATE_VALUE = "hunter2"


def refusal(text: str) -> str:
    with pytest.raises(YamlError) as error:
        parse(text)
    # What made PyYAML stop quotes the file, so it must not travel with the error.
    assert error.value.__cause__ is None
    assert error.value.__suppress_context__
    return str(error.value)


def test_plain_data_is_read() -> None:
    text = "name: a\ncount: 3\nenabled: true\nlist: [x, 'y z']\nnested:\n  - {key: 1.5}\n"

    assert parse(text) == {
        "name": "a",
        "count": 3,
        "enabled": True,
        "list": ["x", "y z"],
        "nested": [{"key": 1.5}],
    }


@pytest.mark.parametrize("text", ["", "\n", "# nothing but a comment\n", "---\n"])
def test_a_file_that_says_nothing_is_nothing(text: str) -> None:
    assert parse(text) is None


def test_a_name_with_a_colon_in_a_list_is_one_word() -> None:
    # How a CPE name is written in a profile.
    assert parse("cpe: [f5:nginx, nginx:nginx]") == {"cpe": ["f5:nginx", "nginx:nginx"]}


@pytest.mark.parametrize(
    ("text", "line"),
    [
        ("a: 1\nb: 2\na: 3\n", 3),
        ("- a: 1\n  b: 2\n- c: 1\n  d: 2\n  c: 3\n", 5),
        ("top:\n  inner: {x: 1, x: 2}\n", 2),
    ],
)
def test_a_key_given_twice_is_refused_with_its_line(text: str, line: int) -> None:
    # YAML itself keeps the last one, without a word.
    assert refusal(text) == f"line {line}: a key appears twice in one entry"


def test_the_same_key_in_two_entries_is_no_repeat() -> None:
    assert parse("- a: 1\n- a: 2\n") == [{"a": 1}, {"a": 2}]


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("a: 1\nb: [1, 2\nc: 3\n", "line 3: "),
        ("a: 1\n  b: 2\n", "line 2: mapping values are not allowed here"),
        ("a: 1\n---\nb: 2\n", "line 2: but found another document"),
    ],
)
def test_a_syntax_error_gives_its_line(text: str, message: str) -> None:
    assert refusal(text).startswith(message)


@pytest.mark.parametrize(
    "text",
    [
        # An alias that was never defined, a tag nobody knows, a sign that starts no token.
        f"a: *{PRIVATE_VALUE}\n",
        f"a: !{PRIVATE_VALUE} value\n",
        f"a: !!{PRIVATE_VALUE} value\n",
        f"a: `{PRIVATE_VALUE}\n",
        f"a: &{PRIVATE_VALUE} 1\nb: &{PRIVATE_VALUE} 2\nc: [\n",
        f"{PRIVATE_VALUE}: 1\n{PRIVATE_VALUE}: 2\n",
        f"a: [{PRIVATE_VALUE}\n",
        f'a: "{PRIVATE_VALUE}\n',
        f"? [{PRIVATE_VALUE}]\n: 1\n",
        # A value that does not fit the type its tag gives it.
        f"a: !!int {PRIVATE_VALUE}\n",
        f"a: !!float {PRIVATE_VALUE}\n",
        f"a: !!binary {PRIVATE_VALUE}\n",
        f"a: !!timestamp {PRIVATE_VALUE}\n",
        # A character that no YAML file may hold.
        f"a: 1\n\x01{PRIVATE_VALUE}\n",
    ],
)
def test_an_error_never_repeats_the_file(text: str) -> None:
    message = refusal(text)

    assert PRIVATE_VALUE not in message
    assert message == "not valid YAML" or message.startswith("line ")


def test_what_yaml_reads_as_something_else_is_not_text() -> None:
    # YAML 1.1, which PyYAML reads: a bare yes, no, on or off is true or false, also as a key,
    # and what looks like a number or a date is one. The files are checked for the types
    # they expect, so such a value is refused there and has to be put in quotes.
    assert parse("on: no\nversion: 1.10\nday: 2026-12-28\nname: 'no'\n") == {
        True: False,
        "version": 1.1,
        "day": date(2026, 12, 28),
        "name": "no",
    }


def test_python_objects_cannot_be_built(tmp_path: Path) -> None:
    marker = tmp_path / "created"
    # With an unsafe loader, reading this line creates the folder.
    refusal(f"- !!python/object/apply:os.mkdir ['{marker}']")

    assert not marker.exists()


def test_nesting_too_deep_to_read_is_an_error_and_no_crash() -> None:
    # PyYAML follows the nesting with calls of its own, and Python stops those in time.
    assert parse("[" * 50 + "]" * 50) is not None
    assert refusal("[" * 100_000 + "]" * 100_000) == "nested too deeply"
    assert refusal("{a: " * 100_000 + "1" + "}" * 100_000) == "nested too deeply"


# The rest of the package


def test_nothing_else_in_the_package_reads_yaml() -> None:
    yaml_modules = {"yaml", "ruamel", "strictyaml", "oyaml"}
    package = Path(threat_feed_aggregator.__file__).parent
    offenders = []
    for path in package.rglob("*.py"):
        if path.name == "safe_yaml.py":
            continue
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                names = [node.module or ""]
            else:
                continue
            offenders += [
                f"{path.name}: {name}" for name in names if name.split(".")[0] in yaml_modules
            ]

    assert offenders == []
