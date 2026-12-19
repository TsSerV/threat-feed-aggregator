import pytest

from threat_feed_aggregator.safe_json import JsonError, parse


def refusal(body: bytes) -> str:
    with pytest.raises(JsonError) as refused:
        parse(body)
    return str(refused.value)


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        (b'{"a": [1, 2.5, "x", true, null]}', {"a": [1, 2.5, "x", True, None]}),
        (b"[]", []),
        (b'"text"', "text"),
        (b"null", None),
        (b" \n{}\n ", {}),
        (b'{"a": 1, "a": 2}', {"a": 2}),
        (b"\xef\xbb\xbf{}", {}),
        ('{"name": "Caf\u00e9"}'.encode("utf-16"), {"name": "Caf\u00e9"}),
    ],
)
def test_a_json_document_is_read(body: bytes, expected: object) -> None:
    assert parse(body) == expected


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"   ",
        b"<html><body>Access denied</body></html>",
        b'{"a": [',
        b"{} trailing",
        b"{'a': 1}",
        b"\xff\xfe\xfd",
        b'{"count": ' + b"9" * 5000 + b"}",
    ],
)
def test_what_is_not_json_is_refused(body: bytes) -> None:
    assert refusal(body) == "not valid JSON"


@pytest.mark.parametrize(("opening", "closing"), [(b"[", b"]"), (b'{"a":', b"}")])
def test_nesting_deeper_than_the_reader_can_follow_is_refused(
    opening: bytes, closing: bytes
) -> None:
    # Python stops when the nesting has used up the stack, long before this depth.
    assert refusal(opening * 2_000_000 + b"1" + closing * 2_000_000) == "nested too deeply"


@pytest.mark.parametrize("depth", [100, 10_000, 100_000])
def test_a_deep_document_is_read_or_refused_and_never_a_crash(depth: int) -> None:
    # How deep the reader gets depends on the stack of the machine.
    body = b"[" * depth + b"]" * depth
    reason = None
    try:
        parse(body)
    except JsonError as refused:
        reason = str(refused)

    assert reason in {None, "nested too deeply"}


def test_the_reason_never_repeats_the_document() -> None:
    assert "hunter2" not in refusal(b'{"password": "hunter2"')
