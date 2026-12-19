import gzip
import time
import tracemalloc
import zlib
from datetime import date
from pathlib import Path

import pytest

from threat_feed_aggregator import epss
from threat_feed_aggregator.epss import (
    MAX_PREAMBLE_LINES,
    MAX_ROWS,
    MAX_UNPACKED,
    EpssError,
    Score,
    parse,
)

# The first lines and a few others of the file FIRST published on 2026-12-18, each as it was.
# The whole file has 430,243 scores and arrives packed with gzip.
RECORDED = Path(__file__).parent / "fixtures" / "epss" / "scores.csv"

COMMENT = "#model_version:v2026.06.15,score_date:2026-12-18T12:00:23Z"
HEADER = "cve,epss,percentile"


def csv(*rows: str, comment: str | None = COMMENT, header: str | None = HEADER) -> bytes:
    lines = [line for line in (comment, header, *rows) if line is not None]
    return ("\n".join(lines) + "\n").encode()


def packed(*rows: str, comment: str | None = COMMENT, header: str | None = HEADER) -> bytes:
    return gzip.compress(csv(*rows, comment=comment, header=header))


def good(count: int, start: int = 1000) -> list[str]:
    return [f"CVE-2026-{number},0.5,0.5" for number in range(start, start + count)]


def refusal(body: bytes) -> str:
    with pytest.raises(EpssError) as refused:
        parse(body)
    return str(refused.value)


# The file as it is published


def test_the_recorded_file_is_read() -> None:
    scores = parse(gzip.compress(RECORDED.read_bytes()))

    assert (scores.count, scores.skipped) == (12, 0)
    assert scores.model_version == "v2026.06.15"
    assert scores.score_date == date(2026, 12, 18)
    rows = list(scores)
    assert rows[0] == Score("CVE-1999-0001", 0.04753, 0.92303)
    assert [row.cve_id for row in rows[-2:]] == ["CVE-2026-154579", "CVE-2026-154903"]
    by_id = {row.cve_id: row for row in rows}
    # FIRST writes a very small number as 4e-05.
    assert by_id["CVE-2023-21178"] == Score("CVE-2023-21178", 0.00054, 0.00004)
    assert by_id["CVE-2021-44228"] == Score("CVE-2021-44228", 0.99999, 1.0)


def test_the_scores_can_be_read_again_and_again() -> None:
    scores = parse(packed(*good(3)))

    assert list(scores) == list(scores)
    assert len(list(scores)) == scores.count == 3


def test_a_file_that_was_unpacked_on_the_way_is_read_too() -> None:
    # A server that says Content-Encoding: gzip has the fetcher unpack the file.
    assert list(parse(csv(*good(2)))) == list(parse(packed(*good(2))))


def test_the_printed_form_of_the_scores_does_not_carry_the_file() -> None:
    assert len(repr(parse(packed(*good(1000))))) < 200


# The first lines


@pytest.mark.parametrize(
    ("comment", "version", "day"),
    [
        (COMMENT, "v2026.06.15", date(2026, 12, 18)),
        ("#score_date:2026-12-18T12:00:23Z,model_version:v4", "v4", date(2026, 12, 18)),
        ("#model_version:v4,score_date:2026-12-18", "v4", date(2026, 12, 18)),
        ("#model_version:v4,score_date:2026-12-18T23:59:59+0000", "v4", date(2026, 12, 18)),
        ("# model_version: v4 , score_date: 2026-12-18T12:00:23Z ", "v4", date(2026, 12, 18)),
        ("#model_version:v4", "v4", None),
        ("#score_date:yesterday", "", None),
        ("#score_date:2026-13-45T00:00:00Z", "", None),
        ("#", "", None),
        ("#something else entirely", "", None),
        ("#model_version:" + "v" * 500, "v" * 39 + "\u2026", None),
        ("#model_version:<b>v4</b>\x1b[31m", "<b>v4</b>[31m", None),
        # Said twice: the first time counts.
        ("#model_version:v4,model_version:v5", "v4", None),
        ("#model_version:v4\n#model_version:v5,score_date:2026-12-18", "v4", date(2026, 12, 18)),
        # A comment longer than any real one is passed over unread.
        ("#model_version:v4," + "x" * 5000, "", None),
        (None, "", None),
    ],
)
def test_what_the_file_says_about_itself_is_read_when_it_is_there(
    comment: str | None, version: str, day: date | None
) -> None:
    scores = parse(packed(*good(2), comment=comment))

    assert (scores.model_version, scores.score_date) == (version, day)
    assert scores.count == 2


@pytest.mark.parametrize(
    "header",
    [
        "cve,epss,percentile",
        "cve,epss,percentile,date",
        " cve , epss , percentile ",
        "CVE,EPSS,Percentile",
        "cve,epss,percentile\r",
    ],
)
def test_the_three_columns_are_known_by_their_names(header: str) -> None:
    rows = ["CVE-2026-1000,0.5,0.25" + (",2026-12-18" if "date" in header else "")]

    assert list(parse(packed(*rows, header=header))) == [Score("CVE-2026-1000", 0.5, 0.25)]


@pytest.mark.parametrize(
    "header",
    [None, "cve,percentile,epss", "epss,cve,percentile", "cve,epss", "cve;epss;percentile", ""],
)
def test_a_file_without_the_three_columns_in_their_order_is_refused(header: str | None) -> None:
    assert refusal(packed(*good(3), header=header)) == "the columns are not cve, epss, percentile"


def test_a_byte_order_mark_at_the_start_is_not_part_of_the_file() -> None:
    mark = b"\xef\xbb\xbf"

    for body in (mark + csv(*good(2)), gzip.compress(mark + csv(*good(2), comment=None))):
        scores = parse(body)
        assert (scores.count, scores.model_version) in {(2, "v2026.06.15"), (2, "")}
        assert [row.cve_id for row in scores] == ["CVE-2026-1000", "CVE-2026-1001"]


def test_only_a_few_lines_may_stand_before_the_columns() -> None:
    # Nothing else limits them, and a small file can unpack into millions.
    assert parse(packed(*good(2), comment="\n".join(["#"] * MAX_PREAMBLE_LINES))).count == 2
    assert parse(gzip.compress(b"\n" * MAX_PREAMBLE_LINES + csv(*good(2), comment=None))).count == 2

    reason = "too many lines before the names of the columns"
    assert refusal(packed(*good(2), comment="\n".join(["#"] * (MAX_PREAMBLE_LINES + 1)))) == reason
    assert (
        refusal(gzip.compress(b"\n" * (MAX_PREAMBLE_LINES + 1) + csv(*good(2), comment=None)))
        == reason
    )


def test_lines_of_comment_before_the_columns_are_passed_over() -> None:
    body = packed(*good(2), comment=COMMENT + "\n# a second line of comment\n#")

    assert parse(body).count == 2


# Rows


@pytest.mark.parametrize(
    ("row", "expected"),
    [
        ("CVE-2026-1000,0,0", Score("CVE-2026-1000", 0.0, 0.0)),
        ("CVE-2026-1000,1,1", Score("CVE-2026-1000", 1.0, 1.0)),
        ("CVE-2026-1000,1.0,1.0", Score("CVE-2026-1000", 1.0, 1.0)),
        ("CVE-2026-1000,4e-05,1e-05", Score("CVE-2026-1000", 0.00004, 0.00001)),
        ("CVE-2026-1000,.5,0.25", Score("CVE-2026-1000", 0.5, 0.25)),
        ("CVE-2026-1000, 0.5 , 0.25 ", Score("CVE-2026-1000", 0.5, 0.25)),
        ("CVE-2026-1000,0.5,0.25\r", Score("CVE-2026-1000", 0.5, 0.25)),
        ("CVE-2026-1000,0.5,0.25,2026-12-18", Score("CVE-2026-1000", 0.5, 0.25)),
    ],
)
def test_a_score_is_read_however_the_number_is_written(row: str, expected: Score) -> None:
    assert list(parse(packed(row))) == [expected]


@pytest.mark.parametrize(
    "row",
    [
        "cve-2026-2000,0.5,0.5",
        "CVE-2026-200,0.5,0.5",
        "CVE-2026-02000,0.5,0.5",
        " CVE-2026-2000,0.5,0.5",
        '"CVE-2026-2000",0.5,0.5',
        "GHSA-xxxx-yyyy-zzzz,0.5,0.5",
        ",0.5,0.5",
        "CVE-2026-2000,0.5",
        "CVE-2026-2000",
        "CVE-2026-2000,,",
        "CVE-2026-2000,high,0.5",
        "CVE-2026-2000,0.5,top",
        "CVE-2026-2000,1.00001,0.5",
        "CVE-2026-2000,0.5,1.5",
        "CVE-2026-2000,-0.1,0.5",
        "CVE-2026-2000,0.5,-1e-05",
        "CVE-2026-2000,nan,0.5",
        "CVE-2026-2000,0.5,NaN",
        "CVE-2026-2000,inf,0.5",
        "CVE-2026-2000,0.5,-inf",
        "CVE-2026-2000,1e400,0.5",
        "CVE-2026-2000,0x1p-1,0.5",
        "CVE-2026-2000,0_5,0.5",
        "CVE-2026-2000,0_1,0.5",
        "CVE-2026-2000,+0.5,0.5",
        "CVE-2026-2000,0.5,\t0.5",
        "CVE-2026-2000,0.5,0.5e",
        "CVE-2026-2000,0.5,1e-1000",
        "CVE-2026-2000,\u0660.\u0665,0.5",
        "CVE-2026-2000,0.5,0.5" + " " * 300,
        "CVE-2026-2000,0." + "5" * 300 + ",0.5",
        "CVE-2026-2000\t0.5\t0.5",
        "CVE-2026-2000,0.5,0.5\x00",
        "CVE-2026-2000,0.5\xff,0.5",
    ],
)
def test_a_row_that_cannot_be_read_is_skipped_and_counted(row: str) -> None:
    body = gzip.compress(("\n".join([COMMENT, HEADER, *good(200), row]) + "\n").encode())

    scores = parse(body)

    assert (scores.count, scores.skipped) == (200, 1)
    assert [found.cve_id for found in scores] == [
        f"CVE-2026-{number}" for number in range(1000, 1200)
    ]


def test_empty_lines_are_neither_rows_nor_mistakes() -> None:
    body = gzip.compress(
        f"{COMMENT}\n{HEADER}\n\nCVE-2026-1000,0.5,0.5\n\n\nCVE-2026-2000,0.5,0.5\n\n".encode()
    )

    scores = parse(body)

    assert (scores.count, scores.skipped) == (2, 0)


def test_a_file_whose_last_line_has_no_line_break_is_read_whole() -> None:
    body = gzip.compress(
        f"{COMMENT}\n{HEADER}\nCVE-2026-1000,0.5,0.5\nCVE-2026-2000,0.25,0.5".encode()
    )

    assert [row.cve_id for row in parse(body)] == ["CVE-2026-1000", "CVE-2026-2000"]


def test_a_file_with_one_row_in_a_hundred_unreadable_is_still_read() -> None:
    scores = parse(packed(*good(99), "not a row"))

    assert (scores.count, scores.skipped) == (99, 1)


def test_a_file_with_more_than_one_row_in_a_hundred_unreadable_is_refused() -> None:
    # The file is written by a program. This many mistakes mean that its format has changed.
    body = packed(*good(98), "not a row", "nor this")

    assert refusal(body) == "2 of 100 rows cannot be read"


def test_a_file_without_a_single_score_is_refused() -> None:
    assert refusal(packed()) == "the file holds no scores"
    assert refusal(packed("not a row")) == "1 of 1 rows cannot be read"


def test_a_file_longer_than_any_real_one_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    assert MAX_ROWS == 2_000_000
    monkeypatch.setattr(epss, "MAX_ROWS", 1000)

    assert parse(packed(*good(1000))).count == 1000
    assert refusal(packed(*good(1001))) == "too many rows"
    # Empty lines count too: forty million of them must not be read to the end.
    assert refusal(gzip.compress(HEADER.encode() + b"\n" * 1002)) == "too many rows"


# Unpacking


def test_a_file_that_unpacks_to_the_limit_is_read_and_one_byte_more_is_refused() -> None:
    rows = csv(*good(1))
    padding = MAX_UNPACKED - len(rows) - 2

    def padded(spaces: int) -> bytes:
        # A long line of comment at the top makes the file as large as it is wanted.
        return gzip.compress(b"#" + b" " * spaces + b"\n" + rows, 1)

    assert parse(padded(padding)).count == 1
    assert refusal(padded(padding + 1)) == "unpacks to more than 64 MB"


def test_a_gzip_bomb_is_stopped_at_the_limit_and_not_after() -> None:
    # 512 MB of zeros pack into half a megabyte, and 2 GB would pack into the size of the
    # real file. Unpacked whole, either would take the memory of the container.
    bomb = zlib.compressobj(9, wbits=31)
    body = b"".join(bomb.compress(bytes(2**20)) for _megabyte in range(512)) + bomb.flush()
    assert len(body) < 2**20

    tracemalloc.start()
    try:
        assert refusal(body) == "unpacks to more than 64 MB"
        _now, most = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    # Measured: 128 MB, the limit twice over, because the buffer is copied once as it grows.
    # Unpacked whole, this file takes 1.1 GB.
    assert most < 3 * MAX_UNPACKED


def test_a_plain_file_larger_than_the_limit_is_refused_too() -> None:
    assert refusal(b"\n" * (MAX_UNPACKED + 1)) == "unpacks to more than 64 MB"


@pytest.mark.parametrize(
    ("body", "reason"),
    [
        (packed(*good(50))[:-9], "the gzip file is cut short"),
        (packed(*good(50))[:40], "the gzip file is cut short"),
        (b"\x1f\x8b", "the gzip file is cut short"),
        (packed(*good(50)) + b"extra", "there is data after the end of the gzip file"),
        (
            packed(*good(50)) + packed(*good(50, start=5000)),
            "there is data after the end of the gzip file",
        ),
        (b"\x1f\x8b" + b"\x00" * 100, "not a gzip file that can be unpacked"),
        (
            packed(*good(50))[:20] + b"\xff" * 40 + packed(*good(50))[60:],
            "not a gzip file that can be unpacked",
        ),
    ],
)
def test_a_damaged_gzip_file_is_refused(body: bytes, reason: str) -> None:
    assert refusal(body) == reason


def test_a_file_with_a_wrong_checksum_is_refused() -> None:
    body = bytearray(packed(*good(50)))
    body[-8] ^= 0xFF

    assert refusal(bytes(body)) == "not a gzip file that can be unpacked"


# Documents that are not the file


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"   ",
        b"<html><body>Access denied</body></html>",
        b'{"error": "not found"}',
        b"\xff\xfe\xfd\xfc" * 100,
        gzip.compress(b""),
        gzip.compress(b"<html><body>Access denied</body></html>"),
        gzip.compress(bytes(range(256)) * 100),
    ],
)
def test_a_document_that_is_not_the_file_is_refused(body: bytes) -> None:
    assert refusal(body) == "the columns are not cve, epss, percentile"


def test_the_reason_for_a_refusal_never_repeats_the_document() -> None:
    private = "hunter2"
    bodies = [
        packed(*good(3), header=private),
        packed(f"{private},0.5,0.5", f"CVE-2026-1000,{private},0.5"),
        csv(private),
        f"<html>{private}</html>".encode(),
    ]

    for body in bodies:
        assert private not in refusal(body)


@pytest.mark.parametrize(
    "text",
    [
        b"cve,epss,percentile\n" + b"CVE-2026-1000,0.5,0.5," * 2_000_000,
        b"cve,epss,percentile\n" + b"," * 40_000_000,
        b"#" * 40_000_000,
        b"#" + b"," * 40_000_000 + b"\ncve,epss,percentile\n",
        b"#" + b"a:b," * 10_000_000 + b"\ncve,epss,percentile\n",
        b"#\n" * 30_000_000 + b"cve,epss,percentile\nCVE-2026-1000,0.5,0.5\n",
        b"\n" * 60_000_000 + b"cve,epss,percentile\nCVE-2026-1000,0.5,0.5\n",
        b"#a:b\n" * 12_000_000 + b"cve,epss,percentile\nCVE-2026-1000,0.5,0.5\n",
        b"cve,epss,percentile\n" + b"CVE-2026-1000,0." + b"9" * 30_000_000 + b",0.5\n",
        b"cve,epss,percentile\n" + b"\n" * 40_000_000,
        b"cve,epss,percentile\n" + b"x\n" * 1_500_000,
    ],
)
def test_a_large_hostile_file_is_dealt_with_quickly(text: bytes) -> None:
    body = gzip.compress(text, 1)
    started = time.perf_counter()

    with pytest.raises(EpssError):
        parse(body)

    assert time.perf_counter() - started < 1
