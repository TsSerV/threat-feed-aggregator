"""The epss_csv adapter: reads the daily file of EPSS scores that FIRST publishes.

The file is CSV packed with gzip: a line of comment that says which model made the scores
and for which day, a line with the names of the columns, and one row for every CVE that has
a score, more than 400,000 of them. For a CVE it gives the estimated chance that it will be
exploited in the next 30 days, and the share of all scored CVEs that score lower.

A file is checked from its first line to its last before any of it is used. The rows are
then read again as they are stored, one batch at a time: kept in memory all at once they
would take several times the size of the file.
"""

import io
import re
import zlib
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import date, datetime
from typing import NamedTuple

from threat_feed_aggregator import cve
from threat_feed_aggregator.normalise import tidy_text

# Five times the file of 2026. Unpacking stops here, however much a small file claims to hold.
MAX_UNPACKED = 64 * 1024 * 1024
# Lines after the names of the columns, empty ones included. Five times the file of 2026.
MAX_ROWS = 2_000_000
# The longest row of 2026 is 58 bytes.
MAX_ROW_LENGTH = 200
MAX_COMMENT_LENGTH = 4096
# Lines before the names of the columns, empty ones included. The file of 2026 has one.
MAX_PREAMBLE_LINES = 20
MAX_VERSION_LENGTH = 40
# The file is written by a program, so a row that cannot be read is rare. More than this
# share of them means that the format has changed.
MAX_SKIPPED_SHARE = 0.01

COLUMNS = ["cve", "epss", "percentile"]
GZIP_MAGIC = b"\x1f\x8b"
BYTE_ORDER_MARK = b"\xef\xbb\xbf"

# A number as FIRST writes one, such as 0.04753, 1.0 or 4e-05. Narrower than what float()
# reads, which also takes "nan", "inf" and "0_5".
_NUMBER = re.compile(r" *(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][-+]?[0-9]{1,3})? *")


class EpssError(Exception):
    """The document is not a file of scores that can be read. The message is safe to log."""


class Score(NamedTuple):
    cve_id: str
    # The estimated chance of exploitation in the next 30 days, from 0 to 1.
    epss: float
    # The share of all scored CVEs with a lower score, from 0 to 1.
    percentile: float


@dataclass(frozen=True)
class Scores:
    """A file of scores that has been checked. Iterating over it reads the rows."""

    # Empty, or missing, when the file does not say.
    model_version: str
    score_date: date | None
    # How many rows hold a score, and how many could not be read.
    count: int
    skipped: int
    # The unpacked file, and where its rows start.
    text: bytes = field(repr=False)
    start: int = field(repr=False)

    def __iter__(self) -> Iterator[Score]:
        for line in _lines(self.text, self.start):
            score = _score(line)
            if score is not None:
                yield score


def parse(body: bytes) -> Scores:
    # A server that says Content-Encoding: gzip has the fetcher unpack the file on the way.
    text = _unpack(body) if body.startswith(GZIP_MAGIC) else body
    if len(text) > MAX_UNPACKED:
        raise EpssError(f"unpacks to more than {MAX_UNPACKED // 2**20} MB")
    # Some programs put a byte order mark in front of UTF-8 text. It is not part of a line.
    text = text.removeprefix(BYTE_ORDER_MARK)

    said, start = _preamble(text)
    count = skipped = lines = 0
    for line in _lines(text, start):
        lines += 1
        if lines > MAX_ROWS:
            raise EpssError("too many rows")
        if not line:
            continue
        if _score(line) is None:
            skipped += 1
        else:
            count += 1
    if count + skipped == 0:
        raise EpssError("the file holds no scores")
    if skipped > (count + skipped) * MAX_SKIPPED_SHARE:
        raise EpssError(f"{skipped} of {count + skipped} rows cannot be read")
    return Scores(
        model_version=tidy_text(said.get("model_version", ""), limit=MAX_VERSION_LENGTH),
        score_date=_date(said.get("score_date", "")),
        count=count,
        skipped=skipped,
        text=text,
        start=start,
    )


def _unpack(body: bytes) -> bytes:
    unpacker = zlib.decompressobj(wbits=zlib.MAX_WBITS | 16)  # 16: a gzip file
    try:
        # One byte more than is allowed, to tell a file at the limit from one beyond it.
        text = unpacker.decompress(body, MAX_UNPACKED + 1)
    except zlib.error:
        # Damaged, or its checksum does not match what was unpacked.
        raise EpssError("not a gzip file that can be unpacked") from None
    if len(text) > MAX_UNPACKED:
        raise EpssError(f"unpacks to more than {MAX_UNPACKED // 2**20} MB")
    if not unpacker.eof:
        raise EpssError("the gzip file is cut short")
    if unpacker.unused_data:
        raise EpssError("there is data after the end of the gzip file")
    return text


def _lines(text: bytes, start: int) -> Iterator[bytes]:
    """The lines from `start` on, without their line breaks, one at a time."""
    stream = io.BytesIO(text)
    stream.seek(start)
    for line in stream:
        yield line.rstrip(b"\r\n")


def _preamble(text: bytes) -> tuple[dict[str, str], int]:
    """What the lines of comment say, and where the rows start: after the column names."""
    said: dict[str, str] = {}
    position = 0
    for number, raw in enumerate(io.BytesIO(text), start=1):
        # The rows have their own limit. Without one here, a small file that unpacks into
        # millions of short lines of comment would be read to its end.
        if number > MAX_PREAMBLE_LINES + 1:
            raise EpssError("too many lines before the names of the columns")
        position += len(raw)
        line = raw.rstrip(b"\r\n")
        if not line:
            continue
        if line.startswith(b"#"):
            if len(line) <= MAX_COMMENT_LENGTH:
                for part in line[1:].decode("ascii", errors="replace").split(","):
                    name, _colon, value = part.partition(":")
                    said.setdefault(name.strip(), value.strip())
            continue
        names = [name.strip().lower() for name in line[:MAX_ROW_LENGTH].split(b",")[:3]]
        if names == [column.encode() for column in COLUMNS]:
            return said, position
        break
    raise EpssError(f"the columns are not {', '.join(COLUMNS)}")


def _date(text: str) -> date | None:
    try:
        return datetime.fromisoformat(text).date()
    except ValueError:
        return None


def _score(line: bytes) -> Score | None:
    """The score in a row, or None for a row that cannot be read."""
    if len(line) > MAX_ROW_LENGTH:
        return None
    try:
        fields = line.decode("ascii").split(",")
    except UnicodeDecodeError:
        return None
    if len(fields) < 3 or not cve.is_id(fields[0]):
        return None
    epss, percentile = _share(fields[1]), _share(fields[2])
    if epss is None or percentile is None:
        return None
    return Score(fields[0], epss, percentile)


def _share(text: str) -> float | None:
    """A number from 0 to 1, or None for anything else."""
    if not _NUMBER.fullmatch(text):
        return None
    value = float(text)
    return value if 0.0 <= value <= 1.0 else None
