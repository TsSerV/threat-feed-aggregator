import pytest

from threat_feed_aggregator.access import (
    COOKIE,
    MAX_FORM_BYTES,
    SECURE_COOKIE,
    password_in,
    session_id_in,
)

ID = "Zm9vYmFyYmF6cXV4LWFuZC1zb21lLW1vcmUtYnl0ZXM"
OTHER = "b3RoZXItb3RoZXItb3RoZXItb3RoZXItb3RoZXItb3Q"


def cookies(*lines: str) -> list[tuple[bytes, bytes]]:
    """The headers of a request that sends these cookie lines, among others."""
    sent = [(b"host", b"127.0.0.1:8000"), (b"accept", b"text/html")]
    return sent + [(b"cookie", line.encode("latin-1")) for line in lines]


# The cookie of a session


def test_the_cookie_is_named_for_the_dashboard() -> None:
    assert COOKIE == "tfa_session"
    assert len(ID) == len(OTHER) == 43


def test_a_request_without_a_cookie_has_no_session() -> None:
    assert session_id_in(cookies(), COOKIE) is None
    assert session_id_in([], COOKIE) is None


@pytest.mark.parametrize(
    "line",
    [
        f"tfa_session={ID}",
        f"theme=dark; tfa_session={ID}; other=1",
        f"theme=dark;tfa_session={ID}",
        f"  tfa_session={ID}  ",
    ],
)
def test_the_id_is_read_from_the_cookie_among_the_others(line: str) -> None:
    assert session_id_in(cookies(line), COOKIE) == ID


def test_the_cookie_may_come_on_a_line_of_its_own() -> None:
    # As HTTP/2 sends cookies: each on its own line.
    assert session_id_in(cookies("theme=dark", f"tfa_session={ID}"), COOKIE) == ID


@pytest.mark.parametrize(
    "lines",
    [
        (f"tfa_session={ID}; tfa_session={OTHER}",),
        (f"tfa_session={ID}; tfa_session={ID}",),
        (f"tfa_session={ID}", f"tfa_session={OTHER}"),
    ],
)
def test_a_cookie_that_is_sent_twice_is_no_session(lines: tuple[str, ...]) -> None:
    # A site next to the dashboard can put a cookie of the same name in front of the real
    # one. Which of two is the dashboard's cannot be told.
    assert session_id_in(cookies(*lines), COOKIE) is None


@pytest.mark.parametrize(
    "line",
    [
        f"TFA_SESSION={ID}",
        f"xtfa_session={ID}",
        f"tfa_session2={ID}",
        f"tfa_session ={ID}",
        "tfa_session",
        "tfa_session=",
        f'tfa_session="{ID}"',
        f"tfa_session={ID[:-1]}",
        f"tfa_session={ID}x",
        f"tfa_session={ID[:-1]}=",
        f"tfa_session={ID[:-1]}\u00e9",
        f"other=tfa_session={ID}",
    ],
)
def test_what_is_not_the_cookie_with_an_id_is_no_session(line: str) -> None:
    assert session_id_in(cookies(line), COOKIE) is None


def test_a_very_long_cookie_line_is_read_without_a_session() -> None:
    assert session_id_in(cookies("a=" + "b" * 1_000_000), COOKIE) is None
    assert session_id_in(cookies("tfa_session=" + "b" * 1_000_000), COOKIE) is None


# The cookie of a session where the dashboard is reached with https


def test_with_https_the_cookie_has_a_name_that_only_the_host_itself_can_set() -> None:
    # A browser takes a cookie whose name starts like this only from the host itself, over
    # TLS and for every path: a site next to the dashboard cannot set one.
    assert SECURE_COOKIE == "__Host-tfa_session"


def test_the_id_is_read_from_the_cookie_of_the_name_that_is_in_use() -> None:
    plain, secure = f"tfa_session={ID}", f"__Host-tfa_session={OTHER}"

    assert session_id_in(cookies(f"{plain}; {secure}"), COOKIE) == ID
    assert session_id_in(cookies(f"{plain}; {secure}"), SECURE_COOKIE) == OTHER
    assert session_id_in(cookies(secure, plain), SECURE_COOKIE) == OTHER
    # The cookie of the other name is no session, whoever set it.
    assert session_id_in(cookies(plain), SECURE_COOKIE) is None
    assert session_id_in(cookies(secure), COOKIE) is None


@pytest.mark.parametrize(
    "line",
    [
        f"__host-tfa_session={ID}",
        f"__HOST-tfa_session={ID}",
        f"__Secure-tfa_session={ID}",
        f"Host-tfa_session={ID}",
        f"__Host-tfa_session2={ID}",
        f"__Host-={ID}",
        f"__Host-tfa_session={ID}; __Host-tfa_session={OTHER}",
        f"__Host-tfa_session={ID}; __Host-tfa_session={ID}",
        "__Host-tfa_session=",
        f"__Host-tfa_session={ID}x",
    ],
)
def test_what_is_not_the_cookie_of_that_name_with_an_id_is_no_session(line: str) -> None:
    assert session_id_in(cookies(line), SECURE_COOKIE) is None


# The form of the login


def test_the_password_is_the_one_field_of_the_form() -> None:
    assert password_in(b"password=correct+horse+battery+staple") == "correct horse battery staple"


@pytest.mark.parametrize(
    ("body", "password"),
    [
        (b"password=", ""),
        (b"password=a+b", "a b"),
        (b"password=a%2Bb", "a+b"),
        (b"password=a%26b%3Dc", "a&b=c"),
        (b"password=%20leading+and+trailing%20", " leading and trailing "),
        (b"password=%D0%BF%D0%B0%D1%80%D0%BE%D0%BB%D1%8C", "\u043f\u0430\u0440\u043e\u043b\u044c"),
        (b"password=100%25", "100%"),
        (b"password=%F0%9F%94%91", "\U0001f511"),
    ],
)
def test_a_password_is_read_as_the_browser_encoded_it(body: bytes, password: str) -> None:
    assert password_in(body) == password


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"password",
        b"=correct",
        b"passwd=correct",
        b"Password=correct",
        b"password=one&password=two",
        b"password=one&remember=yes",
        b"remember=yes&password=one",
        b"password=one&",
        b"&password=one",
        b"password=one&&",
        # Bytes that no form encodes to: the browser writes them as %XX.
        "password=\u043f".encode(),
        b"password=\xff",
        # Not the text that the page is in.
        b"password=%FF%FE",
        b"password=%C3",
        # Another kind of body under the name of a form.
        b'{"password": "correct"}',
        b'--boundary\r\nContent-Disposition: form-data; name="password"\r\n\r\ncorrect\r\n',
    ],
)
def test_a_body_that_is_not_the_form_gives_no_password(body: bytes) -> None:
    assert password_in(body) is None


def test_the_form_may_be_sixteen_kilobytes() -> None:
    # A password of 1,024 characters, each of four bytes and each byte written as %XX.
    assert MAX_FORM_BYTES == 16 * 1024
    longest = "password=" + "%F0%9F%94%91" * 1024
    assert len(longest) < MAX_FORM_BYTES
    assert password_in(longest.encode()) == "\U0001f511" * 1024
