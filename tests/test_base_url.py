import pytest

from threat_feed_aggregator.base_url import LOOPBACK_HOST, BaseUrl, Rejected, read

# What is taken


@pytest.mark.parametrize(
    ("written", "origin"),
    [
        ("https://tfa.example.net", "https://tfa.example.net"),
        ("http://tfa.example.net", "http://tfa.example.net"),
        # As the address bar of a browser gives it, and as it is pasted.
        ("https://tfa.example.net/", "https://tfa.example.net"),
        ("  https://tfa.example.net\n", "https://tfa.example.net"),
        # A browser writes the scheme and the host in small letters.
        ("HTTPS://TFA.Example.NET", "https://tfa.example.net"),
        # And it leaves out the port that the scheme has anyway.
        ("https://tfa.example.net:443", "https://tfa.example.net"),
        ("http://tfa.example.net:80", "http://tfa.example.net"),
        ("https://tfa.example.net:8443", "https://tfa.example.net:8443"),
        ("https://tfa.example.net:80", "https://tfa.example.net:80"),
        ("http://tfa.example.net:443", "http://tfa.example.net:443"),
        ("http://tfa.example.net:65535", "http://tfa.example.net:65535"),
        ("http://tfa.example.net:1", "http://tfa.example.net:1"),
        # A name of one part, as a home network has them.
        ("http://nas:8000", "http://nas:8000"),
        ("https://a-b.c1.example", "https://a-b.c1.example"),
        ("https://1st.example", "https://1st.example"),
        # A name in another script, in the letters that a browser sends for it.
        ("https://xn--e1afmkfd.example", "https://xn--e1afmkfd.example"),
        ("https://" + "a" * 63 + ".example", "https://" + "a" * 63 + ".example"),
        # As long as a name can be: 253 characters.
        (
            "https://" + ".".join(["a" * 63] * 3 + ["a" * 61]),
            "https://" + ".".join(["a" * 63] * 3 + ["a" * 61]),
        ),
        ("http://192.168.1.10:8000", "http://192.168.1.10:8000"),
        ("https://[2001:db8::1]", "https://[2001:db8::1]"),
        ("https://[2001:db8::1]:8443", "https://[2001:db8::1]:8443"),
        # An address is written the one way a browser writes it.
        ("https://[2001:0DB8:0:0:0:0:0:1]:443", "https://[2001:db8::1]"),
        ("http://localhost:8000", "http://localhost:8000"),
        ("http://127.0.0.1:8000", "http://127.0.0.1:8000"),
        ("http://[::1]:8000", "http://[::1]:8000"),
    ],
)
def test_an_address_is_read_as_a_browser_writes_it(written: str, origin: str) -> None:
    assert read(written).origin == origin


def test_what_was_read_is_the_scheme_the_host_and_the_port() -> None:
    assert read("https://tfa.example.net") == BaseUrl("https", "tfa.example.net", None)
    assert read("HTTP://NAS:8000/") == BaseUrl("http", "nas", 8000)
    assert read("https://[2001:DB8::1]:8443") == BaseUrl("https", "[2001:db8::1]", 8443)
    # The same address, however it was written.
    assert read("https://tfa.example.net:443/") == read(" HTTPS://TFA.EXAMPLE.NET ")


@pytest.mark.parametrize(
    ("written", "names"),
    [
        # With the usual port of the scheme a browser names the host alone. A proxy may
        # add the port, and means the same.
        ("https://tfa.example.net", {"tfa.example.net", "tfa.example.net:443"}),
        ("http://tfa.example.net", {"tfa.example.net", "tfa.example.net:80"}),
        # With another port the port is part of the name.
        ("https://tfa.example.net:8443", {"tfa.example.net:8443"}),
        ("http://nas:8000", {"nas:8000"}),
        ("https://tfa.example.net:80", {"tfa.example.net:80"}),
        ("https://[2001:db8::1]", {"[2001:db8::1]", "[2001:db8::1]:443"}),
        ("http://[2001:db8::1]:8000", {"[2001:db8::1]:8000"}),
    ],
)
def test_the_names_a_request_may_ask_for_it_by(written: str, names: set[str]) -> None:
    assert read(written).names == names


@pytest.mark.parametrize(
    ("written", "secure"),
    [
        ("https://tfa.example.net", True),
        ("https://tfa.example.net:80", True),
        ("HTTPS://localhost:8443", True),
        ("http://tfa.example.net", False),
        ("http://tfa.example.net:443", False),
    ],
)
def test_the_scheme_says_whether_the_browser_uses_tls(written: str, secure: bool) -> None:
    assert read(written).secure is secure


@pytest.mark.parametrize(
    "written",
    [
        "http://localhost",
        "http://localhost:8000",
        "http://LOCALHOST:8000",
        "https://localhost:8443",
        "http://127.0.0.1:8000",
        "http://[::1]:8000",
        "http://[0:0:0:0:0:0:0:1]:8000",
    ],
)
def test_an_address_of_this_machine_is_local(written: str) -> None:
    assert read(written).local is True


@pytest.mark.parametrize(
    "written",
    [
        "https://tfa.example.net",
        "http://nas:8000",
        "http://192.168.1.10:8000",
        # Names that begin or end like one of this machine, and are another's.
        "http://localhost.example.net",
        "http://tfa.localhost",
        "http://127.0.0.1.example.net",
        # Other addresses that lead to this machine are not the names it answers to.
        "http://127.0.0.2:8000",
        "http://0.0.0.0:8000",
        "http://[::]:8000",
        "http://[::ffff:127.0.0.1]:8000",
        "https://[2001:db8::1]",
    ],
)
def test_any_other_address_is_not_local(written: str) -> None:
    assert read(written).local is False


@pytest.mark.parametrize(
    ("scheme", "host", "port"),
    [
        ("ftp", "tfa.example.net", None),
        ("ftp", "tfa.example.net", 8443),
        ("HTTPS", "tfa.example.net", None),
        ("", "tfa.example.net", None),
        ("https", "Tfa.Example.NET", None),
        ("https", "", None),
        ("https", "tfa.example.net/tfa", None),
        ("https", "reader@tfa.example.net", None),
        ("https", "tfa example.net", None),
        ("https", "tfa.example.net:8443", None),
        ("https", "tfa.example.net:8443", 8443),
        # The usual port of the scheme is left out, as a browser leaves it out.
        ("https", "tfa.example.net", 443),
        ("http", "tfa.example.net", 80),
        ("https", "tfa.example.net", 0),
        ("https", "tfa.example.net", 65536),
        ("https", "tfa.example.net", -1),
        ("https", "tfa.example.net", "8443"),
        ("https", "tfa.example.net", True),
        ("https", "256.1.1.1", None),
        ("https", "2001:db8::1", None),
        ("https", "[2001:0db8::1]", None),
        ("https", "[2001:DB8::1]", None),
        ("https", "[fe80::1%eth0]", None),
    ],
)
def test_there_is_no_way_to_a_base_url_but_through_the_check(
    scheme: str, host: str, port: int | None
) -> None:
    # Whatever builds one from its parts, such as a reader of settings that takes JSON.
    with pytest.raises(Rejected):
        BaseUrl(scheme, host, port)


def test_the_parts_that_were_read_make_the_same_base_url() -> None:
    for written in ("https://tfa.example.net", "http://nas:8000", "https://[2001:db8::1]:8443"):
        base = read(written)

        assert BaseUrl(base.scheme, base.host, base.port) == base


# What is refused

NO_SCHEME = "an address of the dashboard starts with http:// or https://"
A_USER = "an address of the dashboard names no user and no password"
A_PATH = "the dashboard cannot live under a path: the address ends after the host and its port"
A_QUERY = "an address of the dashboard has no ? and no # in it"
NO_HOST = "the host is not a name of plain letters, digits, hyphens and dots, or an address"
NO_PORT = "the port is not a number from 1 to 65535"


@pytest.mark.parametrize(
    ("written", "reason"),
    [
        ("", NO_SCHEME),
        ("   ", NO_SCHEME),
        ("tfa.example.net", NO_SCHEME),
        ("tfa.example.net:8443", NO_SCHEME),
        ("//tfa.example.net", NO_SCHEME),
        ("https:/tfa.example.net", NO_SCHEME),
        ("https//tfa.example.net", NO_SCHEME),
        ("https:tfa.example.net", NO_SCHEME),
        ("https", NO_SCHEME),
        ("http", NO_SCHEME),
        ("ftp://tfa.example.net", NO_SCHEME),
        ("wss://tfa.example.net", NO_SCHEME),
        ("file:///srv/tfa", NO_SCHEME),
        ("javascript:alert(1)", NO_SCHEME),
        ("httpss://tfa.example.net", NO_SCHEME),
        (" s://tfa.example.net", NO_SCHEME),
        ("see https://tfa.example.net", NO_SCHEME),
        ("https://reader@tfa.example.net", A_USER),
        ("https://reader:hunter2@tfa.example.net", A_USER),
        ("https://reader:hunter2@tfa.example.net/tfa?x=1", A_USER),
        ("https://@tfa.example.net", A_USER),
        ("https://tfa.example.net@other.example", A_USER),
        ("https://tfa.example.net/tfa", A_PATH),
        ("https://tfa.example.net/tfa/", A_PATH),
        ("https://tfa.example.net//", A_PATH),
        ("https://tfa.example.net/.", A_PATH),
        ("https://tfa.example.net/reader@", A_PATH),
        ("https://tfa.example.net/%20", A_PATH),
        ("https://tfa.example.net:8443/index.html", A_PATH),
        ("https://tfa.example.net?x=1", A_QUERY),
        ("https://tfa.example.net/?x=1", A_QUERY),
        ("https://tfa.example.net/?", A_QUERY),
        ("https://tfa.example.net#top", A_QUERY),
        ("https://tfa.example.net/#", A_QUERY),
        ("https://tfa.example.net/tfa?x=1#top", A_QUERY),
        ("https://tfa.example.net:", NO_PORT),
        ("https://tfa.example.net:0", NO_PORT),
        ("https://tfa.example.net:65536", NO_PORT),
        ("https://tfa.example.net:99999", NO_PORT),
        ("https://tfa.example.net:123456", NO_PORT),
        ("https://tfa.example.net:08443", NO_PORT),
        ("https://tfa.example.net:8443x", NO_PORT),
        ("https://tfa.example.net:-1", NO_PORT),
        ("https://tfa.example.net:8 443", NO_PORT),
        ("https://tfa.example.net:+8443", NO_PORT),
        # Digits of another script are digits to Python, and no port to a browser.
        ("https://tfa.example.net:\u0668\u0664\u0664\u0663", NO_PORT),
        ("https://tfa.example.net:8\u0664\u0664\u0663", NO_PORT),
        ("https://[2001:db8::1]:", NO_PORT),
        ("https://[2001:db8::1]:0", NO_PORT),
        ("https://", NO_HOST),
        ("https:///", NO_HOST),
        ("https://:8443", NO_HOST),
        ("https://.", NO_HOST),
        ("https://tfa..example.net", NO_HOST),
        ("https://.example.net", NO_HOST),
        # A browser keeps the last dot, so the name it asks for would be another one.
        ("https://tfa.example.net.", NO_HOST),
        ("https://-tfa.example.net", NO_HOST),
        ("https://tfa-.example.net", NO_HOST),
        ("https://tfa_1.example.net", NO_HOST),
        ("https://tfa example.net", NO_HOST),
        ("https://tfa.example.net\\tfa", NO_HOST),
        ("https://tfa.example.net,other.example", NO_HOST),
        ("https://*.example.net", NO_HOST),
        ("https://tfa.example.net:8443:8443", NO_HOST),
        ("https://tfa.example.net\nother.example", NO_HOST),
        ("https://tfa.example.net\x00", NO_HOST),
        ("https://%74fa.example.net", NO_HOST),
        # In another script: a browser sends the name in plain letters, which start xn--.
        ("https://\u0442\u0444\u0430.example", NO_HOST),
        ("https://" + "a" * 64 + ".example", NO_HOST),
        ("https://" + ".".join(["a" * 63] * 3 + ["a" * 62]), NO_HOST),
        ("https://" + ".".join(["a" * 63] * 4), NO_HOST),
        # Digits and dots are an address, and these are none.
        ("https://256.1.1.1", NO_HOST),
        ("https://1.2.3", NO_HOST),
        ("https://1.2.3.4.5", NO_HOST),
        ("https://01.2.3.4", NO_HOST),
        ("https://2130706433", NO_HOST),
        ("https://::1", NO_HOST),
        ("https://2001:db8::1", NO_HOST),
        ("https://[::1", NO_HOST),
        ("https://::1]", NO_HOST),
        ("https://[::1]x", NO_HOST),
        ("https://[::1]]", NO_HOST),
        ("https://[]", NO_HOST),
        ("https://[:::1]", NO_HOST),
        ("https://[1.2.3.4]", NO_HOST),
        ("https://[tfa.example.net]", NO_HOST),
        ("https://[2001:db8::g]", NO_HOST),
        # An address that holds for one network card of one machine.
        ("https://[fe80::1%eth0]", NO_HOST),
        ("https://[fe80::1%25eth0]", NO_HOST),
        ("https://[fe80::1%1]", NO_HOST),
        ("https://[fe80::1%25]", NO_HOST),
    ],
)
def test_what_is_no_address_of_a_dashboard_is_refused(written: str, reason: str) -> None:
    with pytest.raises(Rejected) as refusal:
        read(written)

    assert str(refusal.value) == reason


@pytest.mark.parametrize(
    "written",
    [
        "https://reader:hunter2@tfa.example.net",
        "https://tfa.example.net/hunter2",
        "https://tfa.example.net?token=hunter2",
        "https://tfa.example.net:hunter2",
        "https://hunter2_.example.net",
        "hunter2",
    ],
)
def test_a_refusal_repeats_nothing_of_what_was_written(written: str) -> None:
    # A secret that was pasted into the wrong variable, or stands in the address itself.
    with pytest.raises(Rejected) as refusal:
        read(written)

    assert "hunter2" not in str(refusal.value)
    assert "example" not in str(refusal.value)


def test_an_endless_value_is_refused_without_much_work() -> None:
    for written in ("https://" + "a." * 500_000 + "example", "https://" + "a" * 1_000_000):
        with pytest.raises(Rejected, match="the host is not a name"):
            read(written)


# The names of this machine


@pytest.mark.parametrize(
    "host",
    [
        "localhost",
        "localhost:8000",
        "LOCALHOST:8000",
        "127.0.0.1",
        "127.0.0.1:8000",
        "[::1]",
        "[::1]:8000",
        "localhost:1",
        "localhost:65535",
    ],
)
def test_this_machine_is_named_in_three_ways_with_any_port(host: str) -> None:
    assert LOOPBACK_HOST.fullmatch(host)


@pytest.mark.parametrize(
    "host",
    [
        "",
        "localhost.",
        "localhost.example.net",
        "xlocalhost",
        "127.0.0.2",
        "127.0.0.1.example.net",
        "127x0x0x1",
        "::1",
        "[::1",
        "[::2]",
        "localhost:",
        "localhost:port",
        "localhost:123456",
        "localhost:8000:8000",
        # Digits of another script.
        "localhost:\u0668\u0660",
        "localhost:8\u0660",
        # A letter of another alphabet that is an s where the case is ignored.
        "localho\u017ft",
        "localhost\n",
        "tfa.example.net",
    ],
)
def test_no_other_name_is_one_of_this_machine(host: str) -> None:
    assert not LOOPBACK_HOST.fullmatch(host)
