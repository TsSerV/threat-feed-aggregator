import sqlite3
import unicodedata
from collections.abc import Iterator
from datetime import UTC, datetime

import pytest
from sqlalchemy import Connection, Engine, insert, select

from threat_feed_aggregator import search
from threat_feed_aggregator.database import create_database_engine, migrate
from threat_feed_aggregator.models import Item
from threat_feed_aggregator.settings import load_settings


def found(query: str, title: str, excerpt: str = "") -> bool:
    """Whether an item with this title and excerpt is found by what the reader typed."""
    return search.holds(title, excerpt, "\n".join(search.words(query)))


# The words of a query


def test_a_query_is_read_as_words() -> None:
    assert search.words("nginx  ingress\tcontroller\n") == ("nginx", "ingress", "controller")


def test_a_word_is_kept_without_its_case() -> None:
    assert search.words("NGINX Фішинг STRASSE") == ("nginx", "фішинг", "strasse")
    # Folded, and not only put into lower case: the sharp s is two letters either way.
    assert search.words("Straße") == ("strasse",)


def test_a_word_typed_twice_is_looked_for_once() -> None:
    assert search.words("vault Vault nginx VAULT") == ("vault", "nginx")


def test_letters_are_composed_however_they_were_typed() -> None:
    decomposed = unicodedata.normalize("NFD", "café")
    assert decomposed != "café"

    assert search.words(decomposed) == ("café",)


@pytest.mark.parametrize("query", ["", "   ", "\t\n"])
def test_a_query_of_spaces_has_no_words(query: str) -> None:
    assert search.words(query) == ()


def test_no_word_holds_the_sign_that_parts_the_words() -> None:
    # Every kind of space parts words, so none is left in a word to be taken for the line
    # break that the words travel with.
    words = search.words("a\nb\rc\x0bd\x0ce\u2028f\u00a0g")

    assert words == ("a", "b", "c", "d", "e", "f", "g")


# Whether an item holds the words


def test_a_word_is_found_in_the_title_or_in_the_excerpt() -> None:
    assert found("nginx", "A flaw in NGINX", "Nothing here")
    assert found("nginx", "A flaw", "It is in nginx")
    assert not found("nginx", "A flaw", "It is in Apache")


def test_the_case_of_a_letter_does_not_count_in_any_script() -> None:
    assert found("фішинг", "Фішинг проти державних установ")
    assert found("ФІШИНГ", "нова кампанія: фішинг")
    assert found("ÉCOLE", "une école")
    assert found("strasse", "Die Straße")


def test_a_word_is_found_inside_a_longer_one() -> None:
    assert found("terra", "Terraform 2.0 released")
    assert found("2026-1234", "About CVE-2026-1234")


def test_every_word_has_to_be_there() -> None:
    assert found("nginx ingress", "Ingress controllers", "among them nginx")
    assert not found("nginx ingress", "Ingress controllers", "among them Traefik")


def test_the_words_may_stand_in_any_order_and_apart() -> None:
    assert found("controller nginx", "NGINX and its ingress controller")


def test_a_word_is_not_made_of_the_end_of_the_title_and_the_start_of_the_excerpt() -> None:
    assert not found("flawnginx", "A flaw", "nginx is affected")
    assert found("flawnginx", "A flawnginx", "is affected")


@pytest.mark.parametrize("sign", ["%", "_", "\\", "*", "?", "[a-z]", ".*", "'", '"', "--"])
def test_no_sign_is_read_as_a_pattern(sign: str) -> None:
    assert not found(sign, "Plain words and nothing else", "abc")
    assert found(sign, f"A title with {sign} in it")


def test_a_per_cent_sign_stands_for_itself() -> None:
    assert found("100%", "Fixed in 100% of cases")
    assert not found("100%", "Fixed in 1000 cases")
    assert not found("n_inx", "nginx")


def test_a_text_that_was_stored_decomposed_is_found_too() -> None:
    stored = unicodedata.normalize("NFD", "Café Society breach")

    assert found("café", stored)


def test_without_a_word_every_item_is_held() -> None:
    assert search.holds("Any title", "Any excerpt", "")


# In the database


@pytest.fixture
def engine() -> Iterator[Engine]:
    settings = load_settings()
    migrate(settings)
    engine = create_database_engine(settings, write_lock_at_begin=False)
    yield engine
    engine.dispose()


@pytest.fixture
def connection(engine: Engine) -> Iterator[Connection]:
    with engine.begin() as connection:
        yield connection


def add(connection: Connection, name: str, title: str, excerpt: str = "") -> None:
    moment = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
    connection.execute(
        insert(Item).values(
            id=name * 64,
            source_id="example",
            category="news",
            title=title,
            url=f"https://example.com/{name}",
            excerpt=excerpt,
            published_at=moment,
            first_seen_at=moment,
        )
    )


def asked(connection: Connection, query: str) -> list[str]:
    """The items that the database finds for what the reader typed, by their names."""
    holding = search.naming(search.words(query))
    return sorted(item_id[0] for item_id in connection.scalars(select(Item.id).where(holding)))


def test_the_database_is_asked_with_the_same_rule(connection: Connection) -> None:
    add(connection, "a", "Фішинг проти установ")
    add(connection, "b", "A flaw in NGINX", "the ingress controller")
    add(connection, "c", "Nothing of note", "nginx alone")
    add(connection, "d", "100% of servers", "ingress_nginx")

    assert asked(connection, "фішинг") == ["a"]
    assert asked(connection, "NGINX") == ["b", "c", "d"]
    assert asked(connection, "nginx ingress") == ["b", "d"]
    assert asked(connection, "%") == ["d"]
    assert asked(connection, "_") == ["d"]
    assert asked(connection, "nothing-like-it") == []


def test_what_the_reader_typed_reaches_the_database_as_a_value(connection: Connection) -> None:
    hostile = "'); DROP TABLE items; --"

    statement = select(Item.id).where(search.naming(search.words(hostile)))

    assert "DROP" not in str(statement.compile(connection.engine))
    assert connection.scalars(statement).all() == []
    assert connection.scalars(select(Item.id)).all() == []


def test_every_connection_of_the_package_knows_the_rule() -> None:
    settings = load_settings()
    migrate(settings)
    for write_lock_at_begin in (True, False):
        engine = create_database_engine(settings, write_lock_at_begin=write_lock_at_begin)
        try:
            with engine.connect() as connection:
                answer = connection.exec_driver_sql(
                    f"SELECT {search.FUNCTION}('Фішинг', '', 'фішинг'), "
                    f"{search.FUNCTION}('Phishing', '', 'фішинг')"
                ).one()
        finally:
            engine.dispose()
        assert tuple(answer) == (1, 0)


def test_a_connection_made_without_the_package_does_not_know_it() -> None:
    # What the test above shows is the work of the package, and not something SQLite has.
    connection = sqlite3.connect(":memory:")
    with pytest.raises(sqlite3.OperationalError, match="no such function"):
        connection.execute(f"SELECT {search.FUNCTION}('a', 'b', 'c')")
    connection.close()
