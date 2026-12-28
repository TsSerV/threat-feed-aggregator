import pytest

from threat_feed_aggregator.tags import MAX_PER_ITEM, POSTMORTEM, find

PLAIN_TITLE = "A flaw in Example Server"


def in_text(text: str) -> tuple[str, ...]:
    return find(PLAIN_TITLE, text)


# CWE ids


@pytest.mark.parametrize(
    ("text", "ids"),
    [
        ("A cross-site scripting flaw (CWE-79).", ("CWE-79",)),
        ("CWE-1", ("CWE-1",)),
        ("CWE-1427", ("CWE-1427",)),
        ("CWE-79: Improper Neutralization of Input", ("CWE-79",)),
        ("CWE-79,CWE-89/CWE-352", ("CWE-79", "CWE-89", "CWE-352")),
        ("an injection [CWE-89].", ("CWE-89",)),
        # However it is written, it is stored in one form.
        ("cwe-79 and Cwe-89 and cWE-22", ("CWE-79", "CWE-89", "CWE-22")),
        # What publishing software puts in the place of a hyphen: the non-breaking hyphen,
        # the en dash, the minus sign, the figure dash and the hyphen of Unicode.
        (
            "CWE\u201179 CWE\u201389 CWE\u2212352 CWE\u201222 CWE\u201078",
            ("CWE-79", "CWE-89", "CWE-352", "CWE-22", "CWE-78"),
        ),
        # A version or a sub-entry after the id does not hide it.
        ("CWE-79-1 and CWE-89.", ("CWE-79", "CWE-89")),
        ("see CWE-787's page", ("CWE-787",)),
        # A digit of another script is no digit of an id, so the id ends before it.
        ("CWE-7\u0669 and CWE-8\uff19", ("CWE-7", "CWE-8")),
    ],
)
def test_the_cwe_ids_of_a_text_are_found_in_one_form(text: str, ids: tuple[str, ...]) -> None:
    assert in_text(text) == ids


@pytest.mark.parametrize(
    "text",
    [
        "",
        "No weakness is named here.",
        # No such ids: the list starts at 1, has no leading zeros and four digits at most.
        "CWE-0",
        "CWE-079",
        "CWE-0079",
        "CWE-12345",
        "CWE-79123",
        # Not written as an id.
        "CWE 79",
        "CWE79",
        "CWE-",
        "CWE--79",
        "CWE_79",
        "CWE:79",
        "CWE-seventy-nine",
        # Part of a longer word.
        "XCWE-79",
        "9CWE-79",
        "acwe-79",
        # Digits and letters of other scripts are not those of an id.
        "CWE-\uff17\uff19",
        "CWE-\u0667\u0669",
        "\u0421WE-79",
        # Other ids.
        "CVE-2026-1234",
        "CAPEC-79",
    ],
)
def test_what_is_not_a_cwe_id_is_not_found(text: str) -> None:
    assert in_text(text) == ()


def test_each_id_is_found_once_in_the_order_of_its_first_mention() -> None:
    text = "CWE-89, then CWE-79, then cwe-89 again and CWE-22. CWE-79 once more."

    assert in_text(text) == ("CWE-89", "CWE-79", "CWE-22")


def test_ids_of_the_title_come_before_those_of_the_text() -> None:
    assert find("Injection (CWE-89) in Example", "Also CWE-79 and CWE-89.") == ("CWE-89", "CWE-79")


def test_the_title_and_the_text_do_not_run_into_one_id() -> None:
    assert find("Advisory for CWE-", "79 systems were affected.") == ()
    assert find("Advisory for CWE-7", "9 systems were affected.") == ("CWE-7",)


# Keyword rules


@pytest.mark.parametrize(
    "title",
    [
        "Post-mortem of the outage of 3 December",
        "Postmortem: the December incident",
        "A post mortem on the breach",
        "POST-MORTEM OF THE OUTAGE",
        "Our post\u2011mortem of the outage",
        "Our post\u2013mortem of the outage",
        "Post-mortems of 2026",
        "Outage postmortem",
        "Incident report: unauthorised access to a support system",
        "Incident Report for 3 December",
        "The incident reports of the quarter",
        "Root cause of the outage",
        "The root causes of the outage",
        "Root Cause Analysis: the certificate that expired",
        "Here is what happened on 3 December",
        "What happened, and what we change",
        "Lessons learned from the breach",
        "A lesson learned the hard way",
        "(Postmortem) the outage",
        "Outage: post-mortem.",
        # A hyphen between the words of a phrase, as a headline joins them.
        "Root-cause analysis of the outage",
        "Incident-report for 3 December",
        "Lessons-learned review",
    ],
)
def test_a_title_that_reads_like_a_post_mortem_is_tagged(title: str) -> None:
    assert find(title, "") == (POSTMORTEM,)
    assert POSTMORTEM == "postmortem"


@pytest.mark.parametrize(
    "title",
    [
        "",
        PLAIN_TITLE,
        # The words are there, but not as these words.
        "Incident reported by a customer",
        "Incident reporting made easy",
        "What happens next",
        "Lessons to learn from the breach",
        "The cause of the outage is rooted in a certificate",
        "A compostmortem",
        "Apostmortem",
        "Postmortemly",
        "Post--mortem",
        "Post mor tem",
        "Mortem",
        "Postmortal",
        "Rootcause",
        "Root  cause",
        "Root--cause",
        "Incidentreport",
    ],
)
def test_a_title_that_only_looks_like_one_is_not_tagged(title: str) -> None:
    assert find(title, "") == ()


def test_only_the_title_makes_a_post_mortem() -> None:
    # Any article can say "root cause" somewhere in its text.
    text = "A post-mortem will follow. The root cause is unknown. Lessons learned: none yet."

    assert find(PLAIN_TITLE, text) == ()


# Both together


def test_the_keyword_tags_come_first_and_the_ids_after_them() -> None:
    title = "Post-mortem: the injection (CWE-89) of 3 December"

    assert find(title, "It was CWE-89, helped by CWE-20.") == (POSTMORTEM, "CWE-89", "CWE-20")


def test_an_item_keeps_a_bounded_number_of_tags() -> None:
    # A list of the top weaknesses of a year names dozens.
    text = " ".join(f"CWE-{number}" for number in range(100, 200))

    found = find("Lessons learned: " + text, text)

    assert len(found) == MAX_PER_ITEM == 30
    assert found == (POSTMORTEM, *(f"CWE-{number}" for number in range(100, 129)))


def test_a_long_text_is_searched_quickly() -> None:
    # Nothing in the patterns makes the search slow on a text built to do that.
    text = "post" * 5000 + " " + "CWE-" * 5000 + " " + "lessons " * 5000

    assert find(text, text) == ()
