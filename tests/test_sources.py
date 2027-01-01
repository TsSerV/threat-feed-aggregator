from pathlib import Path
from typing import get_args

import pytest

from threat_feed_aggregator.settings import load_settings
from threat_feed_aggregator.sources import KINDS, Adapter, SourcesError, load_sources

CERT_UA = """\
- id: cert-ua
  adapter: rss
  url: https://cert.gov.ua/api/articles/rss
  category: gov
  enabled: false
  poll_minutes: 30
"""
PRIVATE_VALUE = "hunter2"


def write(folder: Path, text: str) -> Path:
    (folder / "sources.yaml").write_text(text)
    return folder


def rejection(folder: Path, text: str) -> SourcesError:
    with pytest.raises(SourcesError) as error:
        load_sources(write(folder, text))
    return error.value


def test_a_source_is_read_with_its_fields(tmp_path: Path) -> None:
    [source] = load_sources(write(tmp_path, CERT_UA))

    assert source.id == "cert-ua"
    assert source.adapter == "rss"
    assert str(source.url) == "https://cert.gov.ua/api/articles/rss"
    assert source.url.host == "cert.gov.ua"
    assert source.category == "gov"
    assert source.enabled is False
    assert source.poll_minutes == 30


def test_a_source_is_enabled_and_polled_hourly_unless_it_says_otherwise(tmp_path: Path) -> None:
    text = "- {id: a, adapter: rss, url: 'https://example.com/feed', category: news}"

    [source] = load_sources(write(tmp_path, text))

    assert source.enabled is True
    assert source.poll_minutes == 60


def test_sources_keep_the_order_of_the_file(tmp_path: Path) -> None:
    text = CERT_UA + CERT_UA.replace("cert-ua", "a-second") + CERT_UA.replace("cert-ua", "third")

    assert [source.id for source in load_sources(write(tmp_path, text))] == [
        "cert-ua",
        "a-second",
        "third",
    ]


def test_an_empty_list_is_allowed(tmp_path: Path) -> None:
    assert load_sources(write(tmp_path, "[]")) == ()


def test_the_example_file_is_valid() -> None:
    # conftest.py points the settings at config.example.
    sources = load_sources(load_settings().config_dir)

    assert sources
    assert any(source.enabled for source in sources)
    [nvd] = [source for source in sources if source.adapter == "nvd_api"]
    assert (nvd.id, nvd.category, nvd.enabled, nvd.kind) == ("nvd", "vuln-data", True, "signals")
    assert str(nvd.url) == "https://services.nvd.nist.gov/rest/json/cves/2.0"
    [scores] = [source for source in sources if source.adapter == "epss_csv"]
    assert (scores.id, scores.category, scores.enabled, scores.kind) == (
        "first-epss",
        "vuln-data",
        True,
        "signals",
    )
    # The address the file is at since 2025. The older one redirects to another site, which
    # the fetcher refuses.
    assert str(scores.url) == "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
    [kev] = [source for source in sources if source.adapter == "kev_json"]
    assert (kev.id, kev.category, kev.enabled) == ("cisa-kev", "vuln-data", True)
    assert str(kev.url) == (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )
    # A CERT and a vendor about its own products speak officially. A news site and a blog
    # of researchers do not.
    feeds = [source for source in sources if source.kind == "items"]
    assert {source.id: (source.category, source.tier) for source in feeds} == {
        "bleepingcomputer": ("news", 2),
        "the-record": ("news", 2),
        "securityweek": ("news", 2),
        "krebsonsecurity": ("news", 2),
        "cert-ua": ("gov", 1),
        "ncsc-uk": ("gov", 1),
        "aws-bulletins": ("vendor", 1),
        "kubernetes-cves": ("vendor", 1),
        "hashicorp-security": ("vendor", 1),
        "elastic-security": ("vendor", 1),
        "jenkins-security": ("vendor", 1),
        "python-security": ("vendor", 1),
        "oracle-security": ("vendor", 1),
        "msrc": ("vendor", 1),
        "chrome-releases": ("vendor", 1),
        "project-zero": ("analysis", 2),
        "cisco-talos": ("analysis", 2),
        "unit-42": ("analysis", 2),
        "the-dfir-report": ("analysis", 2),
        "datadog-security-labs": ("analysis", 2),
        "microsoft-security-blog": ("analysis", 2),
        # A feed that carries post-mortems and nothing else.
        "cloudflare-post-mortems": ("postmortem", 2),
    }
    # What a first start reads: the news, the CERTs and three vendors that post a few times
    # a month, two of them about products of the example profile. What floods a page, what
    # is for those who run one product, and the long reads are there to be switched on.
    assert sorted(source.id for source in feeds if source.enabled) == [
        "aws-bulletins",
        "bleepingcomputer",
        "cert-ua",
        "hashicorp-security",
        "krebsonsecurity",
        "kubernetes-cves",
        "ncsc-uk",
        "securityweek",
        "the-record",
    ]
    off = {"analysis", "postmortem"}
    assert not any(source.enabled for source in feeds if source.category in off)
    # Each address is listed once, and none carries a token: the one thing asked of a server
    # in an address is that a feed is not handed on to one that is not https.
    addresses = [str(source.url) for source in sources]
    assert len(set(addresses)) == len(addresses)
    assert all(source.url.query in (None, "redirect=false") for source in sources)


@pytest.mark.parametrize(
    ("old", "new", "field"),
    [
        ("id: cert-ua", "id: Cert UA", "id"),
        ("id: cert-ua", "id: ../cert", "id"),
        ("id: cert-ua", "id: no", "id"),  # YAML reads a bare no as false
        ("id: cert-ua", 'id: "cert-ua\\n"', "id"),
        ("id: cert-ua", f"id: {'a' * 65}", "id"),
        ("adapter: rss", "adapter: msrc_cvrf", "adapter"),
        ("adapter: rss", "adapter: nvd_api", "category"),
        # An adapter and a category that do not go together.
        ("adapter: rss", "adapter: kev_json", "category"),
        ("adapter: rss", "adapter: epss_csv", "category"),
        ("category: gov", "category: vuln-data", "category"),
        ("category: gov", "category: blog", "category"),
        ("url: https://", "url: http://", "url"),
        ("url: https://", "url: file:///", "url"),
        ("url: https://cert.gov.ua", "url: cert.gov.ua", "url"),
        ("url: https://", "url: https://user:password@", "url"),
        ("url: https://", "url: https://token@", "url"),
        ("enabled: false", "enabled: 'no'", "enabled"),
        ("poll_minutes: 30", "poll_minutes: 4", "poll_minutes"),
        ("poll_minutes: 30", "poll_minutes: 1441", "poll_minutes"),
        ("poll_minutes: 30", "poll_minutes: '30'", "poll_minutes"),
        ("enabled: false", "enabld: false", "enabld"),
        ("  category: gov\n", "", "category"),
        ("  url: https://cert.gov.ua/api/articles/rss\n", "", "url"),
    ],
)
def test_a_wrong_entry_is_rejected_with_its_field(
    old: str, new: str, field: str, tmp_path: Path
) -> None:
    assert old in CERT_UA

    error = rejection(tmp_path, CERT_UA.replace(old, new))

    [problem] = error.problems
    assert f" {field}: " in problem


def test_an_unknown_adapter_is_answered_with_the_known_ones(tmp_path: Path) -> None:
    error = rejection(tmp_path, CERT_UA.replace("adapter: rss", "adapter: atom"))

    assert "'rss'" in error.problems[0]
    assert "'kev_json'" in error.problems[0]
    assert "'epss_csv'" in error.problems[0]
    assert "'nvd_api'" in error.problems[0]


KEV = """\
- id: cisa-kev
  adapter: kev_json
  url: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
  category: vuln-data
"""


def test_a_source_of_vulnerability_data_gives_signals_and_a_feed_gives_items(
    tmp_path: Path,
) -> None:
    kev, feed = load_sources(write(tmp_path, KEV + CERT_UA))

    assert (kev.adapter, kev.category, kev.kind) == ("kev_json", "vuln-data", "signals")
    assert (feed.adapter, feed.category, feed.kind) == ("rss", "gov", "items")


@pytest.mark.parametrize(
    ("text", "problem"),
    [
        (
            KEV.replace("vuln-data", "gov"),
            "source 1 (cisa-kev) category: should be vuln-data for the kev_json adapter",
        ),
        (
            CERT_UA.replace("category: gov", "category: vuln-data"),
            "source 1 (cert-ua) category: vuln-data is for the adapters that read"
            " vulnerability data, and rss is not one of them",
        ),
    ],
)
def test_the_category_has_to_fit_what_the_adapter_reads(
    text: str, problem: str, tmp_path: Path
) -> None:
    assert rejection(tmp_path, text).problems == [problem]


def test_a_source_is_of_the_second_tier_unless_it_says_otherwise(tmp_path: Path) -> None:
    [source] = load_sources(write(tmp_path, CERT_UA))
    [official] = load_sources(write(tmp_path, CERT_UA + "  tier: 1\n"))
    [plain] = load_sources(write(tmp_path, CERT_UA + "  tier: 2\n"))

    assert (source.tier, official.tier, plain.tier) == (2, 1, 2)


@pytest.mark.parametrize(
    "tier", ["0", "3", "-1", "'1'", "1.0", "1.5", "high", "true", "[1]", "", "100"]
)
def test_a_tier_is_one_or_two(tier: str, tmp_path: Path) -> None:
    error = rejection(tmp_path, CERT_UA + f"  tier: {tier}\n")

    [problem] = error.problems
    assert problem.startswith("source 1 (cert-ua) tier: ")


@pytest.mark.parametrize("tier", [1, 2])
@pytest.mark.parametrize("adapter", ["kev_json", "epss_csv", "nvd_api"])
def test_only_a_feed_has_a_tier(adapter: str, tier: int, tmp_path: Path) -> None:
    # Such a source gives no items to rank, so the key would sit there and do nothing.
    text = (
        f"- id: data\n  adapter: {adapter}\n  url: https://data.example/file\n"
        f"  category: vuln-data\n  tier: {tier}\n"
    )

    assert rejection(tmp_path, text).problems == [
        f"source 1 (data) tier: is for a feed, and the {adapter} adapter reads vulnerability data"
    ]


def test_a_tier_on_an_unknown_adapter_is_not_a_second_problem(tmp_path: Path) -> None:
    text = CERT_UA.replace("adapter: rss", "adapter: msrc_cvrf") + "  tier: 1\n"

    [problem] = rejection(tmp_path, text).problems

    assert problem.startswith("source 1 (cert-ua) adapter: ")


def test_every_problem_is_reported_with_its_entry(tmp_path: Path) -> None:
    text = (
        CERT_UA
        + CERT_UA.replace("cert-ua", "second").replace("https://", "http://")
        + CERT_UA.replace("id: cert-ua", "id: Not An Id").replace("gov", "blog")
    )

    error = rejection(tmp_path, text)

    assert len(error.problems) == 3
    assert error.problems[0].startswith("source 2 (second) url: ")
    assert error.problems[1].startswith("source 3 id: ")
    assert error.problems[2].startswith("source 3 category: ")
    assert error.path == tmp_path / "sources.yaml"
    assert str(tmp_path / "sources.yaml") in str(error)
    assert all(problem in str(error) for problem in error.problems)


def test_two_sources_cannot_share_an_id(tmp_path: Path) -> None:
    text = CERT_UA + CERT_UA.replace("cert-ua", "other") + CERT_UA

    error = rejection(tmp_path, text)

    assert error.problems == ["source 3 (cert-ua) id: already used by source 1"]


def test_a_key_given_twice_is_rejected(tmp_path: Path) -> None:
    # YAML itself would keep the last one, and the source would be polled after all.
    error = rejection(tmp_path, CERT_UA + "  enabled: true\n")

    assert error.problems == ["line 7: a key appears twice in one entry"]


@pytest.mark.parametrize(
    "text",
    [
        "",
        "sources: []",
        "just some text",
        "- cert-ua",
        "- [cert-ua]",
    ],
)
def test_the_file_must_be_a_list_of_entries(text: str, tmp_path: Path) -> None:
    assert rejection(tmp_path, text).problems


def test_an_error_does_not_repeat_values(tmp_path: Path) -> None:
    # A feed URL can carry a token, so no value from the file reaches the message.
    text = (
        CERT_UA.replace("https://cert.gov.ua", f"http://cert.gov.ua/{PRIVATE_VALUE}")
        .replace("cert-ua", f"{PRIVATE_VALUE}!")
        .replace("gov\n", f"{PRIVATE_VALUE}\n")
        .replace("poll_minutes: 30", f"poll_minutes: {PRIVATE_VALUE}")
    )

    error = rejection(tmp_path, text)

    assert len(error.problems) == 4
    assert PRIVATE_VALUE not in str(error)
    assert error.__cause__ is None
    assert error.__suppress_context__


def test_a_syntax_error_gives_the_line_and_not_the_content(tmp_path: Path) -> None:
    text = CERT_UA + f"- id: [unclosed\n  url: https://example.com/{PRIVATE_VALUE}\n"

    error = rejection(tmp_path, text)

    [problem] = error.problems
    assert problem.startswith("line 8")
    assert PRIVATE_VALUE not in str(error)
    assert error.__suppress_context__


def test_yaml_cannot_build_python_objects(tmp_path: Path) -> None:
    marker = tmp_path / "created"
    # With an unsafe loader, reading this line creates the folder.
    text = f"- !!python/object/apply:os.mkdir ['{marker}']"

    assert rejection(tmp_path, text).problems
    assert not marker.exists()


def test_a_missing_file_says_where_it_was_expected(tmp_path: Path) -> None:
    with pytest.raises(SourcesError) as error:
        load_sources(tmp_path / "config")

    assert error.value.path == tmp_path / "config" / "sources.yaml"
    assert error.value.problems == ["cannot read the file: No such file or directory"]


def test_a_file_that_is_not_text_is_rejected(tmp_path: Path) -> None:
    (tmp_path / "sources.yaml").write_bytes(b"- id: \xff\xfe\x00")

    with pytest.raises(SourcesError) as error:
        load_sources(tmp_path)

    assert error.value.problems == ["the file is not UTF-8 text"]


def test_every_adapter_says_what_it_gives() -> None:
    assert set(KINDS) == set(get_args(Adapter.__value__))
    assert set(KINDS.values()) == {"items", "signals"}


NVD = """\
- id: nvd
  adapter: nvd_api
  url: https://services.nvd.nist.gov/rest/json/cves/2.0
  category: vuln-data
"""


def test_nvd_is_asked_through_one_source(tmp_path: Path) -> None:
    # Two would ask twice as often as NVD allows one program to.
    text = (
        NVD + CERT_UA + NVD.replace("id: nvd", "id: second") + NVD.replace("id: nvd", "id: third")
    )

    error = rejection(tmp_path, text)

    # Each names the first, which is the one that would be used.
    assert error.problems == [
        "source 3 (second) adapter: nvd_api is already the adapter of source 1",
        "source 4 (third) adapter: nvd_api is already the adapter of source 1",
    ]


def test_one_nvd_source_is_accepted(tmp_path: Path) -> None:
    nvd, feed = load_sources(write(tmp_path, NVD + CERT_UA))

    assert (nvd.adapter, nvd.kind, nvd.poll_minutes) == ("nvd_api", "signals", 60)
    assert feed.adapter == "rss"
