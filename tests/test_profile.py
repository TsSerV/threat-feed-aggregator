from pathlib import Path

import pytest

from threat_feed_aggregator.profile import (
    MAX_ALIASES,
    MAX_CPES,
    MAX_MUTED,
    MAX_PRODUCTS,
    MAX_WORD,
    Profile,
    ProfileError,
    Thresholds,
    Weights,
    load_profile,
)
from threat_feed_aggregator.settings import load_settings

# A made-up stack. No test reads the real config/profile.yaml.
STACK = """\
products:
  - name: Terraform
    aliases: [tf, HashiCorp Terraform]
    cpe: [hashicorp:terraform]
  - name: nginx
    cpe: [f5:nginx, nginx:nginx]
  - name: .NET
    aliases: [dotnet, c#]
muted_keywords: [webinar, sponsored post]
thresholds:
  priority: 80
  feed: 30
weights:
  kev: 50
  muted: -200
"""
PRIVATE_VALUE = "hunter2"


def write(folder: Path, text: str) -> Path:
    (folder / "profile.yaml").write_text(text)
    return folder


def rejection(folder: Path, text: str) -> ProfileError:
    with pytest.raises(ProfileError) as error:
        load_profile(write(folder, text))
    return error.value


# What a profile says


def test_a_profile_is_read_with_its_fields(tmp_path: Path) -> None:
    profile = load_profile(write(tmp_path, STACK))

    terraform, nginx, dotnet = profile.products
    assert (terraform.name, terraform.aliases, terraform.cpe) == (
        "Terraform",
        ["tf", "HashiCorp Terraform"],
        ["hashicorp:terraform"],
    )
    assert (nginx.name, nginx.aliases, nginx.cpe) == ("nginx", [], ["f5:nginx", "nginx:nginx"])
    assert (dotnet.name, dotnet.aliases, dotnet.cpe) == (".NET", ["dotnet", "c#"], [])
    assert profile.muted_keywords == ["webinar", "sponsored post"]
    assert (profile.thresholds.priority, profile.thresholds.feed) == (80, 30)
    # The weights that the file gives, and the defaults for the rest.
    assert (profile.weights.kev, profile.weights.muted) == (50, -200)
    assert profile.weights.alias_in_title == Weights().alias_in_title


def test_the_defaults_are_the_examples_of_the_design() -> None:
    # docs/architecture.md, section 5.
    assert Thresholds().model_dump() == {"priority": 70, "feed": 20}
    assert Weights().model_dump() == {
        "alias_in_title": 40,
        "alias_in_excerpt": 20,
        "affected_product": 40,
        "kev": 30,
        "epss": 15,
        "cvss": 10,
        "tier_1": 10,
        "postmortem_or_analysis": 10,
        "muted": -100,
    }


@pytest.mark.parametrize(
    "text",
    [
        "",
        "# Everything is commented out.\n# products: []\n",
        "{}",
        "products: []\nmuted_keywords: []\n",
    ],
)
def test_a_file_that_names_nothing_is_an_empty_profile(text: str, tmp_path: Path) -> None:
    assert load_profile(write(tmp_path, text)) == Profile()


def test_without_a_file_the_profile_is_empty(tmp_path: Path) -> None:
    # The dashboard is then a plain reader, and the worker has nothing to stop for.
    profile = load_profile(tmp_path)

    assert profile == Profile()
    assert (profile.products, profile.muted_keywords) == ([], [])
    assert (profile.thresholds, profile.weights) == (Thresholds(), Weights())


def test_a_product_needs_no_more_than_a_name(tmp_path: Path) -> None:
    [product] = load_profile(write(tmp_path, "products:\n  - name: Vault\n")).products

    assert (product.name, product.aliases, product.cpe) == ("Vault", [], [])


@pytest.mark.parametrize(
    "name",
    ["PostgreSQL", "C++", ".NET", "node.js", "Microsoft Exchange Server", "R", "Ψηφιακή", "7-Zip"],
)
def test_a_name_is_kept_as_it_is_written(name: str, tmp_path: Path) -> None:
    text = f"products:\n  - name: '{name}'\n    aliases: ['{name}']\nmuted_keywords: ['{name}']\n"

    profile = load_profile(write(tmp_path, text))

    assert profile.products[0].name == name
    assert profile.products[0].aliases == [name]
    assert profile.muted_keywords == [name]


@pytest.mark.parametrize(
    "name",
    [
        "hashicorp:terraform",
        "f5:nginx",
        "microsoft:.net_framework",
        "linux:linux_kernel",
        "7-zip:7-zip",
        "notepad-plus-plus:notepad++",
        # A colon inside the name of a product, which a full CPE name writes as \\:.
        "jenkins:pipeline:_groovy",
        "apache:http_server",
    ],
)
def test_a_cpe_is_a_vendor_and_a_product_as_nvd_writes_them(name: str, tmp_path: Path) -> None:
    text = f"products:\n  - name: a\n    cpe: ['{name}']\n"

    assert load_profile(write(tmp_path, text)).products[0].cpe == [name]


def test_the_example_file_is_valid() -> None:
    # conftest.py points the settings at config.example.
    profile = load_profile(load_settings().config_dir)

    assert profile.products
    assert all(product.cpe for product in profile.products)
    # It shows the defaults, so that a copy of it behaves as no file does.
    assert (profile.thresholds, profile.weights) == (Thresholds(), Weights())
    assert profile.muted_keywords == []


@pytest.mark.parametrize(
    ("priority", "feed"), [(1000, 0), (1000, 1000), (0, 0), (50, 50), (51, 50), (70, 20)]
)
def test_a_threshold_goes_from_nothing_to_a_thousand(
    priority: int, feed: int, tmp_path: Path
) -> None:
    # Equal thresholds are no mistake: everything that is shown is then a priority.
    text = f"thresholds:\n  priority: {priority}\n  feed: {feed}\n"

    thresholds = load_profile(write(tmp_path, text)).thresholds

    assert (thresholds.priority, thresholds.feed) == (priority, feed)


@pytest.mark.parametrize(
    ("key", "weight"), [("kev", 0), ("kev", 1000), ("muted", 0), ("muted", -1000)]
)
def test_a_weight_goes_as_far_as_a_thousand(key: str, weight: int, tmp_path: Path) -> None:
    weights = load_profile(write(tmp_path, f"weights:\n  {key}: {weight}\n")).weights

    assert getattr(weights, key) == weight


def test_the_limits_are_wide_enough_for_a_real_stack(tmp_path: Path) -> None:
    aliases = [f"alias {number}" for number in range(MAX_ALIASES)]
    cpes = [f"vendor:product_{number}" for number in range(MAX_CPES)]
    products = "".join(f"  - name: product {number}\n" for number in range(MAX_PRODUCTS - 1))
    products += f"  - name: {'x' * MAX_WORD}\n    aliases: {aliases}\n    cpe: {cpes}\n"
    muted = [f"word {number}" for number in range(MAX_MUTED)]

    profile = load_profile(write(tmp_path, f"products:\n{products}muted_keywords: {muted}\n"))

    assert len(profile.products) == MAX_PRODUCTS
    assert len(profile.products[-1].name) == MAX_WORD
    assert len(profile.products[-1].aliases) == MAX_ALIASES
    assert len(profile.products[-1].cpe) == MAX_CPES
    assert len(profile.muted_keywords) == MAX_MUTED
    assert (MAX_PRODUCTS, MAX_ALIASES, MAX_CPES, MAX_MUTED, MAX_WORD) == (500, 50, 20, 200, 100)


# What is refused


@pytest.mark.parametrize(
    ("old", "new", "place"),
    [
        # A product.
        ("  - name: Terraform\n    aliases:", "  - aliases:", "product 1 name: required"),
        ("name: Terraform", "name: ''", "product 1 name: should not be empty"),
        ("name: Terraform", "name: ' Terraform'", "product 1 name: "),
        ("name: Terraform", "name: 'Terraform '", "product 1 name: "),
        ("name: Terraform", 'name: "Terra\\nform"', "product 1 name: "),
        ("name: Terraform", 'name: "Terra\\tform"', "product 1 name: "),
        ("name: Terraform", 'name: "Terra\\u200bform"', "product 1 name: "),
        ("name: Terraform", "name: 15", "product 1 name: should be text"),
        ("name: Terraform", "name: yes", "product 1 name: should be text"),
        ("name: Terraform", "name: 2026-12-28", "product 1 name: should be text"),
        ("name: Terraform", "name: [Terraform]", "product 1 name: should be text"),
        ("name: Terraform", "name:", "product 1 name: should be text"),
        ("name: Terraform", f"name: {'x' * (MAX_WORD + 1)}", "product 1 name: "),
        ("name: nginx", "name: terraform", "product 2 name: already used by product 1"),
        ("name: nginx", "name: TERRAFORM", "product 2 name: already used by product 1"),
        ("name: .NET", "name: Nginx", "product 3 name: already used by product 2"),
        ("aliases: [tf, ", "aliases: [tf, '', ", "product 1 aliases 2: should not be empty"),
        ("aliases: [tf, ", "aliases: [tf, 7, ", "product 1 aliases 2: should be text"),
        ("aliases: [tf, HashiCorp Terraform]", "aliases: tf", "product 1 aliases: "),
        ("aliases: [tf, HashiCorp Terraform]", "aliases: {tf: 1}", "product 1 aliases: "),
        ("aliases: [tf, HashiCorp Terraform]", "aliases:", "product 1 aliases: "),
        ("aliases: [dotnet, c#]", "aliases: [dotnet, ' c#']", "product 3 aliases 2: "),
        # A CPE name.
        ("cpe: [hashicorp:terraform]", "cpe: hashicorp:terraform", "product 1 cpe: "),
        ("[hashicorp:terraform]", "[HashiCorp:terraform]", "product 1 cpe 1: "),
        ("[hashicorp:terraform]", "[hashicorp:Terraform]", "product 1 cpe 1: "),
        ("[hashicorp:terraform]", "[terraform]", "product 1 cpe 1: "),
        ("[hashicorp:terraform]", "['hashicorp:']", "product 1 cpe 1: "),
        ("[hashicorp:terraform]", "[':terraform']", "product 1 cpe 1: "),
        ("[hashicorp:terraform]", "['hashi corp:terraform']", "product 1 cpe 1: "),
        ("[hashicorp:terraform]", "['hashicorp: terraform']", "product 1 cpe 1: "),
        ("[hashicorp:terraform]", "['hashicorp:*']", "product 1 cpe 1: "),
        ("[hashicorp:terraform]", "['*:terraform']", "product 1 cpe 1: "),
        ("[hashicorp:terraform]", "['-:-']", "product 1 cpe 1: "),
        ("[hashicorp:terraform]", "['hashicorp:terrafórm']", "product 1 cpe 1: "),
        # The whole name, pasted from NVD, would never match anything.
        (
            "[hashicorp:terraform]",
            "['cpe:2.3:a:hashicorp:terraform:*:*:*:*:*:*:*:*']",
            "product 1 cpe 1: ",
        ),
        ("[hashicorp:terraform]", "[{hashicorp: terraform}]", "product 1 cpe 1: should be text"),
        ("[f5:nginx, nginx:nginx]", "[f5:nginx, 'NGINX:nginx']", "product 2 cpe 2: "),
        # The keys of a product, and the products as a whole.
        ("    cpe: [f5:nginx, nginx:nginx]\n", "    cpes: [f5:nginx]\n", "product 2: unknown key"),
        (
            "  - name: nginx\n",
            "  - nginx\n  - name: nginx\n",
            "product 2: should be a set of keys, such as name and aliases",
        ),
        ("products:\n", "products: {}\nother:\n", "products: should be a list"),
        # Muted keywords.
        ("[webinar, sponsored post]", "[webinar, '']", "muted_keywords 2: should not be empty"),
        ("[webinar, sponsored post]", "[webinar, 3]", "muted_keywords 2: should be text"),
        ("[webinar, sponsored post]", "webinar", "muted_keywords: should be a list"),
        ("[webinar, sponsored post]", '["web\\ninar"]', "muted_keywords 1: "),
        # Thresholds.
        ("priority: 80", "priority: 29", "thresholds: feed should not be above priority"),
        ("priority: 80", "priority: high", "thresholds priority: should be a whole number"),
        ("priority: 80", "priority: '80'", "thresholds priority: should be a whole number"),
        ("priority: 80", "priority: 80.5", "thresholds priority: should be a whole number"),
        ("priority: 80", "priority: true", "thresholds priority: should be a whole number"),
        ("priority: 80", "priority: 1001", "thresholds priority: "),
        ("feed: 30", "feed: -1", "thresholds feed: "),
        ("feed: 30", "fed: 30", "thresholds: unknown key"),
        ("thresholds:\n", "thresholds: 70\nother:\n", "thresholds: should be a set of keys"),
        # Weights.
        ("kev: 50", "kev: -1", "weights kev: "),
        ("kev: 50", "kev: 1001", "weights kev: "),
        ("kev: 50", "kev: lots", "weights kev: should be a whole number"),
        ("muted: -200", "muted: 200", "weights muted: "),
        ("muted: -200", "muted: -1001", "weights muted: "),
        ("kev: 50", "kve: 50", "weights: unknown key"),
        ("weights:\n", "weights: []\nother:\n", "weights: should be a set of keys"),
        # The file as a whole.
        ("products:\n", "product:\n", "unknown key"),
    ],
)
def test_a_mistake_is_refused_and_its_place_named(
    old: str, new: str, place: str, tmp_path: Path
) -> None:
    assert STACK.count(old) == 1

    problems = rejection(tmp_path, STACK.replace(old, new)).problems

    assert any(problem.startswith(place) for problem in problems), problems


def test_every_later_product_of_one_name_points_at_the_first(tmp_path: Path) -> None:
    text = "products:\n  - name: Vault\n  - name: Consul\n  - name: vault\n  - name: VAULT\n"

    assert rejection(tmp_path, text).problems == [
        "product 3 name: already used by product 1",
        "product 4 name: already used by product 1",
    ]


@pytest.mark.parametrize(
    ("key", "limit"),
    [("aliases", MAX_ALIASES), ("cpe", MAX_CPES)],
)
def test_a_product_cannot_have_names_without_end(key: str, limit: int, tmp_path: Path) -> None:
    names = [f"a:b{number}" for number in range(limit + 1)]

    error = rejection(tmp_path, f"products:\n  - name: a\n    {key}: {names}\n")

    assert [problem.split(":")[0] for problem in error.problems] == [f"product 1 {key}"]


def test_a_profile_cannot_have_entries_without_end(tmp_path: Path) -> None:
    products = "".join(f"  - name: product {number}\n" for number in range(MAX_PRODUCTS + 1))
    muted = [f"word {number}" for number in range(MAX_MUTED + 1)]

    error = rejection(tmp_path, f"products:\n{products}muted_keywords: {muted}\n")

    assert [problem.split(":")[0] for problem in error.problems] == ["products", "muted_keywords"]


@pytest.mark.parametrize("text", ["- name: Terraform\n", "some text", "42", "[]"])
def test_the_file_must_be_a_set_of_keys(text: str, tmp_path: Path) -> None:
    assert rejection(tmp_path, text).problems == [
        "the file should be a set of keys, such as products"
    ]


def test_every_problem_is_reported_with_its_place(tmp_path: Path) -> None:
    text = (
        STACK.replace("name: nginx", "name: ''")
        .replace("[dotnet, c#]", "[dotnet, 5]")
        .replace("feed: 30", "feed: low")
        .replace("muted: -200", "muted: 1")
    )

    error = rejection(tmp_path, text)

    assert [problem.split(": ")[0] for problem in error.problems] == [
        "product 2 name",
        "product 3 aliases 2",
        "thresholds feed",
        "weights muted",
    ]
    assert error.path == tmp_path / "profile.yaml"
    assert str(error).splitlines() == [str(tmp_path / "profile.yaml"), *error.problems]


def test_an_unknown_key_is_answered_with_the_known_ones(tmp_path: Path) -> None:
    text = STACK.replace("name: nginx", "name: nginx\n    alias: [x]\n    vendor: f5").replace(
        "thresholds:", "treshold: 3\nthresholds:"
    )

    assert rejection(tmp_path, text).problems == [
        "product 2: unknown key; a product has name, aliases and cpe",
        "unknown key; the file has products, muted_keywords, thresholds and weights",
    ]


def test_a_key_given_twice_is_refused(tmp_path: Path) -> None:
    # YAML itself would keep the second list, and the first would be gone without a word.
    error = rejection(tmp_path, STACK + "muted_keywords: []\n")

    assert error.problems == ["line 16: a key appears twice in one entry"]


def test_a_file_that_cannot_be_read_is_refused(tmp_path: Path) -> None:
    # Unlike a file that is not there: this one exists, and what it says is unknown.
    (tmp_path / "profile.yaml").mkdir()

    with pytest.raises(ProfileError) as error:
        load_profile(tmp_path)

    assert error.value.problems == ["cannot read the file: Is a directory"]


def test_a_file_that_is_not_text_is_refused(tmp_path: Path) -> None:
    (tmp_path / "profile.yaml").write_bytes(b"products: \xff\xfe\x00")

    with pytest.raises(ProfileError) as error:
        load_profile(tmp_path)

    assert error.value.problems == ["the file is not UTF-8 text"]


# The profile is private


def test_an_error_never_repeats_a_value_or_a_key(tmp_path: Path) -> None:
    # The file describes what its owner runs. A message goes to the log.
    text = f"""\
products:
  - name: ' {PRIVATE_VALUE}'
    aliases: ['{PRIVATE_VALUE}\\n', 7]
    cpe: ['{PRIVATE_VALUE}', '{PRIVATE_VALUE.upper()}:x', 'cpe:2.3:a:{PRIVATE_VALUE}:x']
    {PRIVATE_VALUE}: true
  - name: {PRIVATE_VALUE}
  - name: {PRIVATE_VALUE.upper()}
  - {PRIVATE_VALUE}
muted_keywords: [' {PRIVATE_VALUE}', {{{PRIVATE_VALUE}: 1}}]
thresholds:
  priority: {PRIVATE_VALUE}
  {PRIVATE_VALUE}: 1
weights:
  kev: {PRIVATE_VALUE}
  {PRIVATE_VALUE}: 1
{PRIVATE_VALUE}: 1
"""

    error = rejection(tmp_path, text)

    assert len(error.problems) >= 14
    assert PRIVATE_VALUE not in str(error).lower()
    assert error.__cause__ is None
    assert error.__suppress_context__


def test_a_syntax_error_gives_the_line_and_not_the_content(tmp_path: Path) -> None:
    text = STACK + f"extra: [unclosed\nmore: {PRIVATE_VALUE}\n"

    error = rejection(tmp_path, text)

    [problem] = error.problems
    assert problem.startswith("line 1")
    assert PRIVATE_VALUE not in str(error)
    assert error.__cause__ is None
    assert error.__suppress_context__


def test_a_profile_does_not_print_what_it_holds(tmp_path: Path) -> None:
    # A profile that ends up in a log line or in an error says how much it holds, not what.
    text = (
        f"products:\n  - name: {PRIVATE_VALUE}\n    aliases: [{PRIVATE_VALUE}2]\n"
        f"    cpe: [{PRIVATE_VALUE}:x]\nmuted_keywords: [{PRIVATE_VALUE}3]\n"
    )

    profile = load_profile(write(tmp_path, text))

    for shown in (repr(profile), str(profile), f"{profile.products}", repr(profile.products[0])):
        assert PRIVATE_VALUE not in shown
    assert repr(profile) == "Profile(products=1, muted_keywords=1)"
    # What it holds is still there for the code that asks for it.
    assert profile.products[0].name == PRIVATE_VALUE


def test_yaml_cannot_build_python_objects(tmp_path: Path) -> None:
    marker = tmp_path / "created"
    text = f"products: !!python/object/apply:os.mkdir ['{marker}']"

    assert rejection(tmp_path, text).problems
    assert not marker.exists()
