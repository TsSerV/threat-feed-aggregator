import json
import unicodedata
from pathlib import Path
from typing import Any

import pytest

from threat_feed_aggregator import nvd
from threat_feed_aggregator.matching import Matcher
from threat_feed_aggregator.profile import Profile

FIXTURES = Path(__file__).parent / "fixtures" / "nvd"
PRIVATE_VALUE = "hunter2"


def matcher(*products: dict[str, Any], muted: tuple[str, ...] = ()) -> Matcher:
    """A matcher for a made-up stack. No test reads the real config/profile.yaml."""
    return Matcher(
        Profile.model_validate({"products": list(products), "muted_keywords": list(muted)})
    )


def named(name: str, text: str) -> bool:
    """Whether a product of this name is found in the text."""
    return matcher({"name": name}).products_in(text) == (name,)


def cpe(vendor: str, product: str) -> dict[str, Any]:
    """A product of a CVE under the names of a CPE that NVD assigned."""
    return {"vendor": vendor, "product": product, "cpe": True}


def words(vendor: str, product: str) -> dict[str, Any]:
    """A product of a CVE in the words of its vendor."""
    return {"vendor": vendor, "product": product, "cpe": False}


def stored(cve_id: str) -> list[dict[str, Any]]:
    """The products of a recorded answer of NVD, as the database keeps them."""
    record = nvd.parse((FIXTURES / f"{cve_id}.json").read_bytes(), cve_id)
    assert record is not None
    return [
        {"vendor": product.vendor, "product": product.product, "cpe": product.cpe}
        for product in record.products
    ]


# Names in a text


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("Terraform", "A flaw in Terraform providers"),
        ("Terraform", "Terraform"),
        ("Terraform", "Patch for terraform"),
        ("terraform", "TERRAFORM 1.9 IS OUT"),
        # What stands next to a name in a headline.
        ("Terraform", "(Terraform) providers"),
        ("Terraform", "Terraform's providers"),
        ("Terraform", "Terraform, Vault and Consul"),
        ("Terraform", "It affects Terraform."),
        ("Terraform", "Terraform/OpenTofu"),
        ("Terraform", '"Terraform" providers'),
        ("Terraform", "Terraform-based deployments"),
        ("Terraform", "Fixes: Terraform; Vault"),
        ("Terraform", "Terraform\u2019s providers"),
        # A name of several words, however the text breaks its lines.
        ("Microsoft Exchange", "The Microsoft Exchange Server flaw"),
        ("Microsoft Exchange", "The Microsoft\n  Exchange flaw"),
        ("Microsoft  Exchange", "The Microsoft Exchange flaw"),
        ("Microsoft Exchange", "The microsoft\u00a0exchange flaw"),
        # Names with signs in them.
        ("C++", "A C++ library"),
        ("c++", "Compiled as C++20"),
        ("C++", "(C++)"),
        ("C#", "Written in C# 12"),
        ("C#", "C#12 and F#"),
        (".NET", "A .NET flaw"),
        (".NET", ".NET 9 is out"),
        (".net", "Patch your .NET."),
        ("Node.js", "Node.js 22 fixes a flaw"),
        ("node.js", "It affects Node.js."),
        ("k8s", "A k8s operator"),
        ("7-Zip", "7-Zip 24 fixes a flaw"),
        ("@angular/core", "Update @angular/core now"),
        # A name that starts with a sign, right after another sign.
        (".NET", "(.NET) and more"),
        ("@angular/core", "Update (@angular/core)"),
        (".NET", "C#/.NET"),
        ("S3", "An S3 bucket"),
        # The hyphens that publishing software puts in the place of the plain one.
        ("BIG-IP", "F5 BIG\u2011IP appliances"),
        ("BIG-IP", "F5 BIG\u2013IP appliances"),
        ("BIG\u2011IP", "F5 BIG-IP appliances"),
        ("BIG-IP", "F5 BIG\u2212IP appliances"),
        ("BIG-IP", "F5 BIG\u2010IP appliances"),
        ("BIG-IP", "F5 BIG\u2012IP appliances"),
        # A hyphen between the words of a name is as good as a space, either way round:
        # a package is argo-cd where its makers write Argo CD.
        ("Argo CD", "An Argo-CD flaw"),
        ("argo-cd", "An Argo CD flaw"),
        ("cert-manager", "The cert manager of the cluster"),
        ("7-Zip", "7 Zip 24 fixes a flaw"),
        ("Microsoft Exchange", "Microsoft-Exchange"),
        ("BIG-IP", "F5 BIG IP appliances"),
        # Other scripts, whatever the case and however the letters are composed.
        (
            "\u03a8\u03b7\u03c6\u03b9\u03b1\u03ba\u03ae",
            "\u03a8\u0397\u03a6\u0399\u0391\u039a\u0389 \u03c0\u03cd\u03bb\u03b7",
        ),
        ("Stra\u00dfe", "DIE STRASSE"),
        (unicodedata.normalize("NFD", "Caf\u00e9"), "Caf\u00e9 Manager"),
        ("Caf\u00e9", unicodedata.normalize("NFD", "Caf\u00e9 Manager")),
    ],
)
def test_a_name_is_found_as_a_whole_word_whatever_its_case(name: str, text: str) -> None:
    assert named(name, text)


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("Terraform", ""),
        ("Terraform", "Nothing of the kind"),
        # Part of a longer word.
        ("Java", "A JavaScript flaw"),
        ("Terraform", "Terraformer 1.0"),
        ("Terraform", "A nonterraform tool"),
        ("Log4j", "Apache Log4j2"),
        ("Go", "Google"),
        ("Go", "Two days ago"),
        ("node", "The node_modules folder"),
        ("modules", "The node_modules folder"),
        ("k8s", "The mk8s cluster"),
        ("S3", "An S30 phone"),
        ("S3", "An ES3 engine"),
        ("Vault", "Two vaults"),
        ("C++", "abc++ is no language"),
        ("C#", "The abc# channel"),
        # A letter of any script makes a longer word.
        ("Caf", "Caf\u00e9 Manager"),
        ("Bar", "\u00e9Bar tools"),
        ("Terra", "Terra\u0444orm"),
        ("form", "\u0444form"),
        # A name that starts with a sign still starts a word.
        (".NET", "example.net"),
        (".NET", "ASP.NET Core"),
        ("@angular/core", "user@angular/core"),
        # A name that ends in a letter or a digit ends a word.
        ("Node.js", "Node.jsx files"),
        ("7-Zip", "7-Zipper"),
        # The words of a name stand together and in their order.
        ("Microsoft Exchange", "Microsoft and Exchange"),
        ("Microsoft Exchange", "Exchange by Microsoft"),
        ("Microsoft Exchange", "MicrosoftExchange"),
        ("Microsoft Exchange", "Microsoft_Exchange"),
        ("Microsoft Exchange", "Microsoft.Exchange"),
        ("Argo CD", "ArgoCD"),
        ("BIG-IP", "BIGIP"),
        # Letters of another script that look the same are other letters.
        ("Terraform", "\u0422erraform"),
    ],
)
def test_a_name_inside_a_longer_word_or_broken_up_is_not_found(name: str, text: str) -> None:
    assert not named(name, text)


def test_a_product_is_found_by_its_name_or_by_any_of_its_aliases() -> None:
    stack = matcher({"name": "Kubernetes", "aliases": ["k8s", "kube-apiserver"]})

    assert stack.products_in("A Kubernetes flaw") == ("Kubernetes",)
    assert stack.products_in("A K8s flaw") == ("Kubernetes",)
    assert stack.products_in("A flaw in kube-apiserver") == ("Kubernetes",)
    assert stack.products_in("A flaw in kubelet") == ()


def test_the_products_found_are_given_once_each_in_the_order_of_the_profile() -> None:
    stack = matcher(
        {"name": "Terraform"}, {"name": "Vault", "aliases": ["HashiCorp Vault"]}, {"name": "Consul"}
    )

    found = stack.products_in("Consul, HashiCorp Vault and Vault again; then Terraform. Vault!")

    assert found == ("Terraform", "Vault", "Consul")


def test_a_name_that_is_also_an_alias_is_one_name() -> None:
    stack = matcher({"name": "Vault", "aliases": ["vault", "VAULT", "Vault"]})

    assert stack.products_in("A flaw in Vault") == ("Vault",)


def test_a_profile_without_products_finds_none() -> None:
    assert matcher().products_in("A flaw in Terraform") == ()
    assert Matcher(Profile()).products_in("A flaw in Terraform") == ()


def test_a_name_is_plain_text_and_never_a_pattern() -> None:
    # Signs that mean something in a pattern mean themselves in a name.
    assert not named("Terra.orm", "Terraform")
    assert not named("Terraform|Vault", "Vault")
    assert not named("Vault*", "Vault")
    assert not named("[a-z]+", "terraform")
    assert named("Terra.orm", "A flaw in Terra.orm")
    assert named("(beta)", "The (beta) release")
    assert named("a\\b", "The a\\b path")


def test_a_long_text_is_searched_quickly() -> None:
    # No pattern is built, so no text can make the search slow.
    stack = matcher(
        *({"name": f"product {number}", "aliases": ["a" * 50]} for number in range(500))
    )

    assert stack.products_in("a" * 20_000 + " product 499") == ("product 499",)


# Muted keywords


def test_a_muted_keyword_is_found_like_a_name() -> None:
    stack = matcher(muted=("webinar", "sponsored post"))

    assert stack.muted_in("Join our Webinar on Thursday") == ("webinar",)
    assert stack.muted_in("A SPONSORED POST about backups") == ("sponsored post",)
    assert stack.muted_in("Webinars are fun") == ()
    assert stack.muted_in("A post that was sponsored") == ()
    assert stack.muted_in("") == ()
    assert matcher().muted_in("Join our webinar") == ()


def test_the_muted_keywords_found_are_given_as_written_in_the_order_of_the_profile() -> None:
    stack = matcher(muted=("Sponsored Post", "webinar", "WEBINAR", "giveaway"))

    found = stack.muted_in("A webinar, a giveaway and a sponsored post. Another webinar.")

    # A keyword written twice in another case is one keyword, the first.
    assert found == ("Sponsored Post", "webinar", "giveaway")


def test_several_texts_are_read_each_by_itself() -> None:
    stack = matcher(
        {"name": "Consul"},
        {"name": "HashiCorp Vault"},
        {"name": "Terraform"},
        muted=("webinar", "sponsored post"),
    )

    # What any of them names, in the order of the profile, each once.
    assert stack.products_in("Terraform and Consul", "Nothing", "Consul again") == (
        "Consul",
        "Terraform",
    )
    assert stack.muted_in("A sponsored post", "", "Join our webinar") == (
        "webinar",
        "sponsored post",
    )
    # The end of one text and the start of the next make no name.
    assert stack.products_in("A statement from HashiCorp", "Vault is a common word") == ()
    assert stack.muted_in("This was sponsored", "post your questions") == ()
    assert stack.products_in() == ()
    assert stack.muted_in() == ()


def test_muted_keywords_and_products_are_looked_for_apart() -> None:
    stack = matcher({"name": "Vault"}, muted=("webinar",))

    assert stack.muted_in("A flaw in Vault") == ()
    assert stack.products_in("Join our webinar") == ()


# The products of a CVE


def test_a_cpe_name_of_the_profile_is_matched_exactly() -> None:
    stack = matcher({"name": "Terraform", "cpe": ["hashicorp:terraform"]})

    assert stack.products_affected([cpe("hashicorp", "terraform")]) == ("Terraform",)
    assert stack.products_affected([cpe("HashiCorp", "Terraform")]) == ("Terraform",)
    # Another product of the vendor, another vendor's product of that name, a longer name.
    assert stack.products_affected([cpe("hashicorp", "vault")]) == ()
    assert stack.products_affected([cpe("example", "terraform")]) == ()
    assert stack.products_affected([cpe("hashicorp", "terraform_enterprise")]) == ()
    assert stack.products_affected([cpe("hashicorp", "terra")]) == ()


def test_any_of_the_cpe_names_of_a_product_will_do() -> None:
    stack = matcher({"name": "nginx", "cpe": ["f5:nginx", "nginx:nginx"]})

    assert stack.products_affected([cpe("nginx", "nginx")]) == ("nginx",)
    assert stack.products_affected([cpe("f5", "nginx")]) == ("nginx",)
    assert stack.products_affected([cpe("openresty", "openresty"), cpe("f5", "nginx")]) == (
        "nginx",
    )


def test_a_colon_in_the_name_of_a_product_belongs_to_the_product() -> None:
    stack = matcher({"name": "Pipeline: Groovy", "cpe": ["jenkins:pipeline:_groovy"]})

    assert stack.products_affected([cpe("jenkins", "pipeline:_groovy")]) == ("Pipeline: Groovy",)
    assert stack.products_affected([cpe("jenkins:pipeline", "_groovy")]) == ()


def test_where_both_sides_have_cpe_names_they_decide_alone() -> None:
    # The name would match the words of another product. The CPE names say it is another.
    stack = matcher({"name": "nginx", "cpe": ["f5:nginx"]})
    ingress = [cpe("f5", "nginx_ingress_controller"), words("F5", "NGINX Ingress Controller")]

    assert stack.products_affected(ingress) == ()
    assert stack.products_affected([*ingress, cpe("f5", "nginx")]) == ("nginx",)


def test_a_record_without_cpe_names_is_matched_by_the_words_of_its_vendor() -> None:
    # Most new records: NVD has not analysed them, and the vendor's own words are all there is.
    stack = matcher({"name": "nginx", "cpe": ["f5:nginx"]}, {"name": "Vault"})

    assert stack.products_affected([words("F5", "NGINX")]) == ("nginx",)
    assert stack.products_affected([words("HashiCorp", "Vault Enterprise")]) == ("Vault",)
    assert stack.products_affected([words("F5", "BIG-IP")]) == ()


def test_a_product_without_cpe_names_is_matched_by_its_names_in_every_record() -> None:
    stack = matcher({"name": "ServiceDesk Plus"}, {"name": "BSD/OS"})

    # The names of a CPE are words joined by underscores.
    assert stack.products_affected([cpe("zohocorp", "manageengine_servicedesk_plus")]) == (
        "ServiceDesk Plus",
    )
    assert stack.products_affected([words("Zoho", "ManageEngine ServiceDesk Plus MSP")]) == (
        "ServiceDesk Plus",
    )
    assert stack.products_affected([cpe("zohocorp", "manageengine_servicedesk")]) == ()
    # An underscore in a CPE name is a space, and nothing else in it is changed.
    assert stack.products_affected([cpe("bsdi", "bsd/os")]) == ("BSD/OS",)
    assert stack.products_affected([cpe("bsdi", "bsd_os")]) == ()
    # In the vendor's own words an underscore is a character of the word.
    assert stack.products_affected([words("Zoho", "ServiceDesk_Plus")]) == ()


def test_the_vendor_is_part_of_what_a_name_is_looked_for_in() -> None:
    stack = matcher(
        {"name": "HashiCorp Vault"},
        {"name": "Fortinet"},
        {"name": "Microsoft Exchange"},
        {"name": "Palo Alto Networks"},
    )

    # The vendor's words often leave the vendor out of the product.
    assert stack.products_affected([words("HashiCorp", "Vault")]) == ("HashiCorp Vault",)
    assert stack.products_affected([words("Microsoft", "Exchange Server 2019")]) == (
        "Microsoft Exchange",
    )
    assert stack.products_affected([cpe("microsoft", "exchange_server")]) == ("Microsoft Exchange",)
    # The same word under another vendor is another product.
    assert stack.products_affected([words("Microsoft", "Azure Key Vault")]) == ()
    # A vendor named as a product stands for everything of that vendor.
    assert stack.products_affected([words("Fortinet", "FortiOS")]) == ("Fortinet",)
    assert stack.products_affected([cpe("fortinet", "fortiproxy")]) == ("Fortinet",)
    assert stack.products_affected([cpe("palo_alto_networks", "pan-os")]) == ("Palo Alto Networks",)
    assert stack.products_affected([words("", "Vault")]) == ()


def test_the_names_of_packages_are_matched_by_the_names_people_use() -> None:
    # The vendor's words are often the name of a repository or a package, with hyphens
    # where the product's own name has spaces.
    stack = matcher({"name": "Home Assistant"}, {"name": "AWS Lambda"}, {"name": "FreeRTOS"})

    assert stack.products_affected([words("home-assistant", "core")]) == ("Home Assistant",)
    assert stack.products_affected([words("AWS", "aws-lambda-deploy")]) == ("AWS Lambda",)
    assert stack.products_affected([cpe("amazon", "freertos-plus-tcp")]) == ("FreeRTOS",)
    assert stack.products_affected([words("FreeRTOS", "FreeRTOS-Plus-TCP")]) == ("FreeRTOS",)
    # A dot or a slash is no space: these are other names.
    assert stack.products_affected([words("example", "aws.lambda/freertos_plus")]) == ()


def test_a_bare_name_also_matches_what_only_shares_the_word() -> None:
    # Known limits of matching by name, which a more exact name or a CPE name avoids.
    stack = matcher({"name": "Vault"}, {"name": "Apache"}, {"name": "Log4j"})

    assert stack.products_affected([words("Microsoft", "Azure Key Vault")]) == ("Vault",)
    assert stack.products_affected([words("Apache Software Foundation", "Apache Tomcat")]) == (
        "Apache",
    )
    # And a name that the vendor writes with a version in it is not found.
    assert stack.products_affected([words("Apache Software Foundation", "Apache Log4j2")]) == (
        "Apache",
    )


def test_the_products_affected_are_given_once_each_in_the_order_of_the_profile() -> None:
    stack = matcher(
        {"name": "Terraform", "cpe": ["hashicorp:terraform"]},
        {"name": "Vault"},
        {"name": "Consul"},
    )
    record = [
        words("HashiCorp", "Consul"),
        words("HashiCorp", "Vault"),
        words("HashiCorp", "Vault Enterprise"),
        words("HashiCorp", "Terraform"),
    ]

    assert stack.products_affected(record) == ("Terraform", "Vault", "Consul")


def test_the_order_is_that_of_the_profile_however_long_it_is() -> None:
    stack = matcher(*({"name": f"product-{number}"} for number in range(40)))

    record = [words("Example", f"product-{number}") for number in (33, 8, 1)]

    assert stack.products_affected(record) == ("product-1", "product-8", "product-33")
    assert stack.products_in("product-33, product-8 and product-1") == (
        "product-1",
        "product-8",
        "product-33",
    )


def test_the_recorded_answers_of_nvd_are_matched() -> None:
    stack = matcher(
        {"name": "Barracuda ESG", "aliases": ["Email Security Gateway"]},
        {"name": "FreeBSD", "cpe": ["freebsd:freebsd"]},
        {"name": "ManageEngine ServiceDesk Plus"},
        {"name": "Netis NC63"},
        {"name": "OpenBSD", "cpe": ["openbsd:openbsd_kernel"]},
    )

    # CPE names of five firmware versions, and the vendor's words for the product.
    assert stack.products_affected(stored("CVE-2026-151754")) == ("Barracuda ESG",)
    # CPE names alone. OpenBSD is in the record under another CPE name than the profile's.
    assert stack.products_affected(stored("CVE-1999-0001")) == ("FreeBSD",)
    assert stack.products_affected(stored("CVE-2019-8394")) == ("ManageEngine ServiceDesk Plus",)
    # The vendor's words alone: NVD has not analysed the record.
    assert stack.products_affected(stored("CVE-2026-152158")) == ("Netis NC63",)
    # A rejected CVE names no product.
    assert stack.products_affected(stored("CVE-2026-75075")) == ()


def test_a_record_that_names_no_product_affects_none() -> None:
    stack = matcher({"name": "Terraform", "cpe": ["hashicorp:terraform"]})

    assert stack.products_affected([]) == ()
    assert matcher().products_affected([cpe("hashicorp", "terraform")]) == ()


@pytest.mark.parametrize(
    "entry",
    [
        None,
        "hashicorp terraform",
        ["hashicorp", "terraform"],
        {},
        {"vendor": "hashicorp"},
        {"product": None, "vendor": "hashicorp", "cpe": True},
        {"vendor": "hashicorp", "product": 7, "cpe": True},
        {"vendor": "hashicorp", "product": ["terraform"], "cpe": True},
        {"vendor": "hashicorp", "product": "", "cpe": True},
    ],
)
def test_an_entry_of_a_record_that_is_no_product_is_passed_over(entry: Any) -> None:
    # The records are NVD's, kept as they came. Nothing in one stops the others.
    stack = matcher({"name": "Terraform", "cpe": ["hashicorp:terraform"]}, {"name": "Vault"})

    assert stack.products_affected([entry]) == ()
    assert stack.products_affected([entry, words("HashiCorp", "Vault")]) == ("Vault",)
    # And it does not count as a CPE name of the record, which would rule the names out.
    assert stack.products_affected([entry, words("HashiCorp", "Terraform")]) == ("Terraform",)


@pytest.mark.parametrize("flag", [None, "true", 1, "yes", []])
def test_only_a_plain_yes_makes_an_entry_a_cpe_name(flag: Any) -> None:
    stack = matcher({"name": "Terraform", "cpe": ["hashicorp:terraform"]})
    entry = {"vendor": "HashiCorp", "product": "Terraform Enterprise", "cpe": flag}

    # Read as the vendor's words, where the name is found. As a CPE name it would be another
    # product than the profile's.
    assert stack.products_affected([entry]) == ("Terraform",)
    assert stack.products_affected([{**entry, "cpe": True}]) == ()


def test_a_vendor_that_is_not_text_leaves_the_product() -> None:
    stack = matcher({"name": "Vault"}, {"name": "7"}, {"name": "None"})

    assert stack.products_affected([{"vendor": 7, "product": "Vault", "cpe": False}]) == ("Vault",)

    assert stack.products_affected([{"vendor": None, "product": "Vault", "cpe": False}]) == (
        "Vault",
    )
    assert stack.products_affected([{"product": "Vault", "cpe": False}]) == ("Vault",)


def test_the_stored_products_can_be_given_as_they_are_read() -> None:
    # What the database gives back for a JSON column.
    stack = matcher({"name": "Email Security Gateway"})
    read = json.loads(json.dumps(stored("CVE-2026-151754")))

    assert stack.products_affected(read) == ("Email Security Gateway",)


# The profile is private


def test_a_matcher_does_not_print_what_it_looks_for() -> None:
    stack = matcher(
        {"name": PRIVATE_VALUE, "aliases": [f"{PRIVATE_VALUE}2"], "cpe": [f"{PRIVATE_VALUE}:x"]},
        muted=(f"{PRIVATE_VALUE}3",),
    )

    assert PRIVATE_VALUE not in repr(stack)
    assert PRIVATE_VALUE not in str(stack)
    assert repr(stack) == "Matcher(products=1, muted_keywords=1)"
