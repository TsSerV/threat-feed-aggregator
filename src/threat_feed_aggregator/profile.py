"""The stack profile: what the operator runs and how loud the dashboard should be, read from
profile.yaml.

The file is the operator's, so it is trusted, and it is private: it says which products they
run. A mistake in it has to be found when the file is read, with a message that names the
place, as with the sources file. Such a message goes to the log, so it repeats no value and
no key of the file. docs/architecture.md, section 5, describes the format and the scoring
that reads it.
"""

from pathlib import Path
from typing import Annotated, Any, Self

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    model_validator,
)
from pydantic_core import ErrorDetails, PydanticCustomError

from threat_feed_aggregator import safe_yaml

PROFILE_FILE = "profile.yaml"

# Far more than one person runs, and few enough that matching every item against the
# profile stays quick.
MAX_PRODUCTS = 500
MAX_ALIASES = 50
MAX_CPES = 20
MAX_MUTED = 200
# The characters of a name, an alias or a muted keyword.
MAX_WORD = 100
# How far a weight or a threshold can go, either way. A typing mistake such as 7000 for 70
# would otherwise hide every item, or pin every item, without a word.
MAX_SCORE = 1000

_CHECKED = ConfigDict(
    # A misspelt key, such as alias for aliases, would otherwise be ignored without a word.
    extra="forbid",
    frozen=True,
    # YAML has already typed the values, so "70" in quotes is a mistake.
    strict=True,
    hide_input_in_errors=True,
)


def _plain(words: str) -> str:
    # A line break, a tab or an invisible character inside a word would keep it from ever
    # matching, and so would a space that nobody sees at its end.
    if words != words.strip() or not words.isprintable():
        raise PydanticCustomError(
            "words_plain", "should be one line of plain text, without a space at either end"
        )
    return words


def _vendor_and_product(name: str) -> str:
    # The first colon parts the two. A later one belongs to the product: NVD has
    # jenkins and pipeline:_groovy.
    # Without a colon there is no product, and an empty part is no name.
    vendor, _, product = name.partition(":")
    # The whole name, pasted from NVD, starts with cpe: and would never match anything.
    if vendor == "cpe" or not (_cpe_part(vendor) and _cpe_part(product)):
        raise PydanticCustomError(
            "cpe_name",
            "should be vendor:product as NVD writes them, in lower case, "
            "such as hashicorp:terraform",
        )
    return name


def _cpe_part(part: str) -> bool:
    return (
        part.isascii()
        and part.isprintable()
        and " " not in part
        and part == part.lower()
        # A part of signs alone is no name: * stands for anything in a CPE, and - for nothing.
        and any(char.isalnum() for char in part)
    )


# What is matched in the text of an item: a name, an alias or a muted keyword.
type Words = Annotated[
    str, StringConstraints(min_length=1, max_length=MAX_WORD), AfterValidator(_plain)
]
# The vendor and the product of a CPE name, such as hashicorp:terraform.
type CpeName = Annotated[
    str, StringConstraints(max_length=2 * MAX_WORD + 1), AfterValidator(_vendor_and_product)
]
type Level = Annotated[int, Field(ge=0, le=MAX_SCORE)]
type Bonus = Annotated[int, Field(ge=0, le=MAX_SCORE)]
type Penalty = Annotated[int, Field(ge=-MAX_SCORE, le=0)]


class Product(BaseModel):
    model_config = _CHECKED

    # What the dashboard calls the product, and the first of the names it is matched by.
    name: Words
    # The other names it goes by in articles and in the words of its vendor.
    aliases: Annotated[list[Words], Field(max_length=MAX_ALIASES)] = []
    # The names NVD files it under. More than one, because vendors change: nginx is
    # f5:nginx in newer records and nginx:nginx in older ones.
    cpe: Annotated[list[CpeName], Field(max_length=MAX_CPES)] = []

    def __repr_args__(self) -> list[tuple[str | None, Any]]:
        # Not even the name: see Profile.
        return []


class Thresholds(BaseModel):
    model_config = _CHECKED

    # An item with at least this score is pinned in the Priority group.
    priority: Level = 70
    # An item with at least this score is shown in the feed.
    feed: Level = 20

    @model_validator(mode="after")
    def _in_order(self) -> Self:
        if self.feed > self.priority:
            raise PydanticCustomError("thresholds_order", "feed should not be above priority")
        return self


class Weights(BaseModel):
    """What each signal adds to the score of an item. The defaults are the starting values of
    docs/architecture.md, section 5.
    """

    model_config = _CHECKED

    alias_in_title: Bonus = 40
    alias_in_excerpt: Bonus = 20
    # A CVE that the item names affects a product of the profile.
    affected_product: Bonus = 40
    # A CVE that the item names is in the CISA KEV catalog.
    kev: Bonus = 30
    epss: Bonus = 15
    cvss: Bonus = 10
    tier_1: Bonus = 10
    postmortem_or_analysis: Bonus = 10
    # A muted keyword takes away, so its weight is the one that is zero or less.
    muted: Penalty = -100


class Profile(BaseModel):
    model_config = _CHECKED

    products: Annotated[list[Product], Field(max_length=MAX_PRODUCTS)] = []
    muted_keywords: Annotated[list[Words], Field(max_length=MAX_MUTED)] = []
    thresholds: Thresholds = Thresholds()
    weights: Weights = Weights()

    def __repr_args__(self) -> list[tuple[str | None, Any]]:
        # A profile that ends up in a log line or in an error says how much it holds, and
        # not what: the names are the operator's stack.
        return [("products", len(self.products)), ("muted_keywords", len(self.muted_keywords))]


class ProfileError(Exception):
    """The profile cannot be used. The message repeats no value and no key of the file."""

    def __init__(self, path: Path, problems: list[str]) -> None:
        super().__init__("\n".join([str(path), *problems]))
        self.path = path
        self.problems = problems


def load_profile(config_dir: Path) -> Profile:
    """Read and check the profile. Without a file the profile is empty: nothing matches, and
    the dashboard is a plain reader.
    """
    path = config_dir / PROFILE_FILE
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return Profile()
    except UnicodeDecodeError:
        raise ProfileError(path, ["the file is not UTF-8 text"]) from None
    except OSError as error:
        reason = error.strerror or type(error).__name__
        raise ProfileError(path, [f"cannot read the file: {reason}"]) from None

    # from None below: the original errors quote the file.
    try:
        data = safe_yaml.parse(text)
    except safe_yaml.YamlError as error:
        raise ProfileError(path, [str(error)]) from None
    try:
        # A file of comments holds nothing, which is a profile that names nothing.
        profile = Profile.model_validate({} if data is None else data)
    except ValidationError as error:
        raise ProfileError(path, _describe(error)) from None

    problems = []
    first_use: dict[str, int] = {}
    for number, product in enumerate(profile.products, start=1):
        # Two products of one name would give two reasons that read alike.
        name = product.name.casefold()
        if name in first_use:
            problems.append(f"product {number} name: already used by product {first_use[name]}")
        first_use.setdefault(name, number)
    if problems:
        raise ProfileError(path, problems)
    return profile


def _keys(model: type[BaseModel]) -> str:
    *names, last = model.model_fields
    return f"{', '.join(names)} and {last}"


# The answer to a key that is not one of the file's. It lists the keys there are and does not
# repeat the one it found, which is a word of the operator's.
_UNKNOWN_KEY = {
    "file": f"unknown key; the file has {_keys(Profile)}",
    "product": f"unknown key; a product has {_keys(Product)}",
    "thresholds": f"unknown key; the thresholds are {_keys(Thresholds)}",
    "weights": f"unknown key; the weights are {_keys(Weights)}",
}
# Pydantic's wording, where it would puzzle someone editing a YAML file.
_MESSAGES = {
    "missing": "required",
    "string_type": "should be text; put it in quotes if YAML reads it as a number, a date, "
    "yes or no",
    "string_too_short": "should not be empty",
    "list_type": "should be a list",
    "int_type": "should be a whole number",
    "model_type": "should be a set of keys",
}
# The same, with the limit that was passed.
_LIMITS = {
    "too_long": ("max_length", "at most {} are allowed"),
    "string_too_long": ("max_length", "should have at most {} characters"),
    "greater_than_equal": ("ge", "should be {} or more"),
    "less_than_equal": ("le", "should be {} or less"),
}


def _describe(error: ValidationError) -> list[str]:
    # A dict keeps each problem once, in the order of the file: two unknown keys in one
    # product are one thing to say.
    problems: dict[str, None] = {}
    for problem in error.errors(include_input=False, include_url=False):
        steps = list(problem["loc"])
        if problem["type"] == "extra_forbidden":
            # The last step is the unknown key itself.
            steps.pop()
            message = _UNKNOWN_KEY[_level(steps)]
        elif not steps:
            message = "the file should be a set of keys, such as products"
        elif problem["type"] == "model_type" and _level(steps) == "product":
            message = "should be a set of keys, such as name and aliases"
        else:
            message = _message(problem)
        place = _place(steps)
        problems[f"{place}: {message}" if place else message] = None
    return list(problems)


def _level(steps: list[int | str]) -> str:
    match steps:
        case []:
            return "file"
        case ["products", int()]:
            return "product"
        case [name]:
            return str(name)
    raise AssertionError("no other part of a profile has keys")


def _place(steps: list[int | str]) -> str:
    """Where in the file, counted the way its reader counts: `product 2 aliases 3`."""
    match steps:
        case ["products", int(index), *rest]:
            words, steps = [f"product {index + 1}"], rest
        case _:
            words = []
    words += [str(step + 1) if isinstance(step, int) else step for step in steps]
    return " ".join(words)


def _message(problem: ErrorDetails) -> str:
    kind = problem["type"]
    if kind in _LIMITS:
        limit, wording = _LIMITS[kind]
        return wording.format(problem["ctx"][limit])
    return _MESSAGES.get(kind, problem["msg"])
