"""The source registry: the feeds and catalogs the worker polls, read from sources.yaml.

The file is the operator's, so it is trusted. A mistake in it still has to stop the worker
with a message that says where it is, instead of showing up later as a feed that is never
polled. docs/architecture.md, section 3, describes the format.
"""

from pathlib import Path
from typing import Annotated, Literal

from pydantic import (
    AfterValidator,
    AnyUrl,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    TypeAdapter,
    UrlConstraints,
    ValidationError,
    ValidationInfo,
    field_validator,
)
from pydantic_core import PydanticCustomError

from threat_feed_aggregator import safe_yaml

SOURCES_FILE = "sources.yaml"

# An id ends up in logs, in the database and in dashboard addresses, where the Feed view
# takes one as a filter.
SOURCE_ID = r"^[a-z0-9]+(-[a-z0-9]+)*$"
MAX_ID_LENGTH = 64
type SourceId = Annotated[str, StringConstraints(pattern=SOURCE_ID, max_length=MAX_ID_LENGTH)]

# Only the adapters this release has. Any other name is rejected, so that a source cannot sit
# in the file and never be polled.
type Adapter = Literal["rss", "kev_json", "epss_csv", "nvd_api"]
type Category = Literal["vuln-data", "gov", "news", "analysis", "postmortem", "vendor"]
# What a source gives: items for the dashboard to list, or signals about CVEs.
type Kind = Literal["items", "signals"]

KINDS: dict[str, Kind] = {
    "rss": "items",
    "kev_json": "signals",
    "epss_csv": "signals",
    "nvd_api": "signals",
}
# The adapter that is not polled as a whole: its source is asked about one CVE at a time,
# and the limit on how often is for everything a program asks. So one source may use it.
LOOKUP_ADAPTER = "nvd_api"
# The category of every source that gives signals, and of no source that gives items: an
# item of this category would be an article filed under data.
SIGNALS_CATEGORY = "vuln-data"
# The tier of a source that does not say it is official.
OTHER_TIER = 2


def _without_credentials(url: AnyUrl) -> AnyUrl:
    # A URL is written to logs and shown in the dashboard. A password in it would be too.
    if url.username is not None or url.password is not None:
        raise PydanticCustomError(
            "url_credentials", "URL should not contain a user name or a password"
        )
    return url


type HttpsUrl = Annotated[
    AnyUrl,
    UrlConstraints(allowed_schemes=["https"], host_required=True, max_length=2048),
    AfterValidator(_without_credentials),
]


class Source(BaseModel):
    model_config = ConfigDict(
        # A misspelt key, such as enabld, would otherwise be ignored without a word.
        extra="forbid",
        frozen=True,
        # YAML has already typed the values, so "30" or "no" in quotes is a mistake.
        strict=True,
        hide_input_in_errors=True,
    )

    id: SourceId
    adapter: Adapter
    url: HttpsUrl
    category: Category
    enabled: bool = True
    # The lower bound keeps a typing mistake from hammering someone's server.
    poll_minutes: Annotated[int, Field(ge=5, le=24 * 60)] = 60
    # 1 for a source that speaks officially: a CERT, or a vendor about its own products.
    # Ranking gives the items of such a source more weight.
    tier: Annotated[int, Field(ge=1, le=OTHER_TIER)] = OTHER_TIER

    @field_validator("category")
    @classmethod
    def _fits_the_adapter(cls, category: str, info: ValidationInfo) -> str:
        # Missing when the adapter itself was rejected, which is reported on its own.
        adapter = info.data.get("adapter")
        if adapter is None or (KINDS[adapter] == "signals") == (category == SIGNALS_CATEGORY):
            return category
        if category == SIGNALS_CATEGORY:
            raise PydanticCustomError(
                "category_adapter",
                "vuln-data is for the adapters that read vulnerability data, "
                "and {adapter} is not one of them",
                {"adapter": adapter},
            )
        raise PydanticCustomError(
            "category_adapter",
            "should be vuln-data for the {adapter} adapter",
            {"adapter": adapter},
        )

    @field_validator("tier")
    @classmethod
    def _is_for_a_feed(cls, tier: int, info: ValidationInfo) -> int:
        # Asked only for a tier that the file gives. A source of signals has no items to
        # rank, so the key would sit there and do nothing.
        adapter = info.data.get("adapter")
        if adapter is not None and KINDS[adapter] == "signals":
            raise PydanticCustomError(
                "tier_adapter",
                "is for a feed, and the {adapter} adapter reads vulnerability data",
                {"adapter": adapter},
            )
        return tier

    @property
    def kind(self) -> Kind:
        return KINDS[self.adapter]


class SourcesError(Exception):
    """The sources file cannot be used. The message repeats no value from the file."""

    def __init__(self, path: Path, problems: list[str]) -> None:
        super().__init__("\n".join([str(path), *problems]))
        self.path = path
        self.problems = problems


def load_sources(config_dir: Path) -> tuple[Source, ...]:
    """Read and check the sources file. Disabled sources are returned too."""
    path = config_dir / SOURCES_FILE
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        raise SourcesError(path, ["the file is not UTF-8 text"]) from None
    except OSError as error:
        raise SourcesError(path, [f"cannot read the file: {error.strerror}"]) from None

    # from None below: the original errors quote the file, and a feed URL can carry a token.
    try:
        data = safe_yaml.parse(text)
    except safe_yaml.YamlError as error:
        raise SourcesError(path, [str(error)]) from None
    try:
        sources = _SOURCES.validate_python(data)
    except ValidationError as error:
        raise SourcesError(path, _describe_validation_error(error, data)) from None

    problems = []
    first_use: dict[str, int] = {}
    asks_one_by_one: int | None = None
    for number, source in enumerate(sources, start=1):
        if source.id in first_use:
            problems.append(
                f"source {number} ({source.id}) id: already used by source {first_use[source.id]}"
            )
        first_use.setdefault(source.id, number)
        if source.adapter == LOOKUP_ADAPTER:
            if asks_one_by_one is not None:
                problems.append(
                    f"source {number} ({source.id}) adapter: {LOOKUP_ADAPTER} is already the "
                    f"adapter of source {asks_one_by_one}"
                )
            asks_one_by_one = asks_one_by_one or number
    if problems:
        raise SourcesError(path, problems)
    return tuple(sources)


_SOURCES = TypeAdapter(list[Source])
_SOURCE_ID = TypeAdapter(SourceId)


# Pydantic's wording, where it would puzzle someone editing a YAML file.
_MESSAGES = {
    "list_type": "the file should be a list of sources",
    "model_type": "a source should be a set of keys, such as id and url",
    "extra_forbidden": "unknown key",
    "missing": "required",
    "string_pattern_mismatch": "use lower-case letters, digits and single hyphens",
}


def _describe_validation_error(error: ValidationError, data: object) -> list[str]:
    problems = []
    for problem in error.errors(include_input=False, include_url=False, include_context=False):
        message = _MESSAGES.get(problem["type"], problem["msg"])
        match problem["loc"]:
            case (int(index), *field):
                where = " ".join([_name_entry(data, index), *map(str, field)])
                problems.append(f"{where}: {message}")
            case _:
                problems.append(message)
    return problems


def _name_entry(data: object, index: int) -> str:
    """Its position, and its id when that is safe to repeat."""
    name = f"source {index + 1}"
    entry = data[index] if isinstance(data, list) else None
    entry_id = entry.get("id") if isinstance(entry, dict) else None
    try:
        return f"{name} ({_SOURCE_ID.validate_python(entry_id, strict=True)})"
    except ValidationError:
        return name
