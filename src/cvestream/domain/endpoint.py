"""A team's channel: the product list and rules vulnerabilities are matched against.

No token lives here: the token to endpoint map belongs to the config snapshot,
which keeps secrets out of domain objects, their `repr()` and the logs.
"""

from dataclasses import dataclass
from enum import StrEnum

from packaging.version import Version


class SummaryMode(StrEnum):
    """When an AI summary is asked for (story 6.3, FR-33)."""

    OFF = "off"
    ON_OVERFLOW = "on_overflow"
    ALWAYS = "always"


@dataclass(frozen=True, slots=True)
class ProductEntry:
    name: str
    aliases: tuple[str, ...] = ()
    # Same field name as the config contract (`exclude[]`).
    exclude: tuple[str, ...] = ()
    # Already parsed by `version.parse_version` at the boundary.
    min_version: Version | None = None
    # False: structured affected-product data only, never the description.
    match_description: bool = True
    # True: the whole affected-product name must equal the name or an alias;
    # vendor names and the description are never used.
    exact: bool = False
    # AI summary mode (story 6.3); None = inherit from llm.summary.
    summary: SummaryMode | None = None


@dataclass(frozen=True, slots=True)
class Rules:
    min_cvss: float | None = None
    kev_only: bool = False
    # Unscored means max_score() is None; known-exploited is exempt.
    require_score: bool = False
    # Group a same-product burst of one run into one feed item (story 5.2).
    group_by_product: bool = False
    # A vulnerability with a `cert_eu` record is exempt from `require_score`
    # (story 6.1, FR-29).
    cert_eu_early_warning: bool = False


@dataclass(frozen=True, slots=True)
class Endpoint:
    # Slug `[a-z0-9-]{1,40}`, validated by config.
    id: str
    name: str
    products: tuple[ProductEntry, ...]
    rules: Rules = Rules()
    # Ignored by the matcher: the pipeline skips disabled endpoints.
    enabled: bool = True
    # AI summary mode for the whole endpoint (story 6.3); None inherits
    # llm.summary from the settings. A product entry's own summary wins.
    summary: SummaryMode | None = None
