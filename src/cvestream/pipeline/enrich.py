"""LLM enrichment policy and port (story 6.3, FR-32).

The pipeline never imports `cvestream.llm`: it calls the injected `Enricher`
port after the preview pass has rolled back and before `State.transaction()`
opens. This module holds the port, the request builder (which decisions need
which completions) and the verdict resolver (lookup order).
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Protocol

from cvestream.domain.endpoint import SummaryMode
from cvestream.domain.enrichment import Answer, EnrichmentRequest, LlmTask


@dataclass(frozen=True, slots=True)
class EnrichmentResult:
    """What one enrichment phase produced."""

    answers: Mapping[tuple[LlmTask, str], Answer]
    calls: int = 0  # completions sent, retries not counted
    failures: int = 0  # sent, no usable answer (AC 4, AC 6)
    budget_exhausted: int = 0  # requests never sent for lack of budget


class Enricher(Protocol):
    """The port the pipeline calls; implemented by `app/enricher.py`."""

    @property
    def model(self) -> str: ...

    def prompt_version(self, task: LlmTask) -> int: ...

    def enrich(self, requests: Sequence[EnrichmentRequest]) -> EnrichmentResult: ...


@dataclass(frozen=True, slots=True)
class Enrichment:
    """The enrichment configuration for one run; `None` on `run()` = LLM off."""

    enricher: Enricher
    summary: SummaryMode
    classify: bool


# Sentinel: no enrichment configured (LLM off).
NO_ENRICHMENT: None = None
