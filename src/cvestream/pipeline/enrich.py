"""LLM enrichment policy and port (story 6.3, FR-32).

The pipeline never imports `cvestream.llm`: it calls the injected `Enricher`
port after the preview pass has rolled back and before `State.transaction()`
opens. This module holds the port, the request builder (which decisions need
which completions) and the verdict resolver (lookup order).
"""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Protocol

from cvestream.domain.endpoint import SummaryMode
from cvestream.domain.enrichment import (
    Answer,
    EnrichmentRequest,
    LlmTask,
    StoredVerdict,
    input_hash,
)
from cvestream.domain.model import Vulnerability
from cvestream.domain.publication import PublicationDecision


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


@dataclass(frozen=True, slots=True)
class EnrichmentCandidate:
    """One decision that may need enrichment, with its context."""

    vulnerability_id: int
    decision: PublicationDecision
    group_guid: str | None
    vulnerability: Vulnerability
    # The first matched product entry's summary mode override, if any.
    entry_summary: SummaryMode | None
    # Priority sort key: (not known-exploited, -band_rank, primary_id).
    sort_key: tuple[int, int, str]


def _shown_description(vulnerability: Vulnerability) -> str:
    """The description the reader sees, collapsed to one line; "" when none.

    Same rule as `render._shown_description`: whitespace collapsed, and a
    description that collapses to nothing counts as no description.
    """
    if not vulnerability.descriptions:
        return ""
    return " ".join(vulnerability.descriptions[0].value.split())


def _effective_summary_mode(
    entry_summary: SummaryMode | None, default: SummaryMode
) -> SummaryMode:
    """The entry's `summary` override, else the global `llm.summary`."""
    return entry_summary if entry_summary is not None else default


def _needs_summary(mode: SummaryMode, shown: str, description_max_chars: int) -> bool:
    """Whether the effective mode asks for a summary (AC 10)."""
    if mode is SummaryMode.OFF:
        return False
    if mode is SummaryMode.ALWAYS:
        return True
    # on_overflow: only when the shown description exceeds the limit.
    return len(shown) > description_max_chars


def build_candidates(
    planned: Sequence[
        tuple[int, PublicationDecision, str | None, Vulnerability, SummaryMode | None]
    ],
    *,
    default_summary: SummaryMode,
    classify: bool,
    description_max_chars: int,
) -> list[EnrichmentCandidate]:
    """Filter and prioritise the decisions that may need enrichment.

    Only single items (not group members) with a non-empty shown description
    are candidates. Group members are excluded: their body shows neither a
    description nor a code (open question 2 decided 2026-12-26: group-level
    summaries are a separate concern).
    """
    candidates: list[EnrichmentCandidate] = []
    for vulnerability_id, decision, group_guid, vulnerability, entry_summary in planned:
        if group_guid is not None:
            continue  # group members are not enriched individually
        shown = _shown_description(vulnerability)
        if not shown:
            continue
        mode = _effective_summary_mode(entry_summary, default_summary)
        needs_classify = classify and decision.impact.code is None
        needs_summary = _needs_summary(mode, shown, description_max_chars)
        if not needs_classify and not needs_summary:
            continue
        # Priority: known-exploited first, then band descending, then primary ID.
        band_rank = decision.band.rank
        sort_key = (
            0 if decision.is_known_exploited else 1,
            -band_rank,
            decision.primary_id,
        )
        candidates.append(
            EnrichmentCandidate(
                vulnerability_id=vulnerability_id,
                decision=decision,
                group_guid=group_guid,
                vulnerability=vulnerability,
                entry_summary=entry_summary,
                sort_key=sort_key,
            )
        )
    candidates.sort(key=lambda c: c.sort_key)
    return candidates


def build_requests(
    candidates: Sequence[EnrichmentCandidate],
    *,
    default_summary: SummaryMode,
    classify: bool,
    description_max_chars: int,
    find_verdict: Callable[[int, LlmTask, str], StoredVerdict | None],
) -> list[EnrichmentRequest]:
    """Build the deduplicated, priority-ordered list of completion requests.

    For each candidate, in priority order (known-exploited first, band
    descending, primary ID; classify before summary for one item):
    1. classify when the policy allows it and the deterministic code is None
    2. summary when the effective mode asks for one
    3. skip when a stored verdict exists (AC 7, AC 14)
    4. deduplicate on (task, input_hash), keeping the first
    """
    requests: list[EnrichmentRequest] = []
    seen: set[tuple[LlmTask, str]] = set()
    for candidate in candidates:
        shown = _shown_description(candidate.vulnerability)
        if not shown:
            continue
        ih = input_hash(shown)
        mode = _effective_summary_mode(candidate.entry_summary, default_summary)
        # classify before summary for one item (AC 5).
        tasks: list[LlmTask] = []
        if classify and candidate.decision.impact.code is None:
            tasks.append(LlmTask.CLASSIFY)
        if _needs_summary(mode, shown, description_max_chars):
            tasks.append(LlmTask.SUMMARY)
        for task in tasks:
            key = (task, ih)
            if key in seen:
                continue
            # Look for a stored verdict; found → no request (AC 7).
            if find_verdict(candidate.vulnerability_id, task, ih) is not None:
                seen.add(key)
                continue
            seen.add(key)
            requests.append(EnrichmentRequest(task=task, input_hash=ih, text=shown))
    return requests


def resolve_answer(
    vulnerability_id: int,
    task: LlmTask,
    ih: str,
    *,
    find_verdict: Callable[[int, LlmTask, str], StoredVerdict | None],
    run_answers: Mapping[tuple[LlmTask, str], Answer],
) -> tuple[Answer | None, StoredVerdict | None]:
    """Resolve the answer for (task, vulnerability, input hash).

    Lookup order (AC 14):
    1. a verdict already referenced by a publication (frozen once published)
    2. the exact key in llm_verdict (lowest id wins)
    3. the run's answers from the enricher
    4. None

    Returns (answer, stored_verict): the answer to apply and the stored verdict
    row to reference from the publication (None for run answers not yet stored).
    """
    verdict = find_verdict(vulnerability_id, task, ih)
    if verdict is not None:
        return Answer(output=verdict.output, is_accepted=verdict.is_accepted), verdict
    answer = run_answers.get((task, ih))
    return answer, None
