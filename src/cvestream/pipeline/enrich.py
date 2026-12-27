"""LLM enrichment policy and port (story 6.3, FR-32; story 6.5, FR-33 extended).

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
from cvestream.domain.identity import alias_sort_key
from cvestream.domain.model import Vulnerability
from cvestream.domain.publication import PublicationDecision, member_order_key
from cvestream.pipeline.render import shown_description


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
    # Priority sort key: (not known-exploited, -band_rank, natural primary ID).
    sort_key: tuple[int, int, tuple[int, int, str]]


@dataclass(frozen=True, slots=True)
class GroupCandidate:
    """One group of decisions that may need a group-level summary (story 6.5).

    Members are ordered by `member_order_key` (band descending, then primary
    ID natural order), the same order the renderer uses.
    """

    group_guid: str
    # (vulnerability_id, decision, vulnerability) per member, in member order.
    members: tuple[tuple[int, PublicationDecision, Vulnerability], ...]
    # The first matched product entry's summary mode override, if any.
    entry_summary: SummaryMode | None
    # Priority sort key: (1, -band_rank of the most severe member, natural
    # primary ID of the first member). Groups sort after known-exploited
    # single items (group members are never known-exploited).
    sort_key: tuple[int, int, tuple[int, int, str]]


def group_summary_text(
    members: Sequence[tuple[int, PublicationDecision, Vulnerability]],
) -> str:
    """The input text for a group summary request (story 6.5, AC 3).

    The concatenation of each member's shown description (whitespace-collapsed,
    from `shown_description()`), separated by `\\n\\n`, in member order.
    Members with an empty shown description are skipped. Returns `""` when no
    member has a description (no request is made then).
    """
    parts = [
        shown
        for _, _, vulnerability in members
        if (shown := shown_description(vulnerability))
    ]
    return "\n\n".join(parts)


def effective_summary_mode(
    entry_summary: SummaryMode | None, default: SummaryMode
) -> SummaryMode:
    """The entry's `summary` override, else the global `llm.summary`."""
    return entry_summary if entry_summary is not None else default


def needs_summary(mode: SummaryMode, shown: str, description_max_chars: int) -> bool:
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
) -> tuple[list[EnrichmentCandidate], list[GroupCandidate]]:
    """Filter and prioritise the decisions that may need enrichment.

    Returns `(single_candidates, group_candidates)` (story 6.5).

    Single candidates: single items (not group members) with a non-empty
    shown description. Group members are never enriched individually.

    Group candidates (story 6.5): one per distinct `group_guid`, carrying the
    group's members in `member_order_key` order. A group is a candidate when
    at least one member has a non-empty shown description and the effective
    summary mode asks for one.
    """
    candidates: list[EnrichmentCandidate] = []
    # Group members by group_guid, preserving member order.
    groups: dict[str, list[tuple[int, PublicationDecision, Vulnerability]]] = {}
    group_entry_summary: dict[str, SummaryMode | None] = {}
    for vulnerability_id, decision, group_guid, vulnerability, entry_summary in planned:
        if group_guid is not None:
            groups.setdefault(group_guid, []).append(
                (vulnerability_id, decision, vulnerability)
            )
            if group_guid not in group_entry_summary:
                group_entry_summary[group_guid] = entry_summary
            continue  # group members are not enriched individually
        shown = shown_description(vulnerability)
        if not shown:
            continue
        mode = effective_summary_mode(entry_summary, default_summary)
        needs_classify = classify and decision.impact.code is None
        want_summary = needs_summary(mode, shown, description_max_chars)
        if not needs_classify and not want_summary:
            continue
        # Priority: known-exploited first, then band descending, then
        # primary ID in natural order (CVE-2026-9999 before CVE-2026-10000).
        band_rank = decision.band.rank
        sort_key = (
            0 if decision.is_known_exploited else 1,
            -band_rank,
            alias_sort_key(decision.primary_id),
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

    # Build group candidates (story 6.5).
    group_candidates: list[GroupCandidate] = []
    for group_guid, members in groups.items():
        # Order members by member_order_key (band descending, then primary ID).
        ordered = sorted(
            members,
            key=lambda m: member_order_key(m[1].band, m[1].primary_id),
        )
        text = group_summary_text(ordered)
        if not text:
            continue  # no member has a description: no request
        entry_summary = group_entry_summary[group_guid]
        mode = effective_summary_mode(entry_summary, default_summary)
        if not needs_summary(mode, text, description_max_chars):
            continue
        first_decision = ordered[0][1]
        sort_key = (
            1,  # groups sort after known-exploited single items
            -first_decision.band.rank,
            alias_sort_key(first_decision.primary_id),
        )
        group_candidates.append(
            GroupCandidate(
                group_guid=group_guid,
                members=tuple(ordered),
                entry_summary=entry_summary,
                sort_key=sort_key,
            )
        )
    group_candidates.sort(key=lambda c: c.sort_key)
    return candidates, group_candidates


def build_requests(
    candidates: Sequence[EnrichmentCandidate],
    group_candidates: Sequence[GroupCandidate],
    *,
    default_summary: SummaryMode,
    classify: bool,
    description_max_chars: int,
    find_verdict: Callable[[int, LlmTask, str], StoredVerdict | None],
    find_group_verdict: Callable[[str, LlmTask], StoredVerdict | None],
) -> list[EnrichmentRequest]:
    """Build the deduplicated, priority-ordered list of completion requests.

    For each single candidate, in priority order (known-exploited first, band
    descending, primary ID; classify before summary for one item):
    1. classify when the policy allows it and the deterministic code is None
    2. summary when the effective mode asks for one
    3. skip when a stored verdict exists (AC 7, AC 14)
    4. deduplicate on (task, input_hash), keeping the first

    Group candidates (story 6.5) are interleaved by the same priority order:
    one GROUP_SUMMARY request per group, subject to the same rules (effective
    mode asks for one, no stored verdict for the group's input hash).
    """
    requests: list[EnrichmentRequest] = []
    seen: set[tuple[LlmTask, str]] = set()

    # Merge single and group candidates by priority order.
    all_candidates: list[
        tuple[
            tuple[int, int, tuple[int, int, str]], EnrichmentCandidate | GroupCandidate
        ]
    ] = [(c.sort_key, c) for c in candidates] + [
        (c.sort_key, c) for c in group_candidates
    ]
    all_candidates.sort(key=lambda item: item[0])

    for _, candidate in all_candidates:
        if isinstance(candidate, GroupCandidate):
            text = group_summary_text(candidate.members)
            if not text:
                continue
            ih = input_hash(text)
            key = (LlmTask.GROUP_SUMMARY, ih)
            if key in seen:
                continue
            # Look for a stored verdict by group_guid; found → no request
            # (story 6.5, AC 6, AC 9).
            if (
                find_group_verdict(candidate.group_guid, LlmTask.GROUP_SUMMARY)
                is not None
            ):
                continue
            seen.add(key)
            requests.append(
                EnrichmentRequest(task=LlmTask.GROUP_SUMMARY, input_hash=ih, text=text)
            )
        else:
            # Single-item candidate.
            shown = shown_description(candidate.vulnerability)
            if not shown:
                continue
            ih = input_hash(shown)
            mode = effective_summary_mode(candidate.entry_summary, default_summary)
            # classify before summary for one item (AC 5).
            tasks: list[LlmTask] = []
            if classify and candidate.decision.impact.code is None:
                tasks.append(LlmTask.CLASSIFY)
            if needs_summary(mode, shown, description_max_chars):
                tasks.append(LlmTask.SUMMARY)
            for task in tasks:
                key = (task, ih)
                if key in seen:
                    continue
                # Look for a stored verdict; found → no request (AC 7). The key
                # stays open: another vulnerability with the same text but no
                # verdict of its own must still get a request (verdicts are per
                # vulnerability).
                if find_verdict(candidate.vulnerability_id, task, ih) is not None:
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


def resolve_group_answer(
    group_guid: str,
    ih: str,
    *,
    find_group_verdict: Callable[[str, LlmTask], StoredVerdict | None],
    run_answers: Mapping[tuple[LlmTask, str], Answer],
) -> tuple[Answer | None, StoredVerdict | None]:
    """Resolve the group summary answer for (group_guid, input hash) (story 6.5).

    Lookup order (AC 9, AC 14):
    1. a verdict already referenced by any member's publication (frozen once
       published), found by group_guid
    2. the exact key in llm_verdict by (task, group_guid) (lowest id wins)
    3. the run's answers from the enricher, by (task, input_hash)
    4. None

    Returns (answer, stored_verdict): the answer to apply and the stored
    verdict row to reference from every member's publication.
    """
    verdict = find_group_verdict(group_guid, LlmTask.GROUP_SUMMARY)
    if verdict is not None:
        return Answer(output=verdict.output, is_accepted=verdict.is_accepted), verdict
    answer = run_answers.get((LlmTask.GROUP_SUMMARY, ih))
    return answer, None
