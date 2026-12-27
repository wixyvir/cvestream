"""Value types for LLM enrichment (story 6.3, FR-32).

Pure: stdlib only (`tests/unit/domain/test_purity.py` checks it). These types
are shared by `state`, `llm`, `pipeline` and `app`, which may not import each
other freely, so they live in `domain`.
"""

import hashlib
from dataclasses import dataclass
from enum import StrEnum


class LlmTask(StrEnum):
    """The enrichment tasks (story 6.3, story 6.5)."""

    CLASSIFY = "classify"
    SUMMARY = "summary"
    GROUP_SUMMARY = "group_summary"


def input_hash(text: str) -> str:
    """SHA-256 hex of the UTF-8 text. The text is the shown description."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class EnrichmentRequest:
    """One completion to request from the LLM."""

    task: LlmTask
    input_hash: str
    text: str


@dataclass(frozen=True, slots=True)
class Answer:
    """The result of one completion.

    `output` is the accepted value, or the rejected text when `is_accepted`
    is false (stored for the audit trail, never applied). `None` with
    `is_accepted=True` is the classify "NONE" (no code). `is_accepted=False`
    means the answer was well-formed but broke a content rule: stored, not
    asked again. `rule` names the content rule that rejected it.
    """

    output: str | None
    is_accepted: bool
    rule: str | None = None


@dataclass(frozen=True, slots=True)
class StoredVerdict:
    """A verdict row from `llm_verdict`."""

    id: int
    task: LlmTask
    input_hash: str
    prompt_version: int
    model: str
    output: str | None
    is_accepted: bool
    # Group item GUID (story 6.5); None for single-item verdicts.
    group_guid: str | None = None
