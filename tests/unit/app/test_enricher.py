"""Unit tests for LoopEnricher, the Enricher port on the event loop (AC 6)."""

import asyncio
import threading
import time
from collections.abc import Awaitable, Callable, Iterator

import pytest
from structlog.testing import capture_logs

from cvestream.app import enricher as enricher_module
from cvestream.app.enricher import LoopEnricher
from cvestream.domain.enrichment import EnrichmentRequest, LlmTask
from cvestream.llm.client import LlmClient, LlmResponseError

Handler = Callable[[LlmTask, str], Awaitable[str]]


class _FakeClient(LlmClient):
    """A LlmClient whose completions come from a handler; no HTTP."""

    def __init__(self, handler: Handler) -> None:
        # Deliberately no super().__init__: complete() is overridden.
        self._handler = handler

    async def complete(self, task: LlmTask, system_prompt: str, user_text: str) -> str:
        return await self._handler(task, user_text)


class _LoopThread:
    """An asyncio event loop running in a background thread."""

    def __init__(self) -> None:
        self.loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self.loop.call_soon_threadsafe(self.loop.stop)
        self._thread.join(timeout=5)
        self.loop.close()


@pytest.fixture
def loop() -> Iterator[asyncio.AbstractEventLoop]:
    holder = _LoopThread()
    yield holder.loop
    holder.close()


def _request(task: LlmTask = LlmTask.SUMMARY, ih: str = "h1") -> EnrichmentRequest:
    return EnrichmentRequest(task=task, input_hash=ih, text="A flaw")


def _enricher(
    loop: asyncio.AbstractEventLoop,
    handler: Handler,
    *,
    timeout: float = 5.0,
    max_calls: int = 50,
    stop: asyncio.Event | None = None,
) -> LoopEnricher:
    return LoopEnricher(
        _FakeClient(handler),
        loop=loop,
        timeout=timeout,
        max_calls_per_run=max_calls,
        stop=stop if stop is not None else asyncio.Event(),
        model="m",
    )


async def _ok(task: LlmTask, text: str) -> str:
    return '{"summary": "Plain words"}'


def test_phase_returns_promptly_when_every_completion_is_done(
    loop: asyncio.AbstractEventLoop, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The phase must not wait for the cap once all completions returned.
    monkeypatch.setattr(enricher_module, "LLM_PHASE_TIMEOUT", 30.0)
    enricher = _enricher(loop, _ok)
    started = time.monotonic()
    result = enricher.enrich([_request()])
    elapsed = time.monotonic() - started
    assert elapsed < 10
    assert result.calls == 1
    assert result.failures == 0
    answer = result.answers[(LlmTask.SUMMARY, "h1")]
    assert answer.is_accepted
    assert answer.output == "Plain words"


def test_stop_ends_a_hanging_call_at_once(
    loop: asyncio.AbstractEventLoop, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(enricher_module, "LLM_PHASE_TIMEOUT", 60.0)

    async def hanging(task: LlmTask, text: str) -> str:
        await asyncio.sleep(60)
        return "{}"

    stop = asyncio.Event()
    enricher = _enricher(loop, hanging, stop=stop)
    # asyncio.Event.set() is not thread-safe: schedule it on the loop.
    timer = threading.Timer(0.2, lambda: loop.call_soon_threadsafe(stop.set))
    timer.start()
    started = time.monotonic()
    result = enricher.enrich([_request()])
    timer.cancel()
    elapsed = time.monotonic() - started
    assert elapsed < 10
    # The cut call counts as a failure, not as a healthy call.
    assert result.calls == 1
    assert result.failures == 1
    assert result.answers == {}


def test_phase_cap_cuts_a_hanging_call_and_counts_it(
    loop: asyncio.AbstractEventLoop, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(enricher_module, "LLM_PHASE_TIMEOUT", 0.5)

    async def hanging(task: LlmTask, text: str) -> str:
        await asyncio.sleep(60)
        return "{}"

    enricher = _enricher(loop, hanging)
    started = time.monotonic()
    result = enricher.enrich([_request()])
    elapsed = time.monotonic() - started
    assert elapsed < 10
    assert result.calls == 1
    assert result.failures == 1


def test_budget_cuts_the_requests_and_counts_them(
    loop: asyncio.AbstractEventLoop,
) -> None:
    enricher = _enricher(loop, _ok, max_calls=1)
    result = enricher.enrich([_request(ih="h1"), _request(ih="h2")])
    assert result.calls == 1
    assert result.budget_exhausted == 1
    assert set(result.answers) == {(LlmTask.SUMMARY, "h1")}


def test_client_error_is_a_failure_and_never_raises(
    loop: asyncio.AbstractEventLoop,
) -> None:
    async def failing(task: LlmTask, text: str) -> str:
        raise LlmResponseError("llm summary: invalid JSON")

    enricher = _enricher(loop, failing)
    with capture_logs() as logs:
        result = enricher.enrich([_request()])
    assert result.calls == 1
    assert result.failures == 1
    assert result.answers == {}
    failed = [e for e in logs if e["event"] == "llm.failed"]
    assert len(failed) == 1
    assert failed[0]["error_type"] == "LlmResponseError"


def test_malformed_answer_is_a_failure_nothing_is_kept(
    loop: asyncio.AbstractEventLoop,
) -> None:
    async def malformed(task: LlmTask, text: str) -> str:
        return "not json"

    enricher = _enricher(loop, malformed)
    result = enricher.enrich([_request()])
    # AC 4: a failure, nothing stored, nothing raised out of the pipeline.
    assert result.failures == 1
    assert result.answers == {}


def test_rejection_is_logged_once_with_the_rule_name(
    loop: asyncio.AbstractEventLoop,
) -> None:
    async def rejected(task: LlmTask, text: str) -> str:
        return '{"summary": "See https://example.com"}'

    enricher = _enricher(loop, rejected)
    with capture_logs() as logs:
        result = enricher.enrich([_request()])
    answer = result.answers[(LlmTask.SUMMARY, "h1")]
    assert not answer.is_accepted
    assert answer.rule == "url"
    # The rejected text is kept for the audit trail.
    assert answer.output == "See https://example.com"
    rejected_logs = [e for e in logs if e["event"] == "llm.rejected"]
    assert len(rejected_logs) == 1
    assert rejected_logs[0]["reason"] == "url"


def test_unexpected_error_is_fail_open(
    loop: asyncio.AbstractEventLoop,
) -> None:
    async def broken(task: LlmTask, text: str) -> str:
        raise RuntimeError("boom")

    enricher = _enricher(loop, broken)
    with capture_logs() as logs:
        result = enricher.enrich([_request()])
    assert result.failures == 1
    assert result.answers == {}
    errors = [e for e in logs if e["event"] == "llm.failed"]
    assert errors[0]["error_type"] == "UnexpectedError"
    assert errors[0].get("exc_info") is True
