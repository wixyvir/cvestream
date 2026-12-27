"""The LLM enricher on the daemon's event loop (story 6.3, AC 6, AC 8).

`LoopEnricher` implements the `Enricher` port from `pipeline/enrich.py`. It is
built on the asyncio event loop and called from the pipeline thread (which runs
in `asyncio.to_thread`). The pipeline thread blocks on
`asyncio.run_coroutine_threadsafe(...).result()`; the event loop runs the HTTP
calls concurrently.

Bounds (AC 6):
- One completion, retries included, takes at most `llm.timeout`.
- At most `LLM_CONCURRENCY` completions at a time.
- The whole phase ends at the first of: all done, `LLM_PHASE_TIMEOUT` seconds,
  or the runtime's `stop` event set (shutdown).
- Fail-open: any unexpected error is logged with `exc_info` and gives an empty
  result. The pipeline never sees an exception from here.
"""

import asyncio
import time
from collections.abc import Sequence
from typing import Any

import structlog

from cvestream.domain.enrichment import Answer, EnrichmentRequest, LlmTask
from cvestream.llm.client import LlmClient, LlmError
from cvestream.llm.tasks import TASKS
from cvestream.pipeline.enrich import EnrichmentResult

log = structlog.get_logger()

LLM_CONCURRENCY = 4
LLM_PHASE_TIMEOUT = 300.0  # seconds, the whole phase cap (AC 6)


class LoopEnricher:
    """The `Enricher` port, implemented on the daemon's event loop."""

    def __init__(
        self,
        client: LlmClient,
        *,
        loop: asyncio.AbstractEventLoop,
        timeout: float,
        max_calls_per_run: int,
        stop: asyncio.Event,
        model: str,
    ) -> None:
        self._client = client
        self._loop = loop
        self._timeout = timeout
        self._max_calls = max_calls_per_run
        self._stop = stop
        self._model = model

    @property
    def model(self) -> str:
        return self._model

    def prompt_version(self, task: LlmTask) -> int:
        return TASKS[task].prompt_version

    def enrich(self, requests: Sequence[EnrichmentRequest]) -> EnrichmentResult:
        """Run the requests on the event loop; never raises (fail-open).

        Called from the pipeline thread. Blocks until the phase ends (all
        done, phase timeout, or stop set). Unexpected errors are logged and
        give an empty result.
        """
        try:
            # Cut to the budget: at most max_calls_per_run completions.
            budgeted = list(requests[: self._max_calls])
            budget_exhausted = len(requests) - len(budgeted)
            if not budgeted:
                return EnrichmentResult(answers={}, budget_exhausted=budget_exhausted)
            future = asyncio.run_coroutine_threadsafe(
                self._run_all(budgeted), self._loop
            )
            result = future.result()
            return EnrichmentResult(
                answers=result["answers"],
                calls=result["calls"],
                failures=result["failures"],
                budget_exhausted=budget_exhausted,
            )
        except Exception:
            # Fail-open: never raise out of the pipeline (BLE001: supervisor).
            log.error(
                "llm.failed",
                task="phase",
                error_type="EnricherError",
                exc_info=True,
            )
            return EnrichmentResult(answers={})

    async def _run_all(self, requests: Sequence[EnrichmentRequest]) -> dict[str, Any]:
        """Run all requests concurrently on the event loop.

        At most `LLM_CONCURRENCY` at a time, each under `asyncio.timeout`.
        The whole phase ends at the first of: all done, `LLM_PHASE_TIMEOUT`,
        or `stop` set. Answers that arrived are kept.
        """
        answers: dict[tuple[LlmTask, str], Answer] = {}
        calls = 0
        failures = 0
        semaphore = asyncio.Semaphore(LLM_CONCURRENCY)
        phase_deadline = time.monotonic() + LLM_PHASE_TIMEOUT

        async def _one(request: EnrichmentRequest) -> None:
            nonlocal calls, failures
            started = False
            try:
                async with semaphore:
                    if self._stop.is_set() or time.monotonic() > phase_deadline:
                        return
                    started = True
                    calls += 1
                    spec = TASKS[request.task]
                    try:
                        async with asyncio.timeout(self._timeout):
                            content = await self._client.complete(
                                request.task,
                                spec.system_prompt,
                                request.text,
                            )
                        answer = spec.validate(content)
                        answers[(request.task, request.input_hash)] = answer
                        if not answer.is_accepted:
                            # Logged once, here, with the rule that matched.
                            log.warning(
                                "llm.rejected",
                                task=request.task.value,
                                reason=answer.rule or "content_rule",
                            )
                    except (TimeoutError, LlmError) as exc:
                        failures += 1
                        log.warning(
                            "llm.failed",
                            task=request.task.value,
                            error_type=type(exc).__name__,
                        )
                    except Exception:
                        failures += 1
                        log.error(
                            "llm.failed",
                            task=request.task.value,
                            error_type="UnexpectedError",
                            exc_info=True,
                        )
            except asyncio.CancelledError:
                # Cut by the phase cap or shutdown after it started: a
                # failure, or a slow provider looks healthy in cycle.summary.
                if started:
                    failures += 1
                    log.warning(
                        "llm.failed",
                        task=request.task.value,
                        error_type="CancelledError",
                    )
                raise

        tasks = [asyncio.create_task(_one(r)) for r in requests]
        # Wait for the first of: every completion done, the phase timeout,
        # or stop set. `stop_waiter` only finishes on shutdown, so it must
        # not be in an ALL_COMPLETED wait: that would hold the phase until
        # the cap even when every completion has already returned.
        all_done = asyncio.gather(*tasks, return_exceptions=True)
        stop_waiter = asyncio.create_task(self._stop.wait())
        await asyncio.wait(
            {all_done, stop_waiter},
            timeout=max(0.0, phase_deadline - time.monotonic()),
            return_when=asyncio.FIRST_COMPLETED,
        )
        # Cancel whatever is still running (phase timeout or stop fired).
        for task in tasks:
            if not task.done():
                task.cancel()
        stop_waiter.cancel()
        await asyncio.gather(*tasks, stop_waiter, return_exceptions=True)
        return {"answers": answers, "calls": calls, "failures": failures}
