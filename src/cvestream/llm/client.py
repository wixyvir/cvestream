"""LLM client: one OpenAI-compatible chat completion over `cvestream.http`.

Fail-open: every failure raises `LlmError` (or a subclass), which the caller
turns into `None`. Neither the API key, the prompt nor the answer is logged.
"""

import json
from typing import Any

import structlog
from pydantic import BaseModel, ConfigDict, ValidationError

from cvestream.domain.enrichment import LlmTask
from cvestream.errors import CvestreamError
from cvestream.http import HttpClient, HttpError

log = structlog.get_logger()

# The user message is the description only, cut to this many characters.
# The input hash covers the full text, not the cut one.
MAX_INPUT_CHARS = 8000
# Response body limit: a completion answer is small.
MAX_RESPONSE_BYTES = 1024 * 1024


class LlmError(CvestreamError):
    """An LLM call failed; the caller turns it into `None` (fail-open)."""


class LlmTransportError(LlmError):
    """The HTTP call failed (timeout, connection, 4xx/5xx after retries)."""


class LlmResponseError(LlmError):
    """The response body is not a usable chat completion."""


class _Message(BaseModel):
    model_config = ConfigDict(extra="ignore")

    content: str | None = None


class _Choice(BaseModel):
    model_config = ConfigDict(extra="ignore")

    message: _Message | None = None
    finish_reason: str | None = None


class _CompletionResponse(BaseModel):
    model_config = ConfigDict(extra="ignore")

    choices: list[_Choice] = []


class LlmClient:
    """One OpenAI-compatible provider, reached through `cvestream.http`."""

    def __init__(
        self,
        http: HttpClient,
        *,
        base_url: str,
        model: str,
        api_key: str | None = None,
        timeout: float | None = None,
    ) -> None:
        self._http = http
        self._url = f"{base_url.rstrip('/')}/chat/completions"
        self._model = model
        # Per-request read timeout in seconds (llm.timeout); None keeps the
        # HTTP client's default. httpx stays in cvestream.http.
        self._timeout = timeout
        self._headers: dict[str, str] = {}
        if api_key is not None:
            self._headers["Authorization"] = f"Bearer {api_key}"

    async def complete(
        self,
        task: LlmTask,
        system_prompt: str,
        user_text: str,
    ) -> str:
        """One chat completion; returns the raw content string.

        Raises `LlmError` on any failure (fail-open: the caller catches it).
        """
        payload: dict[str, Any] = {
            "model": self._model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_text[:MAX_INPUT_CHARS]},
            ],
            "temperature": 0,
            "max_tokens": 300,
            "response_format": {"type": "json_object"},
        }
        try:
            body = await self._http.post_json(
                self._url,
                payload,
                headers=self._headers,
                max_bytes=MAX_RESPONSE_BYTES,
                timeout=self._timeout,
            )
        except HttpError as exc:
            raise LlmTransportError(f"llm {task.value}: {type(exc).__name__}") from exc
        return _parse_content(body, task)


def _parse_content(body: bytes, task: LlmTask) -> str:
    """Extract `choices[0].message.content` as a string from the response."""
    try:
        raw = json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise LlmResponseError(f"llm {task.value}: invalid JSON") from exc
    try:
        response = _CompletionResponse.model_validate(raw)
    except ValidationError as exc:
        raise LlmResponseError(f"llm {task.value}: schema mismatch") from exc
    if not response.choices:
        raise LlmResponseError(f"llm {task.value}: no choices")
    choice = response.choices[0]
    if choice.finish_reason == "length":
        raise LlmResponseError(f"llm {task.value}: finish_reason=length")
    if choice.message is None or choice.message.content is None:
        raise LlmResponseError(f"llm {task.value}: no message content")
    if not isinstance(choice.message.content, str):
        raise LlmResponseError(f"llm {task.value}: content is not a string")
    return choice.message.content
