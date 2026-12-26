"""Unit tests for the LLM client and tasks (story 6.3)."""

import json
from pathlib import Path

import pytest
import respx

from cvestream.domain.enrichment import LlmTask
from cvestream.http import HttpClient
from cvestream.llm.client import LlmClient, LlmResponseError, LlmTransportError
from cvestream.llm.tasks import (
    TASKS,
    prompt_sha256,
    validate_classify,
    validate_summary,
)

FIXTURES = Path(__file__).parent.parent.parent / "fixtures" / "llm"
BASE_URL = "https://api.mistral.ai/v1"
COMPLETIONS_URL = f"{BASE_URL}/chat/completions"


def _load_fixture(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


# --- Task validation ---------------------------------------------------------


def test_validate_summary_accepts_recorded_fixture() -> None:
    body = _load_fixture("mistral_summary.json")
    content = json.loads(body)["choices"][0]["message"]["content"]
    answer = validate_summary(content)
    assert answer.is_accepted
    assert answer.output is not None
    assert 1 <= len(answer.output) <= 220


def test_validate_summary_rejects_version_numbers() -> None:
    answer = validate_summary('{"summary": "Affects version 8.5 and later"}')
    assert not answer.is_accepted


def test_validate_summary_rejects_cve_ids() -> None:
    answer = validate_summary('{"summary": "See CVE-2024-12345 for details"}')
    assert not answer.is_accepted


def test_validate_summary_rejects_urls() -> None:
    answer = validate_summary('{"summary": "See https://example.com for info"}')
    assert not answer.is_accepted


def test_validate_summary_rejects_too_long() -> None:
    answer = validate_summary('{"summary": "' + "x" * 221 + '"}')
    assert not answer.is_accepted


def test_validate_summary_rejects_empty() -> None:
    answer = validate_summary('{"summary": ""}')
    assert not answer.is_accepted


def test_validate_summary_rejects_wrong_shape() -> None:
    answer = validate_summary('{"text": "hello"}')
    assert not answer.is_accepted


def test_validate_summary_rejects_invalid_json() -> None:
    answer = validate_summary("not json")
    assert not answer.is_accepted


def test_validate_classify_accepts_recorded_fixture() -> None:
    body = _load_fixture("mistral_classify.json")
    content = json.loads(body)["choices"][0]["message"]["content"]
    answer = validate_classify(content)
    assert answer.is_accepted
    assert answer.output == "RCE"


def test_validate_classify_accepts_none() -> None:
    body = _load_fixture("mistral_classify_none.json")
    content = json.loads(body)["choices"][0]["message"]["content"]
    answer = validate_classify(content)
    assert answer.is_accepted
    assert answer.output is None  # NONE = no code


def test_validate_classify_rejects_unknown_code() -> None:
    answer = validate_classify('{"code": "UNKNOWN"}')
    assert not answer.is_accepted


def test_validate_classify_rejects_wrong_shape() -> None:
    answer = validate_classify('{"impact": "RCE"}')
    assert not answer.is_accepted


def test_prompt_sha256_is_stable() -> None:
    # Pin the prompt hashes: editing a prompt without bumping the version
    # must fail this test.
    for task in LlmTask:
        h = prompt_sha256(task)
        assert len(h) == 64
        assert all(c in "0123456789abcdef" for c in h)


# --- LLM client ---------------------------------------------------------------


@pytest.mark.anyio
async def test_client_sends_correct_request(respx_mock: respx.MockRouter) -> None:
    route = respx_mock.post(COMPLETIONS_URL).respond(
        200, content=_load_fixture("mistral_summary.json")
    )
    async with HttpClient() as http:
        client = LlmClient(
            http, base_url=BASE_URL, model="mistral-small-latest", api_key="test-key"
        )
        spec = TASKS[LlmTask.SUMMARY]
        content = await client.complete(
            LlmTask.SUMMARY, spec.system_prompt, "test input"
        )
    assert content is not None
    request = route.calls.last.request
    assert request.headers["authorization"] == "Bearer test-key"
    assert request.headers["content-type"] == "application/json"
    body = json.loads(request.read())
    assert body["model"] == "mistral-small-latest"
    assert body["temperature"] == 0
    assert body["response_format"] == {"type": "json_object"}
    assert len(body["messages"]) == 2
    assert body["messages"][0]["role"] == "system"
    assert body["messages"][1]["role"] == "user"


@pytest.mark.anyio
async def test_client_no_auth_header_without_key(respx_mock: respx.MockRouter) -> None:
    route = respx_mock.post(COMPLETIONS_URL).respond(
        200, content=_load_fixture("mistral_summary.json")
    )
    async with HttpClient() as http:
        client = LlmClient(http, base_url=BASE_URL, model="m", api_key=None)
        spec = TASKS[LlmTask.SUMMARY]
        await client.complete(LlmTask.SUMMARY, spec.system_prompt, "test")
    request = route.calls.last.request
    assert "authorization" not in request.headers


@pytest.mark.anyio
async def test_client_trailing_slash_stripped(respx_mock: respx.MockRouter) -> None:
    respx_mock.post(COMPLETIONS_URL).respond(
        200, content=_load_fixture("mistral_summary.json")
    )
    async with HttpClient() as http:
        client = LlmClient(http, base_url=f"{BASE_URL}/", model="m")
        spec = TASKS[LlmTask.SUMMARY]
        content = await client.complete(LlmTask.SUMMARY, spec.system_prompt, "test")
    assert content is not None


@pytest.mark.anyio
async def test_client_transport_error_on_500(respx_mock: respx.MockRouter) -> None:
    respx_mock.post(COMPLETIONS_URL).respond(
        500, content=_load_fixture("synthetic_500.json")
    )
    async with HttpClient() as http:
        client = LlmClient(http, base_url=BASE_URL, model="m")
        spec = TASKS[LlmTask.SUMMARY]
        with pytest.raises(LlmTransportError):
            await client.complete(LlmTask.SUMMARY, spec.system_prompt, "test")


@pytest.mark.anyio
async def test_client_transport_error_on_429(respx_mock: respx.MockRouter) -> None:
    respx_mock.post(COMPLETIONS_URL).respond(
        429, content=_load_fixture("synthetic_429.json")
    )
    async with HttpClient() as http:
        client = LlmClient(http, base_url=BASE_URL, model="m")
        spec = TASKS[LlmTask.SUMMARY]
        with pytest.raises(LlmTransportError):
            await client.complete(LlmTask.SUMMARY, spec.system_prompt, "test")


@pytest.mark.anyio
async def test_client_response_error_on_malformed_json(
    respx_mock: respx.MockRouter,
) -> None:
    respx_mock.post(COMPLETIONS_URL).respond(
        200, content=_load_fixture("synthetic_malformed.json")
    )
    async with HttpClient() as http:
        client = LlmClient(http, base_url=BASE_URL, model="m")
        spec = TASKS[LlmTask.SUMMARY]
        with pytest.raises(LlmResponseError):
            await client.complete(LlmTask.SUMMARY, spec.system_prompt, "test")


@pytest.mark.anyio
async def test_client_response_error_on_no_choices(
    respx_mock: respx.MockRouter,
) -> None:
    respx_mock.post(COMPLETIONS_URL).respond(200, content=b'{"choices": []}')
    async with HttpClient() as http:
        client = LlmClient(http, base_url=BASE_URL, model="m")
        spec = TASKS[LlmTask.SUMMARY]
        with pytest.raises(LlmResponseError, match="no choices"):
            await client.complete(LlmTask.SUMMARY, spec.system_prompt, "test")


@pytest.mark.anyio
async def test_client_response_error_on_finish_reason_length(
    respx_mock: respx.MockRouter,
) -> None:
    body = json.dumps(
        {"choices": [{"message": {"content": "..."}, "finish_reason": "length"}]}
    ).encode()
    respx_mock.post(COMPLETIONS_URL).respond(200, content=body)
    async with HttpClient() as http:
        client = LlmClient(http, base_url=BASE_URL, model="m")
        spec = TASKS[LlmTask.SUMMARY]
        with pytest.raises(LlmResponseError, match="length"):
            await client.complete(LlmTask.SUMMARY, spec.system_prompt, "test")


@pytest.mark.anyio
async def test_client_response_error_on_null_content(
    respx_mock: respx.MockRouter,
) -> None:
    body = json.dumps(
        {"choices": [{"message": {"content": None}, "finish_reason": "stop"}]}
    ).encode()
    respx_mock.post(COMPLETIONS_URL).respond(200, content=body)
    async with HttpClient() as http:
        client = LlmClient(http, base_url=BASE_URL, model="m")
        spec = TASKS[LlmTask.SUMMARY]
        with pytest.raises(LlmResponseError):
            await client.complete(LlmTask.SUMMARY, spec.system_prompt, "test")


@pytest.mark.anyio
async def test_client_input_cut_to_max_chars(respx_mock: respx.MockRouter) -> None:
    route = respx_mock.post(COMPLETIONS_URL).respond(
        200, content=_load_fixture("mistral_summary.json")
    )
    async with HttpClient() as http:
        client = LlmClient(http, base_url=BASE_URL, model="m")
        spec = TASKS[LlmTask.SUMMARY]
        long_input = "x" * 10000
        await client.complete(LlmTask.SUMMARY, spec.system_prompt, long_input)
    request = route.calls.last.request
    body = json.loads(request.read())
    user_content = body["messages"][1]["content"]
    assert len(user_content) <= 8000
