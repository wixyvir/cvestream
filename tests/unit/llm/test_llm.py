"""Unit tests for the LLM client and tasks (story 6.3)."""

import json
from pathlib import Path

import pytest
import respx
from structlog.testing import capture_logs

from cvestream.domain.enrichment import LlmTask
from cvestream.http import HttpClient
from cvestream.llm.client import LlmClient, LlmResponseError, LlmTransportError
from cvestream.llm.tasks import (
    TASKS,
    prompt_sha256,
    validate_classify,
    validate_group_summary,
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
    assert answer.rule == "version-like"
    # The rejected text is kept for the audit trail (story 6.3, AC 7).
    assert answer.output == "Affects version 8.5 and later"


def test_validate_summary_rejects_cve_ids() -> None:
    answer = validate_summary('{"summary": "See CVE-2024-12345 for details"}')
    assert not answer.is_accepted
    assert answer.rule == "identifier"


def test_validate_summary_rejects_urls() -> None:
    answer = validate_summary('{"summary": "See https://example.com for info"}')
    assert not answer.is_accepted
    assert answer.rule == "url"


def test_validate_summary_rejects_too_long() -> None:
    answer = validate_summary('{"summary": "' + "x" * 221 + '"}')
    assert not answer.is_accepted
    assert answer.rule == "length"


def test_validate_summary_rejects_empty() -> None:
    answer = validate_summary('{"summary": ""}')
    assert not answer.is_accepted
    assert answer.rule == "length"


def test_validate_summary_wrong_shape_is_a_failure() -> None:
    # Malformed output is a failure (AC 4), not a cached rejection.
    with pytest.raises(LlmResponseError):
        validate_summary('{"text": "hello"}')


def test_validate_summary_invalid_json_is_a_failure() -> None:
    with pytest.raises(LlmResponseError):
        validate_summary("not json")


def test_validate_summary_lone_surrogate_is_a_failure() -> None:
    # Valid JSON, but SQLite cannot encode a lone surrogate: storing it
    # would roll back the whole run. A failure, nothing stored (AC 4).
    with pytest.raises(LlmResponseError):
        validate_summary('{"summary": "Attackers can run code \ud800."}')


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
    assert answer.rule == "unknown_code"
    assert answer.output == "UNKNOWN"  # rejected text kept (AC 7)


def test_validate_classify_wrong_shape_is_a_failure() -> None:
    with pytest.raises(LlmResponseError):
        validate_classify('{"impact": "RCE"}')


def test_validate_classify_invalid_json_is_a_failure() -> None:
    with pytest.raises(LlmResponseError):
        validate_classify("not json")


def test_validate_classify_lone_surrogate_is_a_failure() -> None:
    with pytest.raises(LlmResponseError):
        validate_classify('{"code": "R\ud800CE"}')


# --- group_summary validation (story 6.5) -------------------------------------


def test_validate_group_summary_accepts_recorded_fixture() -> None:
    body = _load_fixture("mistral_group_summary.json")
    content = json.loads(body)["choices"][0]["message"]["content"]
    answer = validate_group_summary(content)
    assert answer.is_accepted
    assert answer.output is not None
    assert 1 <= len(answer.output) <= 220


def test_validate_group_summary_accepts_valid_answer() -> None:
    answer = validate_group_summary(
        '{"summary": "Multiple flaws in the product allow remote code execution."}'
    )
    assert answer.is_accepted
    assert answer.output == "Multiple flaws in the product allow remote code execution."


def test_validate_group_summary_rejects_version_numbers() -> None:
    answer = validate_group_summary('{"summary": "Affects version 8.5 and later"}')
    assert not answer.is_accepted
    assert answer.rule == "version-like"


def test_validate_group_summary_rejects_cve_ids() -> None:
    answer = validate_group_summary('{"summary": "See CVE-2024-12345 for details"}')
    assert not answer.is_accepted
    assert answer.rule == "identifier"


def test_validate_group_summary_rejects_urls() -> None:
    answer = validate_group_summary('{"summary": "See https://example.com for info"}')
    assert not answer.is_accepted
    assert answer.rule == "url"


def test_validate_group_summary_rejects_too_long() -> None:
    answer = validate_group_summary('{"summary": "' + "x" * 221 + '"}')
    assert not answer.is_accepted
    assert answer.rule == "length"


def test_validate_group_summary_rejects_empty() -> None:
    answer = validate_group_summary('{"summary": ""}')
    assert not answer.is_accepted
    assert answer.rule == "length"


def test_validate_group_summary_wrong_shape_is_a_failure() -> None:
    with pytest.raises(LlmResponseError):
        validate_group_summary('{"text": "hello"}')


def test_validate_group_summary_invalid_json_is_a_failure() -> None:
    with pytest.raises(LlmResponseError):
        validate_group_summary("not json")


def test_validate_group_summary_lone_surrogate_is_a_failure() -> None:
    with pytest.raises(LlmResponseError):
        validate_group_summary('{"summary": "Attackers can run code \\ud800."}')


def test_prompt_sha256_is_stable() -> None:
    # Pin the prompt hashes next to their versions: editing a prompt
    # without bumping the version must fail this test.
    expected = {
        LlmTask.CLASSIFY: (
            1,
            "189c75afe2b24b8e7dc452aed7a7dcfcc4a2d9dfae677761a97897a5bebefd5e",
        ),
        LlmTask.SUMMARY: (
            1,
            "c3853ca23507128cfc309aafbfedef9043951aeee8d87fd0d193693902a5f3fb",
        ),
        LlmTask.GROUP_SUMMARY: (
            1,
            "e3a0faea8f33c805877ebe0e5d8a24e361dabdd94d22a67498f125eb2e8eb96c",
        ),
    }
    for task in LlmTask:
        version, digest = expected[task]
        assert TASKS[task].prompt_version == version
        assert prompt_sha256(task) == digest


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
    assert "temperature" not in body  # reasoning models reject it (HTTP 400)
    assert body["max_tokens"] == 2000  # room for reasoning tokens (see client)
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
async def test_client_accepts_content_parts(respx_mock: respx.MockRouter) -> None:
    # Reasoning models (mistral-5-nano, checked live 2026-12-26) return
    # content as an array of parts: thinking first, then the text answer.
    # The text parts are concatenated, the rest ignored.
    body = json.dumps(
        {
            "choices": [
                {
                    "message": {
                        "content": [
                            {
                                "type": "thinking",
                                "thinking": [{"type": "text", "text": "reasoning"}],
                            },
                            {"type": "text", "text": '{"summary": "Apache '},
                            {"type": "text", "text": 'Tomcat RCE."}'},
                        ]
                    },
                    "finish_reason": "stop",
                }
            ]
        }
    ).encode()
    respx_mock.post(COMPLETIONS_URL).respond(200, content=body)
    async with HttpClient() as http:
        client = LlmClient(http, base_url=BASE_URL, model="m")
        spec = TASKS[LlmTask.SUMMARY]
        content = await client.complete(LlmTask.SUMMARY, spec.system_prompt, "test")
    assert content == '{"summary": "Apache Tomcat RCE."}'


@pytest.mark.anyio
async def test_client_response_error_on_parts_without_text(
    respx_mock: respx.MockRouter,
) -> None:
    body = json.dumps(
        {
            "choices": [
                {
                    "message": {"content": [{"type": "thinking", "thinking": []}]},
                    "finish_reason": "stop",
                }
            ]
        }
    ).encode()
    respx_mock.post(COMPLETIONS_URL).respond(200, content=body)
    async with HttpClient() as http:
        client = LlmClient(http, base_url=BASE_URL, model="m")
        spec = TASKS[LlmTask.SUMMARY]
        with pytest.raises(LlmResponseError, match="no text content"):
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


@pytest.mark.anyio
async def test_the_key_the_prompt_and_the_answer_are_never_logged(
    respx_mock: respx.MockRouter,
) -> None:
    # AC 3: neither the key, the prompt nor the answer is ever logged,
    # including on the retry path.
    respx_mock.post(COMPLETIONS_URL).respond(
        500, content=_load_fixture("synthetic_500.json")
    )
    key = "super-secret-key"
    with capture_logs() as logs:
        async with HttpClient() as http:
            client = LlmClient(http, base_url=BASE_URL, model="m", api_key=key)
            spec = TASKS[LlmTask.SUMMARY]
            with pytest.raises(LlmTransportError):
                await client.complete(
                    LlmTask.SUMMARY, spec.system_prompt, "user text marker"
                )
    logged = str(logs)
    assert key not in logged
    assert "summarise vulnerability" not in logged  # the system prompt
    assert "user text marker" not in logged
