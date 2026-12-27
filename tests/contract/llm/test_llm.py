"""Live test against a real LLM provider (story 6.3, AC 20).

Skipped unless `CVESTREAM_LLM__API_KEY_FILE` (or `CVESTREAM_LLM__API_KEY`)
and `CVESTREAM_LLM__BASE_URL` are set. Run with:

    CVESTREAM_LLM__API_KEY_FILE=./APIKEY \
    CVESTREAM_LLM__BASE_URL=https://api.mistral.ai/v1 \
    uv run pytest tests/contract/llm/test_llm.py -m live
"""

import os
from pathlib import Path

import pytest

from cvestream.domain.enrichment import LlmTask
from cvestream.http import HttpClient
from cvestream.llm.client import LlmClient
from cvestream.llm.tasks import TASKS

pytestmark = pytest.mark.live


def _settings() -> tuple[str, str, str | None]:
    base_url = os.environ.get("CVESTREAM_LLM__BASE_URL")
    model = os.environ.get("CVESTREAM_LLM__MODEL", "mistral-small-latest")
    api_key: str | None = None
    key_file = os.environ.get("CVESTREAM_LLM__API_KEY_FILE")
    if key_file:
        api_key = Path(key_file).read_text().strip()
    else:
        api_key = os.environ.get("CVESTREAM_LLM__API_KEY")
    if not base_url:
        pytest.skip("CVESTREAM_LLM__BASE_URL not set")
    return base_url, model, api_key


@pytest.mark.anyio
async def test_live_summary() -> None:
    base_url, model, api_key = _settings()
    async with HttpClient() as http:
        client = LlmClient(http, base_url=base_url, model=model, api_key=api_key)
        spec = TASKS[LlmTask.SUMMARY]
        content = await client.complete(
            LlmTask.SUMMARY,
            spec.system_prompt,
            "A vulnerability in Apache Tomcat allows remote attackers to "
            "execute arbitrary code via a crafted HTTP request.",
        )
        answer = spec.validate(content)
        assert answer.is_accepted, f"Summary rejected: {content}"
        assert answer.output is not None
        assert 1 <= len(answer.output) <= 220


@pytest.mark.anyio
async def test_live_classify() -> None:
    base_url, model, api_key = _settings()
    async with HttpClient() as http:
        client = LlmClient(http, base_url=base_url, model=model, api_key=api_key)
        spec = TASKS[LlmTask.CLASSIFY]
        content = await client.complete(
            LlmTask.CLASSIFY,
            spec.system_prompt,
            "A remote code execution vulnerability allows attackers to run "
            "arbitrary commands on the server.",
        )
        answer = spec.validate(content)
        assert answer.is_accepted, f"Classify rejected: {content}"


@pytest.mark.anyio
async def test_live_group_summary() -> None:
    base_url, model, api_key = _settings()
    async with HttpClient() as http:
        client = LlmClient(http, base_url=base_url, model=model, api_key=api_key)
        spec = TASKS[LlmTask.GROUP_SUMMARY]
        content = await client.complete(
            LlmTask.GROUP_SUMMARY,
            spec.system_prompt,
            "A vulnerability in Apache Tomcat allows remote attackers to "
            "execute arbitrary code via a crafted HTTP request.\n\n"
            "A second flaw in Apache Tomcat allows denial of service through "
            "a malformed request header.\n\n"
            "A third issue in Apache Tomcat exposes sensitive configuration "
            "information to remote attackers without authentication.",
        )
        answer = spec.validate(content)
        assert answer.is_accepted, f"Group summary rejected: {content}"
        assert answer.output is not None
        assert 1 <= len(answer.output) <= 220
