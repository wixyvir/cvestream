#!/usr/bin/env python3
"""Record LLM fixtures from the real Mistral API (story 6.3, Task 9).

Usage: CVESTREAM_LLM__API_KEY_FILE=./APIKEY python3 scripts/record_llm_fixtures.py

Stores response bodies only, never request headers.
"""

import asyncio
import json
import os
import sys
from pathlib import Path

# Add src to path
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from cvestream.domain.enrichment import LlmTask
from cvestream.http import HttpClient
from cvestream.llm.client import MAX_TOKENS, LlmClient
from cvestream.llm.tasks import TASKS

FIXTURES_DIR = Path(__file__).parent.parent / "tests" / "fixtures" / "llm"

# Test descriptions for recording
SUMMARY_INPUT = (
    "A vulnerability in Apache Tomcat allows remote attackers to execute "
    "arbitrary code via a crafted HTTP request. The issue affects multiple "
    "versions and can be triggered without authentication."
)

CLASSIFY_INPUT_RCE = (
    "A remote code execution vulnerability in the product allows attackers "
    "to run arbitrary commands on the server."
)

CLASSIFY_INPUT_NONE = (
    "A minor issue was found in the documentation generation process. "
    "No security impact has been identified."
)

GROUP_SUMMARY_INPUT = (
    "A vulnerability in Apache Tomcat allows remote attackers to execute "
    "arbitrary code via a crafted HTTP request. The issue affects multiple "
    "versions and can be triggered without authentication.\n\n"
    "A second flaw in Apache Tomcat allows denial of service through a "
    "malformed request header. All versions before the latest patch are "
    "affected.\n\n"
    "A third issue in Apache Tomcat exposes sensitive configuration "
    "information to remote attackers without authentication."
)


async def record_fixture(
    client: LlmClient,
    task: LlmTask,
    input_text: str,
    filename: str,
) -> None:
    """Make a real API call and save the raw response body."""
    spec = TASKS[task]
    print(f"Recording {filename}...")
    try:
        # We need the raw response, not the parsed content.
        # Make the call directly through the HTTP client.
        payload = {
            "model": client._model,
            "messages": [
                {"role": "system", "content": spec.system_prompt},
                {"role": "user", "content": input_text[:8000]},
            ],
            # No "temperature": reasoning models reject an explicit one
            # (HTTP 400); see LlmClient.complete.
            "max_tokens": MAX_TOKENS,
            "response_format": {"type": "json_object"},
        }
        body = await client._http.post_json(
            client._url,
            payload,
            headers=client._headers,
        )
        fixture_path = FIXTURES_DIR / filename
        fixture_path.write_bytes(body)
        print(f"  Saved {fixture_path} ({len(body)} bytes)")
        # Also print the parsed content for verification
        content = json.loads(body)
        message_content = (
            content.get("choices", [{}])[0].get("message", {}).get("content", "")
        )
        print(f"  Content: {message_content[:200]}")
    except Exception as exc:  # noqa: BLE001 - one-off recording script
        print(f"  FAILED: {type(exc).__name__}: {exc}")


async def main() -> None:
    api_key_file = os.environ.get("CVESTREAM_LLM__API_KEY_FILE")
    if not api_key_file:
        print("Error: CVESTREAM_LLM__API_KEY_FILE not set")
        sys.exit(1)

    api_key = Path(api_key_file).read_text().strip()
    base_url = os.environ.get("CVESTREAM_LLM__BASE_URL", "https://api.mistral.ai/v1")
    model = os.environ.get("CVESTREAM_LLM__MODEL", "mistral-small-latest")

    print(f"Using model: {model}")
    print(f"Base URL: {base_url}")

    async with HttpClient() as http:
        client = LlmClient(http, base_url=base_url, model=model, api_key=api_key)

        await record_fixture(
            client, LlmTask.SUMMARY, SUMMARY_INPUT, "mistral_summary.json"
        )
        await record_fixture(
            client, LlmTask.CLASSIFY, CLASSIFY_INPUT_RCE, "mistral_classify.json"
        )
        await record_fixture(
            client, LlmTask.CLASSIFY, CLASSIFY_INPUT_NONE, "mistral_classify_none.json"
        )
        await record_fixture(
            client,
            LlmTask.GROUP_SUMMARY,
            GROUP_SUMMARY_INPUT,
            "mistral_group_summary.json",
        )

    print("Done.")


if __name__ == "__main__":
    asyncio.run(main())
