# LLM Fixtures (story 6.3)

Response bodies from an OpenAI-compatible chat completions endpoint.

## Recorded from the real provider

Recorded 2026-12-26 from `https://api.mistral.ai/v1/chat/completions` with
model `mistral-small-latest`, using `scripts/record_llm_fixtures.py`.
Response bodies only; request headers (including the API key) are never stored.

| File | Task | Input | Response content |
|------|------|-------|-----------------|
| `mistral_summary.json` | summary | Tomcat RCE description | `{"summary": "Apache Tomcat has a flaw..."}` |
| `mistral_classify.json` | classify | RCE description | `{"code": "RCE"}` |
| `mistral_classify_none.json` | classify | No-impact description | `{"code": "NONE"}` |

To re-record: `CVESTREAM_LLM__API_KEY_FILE=./APIKEY uv run python scripts/record_llm_fixtures.py`

## Synthetic (transport errors, cannot be recorded on demand)

| File | Simulates |
|------|-----------|
| `synthetic_429.json` | Rate limit error body (HTTP 429) |
| `synthetic_500.json` | Server error body (HTTP 500) |
| `synthetic_malformed.json` | Invalid JSON body |
