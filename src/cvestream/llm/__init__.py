"""Optional LLM enrichment over an OpenAI-compatible provider (story 6.3).

Reaches the network only through `cvestream.http` (no direct httpx import).
Fail-open: any failure gives `None` and the item publishes without enrichment.
"""
