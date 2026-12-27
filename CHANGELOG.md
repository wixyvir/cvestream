# Changelog

All notable changes to cvestream are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and cvestream adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **Group-level AI summaries (FR-33 extended)** — story 6.5. When the LLM is enabled and `llm.summary` asks for a summary, a group item (story 5.2 burst) gets one AI summary covering all its members: `Summary (AI): …` as the first line of the group body, before the member lines, with a `Provenance: AI summary (<model> v<version>)` line after. The input text is the concatenation of the members' shown descriptions (separated by blank lines, in member order); the verdict is stored once in `llm_verdict` with a new nullable `group_guid` column (Alembic migration `0007`) and referenced by every member's `publication.summary_verdict_id`. Group members never get individual enrichment. Same guardrails as single-item summaries: fail-open, bounded by `max_calls_per_run` and the phase timeout, cached and frozen once published. Groups published before this story have `summary_verdict_id = NULL` on all members and render exactly as today.
- **Optional LLM enrichment (FR-32, FR-33, FR-28)** — story 6.3. Off by default (`llm.enabled: false`): no request, no extra database pass, byte-identical feeds. When enabled, an OpenAI-compatible provider (Mistral, Ollama, vLLM) summarises long advisories (`Summary (AI): …` replaces `Description:` in the first paragraph, full text under `Full description:`) and fills the impact code when KEV has no data (`RCE (AI)` in the facts line). Fail-open and bounded: per-call timeout (default 30 s), per-run call budget (default 50), 5-minute phase cap, immediate stop on shutdown. Verdicts are stored in the new `llm_verdict` table (Alembic migration `0006`) and referenced from `publication.summary_verdict_id` / `impact_verdict_id`, so a published item never changes its AI text or code. New `llm` counters in `cycle.summary` (`calls`, `cache_hits`, `failures`, `budget_exhausted`). New settings section `llm.*` (`enabled`, `base_url`, `model`, `api_key`, `timeout`, `max_calls_per_run`, `summary`, `classify`); `products[].summary` (`off` | `on_overflow` | `always`) overrides the global mode per product entry. See `docs/configuration.md` for the data-egress note.
- `cert_eu_early_warning` endpoint rule (FR-29): with `require_score: true`, vulnerabilities that carry a CERT-EU advisory are no longer held back for lack of a score, so CERT-EU's early warning still arrives early; product matching and `min_cvss` still apply. Additive change to the v1 configuration contract.
- Impact code in feed items (FR-28): a short code from a closed list (`RCE`, `PRIVESC`, `AUTH-BYPASS`, `INFO-LEAK`, `TAMPERING`, `DOS`) computed from CISA KEV data only — the entry's CWE IDs and the KEV vulnerability name pooled, most severe code wins — shown in the facts line after the band. It is decided once when the item is published and stored on the publication; the new nullable `publication.impact_code` / `impact_source` / `impact_evidence` columns are applied by Alembic migration `0005` at startup. Existing rows stay `NULL`, show no code and no provenance line. A vulnerability outside CISA KEV shows no code unless the optional LLM of story 6.3 fills it (shown as `<code> (AI)`).
- Provenance line (FR-31): the last line of a single item, `Provenance: code KEV CWE-94 · text EUVD, truncated`, says where the impact code came from and which source's description is shown (and whether it was cut). Not on group items, nor on items published before this release.
- `render.description_max_chars` static setting (default 350, at least 100; `CVESTREAM_RENDER__DESCRIPTION_MAX_CHARS`): a longer description is cut at a sentence boundary in the first paragraph of an item and shown in full under `Full description:`.
- `classification` and `description` counters in the `cycle.summary` log: impact-code sources over every decision of the cycle (`llm` counts the AI codes of story 6.3) and description modes over the items published as single items, zeros included.

### Fixed

- Review fixes on the story 6.3 LLM enrichment (PR wixyvir/cvestream#68): the enrichment phase ends when every completion returns or shutdown stops it (it previously waited out the full 5-minute cap); a malformed or unencodable model answer (lone surrogate) is a fail-open failure instead of a cached rejection or a rolled-back run; the verdict cache key honours the model and prompt version, so a version bump asks again, and a rejected verdict is never referenced from a publication; a vulnerability sharing its description text with a cached one still gets its own request; `llm.timeout` is honoured per request; `cache_hits` counts distinct pairs and excludes verdicts created by the run; the `description` counter gains `summary`; rejections are logged once with the rule name; the rejected text is kept (cut to 1,000 characters) for the audit trail; the provenance line keeps the description's source next to the AI summary; `llm.base_url` validation never echoes the URL and requires a host.
- The LLM client works with reasoning models (e.g. `mistral-5-nano`): the request no longer sends `temperature` (they answer HTTP 400, "temperature is controlled by reasoning_effort"), `max_tokens` is raised from 300 to 2000 (reasoning tokens count against the cap; a 300 budget was spent entirely on thinking, leaving no answer — `finish_reason=length`), and `message.content` is accepted as an array of parts, the text parts concatenated and the rest (thinking) ignored. Previously every call to such a model failed as `LlmTransportError`, then as a schema mismatch or a length cut.

### Changed

- CERT-EU advisories that state a CVSS score for a CVE ("with a CVSS score of N") now give that CVE a `cert_eu` score (CVSS version unknown), on every endpoint and without the new rule. Such items are no longer "severity unknown", and a later EUVD score in the same band no longer publishes an `[UPDATE]`. Nothing is posted again at deployment. A later revision of an advisory already published as severity unknown now brings its stated score and publishes one severity-raised `[UPDATE]` (existing rule).
- Long descriptions are cut at a sentence boundary in the first paragraph of an item (the "full description, never cut" of 0.2.0 no longer holds); the full text follows under `Full description:`. No GUID changes, nothing is posted again; every feed's ETag changes once after deployment.
- The first CISA KEV fetch after the upgrade re-stores the catalogue entries that carry CWEs once (a one-off `changed`/`touched` spike in the logs). An already-published vulnerability is not posted again, with one exception: a re-decided KEV vulnerability that matches a product entry added since its last evaluation is published as `new` (the same thing happens whenever any of its records changes). A decision made before that first fetch classifies from the KEV name only, because records written by 0.2.0 carry no CWEs, and the code is then frozen on the publication.

## [0.2.0] - 2026-11-23

Second pre-release. The API and configuration format may still change before 1.0.

### Added

- `require_score` endpoint rule: holds back vulnerabilities that no source has scored yet, except known-exploited ones, until a source scores them (wixyvir/cvestream#43). Additive change to the v1 configuration contract.
- `exact` product entries: match only an affected product whose whole name equals the name or an alias, ignoring vendor names and the description (wixyvir/cvestream#44). Additive change to the v1 configuration contract; `exact: true` together with an explicit `match_description: true` is now rejected, also by the published JSON Schema.
- `group_by_product` endpoint rule (FR-27, wixyvir/cvestream#52): with `true`, 3 or more items of one run that share a matched product and kind (new, or severity raised) are published as one feed item, in near-equal chunks of at most 5 per item, each of at least 3 (6 → 3 + 3, never a trailing 5 + 1); known-exploited vulnerabilities are never grouped. Additive change to the v1 configuration contract. The new nullable `publication.group_guid` column is applied by Alembic migration `0004` at startup; existing rows stay `NULL`, stored groups are never regrouped, and nothing is posted again.
- `held_back` in the `cycle.summary` log: per enabled endpoint with `require_score`, the vulnerabilities the rule held back in the cycle (wixyvir/cvestream#47).

### Changed

- Feed item format (wixyvir/cvestream#51): the body leads with a facts line (severity band, highest CVSS, exploited, published, updated), the matched products and the full description, so what matters fits in the ~495 plain-text characters Slack's RSS app shows; the affected-products line lists each product once with at most 3 version ranges then `(+N more)`; the KEV detail line appears only when the item is known-exploited. Item titles are flagged with emoji (🔥 known-exploited, 🔴 critical, 🔺 severity raised to `medium` or above, 🆕 first published on the UTC day cvestream published the item), built from decision-time values. No GUID changes: no item is posted again; every feed's ETag changes once after deployment. The new nullable `publication.is_fresh` column is applied by Alembic migration `0003` at startup; existing rows stay `NULL` and never show 🆕.
- Product entry names must be unique within an endpoint, ignoring case and whitespace runs; a shorthand counts by its name, so `php` and `php >= 8.2` collide (wixyvir/cvestream#48). This tightens the v1 configuration contract: a file with duplicate names loaded before and is now rejected. `cvestream config validate` exits 2, the daemon refuses to start with it, and a reload keeps the last valid configuration (`config.rejected`); a disabled endpoint (`enabled: false`) is checked too. Before upgrading, rename the second entry (an alias of the first works) and run `cvestream config validate`.

## [0.1.0] - 2026-11-14

First pre-release. The API and configuration format may still change before 1.0.

### Added

- Polling of public vulnerability sources (EUVD, CISA KEV, CERT-EU advisories) on a schedule, with normalization, cross-source correlation (CVE/EUVD aliases) and per-endpoint matching against each team's product list and rules (`aliases`, `exclude`, `min_version`, `match_description`).
- Token-protected RSS 2.0 feeds per endpoint on `:8080`, health endpoint on `:9090`. Publish-once semantics: an item is re-posted only when it becomes known-exploited or its severity band rises. SQLite state survives restarts without re-posting.
- YAML configuration (`endpoints.yaml`, `settings.yaml`) with a published JSON Schema contract (`schemas/config-v1.json`), validated by `cvestream config validate` and `cvestream config schema --check`.
- CLI (`cvestream run`, `cvestream poll --once`, `cvestream db migrate`, `cvestream config ...`) and a runtime Docker image published to GHCR.
- Apache-2.0 license.
- Security policy (`SECURITY.md`) with GitHub private vulnerability reporting.
- Contributing guide (`CONTRIBUTING.md`).
- Code of conduct (`CODE_OF_CONDUCT.md`, Contributor Covenant 2.1).
- Issue templates (bug report, feature request, new vulnerability source).
- Pull request template.
- `AGENTS.md` (renamed from `CLAUDE.md`): rules for AI agents working on the project.
- This changelog.
