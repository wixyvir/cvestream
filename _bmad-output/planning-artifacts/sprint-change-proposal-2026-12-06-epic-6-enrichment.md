# Sprint Change Proposal: Epic 6, enrichment for non-security readers

- **Date:** 2026-12-06
- **Trigger:** a party-mode session with the BMAD agents on 2026-12-06. The question was how to make CVE monitoring from Slack easier for developer teams who do not read security advisories fluently, with optional LLM support (Mistral first, any provider).
- **Decision:** add **Epic 6: Enrichment for non-security readers**, with four stories:
  - 6.1: CERT-EU early warning
  - 6.2: readable items without an LLM (impact code from KEV data, description truncation, provenance line)
  - 6.3: LLM foundation, AI summary and AI classification
  - 6.4: LLM context filter
- **Scope:** Moderate.
  - One new epic, seven new FRs, two amended FRs and one new NFR.
  - A new optional subsystem: an OpenAI-compatible LLM client, a verdict cache and a suppression record.
  - Changes to the config contract and new architecture rules.
  - No completed story is reopened.
- **Mode:** batch
- **Status:** approved by Cyprien on 2026-12-06
- Drafted with Claude Code :factory:

## TL;DR

- **Problem 1: readers don't know what a CVE leads to.** Readers have to decode raw advisory text, and 44% of EUVD descriptions are longer than 400 characters, which overflows the ~495 characters Slack shows. A short impact code (`RCE`, `PRIVESC`, `DOS`…) and an optional AI summary answer "what does it lead to?" inside the Slack window.
- **Problem 2: CERT-EU warnings arrive late.** They wait for EUVD's score, because the team's endpoints use `require_score: true` and the adapter ignores the score CERT-EU states in its own text ("CVE-… with a CVSS score of 10"; 4 of the 5 recorded fixtures have one).
  - Story 6.1 reads that score.
  - It also adds a per-endpoint opt-in that exempts CERT-EU advisories from `require_score`.
  - `min_cvss` already lets unscored items through (FR-14), so it needs no change.
- **Problem 3: endpoints receive CVEs that can't apply to them.** A Windows CVE reaches a "Rocky Linux 9 hosted" endpoint. Story 6.4 adds an opt-in LLM context filter.
  - It annotates by default and can drop on request.
  - It **never drops a known-exploited item**.
  - Every drop is recorded.
- **Order.** Deterministic first (6.1 and 6.2: they work with the LLM off), then the LLM foundation with the summary and classification (6.3), then the context filter (6.4).
- **Invariants kept.**
  - Publish-once.
  - Recall over volume, except the explicit opt-in drop in 6.4.
  - `None` for unknown.
  - All outbound HTTP through `cvestream.http`.
  - One transaction per run.
- **LLM rules.**
  - Off by default.
  - Fail-open everywhere: LLM down or budget spent → the item is published without enrichment.
  - Every answer is cached and frozen when it is first used.

## 1. Issue summary

**Problem.** cvestream filters well, but its readers are developers. Three gaps came out of the session:

1. **Comprehension.** An item shows the raw advisory description. Readers need to know what an attacker can do (code execution, privilege escalation, denial of service…), and long descriptions are cut by Slack before the impact appears.
2. **Timeliness.** CERT-EU advisories, the early-warning source of epic 2 (PHP2Shell: CERT-EU ~7.5 h ahead of EUVD), wait for an EUVD score on endpoints that set `require_score: true`. The team's endpoints set it, and some of their entries also use `exact: true` (see 4.6).
3. **Relevance.** Product matching can't tell that a CVE affects only another platform (a Windows-only flaw in a product an endpoint runs on Rocky Linux).

**Evidence** (measured on 2026-12-06):

| Signal | Source | Fill rate | Notes |
|---|---|---|---|
| CVSS vector | EUVD | 95% (9,475 records published since 2026-11-09, local state) | Says how the flaw is reached and what breaks, not its type |
| CWE | EUVD | 0% | The API has no such field |
| `cwes` | CISA KEV (live catalog, 1,814 entries) | 90% (94% since 2024) | The `cisa_kev` adapter drops it today |
| Type in `vulnerabilityName` | CISA KEV | ~59% | e.g. "… Privilege Escalation Vulnerability" |
| Stated CVSS score | CERT-EU advisory text | 4 of 5 recorded fixtures | Per CVE: "The vulnerability **CVE-2026-110264**, with a CVSS score of 10" |
| Severity in the title | CERT-EU | All 10 recent titles say "Critical" | Too uniform to filter on |
| Description length | EUVD | Median 374 characters; 71% > 250; 44% > 400 | Slack shows ~495 characters for the whole item (FR-18 assumption) |
| Description changes | EUVD | 343 of 16,482 records changed after first sight (any field) | One afternoon of polling only: a hint, not a measurement |

**Category:** a new requirement from the stakeholders (comprehension, relevance), plus a gap in existing behaviour (CERT-EU timeliness under `require_score`).

## 2. Impact analysis

### Checklist

| Item | Status | Notes |
|---|---|---|
| 1.1 Triggering story | [x] | No single story. Comes from day-to-day use after epic 5 (v0.2.0) |
| 1.2 Core problem | [x] | Comprehension, CERT-EU timeliness, platform relevance (section 1) |
| 1.3 Evidence | [x] | The measurements in section 1 |
| 2.1 Current epic | [x] | Epic 5 is `done`. Epic 3 stays `in-progress` (3-3 in review), as it did when epics 4 and 5 started |
| 2.2 Epic-level change | [x] | Add Epic 6 |
| 2.3 Future epics | [x] | None planned. The FR-22 CLI (story 3.2) must expose the new endpoint and product fields (noted in 4.6) |
| 2.4 New or obsolete epics | [x] | None obsolete. Ideas set aside are recorded in 4.6 |
| 2.5 Epic order | [x] | Epic 6 starts now |
| 3.1 PRD | [!] | New FR-28 to FR-34. Amend FR-18 and FR-25. New NFR-7. Out-of-scope note |
| 3.2 Architecture | [!] | New `llm` package and layer contract, settings, tables, pipeline enrichment step, feed rendering rules, `cycle.summary`, config contract, egress |
| 3.3 UX | [N/A] | No UX document. The item format lives in the PRD, the architecture and `docs/operations.md` |
| 3.4 Other artifacts | [!] | `project-context.md`, `AGENTS.md`, `docs/*`, `settings.example.yaml`, `endpoints.example.yaml`, `schemas/config-v1.json`, CHANGELOG, README, `sprint-status.yaml` |
| 4.1 Direct adjustment | Viable | Effort: medium to high. Risk: low for 6.1 and 6.2, medium for 6.3, high for 6.4 (the only probabilistic drop) |
| 4.2 Rollback | Not viable | Nothing to roll back |
| 4.3 MVP review | Not viable | The MVP is unaffected. Everything is additive and opt-in |
| 4.4 Path | [x] | Direct adjustment: new Epic 6 |

### Decisions made in the session

| Topic | Decision |
|---|---|
| Classification display | A fixed code only, on the facts line (`RCE`, `PRIVESC`, `AUTH-BYPASS`, `INFO-LEAK`, `TAMPERING`, `DOS`), with `(AI)` when the LLM chose it. No plain-language gloss: the developers know the codes and the character budget is short |
| Classification sources | KEV CWE → KEV name → LLM → `None`, with provenance. EUVD has no CWE, so for non-KEV CVEs the LLM is the main source |
| CERT-EU | Product matching is kept. `require_score` is skipped (opt-in, per endpoint). `min_cvss` is skipped only when no score can be resolved, which FR-14 already does |
| Long descriptions | Deterministic truncation at a sentence boundary, with the full text after the fold. The threshold is a fixed setting |
| AI summary | `off` / `on_overflow` (default once the LLM is enabled) / `always`, overridable per product. One summary per vulnerability, shared by every endpoint, frozen when first published. Regenerated only for an `[UPDATE]` item when the description has changed |
| Context filter | Applied after every other rule. Three outcomes: applies / doubtful / does not apply. Annotate or drop (endpoint level, product override). **Known-exploited: annotate only.** The endpoint YAML and the schema say the descriptor is sent to the LLM provider |
| Provenance | The last line of the body: visible in an RSS reader, cut off in Slack |
| Provider | One thin OpenAI-compatible chat-completions client through `cvestream.http` (Mistral, Ollama, vLLM, a LiteLLM proxy). The LiteLLM library is rejected: it does its own HTTP and would bypass the TLS and proxy rules |
| Dropped | CVSS "how it's reached" line, "Fix:" line, KEV ransomware badge / `requiredAction` / `dueDate` in the first line, EPSS in words, endpoint context in the feed description |

### Technical impact

- **6.1, the CERT-EU score.** The adapter extracts a per-CVE stated score from the advisory markdown as a `Sourced[CvssScore]` from `cert_eu`, with version `None`.
  - **This changes behaviour for every endpoint:** a CERT-EU item with a stated score is no longer "unscored". Its band comes from the highest score (FR-24) and is shown with its source.
  - The endpoint opt-in covers the advisories that state no score.
- **6.2, classification.**
  - A new `domain/classification.py`, pure.
  - The class and its provenance are decision-time values, stored on `publication` (one Alembic revision) and never recomputed, like the band.
- **6.2, truncation.** Render-only. It ends story 5.1's "full description, never cut on the server" rule.
  - Every feed's ETag changes once.
  - No GUID changes, so nothing is posted again.
- **6.2, the provenance line.** Rendered from stored decision-time fields, so it never changes after publication.
- **6.3, the LLM foundation.**
  - A new `cvestream.llm` package, in the same layer as `config`, `sources` and `state`, with no direct httpx import.
  - New `llm.*` settings.
  - A new `llm_verdict` table: the cache and the audit trail.
  - An `Enricher` port: the pipeline thread submits LLM calls to the running event loop and waits, with a timeout and a per-run call budget.
  - Calls happen after matching and **before** the run's transaction opens.
  - No new dependency.
- **6.3 and 6.4.**
  - Verdicts are referenced from `publication`.
  - 6.4 adds a `suppression` table for drops.
  - New endpoint and product fields go into the v1 contract. The schema is regenerated with `SCHEMA_VERSION` staying `1`, and the Valkey JSON values gain the same fields.

## 3. Recommended approach

**Direct adjustment:** add Epic 6. The deterministic stories ship value with the LLM off. The LLM features are opt-in, fail-open and frozen once used, so publish-once and NFR-3 hold.

- **Effort:** medium to high. 6.3 and 6.4 are the substantial stories; 6.1 is small.
- **Risks:**
  - **A false "does not apply" from the LLM (6.4).** It would hide a real alert. Mitigations:
    - drop is opt-in;
    - known-exploited items are never dropped;
    - every drop is recorded and counted;
    - annotate mode doubles as a shadow mode: `cycle.summary` counts the would-drops before anyone enables drop.
  - **Hallucinated facts in summaries (6.3).** The output is validated (no version numbers, CVE IDs or exploitation claims; length capped). A failed check falls back to truncation. The original text stays after the fold.
  - **Non-reproducible LLM output.** Each answer is stored with its model, prompt version and input hash, and never regenerated for a published item.
  - **Run time.** Bounded by the per-call timeout and the per-run budget. Over budget → no enrichment, never a delay, so NFR-1 holds.
  - **Egress.** Advisory text is public. The 6.4 context descriptor is an asset inventory: it is sent only when an endpoint sets one, and only for items that already passed every other rule. This is documented in NFR-7, the YAML example and the schema.
  - **The CERT-EU score parser can misattribute a score** in a multi-CVE advisory. The score is taken only when the sentence names the record's CVE, and `None` otherwise.
- **Success signals:**
  - CERT-EU items reach `require_score` endpoints before EUVD scores them;
  - the classification provenance counters show coverage (`kev_cwe`, `kev_name`, `llm`, `none`);
  - in Slack, every overflowing description ends on a sentence or carries an `(AI)` summary;
  - after a week in annotate mode, the would-drop counts are reviewed before drop is enabled.

## 4. Detailed change proposals

### 4.1 PRD (`prds/prd-cvestream-2026-10-26/prd.md`)

**FR-18. OLD (last sentence):**

> … The body leads with the severity, the exploited status, the dates, the matched product and the description, so that a reader that shows only the start of the text still sees them. [ASSUMPTION: Slack's RSS app shows about the first 495 characters of the body]

**FR-18. NEW (last sentence):**

> … The body leads with the severity, the impact code (FR-28), the exploited status, the dates, the matched product and the description, or its summary (FR-33), so that a reader that shows only the start of the text still sees them; a description longer than the configured limit is cut at a sentence boundary there and shown in full further down (FR-30). [ASSUMPTION: Slack's RSS app shows about the first 495 characters of the body]

**FR-25. OLD:**

> - **FR-25** When filtering rules conflict with volume, recall wins: rules let through what they can't rule out. The operator lowers volume by tightening product entries (see NFR-4).

**FR-25. NEW:**

> - **FR-25** When filtering rules conflict with volume, recall wins: rules let through what they can't rule out. The operator lowers volume by tightening product entries (see NFR-4). The only rule that may drop on a judgment is an endpoint's opt-in context filter in drop mode (FR-34). It never drops a known-exploited vulnerability, and every drop is recorded.

**New FRs (after FR-27). ADD:**

> ### F6. Enrichment
>
> - **FR-28** Each feed item shows a short impact code from a closed list (`RCE`, `PRIVESC`, `AUTH-BYPASS`, `INFO-LEAK`, `TAMPERING`, `DOS`). The code comes from CISA KEV weakness data (CWE), then from the KEV vulnerability name, then, when the optional LLM is enabled, from the LLM (marked `(AI)`). With none of these, no code is shown. The code is fixed when the item is decided.
> - **FR-29** CERT-EU's stated CVSS score for a CVE ("with a CVSS score of N") counts as a score from CERT-EU. An endpoint can opt in to receive CERT-EU advisories early: a vulnerability carrying a CERT-EU record is then exempt from `require_score`. Product matching still applies.
> - **FR-30** A description longer than the configured limit is cut at the last sentence boundary within it (or the last word boundary when there is none) and followed by `…`. The full description appears further down in the item.
> - **FR-31** Each item ends with a provenance line: where the impact code came from and how the description was produced (verbatim, truncated, AI summary with model and prompt version). It is fixed when the item is decided.
> - **FR-32** Enrichment by an LLM is optional and off by default. It works with any provider that offers an OpenAI-compatible chat-completions API. A failing, slow or over-budget provider never delays or blocks an item: the item is published without that enrichment.
> - **FR-33** When the LLM is enabled, a description can be replaced above the fold by a plain-language summary labelled `Summary (AI):`, either only when it is longer than the limit (default) or always. A product entry can override this setting. A summary is produced once per vulnerability, shared by every endpoint, and never changed after it is published. An `[UPDATE]` item gets a new summary only if the description has changed.
> - **FR-34** An endpoint can describe its context in free text (e.g. "Rocky Linux 9 servers, self-hosted"). The LLM then judges each item that passed every other rule as applies, doubtful or does not apply. Depending on the endpoint's setting (which a product entry can override), a doubtful or not-applicable item is annotated or dropped. A known-exploited item is only ever annotated. The endpoint configuration states that the context descriptor is sent to the LLM provider.

**New NFR (after NFR-6). ADD:**

> - **NFR-7 Data egress:** with the LLM disabled, nothing leaves except source requests. With it enabled, only advisory text is sent to the configured provider; an endpoint's context descriptor and its matched product names are sent only for FR-34. LLM calls are bounded by a timeout and a per-run budget, so NFR-1 holds.

**Out of Scope (v1). ADD:**

> - LLM-written fix advice, version extraction or exploitation claims: numbers and exploitation status come from source data only.

### 4.2 Epics (`epics.md`)

**Requirements Inventory, FR-18. NEW (replaces the line):**

> - FR-18: Item title names the matched product and severity, with emoji markers (exploited, critical, severity raised, published today) beside the words; body shows CVE/EUVD IDs, first published and last updated dates, each source's CVSS score + version, KEV status with the date each list added it, affected versions, links to every source, leading with the facts a truncating reader must see (severity, impact code, exploited, dates, matched product, description or summary).

**Requirements Inventory, FR-25. NEW (replaces the line):**

> - FR-25: Recall wins over volume: rules let through what they cannot rule out; the only judgment-based drop is the opt-in LLM context filter (FR-34), never for known-exploited vulnerabilities, always recorded.

**Requirements Inventory, after FR-27. ADD:**

> - FR-28: Impact code from a closed list on the facts line: KEV CWE → KEV name → LLM `(AI)` → none; fixed at decision time.
> - FR-29: CERT-EU's stated per-CVE CVSS score counts as a score; per-endpoint opt-in exempts CERT-EU-carried vulnerabilities from `require_score`.
> - FR-30: Descriptions over the configured limit are cut at a sentence boundary, full text further down.
> - FR-31: Provenance line at the end of each item, fixed at decision time.
> - FR-32: Optional, provider-agnostic (OpenAI-compatible) LLM, off by default, fail-open.
> - FR-33: AI summary (`on_overflow` | `always`, product override), once per vulnerability, frozen once published.
> - FR-34: Per-endpoint LLM context filter (applies / doubtful / does not apply), annotate or drop, known-exploited annotate-only, drops recorded.

**NonFunctional Requirements. ADD:**

> - NFR-7 Data egress: only advisory text goes to the LLM provider; context descriptors only for FR-34; calls bounded by timeout and per-run budget.

**FR Coverage Map. ADD:**

> - FR-18: … ; Epic 6 (Stories 6.2, 6.3) - impact code, truncation, summary
> - FR-25: … ; Epic 6 (Story 6.4) - context-filter drop exception
> - FR-28: Epic 6 (Stories 6.2, 6.3) - impact code
> - FR-29: Epic 6 (Story 6.1) - CERT-EU early warning
> - FR-30: Epic 6 (Story 6.2) - description truncation
> - FR-31: Epic 6 (Story 6.2) - provenance line
> - FR-32: Epic 6 (Story 6.3) - LLM foundation
> - FR-33: Epic 6 (Story 6.3) - AI summary
> - FR-34: Epic 6 (Story 6.4) - LLM context filter

**Epic List, after Epic 5. ADD:**

> ### Epic 6: Enrichment for non-security readers
>
> Developers understand an item at a glance: an impact code says what a CVE leads to, long descriptions end cleanly inside the Slack window or are summarised by an optional LLM, and each item says where its enrichment came from. CERT-EU warnings reach endpoints that require a score, and an endpoint can describe its context so the LLM flags (or, on request, drops) CVEs that cannot apply. Every LLM feature is optional, works with any OpenAI-compatible provider, and never blocks or re-posts an item.
> **FRs covered:** FR-18 (amended), FR-25 (amended), FR-28 to FR-34. NFR-4 (new counters), NFR-7.

**New section at the end of the file. ADD:**

> ## Epic 6: Enrichment for non-security readers
>
> Built from the party-mode session of 2026-12-06 (sprint change proposal 2026-12-06, epic 6). Stories 6.1 and 6.2 need no LLM. Story 6.4 needs 6.3.
>
> ### Story 6.1: CERT-EU early warning
>
> As a channel subscriber on an endpoint with `require_score: true`,
> I want CERT-EU advisories to reach me without waiting for EUVD's score,
> so that the early warning epic 2 built still arrives early.
>
> **Acceptance criteria:**
>
> **Given** a CERT-EU advisory whose markdown says "The vulnerability **CVE-X** …, with a CVSS score of N" (recorded fixtures `cert_eu_2026_019_single_cve.json`, `cert_eu_2026_018_multi_cve_revised.json`, `cert_eu_2025_008_cve_blocks.json`)
> **When** the adapter builds the record for CVE-X
> **Then** the record carries `Sourced(CvssScore(N, version=None), "cert_eu", …)`, with N to one decimal place. The score is taken only from a sentence or bullet that names that record's CVE; an advisory without such a sentence (`cert_eu_2025_029_no_cve.json`) or with an ambiguous one gives no score (`None`)
>
> **Given** an endpoint with `cert_eu_early_warning: true` and `require_score: true`
> **When** a vulnerability with at least one `cert_eu` record and no score matches its products
> **Then** it is not held back by `require_score`. `min_cvss` behaves as today: unscored passes, a known score is compared
>
> **Given** the v1 contract
> **When** `cert_eu_early_warning: bool = False` is added to `Rules` and `EndpointConfig`
> **Then** the default changes nothing, the schema is regenerated (`SCHEMA_VERSION` stays `1`), and the Valkey endpoint JSON accepts the field
>
> **Given** a CERT-EU-stated score that EUVD later lowers or raises
> **When** the band is computed
> **Then** the highest score drives it (FR-24) and every source's score is shown; no new re-publish trigger is added
>
> Documentation: `docs/sources.md` (stated score, attribution rule), `docs/configuration.md` (the opt-in, the trade-off paragraph under `require_score`), `endpoints.example.yaml`, CHANGELOG (behaviour change: CERT-EU items can now be scored without the opt-in).
>
> ### Story 6.2: Readable items without an LLM
>
> As a developer reading the channel,
> I want a short code saying what a vulnerability leads to, a description that ends on a whole sentence inside the Slack window, and a note saying where derived values came from,
> so that I understand an item at a glance and never read half a version list.
>
> **Acceptance criteria (impact code, FR-28):**
>
> **Given** a CISA KEV entry with `cwes` (recorded fixture)
> **When** it is normalized
> **Then** its CWE IDs are kept on the record as a provenance-carrying value; a missing or empty `cwes` gives `None`
>
> **Given** a vulnerability
> **When** `domain/classification.py` classifies it
> **Then** it returns one code from the closed list `RCE`, `PRIVESC`, `AUTH-BYPASS`, `INFO-LEAK`, `TAMPERING`, `DOS`, together with its source:
> - `kev_cwe`, from a CWE → code table (unambiguous CWEs only, e.g. CWE-77/78/94/502 → `RCE`, CWE-269 → `PRIVESC`, CWE-287/306 → `AUTH-BYPASS`, CWE-200 → `INFO-LEAK`, CWE-400 → `DOS`);
> - otherwise `kev_name`, from unambiguous words in `vulnerabilityName` ("Remote Code Execution", "Privilege Escalation", "Authentication Bypass", "Information Disclosure", "Denial-of-Service");
> - otherwise `None`.
>
> With several CWEs, the most severe code wins (`RCE` > `PRIVESC` > `AUTH-BYPASS` > `INFO-LEAK` > `TAMPERING` > `DOS`). Ambiguous weaknesses (buffer overflow, use-after-free) give `None`
>
> **Given** a decision
> **When** it is recorded
> **Then** the code and its source are stored on `publication` (new nullable columns, the story's only Alembic revision, upgrade and downgrade tested) and never recomputed; existing rows are `NULL` and show no code
>
> **Given** a stored code
> **When** the item is rendered
> **Then** the facts line reads `<band> · <code> · CVSS …`, and the code is left out when it is `NULL`
>
> **Acceptance criteria (truncation, FR-30):**
>
> **Given** the setting `render.description_max_chars` (one static setting, default chosen so the Tomcat golden of story 5.1 still fits)
> **When** a description is at most that long
> **Then** it is rendered byte-identical to today
>
> **Given** a longer description
> **When** it is rendered in the first `<p>`
> **Then** it is cut at the last sentence end (`.`, `!` or `?` followed by a space) within the limit, otherwise at the last word boundary, and ends with `…`. The full description follows in a later `<p>` labelled `Full description:`
>
> **Acceptance criteria (provenance, FR-31):**
>
> **Given** a single item
> **When** it is rendered
> **Then** its body ends with a `<p>` such as `Provenance: code KEV CWE-78 · text EUVD, truncated`, built only from values stored at decision time and from the render-time text mode, so it never changes after publication; a group item (story 5.2) carries none
>
> **Acceptance criteria (stability and counters):**
>
> **Given** a feed rendered twice from the same state
> **When** nothing changed
> **Then** the XML and the ETag are identical
>
> **Given** a cycle
> **When** `cycle.summary` is logged
> **Then** it has `classification` counts per source (`kev_cwe`, `kev_name`, `llm`, `none`) and `description` counts per mode (`verbatim`, `truncated`; story 6.3 adds `summary`), zeros included
>
> Documentation: architecture (the rendering rules; the story 5.1 rule "full description, never cut on the server" is replaced), `docs/operations.md` (item format, the code list and its sources, the provenance line, the counters), `docs/configuration.md` and `settings.example.yaml` (`render.description_max_chars`), `docs/sources.md` (KEV `cwes`), CHANGELOG.
>
> ### Story 6.3: LLM foundation, AI summary and AI classification
>
> As the operator and as a developer reading the channel,
> I want an optional LLM, on any OpenAI-compatible provider, that summarises long advisories and fills the impact code when KEV has no data, without ever blocking the pipeline,
> so that most items say what they lead to in plain words.
>
> **Acceptance criteria (foundation, FR-32):**
>
> **Given** the settings
> **When** `llm.enabled` is false (the default)
> **Then** no request is made (respx asserts zero calls) and every enrichment is `None`
>
> **Given** `llm.enabled: true` with `base_url`, `model`, `api_key` (through `CVESTREAM_LLM__API_KEY_FILE`), `timeout` and `max_calls_per_run`
> **When** a task asks for a completion
> **Then**:
> - the request is a chat completion sent through `cvestream.http` (`trust_env=False`, system trust store, the existing retry policy);
> - the response is validated with a Pydantic model;
> - a timeout, a 4xx/5xx, a 429 after retries, invalid JSON or a schema mismatch gives `None` and an `llm.failed` log, and never raises out of the pipeline
>
> **Given** a run
> **When** `max_calls_per_run` is reached
> **Then** the remaining tasks get `None` (`llm.budget_exhausted` logged once) and their items publish without enrichment
>
> **Given** a task, a vulnerability, an input hash, a prompt version and a model
> **When** the same key is asked again
> **Then** the stored answer in the new `llm_verdict` table is reused without an HTTP call. Each row keeps the model, the prompt version, the input hash, the output and the time: it is the audit trail
>
> **Given** the pipeline thread
> **When** it needs completions
> **Then** it calls an injected `Enricher` port. `app/` implements the port by submitting the coroutines to the running loop and waiting with a timeout. The calls happen after matching and before `State.transaction()` opens, and the verdicts and their references on `publication` are written inside that transaction (one Alembic revision)
>
> **Given** import-linter
> **When** the contracts run
> **Then** `cvestream.llm` sits in the `config | sources | state` layer and does not import httpx directly
>
> **Given** the tests
> **When** they run
> **Then** success responses come from recorded provider responses (respx), transport-error cases use synthetic fixtures (the documented exception in `project-context.md`), and a `live` test calls the provider only when the key is set
>
> **Acceptance criteria (AI summary, FR-33):**
>
> **Given** `llm.summary` set to `off`, `on_overflow` (the default once the LLM is enabled) or `always`, overridable by a product entry's `summary` field (v1 contract, schema regenerated)
> **When** an item is decided and its first matched entry's effective setting asks for a summary (`on_overflow`: the description is longer than `render.description_max_chars`)
> **Then** the summary task runs once per vulnerability and description hash. Every endpoint reuses it
>
> **Given** a model answer
> **When** it is validated
> **Then** it must be JSON `{"summary": "…"}`, at most 220 characters, and contain no version-like token (`\d+\.\d+`), no CVE ID, no URL and no exploitation wording. Otherwise it is rejected and the item falls back to story 6.2's truncation
>
> **Given** a decision with an accepted summary
> **When** it is recorded and rendered
> **Then** the publication references that `llm_verdict` row, and the first `<p>` shows `Summary (AI): …` in place of `Description:`. The verbatim description follows after the fold, and the provenance line names the model and the prompt version
>
> **Given** a published item
> **When** the description changes later
> **Then** the published item keeps its summary. Only a later `[UPDATE]` decision (`kev` or `band-*`) whose description hash differs gets a new summary
>
> **Acceptance criteria (AI classification, FR-28):**
>
> **Given** `llm.classify: true` and a vulnerability that story 6.2's chain leaves at `None`
> **When** it is decided
> **Then** the classify task asks for one code from the closed list. An answer outside the list gives `None`. An accepted code is stored with source `llm` and shown as `<code> (AI)`; a deterministic code never triggers a call
>
> **Given** a cycle
> **When** `cycle.summary` is logged
> **Then** it has `llm` counts (`calls`, `cache_hits`, `failures`, `budget_exhausted`) and `description` gains `summary`
>
> Documentation: architecture (the LLM section), `docs/configuration.md` (settings, data egress, self-hosted providers, the product `summary` field), `docs/operations.md` (`(AI)` marker, `Summary (AI):`), `settings.example.yaml`, `endpoints.example.yaml`, README, CHANGELOG.
>
> ### Story 6.4: LLM context filter
>
> As a team lead,
> I want to describe what we run and have CVEs that cannot apply flagged or dropped,
> so that the channel shows what concerns us.
>
> **Acceptance criteria:**
>
> **Given** an endpoint with `llm_context: {description, on_not_applicable: annotate | drop, on_doubtful: annotate | ignore}` (v1 contract, schema regenerated; a product entry may override `on_not_applicable`)
> **When** a vulnerability passes every other rule for that endpoint
> **Then** the context task judges it from the source text (never from a story 6.3 summary) as `applies`, `doubtful` or `not_applicable`, with a reason of at most 100 characters. The answer is cached per vulnerability, input hash and context hash
>
> **Given** a `not_applicable` verdict and `on_not_applicable: drop`
> **When** the vulnerability is not known-exploited
> **Then** it is not published, and a `suppression` row (endpoint, vulnerability, verdict, time) is written in the run's transaction (Alembic revision)
>
> **Given** a known-exploited vulnerability
> **When** the verdict is `not_applicable` or `doubtful`
> **Then** it is published, annotated, whatever the mode. A suppressed vulnerability that later becomes known-exploited is published as new
>
> **Given** an annotation
> **When** the item is rendered
> **Then** the facts line shows `context: doubtful (AI)` or `context: not applicable (AI)`, and the reason follows after the fold
>
> **Given** an LLM failure or a spent budget
> **When** the filter would run
> **Then** the item is published without annotation and is never dropped
>
> **Given** a cycle
> **When** `cycle.summary` is logged
> **Then** it has per-endpoint `context` counts (`applies`, `doubtful`, `not_applicable`, `dropped`). In annotate mode, `not_applicable` is the shadow count to review before enabling drop
>
> **Given** `endpoints.example.yaml` and the JSON Schema
> **When** `llm_context` is documented
> **Then** both say plainly that the descriptor and the matched product names are sent to the configured LLM provider. The daemon logs `config.llm_context_ignored` when an endpoint sets it while the LLM is disabled
>
> Documentation: `docs/configuration.md` (egress, shadow-mode advice), `docs/operations.md`, `docs/config-contract.md`, README, CHANGELOG.

### 4.3 Architecture (`architecture.md`)

**Runtime configuration (static settings sentence). ADD at the end:**

> `render.description_max_chars` (story 6.2). `llm.enabled` (default false), `llm.base_url`, `llm.model`, `llm.api_key` (`*_FILE`), `llm.timeout`, `llm.max_calls_per_run`, `llm.summary` (`off` | `on_overflow` | `always`), `llm.classify` (story 6.3).

**Libraries. ADD:**

> No library for the LLM: one OpenAI-compatible chat-completions client over `cvestream.http`. Rejected: LiteLLM as a library (its own HTTP stack would bypass `trust_env=False` and the trust-store rule; a LiteLLM proxy works as a `base_url`), vendor SDKs.

**New section after Data Architecture. ADD:**

> ### LLM enrichment (epic 6)
>
> - **Optional, off by default, fail-open.** Every task returns a value or `None`. A failure, a timeout or a spent per-run budget never raises out of the pipeline and never delays or blocks an item (FR-32, NFR-1).
> - **Package `cvestream.llm`** (layer `config | sources | state`): `client.py` (chat completions through `cvestream.http`, Pydantic response models), `tasks.py` (one prompt per task, each with a version; output validation). No direct httpx import.
> - **Flow:** match → read cached verdicts → `Enricher` port for the missing ones (the pipeline thread submits coroutines to the running loop through `app/` and waits with a timeout) → `State.transaction()`: decide, write verdicts, publications and suppressions → render. No LLM call ever happens while the transaction is open.
> - **Determinism:** `llm_verdict` (task, vulnerability, input hash, prompt version, model, output, created_at) is both the cache and the audit trail. A publication references the verdicts it used, and they are never regenerated for it. A later answer never re-publishes an item.
> - **Tasks:**
>   - `classify`: closed code list, only when the deterministic chain gives `None` (story 6.3).
>   - `summary`: one per vulnerability and description hash, shared by every endpoint; a new one only for an `[UPDATE]` item whose description changed (story 6.3).
>   - `context`: per endpoint context; KEV annotate-only; drops recorded in `suppression` (story 6.4).
> - **Never from the LLM:** versions, fixed releases, scores, CVE IDs, exploitation status. Summary output containing them is rejected.
> - **Egress (NFR-7):** direct connection, as for every outbound call (no proxy support). Advisory text is sent for every task. An endpoint's context descriptor and its matched product names are sent only for `context`.

**Feed cache rules (story 1.6), body sentence. OLD (excerpt):**

> … a facts line (band · highest CVSS · exploited · published · updated when it is another day), the matched products, the full description, the affected products …

**NEW (excerpt):**

> … a facts line (band · impact code from `publication`, left out when `NULL`, `(AI)` when the LLM chose it (stories 6.2 and 6.3) · highest CVSS · exploited · published · updated when it is another day · the context annotation when there is one (story 6.4)), the matched products, then either the description cut at a sentence boundary within `render.description_max_chars` with `…` (story 6.2) or `Summary (AI):` and the referenced summary (story 6.3), the affected products, then the full description when it was cut or summarised, the context reason, the IDs, each source's CVSS, the KEV detail, the source records, the references, and a final provenance `<p>` built from decision-time values (story 6.2; not on group items) …

**Correlation and publication rules. ADD:**

> - Impact code (story 6.2, FR-28): `domain/classification.py`, pure. KEV CWE → KEV name → (`llm`, story 6.3) → `None`; the most severe code wins. Stored on `publication` with its source at decision time and never recomputed.
> - CERT-EU stated score (story 6.1, FR-29): parsed by the adapter, per CVE, as a `cert_eu` `CvssScore` with version `None`. An endpoint's `cert_eu_early_warning` exempts vulnerabilities carrying a `cert_eu` record from `require_score`.
> - Context filter (story 6.4, FR-34): evaluated after `match_outcome()` returns a `MatchResult`. A drop writes `suppression` in the run's transaction, and a known-exploited vulnerability is never dropped.

**Logical tables. OLD:**

> - Logical tables: `vulnerability`, `alias`, `source_record`, `publication`, `source_cursor`, `feed_cache`.

**NEW:**

> - Logical tables: `vulnerability`, `alias`, `source_record`, `publication`, `source_cursor`, `feed_cache`, `llm_verdict` (story 6.3), `suppression` (story 6.4).

**Logging. OLD:**

> `cycle.summary` per run: per-source result, per-endpoint published count, pass-throughs on unknown score and unknown versions, and items held back by `require_score` (NFR-4, story 5.3).

**NEW:**

> `cycle.summary` per run: per-source result, per-endpoint published count, pass-throughs on unknown score and unknown versions, items held back by `require_score` (NFR-4, story 5.3), impact-code sources (story 6.2), description modes (stories 6.2 and 6.3), LLM calls, cache hits, failures and budget exhaustion (story 6.3), and per-endpoint context outcomes (story 6.4).

**Key layout (Valkey) JSON values. NEW:**

> ```
> cvestream:v1:endpoint:{id}            JSON {name, enabled, min_cvss, kev_only, require_score, group_by_product, cert_eu_early_warning, llm_context}
> cvestream:v1:endpoint:{id}:products   JSON [{name, aliases[], exclude[], min_version, match_description, exact, summary, llm_context}]
> ```

**Project tree. ADD** `src/cvestream/llm/` (`__init__.py`, `client.py`, `tasks.py`) and `src/cvestream/domain/classification.py`, plus `tests/fixtures/llm/`.

**Component boundaries and the import-linter layers. ADD** `cvestream.llm` to the `config | sources | state` layer. **API boundaries table. ADD** a row: "Outbound to the LLM provider | egress | `llm/` only, through `http.py`".

**Requirements to Structure Mapping. ADD:**

> | FR-28 impact code | `domain/classification.py`, `sources/cisa_kev.py`, `pipeline/render.py`, table `publication` |
> | FR-29 CERT-EU early warning | `sources/cert_eu.py`, `domain/matcher.py`, `config/models.py` |
> | FR-30 truncation | `pipeline/render.py`, `settings.py` |
> | FR-31 provenance | `pipeline/render.py`, table `publication` |
> | FR-32, NFR-7 LLM foundation | `llm/`, `settings.py`, `app/` (Enricher), table `llm_verdict` |
> | FR-33 AI summary | `llm/tasks.py`, `pipeline/run.py`, `pipeline/render.py` |
> | FR-34 context filter | `llm/tasks.py`, `pipeline/run.py`, `config/models.py`, table `suppression` |

### 4.4 Project context (`project-context.md`) and `AGENTS.md`

**Technology stack, Rejected. ADD** `LiteLLM (library), vendor LLM SDKs`.

**Layering. ADD:**

> - `llm` sits with `config`, `sources` and `state`; it reaches the network only through `cvestream.http` (no direct httpx import). `pipeline` calls LLM tasks only through the injected `Enricher` port, and never while `State.transaction()` is open.

**Recall over volume. ADD:**

> - The only judgment-based drop is the opt-in LLM context filter in drop mode (story 6.4); it never drops a known-exploited vulnerability and always writes a `suppression` row.

**Critical rules. ADD (new subsection "LLM enrichment"):**

> - Off by default and fail-open: any failure or a spent budget gives `None`, and the item publishes.
> - Every answer is stored in `llm_verdict` (task, vulnerability, input hash, prompt version, model) and reused. A published item never gets a regenerated answer. Bump the prompt version whenever a prompt changes.
> - AI-written text and codes always carry `(AI)` in the first `<p>`. Numbers, versions, CVE IDs and exploitation status never come from the LLM.

**Rendering rule. OLD (excerpt):**

> … source version text is shown verbatim, never reformatted — except in a group item's member lines …

**NEW (excerpt):**

> … source version text is shown verbatim, never reformatted — except in a group item's member lines … A description longer than `render.description_max_chars` is cut at a sentence boundary in the first `<p>` and shown in full after the fold (story 6.2).

**Testing. ADD:**

> - Exception to recorded fixtures: LLM transport errors (timeout, 429, 5xx, malformed JSON) can't be recorded on demand, so they may use synthetic fixtures in `tests/fixtures/llm/`, clearly named (`synthetic_429.json`). Successful LLM responses are recorded.

**`AGENTS.md`, Key rules. ADD:** `llm` in the library-ownership sentence ("`httpx` only in `sources/` and `http`" stays true), and one line: "LLM enrichment is optional and fail-open; answers are cached in `llm_verdict` and frozen once published."

### 4.5 Other artifacts

- **`docs/configuration.md`:** `cert_eu_early_warning`, `render.description_max_chars`, `llm.*`, the product `summary` field, `llm_context` (with an egress warning and shadow-mode advice), and the trade-off paragraph under `require_score`.
- **`docs/operations.md`:** item format (impact code, `(AI)`, `Summary (AI):`, truncation, context annotation, provenance line) and the new `cycle.summary` counters.
- **`docs/sources.md`:** the CERT-EU stated score and KEV `cwes`.
- **`docs/config-contract.md`:** the new endpoint and product fields.
- **Same-commit companions of `config/models.py`:** `endpoints.example.yaml` and `schemas/config-v1.json` (stories 6.1, 6.3, 6.4). `settings.example.yaml` changes for stories 6.2 and 6.3.
- **CHANGELOG and README:** updated by each story.
- **`sprint-status.yaml`:**
  - add `epic-6: backlog`, its four stories in `backlog`, and `epic-6-retrospective: optional`;
  - waves comment: `Epic 6 (starts when epic-5 is done; course correction 2026-12-06, enrichment)`, `Wave 15: 6-1 | 6-2`, `Wave 16: 6-3`, `Wave 17: 6-4`;
  - dependencies `6-1: 2-1, 4-1 · 6-2: 1-4, 5-1 · 6-3: 6-2 · 6-4: 6-3`;
  - wave 15 caveat: 6-1 and 6-2 share `docs/sources.md` and CHANGELOG, and 6-2 owns the wave's only Alembic revision.
- **Story 3.2 (CLI):** expose `cert_eu_early_warning`, `llm_context` and the product `summary` field.

### 4.6 Considered and not retained

- A CVSS-vector "how it's reached" line, a "Fix: upgrade to X" line, a KEV ransomware badge and `requiredAction`/`dueDate` in the first line, EPSS in words, the context in the feed description: dropped for the character budget and focus.
- A plain-language gloss after the code (`RCE: attacker can run code on your server`): the developers know the codes.
- Running the LLM on every item as a cross-check: it doubles the cost and has no disagreement policy.
- CVE.org records or CISA Vulnrichment as a CWE source without NVD: a possible later epic.
- A "filtered out" feed and a `cvestream why CVE-…` lookup: possible later; the `suppression` table is the foundation.
- **Known limitation, not addressed:** `exact: true` entries can't match CERT-EU's free-text product lists, so they still wait for EUVD (`docs/configuration.md` already documents it).

## 5. Implementation handoff

- **Scope:** Moderate. A new epic, a new optional subsystem and contract changes, but no replan.
- **Planning artifacts:** after approval, the developer agent applies sections 4.1 to 4.4 and `sprint-status.yaml` in one docs commit on its own branch and PR, as for the earlier proposals.
- **Stories:** `bmad-create-story` creates 6.1 and 6.2 (wave 15, in parallel; one branch and PR each, `story-6-<n>-<slug>`), then 6.3 and 6.4 in order. The Alembic revisions go in story order: 6.2, then 6.3, then 6.4.
- **Success criteria:**
  - every gate command passes;
  - with the LLM disabled, the existing goldens change only where 6.1 and 6.2 intend;
  - no item is posted again after deployment, restart or replay (`test_restart_no_repost.py`);
  - a respx test proves zero calls when `llm.enabled` is false;
  - a KEV item is never dropped by the context filter;
  - the docs match the behaviour in the same PR.
- **After epic 6:**
  - Cyprien enables `cert_eu_early_warning` on the team's endpoints;
  - then the LLM in `on_overflow` mode;
  - then `llm_context` in annotate mode for a week, reviewing the `not_applicable` counts before switching any endpoint to drop.
