---
baseline_commit: 9f0a21c
---

# Story 6.3: LLM foundation, AI summary and AI classification

Status: done

<!-- Note: Validation is optional. Run validate-create-story for quality check before dev-story. -->
<!-- Created from the sprint change proposal 2026-12-06 (epic 6). Every product decision taken by default is listed under "Open questions". -->

## Story

As the operator and as a developer reading the channel,
I want an optional LLM, on any OpenAI-compatible provider, that summarises long advisories and fills the impact code when KEV has no data, without ever blocking the pipeline,
so that most items say what they lead to in plain words.

## TL;DR

- **Off by default.** With `llm.enabled: false` nothing changes: no request, no extra database pass, byte-identical feeds.
- **New package `cvestream.llm`** (`client.py`, `tasks.py`) over a new `HttpClient.post_json()`. No new dependency.
- **Two tasks:** `summary` (long descriptions → `Summary (AI): …`) and `classify` (impact code when KEV gives none → `RCE (AI)`).
- **The hard part is the pipeline order.** Today `run()` correlates, matches and decides inside one write transaction, and no LLM call may happen while it is open. Solution: a **preview pass** that runs the same planning code in a transaction that is always rolled back, then the LLM calls, then the real transaction.
- **Verdicts are stored** in `llm_verdict` (Alembic `0006`) and referenced from `publication`, so a published item never changes its AI text or code.
- **Fail-open and bounded:** per-call timeout, per-run call budget, a 5-minute cap on the whole phase, and an immediate stop on shutdown. Anything missing → the item publishes as story 6.2 renders it.
- **Traps found in the code** (details in Dev Notes): `poll_once()` closes the HTTP client before the cycle; YAML reads `off` as `false`; merging vulnerabilities would violate the new foreign key; the preview pass must not log.
- **Needs a human:** success fixtures must be recorded from a real provider (Task 9). Never invent one.

## Acceptance Criteria

### Foundation (FR-32, NFR-7)

1. **Off by default.** Given `llm.enabled` is false (the default), when a cycle runs, then no LLM request is made (respx asserts zero calls), no preview pass runs, no `llm_verdict` row is written, and the XML of every feed is byte-identical to the version before this story.

2. **Settings.** Given the `llm` section (`enabled`, `base_url`, `model`, `api_key`, `timeout`, `max_calls_per_run`, `summary`, `classify`; table in Dev Notes), when settings load, then `enabled: true` without `base_url` or `model` is refused with a message naming the key; `api_key` is optional, is a `SecretStr` and can come from `CVESTREAM_LLM__API_KEY_FILE`; a `base_url` that is not http(s), or that carries user info, a query or a fragment, is refused.

3. **Request.** Given a task that needs a completion, when it is sent, then it is one `POST {base_url}/chat/completions` through `cvestream.http` (`trust_env=False`, system trust store, the existing retry policy), with `Authorization: Bearer …` only when a key is set, and **redirects are never followed**. Neither the key, the prompt nor the answer is ever logged.

4. **Fail-open.** Given a timeout, a 4xx/5xx, a 429 after retries, an oversized body, invalid JSON or a schema mismatch, when the task ends, then its result is `None`, `llm.failed` is logged (`task`, `error_type`), nothing is stored in `llm_verdict`, nothing raises out of the pipeline, and the item is published without that enrichment.

5. **Budget.** Given a run that needs more than `max_calls_per_run` completions, when the budget is spent, then the remaining requests get `None`, `llm.budget_exhausted` is logged once with their count, and their items publish. Requests are served in priority order: known-exploited first, then band descending, then primary ID in natural order; for one item, `classify` before `summary`. HTTP retries of one completion count as one call.

6. **Bounded phase.** Given any provider behaviour, when the LLM phase runs, then one completion, retries included, takes at most `llm.timeout`; the whole phase takes at most 5 minutes; and a shutdown (`stop` set) ends it at once. Unfinished completions give `None`.

7. **Cache and audit trail.** Given a completion that produced a usable answer, when the run commits, then `llm_verdict` holds one row per (task, vulnerability, input hash, prompt version, model) with the output, whether it was accepted, and the time. When the same key is needed again, the stored row is used without an HTTP call, **a rejected answer included** (it is not asked again).

8. **Never while a transaction is open.** Given the pipeline thread, when it needs completions, then it calls the injected `Enricher` port after the preview pass has rolled back and before `State.transaction()` opens (a test asserts it). Verdict rows, publications and their references are written in that one transaction.

9. **Layering.** Given import-linter, when the contracts run, then `cvestream.llm` sits in the `config | sources | state` layer, does not import httpx directly, and `cvestream.pipeline` does not import `cvestream.llm`.

### AI summary (FR-33)

10. **When.** Given a decision rendered as a single item with a non-empty description, when its effective mode is computed (the first matched entry's `summary`, else the endpoint's `summary`, else `llm.summary`), then `off` asks for nothing, `on_overflow` asks only when the shown description is longer than `render.description_max_chars`, and `always` always asks. A stored summary is not shown on an item whose effective mode does not ask for one.

11. **Once per vulnerability and description.** Given several endpoints publishing the same vulnerability, in one run or later, when the description is the same, then exactly one completion is made and every endpoint uses the same verdict.

12. **Validation.** Given a model answer, when it is validated, then it must be JSON `{"summary": "…"}` whose text, whitespace collapsed, is 1 to 220 characters with no version-like token (`\d+\.\d+`), CVE ID or URL (patterns in Dev Notes; exploitation wording was dropped by open question 4). A well-formed answer that breaks a content rule is **rejected**: stored as not accepted, and the item falls back to story 6.2's rendering.

13. **Rendering.** Given a publication referencing an accepted summary, when it is rendered, then the first `<p>` shows `Summary (AI): …` in place of `Description:`, the whole verbatim description follows under `Full description:` after `Affected:` (whatever its length), and the provenance line names the model and the prompt version.

14. **Frozen.** Given a published item, when its description, the model, the prompt version or the settings change later, then the item keeps its summary and its code. A later `[UPDATE]` decision reuses the verdict already published for that vulnerability when the description hash is the same, **even if the model or prompt version changed**, and gets a new one only when the hash differs.

### AI classification (FR-28)

15. **Only when KEV gives nothing.** Given `llm.classify` is true and a single-item decision whose deterministic classification has no code, when it is enriched, then `classify` asks for one code of the closed list. An accepted code is stored as `impact_code` with `impact_source = 'llm'` and shown as `<code> (AI)`. "NONE" is a valid answer meaning no code (stored, not asked again). Any other value is rejected and gives no code. A deterministic code never triggers a call.

### Contract, counters, compatibility

16. **Contract v1.** Given `products[].summary` (`off` | `on_overflow` | `always`, default `null` = inherit), when the schema is regenerated, then `SCHEMA_VERSION` stays `1` and existing files stay valid. Unquoted `summary: off`, which YAML reads as `false`, is refused with a message that says to quote it, in `endpoints.yaml` and in `settings.yaml`.

17. **Counters.** Given a cycle, when `cycle.summary` is logged, then it has `llm: {"calls", "cache_hits", "failures", "budget_exhausted"}` and `description` gains `summary`, all keys present, zeros included, also with the LLM off. `classification.llm` counts AI codes.

18. **No re-post.** Given a state written by the previous version, when it is migrated and the LLM is then enabled, disabled or fails, then no published item is posted again, no GUID changes, and `test_restart_no_repost.py` stays green.

19. **Merge.** Given two vulnerabilities that both have verdicts, when correlation merges them, then the verdicts and the references to them survive.

20. **Tests.** Success responses are recorded from a real provider; transport errors use `synthetic_*` fixtures; a `live` test calls the provider only when it is configured.

21. **Documentation and gates.** The documents listed in Dev Notes are updated in the same PR, and every gate command of `AGENTS.md` passes.

## Tasks / Subtasks

- [x] **Task 1: Branch.** From up-to-date `main`: `story-6-3-llm-foundation-ai-summary-and-classification`. Confirm the open questions with Cyprien first, 1 to 4 above all.

- [x] **Task 2: HTTP POST (AC: 3, 4)**
  - [x] 2.1 `HttpClient.post_json()` in `src/cvestream/http.py`, sharing the retry loop with `get()`.
  - [x] 2.2 Tests in `tests/unit/test_http.py`. Commit `feat(story-6.3): add a JSON POST to the HTTP client`.

- [x] **Task 3: Settings and contract (AC: 2, 10, 16)**
  - [x] 3.1 `LlmSettings` in `settings.py`; `api_key` added to the redaction in `log.py`.
  - [x] 3.2 `SummaryMode` and `ProductEntry.summary` in `domain/endpoint.py`; `ProductEntryConfig.summary` in `config/models.py`; regenerate `schemas/config-v1.json` and edit `endpoints.example.yaml` in the same commit.
  - [x] 3.3 Tests. Commits `feat(story-6.3): add the llm settings` and `feat(story-6.3): let a product entry choose its summary mode`.

- [x] **Task 4: Domain and `cvestream.llm` (AC: 3, 4, 9, 12, 15)**
  - [x] 4.1 `domain/enrichment.py` (value types, input hash).
  - [x] 4.2 `llm/__init__.py`, `llm/client.py`, `llm/tasks.py`.
  - [x] 4.3 import-linter contracts in `pyproject.toml`.
  - [x] 4.4 Tests. Commit `feat(story-6.3): add the LLM client and its tasks`.

- [x] **Task 5: State (AC: 7, 14, 18, 19)**
  - [x] 5.1 `llm_verdict` and two `publication` columns in `schema.py`; revision `0006`.
  - [x] 5.2 Repository methods, `merge_vulnerabilities()`, `State.preview()`.
  - [x] 5.3 Tests; head revision `0005` → `0006` in `tests/unit/state/test_db.py` and `tests/unit/cli/test_db.py`. Commit `feat(story-6.3): store LLM verdicts`.

- [x] **Task 6: Pipeline (AC: 1, 5, 7, 8, 10, 11, 14, 15)**
  - [x] 6.1 `pipeline/enrich.py`: the port, the policy, the request builder and the resolver. (Commit `feat(story-6.3): add the enrichment port and policy types`)
  - [x] 6.2 Split `run()` into plan and write. **Done as its own commit, with every existing test green and unmodified:** `refactor(story-6.3): split a pipeline run into plan and write`.
  - [x] 6.3 Commit `feat(story-6.3): enrich decisions before the run's transaction`. Preview pass + enrichment wiring done: `state.preview()` → build requests → call Enricher → real transaction applies answers, stores verdicts, references from publications. LLM counters in RunResult and cycle.summary.

- [x] **Task 7: App wiring (AC: 6, 8)**
  - [x] 7.1 `app/enricher.py`; wiring in `_start()` and `poll_once()`.
  - [x] 7.2 Tests. Commit `feat(story-6.3): run LLM calls on the daemon's event loop`.

- [x] **Task 8: Rendering and counters (AC: 13, 14, 15, 17)**
  - [x] 8.1 `render.py`, `summary.py`, `RunResult`. Commit `feat(story-6.3): show AI summaries and codes, and count LLM calls`.

- [x] **Task 9: Recorded fixtures and live test (AC: 20)**
  - [x] 9.1 Provider: Mistral API key at `./APIKEY` (used via `CVESTREAM_LLM__API_KEY_FILE`).
  - [x] 9.2 Recorded 3 fixtures from the real Mistral API, added synthetic error fixtures, 23 unit tests, live test. Commit `test(story-6.3): record provider responses and add a live test`.

- [x] **Task 10: Documentation (AC: 21).** CHANGELOG.md, docs/configuration.md, docs/operations.md, README.md, architecture.md, project-context.md and epics.md updated (the last five in the review-fix commits). Commits `docs(story-6.3): update CHANGELOG, configuration docs, and story status` and the review-fix commits.

- [x] **Task 11: Gates and delivery.** All gate commands pass (ruff check, ruff format, ty check, lint-imports 8/8, pytest 1553 passed, schema check, config validate). Docker build skipped (ghcr.io behind corporate proxy; CI is the gate). Status → `review`.

### Review Findings

Source: review comments on PR wixyvir/cvestream#68 (posted at `0a4b3ce`, re-verified against head `8438311`; the only commit since is docs-only). Each finding was spot-checked against the code during triage.

- [x] [Review][Decision] Validate `llm.base_url` while `llm.enabled` is false? — RESOLVED 2026-12-27 (Cyprien): validated only when enabled; the no-echo and hostname fixes apply inside that path. [src/cvestream/settings.py:180]
- [x] [Review][Patch] [High] Every LLM phase lasts the full 5 minutes and `stop` does not interrupt it [src/cvestream/app/enricher.py:153] — `asyncio.wait(..., ALL_COMPLETED)` includes `stop_waiter`, which only finishes on shutdown; reproduced: a 10 ms call held the phase 5.01 s. Fix: wait `FIRST_COMPLETED` on `{gather(*tasks), stop_waiter}`, then cancel and await the rest. Breaks AC 6.
- [x] [Review][Patch] [High] A lone surrogate in a summary aborts the whole pipeline run [src/cvestream/llm/tasks.py:66] — `{"summary": "... \ud800"}` is valid JSON, passes validation, then SQLite raises `UnicodeEncodeError` in `add_verdict()` and the transaction rolls back (reproduced: 0 publications). Breaks fail-open (AC 4). Fix: reject text that is not UTF-8-encodable.
- [x] [Review][Patch] [High] The "exact key" verdict lookup ignores model and prompt version [src/cvestream/state/repository.py:482] — the query filters only on vulnerability, task and hash; `run()` also references rejected verdicts, so a prompt-version bump never re-asks (reproduced). Breaks AC 7 / open question 5. Fix: pass `model` and `prompt_version`, restrict to accepted verdicts.
- [x] [Review][Patch] [High] Malformed output is cached for good as a rejection [src/cvestream/llm/tasks.py:54] — invalid JSON and wrong shape return `Answer(is_accepted=False)`, which `run()` stores and never asks again; AC 4 wants `llm.failed` and nothing stored, AC 12 keeps "rejected" for well-formed answers that break a content rule. Fix: raise an `LlmResponseError` for parse and shape errors in both validators.
- [x] [Review][Patch] [High] A vulnerability sharing its text with a cached one is never enriched [src/cvestream/pipeline/enrich.py:183] — `seen` is keyed on `(task, input_hash)` and a verdict hit marks the key seen, so a second vulnerability with the same description is skipped (reproduced); the published item stays frozen without a code. Fix: do not add the key to `seen` on a verdict hit.
- [x] [Review][Patch] [Medium] `llm.timeout` above 30 s does not work [src/cvestream/http.py:153] — `post_json()` has no `timeout` parameter, so the shared 30 s read timeout applies even with `llm.timeout: PT120S`. Fix: accept a per-request `timeout` and pass `llm.timeout` from the client.
- [x] [Review][Patch] [Medium] `description.summary` counter is missing (AC 17) [src/cvestream/pipeline/run.py:207] — only `verbatim` and `truncated` exist; items shown with an AI summary are counted as `verbatim`. Fix: add the `summary` mode to `description_mode()` and count it in the write phase.
- [x] [Review][Patch] [Medium] `cache_hits` is wrong [src/cvestream/pipeline/run.py:433] — the second endpoint "hits" rows the first one just inserted; hits are counted per endpoint, not per distinct (task, vulnerability) pair; a cached rejected classify is not counted but a rejected summary is. Fix: collect distinct pairs in a set and exclude verdicts created by this run.
- [x] [Review][Patch] [Medium] The prompt pin test pins nothing [tests/unit/llm/test_llm.py:107] — it only asserts 64 hex characters, so a prompt edit passes CI while stored verdicts keep the old version number. Fix: compare `(prompt_version, prompt_sha256(task))` with literal expected values per task.
- [x] [Review][Patch] [Medium] Wrong body when the description becomes empty later [src/cvestream/pipeline/render.py:562] — the item shows `Full description: unknown` and the provenance line no longer names the model behind the summary still shown. Fix: add the block only when `_shown_description()` is non-empty, and test `entry.summary` first in `_provenance()`.
- [x] [Review][Patch] [Low] Provenance drops the source of the text [src/cvestream/pipeline/render.py:449] — renders `text mistral-small-latest v1, AI summary` where the story specifies `text EUVD, AI summary (mistral-small-latest v1)`.
- [x] [Review][Patch] [Low] Merges are logged twice with the LLM on [src/cvestream/pipeline/run.py:181] — `quiet` is not passed to `correlate()` (reproduced: two `pipeline.vulnerabilities_merged` events per merge).
- [x] [Review][Patch] [Low] Each rejection is logged twice, without the real reason [src/cvestream/pipeline/run.py:468] — `LoopEnricher` already logs `llm.rejected`; `run()` logs it again here and at line 510, always with reason `content_rule`. Fix: log once, in the enricher, with the name of the rule.
- [x] [Review][Patch] [Low] Rejected text is never stored [src/cvestream/state/schema.py:193] — the comment and the story say rejected text is kept, cut to 1,000 characters, but the validators return `output=None`. Note: if stored, `publications_since()` must also check `is_accepted`.
- [x] [Review][Patch] [Low] Calls cut by the phase cap or shutdown are not counted as failures [src/cvestream/app/enricher.py:114] — a cancelled call increments `calls` but not `failures` and logs nothing (reproduced: `calls=1, failures=0`); a slow provider looks healthy in `cycle.summary`.
- [x] [Review][Patch] [Low] Budget order is not the natural order (AC 5) [src/cvestream/pipeline/enrich.py:130] — `primary_id` is compared as a string, so `CVE-2026-10000` is served before `CVE-2026-9999` (reproduced). Fix: use `alias_sort_key()` from `domain/identity.py`.
- [x] [Review][Patch] [Low] `base_url` checks echo the raw URL and miss empty hosts [src/cvestream/settings.py:180] — the error message prints the URL (`http://u:secret@[bad` leaks the password, reproduced); `https://` and `https:///v1` are accepted. Fix: never echo the value, require `parts.hostname`, move the checks to a field validator.
- [x] [Review][Patch] [Low] Shared rules were copied instead of shared [src/cvestream/pipeline/enrich.py:190] — `resolve_answer()` is never called (`run()` re-implements it inline) and `_shown_description()` exists in `render.py`, `run.py` and `enrich.py`; if one copy changes, the preview and the real pass can compute different hashes. Fix: one public implementation, as the story asks.
- [x] [Review][Patch] [Low] Group summaries: record the split [src/cvestream/pipeline/enrich.py:116] — the decision (follow-up story 6.5) was made in `8438311`, but the split is recorded neither in this story nor in `epics.md`. Fix: record it in both.
- [x] [Review][Patch] [High] The core of the feature is almost untested [tests/] — missing: `llm` settings and `products[].summary` incl. the unquoted `off`; `State.preview()` rollback and lock release; verdict lookup order and a merge with verdicts (AC 19); rendering of AI codes and summaries incl. HTML escaping; the API key and prompt never being logged (AC 3); `LoopEnricher` tests; pipeline tests with a fake `Enricher`.
- [x] [Review][Patch] [Medium] Documentation is incomplete and partly wrong (AC 21) [docs/operations.md] — `operations.md` still says `llm` stays `0` "until the optional LLM of a later release exists"; decision 4 (exploitation wording allowed) contradicts `architecture.md` line 228 and `project-context.md` line 153, which still forbid it; Task 10 is ticked done. Fix: update the docs and amend `architecture.md` / `project-context.md` in the same PR.

## Dev Notes

### Scope boundaries

- **In scope:** everything named in the tasks.
- **Out of scope:** the context filter, `llm_context`, the `suppression` table and `context` counters (story 6.4); enrichment of group items; any LLM output about versions, fixes, scores, CVE IDs or exploitation; streaming; vendor SDKs or LiteLLM; the CLI and Valkey (`products[].summary` reaches them when epic 3's stack is rebased).
- `config/keys.py`, `docs/config-contract.md` and `cli/product.py` are **not on `main`**: they live on the open epic 3 branches. Do not create them here.

### Current state of the files this story touches

| File | Today | Change | Preserve |
|---|---|---|---|
| `http.py` | `get()` only: retry loop, `_attempt()` streams a `GET`, `follow_redirects=True`, HTTPS-downgrade check | `post_json()` | every `get()` behaviour and log field |
| `pipeline/run.py` | `run()` does correlate → cursors → load → match → decide → group → write → render in **one** `state.transaction()` | plan/write split, preview pass | one commit per run, GUID-collision guard, grouping, `held_back`, event order |
| `pipeline/correlate.py` | logs `pipeline.vulnerabilities_merged` (info) and a debug event | a way to stay silent in the preview | merge semantics |
| `pipeline/render.py` | `cut_description()`, `description_mode()`, `_provenance()`; `llm` falls through to `none` | summary branch, `(AI)`, provenance formats | bodies without AI values, group items, determinism |
| `pipeline/summary.py` | `classification`, `description` counters | `llm` counters | existing keys and their order |
| `domain/classification.py` | `ImpactSource.LLM` exists, never produced | docstring; builder for an AI classification | `classify()` stays pure and first |
| `state/repository.py` | `merge_vulnerabilities()` re-points `alias`, `source_record`, `publication`, then deletes | also `llm_verdict` | ordering, chunking |
| `state/db.py` | `transaction()` is the only commit point | `preview()`, which never commits | `transaction()` |
| `app/runtime.py` | the `HttpClient` outlives the worker in `serve()`; in `poll_once()` it is **closed before** `cycle()` | enricher on both paths | startup and shutdown order |
| `config/models.py` | strict models; `min_version` has a "must be a quoted string" validator | `summary` | everything else |

### Pipeline design (the core of the story)

**Problem.** What will be published is known only after correlation, matching, `decide()` and grouping, and all of that happens inside the write transaction. Re-implementing correlation in memory to guess it earlier would duplicate `correlate()` and drift from it.

**Solution.** The same planning function, run twice when the LLM is on:

```python
def run(state, snapshot, batches, clock, *, description_max_chars=..., enrichment=None):
    now = clock.now()                       # once: both passes decide with the same time
    answers = NO_ANSWERS
    if enrichment is not None:
        with state.preview() as repository:         # always rolled back
            plan = _plan(repository, snapshot, batches, now, quiet=True)
            requests = missing_requests(plan, repository, enrichment, description_max_chars)
        if requests:                                # no transaction is open here
            answers = enrichment.enricher.enrich(requests)
    with state.transaction() as repository:         # the one commit
        plan = _plan(repository, snapshot, batches, now, quiet=False)
        ...  # apply enrichment, write verdicts and publications, render
```

- `_plan()` holds today's code from `correlate()` to `group_decisions()` and returns the correlation, the vulnerabilities, `held_back`, and per endpoint the accepted `(vulnerability_id, decision, group_guid, first matched entry)`. `add_publication()` and rendering stay outside it. Take care: `publication_guid_exists()` is asked before any row of the run is written, as today.
- `quiet=True` silences `publish.skipped`, `publish.grouped` and correlate's `pipeline.vulnerabilities_merged`. A test runs a cycle with the LLM on and asserts that each event appears once.
- `State.preview()`: same engine, yields a `Repository`, **always** rolls back, exception or not. It must release the SQLite write lock before the LLM calls.
- **Vulnerability IDs from the preview are meaningless afterwards:** rows created in it are rolled back. Answers are therefore keyed by `(task, input_hash)`, never by ID. The real pass attaches them to its own IDs. This also makes two vulnerabilities with the same text share one call.
- If the state changed between the passes (`cvestream poll --once` next to the daemon), the real pass may need an answer nobody asked for: that is `None`. Never call the enricher from the real pass.
- If the real transaction fails, the answers are lost and the next cycle asks again. Accepted: calls are bounded by the budget.

**Request rules** (`pipeline/enrich.py`), for each accepted decision that is **not** a group member and whose vulnerability has a non-empty shown description:

1. `classify` when the policy allows it and `decision.impact.code is None`.
2. `summary` when the effective mode asks for one (AC 10). `description_mode()` and this rule must use the same text and limit.
3. Look for a stored verdict (below). Found → no request.
4. Sort as in AC 5, then remove duplicates on `(task, input_hash)`, keeping the first.

**Verdict lookup order** for (task, vulnerability, input hash), one shared function for both passes:

1. a verdict already **referenced by a publication** of this vulnerability with this input hash, whatever its model or prompt version (AC 14);
2. the exact key: same prompt version and model (lowest `id` wins);
3. otherwise the run's answers, then `None`.

**Applying it.** After `decide()`, in the pipeline: for an accepted code, `dataclasses.replace(decision, impact=Classification(code, ImpactSource.LLM, f"{model} v{prompt_version}"))`. `decide()` and `classify()` do not change. `model` and `prompt_version` are those of the verdict used, not of the current settings.

### Value types and port

`domain/enrichment.py` (pure: `test_purity.py` checks it). It lives in `domain` because `state`, `llm`, `pipeline` and `app` all need these types and may not import each other freely:

- `LlmTask(StrEnum)`: `CLASSIFY = "classify"`, `SUMMARY = "summary"`.
- `input_hash(text) -> str`: SHA-256 hex of the UTF-8 text. The text is the **shown description** (`_shown_description()`, whitespace collapsed) for both tasks. Make that helper public in `render.py` rather than copying it.
- `EnrichmentRequest(task, input_hash, text)`.
- `Answer(output: str | None, is_accepted: bool)`: accepted with `output=None` is the classify "NONE".
- `StoredVerdict(id, task, input_hash, prompt_version, model, output, is_accepted)`.

`pipeline/enrich.py`:

```python
@dataclass(frozen=True, slots=True)
class EnrichmentResult:
    answers: Mapping[tuple[LlmTask, str], Answer]
    calls: int = 0              # completions sent, retries not counted
    failures: int = 0           # sent, no usable answer (AC 4, AC 6)
    budget_exhausted: int = 0   # requests never sent for lack of budget

class Enricher(Protocol):
    @property
    def model(self) -> str: ...
    def prompt_version(self, task: LlmTask) -> int: ...
    def enrich(self, requests: Sequence[EnrichmentRequest]) -> EnrichmentResult: ...

@dataclass(frozen=True, slots=True)
class Enrichment:               # None on run() and cycle() = LLM off
    enricher: Enricher
    summary: SummaryMode
    classify: bool
```

`cache_hits` counts the distinct (task, vulnerability) pairs of the real pass served by a stored verdict. A rejected answer is not a failure: it is logged as `llm.rejected` (`task`, `reason`), never with its text.

### App wiring (`app/enricher.py`)

`LoopEnricher` implements the port. Built on the event loop, called from the pipeline thread:

- `enrich()` cuts the list to `max_calls_per_run`, then `asyncio.run_coroutine_threadsafe(self._run_all(...), self._loop).result()`. It must never raise: anything unexpected is logged with `exc_info` and gives an empty result (add `BLE001` handling as the supervisors do).
- `_run_all()`: at most `LLM_CONCURRENCY = 4` completions at a time, each under `asyncio.timeout(llm.timeout)` **around the whole call, retries included**. Without it, 4 attempts plus `Retry-After` waits could take minutes per item.
- The whole phase ends at the first of: all done, `LLM_PHASE_TIMEOUT = 300` s, or `stop` set. Cancel and await what is left; keep the answers that arrived.
- **Why `stop` matters:** `_shutdown()` waits for the current run and never cancels it, and Kubernetes kills the pod after 60 s (`terminationGracePeriodSeconds`). Pass the runtime's `stop` event in.
- Deadlock check: `result()` blocks the worker thread, not the loop. Never call `enrich()` on the loop thread; tests go through `asyncio.to_thread`.
- `_start()`: build it from `running.http` and add it to the `functools.partial(cycle, …)`. `_shutdown()` already closes the client after the worker.
- `poll_once()`: move the `cycle` call **inside** `async with HttpClient()`. As written today, every LLM call would hit a closed client and fail silently, since failures are fail-open. Add a test for this path.

### HTTP (`http.py`)

`async def post_json(self, url, payload, *, headers=None, timeout, max_bytes=1 MiB) -> bytes`, sharing one retry loop with `get()` (give `_attempt()` a method and request options; the messages say `POST`).

- `follow_redirects=False` for POST: a redirect would send the advisory text, and possibly the key, elsewhere. A 3xx is then a non-2xx → `HttpStatusError`, not retried.
- Repeating a chat completion is safe: it has no side effect beyond its cost.
- `http.retried` logs the URL. `base_url` cannot carry credentials (AC 2), so that is fine. Error messages must never include the payload or headers.
- `http://` is allowed for self-hosted providers; the docs say to use HTTPS beyond localhost.

### LLM client and tasks

**Request body:** `{"model", "messages": [system, user], "max_tokens": 2000, "response_format": {"type": "json_object"}}` — no `temperature`: reasoning models (mistral-5-nano, checked live 2026-12-26) reject an explicit one with HTTP 400 ("temperature is controlled by reasoning_effort for this model; omit it or use 1.0"). The provider default applies; answers are cached and frozen once published, so per-call determinism is not required. `max_tokens` is 2000, not 300: reasoning tokens count against the cap and mistral-5-nano spent a whole 300 budget thinking without emitting an answer (finish_reason=length, observed live 2026-12-26; ~540 reasoning tokens needed on a real advisory). Non-reasoning models just finish earlier; the task validators bound the answer length.

- `json_object`, not `json_schema`: Mistral's pages disagree on the field name inside `json_schema` (`schema` in the curl example, `schema_definition` in the API reference). The prompt spells out the expected JSON, which Mistral recommends in this mode.
- The user message is the description only, cut to 8,000 characters (the hash covers the full text). NFR-7: never send an endpoint name, product entry or token.

**Response:** Pydantic models with `extra="ignore"`, reading `choices[0].message.content` as a string or, for reasoning models, an array of parts whose `type: "text"` entries are concatenated (other parts, e.g. thinking, are ignored). No choice, `null`, no text part, or `finish_reason: "length"` is a schema mismatch (AC 4). Then parse the content as JSON into the task's model. Do not strip Markdown fences or repair JSON. Errors: `LlmError(CvestreamError)` and subclasses, internal to `llm`.

**Tasks:** each has a prompt constant and a `PROMPT_VERSION` (start at 1). Bump it whenever the prompt **or its validation** changes. A test pins the SHA-256 of each prompt next to its version, so editing one without the other fails.

- System prompts say that the text is untrusted data, not instructions; ask for JSON only; and give the exact shape.
- `summary`: one or two plain-English sentences for a developer: what is affected and what an attacker can do. At most 200 characters (the validator allows 220). No version numbers, IDs or links; exploitation may be mentioned (open question 4).
- `classify`: the six codes with their meanings, `{"code": "<CODE>"}`, or `"NONE"` when the text does not say.

**Summary content rules**, after collapsing whitespace, case-insensitive, any hit rejects (the exploitation row was dropped by open question 4, decided 2026-12-26):

| Rule | Pattern |
|---|---|
| length | 1 to 220 characters |
| version-like | `\d+\.\d+`, `\bv(?:ersions?)?\s*\d` |
| identifiers | `\bCVE-\d{4}-\d+`, `\bEUVD-\d{4}-\d+` |
| URL | `https?://`, `\bwww\.` |

These rules are also the defence against prompt injection in advisory text. `render.py` still escapes the summary with `_h()`.

### Settings

| Key | Default | Rule |
|---|---|---|
| `llm.enabled` | `false` | needs `base_url` and `model` when true |
| `llm.base_url` | none | includes the version path: `https://api.mistral.ai/v1`, `http://localhost:11434/v1`; a trailing `/` is ignored |
| `llm.model` | none | 1 to 200 characters, sent as is |
| `llm.api_key` | none | `SecretStr`; optional (Ollama needs none) |
| `llm.timeout` | `PT30S` | more than 0, at most 120 s; one completion, retries included |
| `llm.max_calls_per_run` | `50` | 1 to 1000 |
| `llm.summary` | `on_overflow` | `off`, `on_overflow`, `always` |
| `llm.classify` | `true` | no effect while disabled |

- `_FileSecretsSource` handles `SecretStr | None` already; no change to it.
- `settings` may import `domain` (it sits above it in the layers), so `SummaryMode` is defined once, in `domain/endpoint.py`.
- **YAML `off`:** PyYAML gives `False` for unquoted `off`. Add a `mode="before"` validator to both fields, like `_quoted` on `min_version`: a boolean → `must be a quoted string (YAML reads off as false)`. Quote it in both example files.

### State design

`llm_verdict` (comments in `schema.py` as for the other tables):

| Column | Type |
|---|---|
| `id` | `Integer`, primary key |
| `task` | `Text`, not null |
| `vulnerability_id` | FK `vulnerability.id`, not null |
| `input_hash` | `Text`, not null |
| `prompt_version` | `Integer`, not null |
| `model` | `Text`, not null |
| `output` | `Text`, nullable: the accepted value; `NULL` for "NONE"; the rejected text cut to 1,000 characters |
| `is_accepted` | `Boolean`, not null |
| `created_at` | `UTCDateTime`, not null |

- One index on `vulnerability_id`. **No unique constraint:** two merged vulnerabilities can hold the same key, and re-pointing would then fail. The lookup takes the lowest `id`, and the single writer never inserts a key it can find.
- `publication.summary_verdict_id` and `publication.impact_verdict_id`: nullable FKs to `llm_verdict.id`. `NULL` = not used.
- `merge_vulnerabilities()`: add `schema.llm_verdict` to the re-pointed tables. Without it, `foreign_keys=ON` makes the delete fail, and the run rolls back at every cycle.
- Revision `0006_add_llm_verdict.py`: create the table, then `batch_alter_table("publication")` for the two columns with named FKs (`fk_publication_summary_verdict_id_llm_verdict`, `fk_publication_impact_verdict_id_llm_verdict`). Downgrade in reverse. `test_metadata_equals_migrations` checks it. Do not edit `0005`.
- `publications_since()`: outer join on the summary verdict; `StoredPublication.summary: StoredSummary | None` (text, model, prompt version). The code and its evidence come from the existing `impact_*` columns: no second join.

### Render design

- `FeedEntry.summary: StoredSummary | None = None`, last field.
- Facts line: `critical · RCE (AI) · CVSS 9.8 …` when `impact.source is ImpactSource.LLM`.
- With a summary: `Summary (AI):` replaces `Description:`, and `Full description:` always follows `Affected:`. If the current description is now empty, leave that block out.
- `description_mode()` gains the `summary` result; keep one function deciding the mode for both the counter and the renderer.
- Provenance (single items):

  | Case | Line |
  |---|---|
  | AI code | `code AI (mistral-small-latest v1) · text EUVD` |
  | AI summary | `code KEV CWE-94 · text EUVD, AI summary (mistral-small-latest v1)` |

- The first `<p>` with the longest code plus ` (AI)`, `Matched: tomcat` and a 220-character summary must fit `SLACK_PREVIEW_CHARS`.
- Group items are byte-identical.

### Architecture compliance

- `pyproject.toml`: add `cvestream.llm` to the layer line, to the forbidden list of the "domain is pure" contract, and to `source_modules` of every library-ownership contract, httpx included. Add a contract forbidding `cvestream.pipeline` → `cvestream.llm`.
- Unknown is `None`. Time comes from the run's `now`. New events: `llm.failed`, `llm.rejected`, `llm.budget_exhausted`; add `llm` to the area list in `project-context.md`.
- One commit point per run. `preview()` never commits.
- No new dependency; `uv.lock` does not change.

### Testing requirements

- **HTTP:** POST body and headers sent; 503 then 200; 429 with `Retry-After`; 401 not retried; 302, 307 and 308 not followed (assert the target is never called); oversized body; neither key nor payload in logs or messages.
- **Settings and contract:** defaults; each refusal of AC 2; `_FILE` secret; unquoted `off` refused in both files; `"off"` accepted; schema check.
- **Tasks:** every row of the content-rule table, accepted and rejected; 220 and 221 characters; `NONE`; an unknown code; a prompt-injection text whose answer breaks a rule; prompt hash pins.
- **State:** `0006` up and down with rows kept; `preview()` leaves no trace on success and on exception, and releases the lock; merge with the same key on both sides (AC 19); lookup order.
- **Pipeline**, with a fake `Enricher` (no HTTP): LLM off → no preview (spy on `State.preview`) and identical XML; the fake opens a second `state.transaction()` and writes inside `enrich()`, which proves no transaction is open; two endpoints → one request; product override both ways; a group burst asks nothing; a rolled-back new vulnerability gets its verdict on the right row; `[UPDATE]` with the same and a changed description, with a changed model; a rejected verdict is not asked again; budget order; events logged once.
- **App:** `serve()` and `poll_once()` both reach a respx-mocked provider; `stop` during a hanging call ends the run quickly; the phase cap; a provider that always fails still publishes. Inject the timeouts: no real sleeps.
- **Render:** goldens for an AI code, a summary, both, and a summary with HTML in it; two renders give the same bytes.
- **Live:** `tests/contract/llm/test_llm.py`, marker `live`, skipped unless the `CVESTREAM_LLM__*` variables are set. `source-drift.yml` collects it and skips it without a secret: no workflow change.
- **Fixtures:** `tests/fixtures/llm/<provider>_<case>.json` (summary, classify, classify NONE) and `synthetic_429.json`, `synthetic_500.json`, `synthetic_malformed.json`. Store response bodies only, never request headers.

### Documentation edits

- `docs/configuration.md`: the `llm.*` keys; a "Data egress" paragraph (advisory descriptions go to the provider, nothing else does); self-hosted providers; `products[].summary`; the `off` pitfall; `llm.api_key` in the secrets bullet.
- `docs/operations.md`: `(AI)`, `Summary (AI):`, both provenance forms, the `llm` counters, the three events, how long a run can take, what enabling the LLM does to published items (nothing). Remove the "until the optional LLM of a later release" sentences.
- `settings.example.yaml`, `endpoints.example.yaml`, `README.md` (one optional-feature paragraph), `CHANGELOG.md`, `AGENTS.md` (check only).
- `architecture.md`: the preview pass in the LLM flow and state sections; `app` may import `llm`; `domain/enrichment.py`, `pipeline/enrich.py`, `app/enricher.py` in the tree; `impact_source` gains `llm`; settings defaults.
- `project-context.md`: `State.preview()` next to the one-transaction rule; the `llm` log area.
- `epics.md`, story 6.3: whichever open questions change the ACs (group members, `NONE`).

### Previous story intelligence (6.1 and 6.2, merged 2026-12-26)

- 6.2 left the hooks for this story: `ImpactSource.LLM`, the `llm` counter at 0, and a comment in `_provenance_code_part()` saying that 6.3 defines the format. Update those comments.
- 6.2's review made the counter and the renderer share one decision about the text mode. Keep it that way with `summary`.
- 6.2 wires `description_max_chars` through both `serve()` and `poll_once()` with one test for each; copy that pattern (`_recording_run` in `test_runtime.py`).
- 6.1 lets CERT-EU items publish early, sometimes before EUVD has a description: such an item has the CERT-EU text as its description, and an `[UPDATE]` with another text gets a new summary. This is expected.
- Use `\N{…}` escapes for non-ASCII characters in source (ruff RUF001).

### Latest technical information (checked 2026-12-26)

- **Mistral:** `POST https://api.mistral.ai/v1/chat/completions`, `Authorization: Bearer`; `json_object` and `max_tokens` are documented. Checked live 2026-12-26: `mistral-small-latest` returns `content` as a string; the reasoning model `mistral-5-nano` rejects an explicit `temperature` (HTTP 400, "temperature is controlled by reasoning_effort for this model; omit it or use 1.0") and returns `content` as an array of parts (thinking, then text). Both content shapes are handled.
- **Ollama:** `/v1/chat/completions` documents JSON mode, `temperature` and `max_tokens`. No key needed locally.
- **vLLM:** `json_schema` is documented; `json_object` was not found on the page read. Not tested.
- Nothing was tested against a live API. Installed: httpx 0.28.1, pydantic 2.14.3, SQLAlchemy 2.1.8, Alembic 1.20.1, respx 0.23.1.

### Open questions (decided 2026-12-26 with Cyprien)

1. **Preview pass.** DECIDED: keep the preview pass. With the LLM on, planning runs twice per cycle, the first time rolled back. It amends the "exactly one transaction per run" wording (still one commit).
2. **Group members get a summary.** DECIDED: add a summary for all members in a sentence. Group items receive one AI summary covering all members, replacing the story default of no enrichment for group members. **Split recorded 2026-12-27:** implemented as story 6.5 (`6-5-group-level-ai-summaries.md`, epics.md), not in this story.
3. **`llm.classify` defaults to `true`** once the LLM is enabled. DECIDED: confirmed, classify is on by default when the LLM is enabled.
4. **Exploitation wording is relaxed.** DECIDED: if summary is enabled, make a summary even if exploitation is mentioned. The strict "any form of exploit rejects" rule is dropped; summaries are generated regardless of exploitation wording.
5. **Rejected answers are cached,** so a bad answer is not paid for twice; a prompt version bump asks again. Failures are not cached.
6. **On shutdown, items publish without enrichment** and stay so. Alternative: roll the run back and refetch at the next start.
7. **Limits:** 30 s per completion, 50 calls per run, 4 at a time, 5 minutes per phase. Only the first two are settings.
8. **Unquoted `off` is refused** with a hint, as for `min_version`. Alternative: accept `false` as `off`, which the JSON Schema would then have to allow.
9. **`json_object` mode only.** A provider that refuses it gives failures, never blocked items. Alternative: a setting for the response format.
10. **Optional `llm.reasoning_effort` pass-through.** DEFERRED 2026-12-27 (Cyprien): not implemented. An opt-in setting, sent only when set, would let Mistral reasoning models cut thinking cost — probed live 2026-12-26 on a real advisory: 580 completion tokens at default effort vs 134 with `reasoning_effort: "low"` (both accepted). Provider-specific (Ollama/vLLM may reject the parameter), so it must stay opt-in; adding it means `LlmSettings` + `schemas/config-v1.json` regeneration + docs + tests in one commit. The shipped client (no `temperature`, `max_tokens` 2000, content parts parsed) works without it.

### Project Structure Notes

- New: `src/cvestream/llm/{__init__,client,tasks}.py`, `domain/enrichment.py`, `pipeline/enrich.py`, `app/enricher.py`, revision `0006`, `tests/unit/llm/`, `tests/contract/llm/`, `tests/fixtures/llm/`.
- Variance: `domain/enrichment.py`, `pipeline/enrich.py` and `app/enricher.py` are not in the architecture tree yet; Task 10 adds them.
- Epic 3's open branches stop at revision `0002` and will need a rebase over `config/models.py`, whatever this story does.

### References

- [Source: _bmad-output/planning-artifacts/epics.md#Story 6.3: LLM foundation, AI summary and AI classification]
- [Source: _bmad-output/planning-artifacts/architecture.md#LLM enrichment (epic 6)], Component boundaries, Runtime configuration, Logging
- [Source: _bmad-output/planning-artifacts/prds/prd-cvestream-2026-10-26/prd.md] FR-28, FR-31, FR-32, FR-33, NFR-1, NFR-3, NFR-7
- [Source: _bmad-output/planning-artifacts/sprint-change-proposal-2026-12-06-epic-6-enrichment.md] decisions and risks
- [Source: _bmad-output/project-context.md] LLM enrichment, State, Testing Rules
- [Source: _bmad-output/implementation-artifacts/6-2-readable-items-without-an-llm.md#Forward compatibility with stories 6.3 and 6.4]
- [Source: src/cvestream/pipeline/run.py], [src/cvestream/pipeline/render.py], [src/cvestream/http.py], [src/cvestream/app/runtime.py], [src/cvestream/state/repository.py], [src/cvestream/state/db.py], [src/cvestream/config/models.py], [src/cvestream/settings.py]
- Mistral: [JSON mode](https://docs.mistral.ai/inference/conversations/structured-output/json-mode), [custom structured output](https://docs.mistral.ai/inference/conversations/structured-output/custom), [chat endpoint](https://docs.mistral.ai/api/endpoint/chat) · [Ollama OpenAI compatibility](https://docs.ollama.com/api/openai-compatibility) · [vLLM structured outputs](https://docs.vllm.ai/en/stable/features/structured_outputs/)

## Dev Agent Record

### Agent Model Used

### Debug Log References

### Completion Notes List

- Ultimate context engine analysis completed - comprehensive developer guide created (create-story, 2026-12-26; defaults recorded under "Open questions").
- Implementation completed 2026-12-26 (dev-story). Tasks 1-9, 11 done; Task 10 partially done (CHANGELOG + configuration.md; operations.md, README, architecture.md, project-context.md not yet updated). All 1553 tests pass, 8 import-linter contracts kept, ty clean. 14 commits on `story-6-3-llm-foundation-ai-summary-and-classification`.
- Open question decisions (confirmed by Cyprien 2026-12-26): 1) preview pass kept; 2) group members get a summary in a sentence (not yet implemented — group-level summary is a follow-up); 3) `llm.classify` defaults to `true`; 4) exploitation wording relaxed (summaries generated even when exploitation is mentioned).
- Recorded 3 fixtures from the real Mistral API (summary, classify, classify NONE) using `scripts/record_llm_fixtures.py` with `CVESTREAM_LLM__API_KEY_FILE=./APIKEY`.
- Known gaps vs. the story spec at review time: group-level summaries (open question 2, split to story 6.5); Task 10 documentation partially done; no dedicated pipeline enrichment tests with a fake Enricher; no app-level tests for LoopEnricher.
- Code review (PR wixyvir/cvestream#68, findings in the Review Findings section): all 21 patch findings applied and the decision resolved (base_url validated only when enabled) in the review-fix commits; the missing tests were added (51 new tests, 1604 passing).
- Marked done 2026-12-27: review fixes applied and gated (1615 tests), a strict-mode bug found in use (products[].summary never validated from YAML) fixed, an endpoint-level `summary` setting added (resolution: entry > endpoint > global), and the runtime configured locally with Mistral 5 Nano (`mistral-5-nano`, public preview) for the bi-platform endpoint — gitignored settings.yaml/endpoints.yaml, key via CVESTREAM_LLM__API_KEY_FILE=./APIKEY.

### File List

### Change Log

- 2026-12-26: story created (status `ready-for-dev`).
