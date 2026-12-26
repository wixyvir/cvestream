---
baseline_commit: d84cd7a
---

# Story 6.1: CERT-EU early warning

Status: review

<!-- Note: Validation is optional. Run validate-create-story for quality check before dev-story. -->
<!-- Created from the sprint change proposal 2026-12-06 (epic 6, enrichment), FR-29. -->

## Story

As a channel subscriber on an endpoint with `require_score: true`,
I want CERT-EU advisories to reach me without waiting for EUVD's score,
so that the early warning epic 2 built still arrives early.

Comes from the party-mode session of 2026-12-06 (`_bmad-output/planning-artifacts/sprint-change-proposal-2026-12-06-epic-6-enrichment.md`, "Problem 2"). The team's endpoints set `require_score: true` (story 4.1). The `cert_eu` adapter writes no score (`scores=()`), so every CERT-EU-only vulnerability is held back until EUVD scores it, and the ~7.5 h PHP2Shell head start of epic 2 is lost on those endpoints. CERT-EU's own text often states the score ("The vulnerability **CVE-2026-110264**, with a CVSS score of 10, ..."): 3 of the 4 recorded advisories do (2026-019, 2026-018 and 2025-008; 2025-029 has none). The sprint change proposal's "4 of 5" figure counted the RSS fixture and is inaccurate. This story reads that score and adds a per-endpoint opt-in for the advisories that state none. Story 6.1 covers **FR-29** only. FR-30 and FR-31 belong to story 6.2.

## TL;DR

- **Stated score (every endpoint).** `sources/cert_eu.py` gets a pure helper, `_stated_scores(markdown) -> dict[str, float]`. It reads "with a CVSS score of N" per CVE. `_records()` attaches `Sourced(CvssScore(N, version=None), "cert_eu", observed_at)` to that CVE's record. The score is attributed only from a sentence (or bullet line) that names exactly one CVE and states exactly one score. When that is not the case, or when two sentences disagree for one CVE, the record keeps `scores=()`.
- **This changes behaviour for every endpoint.** A CERT-EU item with a stated score is no longer "severity unknown": its band comes from the highest score (FR-24), and the `CVSS:` body line shows the CERT-EU score next to EUVD's. No new re-publish trigger is added, and nothing is posted again at deployment.
- **Opt-in `cert_eu_early_warning: bool = False`** in `domain/endpoint.Rules` and `config/models.EndpointConfig`. With it, `domain/matcher.match_outcome()` does not return `DropReason.REQUIRE_SCORE` for a vulnerability that has at least one `cert_eu` record (`vulnerability.records`). Product matching, `kev_only` and `min_cvss` stay as they are: an unscored item passes `min_cvss` with `score_unknown`, and a known score is compared.
- **Contract.** The change is additive: `schemas/config-v1.json` is regenerated, `SCHEMA_VERSION` stays `1`, and the YAML provider accepts the key at once. The Valkey provider (epic 3 stack, not on `main`) validates through `ConfigDocument` and dumps with `model_dump`, so it picks the field up without a code change.
- **Golden change:** `tests/integration/test_cert_eu_php2shell.py` changes. CVE-2026-109618 and CVE-2026-109619 are now `critical` from CERT-EU's 9.2 in run 1, so EUVD's 9.2 in run 2 is no longer a band rise and gives no `[UPDATE]`. A derived variant without the score sentence keeps the old unknown → critical path covered.
- **No state change, no migration, no render change.** Story 6.2 (parallel, wave 15) owns the wave's only Alembic revision and rewrites `pipeline/render.py`. This story touches neither.
- **Docs:** `docs/sources.md` (CERT-EU "Scores and KEV" bullet, attribution rule), `docs/configuration.md` (table row, YAML example, the "Score rules" trade-off, strict-bool pitfall), `docs/operations.md` (`held_back` wording), `endpoints.example.yaml`, `CHANGELOG.md` (`### Added` for the opt-in, `### Changed` for the stated score), plus small amendments to `architecture.md`, `project-context.md` and `epics.md`.

## Acceptance Criteria

1. **Stated score attributed per CVE (FR-29, FR-24).** Given a CERT-EU advisory whose `content_markdown` says "The vulnerability **CVE-X** ..., with a CVSS score of N", when `_records()` builds the record for CVE-X, then that record carries exactly one score, `Sourced(CvssScore(score=N, version=None, vector=None), "cert_eu", observed_at)`, with N as a float rounded to one decimal place (`10` → `10.0`). Against the recorded fixtures:
   - `cert_eu_2026_019_single_cve.json`: `2026-019:CVE-2026-110264` → `10.0`;
   - `cert_eu_2026_018_multi_cve_revised.json`: `CVE-2026-109618` → `9.2`, `CVE-2026-109619` → `9.2`, `CVE-2026-115560` → `scores == ()`. The sentence about 115560 states no score, and the per-CVE bullets and mitigation lines state none either;
   - `cert_eu_2025_008_cve_blocks.json`: `CVE-2023-48790` → `7.1`, `CVE-2024-45324` → `7.0`, `CVE-2023-40723` → `7.7` (bullet lines);
   - `cert_eu_2025_029_no_cve.json`: the advisory-only record `CERT-EU-SA2025-029` → `scores == ()`.

2. **Attribution rule: no score on doubt.** The score is taken only from a sentence or bullet line that names that record's CVE. A record keeps `scores == ()` (never `0`, never `Sourced(None)`, see Open question Q1) when:
   - no sentence pairs its CVE with a score phrase;
   - the only score sentences that name it also name another CVE, or state two scores (ambiguous);
   - two clean sentences give it different values (conflict);
   - the stated number is outside 0 to 10;
   - the phrase is inside a fenced code block.

   A clean sentence still counts when an ambiguous sentence elsewhere also names the CVE (Q4).

3. **Early-warning opt-in (FR-29).** Given an endpoint with `cert_eu_early_warning: true` and `require_score: true`, when a vulnerability that has at least one record with source `cert_eu` and no score from any source matches its products, then `match_outcome()` does not return `DropReason.REQUIRE_SCORE`. Everything else behaves as today:
   - `kev_only` still drops a vulnerability that is not known-exploited;
   - with `min_cvss` set, the item passes with `PassThrough.SCORE_UNKNOWN` ("(no score; let through)");
   - a CERT-EU item with a stated score is compared with `min_cvss` like any score (`5.0` against `7.0` → `DropReason.MIN_CVSS`);
   - a vulnerability without a `cert_eu` record is still held back (`DropReason.REQUIRE_SCORE`);
   - with `cert_eu_early_warning: true` and `require_score: false`, nothing changes (the flag has no effect, see Q8).

4. **Default unchanged.** `Rules().cert_eu_early_warning is False`, and `EndpointConfig` defaults to `False`. With the default, every existing matcher, config and pipeline test passes unchanged. The only exceptions are the CERT-EU tests that asserted `scores == ()` on advisories that do state a score (AC 1) and the PHP2Shell integration test (AC 7).

5. **Config contract (v1, additive).** `EndpointConfig.cert_eu_early_warning` is a strict `bool` (default `False`) with a `description` that names the trade-off. `to_domain()` passes it to `Rules(cert_eu_early_warning=...)`. `cert_eu_early_warning: "yes"` and `1` are rejected with the path `endpoints.0.cert_eu_early_warning`. `schemas/config-v1.json` is regenerated with `uv run cvestream config schema` in the same commit as the model change, and `SCHEMA_VERSION` stays `1`. `endpoints.example.yaml` documents the field, and `uv run cvestream config validate endpoints.example.yaml` passes.

6. **Highest score wins, no new trigger (FR-24, FR-19).** When CERT-EU states a score and EUVD later gives a different one, the band comes from the highest score, and the body's `CVSS:` field lists each source (`9.2 (CVSS unknown, cert_eu); 9.2 (CVSS 4.0, euvd)`, existing `_cvss()` rendering; the order follows `build_vulnerability()`, which sorts records by `(source, record_id)`, so a test should check that each part is present rather than the exact string). A band rise still re-publishes as `band-<band>`, as today. A score change inside a band, or a lower score from a later source, re-publishes nothing. `domain/publication.py` is not changed.

7. **Pipeline evidence.**
   - **PHP2Shell (`tests/integration/test_cert_eu_php2shell.py`), rewritten.** Run 1 (CERT-EU alone) publishes three `new` items: 109618 and 109619 with `Band.CRITICAL`, and 115560 with `Band.UNKNOWN`. Run 2 (EUVD, 9.2 for both) decides nothing, because the band does not rise. Three CVEs stay three vulnerabilities, runs 3 and 4 still decide nothing, and `publish.skipped` stays silent. The feed titles assert the new state.
   - **The old path stays covered.** A second test feeds a derived 2026-018 payload whose "with a CVSS score of 9.2" phrases are removed. It keeps today's flow: three unknown `new` items, then two `band-critical` `[UPDATE]` items once EUVD scores them.
   - **Early warning in the pipeline (`tests/unit/pipeline/test_run.py`).** Two endpoints with `require_score: true`, one with `cert_eu_early_warning: true`. An unscored `cert_eu` record publishes `new` on the opt-in endpoint and is counted in `held_back` on the other. When an EUVD record later scores it at 9.8, the opt-in endpoint gets `band-critical` and the other gets `new`.
   - `tests/integration/test_restart_no_repost.py` stays green.

8. **Documentation follows behaviour in the same PR.** `docs/sources.md`, `docs/configuration.md`, `docs/operations.md`, `endpoints.example.yaml`, `CHANGELOG.md`, the `cert_eu.py` and `matcher.py` module docstrings, `architecture.md` (F3 row), `project-context.md` (recall-over-volume bullet) and `epics.md` (Story 3.2 option list). Details under "Documentation edits" and "Planning doc amendments". `README.md` is checked; no change is expected.

## Tasks / Subtasks

- [x] **Task 1: Stated-score parser in the adapter** (AC: 1, 2)
  - [x] 1.1 In `src/cvestream/sources/cert_eu.py`, add the module-level regexes (see "Parser design"): `_SCORE_PHRASE` and `_SENTENCE_END`.
  - [x] 1.2 Add `_stated_scores(markdown: str) -> dict[str, float]`: walk the lines outside fenced code (reuse `_FENCE` the way `_section()` does), split each line into sentences, keep the sentences with exactly one distinct CVE (`_cve_ids()`) and exactly one score phrase, then resolve conflicts per CVE. Return only the CVEs with one agreed value in 0 to 10, rounded with `round(value, 1)`.
  - [x] 1.3 In `_records()`, compute `stated = _stated_scores(markdown)` once. Set `scores=(Sourced(CvssScore(stated[cve]), NAME, observed_at),)` when `cve is not None and cve in stated`, and `()` otherwise. Import `CvssScore` from `cvestream.domain.model`.
  - [x] 1.4 Update the module docstring's last bullet ("CERT-EU has no score field: `scores` is empty, never `0`.") to describe the stated score and the attribution rule.

- [x] **Task 2: Domain rule and matcher** (AC: 3, 4)
  - [x] 2.1 `src/cvestream/domain/endpoint.py`: append `cert_eu_early_warning: bool = False` to `Rules`, after `group_by_product` (same order as the Valkey key layout in `architecture.md`), with a one-line comment: a vulnerability with a `cert_eu` record is exempt from `require_score`.
  - [x] 2.2 `src/cvestream/domain/matcher.py`: add a module constant `EARLY_WARNING_SOURCE = "cert_eu"`, with a comment saying it must equal `sources.cert_eu.NAME` (a test checks this, since `domain` cannot import `sources`). In `match_outcome()`, extend the `require_score` check (see "Matcher design"). Compute the score once, as today.
  - [x] 2.3 Add one sentence to the module docstring: an endpoint's `cert_eu_early_warning` exempts a vulnerability carrying a CERT-EU record from `require_score`.
  - [x] 2.4 Do not touch `_match_entry`, `affected_hits`, `ProductMatch`, `MatchResult`, `PassThrough` or `DropReason`.

- [x] **Task 3: Config contract** (AC: 5)
  - [x] 3.1 `src/cvestream/config/models.py`: add `cert_eu_early_warning: bool = Field(default=False, description=...)` to `EndpointConfig`, after `group_by_product` (suggested description under "Config contract").
  - [x] 3.2 Pass it in `to_domain()`: `Rules(..., group_by_product=self.group_by_product, cert_eu_early_warning=self.cert_eu_early_warning)`.
  - [x] 3.3 Run `uv run cvestream config schema`, commit `schemas/config-v1.json` with the model change, and check with `uv run cvestream config schema --check`.

- [x] **Task 4: Tests** (AC: 1 to 7; cases under "Testing requirements")
  - [x] 4.1 `tests/contract/cert_eu/test_cert_eu.py`: new section `# --- stated CVSS score (FR-29, story 6.1) ---` with the per-fixture cases and the attribution edge cases. Update `test_a_multi_cve_advisory_gives_one_record_per_cve` (it asserts `record.scores == ()` for all three CVEs) and `test_live_rss_matches_the_recorded_shape` (it asserts `record.scores == ()` for every live record). Add a test that `cert_eu.NAME == matcher.EARLY_WARNING_SOURCE`, but commit it with the matcher change (suggested commit 2), since `EARLY_WARNING_SOURCE` does not exist before it.
  - [x] 4.2 `tests/unit/domain/conftest.py`: add a `record_sources: Iterable[str] = ()` keyword to `make_vulnerability` that builds `records=tuple(RecordRef(source, f"{source}:1") for source in record_sources)`. Keep every existing default.
  - [x] 4.3 `tests/unit/domain/test_matcher.py`: add a `cert_eu_early_warning: bool = False` keyword to the `_endpoint()` helper. Add a section `# --- cert_eu_early_warning (FR-29, story 6.1) ---` after the `require_score` and drop-reason sections.
  - [x] 4.4 `tests/unit/domain/test_endpoint.py`: `assert rules.cert_eu_early_warning is False` in `test_rules_default_to_no_filtering`.
  - [x] 4.5 `tests/unit/config/test_models.py`: add the default to `test_endpoint_defaults`, add a mapping test, and add two `test_rejected` cases (`"yes"`, `1`), each with its id in the explicit `ids=[...]` list at the same position.
  - [x] 4.6 `tests/unit/pipeline/test_run.py`: add a `_cert_eu(clock, *, cve=CVE, score=None, serial="2026-018")` helper and a section `# --- CERT-EU early warning (FR-29, story 6.1) ---` with the two-endpoint test from AC 7.
  - [x] 4.7 `tests/integration/test_cert_eu_php2shell.py`: rewrite the expectations (AC 7) and add the derived "no stated score" variant.

- [x] **Task 5: Documentation** (AC: 8; wording under "Documentation edits")
  - [x] 5.1 `docs/sources.md`, CERT-EU section: replace the "Scores and KEV" bullet, and add the attribution rule to "Assumed risks".
  - [x] 5.2 `docs/configuration.md`: YAML example, table row, rewrite of the "Score rules" trade-off sentence, and the strict-bool pitfall.
  - [x] 5.3 `docs/operations.md`: the `held_back` bullet (line ~127).
  - [x] 5.4 `endpoints.example.yaml`: the field with its comment in `team-php`, after `require_score`.
  - [x] 5.5 `CHANGELOG.md` under `## [Unreleased]`: one `### Added` entry and one `### Changed` entry.
  - [x] 5.6 Check `README.md` (it lists no rules today) and `settings.example.yaml` (no new setting). Say so in the completion notes.

- [x] **Task 6: Planning doc amendments** (AC: 8)
  - [x] 6.1 `_bmad-output/planning-artifacts/architecture.md`, Requirements Overview F3 row: after "an opt-in `require_score` (drops unscored vulnerabilities except known-exploited ones)", add "and an opt-in `cert_eu_early_warning` that exempts CERT-EU-carried vulnerabilities from it (story 6.1)". The Valkey key layout (line ~185), the correlation rule (line ~207) and the Requirements-to-Structure row (line ~710) already describe this story: leave them.
  - [x] 6.2 `_bmad-output/project-context.md`, "Recall over volume (FR-25)": extend "Only the opt-in endpoint rule `require_score` drops an unscored vulnerability, and never a known-exploited one." with ", nor one carrying a CERT-EU record on an endpoint with `cert_eu_early_warning` (story 6.1)".
  - [x] 6.3 `_bmad-output/planning-artifacts/epics.md`, Story 3.2: add `--cert-eu-early-warning` to the options example (`--min-cvss`, `--kev-only`, `--require-score`). The sprint change proposal (4.5) asks Story 3.2 to expose the field.

- [x] **Task 7: Gates and bookkeeping**
  - [x] 7.1 Run every gate command from `AGENTS.md`: `uv sync --locked`, `uv run ruff check`, `uv run ruff format --check`, `uv run ty check`, `uv run lint-imports`, `uv run pytest`, `uv run cvestream config schema --check`, `uv run cvestream config validate endpoints.example.yaml`, `docker build --target runtime -t cvestream:local .`. The docker build fails behind the local proxy on a ghcr.io x509 error; if it does, rely on CI and say so.
  - [x] 7.2 Fill the Dev Agent Record and the File List, then set this story and `sprint-status.yaml` to `review`.

## Dev Notes

### Scope boundaries (read first)

- **In scope:** the stated-score parser in the CERT-EU adapter, one endpoint flag through domain, contract and matcher, tests, docs, and three small planning amendments.
- **Out of scope:**
  - any change to `pipeline/render.py`, `pipeline/summary.py`, `pipeline/run.py`, `domain/publication.py`, `domain/severity.py`, `domain/model.py`, `state/*` or migrations. Story 6.2 changes render, summary, model, codec and the schema in parallel;
  - CLI flags and Valkey provider code: they live on the unmerged epic 3 stack (`origin/story-3-1-...`, `origin/story-3-2-...`). Only the `epics.md` Story 3.2 text is amended;
  - parsing CERT-EU prose for versions (deferred since story 2.1, `deferred-work.md`);
  - `exact: true` entries and CERT-EU prose. This is a known limitation (sprint change proposal 4.6), already documented in `docs/configuration.md`, "Exact entries";
  - a new `cycle.summary` counter. `held_back` already counts what `require_score` holds back, and an exempt item is simply not held back.
- **Do not** write `Sourced(None)` or `0.0` for "no stated score". Unknown is `()` here (Q1).

### Current state of the files this story touches

- `src/cvestream/sources/cert_eu.py`:
  - `_records(advisory, serial, pub_date, observed_at)` builds one `SourceRecord` per CVE (`for cve in cves or (None,)`) and passes no `scores` (default `()`). The CVE list comes from `_cve_ids(markdown)`: case-insensitive, upper-cased, de-duplicated, whole IDs.
  - `_clean_markdown()` strips `**`, backticks, `[New]` and `[n]` markers. `_FENCE` detects code fences.
  - **Preserve:** record IDs, aliases, affected entries, references, dates, the cursor logic, the failure taxonomy and the XML safety.
- `src/cvestream/domain/endpoint.py`: `Rules(min_cvss, kev_only, require_score, group_by_product)`, frozen and slots. Append the new field at the end.
- `src/cvestream/domain/matcher.py`, the tail of `match_outcome()`:
  ```python
  rules = endpoint.rules
  if rules.kev_only and not vulnerability.is_known_exploited:
      return DropReason.KEV_ONLY
  score = max_score(vulnerability.scores)
  # Opt-out of FR-25 for scores: an exploited vulnerability is never silenced.
  if rules.require_score and score is None and not vulnerability.is_known_exploited:
      return DropReason.REQUIRE_SCORE
  labels: set[PassThrough] = set()
  if rules.min_cvss is not None: ...
  ```
  `pipeline/run.py` (line ~170) counts `DropReason.REQUIRE_SCORE` into `held_back`. **Preserve** the drop-reason contract that story 5.3 relies on.
- `src/cvestream/config/models.py`: `EndpointConfig` fields in this order: `id, name, enabled, min_cvss, kev_only, require_score, group_by_product, token, products`. `_CONFIG = ConfigDict(extra="forbid", strict=True)`. `to_domain()` builds `Rules(...)`. **Preserve** `repr=False` on the token, the `_unique_product_names` validator and messages that never print a token.
- `src/cvestream/pipeline/correlate.py:build_vulnerability()` fills `Vulnerability.records` with `RecordRef(source, record_id, url)` for every stored record, and `scores` with every record's scores. The matcher can therefore see `cert_eu` in `vulnerability.records` without any pipeline change.
- `src/cvestream/state/codec.py` already encodes a `CvssScore` whose `version` is `None` (`_score_to_json` / `_score_from_json`). No state change is needed.
- `src/cvestream/pipeline/render.py:_cvss()` already renders a score whose version is `None` as `9.2 (CVSS unknown, cert_eu)`, which `tests/unit/pipeline/test_render.py` covers with source `other`. `_facts()` shows the highest score. No render change (Q2).

### Parser design (`sources/cert_eu.py`)

What the recorded text looks like (all from fixtures):

```
The vulnerability **CVE-2026-110264**, with a CVSS score of 10, is a critical integer overflow ...
The vulnerability **CVE-2026-109618** (GHSA-w8hw-w9fx-j79w), with a CVSS score of 9.2, allows remote code execution ... [4,6]. PHP enforces ...
- The vulnerability **CVE-2023-48790**, with a CVSS score of 7.1, is a cross-site request forgery ...
**[New]** There is no detail available about the vulnerability **CVE-2026-115560** which could lead to remote code execution.
```

Suggested shapes, a starting point to test. A scratch run of this sketch on the four recorded advisories gave exactly the values in AC 1. It also matched `CVSS v3.1 score of 9.8`, `cvss base score of 10.` and `CVSSv4 score of 9.3`, and rejected `score of 12` and `score of 100` (the whole number is captured, then range-checked). Test CVE IDs need at least 4 digits after the year (`CVE-2026-1234`), or `_cve_ids()` ignores them.

```python
# "with a CVSS score of 9.2"; also "CVSS v3.1 score", "CVSS base score" (Q5).
_SCORE_PHRASE = re.compile(
    r"\bwith\s+a\s+CVSS(?:\s*v?\d+(?:\.\d+)?)?\s+(?:base\s+)?score\s+of\s+"
    r"(?P<score>\d+(?:\.\d+)?)(?!\.?\d)",
    re.IGNORECASE,
)
# A sentence ends with . ! or ? followed by whitespace. "9.2," and "v1.2" never split.
_SENTENCE_END = re.compile(r"(?<=[.!?])\s+")


def _stated_scores(markdown: str) -> dict[str, float]:
    """CVSS scores CERT-EU states per CVE ("with a CVSS score of N"), FR-29.

    Only a sentence (or bullet line) naming exactly one CVE and stating exactly
    one score counts; two different values for one CVE cancel each other out.
    """
    found: dict[str, set[float]] = {}
    fenced = False
    for line in markdown.splitlines():
        if _FENCE.match(line):
            fenced = not fenced
            continue
        if fenced:
            continue
        for sentence in _SENTENCE_END.split(line.replace("**", "")):
            phrases = _SCORE_PHRASE.findall(sentence)
            cves = _cve_ids(sentence)
            if len(phrases) != 1 or len(cves) != 1:
                continue
            value = round(float(phrases[0]), 1)
            if 0.0 <= value <= 10.0:
                found.setdefault(cves[0], set()).add(value)
    return {cve: values.pop() for cve, values in found.items() if len(values) == 1}
```

- Work line by line. The recorded advisories write each paragraph and each bullet on one line, and a bullet's text is one unit. A score phrase and its CVE in different lines (or in different sentences of one line) are never paired. That is the safe direction: no score rather than the wrong score.
- `_cve_ids()` is reused, so the CVE format and casing match the record IDs exactly.
- Only `**` is stripped before matching. `_clean_markdown()` also strips `[n]` markers and trailing punctuation, which is not needed here.
- An out-of-range value (`with a CVSS score of 12`, `with a CVSS score of 100`) is ignored, as EUVD's adapter does for a score outside 0 to 10 (`docs/sources.md`, "Unscored records").
- The front matter has no CVSS phrase. The `# References` section is not excluded: a phrase there would still name its own CVE.
- Content hash: a record that now carries a score has a new content hash. Nothing re-fetches old advisories at deployment, because the cursor is persisted, so nothing is posted again. A later **revision** of an advisory already published as "severity unknown" brings the score in and gives a `band-<band>` `[UPDATE]`. That is the existing FR-19 rule (unknown → rated counts as a rise), not a new trigger (Q7).

### Matcher design (`domain/matcher.py`)

```python
# Must equal `sources.cert_eu.NAME` (checked by a test; `domain` cannot import it).
EARLY_WARNING_SOURCE = "cert_eu"

...
score = max_score(vulnerability.scores)
early_warning = rules.cert_eu_early_warning and any(
    r.source == EARLY_WARNING_SOURCE for r in vulnerability.records
)
# Opt-out of FR-25 for scores: an exploited vulnerability is never silenced, and
# an early-warning endpoint keeps CERT-EU advisories that state no score (FR-29).
if (
    rules.require_score
    and score is None
    and not vulnerability.is_known_exploited
    and not early_warning
):
    return DropReason.REQUIRE_SCORE
```

- Compute `early_warning` lazily or inline. The `any()` over a few records is cheap, but keep it after product matching, as today.
- `domain` stays pure: no new import. `RecordRef` already comes with `Vulnerability`.
- "Carrying a CERT-EU record" includes a CVE that CERT-EU names only for context (the References section, older CVEs). Story 2.1 accepted that such a CVE gets a record (`deferred-work.md`). With the opt-in, that record also lifts `require_score` (Q3).

### Config contract (`config/models.py`)

Suggested field:

```python
cert_eu_early_warning: bool = Field(
    default=False,
    description=(
        "Exempt vulnerabilities that carry a CERT-EU advisory from "
        "require_score, so CERT-EU's early warnings arrive before any "
        "source scores them; product matching and min_cvss still apply. "
        "No effect without require_score."
    ),
)
```

- `tests/unit/config/test_schema.py::test_every_property_has_a_description` requires the description. `test_committed_schema_is_fresh` requires the regenerated schema.
- The Valkey provider on `origin/story-3-1-valkey-configuration-provider` validates with `ConfigDocument.model_validate()` and writes `endpoint.model_dump(mode="json", exclude={"id", "token", "products"})`, so the field flows into `cvestream:v1:endpoint:{id}` with no provider change once the stack rebases. The architecture key layout already lists the field.
- The CLI on `origin/story-3-2-...` builds endpoints with explicit options (`--kev-only`, ...), so it will need a `--cert-eu-early-warning/--no-cert-eu-early-warning` option when it rebases. Do not add it here.

### Testing requirements

**Contract (`tests/contract/cert_eu/test_cert_eu.py`).** Use the existing helpers `_advisory()`, `_serve()`, `_rss()`, `_fetch()` and `make_adapter`, and derive payloads from the recorded ones (the established pattern: replace `content_markdown` or a part of it).

| Case | Input | Expected |
|---|---|---|
| single CVE | `2026_019_single_cve` | `scores == (Sourced(CvssScore(10.0), "cert_eu", NOW),)` |
| multi CVE, revised | `2026_018_multi_cve_revised` | 109618 → 9.2, 109619 → 9.2, 115560 → `()` |
| bullets per CVE | `2025_008_cve_blocks` | 48790 → 7.1, 45324 → 7.0, 40723 → 7.7 |
| no CVE | `2025_029_no_cve` | advisory-only record, `()` |
| two CVEs in one sentence | 2026-019 markdown with "The vulnerabilities **CVE-2026-110264** and **CVE-2026-1234**, with a CVSS score of 9.8, ..." | both `()` |
| two scores in one sentence | "... **CVE-2026-110264**, with a CVSS score of 10, ... with a CVSS score of 9.8" | `()` |
| conflict across sentences | two clean sentences for the same CVE, 10 and 9.8 | `()` |
| repeated agreement | two clean sentences, both 10 | `10.0` |
| clean wins over ambiguous | one two-CVE sentence plus one clean sentence for CVE-A | A gets the clean value, B `()` |
| out of range | "with a CVSS score of 12" | `()` |
| out of range: 100 | "with a CVSS score of 100," and "with a CVSS score of 100." | `()` (never `10.0`) |
| fenced | the phrase inside a fenced block | `()` |
| variant phrase | "with a CVSS v3.1 score of 9.8", "with a cvss base score of 9.8" | `9.8`, version `None` |
| decimal and period | "with a CVSS score of 10." at the end of a sentence | `10.0` |
| score without CVE in the sentence | "The flaw, with a CVSS score of 9.8, ..." (CVE in the previous sentence) | `()` |

- Update `test_a_multi_cve_advisory_gives_one_record_per_cve`: replace `assert record.scores == ()` with the per-CVE expectations, or move them to the new section and assert only `kev` and `epss` there.
- Update the live test `test_live_rss_matches_the_recorded_shape`: every score is a `cert_eu` score with `version is None` and `0.0 <= score <= 10.0`, and a record has at most one score. Optionally assert `2026-019:CVE-2026-110264` → `10.0` in `test_live_single_cve_advisory` (live content may be revised: keep it tolerant).
- `test_the_source_name_matches_the_early_warning_source`: `assert cert_eu.NAME == matcher.EARLY_WARNING_SOURCE`. It goes in commit 2 with the constant, so that commit 1 passes the gates on its own.
- Fixture rule: no new fixture file is needed. The four recorded advisories cover the real shapes, and the edge cases are derived payloads, as in `test_cve_ids_are_case_insensitive_unique_and_whole`.

**Matcher (`tests/unit/domain/test_matcher.py`).** Use `make_vulnerability(description="PHP flaw", record_sources=("cert_eu",), ...)` and `PHP = ProductEntry(name="php")`. Assert the `match_outcome()` result.

| Case | Rules | Vulnerability | Expected |
|---|---|---|---|
| CERT-EU unscored, opt-in | `require_score, cert_eu_early_warning` | `record_sources=("cert_eu",)`, `scores=[]` | `MatchResult`, labels `frozenset()` |
| with threshold | `+ min_cvss=7.0` | same | match, labels `{SCORE_UNKNOWN}` |
| stated score below threshold | `+ min_cvss=7.0` | `("cert_eu",)`, `[5.0]` | `DropReason.MIN_CVSS` |
| no CERT-EU record | `require_score, cert_eu_early_warning` | `("euvd",)`, `[]` | `DropReason.REQUIRE_SCORE` |
| merged CERT-EU and EUVD, unscored | same | `("euvd", "cert_eu")`, `[None]` | match |
| opt-in off | `require_score` only | `("cert_eu",)`, `[]` | `DropReason.REQUIRE_SCORE` (regression) |
| flag without require_score | `cert_eu_early_warning` only | `("cert_eu",)`, `[]` | match (no effect) |
| kev_only wins | `kev_only, require_score, cert_eu_early_warning` | `("cert_eu",)`, `kev=False` | `DropReason.KEV_ONLY` |
| no product | opt-in | `("cert_eu",)`, no PHP mention | `DropReason.NO_PRODUCT` |

**Pipeline (`tests/unit/pipeline/test_run.py`).** Add the helper next to `_euvd` and `_kev`:

```python
def _cert_eu(
    clock: FakeClock, *, cve: str = CVE, score: float | None = None,
    serial: str = "2026-018",
) -> SourceRecord:
    now = clock.now()
    return SourceRecord(
        source="cert_eu",
        record_id=f"{serial}:{cve}",
        observed_at=now,
        aliases=(cve, f"CERT-EU-SA{serial}"),
        title=Sourced("Critical Vulnerabilities in PHP", "cert_eu", now),
        description=Sourced("A flaw", "cert_eu", now),
        scores=(Sourced(CvssScore(score), "cert_eu", now),) if score is not None else (),
        affected=(Sourced(AffectedProduct("PHP 8.5 versions prior to 8.5.12"), "cert_eu", now),),
        updated_at=START - timedelta(hours=1),
    )
```

`test_cert_eu_early_warning_reaches_a_require_score_endpoint`:
1. Snapshot with `early = replace(_endpoint("team-early"), rules=Rules(require_score=True, cert_eu_early_warning=True))` and `strict = replace(_endpoint("team-strict"), rules=Rules(require_score=True))`.
2. Run 1: `_batch(_cert_eu(fake_clock))` gives `_kinds == [("team-early", "new")]` and `held_back == {"team-early": 0, "team-strict": 1}` (`pipeline/run.py` seeds `held_back` with `0` for every endpoint with `require_score`).
3. Run 2: `_euvd(fake_clock, score=9.8)` for the same CVE gives `("team-early", "band-critical")` and `("team-strict", "new")`. The stored GUIDs are `cvestream:team-early:CVE-2026-1001:band-critical` and `cvestream:team-strict:CVE-2026-1001:new`.
4. Optionally: `_cert_eu(fake_clock, score=9.8)` alone publishes `new` on both endpoints. A stated score lifts `require_score` without the opt-in.

**Integration (`tests/integration/test_cert_eu_php2shell.py`).**
- Rewrite `test_php2shell_goes_from_cert_eu_to_euvd`:
  - Run 1: `{d.primary_id: d.band for d in first.decisions} == {"CVE-2026-109618": Band.CRITICAL, "CVE-2026-109619": Band.CRITICAL, "CVE-2026-115560": Band.UNKNOWN}`, with the same `new` GUIDs.
  - Run 2: `second.decisions == ()`.
  - Assert the run 2 feed titles from the actual renderer output: three items, two with the 🔴 marker and "critical", and the title product from EUVD data after the merge. Keep the comments truthful: the docstring and the step comments still say "EUVD catches up ... published once more, critical", so change them.
  - Optionally assert that the run 2 body of 109618 lists both scores (`9.2 (CVSS unknown, cert_eu)` and `9.2 (CVSS 4.0, euvd)`, in that order; check each part is present).
- Add `test_php2shell_without_a_stated_score_updates_when_euvd_scores_it`: serve a copy of the recorded 2026-018 JSON with `", with a CVSS score of 9.2"` removed from `content_markdown`, and keep the old assertions: three unknown `new` items, two `band-critical` updates, and the old titles. Factor the respx setup so both tests share it (`_cert_eu()` takes the payload bytes).

**Config (`tests/unit/config/test_models.py`).** Existing helpers: `_endpoint(**overrides)`, `_document()`, `_only_endpoint()`. Add `test_cert_eu_early_warning_maps_to_the_domain`: `_only_endpoint(cert_eu_early_warning=True).to_domain().rules == Rules(cert_eu_early_warning=True)`. Add the ids `"early-warning-string"` and `"early-warning-int"`.

Testing rules that apply: domain tests are pure (no DB, no mocks); `FakeClock` only, no sleeps; the network is blocked (pytest-socket) and HTTP is mocked with respx; anyio for async tests; `assert` only in tests; ruff `E,F,W,I,UP,B,DTZ,BLE,S,RUF`; `ty` with `error-on-warning`.

### Documentation edits (suggested wording, adjust to the surrounding style)

`docs/sources.md`, CERT-EU section, replace the "Scores and KEV" bullet:

> - **Scores and KEV.** CERT-EU has no score field. When the advisory text states a score for a CVE ("The vulnerability **CVE-2026-110264**, with a CVSS score of 10, ..."), that CVE's record carries it as a `cert_eu` score with an unknown CVSS version (`10.0 (CVSS unknown, cert_eu)` in the item). The score is taken only from a sentence or bullet that names exactly one CVE and states exactly one score, and only when every such sentence agrees. Otherwise, or when the number is outside 0 to 10, `scores` stays empty (unknown, never `0`). The highest score of all sources drives the band (FR-24), so a later EUVD score can raise it but never lower it. 3 of the 4 advisories recorded in `tests/fixtures/cert_eu/` state a score. No KEV data.

`docs/sources.md`, "Assumed risks", add:

> - The stated score is read from prose. A sentence that names one CVE but states the score of another would misattribute it. None of the recorded advisories does this, and a sentence naming two CVEs is ignored.

`docs/configuration.md`:
- YAML example: add `cert_eu_early_warning: false` after `require_score: false`.
- Table row after `require_score`: `| endpoints[].cert_eu_early_warning | no | default false; with require_score, keep vulnerabilities that carry a CERT-EU advisory even when no source has scored them |`.
- "Score rules": replace "Trade-off: CERT-EU advisories carry no score, so an endpoint with `require_score` loses CERT-EU's early warning and waits for EUVD's score." with: "CERT-EU advisories often state a score in their text, which counts like any other source's score. For the ones that do not, `cert_eu_early_warning: true` keeps CERT-EU's early warning on an endpoint with `require_score`: a vulnerability that carries a CERT-EU advisory is not held back. Product matching and `min_cvss` still apply, so it is published with 'severity unknown', and again as `[UPDATE]` when a source scores it into a band. Trade-off: up to two items per such vulnerability instead of one."
- "YAML pitfalls": add `cert_eu_early_warning: "yes"` to the strict examples.

`docs/operations.md`, `held_back` bullet: after "typically CERT-EU-only or freshly published ones", add "(set `cert_eu_early_warning: true` to let CERT-EU advisories through)".

`endpoints.example.yaml`, `team-php`, after `require_score: false`:

```yaml
    # Optional, default false. With require_score: true, keeps vulnerabilities
    # that carry a CERT-EU advisory even before any source scores them
    # (CERT-EU's early warning); product matching and min_cvss still apply.
    # cert_eu_early_warning: false
```

(Commented out like `group_by_product`, or active as `false`: either passes `config validate`. Follow the file's current style.)

`CHANGELOG.md`, under `## [Unreleased]`:

```markdown
### Added

- `cert_eu_early_warning` endpoint rule (FR-29): with `require_score: true`, vulnerabilities that carry a CERT-EU advisory are no longer held back for lack of a score, so CERT-EU's early warning still arrives early; product matching and `min_cvss` still apply. Additive change to the v1 configuration contract.

### Changed

- CERT-EU advisories that state a CVSS score for a CVE ("with a CVSS score of N") now give that CVE a `cert_eu` score (CVSS version unknown), on every endpoint and without the new rule. Such items are no longer "severity unknown", and a later EUVD score in the same band no longer publishes an `[UPDATE]`. Nothing is posted again at deployment. A later revision of an advisory already published as severity unknown now brings its stated score and publishes one severity-raised `[UPDATE]` (existing rule).
```

Story 6.2 adds its own entries under the same `[Unreleased]` headings: keep both.

### Planning doc amendments

See Task 6. `architecture.md` already contains the story's rules (the course correction commit `d84cd7a` added them). Only the F3 summary row lags behind. `project-context.md` gets one clause. `epics.md` gets one CLI option name.

### Parallel story 6.2 (wave 15: `6-1 | 6-2`)

Story 6.2 (readable items without an LLM, `story-6-2-readable-items-without-an-llm`) is written and developed in parallel in its own branch. Expected overlap:

- **Shared files:**
  - `docs/sources.md`: 6.1 edits the CERT-EU section, 6.2 adds KEV `cwes` to the CISA KEV section. These are different sections.
  - `CHANGELOG.md`: both add entries under `[Unreleased]`. Keep both.
  - `docs/configuration.md`: 6.1 edits the endpoint table and "Score rules", 6.2 adds `render.description_max_chars` to the settings table.
  - `docs/operations.md`: 6.1 edits the `held_back` bullet, 6.2 edits the item format and adds counters.
  - `_bmad-output/project-context.md` and `architecture.md`: different bullets.
  - `tests/unit/pipeline/test_run.py`: append-only sections on both sides.
  - `sprint-status.yaml`: each story sets its own status.
- **6.2 owns the wave's only Alembic revision** (impact-code columns on `publication`). 6.1 adds no migration and must not touch `state/`, `domain/model.py`, `state/codec.py`, `pipeline/render.py`, `pipeline/summary.py` or `domain/publication.py`.
- `schemas/config-v1.json`: 6.2 changes settings only, not the endpoint contract, so it should not regenerate the schema. If it does, whichever PR merges second rebases and **regenerates** the schema (`uv run cvestream config schema`); never merge the JSON by hand.
- Render goldens: 6.2 changes the item body (facts line, truncation, provenance). The PHP2Shell test in this story asserts titles and decisions, which 6.2 should not change. If 6.2 merges first, re-check any body assertion added in Task 4.7.

### Architecture compliance

- **Pure domain:** `matcher.py` and `endpoint.py` import only stdlib, `packaging` and `domain` modules (`tests/unit/domain/test_purity.py`, import-linter). The source name is a domain constant checked against the adapter by a test.
- **Unknown is `None`:** no stated score is `scores=()`, never `0.0` or a placeholder.
- **Every source's score is kept (FR-24):** the adapter adds a `Sourced` score. `max_score()` and `band_of()` compute from it and never overwrite.
- **Publish once (NFR-3):** no GUID logic changes. Band rises keep using `decide()`. `test_restart_no_repost.py` stays green.
- **Recall over volume (FR-25):** the opt-in only removes a drop. It never adds one.
- **Validation at the boundary:** the strict `bool` is checked in `config/models.py`, and the domain does not re-validate it.
- **Public contract:** `config/models.py` and `schemas/config-v1.json` change in the same commit. The change is additive, so `SCHEMA_VERSION` stays `1` (precedents: `require_score` in story 4.1, `group_by_product` in story 5.2).
- **Adapter rules:** no new HTTP call. The parser is pure and runs on the JSON already fetched.

### Library / framework requirements

No new dependency, no `uv add`, no `uv.lock` change. Stdlib `re` only. Pydantic 2.14 strict `bool` is already used for `require_score` and `group_by_product`. Python 3.14: no `from __future__ import annotations`. `except A, B:` without parentheses is valid 3.14 syntax and already used in `cert_eu.py`; leave it.

### Previous story intelligence

- **Story 4.1** (`4-1-require-score-endpoint-rule.md`) is the template for the flag: same layers, same test helpers, the same three-commit split (feature + schema + tests; docs; planning amendments). Its open question Q4 predicted this story ("exempt CERT-EU-sourced vulnerabilities as well").
- **Story 5.3** (`held_back`): `match_outcome()` returns a `DropReason`, and `pipeline/run.py` counts `REQUIRE_SCORE`. The exemption must stay inside `match_outcome()`, so the count stays truthful with no pipeline change.
- **Story 2.1** (`2-1-cert-eu-adapter.md`, `deferred-work.md`): per-CVE records, context CVEs get records, a CVE removed by a revision keeps its stale record and therefore its stated score. The PHP2Shell integration test was written there and asserted the "unknown → critical" path that this story changes.
- **Story 5.2** added `group_by_product` after `require_score` and regenerated the schema. Follow the same placement.
- Workflow learnings: the contract change and the regenerated schema go in one commit, docs in a separate `docs(...)` commit, and bookkeeping in a `chore(...)` commit. `gh` needs `SSL_CERT_FILE=$HOME/ca.pem` behind the proxy. Push through the SSH remote. The local docker gate fails on ghcr.io x509 behind the proxy, so rely on CI.

### Git intelligence

`main` is at `d84cd7a docs(epic-6): add epic 6 by course correction`, after `deafda0 chore(sprint): sync sprint status ...`, `ce44b22 chore(release): v0.2.0` and Dependabot merges. `cert_eu.py`, `matcher.py`, `endpoint.py` and `models.py` have not changed since the epic 5 merges. Commit style: Conventional Commits scoped `(story-6.1)`, one concern per commit, never squashed. Suggested commits:

1. `feat(story-6.1): read the CVSS score CERT-EU states per CVE`: `cert_eu.py` and its stated-score contract tests, plus the PHP2Shell integration rewrite.
2. `feat(story-6.1): add the cert_eu_early_warning endpoint rule`: domain, matcher, contract, regenerated schema, and the matcher, config and pipeline tests, plus `test_the_source_name_matches_the_early_warning_source`.
3. `docs(story-6.1): document the CERT-EU stated score and early warning`: `docs/`, `endpoints.example.yaml`, `CHANGELOG.md`.
4. `docs(story-6.1): amend planning docs for CERT-EU early warning`: `architecture.md`, `project-context.md`, `epics.md`.
5. `chore(story-6.1): ...`: story file and sprint status.

Branch `story-6-1-cert-eu-early-warning`, one PR to `main`, title `feat(story-6.1): CERT-EU early warning`. Every commit message ends with the attribution line.

### Latest technical information

Nothing version-sensitive: the story uses the standard library `re`, Pydantic features already in use, and no external API beyond the CERT-EU JSON the adapter already fetches. The score phrase was checked against the four recorded advisories (fetched 2026-11-03). The live drift job (`source-drift.yml`) will flag a changed phrase only through the updated live assertions.

### Project Structure Notes

- No new module, package, setting or table. The tests mirror `src/`: `tests/contract/cert_eu/`, `tests/unit/domain/`, `tests/unit/config/`, `tests/unit/pipeline/`, `tests/integration/`.
- `docs/config-contract.md` is named by `project-context.md` ("contract change → `docs/config-contract.md`") but does not exist. The contract is documented in `docs/configuration.md` today: update that file, and do not create the other one in this story.

### Open questions (defaults in the story, to confirm in review)

- **Q1: "no stated score" as `()` or `Sourced(None)`.** Default: `scores=()`, as today. The render and the content hash stay unchanged for advisories without a score. Alternative: `(Sourced(None, "cert_eu", ...),)` ("this source says unscored"). That would add `unknown (cert_eu)` to the `CVSS:` line of every such item and change their content hash.
- **Q2: display of a version-less score.** Default: keep the existing `_cvss()` output, `9.2 (CVSS unknown, cert_eu)`. This means no render change and no conflict with story 6.2's rewrite of `render.py`. Alternative: a clearer label such as `9.2 (stated by cert_eu)`. That is a render change, best done after 6.2 merges.
- **Q3: exemption scope.** Default: any vulnerability with at least one `cert_eu` record is exempt. That includes a CVE that CERT-EU names only for context (References, older CVEs), which story 2.1 already turns into a record. Alternative: exempt only when the CERT-EU record has an affected-product hit for the endpoint. That is stricter, but it needs the matcher to know which record matched.
- **Q4: ambiguity policy.** Default: a sentence with two or more CVEs or two or more score phrases is ignored, a clean sentence elsewhere still counts, and conflicting clean values give no score. Alternative: any ambiguous mention of a CVE cancels its score.
- **Q5: phrase variants.** Default: also accept `CVSS v3.1 score of`, `CVSSv4 score of` and `CVSS base score of`, but always store `version=None`, as the AC says. Alternative: accept only the recorded form `with a CVSS score of N`, or store the stated version when the text gives one.
- **Q6: two items per CERT-EU-only vulnerability on an early-warning endpoint.** An early-warning item published as "severity unknown" is published again as `band-<band>` `[UPDATE]` when EUVD scores it. That is the existing FR-19 rule. Default: accept and document it as the trade-off. The opt-in exists for endpoints that prefer early over fewer.
- **Q7: revisions after deployment.** No item is posted again at deployment, because old advisories are not re-fetched. A later revision of an advisory already published as unknown now carries the score and gives one `band-<band>` `[UPDATE]` (unknown → rated). Default: accept, since this is existing behaviour for a band rise, and say so in the CHANGELOG.
- **Q8: the flag without `require_score`.** Default: accepted silently and documented as having no effect (field description, docs table). Alternative: reject the combination with a `model_validator` (a tightening, like story 5.4), or log a warning at load.
- **Q9: CLI and admin UI.** Default: not in this story. `epics.md` Story 3.2 gains `--cert-eu-early-warning`, and the epic 3 stack (CLI on `origin/story-3-2-...`, admin UI on `origin/story-3-4-...`) adds the option when it rebases onto `main`.

### References

- [Source: _bmad-output/planning-artifacts/epics.md#Story 6.1: CERT-EU early warning] (acceptance criteria, documentation list)
- [Source: _bmad-output/planning-artifacts/epics.md#Requirements Inventory] (FR-14, FR-19, FR-24, FR-25, FR-29)
- [Source: _bmad-output/planning-artifacts/sprint-change-proposal-2026-12-06-epic-6-enrichment.md] (TL;DR "Problem 2", section 1 evidence, "Decisions made in the session", 2 "Technical impact", 3 "Risks" (score misattribution), 4.3 architecture amendments, 4.6 known limitation for `exact` entries)
- [Source: _bmad-output/planning-artifacts/architecture.md#Data Architecture] (Valkey key layout line ~185, CERT-EU stated score rule line ~207), [#Requirements Overview] (F3 row), [#Requirements to Structure Mapping] (FR-29 row)
- [Source: _bmad-output/project-context.md#Critical Don't-Miss Rules] (Recall over volume, Publish once), [#Testing Rules] (recorded fixtures, live marker)
- [Source: src/cvestream/sources/cert_eu.py#_records, #_cve_ids, #_FENCE], [src/cvestream/domain/matcher.py#match_outcome], [src/cvestream/domain/endpoint.py#Rules], [src/cvestream/config/models.py#EndpointConfig], [src/cvestream/pipeline/correlate.py#build_vulnerability], [src/cvestream/pipeline/render.py#_cvss], [src/cvestream/state/codec.py#_score_to_json]
- [Source: tests/contract/cert_eu/test_cert_eu.py], [tests/integration/test_cert_eu_php2shell.py], [tests/unit/domain/test_matcher.py], [tests/unit/domain/conftest.py#make_vulnerability], [tests/unit/pipeline/test_run.py#_euvd], [tests/unit/config/test_models.py#test_rejected]
- [Source: tests/fixtures/cert_eu/*.json] (score sentences quoted above)
- [Source: _bmad-output/implementation-artifacts/4-1-require-score-endpoint-rule.md] (template; its Q4 anticipated this story)
- [Source: _bmad-output/implementation-artifacts/deferred-work.md#Deferred from: story 2.1] (context CVEs, stale records after a revision)
- [Source: docs/sources.md#CERT-EU (`cert_eu`)], [docs/configuration.md] ("Score rules", "Exact entries", "YAML pitfalls"), [docs/operations.md] (`held_back`)

## Dev Agent Record

### Agent Model Used

- Mistral Vibe (developer agent workflow `bmad-dev-story`), 2026-12-06.

### Debug Log References

- Red-green confirmed per task: new contract/domain/config/pipeline tests failed before the `cert_eu.py`, `endpoint.py`/`matcher.py` and `config/models.py` changes, passed after.
- One test-authoring fix: the "two scores in one sentence" case needs both phrases in the "with a CVSS score of" form to count as two phrases.
- `ty` flagged the adapter's `scores` union and the contract test's `Sourced.value` access; fixed in the same commit (folded into the stated-score commit) with an explicit `tuple[Sourced[CvssScore | None], ...]` annotation and a narrowed local, so every commit passes the gates on its own.
- Gates: `uv sync --locked`, `ruff check`, `ruff format --check`, `ty check`, `lint-imports` (7 contracts kept), `pytest` 1384 passed / 6 deselected (live), `cvestream config schema --check`, `cvestream config validate endpoints.example.yaml` — all green. `docker build --target runtime` could not run here: the sandbox proxy denies the ghcr.io base-image token fetch ("failed to fetch oauth token: denied"); rely on the `ci.yml` image build, as the story notes.

### Completion Notes List

- Ultimate context engine analysis completed: comprehensive developer guide created.
- Task 1 (AC 1, 2): `_stated_scores()` in `sources/cert_eu.py` reads "with a CVSS score of N" per CVE (also `CVSS v3.1`/`CVSSv4`/`base score` variants, version always stored `None`); attributed only from a sentence/bullet naming exactly one CVE and stating exactly one in-range score, all agreeing; fenced code ignored; conflicts cancel. `_records()` attaches `Sourced(CvssScore(N), "cert_eu", observed_at)`. Fixture expectations: 2026-019 → 10.0; 2026-018 → 9.2/9.2/`()`; 2025-008 bullets → 7.1/7.0/7.7; 2025-029 → `()`.
- Task 2 (AC 3, 4): `Rules.cert_eu_early_warning: bool = False` (default unchanged), `matcher.EARLY_WARNING_SOURCE = "cert_eu"` (checked against `cert_eu.NAME` by a test), and `match_outcome()` skips `DropReason.REQUIRE_SCORE` when the opt-in is on and the vulnerability has a `cert_eu` record. `kev_only`, `min_cvss` (`SCORE_UNKNOWN` pass-through, `MIN_CVSS` drop), `NO_PRODUCT` unchanged; flag without `require_score` has no effect (Q8 default).
- Task 3 (AC 5): `EndpointConfig.cert_eu_early_warning` strict bool with a trade-off description, mapped in `to_domain()`; `schemas/config-v1.json` regenerated in the same commit; `SCHEMA_VERSION` stays 1; `"yes"`/`1` rejected at `endpoints.0.cert_eu_early_warning`.
- Task 4 (AC 1-7): contract section with the four fixtures plus 23 derived attribution edge cases; `make_vulnerability(record_sources=...)`; 9 matcher cases; config default/mapping/rejection tests; pipeline two-endpoint early-warning test (run 1 `new` on opt-in + `held_back {"team-early": 0, "team-strict": 1}`, run 2 `band-critical`/`new` with the stored GUIDs) plus stated-score-without-opt-in; PHP2Shell integration rewritten (run 1 critical/critical/unknown `new`, run 2 decides nothing, titles + both `CVSS:` parts asserted) and a derived no-stated-score variant keeping the old unknown → `band-critical` path. `test_restart_no_repost.py` stays green.
- Task 5/6 (AC 8): docs updated as listed in the File List; README.md checked (no rule list, no change), settings.example.yaml checked (no new setting, no change).
- Open questions Q1-Q9: all taken at the documented defaults (Q1 `scores=()`, Q2 existing `9.2 (CVSS unknown, cert_eu)` rendering, Q3 any `cert_eu` record exempts, Q4 ambiguous sentence ignored but a clean one still counts, Q5 phrase variants accepted with `version=None`, Q6 two items accepted as the documented trade-off, Q7 revision → one `band-*` update via existing FR-19, Q8 flag without `require_score` silently accepted, Q9 CLI option deferred to the epic 3 stack, only `epics.md` amended).
- Scope boundaries respected: no change to `pipeline/render.py`, `pipeline/summary.py`, `pipeline/run.py`, `domain/publication.py`, `domain/severity.py`, `domain/model.py`, `state/*`, migrations or `state/codec.py`; no new dependency, no `uv.lock` change.

### File List

- `src/cvestream/sources/cert_eu.py` (stated-score parser `_SCORE_PHRASE`, `_SENTENCE_END`, `_stated_scores()`, `scores=` in `_records()`, docstring)
- `src/cvestream/domain/endpoint.py` (`Rules.cert_eu_early_warning`)
- `src/cvestream/domain/matcher.py` (`EARLY_WARNING_SOURCE`, `match_outcome()` exemption, docstring)
- `src/cvestream/config/models.py` (`EndpointConfig.cert_eu_early_warning`, `to_domain()`)
- `schemas/config-v1.json` (regenerated)
- `tests/contract/cert_eu/test_cert_eu.py` (stated-score section, updated multi-CVE and live assertions, source-name test)
- `tests/unit/domain/conftest.py` (`record_sources` keyword)
- `tests/unit/domain/test_matcher.py` (`_endpoint` keyword, early-warning section)
- `tests/unit/domain/test_endpoint.py` (default assertion)
- `tests/unit/config/test_models.py` (default, mapping, two rejection cases)
- `tests/unit/pipeline/test_run.py` (`_cert_eu` helper, early-warning section)
- `tests/integration/test_cert_eu_php2shell.py` (rewritten expectations + no-stated-score variant)
- `docs/sources.md`, `docs/configuration.md`, `docs/operations.md`, `endpoints.example.yaml`, `CHANGELOG.md`
- `_bmad-output/planning-artifacts/architecture.md`, `_bmad-output/project-context.md`, `_bmad-output/planning-artifacts/epics.md`
- `_bmad-output/implementation-artifacts/sprint-status.yaml` (status transitions)
- `_bmad-output/implementation-artifacts/6-1-cert-eu-early-warning.md` (this story)

### Change Log

- 2026-12-06: implemented FR-29 (stated CERT-EU score per CVE + `cert_eu_early_warning` opt-in), all ACs 1-8 satisfied, gates green, status → review. Commits: `e19cc03` (story), `30d0704` (spec review), `6b1122d` (stated score, incl. the review's parser fixes and the ty annotation), `20a06c7` (endpoint rule + schema), `05c1b79` (docs), `3c7d8ae` (planning docs), `3468df7` + this commit (bookkeeping). PR: wixyvir/cvestream#61.
