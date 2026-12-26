---
baseline_commit: d84cd7a0f34bb066ecffdd0881ed8eb8201318d1
---

# Story 6.2: Readable items without an LLM

Status: review

<!-- Note: Validation is optional. Run validate-create-story for quality check before dev-story. -->
<!-- Created from the sprint change proposal 2026-12-06 (epic 6, enrichment for non-security readers). Created non-interactively: every product decision taken by default is listed under "Open questions". -->

## Story

As a developer reading the channel,
I want a short code saying what a vulnerability leads to, a description that ends on a whole sentence inside the Slack window, and a note saying where derived values came from,
so that I understand an item at a glance and never read half a version list.

Built from the party-mode session of 2026-12-06, see `_bmad-output/planning-artifacts/sprint-change-proposal-2026-12-06-epic-6-enrichment.md`. The measurements behind it: 44% of EUVD descriptions are longer than 400 characters and the median is 374, while Slack's RSS app shows about 495 plain-text characters for the whole item (`SLACK_PREVIEW_CHARS`). CISA KEV carries `cwes` for 90% of its entries (94% since 2024), and the `cisa_kev` adapter drops it today. EUVD has no CWE field at all, so for a vulnerability outside CISA KEV this story shows no code; story 6.3 fills that gap with the optional LLM.

## TL;DR

- **KEV CWEs kept.** The `cisa_kev` adapter keeps `cwes` as `SourceRecord.cwes: Sourced[tuple[str, ...]] | None` (only `CWE-<n>` IDs; missing, empty or malformed → `None`). The codec writes the key only when it is set, so the codec version stays `1` and records without CWEs keep their content hash.
- **Impact code, pure.** New `domain/classification.py`: `classify(vulnerability) -> Classification` with the chain KEV CWE (`kev_cwe`) → CISA KEV `vulnerabilityName` (`kev_name`) → no code (`none`). Closed tables, the most severe code wins (`RCE` > `PRIVESC` > `AUTH-BYPASS` > `INFO-LEAK` > `TAMPERING` > `DOS`).
- **Decided once.** `decide()` sets `PublicationDecision.impact`. Three new nullable columns on `publication` (`impact_code`, `impact_source`, `impact_evidence`) in Alembic revision `0005`, **the only migration of wave 15**. Old rows stay `NULL`: no code, no provenance line.
- **Rendering.** Facts line `<band> · <code> · CVSS …` (code left out when `NULL`). A description longer than `render.description_max_chars` (new static setting, default **350**) is cut in the first `<p>` at the last sentence end, else the last word boundary, then `…`; the full text follows in `<p><b>Full description:</b> …</p>` after `Affected:`. A last `<p>` `Provenance: code KEV CWE-94 · text EUVD, truncated` on single items only. **Decision needed before dev (Open question 6):** the text part's source name is worked out at render time, which departs from PRD FR-31 and the epic AC; the default amends both, the alternative stores `publication.description_source`.
- **Counters.** `cycle.summary` gains `classification` (`kev_cwe`, `kev_name`, `llm`, `none`) and `description` (`verbatim`, `truncated`), zeros included.
- **Effects of the upgrade.** No GUID changes, nothing is posted again. Every feed's ETag changes once. The first CISA KEV fetch re-stores every catalogue entry that has CWEs once (a one-off `changed`/`touched` spike, no re-post).
- **Parallel wave 15:** story 6.1 (CERT-EU early warning) runs at the same time on `story-6-1-cert-eu-early-warning`. Shared files: `docs/sources.md` (different sections), `docs/configuration.md` (different sections), `CHANGELOG.md`, `sprint-status.yaml`, possibly `tests/unit/pipeline/test_run.py`. This story owns the wave's only Alembic revision (`0005`); 6.3 will add `0006`.

## Acceptance Criteria

### Impact code (FR-28)

1. **KEV CWEs on the record.** Given a CISA KEV entry with `cwes` (recorded fixture `tests/fixtures/cisa_kev/cisa_kev_catalog.json`: `CVE-2026-114625` → `["CWE-89"]`, `CVE-2021-22555` → `["CWE-787"]`, `CVE-2023-3519` → `["CWE-94"]`, `CVE-2020-1472` → `["CWE-330"]`), when it is normalized by `sources/cisa_kev.py`, then the record carries `cwes = Sourced(("CWE-94",), "cisa_kev", observed_at)`. IDs are stripped, upper-cased and normalised (ASCII digits only, no leading zeros: `CWE-094` → `CWE-94`), kept in source order without duplicates; anything that is not `CWE-<digits>` (for example `NVD-CWE-noinfo`, or non-ASCII digits) is dropped. A missing, `null`, empty, non-list or all-dropped `cwes` gives `None`, and the entry is **never** skipped because of `cwes`.

2. **Codec stays compatible.** Given a record, when `state/codec.py` serializes it, then the JSON has a `cwes` key (`{"value": [...], "source": ..., "observed_at": ...}`) only when `record.cwes` is not `None`, and `record_from_json` reads a missing key as `None`. `CODEC_VERSION` stays `1`; every record stored before this story still loads; the content hash of a record without CWEs is byte-identical to today's (test it against a hash computed from a JSON without the key).

3. **Classification.** Given a vulnerability, when `classify()` runs, then it returns a `Classification(code, source, evidence)`:
   - candidates come from the `cisa_kev` CWEs (`kev_cwe`; a CWE mapping to a code in `CWE_CODES`, table in Dev Notes, `evidence` is that CWE ID) and from the `cisa_kev` title (`vulnerabilityName`; `kev_name` when it contains a phrase of `NAME_PHRASES`, table in Dev Notes, case-insensitive, any run of non-alphanumeric characters reads as one space, whole words; `evidence` is the canonical phrase);
   - with no candidate, `code=None`, `source=none`, `evidence=None`.

   The candidates of both steps are pooled and the most severe code wins (`RCE` > `PRIVESC` > `AUTH-BYPASS` > `INFO-LEAK` > `TAMPERING` > `DOS`), whichever step gave it; the evidence is the first candidate giving the winning code (CWE candidates before name candidates, each in record order) and that candidate's step gives the source. A CWE absent from the table (ambiguous weaknesses such as CWE-787 out-of-bounds write, CWE-416 use-after-free, CWE-89 SQL injection) maps to nothing and does not block the name step. On the recorded fixture: `CVE-2023-3519` → `RCE`/`kev_cwe`/`CWE-94`; `CVE-2020-1472` → `PRIVESC`/`kev_name`/`privilege escalation`; `CVE-2026-114625` and `CVE-2021-22555` → `None`/`none`.

4. **Stored at decision time, never recomputed.** Given a decision, when it is recorded, then `impact_code`, `impact_source` and `impact_evidence` are written on its `publication` row in the run's transaction (Alembic revision `0005_add_publication_impact.py`, nullable `Text` columns, upgrade and downgrade tested). Every row this version writes has a non-`NULL` `impact_source` (`kev_cwe`, `kev_name` or `none`); rows written before have all three `NULL` and render no code and no provenance line. A later `kev` or `band-*` decision of the same vulnerability is classified again on its own row; the earlier row keeps its values.

5. **Facts line.** Given a stored code, when the single item is rendered, then the facts line reads `<band> · <code> · CVSS … · exploited: … · published …` (for example `critical · RCE · CVSS 9.8 · exploited: yes · published 2023-07-18`); with a `NULL` code the facts line is byte-identical to today's. Group items (story 5.2) are unchanged.

### Truncation (FR-30)

6. **Short descriptions unchanged.** Given `render.description_max_chars` (static setting, default 350, at least 100), when the shown description (`_one_line` of `descriptions[0]`) is at most that long, then the `Description:` line is byte-identical to today's and no `Full description:` block is added (the facts line of the same `<p>` still follows AC 5).

7. **Long descriptions cut.** Given a longer description, when it is rendered in the first `<p>`, then it is cut at the last sentence end (`.`, `!` or `?` followed by a space) such that the text plus ` …` fits in the limit; otherwise at the last space within the limit minus one, followed by `…`; with no space at all, hard-cut and followed by `…`. The result, ellipsis included, is never longer than the limit. The full description follows in its own `<p><b>Full description:</b> …</p>` right after the `Affected:` paragraph. On the recorded Tomcat fixture (`euvd_tomcat_five_affected_rows.json`, 763 characters after whitespace collapse) with the default, the first `<p>` ends with `… vulnerability in the EncryptInterceptor of Apache Tomcat. …`, and the whole first `<p>` (facts line with the longest code, `AUTH-BYPASS`, `Matched:` and the cut description) fits in `SLACK_PREVIEW_CHARS`.

### Provenance (FR-31)

8. **Provenance line.** Given a single item whose row has a stored classification, when it is rendered, then its body ends with `<p><b>Provenance:</b> code <code part> · text <text part></p>`:
   - code part, from the stored values only: `KEV CWE-94` (`kev_cwe`, with the evidence), `KEV name` (`kev_name`), `none` (`none`);
   - text part, from the description shown at render time: the source display name (`EUVD`, `EU KEV`, `CISA KEV`, `CERT-EU`, else the raw source name), then `, truncated` when AC 7 applied: `text EUVD` or `text EUVD, truncated`. With no description at all — including one that collapses to nothing (whitespace only), which renders `unknown` — the ` · text …` part is left out.

   Rows from before the migration and group items carry no provenance line.

   **Decision to confirm before implementation (Open question 6).** The render-time source name departs from PRD FR-31 ("It is fixed when the item is decided") and from the epics.md Story 6.2 AC ("built only from values stored at decision time and from the render-time text mode, so it never changes after publication"): a later CERT-EU or CISA KEV description sorts before `euvd` and changes the line. Default kept by this story: render-time source name, **and** amend FR-31 and the epics.md AC in this PR (AC 12, Task 8). Alternative: conform, by storing the description source at decision time (see "Planning doc amendments", alternative); then no PRD or epics.md amendment is made.

### Stability and counters

9. **Deterministic.** Given a feed rendered twice from the same state, when nothing changed, then the XML and the ETag are identical (also after the clock moves past midnight, as story 5.1's test does).

10. **Counters.** Given a cycle, when `cycle.summary` is logged, then it has `classification: {"kev_cwe": n, "kev_name": n, "llm": 0, "none": n}` over every decision of the run (group members included; `llm` is always `0` until story 6.3) and `description: {"verbatim": n, "truncated": n}` over the run's decisions rendered as single items (group members and decisions without any description excluded; a description that collapses to nothing counts as no description). Every key is present, zeros included.

11. **No re-post.** Given a state written by the previous version (KEV records without `cwes`, publications without impact columns), when the new version migrates and fetches the CISA KEV catalogue again, then no decision is produced for an already-published vulnerability, and `test_restart_no_repost.py` stays green.

### Documentation and gates

12. **Documentation** (exact edits in Dev Notes): `docs/operations.md` (item format, code list and sources, truncation, provenance line, the two counters), `docs/configuration.md` and `settings.example.yaml` (`render.description_max_chars`), `docs/sources.md` (KEV `cwes` mapped), `CHANGELOG.md`, `_bmad-output/planning-artifacts/architecture.md` (provenance sentence, impact columns, additive codec field), `_bmad-output/project-context.md`, and, with the default of Open question 6, PRD FR-31 and the epics.md Story 6.2 provenance AC (FR-31 line, inventory line and AC). `README.md` and `AGENTS.md` checked.

13. **Gates.** Every gate command of `AGENTS.md` passes.

## Tasks / Subtasks

- [x] **Task 1: Branch (AC: all)**
  - [x] 1.1 Work on `story-6-2-readable-items-without-an-llm`, which already holds this story file on top of `d84cd7a docs(epic-6): add epic 6 by course correction` (the base shared with 6.1). Do not amend or rebase `d84cd7a`. If the 6.1 PR merges first, rebase on up-to-date `main` before pushing the implementation and merge the shared docs by hand (see "Parallel work").

- [x] **Task 2: KEV CWEs on records (AC: 1, 2)**
  - [x] 2.1 `src/cvestream/domain/model.py`: `SourceRecord.cwes: Sourced[tuple[str, ...]] | None = None`; `Vulnerability.cwes: tuple[Sourced[tuple[str, ...]], ...] = ()`.
  - [x] 2.2 `src/cvestream/pipeline/correlate.py` `build_vulnerability()`: `cwes=tuple(n.record.cwes for n in ordered if n.record.cwes is not None)`.
  - [x] 2.3 `src/cvestream/sources/cisa_kev.py`: `_Entry.cwes: object = None` (permissive, so a malformed value never fails validation) and a `_cwes(value: object) -> tuple[str, ...] | None` helper used in `_record()`.
  - [x] 2.4 `src/cvestream/state/codec.py`: write `cwes` only when set, read it with `data.get("cwes")` (see "Codec").
  - [x] 2.5 Tests: `tests/contract/cisa_kev/test_cisa_kev.py`, `tests/unit/state/test_codec.py`, `tests/unit/pipeline/test_correlate.py` (see "Testing requirements").
  - [x] 2.6 Commit: `feat(story-6.2): keep CISA KEV CWE IDs on records`.

- [x] **Task 3: Classification (AC: 3)**
  - [x] 3.1 New `src/cvestream/domain/classification.py` (see "Domain design").
  - [x] 3.2 New `tests/unit/domain/test_classification.py` (pure, no fixture loading through adapters needed; build `Vulnerability` objects).
  - [x] 3.3 Commit: `feat(story-6.2): classify the impact code from KEV data`.

- [x] **Task 4: Store the classification on publications (AC: 4, 11)**
  - [x] 4.1 `domain/publication.py`: `PublicationDecision.impact: Classification = NO_CODE`; `decide()` sets `impact=classify(vulnerability)`.
  - [x] 4.2 `state/schema.py`: the three columns; `state/migrations/versions/0005_add_publication_impact.py` (copy the shape of `0004_add_publication_group_guid.py`).
  - [x] 4.3 `state/repository.py`: `add_publication()` writes them; `StoredPublication.impact: Classification | None` read by `publications_since()` (`None` when `impact_source` is `NULL`; an unknown stored value raises `StateError`).
  - [x] 4.4 Tests: `tests/unit/domain/test_publication.py`, `tests/unit/state/test_db.py` (every `"0004"` head assertion becomes `"0005"`, plus the migration test), `tests/unit/cli/test_db.py` (line 44 `endswith("at revision 0004")` and line 94 `("0004",)` become `0005`), `tests/unit/state/test_schema.py` if it lists columns, `tests/unit/state/test_repository.py`, `tests/unit/pipeline/test_run.py` (AC 11).
  - [x] 4.5 Commit: `feat(story-6.2): store the impact code on publications`.

- [x] **Task 5: Setting, truncation, code and provenance in the feed (AC: 5 to 9)**
  - [x] 5.1 `src/cvestream/settings.py`: `DEFAULT_DESCRIPTION_MAX_CHARS = 350`, `MIN_DESCRIPTION_MAX_CHARS = 100`, `RenderSettings`, `Settings.render`.
  - [x] 5.2 `src/cvestream/pipeline/render.py`: `FeedEntry.impact`, facts line, `cut_description()`, `Full description:` block, provenance block, `render_feed(..., *, description_max_chars=DEFAULT_DESCRIPTION_MAX_CHARS)`; update the module and `_description()` docstrings ("never cut here" is no longer true).
  - [x] 5.3 `src/cvestream/pipeline/run.py`: `run()` and `cycle()` take `*, description_max_chars: int = DEFAULT_DESCRIPTION_MAX_CHARS`, pass it to `render_feed()`, and put `p.impact` into each `FeedEntry`.
  - [x] 5.4 `src/cvestream/app/runtime.py`: `PipelineWorker(..., run_cycle=functools.partial(cycle, description_max_chars=settings.render.description_max_chars))` and the same keyword in `poll_once()`'s `cycle(...)` call. `app/feed_cache.py` keeps `render_feed(endpoint, ())` (empty channel: the value does not matter).
  - [x] 5.5 Tests: `tests/unit/pipeline/test_render.py`, `tests/unit/test_settings.py`, `tests/unit/pipeline/test_run.py`, `tests/unit/app/test_runtime.py` (the setting reaches the cycle on both paths: `serve()` through the `PipelineWorker` built in `_start()`, and `poll_once()`).
  - [x] 5.6 Commit: `feat(story-6.2): show the impact code, cut long descriptions and add provenance`.

- [x] **Task 6: Counters (AC: 10)**
  - [x] 6.1 `pipeline/run.py`: `RunResult.description: Mapping[str, int]` (computed while writing accepted decisions: `group_guid is None` and a description exists).
  - [x] 6.2 `pipeline/summary.py`: `CycleSummary.classification` (from `result.decisions`) and `CycleSummary.description`; `log_summary()` logs both as dicts with every key.
  - [x] 6.3 Tests: `tests/unit/pipeline/test_summary.py`, `tests/unit/pipeline/test_cycle.py`, `tests/unit/pipeline/test_run.py`.
  - [x] 6.4 Commit: `feat(story-6.2): count impact-code sources and description modes`.

- [x] **Task 7: User documentation (AC: 12)**
  - [x] 7.1 `docs/operations.md`, `docs/configuration.md`, `settings.example.yaml`, `docs/sources.md`, `CHANGELOG.md` (exact edits in "Documentation edits"). Check `README.md` and `AGENTS.md` (`grep -n -i "description\|cwe\|impact" README.md AGENTS.md`): no change expected.
  - [x] 7.2 Commit: `docs(story-6.2): document the impact code, truncation and provenance`.

- [x] **Task 8: Planning docs (AC: 12)**
  - [x] 8.1 `architecture.md` and `project-context.md`, and with the default of Open question 6 the PRD FR-31 and `epics.md` (exact edits in "Planning doc amendments").
  - [x] 8.2 Commit: `docs(story-6.2): record the codec and provenance rules in the planning docs`.

- [x] **Task 9: Gates and delivery (AC: 13)**
  - [x] 9.1 Run every gate command of `AGENTS.md`. The local `docker build` may fail on a ghcr.io x509 error behind the corporate proxy; CI is then the gate for it (note it in the Dev Agent Record).
  - [x] 9.2 Tick the tasks, fill the Dev Agent Record, set Status to `review`; `sprint-status.yaml`: `6-2-readable-items-without-an-llm: review`. Commit: `chore(story-6.2): mark story ready for review`.
  - [x] 9.3 Push over SSH (`git@github.com:wixyvir/cvestream.git`) and update the draft PR opened with this story: title `feat(story-6.2): readable items without an LLM`, mark it ready for review, list the open questions below with the decision taken. GitHub references in full form (`wixyvir/cvestream#NN`).

## Dev Notes

### Scope boundaries (read first)

- **In scope:** `domain/model.py`, new `domain/classification.py`, `domain/publication.py`, `sources/cisa_kev.py`, `state/codec.py`, `state/schema.py`, `state/repository.py`, migration `0005`, `pipeline/correlate.py`, `pipeline/render.py`, `pipeline/run.py`, `pipeline/summary.py`, `settings.py`, `app/runtime.py`, their tests, the docs listed in AC 12.
- **Out of scope:**
  - Anything LLM (story 6.3): no `llm/` package, no `Enricher`, no `(AI)` rendering, no `Summary (AI):`. `ImpactSource.LLM` exists only so the `llm` counter is `0`.
  - CERT-EU score parsing, `cert_eu_early_warning`, `domain/matcher.py`, `config/models.py`, `schemas/config-v1.json`, `endpoints.example.yaml` (story 6.1, in parallel). This story changes **no** config contract: `uv run cvestream config schema --check` must stay green without regeneration.
  - Group items: member lines and group titles are unchanged (no code, no truncation, no provenance; Open question 10).
  - EU KEV (`eu_kev`) records: no CWE in the dump (fixture `euvd_kev_dump.json` has `cveId`, `euvdId`, `dateAdded`, `sources` only), and their names do not feed `kev_name` (Open question 4).
  - Which description is shown: still `vulnerability.descriptions[0]`, i.e. the first in `(source, record_id)` order (`cert_eu` < `cisa_kev` < `euvd`). The provenance line now makes that visible; do not change the choice here.

### Current state of the files this story touches

| File | Current state | Change | Preserve |
|---|---|---|---|
| `src/cvestream/sources/cisa_kev.py` | `_Entry` maps `cveID`, `vulnerabilityName`, `shortDescription`, `dateAdded`, `knownRansomwareCampaignUse` (`extra="ignore"`); `vulnerabilityName` → `record.title`. | add `cwes` (permissive), `_cwes()` | skip/count rules, contract errors, title/description mapping, `next_cursor` = `catalogVersion` |
| `src/cvestream/domain/model.py` | `SourceRecord` / `Vulnerability` frozen dataclasses, all optional fields defaulted | `cwes` on both | field order of existing fields (positional construction in tests) — append the new field last |
| `src/cvestream/state/codec.py` | `record_to_json` always writes every key; `record_from_json` uses `data["key"]` (missing key → `StateError`); `content_hash` = sha256 of the JSON without `observed_at` | optional `cwes` key | `CODEC_VERSION = 1`, every existing key, `test_missing_field_is_refused` (it deletes `source`, still refused) |
| `src/cvestream/pipeline/correlate.py` | `build_vulnerability()` merges every `Sourced` tuple; `activity_time()` = `updated_at` → `published_at` → latest KEV `added_at` | `cwes` merged | activity semantics: a re-stored KEV record keeps its source activity time |
| `src/cvestream/domain/publication.py` | `decide()` builds the GUID and `is_fresh`; `PublicationDecision` has `is_fresh: bool = False` | `impact` field set by `decide()` | GUID construction, `_kind()`, grouping functions |
| `src/cvestream/state/schema.py` | `publication` has `is_fresh` (`0003`) and `group_guid` (`0004`), nullable | three nullable `Text` columns after `group_guid` | naming convention, existing columns and indexes |
| `src/cvestream/state/repository.py` | `add_publication()` inserts the decision; `StoredPublication` read by `publications_since()` | write/read the impact | `publication_history()` (no impact needed), ordering, chunking |
| `src/cvestream/pipeline/render.py` | first `<p>` = facts, `Matched:`, `Description:` (full, `_summary()`); then `Affected:`, IDs/CVSS/KEV, `Sources:`, `References:` | code in facts, cut + `Full description:`, provenance | `SLACK_PREVIEW_CHARS`, escaping (`_h`), `_one_line`, group rendering, title, determinism (no clock) |
| `src/cvestream/pipeline/run.py` | one transaction; decide → group → write → render every enabled endpoint; `RunResult.held_back` | `description_max_chars`, `FeedEntry.impact`, `RunResult.description` | transaction boundary, GUID-collision safety net, grouping, `held_back` |
| `src/cvestream/pipeline/summary.py` | `CycleSummary` with `published`, `score_unknown`, `versions_unknown`, `held_back` | `classification`, `description` | existing keys and their order in the log call |
| `src/cvestream/settings.py` | `log`, `sources`, `config_provider`, `endpoints_file`, `data_dir`, `state`, `http` | `render` section | `extra="forbid"`, env nesting, `*_FILE` secrets |
| `src/cvestream/app/runtime.py` | `PipelineWorker(state, provider, snapshot, holder, clock)` (default `run_cycle=cycle`); `poll_once()` calls `cycle(...)` | pass the setting | everything else |

### Domain design (`src/cvestream/domain/classification.py`)

Pure (stdlib only; `tests/unit/domain/test_purity.py` checks it). Suggested shape:

```python
class ImpactCode(StrEnum):
    RCE = "RCE"
    PRIVESC = "PRIVESC"
    AUTH_BYPASS = "AUTH-BYPASS"
    INFO_LEAK = "INFO-LEAK"
    TAMPERING = "TAMPERING"
    DOS = "DOS"

class ImpactSource(StrEnum):
    KEV_CWE = "kev_cwe"
    KEV_NAME = "kev_name"
    LLM = "llm"  # story 6.3; never produced here, counted as 0
    NONE = "none"

# Most severe first: the order decides between several codes.
SEVERITY_ORDER = (ImpactCode.RCE, ImpactCode.PRIVESC, ImpactCode.AUTH_BYPASS,
                  ImpactCode.INFO_LEAK, ImpactCode.TAMPERING, ImpactCode.DOS)

@dataclass(frozen=True, slots=True)
class Classification:
    code: ImpactCode | None
    source: ImpactSource
    # kev_cwe: the CWE ID; kev_name: the canonical phrase; none: None.
    evidence: str | None = None

NO_CODE = Classification(None, ImpactSource.NONE)

def classify(vulnerability: Vulnerability) -> Classification: ...
```

- Only `Sourced` values whose `source == KevCatalog.CISA_KEV.value` (`"cisa_kev"`) count, both for CWEs (`vulnerability.cwes`) and for the name (`vulnerability.titles`). The domain must not import `sources.cisa_kev.NAME`; `KevCatalog.CISA_KEV` is already in `domain/model.py`.
- **`CWE_CODES`** (closed; the epics' examples plus the additions marked `+`, see Open question 3):

  | Code | CWEs |
  |---|---|
  | `RCE` | CWE-77, CWE-78, CWE-94, CWE-502; + CWE-95 (eval injection), CWE-917 (expression language injection), CWE-1336 (template injection) |
  | `PRIVESC` | CWE-269; + CWE-266 (incorrect privilege assignment) |
  | `AUTH-BYPASS` | CWE-287, CWE-306; + CWE-288 (bypass by alternate path), CWE-290 (bypass by spoofing) |
  | `INFO-LEAK` | CWE-200; + CWE-201, CWE-209, CWE-532 (sensitive data in sent data, error messages, logs) |
  | `TAMPERING` | + CWE-345 (insufficient verification of data authenticity), CWE-352 (CSRF) |
  | `DOS` | CWE-400; + CWE-674 (uncontrolled recursion), CWE-770 (allocation without limits), CWE-835 (infinite loop), CWE-1333 (ReDoS) |

  Everything else maps to nothing: CWE-20, CWE-22, CWE-79, CWE-89, CWE-119, CWE-120, CWE-125, CWE-416, CWE-434, CWE-787, CWE-862, CWE-863 and the rest are ambiguous about the outcome.
- **`NAME_PHRASES`** (closed; the epics' phrases plus `+`): `RCE`: "remote code execution", + "arbitrary code execution", "code injection", "command injection"; `PRIVESC`: "privilege escalation", + "elevation of privilege"; `AUTH-BYPASS`: "authentication bypass", + "missing authentication"; `INFO-LEAK`: "information disclosure"; `TAMPERING`: + "cross site request forgery"; `DOS`: "denial of service". Match on `f" {normalized} "` containing `f" {phrase} "` where `normalized` = casefold, then any run of characters that are not ASCII letters or digits → one space (so "Denial-of-Service", "Denial–of–Service" and "(denial of service)" match; review decision: widened past punctuation).
- One pooled pass: collect `(code, evidence, source)` candidates from both steps, pick the winner with `SEVERITY_ORDER.index`; the first candidate giving the winning code (CWE candidates before name candidates) gives the evidence and the source. Deterministic: candidates follow record order (the vulnerability's tuples are already in `(source, record_id)` order). Pooled since the review (a mapped but less severe CWE must not hide a more severe name).

### Codec (`src/cvestream/state/codec.py`)

- In `record_to_json`, build the dict as today and add `"cwes": _sourced(record.cwes, list(record.cwes.value))` **only when** `record.cwes is not None`. In `record_from_json`, `cwes=_cwes_from_json(data.get("cwes"))`, where `None` → `None` and a value goes through `_sourced_from_json(data, lambda v: tuple(_text(x) for x in _sequence(v)))`.
- Why not always write `"cwes": null`: the content hash covers the whole JSON, so a new always-present key would change the hash of **every** record (EUVD and CERT-EU included) and make each look changed on its next fetch. With the optional key, only KEV records that actually carry CWEs change, once.
- Why no `CODEC_VERSION` bump: `record_from_json` refuses any other version, so a bump would make every stored record unreadable. The change is additive and read with a default.

### One-off effect of the upgrade (AC 11)

- The CISA KEV catalogue is fetched in full every poll. After the upgrade, every KEV record with CWEs (about 90% of ~1,800) gets a new content hash on the first fetch: `correlate()` re-stores it (`update_source_record`) and marks its vulnerability touched. `pipeline.completed` and `cycle.summary` show a one-off spike of `changed`/`touched`.
- No re-post: `activity_at` is source time (`activity_time()`: KEV `dateAdded`), so only vulnerabilities active in the last 14 days are re-decided, and `decide()` returns `None` for anything already published unless it became known-exploited or its band rose (unchanged rules). Side effect worth one sentence in the CHANGELOG: a re-decided KEV vulnerability that matches a product entry added since its last evaluation is published as `new` (the same thing happens today whenever any of its records changes).
- Test it in `tests/unit/pipeline/test_run.py`: run once with the KEV fixture records stripped of `cwes` (`dataclasses.replace(r, cwes=None)`), then again with the fixture as the adapter returns it → zero decisions, `changed` equals the number of entries with CWEs.

### State design

- `0005_add_publication_impact.py`: `revision = "0005"`, `down_revision = "0004"`; `batch_alter_table("publication")` adds `impact_code`, `impact_source`, `impact_evidence` (`sa.Text()`, `nullable=True`); downgrade drops the three. No index (never queried by value).
- `schema.py`: same three columns, with a comment: "The impact code (story 6.2), decided once. `impact_source` is `NULL` only on rows older than these columns."
- `add_publication()`: `impact_code=decision.impact.code.value if decision.impact.code else None`, `impact_source=decision.impact.source.value`, `impact_evidence=decision.impact.evidence`.
- `publications_since()`: select the three columns; `impact=None` when `impact_source is None`, else `Classification(ImpactCode(code) if code is not None else None, ImpactSource(source), evidence)`. Wrap `ValueError` from the enums into `StateError("stored publication names an unknown impact code")` (same pattern as `_kev_from_json`).
- Repository imports `cvestream.domain.classification` (state → domain is allowed).

### Pipeline and settings design

- `settings.py`:

  ```python
  DEFAULT_DESCRIPTION_MAX_CHARS = 350
  MIN_DESCRIPTION_MAX_CHARS = 100

  class RenderSettings(BaseModel):
      model_config = ConfigDict(extra="forbid")

      # Longer descriptions are cut at a sentence boundary in the first
      # paragraph of an item and shown in full further down (story 6.2).
      description_max_chars: int = Field(
          default=DEFAULT_DESCRIPTION_MAX_CHARS, ge=MIN_DESCRIPTION_MAX_CHARS
      )
  ```

  `Settings.render: RenderSettings = Field(default_factory=RenderSettings)`. Env: `CVESTREAM_RENDER__DESCRIPTION_MAX_CHARS`. No upper bound: a large value disables truncation in practice.
- `pipeline/render.py` imports `DEFAULT_DESCRIPTION_MAX_CHARS` from `cvestream.settings` (pipeline sits above `settings` in the import-linter layers, so this is allowed); there is one default, in `settings.py`.
- `run(state, snapshot, batches, clock, *, description_max_chars=DEFAULT_DESCRIPTION_MAX_CHARS)` and `cycle(..., *, description_max_chars=...)`. `scheduler.RunCycle` stays positional; `functools.partial(cycle, description_max_chars=...)` satisfies it, so `tests/unit/app/test_scheduler.py` needs no change.
- `RunResult.description` is computed in the write loop: for each accepted decision with `group_guid is None`, `mode = description_mode(vulnerabilities[vulnerability_id], description_max_chars)` (a public helper in `render.py` returning `"verbatim"`, `"truncated"` or `None`), counted when not `None`. Start from `{"verbatim": 0, "truncated": 0}`.
- `summary.py`: `classification = {s.value: 0 for s in ImpactSource}` then `+= 1` per `decision.impact.source`; log order of keys: `kev_cwe`, `kev_name`, `llm`, `none` (enum order). Add both after `held_back` in the `log.info("cycle.summary", ...)` call.

### Render design (`src/cvestream/pipeline/render.py`)

- `FeedEntry.impact: Classification | None = None` (`None` = row older than the columns). Appended last, after `group_guid`.
- `_facts(entry)`: after the band, insert `f"{dot}{entry.impact.code.value}"` when `entry.impact is not None and entry.impact.code is not None`.
- `cut_description(text: str, limit: int) -> str | None` (public, pure): `None` when `len(text) <= limit`. Otherwise:
  1. last `i` with `text[i] in ".!?"`, `text[i + 1] == " "` and `i + 3 <= limit` → `text[: i + 1] + " \N{HORIZONTAL ELLIPSIS}"`;
  2. else last space at index `j` with `0 < j < limit` → `text[:j].rstrip() + "\N{HORIZONTAL ELLIPSIS}"`;
  3. else `text[: limit - 1] + "\N{HORIZONTAL ELLIPSIS}"`.

  The text it receives is `_one_line(descriptions[0].value)` (what `_summary()` shows today), so lengths are measured on what the reader sees. Use the escape `\N{HORIZONTAL ELLIPSIS}`, never the literal character (ruff RUF001, as in `_member_versions()`).
- `_description(entry, records, max_chars)`: the first `<p>` uses the cut text when there is one; after the `Affected:` paragraph, add `f"<p>{_field('Full description', _h(full))}</p>"` only when it was cut. `description_mode()` and the provenance use the same decision, so they can never disagree.
- Provenance (single items whose `entry.impact is not None`): `_SOURCE_NAMES = {"euvd": "EUVD", "eu_kev": "EU KEV", "cisa_kev": "CISA KEV", "cert_eu": "CERT-EU"}`. Code part: `KEV {evidence}` for `kev_cwe`, `KEV name` for `kev_name`, `none` for `none`. Text part: `text {name}` + `, truncated` when cut; left out when there is no description. Appended as the last block, after `References:` (or after `Sources:` when there are no references). Every piece goes through `_h`.
- Untouched: `_group_description()`, `_member_line()`, `_group_title()`, `_title()`, `_markers()`, `count_items()`, `etag_of()`.

### Testing requirements

Use each file's helpers; name tests after what they show. Recorded fixtures only; variants are made in-test from the recorded payload (`_catalog()` + `copy.deepcopy`, as `test_missing_or_odd_ransomware_flag_is_unknown` does). Unit tests of pure helpers (`cut_description`, `classify`) may use literal strings and hand-built `Vulnerability` objects: they are not source payloads.

- `tests/contract/cisa_kev/test_cisa_kev.py`: `test_cwes_are_kept_with_their_source` (the four fixture entries, `Sourced(("CWE-94",), "cisa_kev", now)` for `CVE-2023-3519`); `test_missing_empty_or_odd_cwes_are_none` (parametrized in-test edits of the fixture: key deleted, `None`, `[]`, `"CWE-79"` as a string, `["NVD-CWE-noinfo"]`, `[" cwe-79 ", "CWE-79", 7]` → `("CWE-79",)`), each asserting the entry is still emitted and `skipped == 0`. Extend `test_live_cisa_kev_catalogue_matches_the_recorded_shape` to check that `cwes` is still a list on most entries.
- `tests/unit/state/test_codec.py`: round trip with `cwes`; a record without `cwes` has no `cwes` key in its JSON; `content_hash` of a record without `cwes` equals the sha256 of the JSON built without the key (pin it, so a later "always write the key" change fails); a stored JSON without the key loads with `cwes is None`.
- `tests/unit/pipeline/test_correlate.py`: `build_vulnerability` keeps every record's `cwes` in record order.
- `tests/unit/domain/test_classification.py`: every row of `CWE_CODES` and `NAME_PHRASES` (parametrized); several CWEs → most severe; an unmapped CWE falls through to the name; a CWE from another source (`source="cert_eu"`) and an `eu_kev` title are ignored; name matching is whole-word and separator-insensitive ("Denial-of-Service", "DENIAL OF SERVICE"; "remote code executions" is not a phrase match); evidence is the first CWE giving the winning code; no KEV data → `NO_CODE`; the four fixture outcomes of AC 3 (build the vulnerabilities from `CisaKevAdapter` output through respx, or copy the four `(cwes, vulnerabilityName)` pairs as literals).
- `tests/unit/domain/test_publication.py`: `decide()` sets `impact` from `classify()`; a `kev` decision after a `new` one gets its own classification.
- `tests/unit/state/test_db.py`: head assertions `"0004"` → `"0005"`; `test_the_impact_migration_keeps_rows_and_can_be_downgraded` modelled on `test_the_group_guid_migration_keeps_rows_and_can_be_downgraded`; `test_metadata_equals_migrations` keeps passing.
- `tests/unit/state/test_repository.py`: `test_publications_since_round_trips_the_impact` (a `kev_cwe` row, a `none` row, a row inserted with the three columns `NULL` → `impact is None`); an unknown stored code raises `StateError`.
- `tests/unit/pipeline/test_render.py`:
  - facts line with a code, without (`NULL`), and the `none` source (no code shown);
  - `cut_description` cases: fits exactly at the limit (unchanged), sentence end, `!` and `?`, a `.` not followed by a space (`10.1.61,` / `v1.2`) is not a sentence end, word boundary, no space at all, result length ≤ limit for limits 100..400 on the Tomcat text;
  - the Tomcat golden (extend `test_the_tomcat_fixture_fits_the_slack_preview_window`): the first `<p>` ends with `of Apache Tomcat. …`, `Full description:` holds the whole collapsed text, and with `impact=Classification(ImpactCode.AUTH_BYPASS, ImpactSource.KEV_CWE, "CWE-287")` the plain text of the first `<p>` is at most `SLACK_PREVIEW_CHARS`;
  - update `test_a_description_longer_than_the_budget_appears_in_full` (the full text is now in `Full description:`; the preview length assertion stays) and `test_the_full_description_one_fact_per_line` if its fixture text becomes longer than the limit (it does not today);
  - provenance lines: `code KEV CWE-94 · text EUVD, truncated`, `code KEV name · text CISA KEV`, `code none · text EUVD`, no description → `code none`; `impact=None` → no provenance; group items → no provenance and unchanged bodies (the golden group tests stay byte-identical);
  - determinism: two renders of the same entries with truncation and provenance give the same bytes.
- `tests/unit/pipeline/test_run.py`: decisions carry the classification into the stored rows; the rendered feed shows the code; `description_max_chars` reaches the renderer (a small value cuts); `RunResult.description` counts single items only (a grouped burst counts nothing); AC 11 re-fetch test (see "One-off effect"); the existing `test_a_rerun_past_midnight_keeps_the_xml_the_etag_and_changed_at` stays green.
- `tests/unit/pipeline/test_summary.py` / `test_cycle.py`: both dicts present with zeros; counts from decisions; logged keys.
- `tests/unit/test_settings.py`: default 350; YAML and env (`CVESTREAM_RENDER__DESCRIPTION_MAX_CHARS=200`) override; `99` rejected; unknown key under `render` rejected.
- `tests/unit/app/test_runtime.py`: two tests, `test_poll_once_passes_the_description_limit_to_the_cycle` and `test_the_daemon_passes_the_description_limit_to_the_cycle` (the `serve()` path, so a missing `functools.partial` in `_start()` fails). How: `harness.settings = harness.load_settings(CVESTREAM_RENDER__DESCRIPTION_MAX_CHARS="120")`, then `monkeypatch.setattr(pipeline_run, "run", recording)` where `recording(*args, **kwargs)` stores `kwargs["description_max_chars"]` and calls the original (as `slow` and `boom` already do). Patching `pipeline_run.cycle` would intercept nothing: `runtime.py` imports `cycle` by name, while `cycle()` looks `run` up in its module. Assert the recorded value is `120`.
- Guardrails that must stay green: `tests/integration/test_restart_no_repost.py` and `tests/unit/domain/test_purity.py` unchanged. Files that hard-code the head revision and must move to `0005`: `tests/unit/state/test_db.py` and `tests/unit/cli/test_db.py`. `tests/integration/test_pipeline_end_to_end.py`, `tests/integration/test_cert_eu_php2shell.py`, `tests/unit/pipeline/test_run.py` and `tests/unit/pipeline/test_render.py` may assert exact bodies or decisions: an assertion on a KEV-backed item now gains a code and a provenance line, a long description gains a cut and a `Full description:` block, and a `PublicationDecision` compared with `==` gains `impact`. Update only those, deliberately, and list them in the Dev Agent Record ("the goldens change only where 6.2 intends", the proposal's success criterion).

### Documentation edits

- **`docs/operations.md`**, section "Feeds":
  - Body bullet: the facts line becomes `critical · RCE · CVSS 9.8 · exploited: yes · published 2023-07-18 · updated …`; replace "then the full description, never cut on the server" with "then the description; one longer than `render.description_max_chars` (350 characters by default) is cut at the last sentence end that fits, or the last word, and ends with `…`, and the full text follows after the affected products under `Full description:`". Add at the end of the bullet: "The last line, `Provenance: code KEV CWE-94 · text EUVD, truncated`, says where the impact code came from and which source's description is shown; it is not on group items, nor on items published before 0.3.0 (Unreleased)." (adapt the version wording to the CHANGELOG at merge time).
  - New bullet after it, the impact code: the closed list (`RCE` remote code execution, `PRIVESC` privilege escalation, `AUTH-BYPASS` authentication bypass, `INFO-LEAK` information disclosure, `TAMPERING` integrity/forgery, `DOS` denial of service), the chain (CISA KEV CWE, then the CISA KEV vulnerability name, otherwise no code), the most-severe rule, that it is decided once when the item is published (an `[UPDATE]` item is classified again), and that a vulnerability outside CISA KEV has no code until the optional LLM of a later release. Link the CWE table to `src/cvestream/domain/classification.py`.
  - Slack-window bullet: mention that the default limit keeps the facts line, `Matched:` and the cut description inside the ~495 characters.
- **`docs/operations.md`**, section "Logs": extend the `cycle.summary` JSON example with `"classification": {"kev_cwe": 1, "kev_name": 0, "llm": 0, "none": 1}, "description": {"verbatim": 1, "truncated": 1}` and add two bullets: `classification` (per source over every item published in the cycle, group members included; `llm` stays `0` until the LLM exists; a high `none` share is expected for non-KEV CVEs) and `description` (per mode over the items published as single items; group members and items without a description are not counted).
- **`docs/configuration.md`**, `settings.yaml` keys table: a row `render.description_max_chars` | `350` | "longer descriptions are cut at a sentence boundary in the first paragraph of an item (what Slack shows) and shown in full further down; at least 100; no upper limit".
- **`settings.example.yaml`**: a `render:` block after `log:` with the comment (what it does, why 350: Slack shows ~495 characters for the whole item, the facts line and `Matched:` take the rest; `Env: CVESTREAM_RENDER__DESCRIPTION_MAX_CHARS`) and `description_max_chars: 350`.
- **`docs/sources.md`**, CISA KEV section: a new bullet "**CWEs.** `cwes` is kept as the record's CWE IDs (`CWE-<n>` only, upper-cased, de-duplicated, in source order); anything else (`NVD-CWE-noinfo`) is dropped, and a missing, empty or malformed list is unknown. It feeds the impact code (see operations)." and remove `cwes` from the "Not mapped" bullet.
- **`CHANGELOG.md`**, under `## [Unreleased]`:
  - `### Added`: the impact code (closed list, sources, decided once, Alembic `0005` adds three nullable `publication` columns at startup; existing rows stay `NULL`, show no code and no provenance line); the provenance line; `render.description_max_chars`; the two `cycle.summary` counters.
  - `### Changed`: long descriptions are cut at a sentence boundary in the first paragraph (story 5.1's "full description, never cut" no longer holds), the full text follows under `Full description:`; no GUID changes, nothing is posted again, every feed's ETag changes once; the first CISA KEV fetch after the upgrade re-stores the catalogue entries that carry CWEs once (one-off `changed`/`touched` spike).
  - If story 6.1 merged its entries first, add bullets under the existing headings instead of second ones.
- **`README.md`, `AGENTS.md`**: no change expected (neither describes the item body); confirm with grep.

### Planning doc amendments

- **`architecture.md`**:
  - "Feed cache" rules (story 1.6 paragraph), replace "and a final provenance `<p>` built from decision-time values (story 6.2; not on group items)" with "and a final provenance `<p>` (story 6.2; not on group items nor on rows older than the impact columns): its code part from the values stored at decision time, its text part from the description shown (source and whether it was cut)".
  - Correlation and publication rules, the "Impact code (story 6.2, FR-28)" bullet: append "Stored as `publication.impact_code`, `impact_source` (`kev_cwe`, `kev_name`, `none`; `NULL` only on older rows) and `impact_evidence` (the CWE ID or the name phrase). Only CISA KEV data counts (`cwes`, `vulnerabilityName`)."
  - Data Architecture, after the "Migrations" bullet or in the state bullets: "A new optional `SourceRecord` field is written by the codec only when set and read with a default (story 6.2, `cwes`): the codec version and the content hash of records without it stay unchanged."
  - Project tree: not edited (`versions/` lists only `0001_create_schema.py` as an example; AC 12 does not ask for a migration list).
- **`project-context.md`**, "State (SQLAlchemy Core)": add "- A new optional record field is written by `state/codec.py` only when set and read with `.get()`, so `CODEC_VERSION` and the content hash of records without it do not change (story 6.2). Never bump `CODEC_VERSION` for an additive field: every stored record would become unreadable."
- **With the default of Open question 6** (render-time source name), amend the two documents that say the line is fixed at decision time:
  - **PRD** (`_bmad-output/planning-artifacts/prds/prd-cvestream-2026-10-26/prd.md`), FR-31: replace "It is fixed when the item is decided." with "Its code part (and, for an AI summary, the model and the prompt version) is fixed when the item is decided; its text part names the source of the description shown and whether it was cut, and follows the current merged data like the rest of the body."
  - **`epics.md`**: the FR inventory line "FR-31: Provenance line at the end of each item, fixed at decision time." becomes "FR-31: Provenance line at the end of each item; its code part fixed at decision time."; in the Story 6.2 provenance AC, replace "built only from values stored at decision time and from the render-time text mode, so it never changes after publication" with "its code part built only from values stored at decision time, its text part (the source of the description shown and the text mode) at render time, like the rest of the body; it never changes for the same state".
  - The sprint change proposal is a dated record: not edited.
- **Alternative of Open question 6** (conform to FR-31): add a fourth nullable `Text` column `publication.description_source` in the same revision `0005`; `PublicationDecision.description_source: str | None` set by `decide()` from `vulnerability.descriptions[0].source` (`None` without a description); `StoredPublication`/`FeedEntry` carry it; the text part renders that stored source plus the render-time `truncated` flag (the epic's "render-time text mode"), and is left out when it is `NULL`. Then no PRD or `epics.md` edit, the architecture sentence stays "built from decision-time values" with "(the truncated flag at render time)" appended, and the docs say the line names the source chosen when the item was decided.

### Parallel work in wave 15 (6.1 | 6.2)

- Story 6.1 (CERT-EU early warning) works on `story-6-1-cert-eu-early-warning` from the same base `d84cd7a`. It touches `sources/cert_eu.py`, `domain/matcher.py`, `config/models.py`, `schemas/config-v1.json`, `endpoints.example.yaml` and its tests.
- Shared files:
  - `docs/sources.md`: 6.1 edits the CERT-EU section, this story the CISA KEV section. Trivial rebase.
  - `docs/configuration.md`: 6.1 edits the endpoint rules (`cert_eu_early_warning`, `require_score` trade-off), this story the `settings.yaml` keys table.
  - `CHANGELOG.md`: both add `[Unreleased]` entries; the later PR merges the headings by hand (one `### Added`, one `### Changed`).
  - `sprint-status.yaml`: both create-story commits set `epic-6: in-progress`; same change on both branches.
  - Possibly `tests/unit/pipeline/test_run.py` and `tests/unit/domain/test_matcher.py` (6.1 adds `require_score` exemption cases): append-only, rebase.
- Not shared: `pipeline/render.py` and the state layer are this story's only. If 6.1 needs to render a `cert_eu` score with version `None`, `_cvss()` already prints `10.0 (CVSS unknown, cert_eu)`.
- Migrations: this story owns `0005`. 6.1 adds none. Story 6.3 adds `0006` (`llm_verdict` and the verdict references on `publication`) after this one.
- 6.1 makes some CERT-EU items scored; that changes their band, never this story's code or provenance (classification ignores CERT-EU).

### Forward compatibility with stories 6.3 and 6.4

- 6.3 adds `ImpactSource.LLM` codes (shown `<code> (AI)`), a `summary` description mode and `Summary (AI):`. Keep `cut_description()`, `description_mode()` and the provenance builder small and separate so 6.3 can add a branch, and keep the `ImpactSource` enum the single list of counter keys.
- 6.3 runs LLM calls before the transaction and passes verdicts into the decision; keep `classify()` free of any I/O so it stays the deterministic first step.
- 6.4 adds a context annotation to the facts line after `published`/`updated`; keep `_facts()` a straight sequence of parts.

### Architecture compliance

- `domain` stays pure: `classification.py` imports `dataclasses`, `enum` and `domain.model` only (`test_purity.py`, import-linter).
- Unknown is `None`: missing or malformed `cwes` → `None`; a `NULL` impact on old rows → no code, never a placeholder. `ImpactSource.NONE` (`"none"`) is a decided outcome ("no code found"), like `Band.NONE`, not an unknown (Open question 5).
- Decision-time values: the code, source and evidence are computed in `decide()` and stored; the renderer never calls `classify()`.
- One transaction: the new columns are written by `add_publication()` inside `run()`'s `State.transaction()`; no new commit point.
- Render stays pure and clock-free: truncation depends only on the text and the setting.
- Portable SQL: nullable `Text` columns through `batch_alter_table`; no index, no dialect SQL.
- No new exception class, no new log event (only new `cycle.summary` fields), no new dependency, no config-contract change.
- Conventional Commits with `story-6.2`, one concern per commit, never squashed. GitHub references in full form.

### Library / framework requirements

No new dependency. stdlib `re` (optional, for the name matcher), `enum.StrEnum`, `dataclasses`, `functools.partial`; pydantic 2.14 (`Field(ge=...)`) for the setting; SQLAlchemy Core + Alembic batch operations as in `0004`. Use the locked versions (`uv sync --locked`), `uv run` for everything, never pip or poetry.

### Previous story intelligence

- **Story 5.1 (compact item body and title markers, wixyvir/cvestream#51)** is the closest precedent: a decision-time value computed in `decide()` (`is_fresh`), stored in a nullable column (`0003`), `NULL` on older rows and rendered only when set; the first-`<p>` layout (facts, `Matched:`, `Description:`) that this story extends; the Tomcat golden test and `SLACK_PREVIEW_CHARS`; the "every feed's ETag changes once, no GUID change" CHANGELOG wording. Its review rejected literal emoji in source (ruff RUF001): use `\N{...}` escapes for `…` too.
- **Story 5.2 (group bursts, wixyvir/cvestream#52)**: decide every candidate, then group, then write rows (`run.py`); a stored group always renders as a group. The `description` counter must use the `group_of` mapping of that loop. Migration `0004` and its test are the template for `0005`.
- **Story 5.3 (held-back count, wixyvir/cvestream#49)**: how to add a `RunResult` field and a `cycle.summary` key (`summary.py`, `test_summary.py`, `test_cycle.py`, the operations-doc bullet). Its review asked for the counter's scope to be stated precisely in the docs (per-cycle gauge); do the same for `classification` and `description`.
- **Story 1.4 (EUVD and KEV ingestion)**: the KEV adapter's permissive parsing (an odd optional field never drops an entry) and the in-test fixture edits.

### Git intelligence

- `main` is at `d84cd7a` (epic 6 course correction, planning docs only) on top of `ce44b22 chore(release): v0.2.0` and dependabot bumps (ruff 0.17.5, ty 0.0.103, typer 0.29.1, pydantic-settings, uv-build). The versions in `project-context.md` are those of 2026-10-26; trust `uv.lock`.
- The last code changes to `render.py`, `run.py`, `publication.py`, `repository.py` and `schema.py` were stories 5.1 and 5.2 (`is_fresh`, `group_guid`, group rendering). `cisa_kev.py` and `codec.py` have not changed since epic 1.

### Latest technical information

No external API or library change is needed. The CISA KEV JSON already carries `cwes` as a list of strings (the recorded fixture of catalogue `2026.10.23` has it on every entry; the course correction measured 90% non-empty on the live catalogue of 1,814 entries on 2026-12-06). The adapter stays permissive because CISA has published placeholder values and the field is optional in the feed. CWE IDs and names: MITRE CWE list (cwe.mitre.org); the table above uses only weaknesses whose outcome is unambiguous.

### Open questions (defaults in the story, to confirm in review)

1. **Default limit.** `render.description_max_chars` defaults to **350**, minimum 100, no maximum. Rationale: on the Tomcat golden the facts line with the longest code (`AUTH-BYPASS`, 93 characters), `Matched: tomcat` and the labels take 123 characters; 350 keeps the cut description and its `…` inside 495 (370 in total) and cuts after the first sentence instead of inside the version list (a limit of 380 would end at 497, over the window). Alternative: 380–400 (more text, but the `…` may fall outside Slack's window on items with a long `Matched:` line).
2. **Cut style.** A sentence cut keeps the punctuation and appends ` …` (space, ellipsis); a word cut appends `…` directly; the result never exceeds the limit. No minimum length for a sentence cut: a short first sentence wins even when it uses little of the budget (the literal AC). Alternative: ignore sentence ends before half the limit and cut at a word instead.
3. **Tables.** `CWE_CODES` and `NAME_PHRASES` extend the epics' examples (marked `+` in Dev Notes: e.g. CWE-95/917/1336 → `RCE`, CWE-352 → `TAMPERING`, "elevation of privilege" → `PRIVESC`). `TAMPERING` had no example in the epics. Alternative: only the epics' examples (then `TAMPERING` is never produced in this story).
4. **Name source.** Only the CISA KEV `vulnerabilityName` feeds `kev_name` (the field measured at ~59% typed). EU KEV names, when present, are ignored. Alternative: also use `eu_kev` titles.
5. **Stored "no code".** A decision with no code stores `impact_source = 'none'` (not `NULL`), so old rows (`NULL`) are told apart from "classified, nothing found" and only new rows get a provenance line. `none` is a decided outcome like `Band.NONE`, not an unknown. Alternative: `NULL` for both and a provenance line on old rows too (with `code unknown`).
6. **Provenance text part (decision needed before dev).** The code part comes from stored values; the text part (source and `truncated`) is derived at render time from the description shown, which follows the current merged data like the rest of the body (so it can change if another source's description becomes `descriptions[0]`). It never changes for the same state, so the ETag is stable. This departs from PRD FR-31 ("fixed when the item is decided"), the epics.md AC and the sprint change proposal ("never changes after publication"). Default: keep the render-time design and amend FR-31, `epics.md` and `architecture.md` in this PR (exact wording in "Planning doc amendments"). Alternative: conform, by storing `publication.description_source` at decision time in revision `0005` (no PRD or epics.md edit; but the line can then name a source whose description is no longer the one shown).
7. **Evidence column.** A third column, `impact_evidence`, stores the CWE ID or name phrase, beyond the epics' "code and its source", because `code KEV CWE-78` must come from stored values. Alternative: show `code KEV CWE` without the ID.
8. **Counter scope.** `classification` counts every decision of the run (group members included); `description` counts decisions rendered as single items, and decisions without any description are not counted. Alternative: count rendered items of every feed (would recount the 14-day window each cycle).
9. **One-off KEV re-store.** Accepted: the first KEV fetch after the upgrade re-stores the entries with CWEs once and re-decides those active in the last 14 days, without re-posting; noted in the CHANGELOG. Alternative: a data migration that back-fills `cwes` into stored JSON (rejected: `record_json` is rewritten by the next fetch anyway, and migrations must not parse source payloads).
10. **Group items.** Member lines and group titles show no code, no truncation and no provenance (the epics say group items carry no provenance; the code is not asked for there). The code is stored on every member row, so a later story can show it. Alternative: append the code to each member line (`CVE-… · critical 9.1 · RCE · exploited: no · …`).
11. **Non-CWE values.** Entries of `cwes` that are not `CWE-<digits>` (e.g. `NVD-CWE-noinfo`, `NVD-CWE-Other`) are dropped by the adapter as placeholders. Alternative: keep them verbatim (they would never map to a code).

### Project Structure Notes

- One new module, `src/cvestream/domain/classification.py`, already in the architecture tree; one new migration `0005_add_publication_impact.py`; one new test module `tests/unit/domain/test_classification.py`. No new package, no `utils.py`.
- No new fixture file: the recorded `cisa_kev_catalog.json` covers `kev_cwe`, `kev_name` and `none`; the missing/empty/odd `cwes` cases are in-test edits of it, as the file already does for the ransomware flag.
- No conflict with the unified structure detected.

### References

- [Source: _bmad-output/planning-artifacts/epics.md#Story 6.2: Readable items without an LLM]
- [Source: _bmad-output/planning-artifacts/sprint-change-proposal-2026-12-06-epic-6-enrichment.md] (evidence table, decisions, technical impact of 6.2, wave 15 caveats, success signals)
- [Source: _bmad-output/planning-artifacts/prds/prd-cvestream-2026-10-26/prd.md] FR-18 (amended), FR-28, FR-30, FR-31
- [Source: _bmad-output/planning-artifacts/architecture.md#Data Architecture] (correlation and publication rules: impact code; feed cache rules; logical tables), [#Infrastructure & Deployment] (`render.description_max_chars`, `cycle.summary`), [#Requirements to Structure Mapping] (FR-28, FR-30, FR-31)
- [Source: _bmad-output/project-context.md] (decision-time values, rendering rule, unknown is `None`, migrations, fixtures)
- [Source: _bmad-output/implementation-artifacts/5-1-compact-item-body-and-title-markers.md], [5-2-group-bursts-by-product.md], [5-3-held-back-count-in-cycle-summary.md]
- [Source: src/cvestream/sources/cisa_kev.py], [src/cvestream/domain/model.py], [src/cvestream/state/codec.py], [src/cvestream/pipeline/correlate.py] (`activity_time`, `build_vulnerability`, `correlate`), [src/cvestream/domain/publication.py] (`decide`, `PublicationDecision`), [src/cvestream/state/schema.py], [src/cvestream/state/repository.py], [src/cvestream/state/migrations/versions/0004_add_publication_group_guid.py], [src/cvestream/pipeline/render.py] (`_facts`, `_summary`, `_description`, `SLACK_PREVIEW_CHARS`), [src/cvestream/pipeline/run.py], [src/cvestream/pipeline/summary.py], [src/cvestream/settings.py], [src/cvestream/app/runtime.py], [src/cvestream/app/scheduler.py] (`RunCycle`)
- [Source: tests/fixtures/cisa_kev/cisa_kev_catalog.json], [tests/fixtures/euvd/euvd_tomcat_five_affected_rows.json], [tests/unit/pipeline/test_render.py] (`_preview`, Tomcat golden), [tests/unit/state/test_db.py] (migration tests)
- [Source: docs/operations.md] (Feeds, Logs), [docs/configuration.md] (`settings.yaml` keys), [docs/sources.md] (CISA KEV), [CHANGELOG.md], [AGENTS.md] (gate commands)

## Dev Agent Record

### Agent Model Used

- Mistral Vibe (vibe@mistral.ai), dev-story workflow, 2026-12-06.

### Debug Log References

- Gates run locally on the branch: `uv sync --locked`, `ruff check`, `ruff format --check`, `ty check`, `lint-imports`, `pytest` (1464 passed, 6 deselected), `cvestream config schema --check`, `cvestream config validate endpoints.example.yaml` — all green.
- `docker build --target runtime -t cvestream:local .` could not run in this environment: the base image pull from ghcr.io (`ghcr.io/astral-sh/uv:0.13.8-python3.14-trixie-slim`) is refused behind the corporate proxy ("failed to fetch oauth token: denied"). Docker itself is available; CI is the gate for the image build.
- The goldens changed only where 6.2 intends: `tests/unit/pipeline/test_render.py` (`test_a_description_longer_than_the_budget_appears_in_full` now asserts the `Full description:` block; the Tomcat golden gained the cut, the `Full description:` block and the AUTH-BYPASS preview-window assertion; new code/truncation/provenance tests) and `tests/unit/pipeline/test_run.py` (new classification, AC 11, limit and counter tests). All other exact-body assertions are byte-identical because hand-built entries carry `impact=None`.

### Completion Notes List

- Ultimate context engine analysis completed - comprehensive developer guide created (create-story, 2026-12-06, run non-interactively; defaults recorded under "Open questions").
- Implemented all 9 tasks: KEV `cwes` on records (optional codec key, `CODEC_VERSION` stays 1), pure `domain/classification.py`, impact stored on `publication` via Alembic `0005` (the wave's only revision), `render.description_max_chars` + truncation + facts-line code + provenance line, the `classification`/`description` counters, user docs and planning-doc amendments. All ACs 1-13 covered by tests; full suite green.
- Open questions 1-11: the documented defaults were taken, including open question 6 (provenance text part at render time): PRD FR-31 and the epics.md Story 6.2 provenance AC were amended in this PR (`docs(story-6.2): record the codec and provenance rules in the planning docs`).

### File List

- `src/cvestream/domain/model.py` — `SourceRecord.cwes`, `Vulnerability.cwes`.
- `src/cvestream/domain/classification.py` — new: `ImpactCode`, `ImpactSource`, `Classification`, `NO_CODE`, `CWE_CODES`, `NAME_PHRASES`, `classify()`.
- `src/cvestream/domain/publication.py` — `PublicationDecision.impact`, set by `decide()`.
- `src/cvestream/sources/cisa_kev.py` — permissive `_Entry.cwes`, `_cwes()`, `cwes` on the record.
- `src/cvestream/state/codec.py` — optional `cwes` key (written only when set, read with `.get()`).
- `src/cvestream/state/schema.py` — `publication.impact_code/impact_source/impact_evidence`.
- `src/cvestream/state/migrations/versions/0005_add_publication_impact.py` — new revision (wave 15's only one).
- `src/cvestream/state/repository.py` — write/read the impact; `StoredPublication.impact`; `StateError` on an unknown stored value.
- `src/cvestream/pipeline/correlate.py` — `build_vulnerability()` merges `cwes`.
- `src/cvestream/pipeline/render.py` — `FeedEntry.impact`, code in `_facts()`, `cut_description()`, `description_mode()`, `Full description:` block, `_provenance()`, `render_feed(..., *, description_max_chars=...)`.
- `src/cvestream/pipeline/run.py` — `description_max_chars` on `run()`/`cycle()`, `FeedEntry.impact`, `RunResult.description`.
- `src/cvestream/pipeline/summary.py` — `CycleSummary.classification` / `.description`, logged in `cycle.summary`.
- `src/cvestream/settings.py` — `RenderSettings`, `Settings.render`, `DEFAULT_DESCRIPTION_MAX_CHARS=350`, `MIN_DESCRIPTION_MAX_CHARS=100`.
- `src/cvestream/app/runtime.py` — the setting reaches the cycle on both paths (`functools.partial(cycle, ...)` in `_start()`, keyword in `poll_once()`).
- Tests: `tests/contract/cisa_kev/test_cisa_kev.py`, `tests/unit/state/test_codec.py`, `tests/unit/state/test_db.py`, `tests/unit/state/test_repository.py`, `tests/unit/cli/test_db.py`, `tests/unit/pipeline/test_correlate.py`, `tests/unit/pipeline/test_render.py`, `tests/unit/pipeline/test_run.py`, `tests/unit/pipeline/test_summary.py`, `tests/unit/pipeline/test_cycle.py`, `tests/unit/domain/test_classification.py` (new), `tests/unit/domain/test_publication.py`, `tests/unit/test_settings.py`, `tests/unit/app/test_runtime.py`.
- Docs: `docs/operations.md`, `docs/configuration.md`, `docs/sources.md`, `settings.example.yaml`, `CHANGELOG.md`.
- Planning docs: `_bmad-output/planning-artifacts/architecture.md`, `_bmad-output/project-context.md`, `_bmad-output/planning-artifacts/prds/prd-cvestream-2026-10-26/prd.md` (FR-31), `_bmad-output/planning-artifacts/epics.md` (FR inventory line, Story 6.2 provenance AC).
- `_bmad-output/implementation-artifacts/sprint-status.yaml` — story status.

### Change Log

- 2026-12-06: story created (status `ready-for-dev`).
- 2026-12-06: spec review addressed (provenance decision made explicit with PRD/epics amendments, `tests/unit/cli/test_db.py` head revision, AC 6 wording, AC 12 migration list dropped, daemon-path wiring test).
- 2026-12-06: implemented tasks 1-9; all gates green except the local docker build (ghcr.io pull refused behind the corporate proxy; CI is the gate); status `review`.
