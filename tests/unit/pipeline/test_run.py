import xml.etree.ElementTree as ET
from collections.abc import Callable, Sequence
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import MappingProxyType

import pytest
import respx
from sqlalchemy import Table, select
from structlog.testing import capture_logs

from cvestream.config.provider import ConfigSnapshot
from cvestream.domain.classification import (
    Classification,
    ImpactCode,
    ImpactSource,
)
from cvestream.domain.endpoint import Endpoint, ProductEntry, Rules, SummaryMode
from cvestream.domain.enrichment import (
    Answer,
    EnrichmentRequest,
    LlmTask,
    input_hash,
)
from cvestream.domain.matcher import PassThrough
from cvestream.domain.model import (
    AffectedProduct,
    CvssScore,
    KevCatalog,
    KevEntry,
    Sourced,
    SourceRecord,
)
from cvestream.domain.publication import PublicationDecision
from cvestream.http import HttpClient
from cvestream.pipeline.enrich import Enrichment, EnrichmentResult
from cvestream.pipeline.run import (
    RunResult,
    SourceBatch,
    load_cursors,
    load_feeds,
    run,
)
from cvestream.sources.base import FetchResult
from cvestream.sources.cisa_kev import CATALOG_URL, CisaKevAdapter
from cvestream.state import schema
from cvestream.state.db import State
from cvestream.state.repository import Repository, StoredFeed, StoredPublication
from tests.conftest import FakeClock

CVE = "CVE-2026-1001"
# FakeClock's start: a source time is fixed, whatever the polling time
START = datetime(2026, 1, 1, tzinfo=UTC)


def _endpoint(
    endpoint_id: str = "team-php",
    product: str = "php",
    *,
    enabled: bool = True,
    group_by_product: bool = False,
    summary: SummaryMode | None = None,
    entry_summary: SummaryMode | None = None,
) -> Endpoint:
    return Endpoint(
        id=endpoint_id,
        name=endpoint_id,
        products=(ProductEntry(name=product, summary=entry_summary),),
        rules=Rules(group_by_product=group_by_product),
        enabled=enabled,
        summary=summary,
    )


def _snapshot(*endpoints: Endpoint) -> ConfigSnapshot:
    return ConfigSnapshot(
        revision="r", endpoints=endpoints, tokens=MappingProxyType({})
    )


def _euvd(
    clock: FakeClock,
    *,
    record_id: str = "EUVD-2026-1",
    cve: str | None = CVE,
    score: float | None = 5.0,
    product: str | None = "php",
    description: str = "A flaw",
    updated_ago: timedelta = timedelta(hours=1),
    published_ago: timedelta | None = None,
) -> SourceRecord:
    now = clock.now()
    return SourceRecord(
        source="euvd",
        record_id=record_id,
        observed_at=now,
        aliases=(cve,) if cve else (),
        title=Sourced("title", "euvd", now),
        description=Sourced(description, "euvd", now),
        scores=(Sourced(CvssScore(score) if score is not None else None, "euvd", now),),
        affected=((Sourced(AffectedProduct(product), "euvd", now),) if product else ()),
        published_at=START - published_ago if published_ago is not None else None,
        updated_at=START - updated_ago,
    )


def _kev(
    clock: FakeClock,
    cve: str = CVE,
    name: str | None = None,
    description: str | None = None,
    catalog: KevCatalog = KevCatalog.CISA_KEV,
) -> SourceRecord:
    source = "cisa_kev" if catalog is KevCatalog.CISA_KEV else "eu_kev"
    now = clock.now()
    return SourceRecord(
        source=source,
        record_id=cve,
        observed_at=now,
        title=Sourced(name, source, now) if name else None,
        description=Sourced(description, source, now) if description else None,
        kev=(
            Sourced(
                KevEntry(catalog, added_at=now - timedelta(minutes=5)),
                source,
                now,
            ),
        ),
    )


def _cert_eu(
    clock: FakeClock,
    *,
    cve: str = CVE,
    score: float | None = None,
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
        scores=(
            (Sourced(CvssScore(score), "cert_eu", now),) if score is not None else ()
        ),
        affected=(
            Sourced(
                AffectedProduct("PHP 8.5 versions prior to 8.5.12"), "cert_eu", now
            ),
        ),
        updated_at=START - timedelta(hours=1),
    )


def _batch(*records: SourceRecord, cursor: str | None = None) -> SourceBatch:
    return SourceBatch("euvd", FetchResult(records=records, next_cursor=cursor))


def _cert_eu_batch(*records: SourceRecord) -> SourceBatch:
    return SourceBatch("cert_eu", FetchResult(records=records, next_cursor=None))


def _kinds(result: RunResult) -> list[tuple[str, str]]:
    return [(d.endpoint_id, d.kind) for d in result.decisions]


def _count(state: State, table: Table) -> int:
    with state.transaction() as repo:
        return len(repo._connection.execute(select(table)).all())


def test_first_match_is_new_with_the_stored_guid(
    state: State, fake_clock: FakeClock
) -> None:
    result = run(state, _snapshot(_endpoint()), [_batch(_euvd(fake_clock))], fake_clock)
    assert _kinds(result) == [("team-php", "new")]
    with state.transaction() as repo:
        row = repo._connection.execute(select(schema.publication)).one()
    assert row.guid == f"cvestream:team-php:{CVE}:new"
    assert row.published_at == fake_clock.now()
    assert row.primary_id == CVE
    assert row.products_json == ["php"]
    assert result.records == 1
    assert result.changed == 1
    assert result.touched == 1


def test_rerunning_the_same_batches_decides_nothing(
    state: State, fake_clock: FakeClock
) -> None:
    snapshot = _snapshot(_endpoint())
    batches = [_batch(_euvd(fake_clock))]
    run(state, snapshot, batches, fake_clock)
    fake_clock.advance(timedelta(minutes=15))
    again = run(state, snapshot, [_batch(_euvd(fake_clock))], fake_clock)
    assert again.decisions == ()
    assert again.changed == 0
    assert _count(state, schema.publication) == 1


def test_known_exploited_publishes_one_kev_update(
    state: State, fake_clock: FakeClock
) -> None:
    snapshot = _snapshot(_endpoint())
    run(state, snapshot, [_batch(_euvd(fake_clock))], fake_clock)
    fake_clock.advance(timedelta(minutes=15))
    result = run(state, snapshot, [_batch(_kev(fake_clock))], fake_clock)
    assert _kinds(result) == [("team-php", "kev")]
    fake_clock.advance(timedelta(minutes=15))
    assert run(state, snapshot, [_batch(_kev(fake_clock))], fake_clock).decisions == ()


def test_a_kev_only_record_waits_for_product_data_without_description_matching(
    state: State, fake_clock: FakeClock
) -> None:
    strict = Endpoint(
        id="team-php-strict",
        name="strict",
        products=(ProductEntry(name="php", match_description=False),),
    )
    snapshot = _snapshot(_endpoint(), strict)
    kev_only = _kev(
        fake_clock, description="This can be chained to implant PHP webshells."
    )
    first = run(state, snapshot, [_batch(kev_only)], fake_clock)
    # The default entry still matches the description; the strict one waits.
    assert _kinds(first) == [("team-php", "new")]
    fake_clock.advance(timedelta(minutes=15))
    # FR-26: EUVD brings the product. No score, so no band change on team-php.
    late = run(state, snapshot, [_batch(_euvd(fake_clock, score=None))], fake_clock)
    assert _kinds(late) == [("team-php-strict", "new")]


def test_a_score_rise_across_a_band_publishes_one_update(
    state: State, fake_clock: FakeClock
) -> None:
    snapshot = _snapshot(_endpoint())
    run(state, snapshot, [_batch(_euvd(fake_clock, score=5.0))], fake_clock)
    fake_clock.advance(timedelta(minutes=15))
    result = run(state, snapshot, [_batch(_euvd(fake_clock, score=9.8))], fake_clock)
    assert _kinds(result) == [("team-php", "band-critical")]


def test_changes_that_do_not_republish(state: State, fake_clock: FakeClock) -> None:
    snapshot = _snapshot(_endpoint())
    run(state, snapshot, [_batch(_euvd(fake_clock, score=7.1))], fake_clock)
    fake_clock.advance(timedelta(minutes=15))
    within_band = _euvd(fake_clock, score=8.5)
    assert run(state, snapshot, [_batch(within_band)], fake_clock).decisions == ()
    fake_clock.advance(timedelta(minutes=15))
    new_source = SourceRecord(
        source="eu_kev_like",
        record_id="EUVD-2026-1",
        observed_at=fake_clock.now(),
        aliases=(CVE,),
        updated_at=fake_clock.now(),
    )
    assert run(state, snapshot, [_batch(new_source)], fake_clock).decisions == ()
    fake_clock.advance(timedelta(minutes=15))
    edited = _euvd(fake_clock, score=8.5, description="A flaw, edited in php")
    assert run(state, snapshot, [_batch(edited)], fake_clock).decisions == ()
    fake_clock.advance(timedelta(minutes=15))
    dropped = _euvd(fake_clock, score=3.0)
    assert run(state, snapshot, [_batch(dropped)], fake_clock).decisions == ()


def test_late_product_data_is_published_as_new(
    state: State, fake_clock: FakeClock
) -> None:
    snapshot = _snapshot(_endpoint())
    # FR-26: stored, but nothing says php yet
    first = run(state, snapshot, [_batch(_euvd(fake_clock, product=None))], fake_clock)
    assert first.decisions == ()
    fake_clock.advance(timedelta(minutes=15))
    late = run(state, snapshot, [_batch(_euvd(fake_clock, product="php"))], fake_clock)
    assert _kinds(late) == [("team-php", "new")]


def test_late_description_data_is_published_as_new(
    state: State, fake_clock: FakeClock
) -> None:
    snapshot = _snapshot(_endpoint())
    run(
        state,
        snapshot,
        [_batch(_euvd(fake_clock, product=None, description="unspecified"))],
        fake_clock,
    )
    fake_clock.advance(timedelta(minutes=15))
    result = run(
        state,
        snapshot,
        [_batch(_euvd(fake_clock, product=None, description="flaw in php"))],
        fake_clock,
    )
    assert _kinds(result) == [("team-php", "new")]


def test_late_kev_status_on_an_unmatched_endpoint_is_new(
    state: State, fake_clock: FakeClock
) -> None:
    only_kev = Endpoint(
        id="kev-team",
        name="kev",
        products=(ProductEntry(name="php"),),
        rules=replace(_endpoint().rules, kev_only=True),
    )
    snapshot = _snapshot(only_kev)
    assert run(state, snapshot, [_batch(_euvd(fake_clock))], fake_clock).decisions == ()
    fake_clock.advance(timedelta(minutes=15))
    result = run(state, snapshot, [_batch(_kev(fake_clock))], fake_clock)
    assert _kinds(result) == [("kev-team", "new")]


def test_a_new_endpoint_is_backfilled_with_the_last_seven_days(
    state: State, fake_clock: FakeClock
) -> None:
    recent = _euvd(
        fake_clock, record_id="EUVD-2026-1", cve=CVE, updated_ago=timedelta(days=6)
    )
    old = _euvd(
        fake_clock,
        record_id="EUVD-2026-2",
        cve="CVE-2026-1002",
        updated_ago=timedelta(days=8),
    )
    team_a = _endpoint("team-a")
    first = run(state, _snapshot(team_a), [_batch(recent, old)], fake_clock)
    assert _kinds(first) == [("team-a", "new")]

    fake_clock.advance(timedelta(minutes=15))
    team_b = _endpoint("team-b")
    second = run(state, _snapshot(team_a, team_b), [_batch()], fake_clock)
    # B gets what it matches within 7 days, nothing older; A gets nothing
    assert _kinds(second) == [("team-b", "new")]
    assert second.decisions[0].primary_id == CVE

    fake_clock.advance(timedelta(minutes=15))
    third = run(state, _snapshot(team_a, team_b), [_batch()], fake_clock)
    assert third.decisions == ()


def test_the_first_run_publishes_the_last_seven_days_only(
    state: State, fake_clock: FakeClock
) -> None:
    ten_days = _euvd(fake_clock, updated_ago=timedelta(days=10))
    result = run(state, _snapshot(_endpoint()), [_batch(ten_days)], fake_clock)
    assert result.decisions == ()


def test_an_endpoint_without_a_match_is_backfilled_again_next_run(
    state: State, fake_clock: FakeClock
) -> None:
    # no publication row yet: still a backfill, so late data is not missed
    endpoint = _endpoint("team-go", product="go")
    run(state, _snapshot(endpoint), [_batch(_euvd(fake_clock))], fake_clock)
    fake_clock.advance(timedelta(minutes=15))
    result = run(
        state,
        _snapshot(endpoint),
        [_batch(_euvd(fake_clock, product="go"))],
        fake_clock,
    )
    assert _kinds(result) == [("team-go", "new")]


def test_a_disabled_endpoint_decides_nothing(
    state: State, fake_clock: FakeClock
) -> None:
    snapshot = _snapshot(_endpoint(enabled=False))
    result = run(state, snapshot, [_batch(_euvd(fake_clock))], fake_clock)
    assert result.decisions == ()
    assert _count(state, schema.publication) == 0


def test_an_old_vulnerability_touched_today_is_not_published(
    state: State, fake_clock: FakeClock
) -> None:
    snapshot = _snapshot(_endpoint())
    # the endpoint has history: it is not a backfill any more
    run(state, snapshot, [_batch(_euvd(fake_clock))], fake_clock)
    fake_clock.advance(timedelta(minutes=15))
    old = _euvd(
        fake_clock,
        record_id="EUVD-2015-9",
        cve="CVE-2015-1234",
        updated_ago=timedelta(days=20),
    )
    run(state, snapshot, [_batch(old)], fake_clock)
    fake_clock.advance(timedelta(minutes=15))
    # a cosmetic change (renamed entry) of the old record
    renamed = replace(old, title=Sourced("renamed", "euvd", fake_clock.now()))
    result = run(state, snapshot, [_batch(renamed)], fake_clock)
    assert result.touched == 1
    assert result.decisions == ()


def test_cursors_are_stored_only_for_batches_that_have_one(
    state: State, fake_clock: FakeClock
) -> None:
    snapshot = _snapshot(_endpoint())
    kev_batch = SourceBatch("cisa_kev", FetchResult(records=(), next_cursor=None))
    run(
        state,
        snapshot,
        [_batch(_euvd(fake_clock), cursor="cursor-1"), kev_batch],
        fake_clock,
    )
    assert load_cursors(state) == {"euvd": "cursor-1"}
    run(state, snapshot, [_batch(cursor=None)], fake_clock)
    assert load_cursors(state) == {"euvd": "cursor-1"}
    run(state, snapshot, [_batch(cursor="cursor-2")], fake_clock)
    assert load_cursors(state) == {"euvd": "cursor-2"}


def test_a_failure_rolls_everything_back(
    state: State, fake_clock: FakeClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    snapshot = _snapshot(_endpoint("a"), _endpoint("b"))
    original = Repository.add_publication
    calls: list[str] = []

    def flaky(
        self: Repository,
        vulnerability_id: int,
        decision: PublicationDecision,
        published_at: datetime,
        *,
        group_guid: str | None = None,
        summary_verdict_id: int | None = None,
        impact_verdict_id: int | None = None,
    ) -> None:
        calls.append(decision.endpoint_id)
        if len(calls) == 2:
            raise RuntimeError("disk full")
        original(
            self,
            vulnerability_id,
            decision,
            published_at,
            group_guid=group_guid,
            summary_verdict_id=summary_verdict_id,
            impact_verdict_id=impact_verdict_id,
        )

    monkeypatch.setattr(Repository, "add_publication", flaky)
    with pytest.raises(RuntimeError, match="disk full"):
        run(
            state,
            snapshot,
            [_batch(_euvd(fake_clock), cursor="cursor-1")],
            fake_clock,
        )
    assert calls == ["a", "b"]
    assert _count(state, schema.publication) == 0
    assert _count(state, schema.source_record) == 0
    assert _count(state, schema.source_cursor) == 0
    assert _count(state, schema.vulnerability) == 0


ADVISORY = "CERTFR-2026-ALE-012"


def _advisory_revision(clock: FakeClock, revision: int) -> SourceRecord:
    # Advisory IDs never merge: two revisions without a CVE or EUVD alias are
    # two vulnerabilities with the same primary ID, hence the same GUID.
    return replace(
        _euvd(clock, cve=None),
        source="certfr_alerte",
        record_id=f"{ADVISORY}-R{revision}",
        aliases=(ADVISORY,),
    )


def test_a_guid_collision_in_one_run_is_skipped_and_logged(
    state: State, fake_clock: FakeClock
) -> None:
    batch = _batch(_advisory_revision(fake_clock, 1), _advisory_revision(fake_clock, 2))
    with capture_logs() as logs:
        result = run(state, _snapshot(_endpoint()), [batch], fake_clock)
    assert _kinds(result) == [("team-php", "new")]
    assert _count(state, schema.vulnerability) == 2
    assert _count(state, schema.publication) == 1
    skipped = [entry for entry in logs if entry["event"] == "publish.skipped"]
    assert skipped == [
        {
            "event": "publish.skipped",
            "log_level": "warning",
            "reason": "guid_collision",
            "endpoint_id": "team-php",
            "vuln_id": ADVISORY,
            "kind": "new",
        }
    ]


def test_a_guid_collision_with_an_earlier_run_is_skipped(
    state: State, fake_clock: FakeClock
) -> None:
    snapshot = _snapshot(_endpoint())
    run(state, snapshot, [_batch(_advisory_revision(fake_clock, 1))], fake_clock)
    fake_clock.advance(timedelta(minutes=15))
    again = run(
        state, snapshot, [_batch(_advisory_revision(fake_clock, 2))], fake_clock
    )
    assert again.decisions == ()
    assert again.changed == 1
    assert _count(state, schema.publication) == 1


def test_decisions_and_completion_are_logged(
    state: State, fake_clock: FakeClock
) -> None:
    with capture_logs() as logs:
        run(state, _snapshot(_endpoint()), [_batch(_euvd(fake_clock))], fake_clock)
    events = {entry["event"]: entry for entry in logs}
    assert events["publish.decided"]["endpoint_id"] == "team-php"
    assert events["publish.decided"]["vuln_id"] == CVE
    assert events["publish.decided"]["kind"] == "new"
    completed = events["pipeline.completed"]
    assert completed["count"] == 1
    assert completed["records"] == 1
    assert "duration_ms" in completed


def _guids(xml: bytes) -> list[str]:
    root = ET.fromstring(xml)  # noqa: S314 - our own output
    return [item.findtext("guid") or "" for item in root.findall("channel/item")]


def _titles(xml: bytes) -> list[str]:
    root = ET.fromstring(xml)  # noqa: S314 - our own output
    return [item.findtext("title") or "" for item in root.findall("channel/item")]


def _euvd_records(
    clock: FakeClock,
    count: int,
    *,
    score: float | None = 5.0,
    product: str | None = "php",
) -> list[SourceRecord]:
    return [
        _euvd(
            clock,
            record_id=f"EUVD-2026-{i}",
            cve=f"CVE-2026-{1000 + i}",
            score=score,
            product=product,
        )
        for i in range(1, count + 1)
    ]


def test_every_enabled_endpoint_gets_a_stored_feed(
    state: State, fake_clock: FakeClock
) -> None:
    snapshot = _snapshot(
        _endpoint("team-php"),
        _endpoint("team-go", "go"),
        _endpoint("off", enabled=False),
    )
    result = run(state, snapshot, [_batch(_euvd(fake_clock))], fake_clock)
    assert list(result.feeds) == ["team-php", "team-go"]
    with state.transaction() as repo:
        stored = repo.feeds()
    assert set(stored) == {"team-php", "team-go"}
    php = result.feeds["team-php"]
    assert php.item_count == 1
    assert _guids(php.xml) == [f"cvestream:team-php:{CVE}:new"]
    assert stored["team-php"].xml.encode("utf-8") == php.xml
    assert stored["team-php"].etag == php.etag
    assert php.rendered_at == fake_clock.now()
    assert php.changed_at == fake_clock.now()
    # no publication: a valid empty channel
    assert result.feeds["team-go"].item_count == 0
    assert _guids(result.feeds["team-go"].xml) == []


def test_an_unchanged_rerun_keeps_the_etag_and_moves_the_render_time(
    state: State, fake_clock: FakeClock
) -> None:
    snapshot = _snapshot(_endpoint())
    first = run(state, snapshot, [_batch(_euvd(fake_clock))], fake_clock).feeds
    fake_clock.advance(timedelta(minutes=15))
    again = run(state, snapshot, [_batch(_euvd(fake_clock))], fake_clock).feeds
    assert again["team-php"].etag == first["team-php"].etag
    assert again["team-php"].xml == first["team-php"].xml
    assert again["team-php"].changed_at == first["team-php"].changed_at
    assert again["team-php"].rendered_at == fake_clock.now()
    with state.transaction() as repo:
        stored = repo.feeds()["team-php"]
    assert stored.changed_at == first["team-php"].changed_at
    assert stored.rendered_at == fake_clock.now()


def test_a_new_decision_changes_the_etag_and_the_change_time(
    state: State, fake_clock: FakeClock
) -> None:
    snapshot = _snapshot(_endpoint())
    first = run(state, snapshot, [_batch(_euvd(fake_clock))], fake_clock).feeds
    fake_clock.advance(timedelta(minutes=15))
    second = run(state, snapshot, [_batch(_kev(fake_clock))], fake_clock).feeds
    assert second["team-php"].etag != first["team-php"].etag
    assert second["team-php"].changed_at == fake_clock.now()
    assert second["team-php"].item_count == 2
    # newest first
    assert _guids(second["team-php"].xml) == [
        f"cvestream:team-php:{CVE}:kev",
        f"cvestream:team-php:{CVE}:new",
    ]


def test_the_body_follows_the_current_data_and_the_title_the_decision(
    state: State, fake_clock: FakeClock
) -> None:
    snapshot = _snapshot(_endpoint())
    run(state, snapshot, [_batch(_euvd(fake_clock, score=7.1))], fake_clock)
    fake_clock.advance(timedelta(minutes=15))
    feed = run(
        state, snapshot, [_batch(_euvd(fake_clock, score=7.4))], fake_clock
    ).feeds["team-php"]
    item = ET.fromstring(feed.xml).find("channel/item")  # noqa: S314
    assert item is not None
    assert item.findtext("title") == f"{CVE} in php: severity high"
    assert "CVSS 7.4" in (item.findtext("description") or "")


def test_a_publication_older_than_fourteen_days_leaves_the_feed(
    state: State, fake_clock: FakeClock
) -> None:
    snapshot = _snapshot(_endpoint())
    first = run(state, snapshot, [_batch(_euvd(fake_clock))], fake_clock).feeds
    assert first["team-php"].item_count == 1
    fake_clock.advance(timedelta(days=14) - timedelta(minutes=1))
    inside = run(state, snapshot, [_batch()], fake_clock).feeds
    assert inside["team-php"].item_count == 1
    assert inside["team-php"].etag == first["team-php"].etag
    fake_clock.advance(timedelta(minutes=2))
    outside = run(state, snapshot, [_batch()], fake_clock).feeds
    assert outside["team-php"].item_count == 0
    assert outside["team-php"].etag != first["team-php"].etag
    assert outside["team-php"].changed_at == fake_clock.now()


def test_a_renamed_endpoint_changes_its_channel_title(
    state: State, fake_clock: FakeClock
) -> None:
    first = run(state, _snapshot(_endpoint()), [_batch()], fake_clock).feeds
    renamed = replace(_endpoint(), name="PHP team")
    fake_clock.advance(timedelta(minutes=1))
    second = run(state, _snapshot(renamed), [_batch()], fake_clock).feeds
    assert second["team-php"].etag != first["team-php"].etag
    assert b"cvestream: PHP team" in second["team-php"].xml


def test_a_failure_after_rendering_rolls_the_feeds_back(
    state: State, fake_clock: FakeClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    snapshot = _snapshot(_endpoint("a"), _endpoint("b"))
    original = Repository.save_feed
    saved: list[str] = []

    def flaky(self: Repository, feed: StoredFeed) -> None:
        saved.append(feed.endpoint_id)
        if len(saved) == 2:
            raise RuntimeError("disk full")
        original(self, feed)

    monkeypatch.setattr(Repository, "save_feed", flaky)
    with pytest.raises(RuntimeError, match="disk full"):
        run(state, snapshot, [_batch(_euvd(fake_clock), cursor="c")], fake_clock)
    assert saved == ["a", "b"]
    assert _count(state, schema.feed_cache) == 0
    assert _count(state, schema.publication) == 0
    assert _count(state, schema.source_cursor) == 0


def test_load_feeds_returns_what_run_stored(
    state: State, fake_clock: FakeClock
) -> None:
    assert load_feeds(state) == {}
    result = run(state, _snapshot(_endpoint()), [_batch(_euvd(fake_clock))], fake_clock)
    assert load_feeds(state) == dict(result.feeds)


def test_the_feeds_of_a_disabled_endpoint_are_not_rendered_again(
    state: State, fake_clock: FakeClock
) -> None:
    run(state, _snapshot(_endpoint()), [_batch(_euvd(fake_clock))], fake_clock)
    fake_clock.advance(timedelta(minutes=15))
    result = run(state, _snapshot(_endpoint(enabled=False)), [_batch()], fake_clock)
    assert result.feeds == {}
    # the stored row stays (harmless), with its last render time
    assert load_feeds(state)["team-php"].rendered_at == START


def test_an_unscored_vulnerability_held_back_by_require_score_is_new_once_scored(
    state: State, fake_clock: FakeClock
) -> None:
    rules = Rules(require_score=True, min_cvss=7.0)
    snapshot = _snapshot(replace(_endpoint(), rules=rules))
    # Run 1: a first, scored vulnerability is published as new
    first = run(
        state,
        snapshot,
        [
            _batch(
                _euvd(
                    fake_clock, record_id="EUVD-2026-0", cve="CVE-2026-1000", score=9.8
                )
            )
        ],
        fake_clock,
    )
    assert _kinds(first) == [("team-php", "new")]
    # Run 2: an unscored vulnerability is held back
    fake_clock.advance(timedelta(minutes=15))
    result = run(
        state,
        snapshot,
        [
            _batch(
                _euvd(
                    fake_clock, record_id="EUVD-2026-1", cve="CVE-2026-1001", score=None
                )
            )
        ],
        fake_clock,
    )
    assert result.decisions == ()
    assert result.held_back == {"team-php": 1}
    # Run 3: the same record with a score is published as new
    fake_clock.advance(timedelta(minutes=15))
    result = run(
        state,
        snapshot,
        [
            _batch(
                _euvd(
                    fake_clock, record_id="EUVD-2026-1", cve="CVE-2026-1001", score=9.8
                )
            )
        ],
        fake_clock,
    )
    assert _kinds(result) == [("team-php", "new")]
    assert result.decisions[0].primary_id == "CVE-2026-1001"
    with state.transaction() as repo:
        row = repo._connection.execute(
            select(schema.publication).where(schema.publication.c.primary_id == CVE)
        ).one()
    assert row.guid == f"cvestream:team-php:{CVE}:new"
    # Run 4: a changed record is re-matched; decide() returns nothing
    fake_clock.advance(timedelta(minutes=15))
    result = run(
        state,
        snapshot,
        [
            _batch(
                _euvd(
                    fake_clock,
                    record_id="EUVD-2026-1",
                    cve="CVE-2026-1001",
                    score=9.8,
                    description="A flaw, updated",
                )
            )
        ],
        fake_clock,
    )
    assert result.changed == 1
    assert result.decisions == ()


def test_an_unscored_vulnerability_held_back_by_require_score_is_new_once_exploited(
    state: State, fake_clock: FakeClock
) -> None:
    rules = Rules(require_score=True, min_cvss=7.0)
    snapshot = _snapshot(replace(_endpoint(), rules=rules))
    # Run 1: a first, scored vulnerability is published as new
    first = run(
        state,
        snapshot,
        [
            _batch(
                _euvd(
                    fake_clock, record_id="EUVD-2026-0", cve="CVE-2026-1000", score=9.8
                )
            )
        ],
        fake_clock,
    )
    assert _kinds(first) == [("team-php", "new")]
    # Run 2: an unscored vulnerability is held back
    fake_clock.advance(timedelta(minutes=15))
    result = run(
        state,
        snapshot,
        [
            _batch(
                _euvd(
                    fake_clock, record_id="EUVD-2026-1", cve="CVE-2026-1001", score=None
                )
            )
        ],
        fake_clock,
    )
    assert result.decisions == ()
    assert result.held_back == {"team-php": 1}
    # Run 3: the same vulnerability becomes KEV and is published as new
    fake_clock.advance(timedelta(minutes=15))
    result = run(
        state,
        snapshot,
        [_batch(_kev(fake_clock, cve="CVE-2026-1001"))],
        fake_clock,
    )
    assert _kinds(result) == [("team-php", "new")]
    assert result.decisions[0].primary_id == "CVE-2026-1001"
    with state.transaction() as repo:
        row = repo._connection.execute(
            select(schema.publication).where(schema.publication.c.primary_id == CVE)
        ).one()
    assert row.guid == f"cvestream:team-php:{CVE}:new"


def test_a_new_item_published_on_the_runs_day_is_stored_fresh(
    state: State, fake_clock: FakeClock
) -> None:
    snapshot = _snapshot(_endpoint())
    # published at START, the run's day: fresh
    result = run(
        state,
        snapshot,
        [_batch(_euvd(fake_clock, published_ago=timedelta(0)))],
        fake_clock,
    )
    assert result.decisions[0].is_fresh is True
    with state.transaction() as repo:
        row = repo._connection.execute(select(schema.publication)).one()
    assert row.is_fresh is True
    item = ET.fromstring(result.feeds["team-php"].xml).find("channel/item")  # noqa: S314
    assert item is not None
    assert (item.findtext("title") or "").startswith("\N{SQUARED NEW} ")


def test_a_new_item_published_the_day_before_is_not_fresh(
    state: State, fake_clock: FakeClock
) -> None:
    result = run(
        state,
        _snapshot(_endpoint()),
        [_batch(_euvd(fake_clock, published_ago=timedelta(days=1)))],
        fake_clock,
    )
    assert result.decisions[0].is_fresh is False
    with state.transaction() as repo:
        row = repo._connection.execute(select(schema.publication)).one()
    assert row.is_fresh is False
    item = ET.fromstring(result.feeds["team-php"].xml).find("channel/item")  # noqa: S314
    assert item is not None
    assert not (item.findtext("title") or "").startswith("\N{SQUARED NEW}")


def test_a_rerun_past_midnight_keeps_the_xml_the_etag_and_changed_at(
    state: State, fake_clock: FakeClock
) -> None:
    # AC 7: render stays clock-free. Run at 23:50 UTC, advance past midnight,
    # rerun with no new data: identical XML, ETag and changed_at.
    fake_clock.set(datetime(2026, 1, 1, 23, 50, tzinfo=UTC))
    snapshot = _snapshot(_endpoint())
    batch = [_batch(_euvd(fake_clock, published_ago=timedelta(0)))]
    first = run(state, snapshot, batch, fake_clock).feeds["team-php"]
    fake_clock.advance(timedelta(minutes=20))  # 2026-01-02 00:10 UTC
    again = run(state, snapshot, batch, fake_clock).feeds["team-php"]
    assert again.xml == first.xml
    assert again.etag == first.etag
    assert again.changed_at == first.changed_at
    # The rerun must have rendered something: exactly one item, published on
    # the first run's UTC day, so its title carries the squared-new marker.
    items = ET.fromstring(again.xml).findall("channel/item")  # noqa: S314
    assert len(items) == 1
    assert (items[0].findtext("title") or "").startswith("\N{SQUARED NEW} ")
    with state.transaction() as repo:
        stored = repo.feeds()["team-php"]
    assert stored.xml.encode("utf-8") == first.xml
    assert stored.changed_at == first.changed_at


# --- story 5.2: group a run's same-product burst into one item (FR-27) ---


def _group_rows(state: State) -> list[tuple[str, str | None]]:
    with state.transaction() as repo:
        return [
            (row.guid, row.group_guid)
            for row in repo._connection.execute(select(schema.publication)).all()
        ]


def test_three_same_product_decisions_form_one_group_item(
    state: State, fake_clock: FakeClock
) -> None:
    snapshot = _snapshot(_endpoint(group_by_product=True))
    with capture_logs() as logs:
        result = run(
            state, snapshot, [_batch(*_euvd_records(fake_clock, 3))], fake_clock
        )
    # `cycle.summary` counts members: 3 decisions, one rendered item
    assert _kinds(result) == [("team-php", "new")] * 3
    rows = _group_rows(state)
    assert len(rows) == 3
    (group_guid,) = {group for _, group in rows}
    assert group_guid is not None
    assert group_guid.startswith("cvestream:team-php:group-new:")
    feed = result.feeds["team-php"]
    assert feed.item_count == 1
    assert _guids(feed.xml) == [group_guid]
    grouped = [entry for entry in logs if entry["event"] == "publish.grouped"]
    assert grouped == [
        {
            "event": "publish.grouped",
            "log_level": "info",
            "endpoint_id": "team-php",
            "family": "new",
            "count": 3,
            "part": 1,
            "parts": 1,
            "group_guid": group_guid,
        }
    ]
    decided = [entry for entry in logs if entry["event"] == "publish.decided"]
    assert len(decided) == 3
    assert all(entry["group_guid"] == group_guid for entry in decided)


def test_the_rule_off_publishes_single_items_with_a_null_group_guid(
    state: State, fake_clock: FakeClock
) -> None:
    snapshot = _snapshot(_endpoint())
    result = run(state, snapshot, [_batch(*_euvd_records(fake_clock, 3))], fake_clock)
    assert len(result.decisions) == 3
    assert {group for _, group in _group_rows(state)} == {None}
    feed = result.feeds["team-php"]
    assert feed.item_count == 3
    assert len(_guids(feed.xml)) == 3


def test_two_decisions_stay_single_items(state: State, fake_clock: FakeClock) -> None:
    snapshot = _snapshot(_endpoint(group_by_product=True))
    result = run(state, snapshot, [_batch(*_euvd_records(fake_clock, 2))], fake_clock)
    assert len(result.decisions) == 2
    assert {group for _, group in _group_rows(state)} == {None}
    assert result.feeds["team-php"].item_count == 2


def test_a_known_exploited_member_is_removed_before_the_threshold(
    state: State, fake_clock: FakeClock
) -> None:
    snapshot = _snapshot(_endpoint(group_by_product=True))
    kev = _kev(fake_clock, cve="CVE-2026-1003")
    result = run(
        state, snapshot, [_batch(*_euvd_records(fake_clock, 3), kev)], fake_clock
    )
    # 3 decisions, but the exploited one cannot join: 2 left, no group
    assert len(result.decisions) == 3
    assert {group for _, group in _group_rows(state)} == {None}
    assert result.feeds["team-php"].item_count == 3


def test_six_members_split_into_two_group_items(
    state: State, fake_clock: FakeClock
) -> None:
    snapshot = _snapshot(_endpoint(group_by_product=True))
    result = run(state, snapshot, [_batch(*_euvd_records(fake_clock, 6))], fake_clock)
    assert len(result.decisions) == 6
    rows = _group_rows(state)
    assert len({group for _, group in rows}) == 2
    feed = result.feeds["team-php"]
    assert feed.item_count == 2
    guids = _guids(feed.xml)
    assert len(guids) == 2
    assert all(guid.startswith("cvestream:team-php:group-new:") for guid in guids)
    titles = _titles(feed.xml)
    # balanced split: 6 members → 3 + 3, never 5 + 1
    assert any("3 new vulnerabilities" in t and "part 1 of 2" in t for t in titles)
    assert any("3 new vulnerabilities" in t and "part 2 of 2" in t for t in titles)


def test_replaying_the_same_batches_keeps_the_group_the_xml_and_the_etag(
    state: State, fake_clock: FakeClock
) -> None:
    snapshot = _snapshot(_endpoint(group_by_product=True))
    batches = [_batch(*_euvd_records(fake_clock, 3))]
    first = run(state, snapshot, batches, fake_clock)
    fake_clock.advance(timedelta(minutes=15))
    again = run(state, snapshot, batches, fake_clock)
    assert again.decisions == ()
    assert again.feeds["team-php"].xml == first.feeds["team-php"].xml
    assert again.feeds["team-php"].etag == first.feeds["team-php"].etag
    assert _guids(again.feeds["team-php"].xml) == _guids(first.feeds["team-php"].xml)


def test_a_band_rise_groups_again_and_a_later_kev_is_a_single_item(
    state: State, fake_clock: FakeClock
) -> None:
    snapshot = _snapshot(_endpoint(group_by_product=True))
    first = run(
        state, snapshot, [_batch(*_euvd_records(fake_clock, 3, score=5.0))], fake_clock
    )
    (new_group,) = _guids(first.feeds["team-php"].xml)
    assert new_group.startswith("cvestream:team-php:group-new:")

    fake_clock.advance(timedelta(minutes=15))
    second = run(
        state, snapshot, [_batch(*_euvd_records(fake_clock, 3, score=9.8))], fake_clock
    )
    assert _kinds(second) == [("team-php", "band-critical")] * 3
    guids = _guids(second.feeds["team-php"].xml)
    assert len(guids) == 2
    assert guids[0].startswith("cvestream:team-php:group-band:")
    assert guids[1] == new_group
    assert second.feeds["team-php"].item_count == 2
    # the earlier group item keeps its GUID and its decision-time title
    first_titles = dict(
        zip(
            _guids(first.feeds["team-php"].xml),
            _titles(first.feeds["team-php"].xml),
            strict=True,
        )
    )
    second_titles = dict(zip(guids, _titles(second.feeds["team-php"].xml), strict=True))
    assert second_titles[new_group] == first_titles[new_group]

    # one member becomes known-exploited: a single kev item, groups unchanged
    fake_clock.advance(timedelta(minutes=15))
    third = run(
        state, snapshot, [_batch(_kev(fake_clock, cve="CVE-2026-1003"))], fake_clock
    )
    assert _kinds(third) == [("team-php", "kev")]
    guids = _guids(third.feeds["team-php"].xml)
    assert guids[0] == "cvestream:team-php:CVE-2026-1003:kev"
    assert guids[1].startswith("cvestream:team-php:group-band:")
    assert guids[2] == new_group
    third_titles = dict(zip(guids, _titles(third.feeds["team-php"].xml), strict=True))
    assert third_titles[new_group] == first_titles[new_group]
    assert third_titles[guids[1]] == second_titles[guids[1]]
    assert third.feeds["team-php"].item_count == 3


def test_switching_the_rule_off_never_regroups_stored_items(
    state: State, fake_clock: FakeClock
) -> None:
    on = _snapshot(_endpoint(group_by_product=True))
    first = run(state, on, [_batch(*_euvd_records(fake_clock, 3))], fake_clock)
    fake_clock.advance(timedelta(minutes=15))
    off = _snapshot(_endpoint())
    second = run(state, off, [_batch()], fake_clock)
    assert second.decisions == ()
    assert second.feeds["team-php"].xml == first.feeds["team-php"].xml
    assert second.feeds["team-php"].etag == first.feeds["team-php"].etag
    assert second.feeds["team-php"].item_count == 1


def test_switching_the_rule_on_never_regroups_stored_items(
    state: State, fake_clock: FakeClock
) -> None:
    # AC 9, symmetric case: single items published with the rule off stay
    # single items when the rule is switched on.
    off = _snapshot(_endpoint())
    first = run(state, off, [_batch(*_euvd_records(fake_clock, 3))], fake_clock)
    assert len(first.decisions) == 3
    assert {group for _, group in _group_rows(state)} == {None}
    assert first.feeds["team-php"].item_count == 3
    fake_clock.advance(timedelta(minutes=15))
    on = _snapshot(_endpoint(group_by_product=True))
    second = run(state, on, [_batch()], fake_clock)
    assert second.decisions == ()
    assert second.feeds["team-php"].xml == first.feeds["team-php"].xml
    assert second.feeds["team-php"].etag == first.feeds["team-php"].etag
    assert second.feeds["team-php"].item_count == 3


def test_the_group_guid_does_not_depend_on_the_batch_order(
    state: State, fake_clock: FakeClock, tmp_path: Path
) -> None:
    records = _euvd_records(fake_clock, 3)
    snapshot = _snapshot(_endpoint(group_by_product=True))
    forward = run(state, snapshot, [_batch(*records)], fake_clock)
    other = State(f"sqlite:///{tmp_path / 'other.db'}")
    other.migrate()
    try:
        backward = run(other, snapshot, [_batch(*reversed(records))], fake_clock)
    finally:
        other.dispose()
    assert _guids(forward.feeds["team-php"].xml) == _guids(
        backward.feeds["team-php"].xml
    )


def test_a_guid_collision_in_one_run_is_still_skipped_when_grouping(
    state: State, fake_clock: FakeClock
) -> None:
    batch = _batch(_advisory_revision(fake_clock, 1), _advisory_revision(fake_clock, 2))
    with capture_logs() as logs:
        result = run(
            state, _snapshot(_endpoint(group_by_product=True)), [batch], fake_clock
        )
    assert _kinds(result) == [("team-php", "new")]
    skipped = [entry for entry in logs if entry["event"] == "publish.skipped"]
    assert len(skipped) == 1
    assert skipped[0]["reason"] == "guid_collision"
    assert {group for _, group in _group_rows(state)} == {None}
    assert result.feeds["team-php"].item_count == 1


# --- held back by require_score (NFR-4, story 5.3) --------------------------------


def test_held_back_is_counted_per_endpoint_with_require_score(
    state: State, fake_clock: FakeClock
) -> None:
    zeta = replace(_endpoint("team-zeta"), rules=Rules(require_score=True))
    strict = replace(_endpoint("team-strict"), rules=Rules(require_score=True))
    plain = replace(_endpoint("team-plain"), rules=Rules(min_cvss=7.0))
    off = replace(_endpoint("off", enabled=False), rules=Rules(require_score=True))
    snapshot = _snapshot(zeta, strict, plain, off)
    result = run(state, snapshot, [_batch(_euvd(fake_clock, score=None))], fake_clock)
    assert result.held_back == {"team-zeta": 1, "team-strict": 1}
    # Keys follow config order, not alphabetical order.
    assert list(result.held_back) == ["team-zeta", "team-strict"]
    assert _kinds(result) == [("team-plain", "new")]
    # The endpoint without the rule publishes the unscored item labelled.
    assert result.decisions[0].labels == frozenset({PassThrough.SCORE_UNKNOWN})


def test_a_vulnerability_of_another_product_is_not_held_back(
    state: State, fake_clock: FakeClock
) -> None:
    snapshot = _snapshot(replace(_endpoint(), rules=Rules(require_score=True)))
    result = run(
        state,
        snapshot,
        [_batch(_euvd(fake_clock, score=None, product="go"))],
        fake_clock,
    )
    assert result.held_back == {"team-php": 0}
    assert result.decisions == ()


def test_kev_only_drops_before_require_score(
    state: State, fake_clock: FakeClock
) -> None:
    rules = Rules(kev_only=True, require_score=True)
    snapshot = _snapshot(replace(_endpoint(), rules=rules))
    result = run(state, snapshot, [_batch(_euvd(fake_clock, score=None))], fake_clock)
    assert result.held_back == {"team-php": 0}
    assert result.decisions == ()


@pytest.mark.parametrize(
    "catalog", [KevCatalog.CISA_KEV, KevCatalog.EU_KEV], ids=["cisa-kev", "eu-kev"]
)
def test_an_unscored_known_exploited_vulnerability_is_not_held_back(
    state: State, fake_clock: FakeClock, catalog: KevCatalog
) -> None:
    snapshot = _snapshot(replace(_endpoint(), rules=Rules(require_score=True)))
    result = run(
        state,
        snapshot,
        [_batch(_euvd(fake_clock, score=None), _kev(fake_clock, catalog=catalog))],
        fake_clock,
    )
    assert result.held_back == {"team-php": 0}
    assert _kinds(result) == [("team-php", "new")]


def test_a_score_below_min_cvss_is_not_held_back(
    state: State, fake_clock: FakeClock
) -> None:
    rules = Rules(require_score=True, min_cvss=7.0)
    snapshot = _snapshot(replace(_endpoint(), rules=rules))
    result = run(state, snapshot, [_batch(_euvd(fake_clock, score=5.0))], fake_clock)
    assert result.held_back == {"team-php": 0}
    assert result.decisions == ()


def test_held_back_is_counted_again_while_an_endpoint_has_no_publication(
    state: State, fake_clock: FakeClock
) -> None:
    snapshot = _snapshot(replace(_endpoint(), rules=Rules(require_score=True)))
    first = run(state, snapshot, [_batch(_euvd(fake_clock, score=None))], fake_clock)
    assert first.held_back == {"team-php": 1}
    fake_clock.advance(timedelta(minutes=15))
    second = run(state, snapshot, [_batch(_euvd(fake_clock, score=None))], fake_clock)
    assert second.held_back == {"team-php": 1}


def test_held_back_is_not_counted_again_for_an_untouched_vulnerability(
    state: State, fake_clock: FakeClock
) -> None:
    snapshot = _snapshot(replace(_endpoint(), rules=Rules(require_score=True)))
    # Run 1: a first, scored vulnerability is published as new (history exists)
    first = run(
        state,
        snapshot,
        [
            _batch(
                _euvd(
                    fake_clock, record_id="EUVD-2026-0", cve="CVE-2026-1000", score=9.8
                )
            )
        ],
        fake_clock,
    )
    assert _kinds(first) == [("team-php", "new")]
    # Run 2: an unscored vulnerability is held back
    fake_clock.advance(timedelta(minutes=15))
    second = run(
        state,
        snapshot,
        [
            _batch(
                _euvd(
                    fake_clock, record_id="EUVD-2026-1", cve="CVE-2026-1001", score=None
                )
            )
        ],
        fake_clock,
    )
    assert second.held_back == {"team-php": 1}
    # Run 3: the same batch unchanged is not touched, so not re-evaluated
    fake_clock.advance(timedelta(minutes=15))
    third = run(
        state,
        snapshot,
        [
            _batch(
                _euvd(
                    fake_clock, record_id="EUVD-2026-1", cve="CVE-2026-1001", score=None
                )
            )
        ],
        fake_clock,
    )
    assert third.held_back == {"team-php": 0}
    # Run 4: the same held-back record changes while still unscored -> counted again
    fake_clock.advance(timedelta(minutes=15))
    fourth = run(
        state,
        snapshot,
        [
            _batch(
                _euvd(
                    fake_clock,
                    record_id="EUVD-2026-1",
                    cve="CVE-2026-1001",
                    score=None,
                    description="A flaw, revised",
                )
            )
        ],
        fake_clock,
    )
    assert fourth.held_back == {"team-php": 1}


# --- story 6.2: the impact code is decided once, stored, rendered (FR-28) ---

KEV_FIXTURE = (
    Path(__file__).parents[2] / "fixtures" / "cisa_kev" / "cisa_kev_catalog.json"
)


def _kev_cwe(
    clock: FakeClock,
    cve: str = CVE,
    cwes: tuple[str, ...] = ("CWE-94",),
    description: str = "A flaw in php",
) -> SourceRecord:
    now = clock.now()
    return SourceRecord(
        source="cisa_kev",
        record_id=cve,
        observed_at=now,
        aliases=(cve,),
        description=Sourced(description, "cisa_kev", now),
        kev=(
            Sourced(
                KevEntry(KevCatalog.CISA_KEV, added_at=now - timedelta(minutes=5)),
                "cisa_kev",
                now,
            ),
        ),
        cwes=Sourced(cwes, "cisa_kev", now),
    )


def test_a_decision_carries_its_classification_into_the_row_and_the_feed(
    state: State, fake_clock: FakeClock
) -> None:
    snapshot = _snapshot(_endpoint())
    result = run(state, snapshot, [_batch(_kev_cwe(fake_clock))], fake_clock)
    assert _kinds(result) == [("team-php", "new")]
    decision = result.decisions[0]
    assert decision.impact == Classification(
        ImpactCode.RCE, ImpactSource.KEV_CWE, "CWE-94"
    )
    with state.transaction() as repo:
        row = repo._connection.execute(select(schema.publication)).one()
    assert row.impact_code == "RCE"
    assert row.impact_source == "kev_cwe"
    assert row.impact_evidence == "CWE-94"
    # the stored row round-trips into the entry the feed is rendered from
    with state.transaction() as repo:
        (stored,) = repo.publications_since(["team-php"], START)["team-php"]
    assert stored.impact == Classification(
        ImpactCode.RCE, ImpactSource.KEV_CWE, "CWE-94"
    )


def test_a_decision_without_kev_data_stores_the_none_source(
    state: State, fake_clock: FakeClock
) -> None:
    result = run(state, _snapshot(_endpoint()), [_batch(_euvd(fake_clock))], fake_clock)
    assert result.decisions[0].impact == Classification(None, ImpactSource.NONE, None)
    with state.transaction() as repo:
        row = repo._connection.execute(select(schema.publication)).one()
    assert row.impact_code is None
    assert row.impact_source == "none"
    assert row.impact_evidence is None


def test_the_description_limit_reaches_the_renderer(
    state: State, fake_clock: FakeClock
) -> None:
    long_description = "word " * 200  # 1000 chars
    result = run(
        state,
        _snapshot(_endpoint()),
        [_batch(_euvd(fake_clock, description=long_description))],
        fake_clock,
        description_max_chars=100,
    )
    xml = result.feeds["team-php"].xml
    assert b"Full description:" in xml
    assert "\N{HORIZONTAL ELLIPSIS}".encode() in xml
    # the rendered feed shows the stored impact code and the provenance line
    assert b"Provenance:" in xml


def test_the_description_counter_counts_single_items_only(
    state: State, fake_clock: FakeClock
) -> None:
    grouped = _snapshot(_endpoint(group_by_product=True))
    burst = run(state, grouped, [_batch(*_euvd_records(fake_clock, 3))], fake_clock)
    assert len(burst.decisions) == 3
    # group members are not counted
    assert burst.description == {"verbatim": 0, "truncated": 0, "summary": 0}
    fake_clock.advance(timedelta(minutes=15))
    single = run(
        state,
        _snapshot(_endpoint()),
        [_batch(_euvd(fake_clock, record_id="EUVD-2026-9", cve="CVE-2026-1009"))],
        fake_clock,
    )
    assert _kinds(single) == [("team-php", "new")]
    assert single.description == {"verbatim": 1, "truncated": 0, "summary": 0}
    # a decision without any description is not counted either
    fake_clock.advance(timedelta(minutes=15))
    no_description = replace(
        _euvd(fake_clock, record_id="EUVD-2026-10", cve="CVE-2026-1010"),
        description=None,
    )
    bare = run(state, _snapshot(_endpoint()), [_batch(no_description)], fake_clock)
    assert _kinds(bare) == [("team-php", "new")]
    assert bare.description == {"verbatim": 0, "truncated": 0, "summary": 0}


def test_the_rendered_feed_shows_the_code_and_the_provenance(
    state: State, fake_clock: FakeClock
) -> None:
    result = run(
        state, _snapshot(_endpoint()), [_batch(_kev_cwe(fake_clock))], fake_clock
    )
    item = ET.fromstring(result.feeds["team-php"].xml).find("channel/item")  # noqa: S314
    assert item is not None
    description = item.findtext("description") or ""
    first_line = description.split("<br/>")[0]
    assert "RCE" in first_line
    assert "Provenance:" in description
    assert "code KEV CWE-94" in description
    assert "text CISA KEV" in description


@pytest.mark.anyio
async def test_the_first_kev_fetch_with_cwes_re_stores_once_and_reposts_nothing(
    state: State, fake_clock: FakeClock, respx_mock: respx.MockRouter
) -> None:
    # AC 11: a state written without `cwes`, then the same catalogue with them.
    # The clock sits six days after CVE-2023-3519's dateAdded (2023-07-19),
    # the only fixture entry inside the 14-day decision window, and the
    # endpoint matches it through its description ("NetScaler"): the first run
    # really publishes, so the second run's zero decisions prove that decide()
    # suppresses an already-published vulnerability, not that nothing matched.
    fake_clock.set(datetime(2023, 7, 25, 12, 0, tzinfo=UTC))
    respx_mock.get(CATALOG_URL).respond(200, content=KEV_FIXTURE.read_bytes())

    async def no_sleep(_delay: float) -> None:
        return None

    async with HttpClient(sleep=no_sleep, random=lambda: 0.0, max_attempts=2) as http:
        fetched = await CisaKevAdapter(http, fake_clock).fetch(None)
    assert all(r.cwes is not None for r in fetched.records)
    stripped = tuple(replace(r, cwes=None) for r in fetched.records)
    snapshot = _snapshot(_endpoint("team-netscaler", product="NetScaler"))

    def kev_batch(result: FetchResult) -> SourceBatch:
        return SourceBatch("cisa_kev", result)

    def stored_publication() -> StoredPublication:
        with state.transaction() as repo:
            (stored,) = repo.publications_since(
                ["team-netscaler"], datetime(2023, 7, 1, tzinfo=UTC)
            )["team-netscaler"]
        return stored

    first = run(
        state,
        snapshot,
        [kev_batch(FetchResult(records=stripped, next_cursor=None))],
        fake_clock,
    )
    assert first.changed == 4
    # the matched entry is published, classified from its name (no CWEs yet)
    assert _kinds(first) == [("team-netscaler", "new")]
    assert first.decisions[0].impact == Classification(
        ImpactCode.RCE, ImpactSource.KEV_NAME, "code injection"
    )
    guid = stored_publication().guid
    fake_clock.advance(timedelta(minutes=15))
    second = run(state, snapshot, [kev_batch(fetched)], fake_clock)
    # every entry with CWEs is re-stored once (all four vulnerabilities are
    # touched and re-evaluated), and nothing is re-posted
    assert second.changed == 4
    assert second.touched == 4
    assert second.decisions == ()
    stored = stored_publication()
    assert stored.guid == guid
    # the classification decided at publication is frozen, not recomputed
    assert stored.impact == Classification(
        ImpactCode.RCE, ImpactSource.KEV_NAME, "code injection"
    )
    fake_clock.advance(timedelta(minutes=15))
    third = run(state, snapshot, [kev_batch(fetched)], fake_clock)
    assert third.changed == 0
    assert third.decisions == ()


def test_an_already_published_vulnerability_is_not_held_back(
    state: State, fake_clock: FakeClock
) -> None:
    # Run 1: published unscored while the rule is off
    first = run(
        state,
        _snapshot(_endpoint()),
        [_batch(_euvd(fake_clock, score=None))],
        fake_clock,
    )
    assert _kinds(first) == [("team-php", "new")]
    # Run 2: the rule is switched on and the record changes, still unscored
    fake_clock.advance(timedelta(minutes=15))
    snapshot = _snapshot(replace(_endpoint(), rules=Rules(require_score=True)))
    second = run(
        state,
        snapshot,
        [_batch(_euvd(fake_clock, score=None, description="A flaw, updated"))],
        fake_clock,
    )
    assert second.decisions == ()
    assert second.held_back == {"team-php": 0}
    # The item is still in the feed: the rule held nothing back.
    assert second.feeds["team-php"].item_count == 1


# --- CERT-EU early warning (FR-29, story 6.1) --------------------------------------


def test_cert_eu_early_warning_reaches_a_require_score_endpoint(
    state: State, fake_clock: FakeClock
) -> None:
    early = replace(
        _endpoint("team-early"),
        rules=Rules(require_score=True, cert_eu_early_warning=True),
    )
    strict = replace(_endpoint("team-strict"), rules=Rules(require_score=True))
    snapshot = _snapshot(early, strict)
    # Run 1: an unscored CERT-EU record publishes `new` on the opt-in endpoint
    # and is counted in `held_back` on the other.
    first = run(state, snapshot, [_cert_eu_batch(_cert_eu(fake_clock))], fake_clock)
    assert _kinds(first) == [("team-early", "new")]
    assert first.held_back == {"team-early": 0, "team-strict": 1}
    # Run 2: EUVD scores the same CVE at 9.8. The opt-in endpoint sees a band
    # rise (unknown -> critical), the other publishes `new`.
    fake_clock.advance(timedelta(minutes=15))
    second = run(state, snapshot, [_batch(_euvd(fake_clock, score=9.8))], fake_clock)
    assert _kinds(second) == [("team-early", "band-critical"), ("team-strict", "new")]
    assert {d.guid for d in second.decisions} == {
        f"cvestream:team-early:{CVE}:band-critical",
        f"cvestream:team-strict:{CVE}:new",
    }


def test_a_stated_cert_eu_score_lifts_require_score_without_the_opt_in(
    state: State, fake_clock: FakeClock
) -> None:
    snapshot = _snapshot(replace(_endpoint(), rules=Rules(require_score=True)))
    result = run(
        state, snapshot, [_cert_eu_batch(_cert_eu(fake_clock, score=9.8))], fake_clock
    )
    assert _kinds(result) == [("team-php", "new")]
    assert result.held_back == {"team-php": 0}


# --- LLM enrichment (story 6.3) -------------------------------------------------


class _FakeEnricher:
    """The Enricher port with scripted answers; no HTTP, no event loop."""

    def __init__(
        self,
        answers: dict[tuple[LlmTask, str], Answer] | None = None,
        *,
        model: str = "m",
        versions: dict[LlmTask, int] | None = None,
        on_enrich: Callable[[], None] | None = None,
    ) -> None:
        self.model = model
        self._versions = versions or {
            LlmTask.CLASSIFY: 1,
            LlmTask.SUMMARY: 1,
            LlmTask.GROUP_SUMMARY: 1,
        }
        self._answers = answers or {}
        self._on_enrich = on_enrich
        self.calls = 0
        self.requests: list[EnrichmentRequest] = []

    def prompt_version(self, task: LlmTask) -> int:
        return self._versions[task]

    def enrich(self, requests: Sequence[EnrichmentRequest]) -> EnrichmentResult:
        self.calls += 1
        self.requests.extend(requests)
        if self._on_enrich is not None:
            self._on_enrich()
        return EnrichmentResult(answers=dict(self._answers), calls=len(requests))


def _enrichment(
    enricher: _FakeEnricher,
    *,
    summary: SummaryMode = SummaryMode.OFF,
    classify: bool = True,
) -> Enrichment:
    return Enrichment(enricher=enricher, summary=summary, classify=classify)


def _ih(text: str = "A flaw") -> str:
    """The input hash of the default test description."""
    return input_hash(text)


def test_llm_off_makes_no_call_and_writes_no_verdict(
    state: State, fake_clock: FakeClock
) -> None:
    result = run(state, _snapshot(_endpoint()), [_batch(_euvd(fake_clock))], fake_clock)
    assert result.llm == {
        "calls": 0,
        "cache_hits": 0,
        "failures": 0,
        "budget_exhausted": 0,
    }
    assert _count(state, schema.llm_verdict) == 0


def test_an_accepted_classify_answer_applies_the_code_and_stores_the_verdict(
    state: State, fake_clock: FakeClock
) -> None:
    enricher = _FakeEnricher({(LlmTask.CLASSIFY, _ih()): Answer("RCE", True)})
    result = run(
        state,
        _snapshot(_endpoint()),
        [_batch(_euvd(fake_clock))],
        fake_clock,
        enrichment=_enrichment(enricher),
    )
    decision = result.decisions[0]
    assert decision.impact.code is ImpactCode.RCE
    assert decision.impact.source is ImpactSource.LLM
    assert decision.impact.evidence == "m v1"
    assert result.llm["calls"] == 1
    with state.transaction() as repo:
        verdict = repo._connection.execute(select(schema.llm_verdict)).one()
        publication = repo._connection.execute(select(schema.publication)).one()
    assert verdict.task == "classify"
    assert verdict.output == "RCE"
    assert publication.impact_verdict_id == verdict.id


def test_an_accepted_summary_is_stored_referenced_and_rendered(
    state: State, fake_clock: FakeClock
) -> None:
    enricher = _FakeEnricher({(LlmTask.SUMMARY, _ih()): Answer("Plain words", True)})
    result = run(
        state,
        _snapshot(_endpoint()),
        [_batch(_euvd(fake_clock))],
        fake_clock,
        enrichment=_enrichment(enricher, summary=SummaryMode.ALWAYS, classify=False),
    )
    xml = result.feeds["team-php"].xml
    assert b"Summary (AI):" in xml
    assert b"Plain words" in xml
    assert result.description == {"verbatim": 0, "truncated": 0, "summary": 1}
    with state.transaction() as repo:
        publication = repo._connection.execute(select(schema.publication)).one()
        assert publication.summary_verdict_id is not None


def test_a_rejected_answer_is_stored_but_never_referenced(
    state: State, fake_clock: FakeClock
) -> None:
    enricher = _FakeEnricher(
        {(LlmTask.SUMMARY, _ih()): Answer("See https://x.test", False, "url")}
    )
    result = run(
        state,
        _snapshot(_endpoint()),
        [_batch(_euvd(fake_clock))],
        fake_clock,
        enrichment=_enrichment(enricher, summary=SummaryMode.ALWAYS, classify=False),
    )
    # The item falls back to story 6.2's rendering.
    assert b"Summary (AI):" not in result.feeds["team-php"].xml
    assert result.description == {"verbatim": 1, "truncated": 0, "summary": 0}
    with state.transaction() as repo:
        verdict = repo._connection.execute(select(schema.llm_verdict)).one()
        publication = repo._connection.execute(select(schema.publication)).one()
    assert verdict.is_accepted is False
    assert verdict.output == "See https://x.test"  # rejected text kept (AC 7)
    assert publication.summary_verdict_id is None


def test_the_pipeline_fail_open_publishes_without_enrichment(
    state: State, fake_clock: FakeClock
) -> None:
    enricher = _FakeEnricher()  # no answers: every completion failed
    result = run(
        state,
        _snapshot(_endpoint()),
        [_batch(_euvd(fake_clock))],
        fake_clock,
        enrichment=_enrichment(enricher),
    )
    assert _kinds(result) == [("team-php", "new")]
    assert result.decisions[0].impact.code is None
    assert _count(state, schema.llm_verdict) == 0


def test_no_llm_call_happens_while_a_transaction_is_open(
    state: State, fake_clock: FakeClock
) -> None:
    # AC 8: during enrich() the preview pass has rolled back and released
    # the write lock — a write here proves no transaction is open.
    def check() -> None:
        with state.transaction() as repo:
            repo.set_cursor("probe", "x", fake_clock.now())

    enricher = _FakeEnricher(
        {(LlmTask.CLASSIFY, _ih()): Answer("RCE", True)}, on_enrich=check
    )
    run(
        state,
        _snapshot(_endpoint()),
        [_batch(_euvd(fake_clock))],
        fake_clock,
        enrichment=_enrichment(enricher),
    )
    assert enricher.calls == 1
    assert _count(state, schema.source_record) == 1


def test_a_later_run_reuses_the_stored_verdict_without_a_call(
    state: State, fake_clock: FakeClock
) -> None:
    enricher = _FakeEnricher({(LlmTask.CLASSIFY, _ih()): Answer("RCE", True)})
    snapshot = _snapshot(_endpoint())
    run(
        state,
        snapshot,
        [_batch(_euvd(fake_clock, score=5.0))],
        fake_clock,
        enrichment=_enrichment(enricher),
    )
    assert enricher.calls == 1
    fake_clock.advance(timedelta(minutes=15))
    second = run(
        state,
        snapshot,
        [_batch(_euvd(fake_clock, score=9.8))],
        fake_clock,
        enrichment=_enrichment(enricher),
    )
    assert _kinds(second) == [("team-php", "band-critical")]
    assert enricher.calls == 1  # no new call: the stored verdict is reused
    assert second.llm["cache_hits"] == 1
    # The update references the same verdict: frozen once published (AC 14).
    with state.transaction() as repo:
        rows = repo._connection.execute(select(schema.publication)).all()
    assert len(rows) == 2
    assert rows[0].impact_verdict_id == rows[1].impact_verdict_id


def test_cache_hits_ignore_verdicts_created_by_this_run(
    state: State, fake_clock: FakeClock
) -> None:
    # Two endpoints publish the same vulnerability in one run: the second
    # reuses the verdict the first just stored — reuse, not a cache hit.
    enricher = _FakeEnricher({(LlmTask.CLASSIFY, _ih()): Answer("RCE", True)})
    snapshot = _snapshot(_endpoint("team-php"), _endpoint("team-python"))
    result = run(
        state,
        snapshot,
        [_batch(_euvd(fake_clock))],
        fake_clock,
        enrichment=_enrichment(enricher),
    )
    assert _kinds(result) == [("team-php", "new"), ("team-python", "new")]
    assert result.llm["calls"] == 1  # one completion for both (AC 11)
    assert result.llm["cache_hits"] == 0
    with state.transaction() as repo:
        rows = repo._connection.execute(select(schema.publication)).all()
    assert len(rows) == 2
    assert rows[0].impact_verdict_id == rows[1].impact_verdict_id  # AC 11
    assert _count(state, schema.llm_verdict) == 1


def test_cache_hits_count_distinct_pairs_not_endpoints(
    state: State, fake_clock: FakeClock
) -> None:
    enricher = _FakeEnricher({(LlmTask.CLASSIFY, _ih()): Answer("RCE", True)})
    snapshot = _snapshot(_endpoint("team-php"), _endpoint("team-python"))
    run(
        state,
        snapshot,
        [_batch(_euvd(fake_clock, score=5.0))],
        fake_clock,
        enrichment=_enrichment(enricher),
    )
    fake_clock.advance(timedelta(minutes=15))
    second = run(
        state,
        snapshot,
        [_batch(_euvd(fake_clock, score=9.8))],
        fake_clock,
        enrichment=_enrichment(enricher),
    )
    assert enricher.calls == 1
    # One (vulnerability, task) pair reused by two endpoints counts once.
    assert second.llm["cache_hits"] == 1


def test_a_rejected_verdict_is_not_asked_again_with_the_same_version(
    state: State, fake_clock: FakeClock
) -> None:
    enricher = _FakeEnricher(
        {(LlmTask.CLASSIFY, _ih()): Answer("BOGUS", False, "unknown_code")}
    )
    snapshot = _snapshot(_endpoint())
    run(
        state,
        snapshot,
        [_batch(_euvd(fake_clock, score=5.0))],
        fake_clock,
        enrichment=_enrichment(enricher),
    )
    assert enricher.calls == 1
    fake_clock.advance(timedelta(minutes=15))
    second = run(
        state,
        snapshot,
        [_batch(_euvd(fake_clock, score=9.8))],
        fake_clock,
        enrichment=_enrichment(enricher),
    )
    assert enricher.calls == 1  # the stored rejection is reused (AC 7)
    assert second.llm["cache_hits"] == 1
    assert second.decisions[0].impact.code is None  # rejected: no code applied


def test_a_prompt_version_bump_asks_again_after_a_rejection(
    state: State, fake_clock: FakeClock
) -> None:
    rejected = _FakeEnricher(
        {(LlmTask.CLASSIFY, _ih()): Answer("BOGUS", False, "unknown_code")}
    )
    snapshot = _snapshot(_endpoint())
    run(
        state,
        snapshot,
        [_batch(_euvd(fake_clock, score=5.0))],
        fake_clock,
        enrichment=_enrichment(rejected),
    )
    fake_clock.advance(timedelta(minutes=15))
    bumped = _FakeEnricher(
        {(LlmTask.CLASSIFY, _ih()): Answer("DOS", True)},
        versions={LlmTask.CLASSIFY: 2, LlmTask.SUMMARY: 1},
    )
    second = run(
        state,
        snapshot,
        [_batch(_euvd(fake_clock, score=9.8))],
        fake_clock,
        enrichment=_enrichment(bumped),
    )
    assert bumped.calls == 1  # a new prompt version asks again (AC 7)
    decision = second.decisions[0]
    assert decision.impact.code is ImpactCode.DOS
    assert decision.impact.evidence == "m v2"
    assert _count(state, schema.llm_verdict) == 2


def test_a_shared_text_does_not_starve_a_second_vulnerability(
    state: State, fake_clock: FakeClock
) -> None:
    # Regression: A has a stored verdict; B has the same description but no
    # verdict of its own. A's cache hit must not mark the key as seen, or B
    # would never get a request and would publish without a code.
    first = _FakeEnricher({(LlmTask.CLASSIFY, _ih()): Answer("RCE", True)})
    snapshot = _snapshot(_endpoint())
    run(
        state,
        snapshot,
        [_batch(_euvd(fake_clock, record_id="EUVD-2026-1", cve="CVE-2026-1001"))],
        fake_clock,
        enrichment=_enrichment(first),
    )
    fake_clock.advance(timedelta(minutes=15))
    second_enricher = _FakeEnricher({(LlmTask.CLASSIFY, _ih()): Answer("DOS", True)})
    result = run(
        state,
        snapshot,
        [
            _batch(
                _euvd(
                    fake_clock,
                    record_id="EUVD-2026-1",
                    cve="CVE-2026-1001",
                    score=9.8,
                ),
                _euvd(
                    fake_clock,
                    record_id="EUVD-2026-2",
                    cve="CVE-2026-2002",
                    score=5.0,
                ),
            )
        ],
        fake_clock,
        enrichment=_enrichment(second_enricher),
    )
    assert second_enricher.calls == 1  # B got a request; A did not
    assert len(second_enricher.requests) == 1
    decisions = {d.primary_id: d for d in result.decisions}
    assert decisions["CVE-2026-1001"].impact.code is ImpactCode.RCE  # cached
    assert decisions["CVE-2026-2002"].impact.code is ImpactCode.DOS  # fresh
    assert _count(state, schema.llm_verdict) == 2


def test_the_endpoint_summary_mode_applies_without_entry_overrides(
    state: State, fake_clock: FakeClock
) -> None:
    # Endpoint-level summary (story 6.3): one setting for the whole endpoint.
    enricher = _FakeEnricher({(LlmTask.SUMMARY, _ih()): Answer("Plain words", True)})
    result = run(
        state,
        _snapshot(_endpoint(summary=SummaryMode.ALWAYS)),
        [_batch(_euvd(fake_clock))],
        fake_clock,
        enrichment=_enrichment(enricher, summary=SummaryMode.OFF, classify=False),
    )
    assert enricher.calls == 1
    assert b"Summary (AI):" in result.feeds["team-php"].xml
    assert result.description == {"verbatim": 0, "truncated": 0, "summary": 1}


def test_an_entry_summary_overrides_the_endpoint_mode(
    state: State, fake_clock: FakeClock
) -> None:
    # Resolution order: entry > endpoint > global llm.summary.
    enricher = _FakeEnricher({(LlmTask.SUMMARY, _ih()): Answer("Plain words", True)})
    result = run(
        state,
        _snapshot(_endpoint(summary=SummaryMode.ALWAYS, entry_summary=SummaryMode.OFF)),
        [_batch(_euvd(fake_clock))],
        fake_clock,
        enrichment=_enrichment(enricher, summary=SummaryMode.ALWAYS, classify=False),
    )
    assert enricher.calls == 0  # the entry's off wins over endpoint and global
    assert b"Summary (AI):" not in result.feeds["team-php"].xml
    assert result.description == {"verbatim": 1, "truncated": 0, "summary": 0}


def test_the_global_summary_applies_when_neither_entry_nor_endpoint_set(
    state: State, fake_clock: FakeClock
) -> None:
    enricher = _FakeEnricher({(LlmTask.SUMMARY, _ih()): Answer("Plain words", True)})
    result = run(
        state,
        _snapshot(_endpoint()),
        [_batch(_euvd(fake_clock))],
        fake_clock,
        enrichment=_enrichment(enricher, summary=SummaryMode.ALWAYS, classify=False),
    )
    assert enricher.calls == 1
    assert b"Summary (AI):" in result.feeds["team-php"].xml


# --- story 6.5: group-level AI summaries ---------------------------------------


def _group_ih(*descriptions: str) -> str:
    """The input hash of a group summary request (members joined by \\n\\n)."""
    return input_hash("\n\n".join(descriptions))


def test_a_group_of_three_builds_one_group_summary_request(
    state: State, fake_clock: FakeClock
) -> None:
    enricher = _FakeEnricher()
    run(
        state,
        _snapshot(_endpoint(group_by_product=True)),
        [_batch(*_euvd_records(fake_clock, 3))],
        fake_clock,
        enrichment=_enrichment(enricher, summary=SummaryMode.ALWAYS, classify=False),
    )
    assert enricher.calls == 1
    group_requests = [r for r in enricher.requests if r.task is LlmTask.GROUP_SUMMARY]
    assert len(group_requests) == 1
    # The input text is the concatenation of the members' shown descriptions.
    assert group_requests[0].text == "A flaw\n\nA flaw\n\nA flaw"
    assert group_requests[0].input_hash == _group_ih("A flaw", "A flaw", "A flaw")
    # No per-member requests: group members are never enriched individually.
    assert all(r.task is LlmTask.GROUP_SUMMARY for r in enricher.requests)


def test_a_group_with_no_descriptions_makes_no_request(
    state: State, fake_clock: FakeClock
) -> None:
    records = [replace(r, description=None) for r in _euvd_records(fake_clock, 3)]
    enricher = _FakeEnricher()
    run(
        state,
        _snapshot(_endpoint(group_by_product=True)),
        [_batch(*records)],
        fake_clock,
        enrichment=_enrichment(enricher, summary=SummaryMode.ALWAYS, classify=False),
    )
    assert enricher.calls == 0
    assert enricher.requests == []


def test_group_summary_off_makes_no_request(
    state: State, fake_clock: FakeClock
) -> None:
    enricher = _FakeEnricher()
    run(
        state,
        _snapshot(_endpoint(group_by_product=True)),
        [_batch(*_euvd_records(fake_clock, 3))],
        fake_clock,
        enrichment=_enrichment(enricher, summary=SummaryMode.OFF, classify=False),
    )
    assert enricher.calls == 0
    assert enricher.requests == []


def test_group_summary_on_overflow_asks_when_combined_text_exceeds_limit(
    state: State, fake_clock: FakeClock
) -> None:
    # The combined text of 3 members ("A flaw\n\nA flaw\n\nA flaw" = 20 chars)
    # is below the default 350, so on_overflow does not ask.
    enricher = _FakeEnricher()
    run(
        state,
        _snapshot(_endpoint(group_by_product=True)),
        [_batch(*_euvd_records(fake_clock, 3))],
        fake_clock,
        enrichment=_enrichment(
            enricher, summary=SummaryMode.ON_OVERFLOW, classify=False
        ),
        description_max_chars=350,
    )
    assert enricher.calls == 0
    # With a tiny limit, the combined text exceeds it: on_overflow asks.
    fake_clock.advance(timedelta(minutes=15))
    enricher2 = _FakeEnricher()
    run(
        state,
        _snapshot(_endpoint(group_by_product=True)),
        [_batch(*_euvd_records(fake_clock, 3, score=9.8))],
        fake_clock,
        enrichment=_enrichment(
            enricher2, summary=SummaryMode.ON_OVERFLOW, classify=False
        ),
        description_max_chars=10,
    )
    assert enricher2.calls == 1
    assert any(r.task is LlmTask.GROUP_SUMMARY for r in enricher2.requests)


def test_two_groups_with_the_same_descriptions_share_one_request(
    state: State, fake_clock: FakeClock
) -> None:
    # Two endpoints group the same 3 vulnerabilities: same descriptions, same
    # order → same input hash → one request (dedup on (task, input_hash)).
    enricher = _FakeEnricher()
    snapshot = _snapshot(
        _endpoint("team-php", group_by_product=True),
        _endpoint("team-python", group_by_product=True),
    )
    run(
        state,
        snapshot,
        [_batch(*_euvd_records(fake_clock, 3))],
        fake_clock,
        enrichment=_enrichment(enricher, summary=SummaryMode.ALWAYS, classify=False),
    )
    group_requests = [r for r in enricher.requests if r.task is LlmTask.GROUP_SUMMARY]
    # Two distinct group_guids (different endpoint_id), but the same input
    # hash: the dedup key is (task, input_hash), so only one request.
    assert len(group_requests) == 1


def test_group_summary_fail_open_publishes_without_summary(
    state: State, fake_clock: FakeClock
) -> None:
    # The enricher returns no answers: every completion failed. The group
    # publishes without a summary (member lines only, as story 5.2 renders).
    enricher = _FakeEnricher()  # no answers
    result = run(
        state,
        _snapshot(_endpoint(group_by_product=True)),
        [_batch(*_euvd_records(fake_clock, 3))],
        fake_clock,
        enrichment=_enrichment(enricher, summary=SummaryMode.ALWAYS, classify=False),
    )
    assert len(result.decisions) == 3
    assert result.feeds["team-php"].item_count == 1  # one group item
    assert b"Summary (AI):" not in result.feeds["team-php"].xml
    assert _count(state, schema.llm_verdict) == 0


def test_no_llm_call_for_group_summary_happens_while_a_transaction_is_open(
    state: State, fake_clock: FakeClock
) -> None:
    # AC 11: during enrich() the preview pass has rolled back and released
    # the write lock — a write here proves no transaction is open.
    def check() -> None:
        with state.transaction() as repo:
            repo.set_cursor("probe", "x", fake_clock.now())

    enricher = _FakeEnricher(on_enrich=check)
    run(
        state,
        _snapshot(_endpoint(group_by_product=True)),
        [_batch(*_euvd_records(fake_clock, 3))],
        fake_clock,
        enrichment=_enrichment(enricher, summary=SummaryMode.ALWAYS, classify=False),
    )
    assert enricher.calls == 1
    assert _count(state, schema.source_record) == 3


def test_group_summary_requests_are_interleaved_by_priority(
    state: State, fake_clock: FakeClock
) -> None:
    # A known-exploited single item sorts before a group; a group sorts by
    # its most severe member's band, then the first member's primary ID.
    enricher = _FakeEnricher()
    kev_record = _kev(fake_clock, cve="CVE-2026-1999")
    records = [*_euvd_records(fake_clock, 3), kev_record]
    run(
        state,
        _snapshot(_endpoint(group_by_product=True)),
        [_batch(*records)],
        fake_clock,
        enrichment=_enrichment(enricher, summary=SummaryMode.ALWAYS, classify=True),
    )
    # The KEV item is known-exploited: it sorts first. The group sorts after.
    tasks_in_order = [r.task for r in enricher.requests]
    # CLASSIFY for the KEV item (known-exploited, no deterministic code),
    # then SUMMARY for the KEV item, then GROUP_SUMMARY for the group.
    assert LlmTask.GROUP_SUMMARY in tasks_in_order
    group_index = tasks_in_order.index(LlmTask.GROUP_SUMMARY)
    # The group request comes after any known-exploited single-item request.
    kev_requests = [
        i
        for i, r in enumerate(enricher.requests)
        if r.task in (LlmTask.CLASSIFY, LlmTask.SUMMARY)
    ]
    assert all(i < group_index for i in kev_requests)


def test_group_summary_verdict_is_stored_once_and_referenced_by_all_members(
    state: State, fake_clock: FakeClock
) -> None:
    # AC 8: one llm_verdict row with group_guid set; every member's
    # publication.summary_verdict_id references that same row.
    enricher = _FakeEnricher(
        {
            (LlmTask.GROUP_SUMMARY, _group_ih("A flaw", "A flaw", "A flaw")): Answer(
                "Group summary", True
            )
        }
    )
    run(
        state,
        _snapshot(_endpoint(group_by_product=True)),
        [_batch(*_euvd_records(fake_clock, 3))],
        fake_clock,
        enrichment=_enrichment(enricher, summary=SummaryMode.ALWAYS, classify=False),
    )
    with state.transaction() as repo:
        verdicts = repo._connection.execute(select(schema.llm_verdict)).all()
        publications = repo._connection.execute(select(schema.publication)).all()
    # One verdict row, with group_guid set.
    assert len(verdicts) == 1
    verdict = verdicts[0]
    assert verdict.task == "group_summary"
    assert verdict.group_guid is not None
    assert verdict.output == "Group summary"
    assert verdict.is_accepted is True
    # All three members reference the same verdict.
    assert len(publications) == 3
    assert all(p.summary_verdict_id == verdict.id for p in publications)
    assert all(p.group_guid == verdict.group_guid for p in publications)


def test_a_rerun_with_unchanged_data_makes_no_new_group_summary_call(
    state: State, fake_clock: FakeClock
) -> None:
    # AC 9: a stored group verdict is found by group_guid; re-running the
    # same data publishes nothing new and makes no new LLM call.
    enricher = _FakeEnricher(
        {
            (LlmTask.GROUP_SUMMARY, _group_ih("A flaw", "A flaw", "A flaw")): Answer(
                "Group summary", True
            )
        }
    )
    snapshot = _snapshot(_endpoint(group_by_product=True))
    run(
        state,
        snapshot,
        [_batch(*_euvd_records(fake_clock, 3))],
        fake_clock,
        enrichment=_enrichment(enricher, summary=SummaryMode.ALWAYS, classify=False),
    )
    assert enricher.calls == 1
    # Re-run with the same data: nothing is re-published, no new call.
    fake_clock.advance(timedelta(minutes=15))
    second = run(
        state,
        snapshot,
        [_batch(*_euvd_records(fake_clock, 3))],
        fake_clock,
        enrichment=_enrichment(enricher, summary=SummaryMode.ALWAYS, classify=False),
    )
    assert second.decisions == ()
    assert enricher.calls == 1  # no new call
    with state.transaction() as repo:
        verdicts = repo._connection.execute(select(schema.llm_verdict)).all()
    assert len(verdicts) == 1


def test_a_rejected_group_summary_is_stored_but_never_referenced(
    state: State, fake_clock: FakeClock
) -> None:
    enricher = _FakeEnricher(
        {
            (LlmTask.GROUP_SUMMARY, _group_ih("A flaw", "A flaw", "A flaw")): Answer(
                "See https://x.test", False, "url"
            )
        }
    )
    result = run(
        state,
        _snapshot(_endpoint(group_by_product=True)),
        [_batch(*_euvd_records(fake_clock, 3))],
        fake_clock,
        enrichment=_enrichment(enricher, summary=SummaryMode.ALWAYS, classify=False),
    )
    # The group publishes without a summary (member lines only).
    assert b"Summary (AI):" not in result.feeds["team-php"].xml
    with state.transaction() as repo:
        verdicts = repo._connection.execute(select(schema.llm_verdict)).all()
        publications = repo._connection.execute(select(schema.publication)).all()
    assert len(verdicts) == 1
    assert verdicts[0].is_accepted is False
    assert verdicts[0].group_guid is not None
    # No member references the rejected verdict.
    assert all(p.summary_verdict_id is None for p in publications)


def test_group_summary_verdict_is_not_stored_when_llm_is_off(
    state: State, fake_clock: FakeClock
) -> None:
    # AC 18: with llm.enabled: false, no group summary request is made.
    result = run(
        state,
        _snapshot(_endpoint(group_by_product=True)),
        [_batch(*_euvd_records(fake_clock, 3))],
        fake_clock,
    )
    assert len(result.decisions) == 3
    assert result.llm == {
        "calls": 0,
        "cache_hits": 0,
        "failures": 0,
        "budget_exhausted": 0,
    }
    assert _count(state, schema.llm_verdict) == 0
    with state.transaction() as repo:
        publications = repo._connection.execute(select(schema.publication)).all()
    assert all(p.summary_verdict_id is None for p in publications)


def test_group_summary_is_rendered_in_the_feed(
    state: State, fake_clock: FakeClock
) -> None:
    # AC 12, AC 13: the rendered group item shows the AI summary and the
    # provenance line.
    enricher = _FakeEnricher(
        {
            (LlmTask.GROUP_SUMMARY, _group_ih("A flaw", "A flaw", "A flaw")): Answer(
                "Group summary text", True
            )
        },
        model="mistral-small-latest",
    )
    result = run(
        state,
        _snapshot(_endpoint(group_by_product=True)),
        [_batch(*_euvd_records(fake_clock, 3))],
        fake_clock,
        enrichment=_enrichment(enricher, summary=SummaryMode.ALWAYS, classify=False),
    )
    xml = result.feeds["team-php"].xml
    assert b"Summary (AI):" in xml
    assert b"Group summary text" in xml
    assert b"Provenance:" in xml
    assert b"AI summary (mistral-small-latest v1)" in xml
    # The group counts as one rendered item.
    assert result.feeds["team-php"].item_count == 1
