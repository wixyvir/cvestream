"""Pure tests of `domain/classification.py` (FR-28, story 6.2).

Hand-built `Vulnerability` objects only: these are not source payloads. The
four recorded fixture outcomes are covered by the literals at the bottom.
"""

from datetime import UTC, datetime

import pytest

from cvestream.domain.classification import (
    CWE_CODES,
    NAME_PHRASES,
    NO_CODE,
    SEVERITY_ORDER,
    Classification,
    ImpactCode,
    ImpactSource,
    classify,
)
from cvestream.domain.model import Sourced, Vulnerability

NOW = datetime(2026, 12, 6, 12, 0, tzinfo=UTC)


def _vulnerability(
    cwes: tuple[tuple[str, ...], ...] = (),
    titles: tuple[str, ...] = (),
    *,
    cwe_source: str = "cisa_kev",
    title_source: str = "cisa_kev",
) -> Vulnerability:
    return Vulnerability(
        primary_id="CVE-2026-1",
        aliases=frozenset({"CVE-2026-1"}),
        cwes=tuple(Sourced(c, cwe_source, NOW) for c in cwes),
        titles=tuple(Sourced(t, title_source, NOW) for t in titles),
    )


@pytest.mark.parametrize("cwe", sorted(CWE_CODES))
def test_every_cwe_of_the_table_maps_to_its_code(cwe: str) -> None:
    result = classify(_vulnerability(cwes=((cwe,),)))
    assert result == Classification(CWE_CODES[cwe], ImpactSource.KEV_CWE, cwe)


@pytest.mark.parametrize("phrase", sorted(NAME_PHRASES))
def test_every_phrase_of_the_table_matches(phrase: str) -> None:
    title = phrase.replace(" ", "-").upper()  # separator- and case-insensitive
    result = classify(_vulnerability(titles=(title,)))
    assert result == Classification(NAME_PHRASES[phrase], ImpactSource.KEV_NAME, phrase)


def test_an_unmapped_cwe_maps_to_nothing_and_does_not_block_the_name() -> None:
    # CWE-89 (SQL injection) is ambiguous; the name decides.
    vulnerability = _vulnerability(
        cwes=(("CWE-89",),), titles=("Foo Privilege Escalation Vulnerability",)
    )
    assert classify(vulnerability) == Classification(
        ImpactCode.PRIVESC, ImpactSource.KEV_NAME, "privilege escalation"
    )


def test_several_cwes_the_most_severe_wins_and_the_evidence_is_the_first() -> None:
    vulnerability = _vulnerability(cwes=(("CWE-400", "CWE-287", "CWE-94"),))
    assert classify(vulnerability) == Classification(
        ImpactCode.RCE, ImpactSource.KEV_CWE, "CWE-94"
    )
    # the evidence is the first CWE giving the winning code, in record order
    vulnerability = _vulnerability(cwes=(("CWE-94", "CWE-78"),))
    assert classify(vulnerability).evidence == "CWE-94"
    vulnerability = _vulnerability(cwes=(("CWE-78", "CWE-94"),))
    assert classify(vulnerability).evidence == "CWE-78"


def test_several_phrases_the_most_severe_wins() -> None:
    vulnerability = _vulnerability(
        titles=("Denial of Service and Remote Code Execution",)
    )
    assert classify(vulnerability) == Classification(
        ImpactCode.RCE, ImpactSource.KEV_NAME, "remote code execution"
    )


def test_a_more_severe_name_beats_a_less_severe_cwe() -> None:
    # CWE-400 maps to DOS, but the name says remote code execution: the
    # candidates are pooled and the most severe code wins, whichever step
    # gave it (review finding: a mapped but less severe CWE must not hide a
    # more severe name).
    vulnerability = _vulnerability(
        cwes=(("CWE-400",),), titles=("Remote Code Execution",)
    )
    assert classify(vulnerability) == Classification(
        ImpactCode.RCE, ImpactSource.KEV_NAME, "remote code execution"
    )


def test_an_equal_code_keeps_the_cwe_step() -> None:
    # both steps give RCE: the CWE candidate comes first, so it gives the
    # evidence and the source
    vulnerability = _vulnerability(
        cwes=(("CWE-94",),), titles=("Foo Code Injection Vulnerability",)
    )
    assert classify(vulnerability) == Classification(
        ImpactCode.RCE, ImpactSource.KEV_CWE, "CWE-94"
    )


def test_a_cwe_from_another_source_is_ignored() -> None:
    vulnerability = _vulnerability(cwes=(("CWE-94",),), cwe_source="cert_eu")
    assert classify(vulnerability) is NO_CODE


def test_an_eu_kev_title_is_ignored() -> None:
    vulnerability = _vulnerability(
        titles=("Remote Code Execution",), title_source="eu_kev"
    )
    assert classify(vulnerability) is NO_CODE


def test_name_matching_is_whole_word() -> None:
    # "remote code executions" is not the phrase "remote code execution"
    vulnerability = _vulnerability(titles=("Remote code executions exist",))
    assert classify(vulnerability) is NO_CODE
    # "code injection" inside "sql code injection" still matches (whole phrase)
    vulnerability = _vulnerability(titles=("SQL Code Injection flaw",))
    assert classify(vulnerability) == Classification(
        ImpactCode.RCE, ImpactSource.KEV_NAME, "code injection"
    )


@pytest.mark.parametrize(
    "title",
    [
        "Denial-of-Service in Foo",
        "DENIAL OF SERVICE in Foo",
        "denial_of_service in Foo",
        "A  denial   of  service  flaw",
    ],
)
def test_name_matching_is_separator_and_case_insensitive(title: str) -> None:
    assert classify(_vulnerability(titles=(title,))) == Classification(
        ImpactCode.DOS, ImpactSource.KEV_NAME, "denial of service"
    )


@pytest.mark.parametrize(
    ("title", "expected"),
    [
        (
            "Denial-of-Service/Remote Code Execution Vulnerability",
            Classification(
                ImpactCode.RCE, ImpactSource.KEV_NAME, "remote code execution"
            ),
        ),
        (
            "Foo (Remote Code Execution)",
            Classification(
                ImpactCode.RCE, ImpactSource.KEV_NAME, "remote code execution"
            ),
        ),
        (
            "Remote Code Execution, patched in 2.0",
            Classification(
                ImpactCode.RCE, ImpactSource.KEV_NAME, "remote code execution"
            ),
        ),
        (
            "Denial\N{EN DASH}of\N{EN DASH}Service in Foo",
            Classification(ImpactCode.DOS, ImpactSource.KEV_NAME, "denial of service"),
        ),
    ],
)
def test_name_matching_ignores_punctuation_next_to_a_phrase(
    title: str, expected: Classification
) -> None:
    assert classify(_vulnerability(titles=(title,))) == expected


def test_no_kev_data_gives_no_code() -> None:
    assert classify(_vulnerability()) is NO_CODE
    ambiguous = _vulnerability(cwes=(("CWE-787",),), titles=("Heap overflow",))
    assert classify(ambiguous) is NO_CODE


def test_severity_order_is_most_severe_first() -> None:
    assert SEVERITY_ORDER == (
        ImpactCode.RCE,
        ImpactCode.PRIVESC,
        ImpactCode.AUTH_BYPASS,
        ImpactCode.INFO_LEAK,
        ImpactCode.TAMPERING,
        ImpactCode.DOS,
    )


# --- the four recorded fixture outcomes (cisa_kev_catalog.json, AC 3) ---


@pytest.mark.parametrize(
    ("cwes", "title", "expected"),
    [
        (
            ("CWE-94",),
            "Citrix NetScaler ADC and NetScaler Gateway Code Injection Vulnerability",
            Classification(ImpactCode.RCE, ImpactSource.KEV_CWE, "CWE-94"),
        ),
        (
            ("CWE-330",),
            "Microsoft Netlogon Privilege Escalation Vulnerability",
            Classification(
                ImpactCode.PRIVESC, ImpactSource.KEV_NAME, "privilege escalation"
            ),
        ),
        (
            ("CWE-89",),
            "Arista VeloCloud Orchestrator SQL Injection Vulnerability",
            NO_CODE,
        ),
        (
            ("CWE-787",),
            "Linux Kernel Heap Out-of-Bounds Write Vulnerability",
            NO_CODE,
        ),
    ],
    ids=["CVE-2023-3519", "CVE-2020-1472", "CVE-2026-114625", "CVE-2021-22555"],
)
def test_the_recorded_fixture_outcomes(
    cwes: tuple[str, ...], title: str, expected: Classification
) -> None:
    assert classify(_vulnerability(cwes=(cwes,), titles=(title,))) == expected
