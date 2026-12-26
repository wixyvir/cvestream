"""The impact code (FR-28, story 6.2): what a vulnerability leads to, in one code.

Pure: stdlib and `cvestream.domain` only (`tests/unit/domain/test_purity.py`
checks it). Candidates come from the CISA KEV CWE IDs (`kev_cwe`) and the
CISA KEV `vulnerabilityName` (`kev_name`); with several candidates the most
severe code wins (`SEVERITY_ORDER`), the evidence is the first candidate
giving it (CWE candidates before name candidates, each in record order) and
that candidate's step gives the source. Story 6.3 adds the LLM (`llm`); with
no candidate there is no code (`none`). Only CISA KEV data counts: `eu_kev`
names and other sources' CWEs are ignored.
"""

import re
from dataclasses import dataclass
from enum import StrEnum

from cvestream.domain.model import KevCatalog, Vulnerability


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
    LLM = "llm"  # story 6.3; never produced by `classify` here, counted as 0
    NONE = "none"


# Most severe first: the order decides between several codes.
SEVERITY_ORDER: tuple[ImpactCode, ...] = (
    ImpactCode.RCE,
    ImpactCode.PRIVESC,
    ImpactCode.AUTH_BYPASS,
    ImpactCode.INFO_LEAK,
    ImpactCode.TAMPERING,
    ImpactCode.DOS,
)

# Closed table: only weaknesses whose outcome is unambiguous. Ambiguous ones
# (CWE-20, CWE-22, CWE-79, CWE-89, CWE-119, CWE-120, CWE-125, CWE-416, CWE-434,
# CWE-787, CWE-862, CWE-863, ...) map to nothing and never block a lower step.
CWE_CODES: dict[str, ImpactCode] = {
    "CWE-77": ImpactCode.RCE,
    "CWE-78": ImpactCode.RCE,
    "CWE-94": ImpactCode.RCE,
    "CWE-95": ImpactCode.RCE,
    "CWE-502": ImpactCode.RCE,
    "CWE-917": ImpactCode.RCE,
    "CWE-1336": ImpactCode.RCE,
    "CWE-269": ImpactCode.PRIVESC,
    "CWE-266": ImpactCode.PRIVESC,
    "CWE-287": ImpactCode.AUTH_BYPASS,
    "CWE-288": ImpactCode.AUTH_BYPASS,
    "CWE-290": ImpactCode.AUTH_BYPASS,
    "CWE-306": ImpactCode.AUTH_BYPASS,
    "CWE-200": ImpactCode.INFO_LEAK,
    "CWE-201": ImpactCode.INFO_LEAK,
    "CWE-209": ImpactCode.INFO_LEAK,
    "CWE-532": ImpactCode.INFO_LEAK,
    "CWE-345": ImpactCode.TAMPERING,
    "CWE-352": ImpactCode.TAMPERING,
    "CWE-400": ImpactCode.DOS,
    "CWE-674": ImpactCode.DOS,
    "CWE-770": ImpactCode.DOS,
    "CWE-835": ImpactCode.DOS,
    "CWE-1333": ImpactCode.DOS,
}

# Closed table of unambiguous phrases, matched whole-word: any run of
# characters that are not ASCII letters or digits reads as one space, so
# "Denial-of-Service", its en-dash variant and "(denial of service)" match.
NAME_PHRASES: dict[str, ImpactCode] = {
    "remote code execution": ImpactCode.RCE,
    "arbitrary code execution": ImpactCode.RCE,
    "code injection": ImpactCode.RCE,
    "command injection": ImpactCode.RCE,
    "privilege escalation": ImpactCode.PRIVESC,
    "elevation of privilege": ImpactCode.PRIVESC,
    "authentication bypass": ImpactCode.AUTH_BYPASS,
    "missing authentication": ImpactCode.AUTH_BYPASS,
    "information disclosure": ImpactCode.INFO_LEAK,
    "cross site request forgery": ImpactCode.TAMPERING,
    "denial of service": ImpactCode.DOS,
}

_NON_ALNUM = re.compile(r"[^0-9a-z]+")
_KEV = KevCatalog.CISA_KEV.value


@dataclass(frozen=True, slots=True)
class Classification:
    code: ImpactCode | None
    source: ImpactSource
    # `kev_cwe`: the CWE ID; `kev_name`: the canonical phrase; else `None`.
    evidence: str | None = None


NO_CODE = Classification(None, ImpactSource.NONE)


def _winner(
    candidates: list[tuple[ImpactCode, str, ImpactSource]],
) -> tuple[ImpactCode, str, ImpactSource]:
    """The most severe candidate; the first one giving that code wins ties."""
    best = min((code for code, _, _ in candidates), key=SEVERITY_ORDER.index)
    return next(c for c in candidates if c[0] is best)


def _kev_cwe_candidates(
    vulnerability: Vulnerability,
) -> list[tuple[ImpactCode, str, ImpactSource]]:
    candidates: list[tuple[ImpactCode, str, ImpactSource]] = []
    for sourced in vulnerability.cwes:
        if sourced.source != _KEV:
            continue
        for cwe in sourced.value:
            code = CWE_CODES.get(cwe)
            if code is not None:
                candidates.append((code, cwe, ImpactSource.KEV_CWE))
    return candidates


def _kev_name_candidates(
    vulnerability: Vulnerability,
) -> list[tuple[ImpactCode, str, ImpactSource]]:
    candidates: list[tuple[ImpactCode, str, ImpactSource]] = []
    for sourced in vulnerability.titles:
        if sourced.source != _KEV:
            continue
        normalized = f" {_NON_ALNUM.sub(' ', sourced.value.casefold()).strip()} "
        for phrase, code in NAME_PHRASES.items():
            if f" {phrase} " in normalized:
                candidates.append((code, phrase, ImpactSource.KEV_NAME))
    return candidates


def classify(vulnerability: Vulnerability) -> Classification:
    """The impact code of `vulnerability`, from CISA KEV data only.

    Deterministic: candidates follow record order (the vulnerability's tuples
    are already in `(source, record_id)` order), CWE candidates before name
    candidates. An unmapped CWE or name maps to nothing and never blocks the
    other step.
    """
    candidates = _kev_cwe_candidates(vulnerability) + _kev_name_candidates(
        vulnerability
    )
    if not candidates:
        return NO_CODE
    code, evidence, source = _winner(candidates)
    return Classification(code, source, evidence)
