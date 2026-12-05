"""Risk score for one confirmed asset/CVE match.

The score is a weighted sum, so a reader can recompute it from the factors
stored on the finding. It is not a probability.

Exploit pressure, in ``[0, 1]``::

    exploit = 0.50 * KEV + 0.20 * EPSS + 0.30 * (CVSS / 10)

``KEV`` is 1 when the CVE is in the CISA catalog and 0 otherwise. A missing
EPSS uses 0.05. A missing CVSS uses 5.0. Those defaults are uncertainty, not
a claim that the vulnerability is safe or severe.

Impact, in ``[0, 1]``, from the asset::

    criticality: low 0.25, medium 0.50, high 0.75, critical 1.00
    exposure:    isolated 0.15, plant 0.45, corporate 0.70, external 1.00
    safety:      none 0.00, low 0.25, medium 0.50, high 0.75, severe 1.00

    impact = 0.40 * criticality + 0.25 * exposure + 0.35 * safety

Combined::

    risk = 0.60 * exploit + 0.40 * impact

Bands, inclusive on the lower edge:

    critical  risk >= 0.72
    high      risk >= 0.50
    medium    risk >= 0.30
    low       otherwise

KEV is half of the exploit term, so a catalogued bug on an internet-facing
crown jewel lands in critical, and a non-KEV bug needs both a high CVSS and
a high-impact asset to reach high. Safety is inside impact, not a hidden
floor. The eval rubric in ``eval/RUBRIC.md`` is a separate analyst labeling
guide; this formula is not fitted to it.
"""

from __future__ import annotations

from typing import Literal

from kev_triage.models import Asset, Finding, MatchResult

Priority = Literal["critical", "high", "medium", "low"]

KEV_WEIGHT = 0.50
EPSS_WEIGHT = 0.20
CVSS_WEIGHT = 0.30
CRIT_WEIGHT = 0.40
EXPOSURE_WEIGHT = 0.25
SAFETY_WEIGHT = 0.35
EXPLOIT_BLEND = 0.60
IMPACT_BLEND = 0.40
MISSING_EPSS = 0.05
MISSING_CVSS = 5.0
CRITICAL_AT = 0.72
HIGH_AT = 0.50
MEDIUM_AT = 0.30

CRITICALITY = {"low": 0.25, "medium": 0.50, "high": 0.75, "critical": 1.00}
EXPOSURE = {"isolated": 0.15, "plant": 0.45, "corporate": 0.70, "external": 1.00}
SAFETY = {"none": 0.00, "low": 0.25, "medium": 0.50, "high": 0.75, "severe": 1.00}


def band(risk: float) -> Priority:
    """Map a risk in ``[0, 1]`` to a priority band."""
    if risk >= CRITICAL_AT:
        return "critical"
    if risk >= HIGH_AT:
        return "high"
    if risk >= MEDIUM_AT:
        return "medium"
    return "low"


def score_match(asset: Asset, match: MatchResult) -> Finding:
    """Apply the formula to one CPE match."""
    epss_imputed = match.epss is None
    cvss_imputed = match.cvss is None
    epss_used = MISSING_EPSS if match.epss is None else match.epss
    cvss_used = MISSING_CVSS if match.cvss is None else match.cvss
    criticality = CRITICALITY[asset.criticality]
    exposure = EXPOSURE[asset.exposure]
    safety = SAFETY[asset.safety_impact]
    kev_flag = 1.0 if match.kev else 0.0
    exploit = KEV_WEIGHT * kev_flag + EPSS_WEIGHT * epss_used + CVSS_WEIGHT * (cvss_used / 10.0)
    impact = CRIT_WEIGHT * criticality + EXPOSURE_WEIGHT * exposure + SAFETY_WEIGHT * safety
    risk = min(1.0, max(0.0, EXPLOIT_BLEND * exploit + IMPACT_BLEND * impact))
    return Finding(
        asset_id=match.asset_id,
        cve_id=match.cve_id,
        matched_cpe=match.matched_cpe,
        criteria=match.criteria,
        reason=match.reason,
        kev=match.kev,
        epss=match.epss,
        epss_percentile=match.epss_percentile,
        cvss=match.cvss,
        cvss_version=match.cvss_version,
        cvss_vector=match.cvss_vector,
        cvss_severity=match.cvss_severity,
        short_description=match.short_description,
        required_action=match.required_action,
        known_ransomware=match.known_ransomware,
        vulnerability_name=match.vulnerability_name,
        epss_used=epss_used,
        cvss_used=cvss_used,
        epss_imputed=epss_imputed,
        cvss_imputed=cvss_imputed,
        criticality_weight=criticality,
        exposure_weight=exposure,
        safety_weight=safety,
        exploit=exploit,
        impact=impact,
        risk=risk,
        priority=band(risk),
    )
