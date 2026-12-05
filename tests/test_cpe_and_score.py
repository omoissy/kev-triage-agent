from __future__ import annotations

from kev_triage.cpe import cpe_hits, describe_match
from kev_triage.models import Asset, CpeMatch, MatchResult
from kev_triage.scoring import (
    CVSS_WEIGHT,
    EPSS_WEIGHT,
    EXPLOIT_BLEND,
    IMPACT_BLEND,
    KEV_WEIGHT,
    score_match,
)


def _match(**kwargs: object) -> CpeMatch:
    base: dict[str, object] = {
        "criteria": "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*",
        "version_start_including": None,
        "version_start_excluding": None,
        "version_end_including": None,
        "version_end_excluding": None,
    }
    base.update(kwargs)
    return CpeMatch.model_validate(base)


def test_range_bounds_and_exact_version() -> None:
    ranged = _match(version_start_including="2.13.0", version_end_excluding="2.15.0")
    assert cpe_hits("2.14.1", "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*", ranged)
    assert not cpe_hits("2.15.0", "cpe:2.3:a:apache:log4j:2.15.0:*:*:*:*:*:*:*", ranged)
    exact = _match(criteria="cpe:2.3:a:ivanti:connect_secure:22.4:*:*:*:*:*:*:*")
    assert cpe_hits("22.4", "cpe:2.3:a:ivanti:connect_secure:22.4:*:*:*:*:*:*:*", exact)
    assert not cpe_hits("22.7", "cpe:2.3:a:ivanti:connect_secure:22.7:*:*:*:*:*:*:*", exact)


def test_wildcard_any_version_and_vendor_mismatch() -> None:
    any_version = _match(criteria="cpe:2.3:a:rockwellautomation:factorytalk_view:-:*:*:*:*:*:*:*")
    assert cpe_hits(
        "12.0", "cpe:2.3:a:rockwellautomation:factorytalk_view:12.0:*:*:*:*:*:*:*", any_version
    )
    other = _match(
        criteria="cpe:2.3:a:facade:ignition:*:*:*:*:*:*:*:*", version_end_excluding="2.5.2"
    )
    asset = "cpe:2.3:a:inductiveautomation:ignition_gateway:8.0.8:*:*:*:*:*:*:*"
    assert not cpe_hits("8.0.8", asset, other)


def test_describe_unbounded_product() -> None:
    text = describe_match(
        "12.0",
        _match(criteria="cpe:2.3:a:rockwellautomation:factorytalk_view:-:*:*:*:*:*:*:*"),
    )
    assert "no range" in text


def test_formula_weights_and_a_worked_example() -> None:
    assert KEV_WEIGHT + EPSS_WEIGHT + CVSS_WEIGHT == 1
    assert EXPLOIT_BLEND + IMPACT_BLEND == 1
    asset = Asset(
        id="ex",
        name="Example",
        zone="it",
        asset_type="server",
        vendor="Example",
        product="Example",
        version="1",
        cpe="cpe:2.3:a:example:example:1:*:*:*:*:*:*:*",
        criticality="critical",
        exposure="external",
        safety_impact="none",
        site="synthetic",
        owner="IT",
        notes="SYNTHETIC",
    )
    match = MatchResult(
        asset_id="ex",
        cve_id="CVE-2020-0000",
        matched_cpe=asset.cpe,
        criteria=asset.cpe,
        reason="exact",
        kev=True,
        epss=0.5,
        epss_percentile=0.9,
        cvss=8.0,
        cvss_version="3.1",
        cvss_vector=None,
        cvss_severity="HIGH",
        short_description="example",
        required_action=None,
        known_ransomware=None,
        vulnerability_name=None,
    )
    finding = score_match(asset, match)
    # exploit = 0.50 + 0.20*0.5 + 0.30*0.8 = 0.84
    # impact = 0.40*1 + 0.25*1 + 0 = 0.65
    # risk = 0.60*0.84 + 0.40*0.65 = 0.764
    assert finding.exploit == pytest_approx(0.84)
    assert finding.impact == pytest_approx(0.65)
    assert finding.risk == pytest_approx(0.764)
    assert finding.priority == "critical"


def test_missing_scores_use_the_documented_defaults() -> None:
    asset = Asset(
        id="ex",
        name="Example",
        zone="it",
        asset_type="appliance",
        vendor="Example",
        product="Example",
        version="1",
        cpe="cpe:2.3:a:example:example:1:*:*:*:*:*:*:*",
        criticality="low",
        exposure="isolated",
        safety_impact="none",
        site="synthetic",
        owner="IT",
        notes="SYNTHETIC",
    )
    match = MatchResult(
        asset_id="ex",
        cve_id="CVE-2020-0001",
        matched_cpe=asset.cpe,
        criteria=asset.cpe,
        reason="exact",
        kev=False,
        epss=None,
        epss_percentile=None,
        cvss=None,
        cvss_version=None,
        cvss_vector=None,
        cvss_severity=None,
        short_description="example",
        required_action=None,
        known_ransomware=None,
        vulnerability_name=None,
    )
    finding = score_match(asset, match)
    assert finding.epss_imputed and finding.cvss_imputed
    assert finding.epss_used == 0.05
    assert finding.cvss_used == 5.0


def pytest_approx(value: float) -> float:
    import pytest

    return pytest.approx(value)  # type: ignore[no-any-return]
