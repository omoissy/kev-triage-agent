"""Pair assets with NVD CPE matches, then attach KEV and EPSS by CVE id.

KEV does not carry a version. A catalog hit is a flag on a CPE match, not a
second matcher. A KEV entry whose NVD product string does not meet the asset
stays unmatched. ``AND`` configuration nodes are not enforced; see ``cpe.py``.
"""

from __future__ import annotations

from kev_triage.catalog import Catalog
from kev_triage.cpe import cpe_hits, describe_match
from kev_triage.models import Asset, ConfigNode, CpeMatch, MatchResult, NvdCve


def iter_cpe_matches(cve: NvdCve) -> list[CpeMatch]:
    """Vulnerable CPE matches in configuration order, skipping negated nodes."""
    found: list[CpeMatch] = []

    def walk(node: ConfigNode) -> None:
        if node.negate:
            return
        found.extend(node.cpe_match)
        for child in node.nodes:
            walk(child)

    for config in cve.configurations:
        for node in config.nodes:
            walk(node)
    return found


def first_hit(asset: Asset, cve: NvdCve) -> tuple[str, str, CpeMatch] | None:
    """Return ``(asset version, asset cpe, nvd match)`` for the first hit."""
    for version, cpe in asset.identifiers():
        for match in iter_cpe_matches(cve):
            if cpe_hits(version, cpe, match):
                return version, cpe, match
    return None


def match_cve(asset: Asset, cve: NvdCve, catalog: Catalog) -> MatchResult | None:
    hit = first_hit(asset, cve)
    if hit is None:
        return None
    version, cpe, cpe_match = hit
    kev = catalog.kev.get(cve.id)
    epss = catalog.epss.get(cve.id)
    description = kev.short_description if kev and kev.short_description else cve.description
    return MatchResult(
        asset_id=asset.id,
        cve_id=cve.id,
        matched_cpe=cpe,
        criteria=cpe_match.criteria,
        reason=describe_match(version, cpe_match),
        kev=kev is not None,
        epss=None if epss is None else epss.epss,
        epss_percentile=None if epss is None else epss.percentile,
        cvss=cve.cvss_score,
        cvss_version=cve.cvss_version,
        cvss_vector=cve.cvss_vector,
        cvss_severity=cve.cvss_severity,
        short_description=description,
        required_action=None if kev is None or not kev.required_action else kev.required_action,
        known_ransomware=None if kev is None else kev.known_ransomware,
        vulnerability_name=None if kev is None else kev.vulnerability_name,
    )


def match_asset(asset: Asset, catalog: Catalog) -> list[MatchResult]:
    """Every CVE in the sample whose CPE configuration meets this asset."""
    matches: list[MatchResult] = []
    for cve_id in sorted(catalog.nvd):
        result = match_cve(asset, catalog.nvd[cve_id], catalog)
        if result is not None:
            matches.append(result)
    return matches
