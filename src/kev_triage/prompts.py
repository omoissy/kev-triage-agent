"""Prompt text for the brief writer.

The model is asked to paraphrase the facts already scored by the formula.
It is not asked to decide whether the CVE matches, and it is not asked for
exploit steps.
"""

from __future__ import annotations

import json

from kev_triage.models import Asset, Finding

SYSTEM_PROMPT = (
    "You write short defensive remediation briefs for a vulnerability triage exercise. "
    "Use only the facts in the user message. Do not invent versions, scores, sites, "
    "or vendor guidance. Do not provide exploit steps, payloads, proof-of-concept code, "
    "or scanning commands. If the asset zone is ot, say that a change needs an operations "
    "window and must not be applied to a safety system from this brief alone. "
    "Write markdown with the headings Summary, Why this priority, Action, and Checks."
)


def brief_facts(asset: Asset, finding: Finding) -> dict[str, object]:
    return {
        "synthetic": True,
        "asset_id": asset.id,
        "asset_name": asset.name,
        "zone": asset.zone,
        "asset_type": asset.asset_type,
        "vendor": asset.vendor,
        "product": asset.product,
        "version": asset.version,
        "exposure": asset.exposure,
        "criticality": asset.criticality,
        "safety_impact": asset.safety_impact,
        "cve_id": finding.cve_id,
        "vulnerability_name": finding.vulnerability_name,
        "kev": finding.kev,
        "known_ransomware": finding.known_ransomware,
        "epss": finding.epss,
        "epss_used": finding.epss_used,
        "epss_imputed": finding.epss_imputed,
        "epss_percentile": finding.epss_percentile,
        "cvss": finding.cvss,
        "cvss_used": finding.cvss_used,
        "cvss_version": finding.cvss_version,
        "cvss_imputed": finding.cvss_imputed,
        "priority": finding.priority,
        "risk": round(finding.risk, 4),
        "exploit": round(finding.exploit, 4),
        "impact": round(finding.impact, 4),
        "match_reason": finding.reason,
        "short_description": finding.short_description,
        "required_action": finding.required_action,
        "formula": "risk = 0.60 * exploit + 0.40 * impact; "
        "exploit = 0.50 * KEV + 0.20 * EPSS + 0.30 * (CVSS / 10)",
    }


def user_prompt(asset: Asset, finding: Finding) -> str:
    facts = json.dumps(brief_facts(asset, finding), indent=2, sort_keys=True)
    return (
        "Write the remediation brief from these facts. "
        "Do not add vulnerabilities that are not listed.\n\nFACTS:\n" + facts
    )
