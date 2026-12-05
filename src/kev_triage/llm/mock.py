"""Deterministic brief writer. No network and no installed model."""

from __future__ import annotations

import json
import re

from kev_triage.llm.base import ModelError


class MockModel:
    """Render a brief from the FACTS JSON embedded in the user prompt.

    The text is a template, not a paraphrase, so CI and the demo stay stable.
    """

    name = "mock"

    def complete(self, *, system: str, user: str) -> str:
        del system
        facts = _facts(user)
        cve_id = str(facts["cve_id"])
        asset = str(facts["asset_name"])
        priority = str(facts["priority"])
        zone = str(facts["zone"])
        kev = "yes" if facts.get("kev") else "no"
        epss = facts.get("epss")
        epss_text = "missing, default 0.05 used" if facts.get("epss_imputed") else f"{epss}"
        cvss = facts.get("cvss")
        cvss_text = "missing, default 5.0 used" if facts.get("cvss_imputed") else f"{cvss}"
        action = facts.get("required_action") or (
            "No CISA KEV required action is on this record. "
            "Patch or mitigate to the vendor advisory, then confirm the running "
            "version is outside the matched NVD range."
        )
        ot_line = (
            "This is operational technology. Book an operations window. "
            "Do not change a safety PLC, DCS, or HMI from this brief alone."
            if zone == "ot"
            else "Schedule the change through the normal IT window."
        )
        reason = str(facts.get("match_reason") or "")
        ransomware = ""
        if facts.get("known_ransomware"):
            ransomware = f" (known ransomware use: {facts['known_ransomware']})"
        lines = [
            f"# {cve_id} on {asset}",
            "",
            "SYNTHETIC exercise. This is not an incident ticket.",
            "",
            "## Summary",
            "",
            f"Priority **{priority}** (risk {facts['risk']}). {facts.get('short_description')}",
            "",
            "## Why this priority",
            "",
            f"- KEV: {kev}{ransomware}",
            f"- EPSS: {epss_text} (percentile {facts.get('epss_percentile')})",
            f"- CVSS: {cvss_text} ({facts.get('cvss_version')})",
            (
                f"- Asset: criticality {facts['criticality']}, exposure {facts['exposure']}, "
                f"safety {facts['safety_impact']}"
            ),
            f"- Exploit {facts['exploit']} = 0.50*KEV + 0.20*EPSS + 0.30*(CVSS/10)",
            f"- Impact {facts['impact']} = 0.40*criticality + 0.25*exposure + 0.35*safety",
            f"- Risk {facts['risk']} = 0.60*exploit + 0.40*impact",
            f"- Match: {reason}",
        ]
        if "no range" in reason:
            lines.extend(
                [
                    "",
                    "NVD does not name a fixed version for this product. "
                    "Confirm the vendor advisory before treating a later build as safe.",
                ]
            )
        lines.extend(
            [
                "",
                "## Action",
                "",
                str(action),
                "",
                "## Checks",
                "",
                f"- Confirm the installed version against the match: {reason}",
                f"- {ot_line}",
                "- Re-score after the change. This brief does not verify reachability.",
                "",
            ]
        )
        return "\n".join(lines)


def _facts(user: str) -> dict[str, object]:
    marker = user.find("FACTS:")
    if marker < 0:
        raise ModelError("mock brief prompt is missing FACTS")
    raw = user[marker + len("FACTS:") :].strip()
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        match = re.search(r"\{.*\}\s*$", raw, flags=re.DOTALL)
        if match is None:
            raise ModelError("mock brief prompt FACTS are not JSON") from exc
        payload = json.loads(match.group(0))
    if not isinstance(payload, dict):
        raise ModelError("mock brief FACTS must be an object")
    return payload
