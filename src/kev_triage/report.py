"""Queries the dashboard and the demo summary share."""

from __future__ import annotations

import duckdb

from kev_triage.scoring import band
from kev_triage.store import rows

_PRIORITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def _num(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise TypeError(f"expected a number, got {type(value).__name__}")
    return float(value)


def meta(con: duckdb.DuckDBPyConnection) -> dict[str, object] | None:
    found = rows(con, "SELECT * FROM meta LIMIT 1")
    return found[0] if found else None


def asset_rows(con: duckdb.DuckDBPyConnection) -> list[dict[str, object]]:
    """One row per asset, with the highest finding risk rolled up."""
    assets = rows(con, "SELECT * FROM assets ORDER BY asset_id")
    findings = rows(con, "SELECT * FROM findings")
    by_asset: dict[str, list[dict[str, object]]] = {}
    for finding in findings:
        by_asset.setdefault(str(finding["asset_id"]), []).append(finding)
    rolled: list[dict[str, object]] = []
    for asset in assets:
        owned = by_asset.get(str(asset["asset_id"]), [])
        if owned:
            top = max(owned, key=lambda item: (_num(item["risk"]), str(item["cve_id"])))
            risk = _num(top["risk"])
            priority = band(risk)
            top_cve = str(top["cve_id"])
        else:
            risk = 0.0
            priority = None
            top_cve = None
        kev_count = sum(1 for item in owned if item["kev"])
        rolled.append(
            {
                **asset,
                "risk": risk,
                "priority": priority,
                "finding_count": len(owned),
                "kev_count": kev_count,
                "top_cve": top_cve,
            }
        )
    rolled.sort(
        key=lambda item: (
            -_PRIORITY_RANK.get(str(item["priority"]), 0),
            -_num(item["risk"]),
            str(item["asset_id"]),
        )
    )
    return rolled


def findings_for(
    con: duckdb.DuckDBPyConnection, asset_id: str | None = None
) -> list[dict[str, object]]:
    if asset_id is None:
        return rows(con, "SELECT * FROM findings ORDER BY risk DESC, cve_id")
    return rows(
        con,
        "SELECT * FROM findings WHERE asset_id = ? ORDER BY risk DESC, cve_id",
        [asset_id],
    )


def kev_findings(con: duckdb.DuckDBPyConnection) -> list[dict[str, object]]:
    return rows(
        con,
        """
        SELECT f.*, a.name AS asset_name, a.zone, a.safety_impact, a.asset_type
        FROM findings f
        JOIN assets a ON a.asset_id = f.asset_id
        WHERE f.kev
        ORDER BY f.risk DESC, f.cve_id
        """,
    )


def epss_rows(con: duckdb.DuckDBPyConnection) -> list[dict[str, object]]:
    """EPSS for every CVE in the sample, flagged when that CVE is also in KEV."""
    return rows(
        con,
        """
        SELECT e.cve_id, e.epss, e.percentile,
               k.cve_id IS NOT NULL AS kev
        FROM epss e
        LEFT JOIN kev k ON k.cve_id = e.cve_id
        ORDER BY e.epss
        """,
    )


def render_briefs(asset_names: dict[str, str], findings: list[dict[str, object]]) -> str:
    """Markdown export of every brief, grouped by asset."""
    lines = [
        "# Riverside Maltings remediation briefs",
        "",
        "SYNTHETIC inventory. These briefs are an exercise, not an incident record.",
        "",
    ]
    current = ""
    for finding in sorted(findings, key=lambda item: (str(item["asset_id"]), -_num(item["risk"]))):
        asset_id = str(finding["asset_id"])
        if asset_id != current:
            current = asset_id
            lines.extend(["", f"## {asset_names.get(asset_id, asset_id)}", ""])
        lines.append(str(finding["brief"]).rstrip())
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def overview(con: duckdb.DuckDBPyConnection) -> dict[str, int]:
    assets = asset_rows(con)
    finding_rows = rows(con, "SELECT kev, priority FROM findings")
    return {
        "assets": len(assets),
        "ot_assets": sum(1 for asset in assets if asset["zone"] == "ot"),
        "it_assets": sum(1 for asset in assets if asset["zone"] == "it"),
        "findings": len(finding_rows),
        "kev_findings": sum(1 for row in finding_rows if row["kev"]),
        "critical_assets": sum(1 for asset in assets if asset["priority"] == "critical"),
        "assets_with_findings": sum(1 for asset in assets if _num(asset["finding_count"]) > 0),
        "clean_assets": sum(1 for asset in assets if _num(asset["finding_count"]) == 0),
    }
