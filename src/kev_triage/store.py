"""DuckDB tables for a triage run."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import duckdb

from kev_triage.catalog import Catalog
from kev_triage.models import Finding

SCHEMA = """
CREATE TABLE meta (
    snapshot_id VARCHAR,
    kev_catalog_version VARCHAR,
    epss_score_date VARCHAR,
    model VARCHAR,
    generated_at VARCHAR,
    sbom_name VARCHAR
);
CREATE TABLE assets (
    asset_id VARCHAR PRIMARY KEY,
    name VARCHAR,
    zone VARCHAR,
    asset_type VARCHAR,
    vendor VARCHAR,
    product VARCHAR,
    version VARCHAR,
    cpe VARCHAR,
    criticality VARCHAR,
    exposure VARCHAR,
    safety_impact VARCHAR,
    site VARCHAR,
    owner VARCHAR,
    notes VARCHAR,
    synthetic BOOLEAN
);
CREATE TABLE kev (
    cve_id VARCHAR PRIMARY KEY,
    vendor_project VARCHAR,
    product VARCHAR,
    vulnerability_name VARCHAR,
    date_added VARCHAR,
    short_description VARCHAR,
    required_action VARCHAR,
    due_date VARCHAR,
    known_ransomware VARCHAR
);
CREATE TABLE epss (
    cve_id VARCHAR PRIMARY KEY,
    epss DOUBLE,
    percentile DOUBLE
);
CREATE TABLE nvd (
    cve_id VARCHAR PRIMARY KEY,
    published VARCHAR,
    description VARCHAR,
    cvss_score DOUBLE,
    cvss_version VARCHAR,
    cvss_severity VARCHAR,
    cvss_vector VARCHAR,
    cwe VARCHAR
);
CREATE TABLE findings (
    asset_id VARCHAR,
    cve_id VARCHAR,
    priority VARCHAR,
    risk DOUBLE,
    exploit DOUBLE,
    impact DOUBLE,
    kev BOOLEAN,
    epss DOUBLE,
    epss_used DOUBLE,
    epss_imputed BOOLEAN,
    epss_percentile DOUBLE,
    cvss DOUBLE,
    cvss_used DOUBLE,
    cvss_imputed BOOLEAN,
    cvss_version VARCHAR,
    criticality_weight DOUBLE,
    exposure_weight DOUBLE,
    safety_weight DOUBLE,
    reason VARCHAR,
    short_description VARCHAR,
    required_action VARCHAR,
    vulnerability_name VARCHAR,
    known_ransomware VARCHAR,
    brief VARCHAR,
    model VARCHAR
);
"""


def connect(path: str | Path) -> duckdb.DuckDBPyConnection:
    if str(path) != ":memory:":
        Path(path).parent.mkdir(parents=True, exist_ok=True)
    return duckdb.connect(str(path))


def _reset(con: duckdb.DuckDBPyConnection) -> None:
    for name in ("findings", "nvd", "epss", "kev", "assets", "meta"):
        con.execute(f"DROP TABLE IF EXISTS {name}")
    con.execute(SCHEMA)


def write_run(
    con: duckdb.DuckDBPyConnection, catalog: Catalog, findings: list[Finding], model_name: str
) -> None:
    """Replace the database contents with this catalog and these findings."""
    _reset(con)
    con.execute(
        "INSERT INTO meta VALUES (?, ?, ?, ?, ?, ?)",
        [
            catalog.manifest.snapshot_id,
            catalog.manifest.kev_catalog_version,
            catalog.manifest.epss_score_date,
            model_name,
            datetime.now(UTC).isoformat(timespec="seconds"),
            catalog.sbom_name,
        ],
    )
    for asset in catalog.asset_list():
        con.execute(
            """
            INSERT INTO assets VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                asset.id,
                asset.name,
                asset.zone,
                asset.asset_type,
                asset.vendor,
                asset.product,
                asset.version,
                asset.cpe,
                asset.criticality,
                asset.exposure,
                asset.safety_impact,
                asset.site,
                asset.owner,
                asset.notes,
                asset.synthetic,
            ],
        )
    for entry in catalog.kev.values():
        con.execute(
            "INSERT INTO kev VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                entry.cve_id,
                entry.vendor_project,
                entry.product,
                entry.vulnerability_name,
                entry.date_added,
                entry.short_description,
                entry.required_action,
                entry.due_date,
                entry.known_ransomware,
            ],
        )
    for score in catalog.epss.values():
        con.execute(
            "INSERT INTO epss VALUES (?, ?, ?)",
            [score.cve_id, score.epss, score.percentile],
        )
    for cve in catalog.nvd.values():
        con.execute(
            "INSERT INTO nvd VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            [
                cve.id,
                cve.published,
                cve.description,
                cve.cvss_score,
                cve.cvss_version,
                cve.cvss_severity,
                cve.cvss_vector,
                cve.cwe,
            ],
        )
    for finding in findings:
        con.execute(
            """
            INSERT INTO findings VALUES (
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
            )
            """,
            [
                finding.asset_id,
                finding.cve_id,
                finding.priority,
                finding.risk,
                finding.exploit,
                finding.impact,
                finding.kev,
                finding.epss,
                finding.epss_used,
                finding.epss_imputed,
                finding.epss_percentile,
                finding.cvss,
                finding.cvss_used,
                finding.cvss_imputed,
                finding.cvss_version,
                finding.criticality_weight,
                finding.exposure_weight,
                finding.safety_weight,
                finding.reason,
                finding.short_description,
                finding.required_action,
                finding.vulnerability_name,
                finding.known_ransomware,
                finding.brief,
                finding.model,
            ],
        )


def rows(
    con: duckdb.DuckDBPyConnection, sql: str, params: list[object] | None = None
) -> list[dict[str, object]]:
    cursor = con.execute(sql, params or [])
    columns = [item[0] for item in cursor.description]
    return [dict(zip(columns, row, strict=True)) for row in cursor.fetchall()]
