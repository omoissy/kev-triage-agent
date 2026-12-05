"""In-memory catalog: synthetic assets plus the pinned KEV, EPSS, and NVD excerpt."""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from kev_triage.models import Asset, EpssScore, KevEntry, NvdCve, SnapshotManifest
from kev_triage.paths import sbom_path
from kev_triage.snapshot import load_manifest, read_json, read_text, verify_snapshot


class CatalogError(ValueError):
    """The SBOM or a snapshot file could not be loaded."""


@dataclass
class Catalog:
    manifest: SnapshotManifest
    assets: dict[str, Asset] = field(default_factory=dict)
    kev: dict[str, KevEntry] = field(default_factory=dict)
    epss: dict[str, EpssScore] = field(default_factory=dict)
    nvd: dict[str, NvdCve] = field(default_factory=dict)
    sbom_label: str = "SYNTHETIC"
    sbom_name: str = ""
    sbom_description: str = ""

    def asset(self, asset_id: str) -> Asset:
        try:
            return self.assets[asset_id]
        except KeyError as exc:
            raise CatalogError(f"unknown asset {asset_id}") from exc

    def asset_list(self) -> list[Asset]:
        return [self.assets[key] for key in sorted(self.assets)]


def _load_epss(text: str) -> dict[str, EpssScore]:
    scores: dict[str, EpssScore] = {}
    for line in text.splitlines():
        if not line or line.startswith("#") or line.startswith("cve,"):
            continue
        cve_id, epss, percentile = line.split(",", 2)
        scores[cve_id] = EpssScore(cve_id=cve_id, epss=float(epss), percentile=float(percentile))
    return scores


def _load_kev(payload: dict[str, object]) -> dict[str, KevEntry]:
    rows = payload.get("vulnerabilities")
    if not isinstance(rows, list):
        raise CatalogError("KEV feed is missing vulnerabilities")
    entries: dict[str, KevEntry] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        cve_id = str(row.get("cveID") or "")
        if not cve_id:
            continue
        notes = str(row.get("notes") or "")
        entries[cve_id] = KevEntry(
            cve_id=cve_id,
            vendor_project=str(row.get("vendorProject") or ""),
            product=str(row.get("product") or ""),
            vulnerability_name=str(row.get("vulnerabilityName") or ""),
            date_added=str(row.get("dateAdded") or ""),
            short_description=str(row.get("shortDescription") or ""),
            required_action=str(row.get("requiredAction") or ""),
            due_date=str(row.get("dueDate") or ""),
            known_ransomware=str(row.get("knownRansomwareCampaignUse") or ""),
            notes=notes,
        )
    return entries


def _load_nvd(payload: dict[str, object]) -> dict[str, NvdCve]:
    rows = payload.get("vulnerabilities")
    if not isinstance(rows, list):
        raise CatalogError("NVD sample is missing vulnerabilities")
    records: dict[str, NvdCve] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        record = NvdCve.model_validate(row)
        records[record.id] = record
    return records


def _load_assets() -> tuple[str, str, str, dict[str, Asset]]:
    payload = json.loads(sbom_path().read_text(encoding="utf-8"))
    rows = payload.get("assets")
    if not isinstance(rows, list):
        raise CatalogError("SBOM is missing assets")
    assets: dict[str, Asset] = {}
    for row in rows:
        asset = Asset.model_validate(row)
        if not asset.synthetic:
            raise CatalogError(f"{asset.id} is not marked synthetic")
        if "SYNTHETIC" not in asset.notes:
            raise CatalogError(f"{asset.id} notes must say SYNTHETIC")
        if asset.id in assets:
            raise CatalogError(f"duplicate asset {asset.id}")
        assets[asset.id] = asset
    return (
        str(payload.get("label") or "SYNTHETIC"),
        str(payload.get("name") or ""),
        str(payload.get("description") or ""),
        assets,
    )


def load_catalog(*, verify: bool = True) -> Catalog:
    """Load the pinned sample. Hash checks run unless ``verify`` is false."""
    manifest = verify_snapshot() if verify else load_manifest()
    label, name, description, assets = _load_assets()
    return Catalog(
        manifest=manifest,
        assets=assets,
        kev=_load_kev(read_json("kev.json")),
        epss=_load_epss(read_text("epss.csv")),
        nvd=_load_nvd(read_json("nvd.json")),
        sbom_label=label,
        sbom_name=name,
        sbom_description=description,
    )
