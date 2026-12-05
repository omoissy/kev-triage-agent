"""Domain records shared by the loader, the matcher, and the dashboard."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

Zone = Literal["ot", "it"]
Criticality = Literal["low", "medium", "high", "critical"]
Exposure = Literal["isolated", "plant", "corporate", "external"]
SafetyImpact = Literal["none", "low", "medium", "high", "severe"]
PriorityName = Literal["critical", "high", "medium", "low"]


class Component(BaseModel):
    name: str
    vendor: str
    product: str
    version: str
    cpe: str


class Asset(BaseModel):
    id: str
    name: str
    synthetic: bool = True
    zone: Zone
    asset_type: str
    vendor: str
    product: str
    version: str
    cpe: str
    components: list[Component] = Field(default_factory=list)
    criticality: Criticality
    exposure: Exposure
    safety_impact: SafetyImpact
    site: str
    owner: str
    notes: str

    def identifiers(self) -> list[tuple[str, str]]:
        """Primary CPE first, then components, as ``(version, cpe)`` pairs."""
        pairs = [(self.version, self.cpe)]
        pairs.extend((component.version, component.cpe) for component in self.components)
        return pairs


class CpeMatch(BaseModel):
    criteria: str
    version_start_including: str | None = None
    version_start_excluding: str | None = None
    version_end_including: str | None = None
    version_end_excluding: str | None = None

    def has_bounds(self) -> bool:
        return any(
            (
                self.version_start_including,
                self.version_start_excluding,
                self.version_end_including,
                self.version_end_excluding,
            )
        )


class ConfigNode(BaseModel):
    operator: str = "OR"
    negate: bool = False
    cpe_match: list[CpeMatch] = Field(default_factory=list)
    nodes: list[ConfigNode] = Field(default_factory=list)


class NvdConfig(BaseModel):
    operator: str = "OR"
    nodes: list[ConfigNode] = Field(default_factory=list)


class NvdCve(BaseModel):
    id: str
    published: str = ""
    description: str = ""
    cvss_version: str | None = None
    cvss_score: float | None = None
    cvss_severity: str | None = None
    cvss_vector: str | None = None
    cwe: str | None = None
    configurations: list[NvdConfig] = Field(default_factory=list)


class KevEntry(BaseModel):
    cve_id: str
    vendor_project: str = ""
    product: str = ""
    vulnerability_name: str = ""
    date_added: str = ""
    short_description: str = ""
    required_action: str = ""
    due_date: str = ""
    known_ransomware: str = ""
    notes: str = ""


class EpssScore(BaseModel):
    cve_id: str
    epss: float
    percentile: float


class MatchResult(BaseModel):
    asset_id: str
    cve_id: str
    matched_cpe: str
    criteria: str
    reason: str
    kev: bool
    epss: float | None
    epss_percentile: float | None
    cvss: float | None
    cvss_version: str | None
    cvss_vector: str | None
    cvss_severity: str | None
    short_description: str
    required_action: str | None
    known_ransomware: str | None
    vulnerability_name: str | None


class Finding(MatchResult):
    epss_used: float
    cvss_used: float
    epss_imputed: bool
    cvss_imputed: bool
    criticality_weight: float
    exposure_weight: float
    safety_weight: float
    exploit: float
    impact: float
    risk: float
    priority: PriorityName
    brief: str = ""
    model: str = ""


class SnapshotManifest(BaseModel):
    snapshot_id: str
    kev_catalog_version: str | None = None
    kev_date_released: str | None = None
    kev_upstream: str
    epss_score_date: str
    epss_upstream: str
    nvd_upstream: str
    nvd_notice: str
    cve_count: int
    files: dict[str, dict[str, int | str]]


ConfigNode.model_rebuild()
