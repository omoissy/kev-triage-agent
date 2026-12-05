"""CPE 2.3 name parsing and NVD version-range checks.

A vulnerable ``cpeMatch`` hits an asset identifier when the vendor and product
tokens are equal (case-insensitive) and the asset version satisfies the NVD
range. Part, update, edition, language, sw_edition, target_sw, and target_hw
are not compared. ``AND`` nodes in the CPE Applicability Language are not
enforced: any vulnerable CPE on the allow-listed configuration can match by
itself. Both limits are deliberate and called out in the README.
"""

from __future__ import annotations

from dataclasses import dataclass

from kev_triage.models import CpeMatch
from kev_triage.versioning import compare


@dataclass(frozen=True)
class CpeName:
    part: str
    vendor: str
    product: str
    version: str


def split_cpe(criteria: str) -> list[str] | None:
    """Split a CPE 2.3 string, honoring backslash escapes."""
    if not criteria.startswith("cpe:"):
        return None
    parts: list[str] = []
    buffer: list[str] = []
    index = 0
    while index < len(criteria):
        char = criteria[index]
        if char == "\\" and index + 1 < len(criteria):
            buffer.append(criteria[index + 1])
            index += 2
            continue
        if char == ":":
            parts.append("".join(buffer))
            buffer = []
            index += 1
            continue
        buffer.append(char)
        index += 1
    parts.append("".join(buffer))
    if len(parts) < 6:
        return None
    return parts


def parse_cpe(criteria: str) -> CpeName | None:
    parts = split_cpe(criteria)
    if parts is None:
        return None
    return CpeName(
        part=parts[2].casefold(),
        vendor=parts[3].casefold(),
        product=parts[4].casefold(),
        version=parts[5],
    )


def _in_bounds(asset_version: str, match: CpeMatch) -> bool:
    if match.version_start_including and compare(asset_version, match.version_start_including) < 0:
        return False
    if match.version_start_excluding and compare(asset_version, match.version_start_excluding) <= 0:
        return False
    if match.version_end_including and compare(asset_version, match.version_end_including) > 0:
        return False
    if match.version_end_excluding and compare(asset_version, match.version_end_excluding) >= 0:
        return False
    return True


def version_in_match(asset_version: str, criteria_version: str, match: CpeMatch) -> bool:
    """Return whether ``asset_version`` is inside this NVD CPE match."""
    if asset_version.strip() == "":
        return False
    if match.has_bounds():
        return _in_bounds(asset_version, match)
    if criteria_version in {"*", "-"}:
        return True
    return compare(asset_version, criteria_version) == 0


def cpe_hits(asset_version: str, asset_cpe: str, match: CpeMatch) -> bool:
    """Return whether one asset CPE satisfies one vulnerable ``cpeMatch``."""
    asset = parse_cpe(asset_cpe)
    criteria = parse_cpe(match.criteria)
    if asset is None or criteria is None:
        return False
    if asset.vendor != criteria.vendor or asset.product != criteria.product:
        return False
    return version_in_match(asset_version, criteria.version, match)


def describe_match(asset_version: str, match: CpeMatch) -> str:
    """One sentence a brief can quote without re-deriving the range."""
    parsed = parse_cpe(match.criteria)
    name = f"{parsed.vendor}:{parsed.product}" if parsed is not None else match.criteria
    if match.has_bounds():
        bits: list[str] = []
        if match.version_start_including:
            bits.append(f">= {match.version_start_including}")
        if match.version_start_excluding:
            bits.append(f"> {match.version_start_excluding}")
        if match.version_end_including:
            bits.append(f"<= {match.version_end_including}")
        if match.version_end_excluding:
            bits.append(f"< {match.version_end_excluding}")
        return f"{name} version {asset_version} is inside the NVD range ({', '.join(bits)})"
    if parsed is not None and parsed.version in {"*", "-"}:
        return (
            f"{name} version {asset_version} matches because NVD lists this product "
            f"with version {parsed.version!r} and no range, so the record does not "
            "name a fixed release"
        )
    return f"{name} exact version {asset_version}"
