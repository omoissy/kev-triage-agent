#!/usr/bin/env python3
"""Rebuild the offline sample from CISA KEV, FIRST EPSS, and NVD.

The committed sample is a filtered excerpt. Re-running this script downloads
today's feeds, trims them to ``data/snapshots/cve_allowlist.txt``, and rewrites
``manifest.json`` with new SHA-256 hashes. EPSS changes daily, so a refresh
will not reproduce the pinned hashes.

NVD records come from the FKIE community reconstruction of the NVD 2.0 JSON
feeds (https://github.com/fkie-cad/nvd-json-data-feeds). That mirror is not
endorsed or certified by NIST. Only vulnerable CPE matches whose vendor is on
the allow-list below are kept, so the file stays small enough to commit.

Usage:
    python scripts/refresh_sample.py
"""

from __future__ import annotations

import hashlib
import json
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SNAP = ROOT / "data" / "snapshots"
ALLOWLIST = SNAP / "cve_allowlist.txt"

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
NVD_RAW = (
    "https://raw.githubusercontent.com/fkie-cad/nvd-json-data-feeds/main/"
    "CVE-{year}/CVE-{year}-{bucket}/{cve}.json"
)

# Vendors that appear on the synthetic SBOM, plus near-miss distractors
# (Laravel Ignition, FortiMail, httpd, VMware Tools, BIG-IP APM).
VENDORS = frozenset(
    {
        "apache",
        "microsoft",
        "cisco",
        "fortinet",
        "f5",
        "paloaltonetworks",
        "citrix",
        "ivanti",
        "vmware",
        "openssl",
        "openbsd",
        "google",
        "siemens",
        "rockwellautomation",
        "schneider-electric",
        "unitronics",
        "trihedral",
        "scadabr",
        "facade",
        "progress",
        "inductiveautomation",
        "osisoft",
        "honeywell",
    }
)


def _get(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "kev-triage-agent"})
    with urllib.request.urlopen(request, timeout=90) as response:
        body = response.read()
    return bytes(body)


def _allowlist() -> list[str]:
    ids: list[str] = []
    for line in ALLOWLIST.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            ids.append(line)
    return ids


def _fkie_url(cve: str) -> str:
    _prefix, year, number = cve.split("-")
    bucket = number[:-2] + "xx" if len(number) > 2 else number
    return NVD_RAW.format(year=year, bucket=bucket, cve=cve)


def _cvss(metrics: dict[str, Any]) -> dict[str, Any]:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        rows = metrics.get(key) or []
        if not rows:
            continue
        data = rows[0].get("cvssData") or {}
        score = data.get("baseScore")
        if score is None:
            continue
        return {
            "cvss_version": str(data.get("version") or ""),
            "cvss_score": float(score),
            "cvss_severity": data.get("baseSeverity") or rows[0].get("baseSeverity"),
            "cvss_vector": data.get("vectorString"),
        }
    return {
        "cvss_version": None,
        "cvss_score": None,
        "cvss_severity": None,
        "cvss_vector": None,
    }


def _cwe(record: dict[str, Any]) -> str | None:
    for weakness in record.get("weaknesses") or []:
        for desc in weakness.get("description") or []:
            value = str(desc.get("value") or "")
            if value.startswith("CWE-"):
                return value
    return None


def _trim_node(node: dict[str, Any]) -> dict[str, Any] | None:
    matches: list[dict[str, str | None]] = []
    seen: set[tuple[str, str | None, str | None, str | None, str | None]] = set()
    for raw in node.get("cpeMatch") or []:
        if not raw.get("vulnerable"):
            continue
        criteria = str(raw.get("criteria") or "")
        parts = criteria.split(":")
        vendor = parts[3].lower() if len(parts) > 4 else ""
        if vendor not in VENDORS:
            continue
        item = {
            "criteria": criteria,
            "version_start_including": raw.get("versionStartIncluding"),
            "version_start_excluding": raw.get("versionStartExcluding"),
            "version_end_including": raw.get("versionEndIncluding"),
            "version_end_excluding": raw.get("versionEndExcluding"),
        }
        key = (
            item["criteria"],
            item["version_start_including"],
            item["version_start_excluding"],
            item["version_end_including"],
            item["version_end_excluding"],
        )
        if key in seen:
            continue
        seen.add(key)
        matches.append(item)
    children = []
    for child in node.get("nodes") or []:
        trimmed = _trim_node(child)
        if trimmed is not None:
            children.append(trimmed)
    if not matches and not children:
        return None
    return {
        "operator": node.get("operator") or "OR",
        "negate": bool(node.get("negate") or False),
        "cpe_match": matches,
        "nodes": children,
    }


def _trim_nvd(record: dict[str, Any]) -> dict[str, Any]:
    description = ""
    for item in record.get("descriptions") or []:
        if item.get("lang") == "en":
            description = str(item.get("value") or "").strip()
            break
    configs: list[dict[str, Any]] = []
    for conf in record.get("configurations") or []:
        nodes = []
        for node in conf.get("nodes") or []:
            trimmed = _trim_node(node)
            if trimmed is not None:
                nodes.append(trimmed)
        if nodes:
            configs.append({"operator": conf.get("operator") or "OR", "nodes": nodes})
    trimmed = {
        "id": record["id"],
        "published": record.get("published") or "",
        "description": description,
        "cwe": _cwe(record),
        "configurations": configs,
    }
    trimmed.update(_cvss(record.get("metrics") or {}))
    return trimmed


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    digest.update(path.read_bytes())
    return digest.hexdigest()


def _dump(path: Path, payload: Any) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main() -> None:
    wanted = _allowlist()
    wanted_set = set(wanted)
    print(f"allow-list {len(wanted)} CVEs")

    kev = json.loads(_get(KEV_URL))
    kept = [row for row in kev["vulnerabilities"] if row["cveID"] in wanted_set]
    kept.sort(key=lambda row: row["cveID"])
    kev_out = {
        "title": kev.get("title"),
        "catalogVersion": kev.get("catalogVersion"),
        "dateReleased": kev.get("dateReleased"),
        "count": len(kept),
        "vulnerabilities": kept,
    }
    missing_kev = sorted(wanted_set - {row["cveID"] for row in kept})
    print(f"KEV catalog {kev.get('catalogVersion')} kept {len(kept)} not-in-kev {len(missing_kev)}")

    epss_rows: list[dict[str, str]] = []
    score_date = ""
    chunk = 40
    for start in range(0, len(wanted), chunk):
        batch = wanted[start : start + chunk]
        url = EPSS_URL + "?cve=" + ",".join(batch)
        payload = json.loads(_get(url))
        for row in payload.get("data") or []:
            score_date = score_date or str(row.get("date") or "")
            epss_rows.append(
                {
                    "cve": str(row["cve"]),
                    "epss": str(row["epss"]),
                    "percentile": str(row["percentile"]),
                }
            )
    epss_rows.sort(key=lambda row: row["cve"])
    epss_lines = [
        f"# score_date:{score_date} source:FIRST EPSS api.first.org/data/v1/epss",
        "cve,epss,percentile",
    ]
    epss_lines.extend(f"{row['cve']},{row['epss']},{row['percentile']}" for row in epss_rows)
    epss_text = "\n".join(epss_lines) + "\n"
    print(f"EPSS {score_date} rows {len(epss_rows)}")

    nvd_rows = []
    for cve in wanted:
        record = json.loads(_get(_fkie_url(cve)))
        nvd_rows.append(_trim_nvd(record))
        print(f"  nvd {cve} cvss={nvd_rows[-1]['cvss_score']}")
    nvd_out = {
        "source": "Trimmed NVD 2.0 CVE records",
        "mirror": "https://github.com/fkie-cad/nvd-json-data-feeds",
        "notice": (
            "This product uses data derived from the NVD but is not endorsed "
            "or certified by the NIST NVD. Configurations are an excerpt: only "
            "vulnerable CPE matches for an allow-listed set of vendors are kept."
        ),
        "vulnerabilities": nvd_rows,
    }

    kev_path = SNAP / "kev.json"
    epss_path = SNAP / "epss.csv"
    nvd_path = SNAP / "nvd.json"
    _dump(kev_path, kev_out)
    epss_path.write_text(epss_text, encoding="utf-8")
    _dump(nvd_path, nvd_out)

    manifest = {
        "snapshot_id": f"sample-{str(kev.get('dateReleased') or '')[:10]}",
        "kev_catalog_version": kev.get("catalogVersion"),
        "kev_date_released": kev.get("dateReleased"),
        "kev_upstream": KEV_URL,
        "epss_score_date": score_date,
        "epss_upstream": EPSS_URL,
        "nvd_upstream": "https://github.com/fkie-cad/nvd-json-data-feeds",
        "nvd_notice": nvd_out["notice"],
        "cve_count": len(wanted),
        "files": {
            "kev.json": {"sha256": _sha256(kev_path), "bytes": kev_path.stat().st_size},
            "epss.csv": {"sha256": _sha256(epss_path), "bytes": epss_path.stat().st_size},
            "nvd.json": {"sha256": _sha256(nvd_path), "bytes": nvd_path.stat().st_size},
        },
    }
    _dump(SNAP / "manifest.json", manifest)
    print(json.dumps(manifest["files"], indent=2))


if __name__ == "__main__":
    main()
