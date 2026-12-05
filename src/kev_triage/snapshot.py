"""Read the pinned sample and check its SHA-256 manifest."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from kev_triage.models import SnapshotManifest
from kev_triage.paths import snapshot_dir


class SnapshotError(ValueError):
    """The sample on disk does not match the pinned manifest."""


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    digest.update(path.read_bytes())
    return digest.hexdigest()


def load_manifest(directory: Path | None = None) -> SnapshotManifest:
    folder = directory or snapshot_dir()
    payload = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    return SnapshotManifest.model_validate(payload)


def verify_snapshot(directory: Path | None = None) -> SnapshotManifest:
    """Raise :class:`SnapshotError` when a pinned file was edited without a new hash."""
    folder = directory or snapshot_dir()
    manifest = load_manifest(folder)
    for name, meta in manifest.files.items():
        path = folder / name
        if not path.is_file():
            raise SnapshotError(f"missing snapshot file: {name}")
        digest = _sha256(path)
        expected = str(meta["sha256"])
        if digest != expected:
            raise SnapshotError(f"{name} sha256 {digest} does not match manifest {expected}")
        size = int(meta["bytes"])
        actual = path.stat().st_size
        if actual != size:
            raise SnapshotError(f"{name} is {actual} bytes, manifest says {size}")
    return manifest


def read_json(name: str, directory: Path | None = None) -> Any:
    folder = directory or snapshot_dir()
    return json.loads((folder / name).read_text(encoding="utf-8"))


def read_text(name: str, directory: Path | None = None) -> str:
    folder = directory or snapshot_dir()
    return (folder / name).read_text(encoding="utf-8")
