"""Locate the repository root, snapshot, and SBOM."""

from __future__ import annotations

import os
from pathlib import Path


class ProjectRootError(FileNotFoundError):
    """The checkout that holds data/ and eval/ could not be found."""


def project_root() -> Path:
    """Return the checkout root.

    Editable installs keep this file under ``src/kev_triage``. A wheel-style
    layout, or a process started outside the checkout, can set
    ``KEV_TRIAGE_ROOT``.
    """
    override = os.environ.get("KEV_TRIAGE_ROOT")
    if override:
        root = Path(override).expanduser().resolve()
        if not (root / "data" / "snapshots" / "manifest.json").is_file():
            raise ProjectRootError(f"KEV_TRIAGE_ROOT does not contain a snapshot: {root}")
        return root
    here = Path(__file__).resolve()
    for parent in here.parents:
        manifest = parent / "data" / "snapshots" / "manifest.json"
        if (parent / "pyproject.toml").is_file() and manifest.is_file():
            return parent
    raise ProjectRootError(
        "Cannot find the kev-triage checkout. Set KEV_TRIAGE_ROOT to the repository root."
    )


def snapshot_dir() -> Path:
    return project_root() / "data" / "snapshots"


def sbom_path() -> Path:
    return project_root() / "data" / "sbom" / "assets.json"


def eval_path(split: str) -> Path:
    return project_root() / "eval" / f"{split}.json"
