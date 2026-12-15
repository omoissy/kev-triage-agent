"""Numbers and versions written in more than one place must agree."""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _read(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def _pins() -> dict[str, str]:
    pins: dict[str, str] = {}
    for line in _read("requirements-dev.txt").splitlines():
        name, sep, version = line.partition("==")
        if sep and not name.startswith("#"):
            pins[name.strip()] = version.strip()
    return pins


def test_pre_commit_ruff_matches_the_pinned_ruff() -> None:
    config = _read(".pre-commit-config.yaml")
    match = re.search(r"ruff-pre-commit\s+rev:\s*v(\S+)", config)
    assert match is not None
    assert match.group(1) == _pins()["ruff"]


def test_every_dev_extra_is_pinned() -> None:
    pyproject = _read("pyproject.toml")
    block = pyproject.split("dev = [", 1)[1].split("]", 1)[0]
    names = {re.split(r"[<>=\[]", item.strip().strip('",'))[0] for item in block.split(",")}
    names.discard("")
    assert names <= set(_pins()), sorted(names - set(_pins()))


def test_readme_demo_numbers_match_the_committed_summary() -> None:
    summary = _read("results/demo_summary.txt")
    findings = re.search(r"^findings (\d+)$", summary, re.M)
    priority = re.search(
        r"^priority critical (\d+) high (\d+) medium (\d+) low (\d+)$", summary, re.M
    )
    assets = re.search(r"^assets\s+(\d+)$", summary, re.M)
    assert findings and priority and assets
    readme = _read("README.md")
    critical, high, medium, _low = priority.groups()
    expected = (
        f"reports {findings.group(1)} findings: {critical} critical, {high} high, {medium} medium"
    )
    assert expected in readme
    zones = re.search(r"(\d+) OT assets .*? and (\d+) IT assets", readme)
    assert zones is not None
    assert int(zones.group(1)) + int(zones.group(2)) == int(assets.group(1))


def test_readme_eval_table_matches_the_committed_results() -> None:
    readme = _read("README.md")
    for report in json.loads(_read("results/eval.json")):
        row = (
            f"| {report['split']} | {report['cases']} | "
            f"{report['positives']} / {report['negatives']} | "
            f"{report['precision']:.0%} | {report['recall']:.0%} | {report['f1']:.0%} | "
            f"{report['priority_accuracy']:.1%} "
            f"({report['priority_correct']}/{report['priority_scored']}) |"
        )
        assert row in readme, row
        assert f"{report['cases']}-case {report['split']} split" in readme
