from __future__ import annotations

import json
from pathlib import Path

import pytest

from kev_triage.agent import run_triage
from kev_triage.catalog import load_catalog
from kev_triage.cli import main
from kev_triage.evaluate import evaluate, load_labels
from kev_triage.llm.base import ModelError
from kev_triage.llm.bedrock import BedrockModel
from kev_triage.llm.mock import MockModel
from kev_triage.llm.ollama import OllamaModel
from kev_triage.matching import match_asset
from kev_triage.prompts import SYSTEM_PROMPT, user_prompt
from kev_triage.report import overview, render_briefs
from kev_triage.scoring import score_match
from kev_triage.snapshot import verify_snapshot
from kev_triage.store import connect, write_run


def test_snapshot_hashes_and_sbom() -> None:
    manifest = verify_snapshot()
    assert manifest.cve_count == 67
    catalog = load_catalog()
    assert len(catalog.assets) == 32
    assert sum(asset.zone == "ot" for asset in catalog.assets.values()) == 16
    assert all(asset.synthetic and "SYNTHETIC" in asset.notes for asset in catalog.assets.values())
    assert "CVE-2021-44228" in catalog.kev
    assert catalog.epss["CVE-2021-44228"].epss > 0.9


def test_spec_examples_from_the_sample() -> None:
    catalog = load_catalog()
    pack = {item.cve_id for item in match_asset(catalog.asset("ot-s71500-pack"), catalog)}
    util = {item.cve_id for item in match_asset(catalog.asset("ot-s71500-util"), catalog)}
    ignition = {item.cve_id for item in match_asset(catalog.asset("ot-ignition"), catalog)}
    assert "CVE-2022-38465" in pack
    assert "CVE-2022-38465" not in util
    assert "CVE-2021-3129" not in ignition
    assert "CVE-2020-10644" in ignition


def test_graph_brief_matches_the_formula() -> None:
    catalog = load_catalog()
    asset = catalog.asset("ot-cp1543")
    direct = [score_match(asset, match) for match in match_asset(asset, catalog)]
    via_graph = [item for item in run_triage(catalog, MockModel()) if item.asset_id == asset.id]
    assert {(item.cve_id, item.priority) for item in direct} == {
        (item.cve_id, item.priority) for item in via_graph
    }
    assert via_graph
    assert "SYNTHETIC" in via_graph[0].brief
    assert via_graph[0].cve_id in via_graph[0].brief
    assert via_graph[0].model == "mock"


class _Boom:
    name = "boom"

    def complete(self, *, system: str, user: str) -> str:
        del system, user
        raise ModelError("offline")


def test_model_failure_falls_back_to_the_template() -> None:
    catalog = load_catalog()
    findings = [item for item in run_triage(catalog, _Boom()) if item.asset_id == "it-openssl"]
    assert findings
    assert findings[0].model.startswith("mock (fallback")
    assert "Model fallback" in findings[0].brief


def test_run_exits_non_zero_when_every_brief_fell_back(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("kev_triage.cli.load_model", lambda name=None: _Boom())
    args = ["run", "--out", str(tmp_path / "run.duckdb"), "--briefs", str(tmp_path / "b.md")]
    assert main(args) == 1
    captured = capsys.readouterr()
    assert "fallbacks 51" in captured.out
    assert "51 of 51 briefs fell back" in captured.err
    assert main([*args, "--allow-fallback"]) == 0


def test_ollama_and_bedrock_adapters_do_not_use_the_network(monkeypatch: object) -> None:
    captured: dict[str, object] = {}

    class _Response:
        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict[str, object]:
            return {"message": {"content": "  local brief  "}}

    def _post(
        url: str, json: dict[str, object] | None = None, timeout: float | None = None
    ) -> _Response:
        captured["url"] = url
        captured["json"] = json
        captured["timeout"] = timeout
        return _Response()

    import httpx

    monkeypatch.setattr(httpx, "post", _post)  # type: ignore[attr-defined]
    text = OllamaModel(model="llama3.2:3b", host="http://127.0.0.1:11434").complete(
        system="sys", user="user"
    )
    assert text == "local brief"
    assert str(captured["url"]).endswith("/api/chat")
    body = captured["json"]
    assert isinstance(body, dict)
    assert body["model"] == "llama3.2:3b"

    class _Body:
        def read(self) -> bytes:
            return json.dumps({"content": [{"text": "cloud brief"}]}).encode()

    class _Client:
        def invoke_model(self, **kwargs: object) -> dict[str, object]:
            captured["bedrock"] = kwargs
            return {"body": _Body()}

    model = BedrockModel(client=_Client())
    assert model.complete(system="sys", user="user") == "cloud brief"
    request = captured["bedrock"]
    assert isinstance(request, dict)
    payload = json.loads(str(request["body"]))
    assert payload["anthropic_version"] == "bedrock-2023-05-31"
    assert payload["messages"][0]["content"] == "user"


def test_store_roundtrip_and_report(tmp_path: Path) -> None:
    catalog = load_catalog()
    findings = run_triage(catalog, MockModel())
    path = tmp_path / "triage.duckdb"
    con = connect(path)
    write_run(con, catalog, findings, "mock")
    summary = overview(con)
    assert summary["assets"] == 32
    assert summary["findings"] == len(findings)
    assert summary["findings"] > 0
    names = {asset.id: asset.name for asset in catalog.asset_list()}
    text = render_briefs(names, [item.model_dump() for item in findings])
    assert "SYNTHETIC" in text
    con.close()


def test_eval_splits_are_disjoint_and_the_test_set_has_50() -> None:
    dev = load_labels("dev")
    test = load_labels("test")
    assert len(test.cases) == 50
    assert sum(case.expected_match for case in test.cases) == 25
    dev_keys = {(case.asset_id, case.cve_id) for case in dev.cases}
    test_keys = {(case.asset_id, case.cve_id) for case in test.cases}
    assert dev_keys.isdisjoint(test_keys)
    report = evaluate("test")
    assert report.cases == 50
    assert report.precision == 1.0
    assert report.recall == 1.0
    assert report.f1 == 1.0
    # Priority agreement with the analyst rubric, not a fitted target.
    # See eval/RUBRIC.md. Do not change scoring weights to move this number.
    assert report.priority_correct == 17
    assert report.priority_scored == 25
    assert report.priority_scored == report.true_positive


def test_cli_demo_and_eval(tmp_path: Path) -> None:
    db = tmp_path / "demo.duckdb"
    briefs = tmp_path / "briefs.md"
    report = tmp_path / "eval.json"
    assert main(["demo", "--model", "mock", "--out", str(db), "--briefs", str(briefs)]) == 0
    assert db.is_file()
    assert "SYNTHETIC" in briefs.read_text(encoding="utf-8")
    assert main(["eval", "--split", "test", "--write", str(report)]) == 0
    payload = json.loads(report.read_text(encoding="utf-8"))
    assert payload["cases"] == 50
    assert main(["verify"]) == 0


def test_prompt_carries_the_formula() -> None:
    catalog = load_catalog()
    asset = catalog.asset("it-moveit")
    finding = score_match(asset, match_asset(asset, catalog)[0])
    prompt = user_prompt(asset, finding)
    assert "FACTS:" in prompt
    assert finding.cve_id in prompt
    assert "exploit" in SYSTEM_PROMPT.lower() or "exploit" in prompt
