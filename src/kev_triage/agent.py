"""LangGraph triage: retrieve CPE matches, score them, write a brief.

The graph calls the model only in the brief node. Match and priority stay on
the CPE rules and the formula in ``scoring.py``, including when the model is
Ollama or Bedrock. If the model errors, the brief falls back to the mock
template and the finding records that fallback.
"""

from __future__ import annotations

from typing import Any, TypedDict

from langgraph.graph import END, START, StateGraph

from kev_triage.catalog import Catalog
from kev_triage.llm.base import LanguageModel, ModelError
from kev_triage.llm.mock import MockModel
from kev_triage.matching import match_asset
from kev_triage.models import Asset, Finding, MatchResult
from kev_triage.prompts import SYSTEM_PROMPT, user_prompt
from kev_triage.scoring import score_match


class TriageState(TypedDict):
    asset_id: str
    matches: list[MatchResult]
    findings: list[Finding]


def build_graph(catalog: Catalog, model: LanguageModel) -> Any:
    """Compile the per-asset graph."""

    def retrieve(state: TriageState) -> dict[str, Any]:
        asset = catalog.asset(state["asset_id"])
        return {"matches": match_asset(asset, catalog)}

    def score(state: TriageState) -> dict[str, Any]:
        asset = catalog.asset(state["asset_id"])
        findings = [score_match(asset, match) for match in state["matches"]]
        findings.sort(key=lambda item: (-item.risk, item.cve_id))
        return {"findings": findings}

    def brief(state: TriageState) -> dict[str, Any]:
        asset = catalog.asset(state["asset_id"])
        written = [_with_brief(asset, finding, model) for finding in state["findings"]]
        return {"findings": written}

    graph: StateGraph[TriageState] = StateGraph(TriageState)
    graph.add_node("retrieve", retrieve)
    graph.add_node("score", score)
    graph.add_node("brief", brief)
    graph.add_edge(START, "retrieve")
    graph.add_edge("retrieve", "score")
    graph.add_edge("score", "brief")
    graph.add_edge("brief", END)
    return graph.compile()


def _with_brief(asset: Asset, finding: Finding, model: LanguageModel) -> Finding:
    prompt = user_prompt(asset, finding)
    try:
        text = model.complete(system=SYSTEM_PROMPT, user=prompt)
        used = model.name
    except ModelError as exc:
        text = MockModel().complete(system=SYSTEM_PROMPT, user=prompt)
        used = f"mock (fallback from {model.name}: {exc})"
        text = f"Model fallback: {exc}\n\n{text}"
    return finding.model_copy(update={"brief": text, "model": used})


def run_triage(catalog: Catalog, model: LanguageModel | None = None) -> list[Finding]:
    """Run the graph once per asset. Findings come back sorted by asset id, then risk."""
    writer: LanguageModel = model if model is not None else MockModel()
    app = build_graph(catalog, writer)
    findings: list[Finding] = []
    for asset in catalog.asset_list():
        state: TriageState = app.invoke({"asset_id": asset.id, "matches": [], "findings": []})
        findings.extend(state["findings"])
    return findings
