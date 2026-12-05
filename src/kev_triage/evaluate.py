"""Score the hand-labeled pairs. Matching metrics use the labeled set only."""

from __future__ import annotations

import json
from typing import Literal

from pydantic import BaseModel, Field

from kev_triage.catalog import Catalog, load_catalog
from kev_triage.matching import match_asset
from kev_triage.models import Finding
from kev_triage.paths import eval_path
from kev_triage.scoring import score_match

SplitName = Literal["dev", "test"]
PriorityName = Literal["critical", "high", "medium", "low"]


class Label(BaseModel):
    id: str
    asset_id: str
    cve_id: str
    expected_match: bool
    expected_priority: PriorityName | None = None
    rationale: str


class LabelFile(BaseModel):
    split: SplitName
    description: str
    cases: list[Label]


class CaseResult(BaseModel):
    id: str
    asset_id: str
    cve_id: str
    expected_match: bool
    predicted_match: bool
    expected_priority: PriorityName | None
    predicted_priority: PriorityName | None
    rationale: str


class EvalReport(BaseModel):
    split: str
    cases: int
    positives: int
    negatives: int
    true_positive: int
    false_positive: int
    false_negative: int
    true_negative: int
    precision: float
    recall: float
    f1: float
    priority_accuracy: float
    priority_scored: int
    priority_correct: int
    priority_accuracy_strict: float
    results: list[CaseResult] = Field(default_factory=list)


def load_labels(split: SplitName) -> LabelFile:
    payload = json.loads(eval_path(split).read_text(encoding="utf-8"))
    document = LabelFile.model_validate(payload)
    if document.split != split:
        raise ValueError(f"{split} file declares split {document.split}")
    return document


def _index(catalog: Catalog) -> dict[tuple[str, str], Finding]:
    """Score every CPE match. The brief model is not part of the metric."""
    found: dict[tuple[str, str], Finding] = {}
    for asset in catalog.asset_list():
        for match in match_asset(asset, catalog):
            finding = score_match(asset, match)
            found[(finding.asset_id, finding.cve_id)] = finding
    return found


def _safe_div(numerator: int, denominator: int) -> float:
    if denominator == 0:
        return 0.0
    return numerator / denominator


def evaluate(split: SplitName, catalog: Catalog | None = None) -> EvalReport:
    """Precision, recall, and F1 on the labeled pairs, plus priority accuracy.

    A pair the file does not label is ignored. Precision is therefore
    "of the labeled non-matches, how many did we correctly reject", not a
    claim about every asset/CVE combination in the sample.

    ``priority_accuracy`` is the share of true positives whose band matches
    the label. ``priority_accuracy_strict`` counts a missed gold match as a
    wrong priority as well.
    """
    loaded = catalog if catalog is not None else load_catalog()
    labels = load_labels(split)
    predicted = _index(loaded)
    results: list[CaseResult] = []
    tp = fp = fn = tn = 0
    priority_correct = 0
    priority_scored = 0
    strict_correct = 0
    strict_total = 0
    for label in labels.cases:
        finding = predicted.get((label.asset_id, label.cve_id))
        hit = finding is not None
        if label.expected_match and hit:
            tp += 1
        elif (not label.expected_match) and hit:
            fp += 1
        elif label.expected_match and not hit:
            fn += 1
        else:
            tn += 1
        predicted_priority = None if finding is None else finding.priority
        if label.expected_match and hit and finding is not None:
            priority_scored += 1
            if predicted_priority == label.expected_priority:
                priority_correct += 1
        if label.expected_match:
            strict_total += 1
            if hit and predicted_priority == label.expected_priority:
                strict_correct += 1
        results.append(
            CaseResult(
                id=label.id,
                asset_id=label.asset_id,
                cve_id=label.cve_id,
                expected_match=label.expected_match,
                predicted_match=hit,
                expected_priority=label.expected_priority,
                predicted_priority=predicted_priority,
                rationale=label.rationale,
            )
        )
    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    f1 = 0.0 if precision + recall == 0 else 2 * precision * recall / (precision + recall)
    positives = sum(1 for label in labels.cases if label.expected_match)
    return EvalReport(
        split=split,
        cases=len(labels.cases),
        positives=positives,
        negatives=len(labels.cases) - positives,
        true_positive=tp,
        false_positive=fp,
        false_negative=fn,
        true_negative=tn,
        precision=precision,
        recall=recall,
        f1=f1,
        priority_accuracy=_safe_div(priority_correct, priority_scored),
        priority_scored=priority_scored,
        priority_correct=priority_correct,
        priority_accuracy_strict=_safe_div(strict_correct, strict_total),
        results=results,
    )


def _pct(value: float) -> str:
    return f"{value * 100:.1f}%"


def format_report(report: EvalReport) -> str:
    pct = _pct
    lines = [
        f"split                {report.split}",
        (
            f"cases                {report.cases} "
            f"({report.positives} match, {report.negatives} non-match)"
        ),
        f"true positive        {report.true_positive}",
        f"false positive       {report.false_positive}",
        f"false negative       {report.false_negative}",
        f"true negative        {report.true_negative}",
        f"precision            {pct(report.precision)}",
        f"recall               {pct(report.recall)}",
        f"f1                   {pct(report.f1)}",
        (
            f"priority accuracy    {pct(report.priority_accuracy)} "
            f"({report.priority_correct}/{report.priority_scored} true positives)"
        ),
        f"priority strict      {pct(report.priority_accuracy_strict)} (miss counts as wrong)",
    ]
    mismatches = [
        result
        for result in report.results
        if result.expected_match != result.predicted_match
        or (
            result.expected_match
            and result.predicted_match
            and result.expected_priority != result.predicted_priority
        )
    ]
    if mismatches:
        lines.append("disagreements")
        for result in mismatches:
            lines.append(
                f"  {result.id} {result.asset_id} {result.cve_id} "
                f"match {result.expected_match}->{result.predicted_match} "
                f"priority {result.expected_priority}->{result.predicted_priority}"
            )
    return "\n".join(lines)
