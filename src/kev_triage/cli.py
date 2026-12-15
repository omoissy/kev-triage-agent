"""Command line. ``demo`` and ``eval`` default to the mock model."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from kev_triage.agent import run_triage
from kev_triage.catalog import load_catalog
from kev_triage.evaluate import SplitName, evaluate, format_report
from kev_triage.llm import load_model
from kev_triage.report import render_briefs
from kev_triage.snapshot import verify_snapshot
from kev_triage.store import connect, write_run


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kev-triage",
        description="Match a synthetic IT/OT inventory to the pinned KEV sample and write briefs.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    verify = sub.add_parser("verify", help="Check snapshot SHA-256 hashes")
    verify.set_defaults(func=cmd_verify)

    demo = sub.add_parser("demo", help="Run the mock-model pipeline and write DuckDB plus briefs")
    demo.add_argument("--out", default="var/demo.duckdb")
    demo.add_argument("--briefs", default="var/demo/briefs.md")
    demo.add_argument("--model", default="mock")
    demo.set_defaults(func=cmd_demo)

    run = sub.add_parser("run", help="Run triage. Default model is Ollama.")
    run.add_argument("--model", default=None, help="mock, ollama, or bedrock")
    run.add_argument("--out", default="var/triage.duckdb")
    run.add_argument("--briefs", default="var/triage/briefs.md")
    run.add_argument(
        "--allow-fallback",
        action="store_true",
        help="Exit 0 even when the model failed and briefs fell back to the mock template",
    )
    run.set_defaults(func=cmd_run)

    ev = sub.add_parser("eval", help="Score the hand-labeled dev or test split")
    ev.add_argument("--split", choices=["dev", "test", "all"], default="test")
    ev.add_argument("--write", default="", help="Optional JSON path for the full report")
    ev.set_defaults(func=cmd_eval)
    return parser


def cmd_verify(_args: argparse.Namespace) -> int:
    manifest = verify_snapshot()
    print(
        f"snapshot {manifest.snapshot_id} ok "
        f"kev {manifest.kev_catalog_version} epss {manifest.epss_score_date} "
        f"cves {manifest.cve_count}"
    )
    return 0


def _run(model_name: str | None, out: str, briefs: str, *, allow_fallback: bool = False) -> int:
    catalog = load_catalog()
    model = load_model(model_name)
    findings = run_triage(catalog, model)
    path = Path(out)
    con = connect(path)
    try:
        write_run(con, catalog, findings, model.name)
    finally:
        con.close()
    names = {asset.id: asset.name for asset in catalog.asset_list()}
    payload = [finding.model_dump() for finding in findings]
    text = render_briefs(names, payload)
    brief_path = Path(briefs)
    brief_path.parent.mkdir(parents=True, exist_ok=True)
    brief_path.write_text(text, encoding="utf-8")
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for finding in findings:
        counts[finding.priority] += 1
    fallbacks = sum(1 for finding in findings if finding.model != model.name)
    print(f"model    {model.name}")
    print(f"assets   {len(catalog.assets)}")
    print(f"findings {len(findings)}")
    print(
        "priority "
        f"critical {counts['critical']} high {counts['high']} "
        f"medium {counts['medium']} low {counts['low']}"
    )
    print(f"fallbacks {fallbacks}")
    print(f"database {path}")
    print(f"briefs   {brief_path}")
    if fallbacks and not allow_fallback:
        print(
            f"error: {fallbacks} of {len(findings)} briefs fell back to the mock template "
            f"because {model.name} failed. Pass --allow-fallback to accept them.",
            file=sys.stderr,
        )
        return 1
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    return _run(args.model, args.out, args.briefs)


def cmd_run(args: argparse.Namespace) -> int:
    return _run(args.model, args.out, args.briefs, allow_fallback=args.allow_fallback)


def _splits(value: str) -> list[SplitName]:
    if value == "dev":
        return ["dev"]
    if value == "test":
        return ["test"]
    if value == "all":
        return ["dev", "test"]
    raise ValueError(f"unknown split: {value!r}")


def cmd_eval(args: argparse.Namespace) -> int:
    catalog = load_catalog()
    reports = []
    for split in _splits(args.split):
        report = evaluate(split, catalog)
        print(format_report(report))
        print()
        reports.append(report.model_dump())
    if args.write:
        destination = Path(args.write)
        destination.parent.mkdir(parents=True, exist_ok=True)
        body = reports[0] if len(reports) == 1 else reports
        destination.write_text(json.dumps(body, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {destination}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
