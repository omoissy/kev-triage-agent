"""Streamlit review of a mock-mode triage run.

Start it after ``make demo`` with ``make dashboard``. It imports the installed
``kev_triage`` package, so run ``make install`` first.
"""

from __future__ import annotations

from pathlib import Path

import altair as alt
import duckdb
import pandas as pd
import streamlit as st

from kev_triage.report import (
    asset_rows,
    epss_rows,
    findings_for,
    kev_findings,
    meta,
    overview,
)
from kev_triage.store import connect

ROOT = Path(__file__).resolve().parents[1]

st.set_page_config(page_title="KEV triage", layout="wide", page_icon="▣")
st.markdown(
    """
    <style>
      header[data-testid="stHeader"], [data-testid="stToolbar"], #MainMenu, footer {display: none;}
      .block-container {padding-top: 1.4rem; padding-bottom: 2rem;}
      .synth {
        display: inline-block; padding: 0.2rem 0.6rem; border-radius: 999px;
        background: #3a2a12; color: #f0b429; font-size: 0.78rem; letter-spacing: 0.08em;
        font-weight: 700;
      }
      .sub {color: #9aa8b5; margin-top: 0.2rem;}
      div[data-testid="stMetric"] {
        background: #17202b; border: 1px solid #243140; border-radius: 10px; padding: 0.6rem 0.8rem;
      }
    </style>
    """,
    unsafe_allow_html=True,
)

PRIORITY_ORDER = ["critical", "high", "medium", "low"]
PRIORITY_COLOR = {
    "critical": "#e85d4c",
    "high": "#f0b429",
    "medium": "#7eb6d9",
    "low": "#3dbea5",
}


def _priority_chart(frame: pd.DataFrame, field: str) -> alt.Chart:
    counts = (
        frame[field]
        .value_counts()
        .reindex(PRIORITY_ORDER, fill_value=0)
        .rename_axis("priority")
        .reset_index(name="assets")
    )
    chart: alt.Chart = (
        alt.Chart(counts)
        .mark_bar(cornerRadiusEnd=3)
        .encode(
            x=alt.X("priority:N", sort=PRIORITY_ORDER, title=None),
            y=alt.Y("assets:Q", title="Assets"),
            color=alt.Color(
                "priority:N",
                scale=alt.Scale(
                    domain=PRIORITY_ORDER, range=[PRIORITY_COLOR[p] for p in PRIORITY_ORDER]
                ),
                legend=None,
            ),
            tooltip=["priority", "assets"],
        )
        .properties(height=220)
    )
    return chart


def main() -> None:
    st.sidebar.markdown("**KEV triage**")
    st.sidebar.caption("Synthetic Riverside Maltings inventory")
    db_text = st.sidebar.text_input("DuckDB path", value="var/demo.duckdb")
    views = ["Overview", "Asset risk", "KEV hits", "EPSS", "Briefs", "OT"]
    requested = st.query_params.get("view", "Overview")
    if requested not in views:
        requested = "Overview"
    page = st.sidebar.radio("View", views, index=views.index(requested))
    if page != requested:
        st.query_params["view"] = page
    st.sidebar.markdown(
        "CISA KEV is CC0. EPSS is from FIRST. NVD records are not endorsed by NIST."
    )
    path = Path(db_text)
    if not path.is_absolute():
        path = ROOT / path
    if not path.is_file():
        st.markdown('<span class="synth">SYNTHETIC</span>', unsafe_allow_html=True)
        st.header("No triage database yet")
        st.write(
            "The dashboard reads the DuckDB file produced by the mock-mode pipeline. "
            "From the repository root run `make demo`, then reload this page. "
            "That command does not call Ollama or download the KEV feed."
        )
        st.code("make demo", language="bash")
        return
    try:
        con = connect(path)
        info = meta(con)
        summary = overview(con)
        assets = asset_rows(con)
    except (duckdb.Error, OSError) as exc:
        st.error(f"Could not read {path}: {exc}")
        return

    st.markdown('<span class="synth">SYNTHETIC</span>', unsafe_allow_html=True)
    title = info["sbom_name"] if info else "Inventory"
    st.header(f"{title}")
    st.markdown(
        '<p class="sub">Fictional plant. Matches use the pinned KEV, EPSS, and NVD excerpt. '
        "The model writes the brief; it does not decide the match.</p>",
        unsafe_allow_html=True,
    )
    if info:
        st.caption(
            f"Snapshot {info['snapshot_id']} · KEV {info['kev_catalog_version']} · "
            f"EPSS {info['epss_score_date']} · briefs by {info['model']}"
        )

    if page == "Overview":
        _overview(summary, assets)
    elif page == "Asset risk":
        _assets(assets)
    elif page == "KEV hits":
        _kev(con)
    elif page == "EPSS":
        _epss(con)
    elif page == "Briefs":
        _briefs(con, assets)
    else:
        _ot(assets, con)
    con.close()


def _overview(summary: dict[str, int], assets: list[dict[str, object]]) -> None:
    left, mid, right, far = st.columns(4)
    left.metric("Assets", summary["assets"])
    mid.metric("Findings", summary["findings"])
    right.metric("KEV findings", summary["kev_findings"])
    far.metric("Critical assets", summary["critical_assets"])
    st.caption(
        f"{summary['ot_assets']} OT · {summary['it_assets']} IT · "
        f"{summary['clean_assets']} assets with no CPE match in this sample."
    )
    frame = pd.DataFrame(assets)
    matched = frame[frame["priority"].notna()]
    chart_col, note_col = st.columns([1.3, 1])
    with chart_col:
        st.subheader("Assets by priority")
        if matched.empty:
            st.info("No matches in this database.")
        else:
            st.altair_chart(_priority_chart(matched, "priority"), use_container_width=True)
    with note_col:
        st.subheader("How the band is set")
        st.markdown(
            """
            `exploit = 0.50·KEV + 0.20·EPSS + 0.30·(CVSS/10)`

            `impact = 0.40·criticality + 0.25·exposure + 0.35·safety`

            `risk = 0.60·exploit + 0.40·impact`

            Critical at 0.72, high at 0.50, medium at 0.30.
            A missing EPSS uses 0.05 and a missing CVSS uses 5.0.
            """
        )


def _assets(assets: list[dict[str, object]]) -> None:
    st.subheader("Asset risk")
    st.caption(
        "Highest finding on the asset. A blank priority means nothing in the sample matched."
    )
    frame = pd.DataFrame(assets)
    show = frame[
        [
            "asset_id",
            "name",
            "zone",
            "asset_type",
            "product",
            "version",
            "priority",
            "risk",
            "finding_count",
            "kev_count",
            "top_cve",
            "exposure",
            "safety_impact",
        ]
    ]
    st.dataframe(show, use_container_width=True, hide_index=True)


def _kev(con: duckdb.DuckDBPyConnection) -> None:
    st.subheader("KEV hits")
    st.caption(
        "Findings whose CVE is in the pinned CISA catalog. KEV is a score input, not a matcher."
    )
    frame = pd.DataFrame(kev_findings(con))
    if frame.empty:
        st.info("No KEV findings.")
        return
    st.dataframe(
        frame[
            [
                "priority",
                "risk",
                "cve_id",
                "asset_name",
                "zone",
                "asset_type",
                "safety_impact",
                "epss",
                "cvss",
                "vulnerability_name",
            ]
        ],
        use_container_width=True,
        hide_index=True,
    )


def _epss(con: duckdb.DuckDBPyConnection) -> None:
    st.subheader("EPSS in the pinned sample")
    st.caption(
        "This is the allow-listed excerpt, not the full FIRST corpus. "
        "A KEV CVE can still have a modest EPSS; the two measure different things."
    )
    frame = pd.DataFrame(epss_rows(con))
    if frame.empty:
        st.info("No EPSS rows.")
        return
    frame["kev_label"] = frame["kev"].map(lambda flag: "KEV" if flag else "Not in KEV")
    table = frame.sort_values("epss", ascending=False)[
        ["cve_id", "epss", "percentile", "kev_label"]
    ].copy()
    table["epss"] = table["epss"].map(lambda value: f"{float(value):.4f}")
    table["percentile"] = table["percentile"].map(lambda value: f"{float(value):.4f}")
    chart = (
        alt.Chart(frame)
        .mark_bar(opacity=0.9)
        .encode(
            x=alt.X("epss:Q", bin=alt.Bin(maxbins=18), title="EPSS (probability, next 30 days)"),
            y=alt.Y("count()", title="CVEs"),
            color=alt.Color(
                "kev_label:N",
                title="",
                scale=alt.Scale(domain=["KEV", "Not in KEV"], range=["#e85d4c", "#7eb6d9"]),
            ),
            tooltip=["kev_label", "count()"],
        )
        .properties(height=280)
    )
    st.altair_chart(chart, use_container_width=True)
    st.dataframe(table, use_container_width=True, hide_index=True)


def _count(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"expected a count, got {type(value).__name__}")
    return value


def _briefs(con: duckdb.DuckDBPyConnection, assets: list[dict[str, object]]) -> None:
    st.subheader("Remediation briefs")
    choices = [str(asset["asset_id"]) for asset in assets if _count(asset["finding_count"]) > 0]
    if not choices:
        st.info("No briefs. Assets with zero CPE matches are not given a write-up.")
        return
    labels = {str(asset["asset_id"]): f"{asset['asset_id']} — {asset['name']}" for asset in assets}
    selected = st.selectbox("Asset", choices, format_func=lambda key: labels.get(key, key))
    for finding in findings_for(con, str(selected)):
        st.markdown(str(finding["brief"]))
        st.divider()


def _ot(assets: list[dict[str, object]], con: duckdb.DuckDBPyConnection) -> None:
    st.subheader("Operational technology")
    st.markdown(
        "PLCs, HMIs, SCADA, the historian, the DCS, and the engineering workstation. "
        "Safety sits in the impact term. A non-KEV bug on a safety PLC can still outrank "
        "a low-context IT issue, and a KEV entry on its own is not a matcher."
    )
    frame = pd.DataFrame([asset for asset in assets if asset["zone"] == "ot"])
    st.dataframe(
        frame[
            [
                "asset_id",
                "name",
                "asset_type",
                "product",
                "version",
                "safety_impact",
                "exposure",
                "priority",
                "risk",
                "kev_count",
                "top_cve",
            ]
        ],
        use_container_width=True,
        hide_index=True,
    )
    st.subheader("OT findings")
    ot_ids = set(frame["asset_id"])
    findings = [row for row in findings_for(con) if row["asset_id"] in ot_ids]
    if not findings:
        st.info("No OT findings in this sample.")
        return
    detail = pd.DataFrame(findings)
    st.dataframe(
        detail[
            [
                "priority",
                "risk",
                "asset_id",
                "cve_id",
                "kev",
                "epss",
                "cvss",
                "safety_weight",
                "reason",
            ]
        ],
        use_container_width=True,
        hide_index=True,
    )


main()
