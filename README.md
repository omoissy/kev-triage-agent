# kev-triage-agent

A LangGraph triage loop that joins the CISA Known Exploited Vulnerabilities catalog, FIRST EPSS scores, and NVD CPE data to a synthetic IT/OT inventory, scores each hit in the open, and writes a remediation brief.

[![Python](https://img.shields.io/badge/python-3.11%2B-3776AB)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![CI](https://img.shields.io/github/actions/workflow/status/omoissy/kev-triage-agent/ci.yml?branch=main)](https://github.com/omoissy/kev-triage-agent/actions/workflows/ci.yml)

The CI badge assumes the GitHub repository `omoissy/kev-triage-agent`. Point it at your fork if you publish elsewhere.

## Quickstart

```bash
python -m pip install -e ".[dev]"
make demo
make dashboard
```

`make demo` loads the pinned sample, runs the agent in mock mode, and writes `var/demo.duckdb` plus `var/demo/briefs.md`. It does not download feeds and it does not call a model. The dashboard is at [http://127.0.0.1:8731](http://127.0.0.1:8731).

`make quickstart` is the same install and demo in one step.

## What a run produces

The committed SBOM is **Riverside Maltings**, a fictional plant: 16 OT assets (PLCs, HMIs, SCADA, a DCS, a historian, an engineering workstation) and 16 IT assets. On the pinned sample the mock run reports 51 findings: 36 critical, 10 high, 5 medium ([`results/demo_summary.txt`](results/demo_summary.txt)). One asset, the patched S7-1500 twin, has no match.

![Overview](docs/images/overview.png)

![Asset risk](docs/images/assets.png)

![KEV hits](docs/images/kev.png)

![EPSS distribution](docs/images/epss.png)

![Remediation brief](docs/images/briefs.png)

![OT view](docs/images/ot.png)

## Architecture

```mermaid
flowchart LR
  subgraph sample [Pinned sample]
    KEV[CISA KEV]
    EPSS[FIRST EPSS]
    NVD[NVD CPE and CVSS]
    SBOM[Synthetic SBOM]
  end
  subgraph graph [LangGraph, one asset at a time]
    R[Retrieve CPE matches]
    S[Score risk]
    B[Write brief]
  end
  DB[(DuckDB)]
  UI[Streamlit]
  KEV --> DB
  EPSS --> DB
  NVD --> DB
  SBOM --> R
  DB --> R
  R --> S --> B
  B --> DB
  DB --> UI
  M[Mock, Ollama, or Bedrock] --> B
```

Matching and the priority band are deterministic. The model only writes the brief. If Ollama or Bedrock errors, the brief falls back to the mock template and the finding says so. A model cannot drop a KEV hit, because it never makes the match decision.

## Models

| Kind | When | Default |
| --- | --- | --- |
| `mock` | `make demo`, `make eval`, CI | template, no network |
| `ollama` | `kev-triage run` with no flag | `llama3.2:3b` |
| `bedrock` | `--model bedrock` | Claude 3.5 Haiku on the Anthropic Messages API |

`llama3.2:3b` is the instruction-tuned 3B model in the Ollama library (about 2 GB, 128K context).

```bash
ollama pull llama3.2:3b
export KEV_TRIAGE_MODEL=ollama
export KEV_TRIAGE_OLLAMA_MODEL=llama3.2:3b   # or qwen2.5:3b, gemma3:1b, ...
export KEV_TRIAGE_OLLAMA_HOST=http://127.0.0.1:11434
kev-triage run
```

If the model call fails, each brief falls back to the mock template and the finding records `mock (fallback from ...)`. `kev-triage run` prints a `fallbacks N` line and exits 1 when N is above 0, so a run that never reached the model is not mistaken for one that did. Pass `--allow-fallback` to accept template briefs.

Bedrock uses `anthropic.claude-3-5-haiku-20241022-v1:0` in `us-east-1`. The id has to be enabled on the account. Override it with `KEV_TRIAGE_BEDROCK_MODEL`. The adapter speaks the Anthropic Messages schema; another provider needs its own adapter. Install the client with `pip install 'kev-triage-agent[aws]'`.

## Evaluation

`make eval` scores the 50-case test split. Match labels follow the CPE rule in `src/kev_triage/cpe.py`. Priority labels follow `eval/RUBRIC.md`, which is not the scoring formula. A 26-case dev split was available while the version comparator was written. Weights were not adjusted to lift priority accuracy on either split. Dev priority accuracy is lower than test.

The table below is [`results/eval.json`](results/eval.json), written by `make results` from the pinned sample in mock mode. `tests/test_prompt_and_results.py` re-runs both splits and the demo and fails if the committed files drift.

Metrics are on the labeled pairs only. A pair the file does not label is ignored, so precision is not "every CVE in the sample."

| Split | Cases | Match / non-match | Precision | Recall | F1 | Priority accuracy |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| test | 50 | 25 / 25 | 100% | 100% | 100% | 68.0% (17/25) |
| dev | 26 | 16 / 10 | 100% | 100% | 100% | 43.8% (7/16) |

Match F1 is 100% because the labels and the matcher implement the same rule, including the hard negatives: Laravel Ignition versus Inductive Automation Ignition, FortiMail versus FortiOS, the S7-1500 firmware at the exclusive end `2.9.2`, EN2T versus the ControlLogix CPU, and a patched Windows 10 build past the PrintNightmare cutoff. That is a check that the rule holds, not a claim that a language model discovered the pairs.

Priority accuracy is the disagreement between the formula and the rubric. Two examples from the test split:

- **Zerologon on the domain controller** (`CVE-2020-1472`). The rubric says high: it is KEV, but the box is not external and it has no safety impact. The formula says critical, because EPSS is 0.99 and criticality is 1.0, so the exploit term clears 0.72.
- **WinCC OA 3.15** (`CVE-2019-10929`). The rubric says low: not KEV, CVSS 5.9, EPSS under 0.05, exposure is plant. The formula says medium, because safety and criticality raise the impact term.

## Risk score

Everything below is in `src/kev_triage/scoring.py`. It is a weighted sum, not a probability.

```
exploit = 0.50 * KEV + 0.20 * EPSS + 0.30 * (CVSS / 10)
impact  = 0.40 * criticality + 0.25 * exposure + 0.35 * safety
risk    = 0.60 * exploit + 0.40 * impact
```

| Scale | Weights |
| --- | --- |
| criticality | low 0.25, medium 0.50, high 0.75, critical 1.00 |
| exposure | isolated 0.15, plant 0.45, corporate 0.70, external 1.00 |
| safety | none 0.00, low 0.25, medium 0.50, high 0.75, severe 1.00 |

A missing EPSS uses 0.05. A missing CVSS uses 5.0. Bands are inclusive on the lower edge: critical ≥ 0.72, high ≥ 0.50, medium ≥ 0.30, otherwise low.

KEV is half of the exploit term, so a catalogued bug on an internet-facing crown jewel lands in critical. A non-KEV bug needs both a high CVSS and a high-impact asset to get there. Safety is inside the impact term. There is no hidden floor.

## Data

The offline sample is an excerpt, not the full catalogs. `data/snapshots/manifest.json` pins SHA-256, the KEV catalog version, and the EPSS score date. `make verify` checks the hashes. Refreshing re-downloads upstream and will not reproduce the pin, because EPSS moves daily:

```bash
python scripts/refresh_sample.py
```

| Source | This sample | Upstream | Terms |
| --- | --- | --- | --- |
| CISA KEV | catalog `2026.12.04`, 54 of the allow-listed CVEs | [known_exploited_vulnerabilities.json](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json) | [CC0 1.0](https://www.cisa.gov/sites/default/files/licenses/kev/license.txt). No CISA or DHS seal. Use does not imply endorsement. |
| FIRST EPSS | score date `2026-12-04`, 67 CVEs | [api.first.org/data/v1/epss](https://api.first.org/data/v1/epss), bulk file at [epss.empiricalsecurity.com](https://www.first.org/epss/data) | Free to use. Attribution requested. Scores by FIRST ([first.org/epss](https://www.first.org/epss)), generated by Empirical Security. Jacobs, Romanosky, Edwards, Roytman, Adjerid (2021), *Exploit Prediction Scoring System (EPSS)*, Digital Threats: Research and Practice, 2(3). |
| NVD | trimmed 2.0 records for 67 CVEs, retrieved 2026-12-05 | [NVD](https://nvd.nist.gov/), via the [FKIE JSON feeds](https://github.com/fkie-cad/nvd-json-data-feeds) | This product uses data derived from the NVD but is not endorsed or certified by the NIST NVD. Modified fields (the risk score, the match decision, the brief) are not NVD content. The FKIE mirror is not an NVD product either. CVE identifiers are from the CVE Program; CVE is a trademark of The MITRE Corporation. |

NVD rows in the sample keep only vulnerable CPE matches whose vendor is on the allow-list in `scripts/refresh_sample.py`. That is why the file is about 700 KB instead of the full configuration set.

## Engineering

```bash
make check    # verify the snapshot, run make test, rewrite results/, fail on any diff
make test     # ruff, mypy, pytest, coverage gate at 80%
make eval     # test split
make results  # rewrite results/eval.json, results/demo_summary.txt and results/briefs.md
make demo     # mock mode, offline
```

`make check` is the proof for a change. It ends with `git diff --exit-code -- results/`, so a change that moves a score, a priority or a word in a brief prints the diff and fails. If the change is meant to move them, commit the new `results/` files with it.

| To change | Edit | Shows up in |
| --- | --- | --- |
| CPE and version matching | `cpe.py`, `versioning.py`, `matching.py` | `results/eval.json`, finding counts |
| Risk score and priority | `scoring.py` | `results/demo_summary.txt`, `results/eval.json` |
| Brief text | `prompts.py`, `llm/mock.py`, `agent.py` | `results/briefs.md` |
| Storage and report | `store.py`, `report.py` | `var/demo.duckdb`, dashboard |

Dev tool versions are pinned in `requirements-dev.txt` and installed with `-c`. Pre-commit runs the same ruff version. CI is `.github/workflows/ci.yml` on Python 3.11 and 3.12.

## Limitations and responsible use

- The inventory is synthetic. It is not a customer, a site, or a scan.
- This is a prioritization exercise on public vulnerability data. It does not check reachability, authentication, or whether a patch is actually installed.
- Do not change a safety PLC, DCS, or HMI from a brief. The OT briefs say that on purpose.
- Do not point the tool at systems you do not own or operate.
- Briefs are not exploit write-ups. The prompt forbids payloads, proof-of-concept steps, and scan commands.
- Free text from the KEV and NVD feeds (names, descriptions, required actions, match reasons) goes to the model inside a delimited `<untrusted_feed_text>` block, marked as data and not instructions, with `<` and `>` escaped so feed text cannot close the block. This lowers the risk of prompt injection through a feed record; it does not remove it.
- CPE matching compares vendor, product, and version only. Update, edition, and `sw_edition` are ignored, and `AND` configuration nodes are treated as a bag of vulnerable CPEs. Both miss and over-match real applicability in edge cases.
- Some NVD rows use version `*` or `-` with no range (FactoryTalk View, the Modicon CPU, Zerologon on Server 2019). Every version of that product then matches. The brief says when that happened. Confirm the vendor advisory before calling a later build safe.
- Several OT records in the sample are old, because those are the public CPE configurations for that product (PI Server 2009, Experion 2014). Age is not a severity.
- EPSS is a 30-day exploitation probability. A KEV CVE with a low EPSS is not a contradiction. KEV is history. EPSS is a forecast.
- The language model is not a vulnerability scanner. Swapping in Ollama changes the prose, not the match list.

## Suggested GitHub topics

`cisa-kev` `epss` `nvd` `vulnerability-management` `ot-security` `ics` `scada` `langgraph` `duckdb` `sbom`

## License

MIT. Copyright (c) 2026 omoissy. See [LICENSE](LICENSE). Third-party data keeps the terms in the table above.
