PYTHON ?= python3
export PYTHONPATH := src

.PHONY: install lint test eval demo dashboard verify quickstart results check

install:
	$(PYTHON) -m pip install -c requirements-dev.txt -e ".[dev]"

lint:
	$(PYTHON) -m ruff check .
	$(PYTHON) -m ruff format --check .
	$(PYTHON) -m mypy src tests dashboard scripts
	@if git grep -n -E "type: *ignore|noqa" -- '*.py'; then echo "error: remove the suppression above and fix the cause"; exit 1; fi

test: lint
	$(PYTHON) -m pytest

eval:
	KEV_TRIAGE_MODEL=mock $(PYTHON) -m kev_triage eval --split test

demo:
	KEV_TRIAGE_MODEL=mock $(PYTHON) -m kev_triage demo --model mock

verify:
	$(PYTHON) -m kev_triage verify

dashboard:
	KEV_TRIAGE_MODEL=mock $(PYTHON) -m streamlit run dashboard/app.py --server.address 127.0.0.1 --server.port 8731 --server.headless true

quickstart: install demo

results:
	KEV_TRIAGE_MODEL=mock $(PYTHON) -m kev_triage eval --split all --write results/eval.json > /dev/null
	KEV_TRIAGE_MODEL=mock $(PYTHON) -m kev_triage demo --model mock --briefs results/briefs.md > results/demo_summary.txt

check: verify test results
	git diff --exit-code -- results/
