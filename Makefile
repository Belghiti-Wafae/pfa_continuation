check:
	python -m src.check_all --offline

check-full:
	python -m src.check_all

check-demo:
	python -m src.check_all --demo

check-final:
	python -m src.report_results
	python -m src.check_all --final

test:
	python -m pytest -q

results:
	python -m src.report_results

freeze:
	scripts/freeze.sh

final-runs:
	scripts/final_runs.sh

.PHONY: check check-full check-demo check-final test results freeze final-runs
