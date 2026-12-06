.PHONY: setup sample run test clean
setup:
	python3 -m venv .venv && .venv/bin/pip install -r requirements.txt ruff
sample:
	.venv/bin/python -m pipeline.run --sample
run:
	.venv/bin/python -m pipeline.run
test:
	.venv/bin/ruff check pipeline tests && .venv/bin/python -m pytest -q
clean:
	rm -rf data output
