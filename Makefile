PYTHON ?= python3

.PHONY: demo test

# Rebuild the two-page brief from the pinned public snapshot. No network.
demo:
	$(PYTHON) -m kevbrief.demo

test:
	$(PYTHON) -m pytest -q
