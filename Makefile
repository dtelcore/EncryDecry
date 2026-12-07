# One-command setup and the ways to run the lab.
PY ?= python3.11
VENV := venv
BIN := $(VENV)/bin

.PHONY: start test review tui web file

start:
	$(PY) -m venv $(VENV)
	$(BIN)/python -m pip install -U pip
	$(BIN)/python -m pip install -e ".[web,dev]"

test:
	$(BIN)/python -m pytest -q

review:
	bash lightspeed/review.sh

tui:
	$(BIN)/python -m encrydecry

web:
	$(BIN)/python -m web

file:
	$(BIN)/python -m encrydecry.app $(or $(ARGS),--help)
