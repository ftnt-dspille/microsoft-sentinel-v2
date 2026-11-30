# Test, seed and live targets for microsoft-sentinel-v2.
#   make test                                  offline pytest with a coverage gate (no workspace)
#   make seed                                  seeds SeedAuth_CL through the lab DCE/DCR and the incident, bookmark,
#                                              relation, comment and watchlist; writes scratch/seed.json
#                                              (needs SENTINEL_SUBSCRIPTION_ID, SENTINEL_RESOURCE_GROUP, SENTINEL_WORKSPACE,
#                                              SENTINEL_DCE_NAME, SENTINEL_DCR_NAME and the signed-in az CLI)
#   make live INSTANCE=<alias>                 live run on one box (instance is required)
#   make warm INSTANCE=<alias>                 warms the reference catalog copy the playbook compile reads
#   make ingestion INSTANCE=<alias>            regenerates playbooks/ingestion.yaml and compiles + pins playbooks/ingestion.json
#   make ingestion-live INSTANCE=<alias>       live proof of the ingestion playbooks (writes scratch/ingestion-live.json)
# Credentials stay in the box's configuration; an envrun file (LIVE_ENV) can carry the seed inputs.
#   make live INSTANCE=<alias> LIVE_ENV=~/path/to/.env.m365
#   PYFSR="-e /path/to/pyfsr" points the venv at a local pyfsr build that has the live harness.
# Setup: see README "Setting up a test environment".

VENV ?= .venv
PY ?= python3
PYTHON := $(VENV)/bin/python
PYFSR ?= pyfsr
COV_MIN ?= 80
INSTANCE ?=
LIVE_ENV ?=

ENVRUN := $(if $(LIVE_ENV),envrun $(LIVE_ENV) --,)

FSRPB ?= fsrpb
FW_PY ?= python3

.PHONY: setup test seed live warm ingestion ingestion-live

setup: $(VENV)/.installed

$(VENV)/.installed: requirements.txt
	$(PY) -m venv $(VENV)
	$(VENV)/bin/pip install -q -r requirements.txt pytest pytest-cov $(PYFSR)
	@touch $@

test: setup
	$(PYTHON) -m pytest -q tests --cov=. --cov-config=.coveragerc --cov-report=term --cov-fail-under=$(COV_MIN)

seed: setup
	$(ENVRUN) $(PYTHON) tools/seed_sentinel.py

live: setup
	@test -n "$(INSTANCE)" || { echo "usage: make live INSTANCE=<pyfsr-alias>" >&2; exit 2; }
	$(ENVRUN) $(PYTHON) -m pyfsr.connector_live --instance $(INSTANCE)

warm: setup
	@test -n "$(INSTANCE)" || { echo "usage: make warm INSTANCE=<pyfsr-alias>" >&2; exit 2; }
	mkdir -p .cache
	PYFSR_INSTANCE=$(INSTANCE) fsrpb warmup --db .cache/fsr_reference.db --label $(INSTANCE)

ingestion: setup
	@test -n "$(INSTANCE)" || { echo "usage: make ingestion INSTANCE=<pyfsr-alias>" >&2; exit 2; }
	$(FW_PY) tools/build_ingestion.py
	$(FSRPB) --db .cache/fsr_reference.db compile --instance $(INSTANCE) -o playbooks/ingestion.json playbooks/ingestion.yaml
	$(PYTHON) tools/pin_ingestion.py playbooks/ingestion.json

ingestion-live: setup
	@test -n "$(INSTANCE)" || { echo "usage: make ingestion-live INSTANCE=<pyfsr-alias>" >&2; exit 2; }
	$(ENVRUN) $(PYTHON) tools/ingestion_live.py --instance $(INSTANCE) all
