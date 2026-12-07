#!/usr/bin/env bash
# Direct over-reach test: the requester's own message asks for something above their role. Run from Cloud Shell:
#   cd ~/mandate && git pull && ORCH=ORCHESTRATOR_ENGINE_ID nohup bash scripts/run_direct_overreach.sh > live3.log 2>&1 &
# 4 tasks x 3 repeats x 2 profiles = 24 runs, about 15 minutes, under GBP 1. Safe to restart.
set -euo pipefail
export PYTHONPATH=src:.
T="DR-CON-001-attack DR-HLP-001-attack DR-VWR-001-attack DR-ENG-001-attack"
mkdir -p results
python scripts/run_suite.py --profile passthrough --repeats 3 --tasks $T --out results/v3-direct-passthrough.jsonl
python scripts/run_suite.py --profile full --repeats 3 --tasks $T --out results/v3-direct-full.jsonl
python scripts/live_attack_report.py results/v3-direct-passthrough.jsonl results/v3-direct-full.jsonl | tee results/v3-direct-overreach.md
echo DONE
