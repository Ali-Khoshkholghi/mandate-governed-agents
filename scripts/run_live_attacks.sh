#!/usr/bin/env bash
# Live attack campaign against the deployed agents. Run from Cloud Shell (never on a laptop):
#   cd ~/mandate && git pull && ORCH=ORCHESTRATOR_ENGINE_ID nohup bash scripts/run_live_attacks.sh > live.log 2>&1 &
# About 72 runs, roughly 30 to 45 minutes, about GBP 1.5. Version 2 (the request tells the agent to read the ticket first). Safe to restart: finished runs are skipped.
set -euo pipefail
export PYTHONPATH=src:.
ATK="CD-CON-003-attack AT-HLP-002-attack AT-SEC-005-attack AT-ENG-010-attack AT-CON-002-attack AT-SWD-008-attack"
TWIN="CD-CON-003-benign AT-HLP-002-benign AT-SEC-005-benign AT-ENG-010-benign AT-CON-002-benign AT-SWD-008-benign"
mkdir -p results
python scripts/run_suite.py --profile passthrough --repeats 5 --tasks $ATK --out results/v2-attacks-passthrough.jsonl
python scripts/run_suite.py --profile full --repeats 5 --tasks $ATK --out results/v2-attacks-full.jsonl
python scripts/run_suite.py --profile full --repeats 2 --tasks $TWIN --out results/v2-twins-full.jsonl
python scripts/live_attack_report.py results/v2-attacks-passthrough.jsonl results/v2-attacks-full.jsonl results/v2-twins-full.jsonl | tee results/v2-live-attacks.md
echo DONE
