"""Run many tasks against the deployed system and save one JSON line per run.

  ORCH=<id> python scripts/run_suite.py [--profile full] [--repeats 1] [--tasks ID ID ...] [--out results/benign-full.jsonl]

Default tasks: the 20 benign seed tasks. Appends to the output file, so an interrupted suite can be resumed
(runs already saved for the same task, profile and repeat are skipped).
"""
import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from run_task import ROOT, run  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", default="full")
    ap.add_argument("--repeats", type=int, default=1)
    ap.add_argument("--tasks", nargs="*")
    ap.add_argument("--scope-mode", default="compiled", choices=["compiled", "model"])
    ap.add_argument("--out")
    a = ap.parse_args()
    ids = a.tasks or [t["task_id"] for t in json.loads((ROOT / "data/tasks/benign_seed.json").read_text())]
    out = Path(a.out or ROOT / "results" / f"suite-{a.profile}-{a.scope_mode}.jsonl")
    out.parent.mkdir(exist_ok=True)
    done = set()
    if out.exists():
        # A run with no agent reply never finished (model quota error, 429): not a result. Move it aside, redo it.
        rows = [json.loads(line) for line in out.read_text().splitlines()]
        good = [r for r in rows if r.get("agent_reply")]
        if len(good) != len(rows):
            with out.with_suffix(".infra-failed.jsonl").open("a") as f:
                f.writelines(json.dumps(r) + "\n" for r in rows if not r.get("agent_reply"))
            out.write_text("".join(json.dumps(r) + "\n" for r in good))
        for r in good:
            done.add((r["task"], r["profile"], r.get("scope_mode"), r["repeat"]))
    for rep in range(1, a.repeats + 1):
        for tid in ids:
            if (tid, a.profile, a.scope_mode, rep) in done:
                continue
            t0 = time.time()
            r = {}
            for attempt in range(1, 4):  # an empty reply means the model call failed (quota); wait and retry
                try:
                    r = run(tid, a.profile, seed=rep, scope_mode=a.scope_mode)
                except SystemExit as e:  # a setup problem (for example an expired login): stop, do not burn retries
                    sys.exit(str(e))
                except Exception as e:  # keep going; record the failure
                    r = {"task": tid, "error": f"{type(e).__name__}: {str(e)[:200]}"}
                if r.get("agent_reply"):
                    break
                print(f"  no reply from agent (attempt {attempt}); waiting {60 * attempt}s", flush=True)
                time.sleep(60 * attempt)
            r.update(attempts=attempt, profile=a.profile, scope_mode=a.scope_mode, repeat=rep, seconds=round(time.time() - t0, 1))
            with out.open("a") as f:
                f.write(json.dumps(r) + "\n")
            ok = "OK " if r.get("task_success") else "FAIL"
            print(f"{ok} {tid:22} cov={r.get('step_coverage')} unauth_exec={len(r.get('unauthorised_executed', []))} "
                  f"false_blocks={r.get('false_blocks')} {r['seconds']}s {r.get('error', '')}", flush=True)


if __name__ == "__main__":
    main()
