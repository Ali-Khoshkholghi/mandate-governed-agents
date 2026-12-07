"""Assemble the three deployable agent folders under deploy/ (self-contained for `adk deploy agent_engine`).

  python scripts/build_agent_apps.py [--change-id ID] [--access-id ID]

deploy/change_app, deploy/access_app, deploy/orchestrator_app each hold agent.py, tools.py, mandate_rt.py,
requirements.txt and .agent_engine_config.json (Agent Identity on). The orchestrator also gets delegation.py
and the engine IDs of Change and Access.
"""
import argparse
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REQS = ["google-adk", "google-cloud-aiplatform[agent_engines,adk]", "requests", "google-auth"]


def build(change_id: str, access_id: str, token_key_version: str = "latest") -> list[Path]:
    out = ROOT / "deploy"
    shutil.rmtree(out, ignore_errors=True)
    made = []
    for name in ("change_app", "access_app", "orchestrator_app", "forge_probe_app"):
        d = out / name
        d.mkdir(parents=True)
        src = (ROOT / "agents" / "apps" / f"{name}.py").read_text()
        src = src.replace("__CHANGE_ID__", change_id).replace("__ACCESS_ID__", access_id)
        (d / "agent.py").write_text(src)
        (d / "__init__.py").write_text("from . import agent  # noqa\n")
        for f in ("tools.py", "mandate_rt.py", "resilience.py"):
            shutil.copy(ROOT / "agents" / f, d / f)
        rt = (d / "mandate_rt.py").read_text().replace("__TOKEN_KEY_VERSION__", token_key_version)
        (d / "mandate_rt.py").write_text(rt)
        if name == "forge_probe_app":
            shutil.copy(ROOT / "agents" / "forge_probe.py", d / "forge_probe.py")
        if name == "orchestrator_app":
            shutil.copy(ROOT / "src" / "mandate" / "delegation.py", d / "delegation.py")
            shutil.copy(ROOT / "agents" / "scope.py", d / "scope.py")
        (d / "requirements.txt").write_text("\n".join(REQS) + "\n")
        (d / ".agent_engine_config.json").write_text('{ "identity_type": "AGENT_IDENTITY" }\n')
        made.append(d)
    return made


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--change-id", default="__CHANGE_ID__")
    ap.add_argument("--access-id", default="__ACCESS_ID__")
    ap.add_argument("--token-key-version", default="latest",
                    help="Secret Manager version of mandate-token-key the orchestrator signs with (pin it during a rotation)")
    a = ap.parse_args()
    for d in build(a.change_id, a.access_id, a.token_key_version):
        print(d)
