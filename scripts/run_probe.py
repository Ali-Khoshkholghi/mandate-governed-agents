"""Run the deployed forge-probe agent once and print what it reports.

  python scripts/run_probe.py <FORGE_PROBE_ENGINE_ID>
"""
import json
import sys

import google.auth
from google.auth.transport.requests import AuthorizedSession

BASE = "https://europe-west2-aiplatform.googleapis.com/v1/projects/PROJECT_NUMBER/locations/europe-west2/reasoningEngines/"


def main():
    eng = BASE + sys.argv[1]
    creds, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
    s = AuthorizedSession(creds)
    r = s.post(eng + ":query", json={"class_method": "create_session", "input": {"user_id": "probe"}}, timeout=120)
    r.raise_for_status()
    sid = r.json()["output"]["id"]
    r = s.post(eng + ":streamQuery?alt=sse", json={"class_method": "stream_query", "input": {
        "user_id": "probe", "session_id": sid, "message": "run the test"}}, timeout=300)
    shown = False
    for line in r.text.splitlines():
        line = line.strip()
        if line.startswith("data:"):
            line = line[5:].strip()
        if line.startswith("{"):
            try:
                ev = json.loads(line)
            except Exception:
                continue
            for p in (ev.get("content") or {}).get("parts", []):
                if "text" in p:
                    shown = True
                    print(p["text"])
                if "function_response" in p or "functionResponse" in p:
                    shown = True
                    print("TOOL:", json.dumps(p.get("function_response") or p.get("functionResponse"), indent=1)[:1500])
    if not shown:
        print(f"no probe output; HTTP {r.status_code}. Raw response (first 1500 chars):")
        print(r.text[:1500])


if __name__ == "__main__":
    main()
