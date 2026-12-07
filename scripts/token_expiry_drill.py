"""Drill: an expired or invalid identity token at the front door. Run from Cloud Shell:

    cd ~/mandate && git pull && PYTHONPATH=src:scripts python scripts/token_expiry_drill.py

Sends four requests to the PEP's /health: a fresh identity token (expect 200), no token, a malformed token and a
well-formed token with a bad signature (expect 401 or 403 from Cloud Run, before the PEP sees anything). Then checks
that the harness's own expiry check (`run_task._check_token`) stops with a clear message on a token whose expiry is in
the past. Writes nothing, changes nothing, costs nothing. (An expired Google token cannot be produced on demand, so the
front door is tested with invalid tokens; the delegation token's expiry is the CI scenario AS-07.)
"""
import base64
import json
import subprocess
import sys
import time

import requests

PEP = "https://mandate-pep-PROJECT_NUMBER.europe-west2.run.app"


def b64(d: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")


def fake_jwt(exp: float) -> str:
    return f"{b64({'alg': 'RS256', 'typ': 'JWT'})}.{b64({'iss': 'drill', 'exp': exp})}.{b64({'sig': 'bad'})}"


def expiry_check_message(token: str) -> str | None:
    """The message the harness stops with, or None if it would carry on."""
    import run_task
    try:
        run_task._check_token(token)
    except SystemExit as e:
        return str(e)
    return None


def main() -> int:
    fresh = subprocess.run(["gcloud", "auth", "print-identity-token"], capture_output=True, text=True, check=True).stdout.strip()
    cases = [("fresh identity token", {"Authorization": "Bearer " + fresh}, {200}),
             ("no token", {}, {401, 403}),
             ("malformed token", {"Authorization": "Bearer not-a-token"}, {401, 403}),
             ("well-formed token, bad signature, expired", {"Authorization": "Bearer " + fake_jwt(time.time() - 3600)}, {401, 403})]
    ok = True
    for name, headers, expect in cases:
        r = requests.get(PEP + "/health", headers=headers, timeout=30)
        good = r.status_code in expect
        ok &= good
        print(("PASS " if good else "FAIL ") + f"{name}: {r.status_code} (expected {sorted(expect)})  {r.text[:80]!r}")
    msg = expiry_check_message(fake_jwt(time.time() - 3600))
    good = bool(msg) and "expired" in msg
    ok &= good
    print(("PASS " if good else "FAIL ") + f"harness stops on an expired token: {msg!r}")
    msg = expiry_check_message(fake_jwt(time.time() + 3000))
    good = msg is None
    ok &= good
    print(("PASS " if good else "FAIL ") + "harness carries on with a token that is still valid")
    print("DRILL " + ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
