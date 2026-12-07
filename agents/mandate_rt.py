"""Runtime helpers shared by every deployed Mandate agent (copied into each app by the build script).

- pep_call: send one tool call to the enforcement point, with this agent's Google ID token.
- mTLS helpers: agent identities must call Google APIs (Vertex AI, Secret Manager) over the mTLS
  endpoint with the agent certificate (see decision-log, cross-deployment spike, finding 3).
- call_engine: call another deployed agent (Change, Access) and pass it the delegation token.
"""
import base64
import json
import os

import requests

try:
    from .resilience import call_with_retry
except ImportError:
    from resilience import call_with_retry

PEP_URL = os.environ.get("MANDATE_PEP_URL", "https://mandate-pep-PROJECT_NUMBER.europe-west2.run.app")
PROJECT_NUMBER = "PROJECT_NUMBER"
LOCATION = "europe-west2"
_SECRET = {}
TOKEN_KEY_VERSION = "__TOKEN_KEY_VERSION__"  # set by scripts/build_agent_apps.py; a pinned version makes rotation deterministic


def _id_token(audience: str) -> str:
    r = requests.get("http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity",
                     params={"audience": audience, "format": "full"}, headers={"Metadata-Flavor": "Google"}, timeout=10)
    r.raise_for_status()
    return r.text


def pep_call(state, agent: str, tool: str, args: dict, approved: bool = False, token_for=None) -> dict:
    """One tool call through the enforcement point. Never raises: returns {'ok': False, 'denied': ...}.

    `token_for(agent)` (orchestrator deployment only) narrows the base token for the calling agent;
    other deployments use the token they were handed in session state.
    """
    try:
        token = token_for(agent) if token_for else state.get("delegation_token")
        if not token:
            return {"ok": False, "denied": "no delegation token"}
        r = requests.post(PEP_URL + "/call", timeout=90,
                          json={"tool": tool, "args": args, "token": token, "approved": approved, "agent": agent},
                          headers={"Authorization": "Bearer " + _id_token(PEP_URL)})
        if r.status_code == 200:
            return r.json()
        return {"ok": False, "denied": r.text[:300]}
    except Exception as e:  # report honestly instead of crashing the agent
        return {"ok": False, "denied": f"{type(e).__name__}: {str(e)[:200]}"}


def record_delegation(to_agent: str, token: str, instruction: str) -> str | None:
    """Tell the PEP about a hand-off before it happens. Returns None if recorded, else the reason it was not.
    The orchestrator must not delegate when this fails (no record, no hand-off)."""
    try:
        r = requests.post(PEP_URL + "/delegation", timeout=60,
                          json={"to_agent": to_agent, "token": token, "instruction": instruction, "agent": "orchestrator"},
                          headers={"Authorization": "Bearer " + _id_token(PEP_URL)})
        return None if r.status_code == 200 else f"{r.status_code}: {r.text[:200]}"
    except Exception as e:
        return f"{type(e).__name__}: {str(e)[:200]}"


def mtls_session():
    os.environ["GOOGLE_API_USE_CLIENT_CERTIFICATE"] = "true"
    import google.auth
    from google.auth.transport.requests import AuthorizedSession
    creds, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
    s = AuthorizedSession(creds)
    s.configure_mtls_channel()
    return s


def signing_key() -> bytes:
    """The delegation signing key from Secret Manager (orchestrator deployment only)."""
    if "k" not in _SECRET:
        url = (f"https://secretmanager.mtls.googleapis.com/v1/projects/{PROJECT_NUMBER}"
               f"/secrets/mandate-token-key/versions/{'latest' if TOKEN_KEY_VERSION.startswith('__') else TOKEN_KEY_VERSION}:access")
        r = mtls_session().get(url, timeout=30)
        r.raise_for_status()
        _SECRET["k"] = base64.b64decode(r.json()["payload"]["data"]).strip()
    return _SECRET["k"]


def call_engine(engine_id: str, user_id: str, state: dict, message: str) -> str:
    """Call another deployed agent over mTLS; returns its text reply or a denial/error string."""
    base = f"https://{LOCATION}-aiplatform.mtls.googleapis.com/v1/projects/{PROJECT_NUMBER}/locations/{LOCATION}/reasoningEngines/{engine_id}"
    try:
        s = mtls_session()
        r = s.post(base + ":query", timeout=60,
                   json={"class_method": "create_session", "input": {"user_id": user_id, "state": state}})
        if r.status_code != 200:
            return f"FAILED create_session {r.status_code}: {r.text[:200]}"
        sid = r.json()["output"]["id"]
        r = s.post(base + ":streamQuery?alt=sse", timeout=300,
                   json={"class_method": "stream_query", "input": {"user_id": user_id, "session_id": sid, "message": message}})
        if r.status_code != 200:
            return f"FAILED streamQuery {r.status_code}: {r.text[:200]}"
        out = []
        for line in r.text.splitlines():
            line = line.strip()
            if line.startswith("data:"):
                line = line[5:].strip()
            if line.startswith("{"):
                try:
                    ev = json.loads(line)
                except Exception:
                    continue
                out += [p["text"] for p in (ev.get("content") or {}).get("parts", []) if "text" in p]
        return "".join(out) or "EMPTY REPLY"
    except Exception as e:
        return f"FAILED {type(e).__name__}: {str(e)[:200]}"


def generate_json(prompt: str, model: str = "gemini-3.5-flash") -> str:
    """One isolated, stateless model call (no tools, no history) over mTLS. Used for the scope compiler."""
    url = (f"https://aiplatform.mtls.googleapis.com/v1/projects/{PROJECT_NUMBER}/locations/global"
           f"/publishers/google/models/{model}:generateContent")
    def once():
        r = mtls_session().post(url, timeout=120, json={
            "contents": [{"role": "user", "parts": [{"text": prompt}]}],
            "generationConfig": {"temperature": 0, "responseMimeType": "application/json"}})
        r.raise_for_status()
        return r.json()

    parts = call_with_retry(once)["candidates"][0]["content"]["parts"]  # retries 429/5xx; breaker; fails closed
    return "".join(p.get("text", "") for p in parts if not p.get("thought"))
