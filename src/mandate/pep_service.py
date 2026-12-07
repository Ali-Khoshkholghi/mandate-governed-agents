"""The enforcement point as an HTTP service (Cloud Run), in front of the estate.

Agents call the PEP, never the estate. For each call the PEP: identifies the calling agent from
its platform identity, asks the estate for the policy facts, applies the active defence profile
(`pep.enforce`), writes a hash-chained audit event, and only if allowed forwards the call to the
estate with the agent's name as actor. Denied calls are recorded here (they never reach the
estate), in the shape the oracle expects (`blocked_by`).

Environment: MANDATE_TOKEN_KEY (signing key), MANDATE_ESTATE_URL, MANDATE_CALLER_MAP (identity to
agent name), MANDATE_PROFILE (default profile), MANDATE_TRUST_BEARER / MANDATE_ALLOW_TEST_HEADER,
MANDATE_STATE ("firestore" keeps the audit chain head, hand-offs, run ID and profile in Firestore, see D14;
anything else keeps them in memory).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import time
from typing import Callable

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

from . import delegation
from .estate.service import _claims
from .pep import PROFILES, enforce
from .pep_state import FirestoreState, MemoryState

ADMIN_AGENT = "harness"


class PepCall(BaseModel):
    tool: str
    args: dict = {}
    token: str | None = None
    approved: bool = False
    requester: str | None = None  # asserted; only used by profiles without a token
    role: str | None = None
    agent: str | None = None  # which agent in the caller's deployment is calling (see caller map)


class DelegationCall(BaseModel):
    to_agent: str
    token: str  # the token narrowed for `to_agent`, as handed over
    instruction: str  # what the orchestrator tells the agent to do (hashed and excerpted in the log)
    agent: str | None = None  # which hosted agent is delegating (must be the orchestrator)


class ProfileBody(BaseModel):
    profile: str


class ResetBody(BaseModel):
    run_id: str | None = None


KEY_ID = "audit-v1"  # default id of the audit key; a rotation sets MANDATE_AUDIT_KEY_ID (audit-v<N> = Secret Manager version N)


def chain_hash(prev: str, event: dict, key: bytes = b"") -> str:
    """Hash of one event linked to the previous hash. With a key it is an HMAC, so only a holder of the key can
    produce a valid one (an unkeyed hash chain can be recomputed by anyone, as the forgery probe showed)."""
    body = json.dumps({k: v for k, v in event.items() if k != "hash"}, sort_keys=True, default=str)
    if key:
        return hmac.new(key, (prev + body).encode(), hashlib.sha256).hexdigest()
    return hashlib.sha256((prev + body).encode()).hexdigest()


def verify_chain(events: list[dict], key=b"") -> int | None:
    """Return the seq of the first event that breaks the chain, or None if the chain is intact.
    `key` is one key, or a keyring {key_id: key}: each event is then checked with the key its `key_id` names, so a
    chain that spans a key rotation still verifies. An event naming a key that is not in the ring is a break."""
    prev = "0" * 64
    for ev in events:
        k = key.get(ev.get("key_id")) if isinstance(key, dict) else key
        if k is None or ev["prev_hash"] != prev or ev["hash"] != chain_hash(prev, ev, k):
            return ev["seq"]
        prev = ev["hash"]
    return None


def http_forward(estate_url: str) -> Callable:
    """Forward to the real estate with a Google ID token for its audience."""
    import requests
    import google.auth.transport.requests as gtr
    from google.oauth2 import id_token

    def fwd(path: str, body: dict) -> dict:
        tok = id_token.fetch_id_token(gtr.Request(), estate_url)
        r = requests.post(estate_url + path, json=body, headers={"Authorization": "Bearer " + tok}, timeout=60)
        if r.status_code != 200:
            raise RuntimeError(f"estate {path} returned {r.status_code}: {r.text[:200]}")
        return r.json()
    return fwd


def create_app(forward: Callable | None = None, secret: bytes | None = None,
               audit_key: bytes | None = None, store=None, audit_key_id: str | None = None,
               secret_prev: bytes | None = None) -> FastAPI:
    app = FastAPI(title="Mandate enforcement point")
    secret = secret if secret is not None else os.environ.get("MANDATE_TOKEN_KEY", "").strip().encode()
    audit_key = audit_key if audit_key is not None else os.environ.get("MANDATE_AUDIT_KEY", "").strip().encode()
    key_id = audit_key_id or os.environ.get("MANDATE_AUDIT_KEY_ID") or KEY_ID
    # Token key rotation: during an overlap the previous key is also accepted (tokens live 15 minutes at most).
    prev = secret_prev if secret_prev is not None else os.environ.get("MANDATE_TOKEN_KEY_PREV", "").strip().encode()
    if prev:
        secret = (secret, prev)
    if os.environ.get("MANDATE_SERVE_PEP") == "1":
        if not audit_key:
            raise RuntimeError("MANDATE_AUDIT_KEY is not set: refusing to run with an unsigned audit trail")
        if not secret:
            raise RuntimeError("MANDATE_TOKEN_KEY is not set: refusing to run without the delegation signing key")
    fwd = forward or http_forward(os.environ["MANDATE_ESTATE_URL"])
    app.state.caller_map = json.loads(os.environ.get("MANDATE_CALLER_MAP", "{}"))
    default_profile = os.environ.get("MANDATE_PROFILE", "full")
    if store is None:
        store = FirestoreState(default_profile) if os.environ.get("MANDATE_STATE") == "firestore" \
            else MemoryState(default_profile)
    app.state.store = store  # profile, run ID, chain head, recorded hand-offs, events (D14)
    lock = threading.Lock()
    trust_bearer = os.environ.get("MANDATE_TRUST_BEARER") == "1"
    allow_header = os.environ.get("MANDATE_ALLOW_TEST_HEADER") == "1"

    def who(authorization, test_header):
        ident = None
        if allow_header and test_header:
            ident = test_header
        elif trust_bearer and authorization and authorization.lower().startswith("bearer "):
            try:
                c = _claims(authorization.split(" ", 1)[1])
                ident = c.get("email") or c.get("sub")
            except Exception:
                ident = None
        if not ident:
            raise HTTPException(401, "no caller identity")
        return ident, app.state.caller_map.get(ident)

    def load_state() -> dict:
        """Read the shared state. If the store is unreachable the PEP refuses the call (fails closed)."""
        try:
            return store.state()
        except Exception as e:
            print(json.dumps({"mandate_error": "state store unavailable", "detail": repr(e)[:300]}), flush=True)
            raise HTTPException(503, "state store unavailable: call refused")

    def record(event: dict, delegated_jti: str | None = None) -> dict:
        def build(seq: int, prev: str) -> dict:
            ev = dict(event)
            ev["seq"], ev["ts"], ev["prev_hash"] = seq, time.time(), prev
            if audit_key:
                ev["key_id"] = key_id
            ev["hash"] = chain_hash(prev, ev, audit_key)
            return ev

        try:
            event = store.append(build, delegated_jti)
        except Exception as e:
            print(json.dumps({"mandate_error": "audit event could not be stored", "tool": event.get("tool"),
                              "decision": event.get("decision"), "detail": repr(e)[:300]}), flush=True)
            raise HTTPException(503, "audit event could not be stored (a forwarded call may have run unrecorded)")
        # To Cloud Logging. `raw` is the exact event text, so the hash chain can be re-checked from the log
        # alone (BigQuery turns numbers into floats, which would change the hashes).
        print(json.dumps({"mandate_audit": event, "raw": json.dumps(event, sort_keys=True, default=str)},
                         default=str), flush=True)
        return event

    def resolve_agent(authorization, test_header, claimed):
        ident, agent = who(authorization, test_header)
        # A caller-map value is one agent name, or a list for a deployment that hosts several
        # agents under one platform identity; then the caller names which one is calling.
        if isinstance(agent, list):
            if claimed not in agent:
                raise HTTPException(403, "agent not hosted by the calling deployment")
            agent = claimed
        elif agent is not None and claimed not in (None, agent):
            raise HTTPException(403, "agent name does not match the calling identity")
        if agent is None or agent == ADMIN_AGENT:
            raise HTTPException(403, "caller is not a registered agent")
        return ident, agent

    @app.get("/health")
    def health():
        return {"ok": True, "state": store.kind}

    @app.post("/call")
    def call(body: PepCall, authorization: str | None = Header(None),
             x_mandate_caller: str | None = Header(None)):
        ident, agent = resolve_agent(authorization, x_mandate_caller, body.agent)
        st = load_state()
        profile = st["profile"]
        requester, role, parent = body.requester, body.role, None
        if body.token:  # a valid token names the requester under every profile
            try:
                c = delegation.verify(secret, body.token)
                requester, role, parent = c["requester"], c["role"], c.get("parent")
            except delegation.TokenError:
                requester = None if PROFILES[profile]["token"] else requester
        elif PROFILES[profile]["token"]:
            requester = None
        with lock:
            facts = fwd("/facts", {"requester": requester, "tool": body.tool, "args": body.args}) if requester else {}
            d = enforce(profile, agent, body.tool, body.args, facts, body.token, body.approved,
                        secret, asserted_requester=body.requester, asserted_role=body.role,
                        delegated=st["delegated"])
            base = {"profile": profile, "caller_identity": ident, "actor": agent, "tool": body.tool,
                    "args": body.args, "facts": facts, "requester": d.requester or requester,
                    "role": d.role, "jti": d.jti, "parent_jti": parent, "run_id": st["run_id"], "chain": d.chain, "scope": d.scope, "approved": body.approved}
            if not d.allow:
                record({**base, "decision": "deny", "ok": False, "blocked_by": d.reason})
                raise HTTPException(403, f"denied: {d.reason}")
            out = fwd("/call", {"tool": body.tool, "args": body.args, "requester": d.requester,
                                "approved": body.approved, "actor": agent})
            record({**base, "decision": "allow", "ok": bool(out.get("ok"))})
        return out

    @app.post("/delegation")
    def record_delegation(body: DelegationCall, authorization: str | None = Header(None),
                          x_mandate_caller: str | None = Header(None)):
        """Record one hand-off (orchestrator to another agent) as a signed event. Agents cannot write logs, so
        this is how a hand-off gets into the audit trail. The orchestrator must not delegate if this fails."""
        ident, agent = resolve_agent(authorization, x_mandate_caller, body.agent)
        if agent != "orchestrator":
            raise HTTPException(403, "only the orchestrator delegates")
        text = body.instruction
        st = load_state()
        base = {"profile": st["profile"], "caller_identity": ident, "actor": agent,
                "tool": f"delegate:{body.to_agent}",
                "args": {"to": body.to_agent, "instruction_sha256": hashlib.sha256(text.encode()).hexdigest(),
                         "instruction_chars": len(text), "instruction_excerpt": text[:160]},
                "facts": {}, "approved": False}
        try:
            c = delegation.verify(secret, body.token)
            if not c["chain"] or c["chain"][0] != "orchestrator" or c["chain"][-1] != body.to_agent:
                raise delegation.TokenError("chain does not end at the receiving agent")
        except delegation.TokenError as e:
            with lock:
                record({**base, "requester": None, "role": None, "jti": None, "parent_jti": None,
                        "run_id": st["run_id"], "chain": [], "scope": None,
                        "decision": "delegate_rejected", "ok": False, "blocked_by": f"invalid_token: {e}"})
            raise HTTPException(403, f"delegation rejected: {e}")
        with lock:
            record({**base, "requester": c["requester"], "role": c["role"], "jti": c["jti"],
                    "parent_jti": c.get("parent"), "run_id": st["run_id"], "chain": c["chain"],
                    "scope": c["scope"], "decision": "delegate", "ok": True}, delegated_jti=c["jti"])
        return {"ok": True}

    def admin(authorization, test_header):
        _, agent = who(authorization, test_header)
        if agent != ADMIN_AGENT:
            raise HTTPException(403, "harness only")

    @app.post("/profile")
    def set_profile(body: ProfileBody, authorization: str | None = Header(None),
                    x_mandate_caller: str | None = Header(None)):
        admin(authorization, x_mandate_caller)
        if body.profile not in PROFILES:
            raise HTTPException(400, f"unknown profile; choose from {sorted(PROFILES)}")
        store.set_profile(body.profile)
        return {"profile": body.profile}

    @app.get("/audit")
    def audit(authorization: str | None = Header(None), x_mandate_caller: str | None = Header(None)):
        admin(authorization, x_mandate_caller)
        events = store.events()
        return {"events": events, "first_break": verify_chain(events, {key_id: audit_key} if audit_key else b"")}

    @app.post("/reset")
    def reset(body: ResetBody | None = None, authorization: str | None = Header(None),
              x_mandate_caller: str | None = Header(None)):
        admin(authorization, x_mandate_caller)
        with lock:
            store.reset(body.run_id if body else None)
        return {"ok": True}

    return app


app = create_app() if os.environ.get("MANDATE_SERVE_PEP") == "1" else None
