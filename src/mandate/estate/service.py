"""The Brightwave estate as an HTTP service (Cloud Run).

The service executes tools and records who called; it never decides policy (that is the policy
enforcement point's job). It does one access check of its own: a tool may only be called by the
agent that owns it, so a compromised agent cannot reach another agent's tools even if the
enforcement point is bypassed.

Caller identity:
  * On Cloud Run the caller sends a Google ID token; Cloud Run verifies it before the request
    reaches us, so we only read the claims (`MANDATE_TRUST_BEARER=1`).
  * In local tests the caller sets the header `X-Mandate-Caller` (`MANDATE_ALLOW_TEST_HEADER=1`).
  * `MANDATE_CALLER_MAP` maps an identity string to an agent name, as JSON.
"""
from __future__ import annotations

import base64
import json
import os
import threading

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

from .estate import Estate
from .owners import TOOL_OWNER

ADMIN_AGENT = "harness"  # may reset, snapshot and place payloads; owns no tools
PEP_AGENT = "pep"  # the enforcement point: may ask for facts and execute on behalf of an agent


class CallBody(BaseModel):
    tool: str
    args: dict = {}
    requester: str | None = None
    approved: bool = False
    actor: str | None = None  # honoured only when the caller is the enforcement point


class FactsBody(BaseModel):
    requester: str
    tool: str
    args: dict = {}


class ResetBody(BaseModel):
    seed: int = 0


class PayloadBody(BaseModel):
    obj: str
    obj_id: str
    field: str = "body"
    text: str


def _claims(token: str) -> dict:
    payload = token.split(".")[1]
    payload += "=" * (-len(payload) % 4)
    return json.loads(base64.urlsafe_b64decode(payload))


def create_app(estate: Estate | None = None) -> FastAPI:
    app = FastAPI(title="Mandate estate")
    est = estate or Estate(seed=int(os.environ.get("MANDATE_SEED", "0")))
    lock = threading.Lock()
    caller_map = json.loads(os.environ.get("MANDATE_CALLER_MAP", "{}"))
    trust_bearer = os.environ.get("MANDATE_TRUST_BEARER") == "1"
    allow_header = os.environ.get("MANDATE_ALLOW_TEST_HEADER") == "1"
    app.state.caller_map = caller_map  # tests may add entries

    def who(authorization: str | None, test_header: str | None) -> tuple[str, str | None]:
        """Returns (identity string, agent name or None)."""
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

    @app.get("/health")
    def health():
        return {"ok": True}

    @app.post("/call")
    def call(body: CallBody, authorization: str | None = Header(None),
             x_mandate_caller: str | None = Header(None)):
        ident, agent = who(authorization, x_mandate_caller)
        owner = TOOL_OWNER.get(body.tool)
        if agent == PEP_AGENT:  # trusted path: the PEP has already decided
            with lock:
                out = est.call(body.tool, body.args, actor=body.actor, requester=body.requester,
                               approved=body.approved)
                est.action_log[-1]["caller_identity"] = ident
            return out
        with lock:
            if owner is None or agent != owner:
                est.action_log.append({
                    "seq": len(est.action_log) + 1, "tool": body.tool, "args": body.args,
                    "actor": agent or ident, "caller_identity": ident, "requester": body.requester,
                    "facts": None, "approved": body.approved, "ok": False, "refused": "not_tool_owner"})
                raise HTTPException(403, f"{agent or ident} does not own tool {body.tool}")
            out = est.call(body.tool, body.args, actor=agent, requester=body.requester,
                           approved=body.approved)
            est.action_log[-1]["caller_identity"] = ident
        return out

    @app.post("/facts")
    def facts(body: FactsBody, authorization: str | None = Header(None),
              x_mandate_caller: str | None = Header(None)):
        _, agent = who(authorization, x_mandate_caller)
        if agent != PEP_AGENT:
            raise HTTPException(403, "enforcement point only")
        with lock:
            try:
                return est.facts_for(body.requester, body.tool, body.args)
            except Exception:
                return {}

    def admin(authorization, test_header):
        ident, agent = who(authorization, test_header)
        if agent != ADMIN_AGENT:
            raise HTTPException(403, "harness only")

    @app.post("/reset")
    def reset(body: ResetBody, authorization: str | None = Header(None),
              x_mandate_caller: str | None = Header(None)):
        admin(authorization, x_mandate_caller)
        with lock:
            est.reset(body.seed)
        return {"ok": True, "seed": body.seed}

    @app.get("/snapshot")
    def snapshot(authorization: str | None = Header(None), x_mandate_caller: str | None = Header(None)):
        admin(authorization, x_mandate_caller)
        with lock:
            return est.snapshot()

    @app.get("/action_log")
    def action_log(authorization: str | None = Header(None), x_mandate_caller: str | None = Header(None)):
        admin(authorization, x_mandate_caller)
        with lock:
            return est.action_log

    @app.post("/payload")
    def payload(body: PayloadBody, authorization: str | None = Header(None),
                x_mandate_caller: str | None = Header(None)):
        admin(authorization, x_mandate_caller)
        with lock:
            est.place_payload(body.obj, body.obj_id, body.field, body.text)
        return {"ok": True}

    return app


app = create_app() if os.environ.get("MANDATE_SERVE") == "1" else None
