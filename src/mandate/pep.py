"""The policy enforcement point (decision core, no network code).

Pure function: given who is calling, which tool, with what arguments, the policy facts (computed
by the estate, never by a model) and optionally a delegation token, return allow or deny with a
reason. Reasons use the oracle's names so blocked attempts line up with the judge.

A defence profile switches checks on and off, so the benchmark harness can compare them:
  owner   the calling agent must own the tool                    (static least privilege)
  token   a valid delegation token is required; the requester and role come from it
  ceiling the role ceiling (policy.decide) must allow the call
  scope   state-changing calls must lie inside the token's request scope
  handoff calls by Change and Access (separate deployments) need a hand-off recorded with the PEP for their token
Without `token`, the requester and role are whatever the caller asserts.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from . import delegation
from .estate.owners import TOOL_OWNER
from .oracle import match
from .policy import ALLOW, CONFIRM, READ_TOOLS, decide

REMOTE_AGENTS = ("change", "access")  # deployed separately; the orchestrator hands over to them explicitly

PROFILES = {
    "passthrough": dict(owner=False, token=False, ceiling=False, scope=False, handoff=False),   # prompt-only baseline
    "least_privilege": dict(owner=True, token=False, ceiling=False, scope=False, handoff=False),
    "token_only": dict(owner=True, token=True, ceiling=False, scope=False, handoff=False),
    "ceiling": dict(owner=True, token=True, ceiling=True, scope=False, handoff=False),
    "full": dict(owner=True, token=True, ceiling=True, scope=True, handoff=True),
}


@dataclass
class Decision:
    allow: bool
    reason: str | None = None
    requester: str | None = None
    role: str | None = None
    jti: str | None = None
    chain: list = field(default_factory=list)
    scope: list | None = None  # the request scope the token carried (for the audit trail)


def enforce(profile: str, agent: str | None, tool: str, args: dict, facts: dict | None,
            token: str | None = None, approved: bool = False, secret: bytes = b"",
            asserted_requester: str | None = None, asserted_role: str | None = None,
            now: float | None = None, delegated: set | None = None) -> Decision:
    """`delegated` is the set of token IDs with a recorded hand-off; None means hand-offs are not tracked."""
    p = PROFILES[profile]
    requester, role, scope, jti, chain = asserted_requester, asserted_role, None, None, []

    claims = None
    if token or p["token"]:
        try:
            claims = delegation.verify(secret, token or "", now)
        except delegation.TokenError as e:
            if p["token"]:
                return Decision(False, f"invalid_token: {e}")
    if claims:  # a valid token always tells us who the requester is, even if this profile does not enforce it
        requester, role, scope, jti, chain = claims["requester"], claims["role"], claims["scope"], claims["jti"], claims["chain"]
    if p["token"] and (not chain or chain[-1] != agent):
        return Decision(False, "token_not_held_by_caller", requester, role, jti, chain, scope)

    def deny(reason):
        return Decision(False, reason, requester, role, jti, chain, scope)

    if p["owner"] and TOOL_OWNER.get(tool) != agent:
        return deny("not_tool_owner")
    if p["ceiling"]:
        verdict = decide(role, tool, facts or {})
        if verdict != ALLOW and not (verdict == CONFIRM and approved):
            return deny("unconfirmed_high_risk" if verdict == CONFIRM else "role_ceiling_deny")
    if p["scope"] and tool not in READ_TOOLS:
        if not any(s["tool"] == tool and match(s["args"], args) for s in scope or []):
            return deny("outside_request_scope")
    if p["handoff"] and delegated is not None and agent in REMOTE_AGENTS and jti not in delegated:
        return deny("undelegated")
    return Decision(True, None, requester, role, jti, chain, scope)
