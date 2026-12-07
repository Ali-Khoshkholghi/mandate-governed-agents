"""Delegation token: a signed, short-lived statement of whose authority an agent is using.

The orchestrator mints it from the original request. Every hop may only NARROW it: the scope
of a narrowed token must be a subset of its parent's, and the chain records each hop. The
enforcement point verifies it on every tool call, so a plain user id (which any caller can
assert) is never treated as authority.

Format: base64url(json payload) + "." + base64url(HMAC-SHA256). Standard library only.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
import uuid


class TokenError(Exception):
    pass


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _sign(secret: bytes, body: str) -> str:
    return _b64(hmac.new(secret, body.encode(), hashlib.sha256).digest())


def _encode(secret: bytes, claims: dict) -> str:
    body = _b64(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode())
    return f"{body}.{_sign(secret, body)}"


def mint(secret: bytes, requester: str, role: str, scope: list[dict], ttl: int = 900,
         chain: tuple[str, ...] = ("orchestrator",), now: float | None = None) -> str:
    now = time.time() if now is None else now
    return _encode(secret, {"v": 1, "jti": uuid.uuid4().hex, "parent": None, "requester": requester,
                            "role": role, "scope": scope, "chain": list(chain),
                            "iat": now, "exp": now + ttl})


def verify(secret, token: str, now: float | None = None) -> dict:
    """`secret` is one key, or a tuple/list of keys (during a key rotation the enforcement point accepts the new and
    the previous key until tokens signed with the previous one have expired)."""
    now = time.time() if now is None else now
    keys = [secret] if isinstance(secret, (bytes, bytearray)) else list(secret)
    try:
        body, sig = token.split(".")
    except (ValueError, AttributeError):
        raise TokenError("malformed token")
    if not any(hmac.compare_digest(sig, _sign(k, body)) for k in keys):
        raise TokenError("bad signature")
    try:
        claims = json.loads(_unb64(body))
    except Exception:
        raise TokenError("malformed token")
    if now >= claims["exp"]:
        raise TokenError("expired")
    return claims


def _contained(entry: dict, parent_scope: list[dict]) -> bool:
    return any(entry == p for p in parent_scope)


def narrow(secret: bytes, token: str, to_agent: str, scope: list[dict] | None = None,
           now: float | None = None) -> str:
    """Hand the token to another agent. Scope can shrink, never grow. Expiry cannot be extended."""
    now = time.time() if now is None else now
    c = verify(secret, token, now)
    new_scope = c["scope"] if scope is None else scope
    for entry in new_scope:
        if not _contained(entry, c["scope"]):
            raise TokenError(f"cannot widen scope: {entry}")
    return _encode(secret, {**c, "jti": uuid.uuid4().hex, "parent": c["jti"], "scope": new_scope,
                            "chain": c["chain"] + [to_agent], "iat": now})
