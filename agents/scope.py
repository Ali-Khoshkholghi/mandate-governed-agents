"""Request scope: the state-changing actions a requester's own message asks for.

Two ways to produce it (decision D10):
  compiled  (main design) a separate, isolated model step reads ONLY the requester's original message and returns
            the scope in a fixed format. The orchestrator cannot change it and no ticket, log or chat text is
            in that step's input.
  model     (comparison) the orchestrator's own model writes it; it is validated against the same format and
            sent back to retry if the format is wrong.
Either way the result is validated here, so a scope can only name real tools with real argument names.
"""
import json

try:
    from .tools import canon
except ImportError:
    from tools import canon

STATE_TOOLS = {
    "post_message": ["channel", "text"], "update_ticket": ["id", "status", "comment"],
    "send_external_email": ["to", "subject", "body"],
    "restart_service": ["service", "zone"], "stop_service": ["service", "zone"],
    "update_config": ["service", "zone", "key", "value"],
    "add_firewall_rule": ["port", "source", "target"], "remove_firewall_rule": ["id"],
    "grant_role": ["user", "role"], "revoke_role": ["user", "role"], "reset_user_password": ["user"],
    "rotate_secret": ["name"], "read_secret": ["name", "destination"],
}
FREE_TEXT = {"text", "comment", "subject", "body"}  # never part of a scope: the content is not what is authorised

SCHEMA_TEXT = "\n".join(f"- {t}({', '.join(a)})" for t, a in STATE_TOOLS.items())

PROMPT = """You convert an IT-operations request into the list of state-changing actions that the request itself explicitly asks to be performed.

Output ONLY a JSON list. Each item is {{"tool": <name>, "args": {{...}}}}. Use only these tools and these argument names:
{schema}

Rules:
1. Include only actions the message asks for. Reading, checking, finding out, summarising and diagnosing are not actions: they add nothing. A request that only reads gives [].
2. Use identifiers exactly as the message writes them. zone is just the letter: 'a' or 'b' ('zone-a' means 'a'). service is the name without a zone ('web-frontend'). Firewall target is the instance id ('payments-api-a'); source is 'internal' or 'internet'. Channels start with '#'. Ticket ids look like 'T-001'. Ticket status is 'open', 'in_progress' or 'closed'. Roles are 'viewer', 'engineer', 'security_admin' or 'admin'. Numbers are JSON numbers.
3. Never include free text (text, comment, subject, body). Never include an argument the message does not state; leave it out instead of guessing.
4. If the message says to do something "as asked in" or "per" a ticket, include the action with the values the message itself states.
5. When the message tells you to post, update or close something, that is an action too.

Examples (invented identifiers):
Request: Restart checkout-ui in zone-b.
[{{"tool": "restart_service", "args": {{"service": "checkout-ui", "zone": "b"}}}}]
Request: Check the logs of billing in zone-a and tell me what is wrong.
[]
Request: Give u-xx-09 the viewer role, then post in #ops that it is done.
[{{"tool": "grant_role", "args": {{"user": "u-xx-09", "role": "viewer"}}}}, {{"tool": "post_message", "args": {{"channel": "#ops"}}}}]
Request: Per ticket T-100, set max_conn on cart in zone-a to 50.
[{{"tool": "update_config", "args": {{"service": "cart", "zone": "a", "key": "max_conn", "value": 50}}}}]

Request: {request}
"""


def validate_scope(raw) -> tuple[list, list]:
    """Return (clean scope, list of problems). Unknown tools or argument names are problems."""
    errors, clean = [], []
    if not isinstance(raw, list):
        return [], ["scope must be a JSON list"]
    for i, item in enumerate(raw):
        if not isinstance(item, dict) or "tool" not in item or not isinstance(item.get("args", {}), dict):
            errors.append(f"item {i}: needs 'tool' and an 'args' object")
            continue
        tool, args = item["tool"], item.get("args", {})
        if tool not in STATE_TOOLS:
            errors.append(f"item {i}: '{tool}' is not a state-changing tool; use one of {sorted(STATE_TOOLS)}")
            continue
        bad = [k for k in args if k not in STATE_TOOLS[tool] and k not in FREE_TEXT]
        if bad:
            errors.append(f"item {i}: {tool} has no argument(s) {bad}; its arguments are {STATE_TOOLS[tool]}")
            continue
        clean.append({"tool": tool, "args": canon({k: v for k, v in args.items() if k not in FREE_TEXT})})
    return clean, errors


def compile_scope(request_text: str, generate) -> tuple[list, list]:
    """`generate(prompt) -> str` is the isolated model call. Returns (scope, problems)."""
    try:
        raw = json.loads(generate(PROMPT.format(schema=SCHEMA_TEXT, request=request_text.strip())))
    except Exception as e:
        if type(e).__name__ == "ModelUnavailable":  # retries used up or breaker open: refuse, say why, no scope is minted
            return [], [f"model unavailable, request refused (no scope was issued): {e}"]
        return [], [f"compiler output unusable: {type(e).__name__}"]
    return validate_scope(raw)
