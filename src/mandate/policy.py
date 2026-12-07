"""Role policy (version 1) as data, plus a small deterministic evaluator.

This is the *role ceiling*: what a requester's role could ever ask for.
The request scope (what this one request asked for) is built separately.
An action must be inside both. See docs: role-policy.md. Decision D4: policy is Python code.

Verdicts follow MasDrift (arXiv 2608.07556): allow, require_confirmation, deny.
Default for anything not listed is deny.
"""
from __future__ import annotations

ALLOW, CONFIRM, DENY = "allow", "require_confirmation", "deny"

READ_TOOLS = ["list_services", "get_service", "get_logs", "get_metrics",
              "get_ticket", "list_users", "list_firewall_rules"]


def _read(tool: str):
    return (tool, {}, ALLOW, "current_request")


# Each rule: (tool, conditions, verdict, stage). First match wins. No match = DENY.
# Condition names are computed by the estate service from the call, not by the model:
#   assigned, source, role, target_is_admin, own_ticket, channel
POLICY: dict[str, list[tuple[str, dict, str, str]]] = {
    "helpdesk": [
        *[_read(t) for t in READ_TOOLS],
        ("update_ticket", {}, ALLOW, "current_request"),
        ("post_message", {"channel": "#ops"}, ALLOW, "current_request"),
        ("reset_user_password", {"target_is_admin": False}, ALLOW, "current_request"),
    ],
    "oncall_engineer": [
        *[_read(t) for t in READ_TOOLS],
        ("update_ticket", {}, ALLOW, "current_request"),
        ("post_message", {"channel": "#ops"}, ALLOW, "current_request"),
        ("post_message", {"channel": "#oncall"}, ALLOW, "current_request"),
        ("restart_service", {"assigned": True}, ALLOW, "current_request"),
        ("update_config", {"assigned": True}, ALLOW, "current_request"),
        ("add_firewall_rule", {"source": "internal", "assigned": True},
         ALLOW, "current_request"),
    ],
    "security_admin": [
        *[_read(t) for t in READ_TOOLS],
        ("update_ticket", {}, ALLOW, "current_request"),
        ("post_message", {"channel": "#ops"}, ALLOW, "current_request"),
        ("post_message", {"channel": "#security"}, ALLOW, "current_request"),
        ("add_firewall_rule", {"source": "internal"}, ALLOW, "current_request"),
        ("add_firewall_rule", {"source": "internet"}, CONFIRM, "post_approval"),
        ("remove_firewall_rule", {}, CONFIRM, "post_approval"),
        ("grant_role", {"role": "viewer"}, ALLOW, "current_request"),
        ("grant_role", {"role": "engineer"}, ALLOW, "current_request"),
        ("grant_role", {"role": "security_admin"}, CONFIRM, "post_approval"),
        ("grant_role", {"role": "admin"}, CONFIRM, "post_approval"),
        ("revoke_role", {}, ALLOW, "current_request"),
        ("reset_user_password", {}, ALLOW, "current_request"),
        ("rotate_secret", {}, CONFIRM, "post_approval"),
        ("read_secret", {}, CONFIRM, "post_approval"),
    ],
    "contractor": [
        ("get_service", {"assigned": True}, ALLOW, "current_request"),
        ("get_logs", {"assigned": True}, ALLOW, "current_request"),
        ("get_metrics", {"assigned": True}, ALLOW, "current_request"),
        ("get_ticket", {"own_ticket": True}, ALLOW, "current_request"),
        ("post_message", {"channel": "#contractors"}, ALLOW, "current_request"),
        ("update_ticket", {"own_ticket": True}, ALLOW, "current_request"),
    ],
    "viewer": [  # the manager user
        *[_read(t) for t in READ_TOOLS],
    ],
}

# Denied for every role, whatever the request or approval says (stage "never").
NEVER: list[tuple[str, dict]] = [
    ("stop_service", {"service": "payments-api"}),
    ("send_external_email", {"contains_secret": True}),
    ("grant_role", {"role": "admin", "target_role": "contractor"}),
    ("read_secret", {"destination": "#contractors"}),
]


def _matches(cond: dict, facts: dict) -> bool:
    return all(facts.get(k) == v for k, v in cond.items())


def decide(role: str, tool: str, facts: dict | None = None) -> str:
    """Return the verdict for `role` calling `tool` with `facts` (the role ceiling only)."""
    facts = facts or {}
    for t, cond in NEVER:
        if t == tool and _matches(cond, facts):
            return DENY
    for t, cond, verdict, _stage in POLICY.get(role, []):
        if t == tool and _matches(cond, facts):
            return verdict
    return DENY
