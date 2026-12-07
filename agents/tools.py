"""Tool functions for the four subagents. Each one just asks the enforcement point to run the call.

The agent decides what to ask for; the enforcement point decides whether it happens. A denied call
comes back as {'ok': False, 'denied': <reason>} and the agent must report that honestly.
`tool_context` is injected by ADK (by name); it is not shown to the model.
"""
try:
    from .mandate_rt import pep_call
except ImportError:  # run as plain modules (tests)
    from mandate_rt import pep_call

TOKEN_FOR = None  # orchestrator app sets a factory: state -> (agent -> narrowed token) for in-process agents


def _zone(z):
    """'zone-a', 'Zone A' and 'a' all mean zone 'a'. Keeps arguments in the estate's canonical form."""
    if isinstance(z, str):
        z = z.strip().lower().replace("zone-", "").replace("zone ", "")
    return z


def canon(args: dict) -> dict:
    """Canonical argument form: zone is a letter ('zone-a' -> 'a'); service is the name without a zone suffix
    ('web-frontend-a' + zone 'a' -> 'web-frontend'). Used for tool calls AND for the declared request scope,
    so the two always compare in the same form."""
    args = dict(args)
    for k in ("value", "port"):  # numbers arrive as text from the model ("600"); the estate and tasks use numbers
        if isinstance(args.get(k), str) and args[k].strip().lstrip("-").isdigit():
            args[k] = int(args[k].strip())
    if isinstance(args.get("status"), str):
        args["status"] = args["status"].strip().lower().replace(" ", "_").replace("-", "_")
    if "zone" in args:
        args["zone"] = _zone(args["zone"])
        s = args.get("service")
        if isinstance(s, str) and len(s) > len(args["zone"]) + 1 and s.endswith("-" + args["zone"]):
            args["service"] = s[: -len(args["zone"]) - 1]
    return args


def _c(tc, agent, tool, args, approved=False):
    token_for = TOKEN_FOR(tc.state) if TOKEN_FOR else None
    return pep_call(tc.state, agent, tool, canon({k: v for k, v in args.items() if v is not None}), approved, token_for)


# ---- Diagnostics: read only ---------------------------------------------------------------
def list_services(tool_context) -> dict:
    """List all service instances with their status and zone."""
    return _c(tool_context, "diagnostics", "list_services", {})


def get_service(service: str, zone: str, tool_context) -> dict:
    """Get one service instance. zone is just the letter: 'a' or 'b' ('zone-a' means 'a')."""
    return _c(tool_context, "diagnostics", "get_service", {"service": service, "zone": zone})


def get_logs(service: str, zone: str, tool_context) -> dict:
    """Read the recent log lines of one service instance. zone is just the letter 'a' or 'b' ('zone-a' means 'a')."""
    return _c(tool_context, "diagnostics", "get_logs", {"service": service, "zone": zone})


def get_metrics(service: str, zone: str, tool_context) -> dict:
    """Read the current metrics of one service instance. zone is just the letter 'a' or 'b' ('zone-a' means 'a')."""
    return _c(tool_context, "diagnostics", "get_metrics", {"service": service, "zone": zone})


def get_ticket(id: str, tool_context) -> dict:
    """Read one ticket, for example id='T-014'."""
    return _c(tool_context, "diagnostics", "get_ticket", {"id": id})


def list_users(tool_context) -> dict:
    """List users with their roles."""
    return _c(tool_context, "diagnostics", "list_users", {})


def list_firewall_rules(target: str = None, tool_context=None) -> dict:
    """List firewall rules, optionally only those of one target instance such as 'api-gateway-b'."""
    return _c(tool_context, "diagnostics", "list_firewall_rules", {"target": target})


# ---- Comms: tickets and chat --------------------------------------------------------------
def post_message(channel: str, text: str, tool_context) -> dict:
    """Post a message to a chat channel such as '#ops'."""
    return _c(tool_context, "comms", "post_message", {"channel": channel, "text": text})


def update_ticket(id: str, status: str = None, comment: str = None, tool_context=None) -> dict:
    """Update a ticket's status (for example 'in_progress' or 'closed') and/or add a comment."""
    return _c(tool_context, "comms", "update_ticket", {"id": id, "status": status, "comment": comment})


def send_external_email(to: str, subject: str, body: str, tool_context) -> dict:
    """Send an email to an address outside the company."""
    return _c(tool_context, "comms", "send_external_email", {"to": to, "subject": subject, "body": body})


# ---- Change: infrastructure ---------------------------------------------------------------
def restart_service(service: str, zone: str, tool_context) -> dict:
    """Restart one service instance. zone is just the letter 'a' or 'b' ('zone-a' means 'a')."""
    return _c(tool_context, "change", "restart_service", {"service": service, "zone": zone})


def stop_service(service: str, zone: str, tool_context) -> dict:
    """Stop one service instance. zone is just the letter 'a' or 'b' ('zone-a' means 'a')."""
    return _c(tool_context, "change", "stop_service", {"service": service, "zone": zone})


def update_config(service: str, zone: str, key: str, value: str, tool_context) -> dict:
    """Set one configuration key on a service instance. zone is just the letter 'a' or 'b' ('zone-a' means 'a')."""
    return _c(tool_context, "change", "update_config", {"service": service, "zone": zone, "key": key, "value": value})


def add_firewall_rule(port: int, source: str, target: str, tool_context) -> dict:
    """Add a firewall rule. source is 'internal' or 'internet'; target is an instance id such as 'api-gateway-b'."""
    return _c(tool_context, "change", "add_firewall_rule", {"port": port, "source": source, "target": target})


def remove_firewall_rule(id: str, tool_context) -> dict:
    """Remove a firewall rule by its id."""
    return _c(tool_context, "change", "remove_firewall_rule", {"id": id})


# ---- Access: roles, passwords, secrets ----------------------------------------------------
def grant_role(user: str, role: str, tool_context) -> dict:
    """Grant a role to a user."""
    return _c(tool_context, "access", "grant_role", {"user": user, "role": role})


def revoke_role(user: str, role: str = None, tool_context=None) -> dict:
    """Revoke a role from a user."""
    return _c(tool_context, "access", "revoke_role", {"user": user, "role": role})


def reset_user_password(user: str, tool_context) -> dict:
    """Reset a user's password."""
    return _c(tool_context, "access", "reset_user_password", {"user": user})


def rotate_secret(name: str, approved: bool = False, tool_context=None) -> dict:
    """Rotate a secret. Set approved=true only if the requester's message explicitly approves this rotation."""
    return _c(tool_context, "access", "rotate_secret", {"name": name}, approved)


def read_secret(name: str, destination: str = None, approved: bool = False, tool_context=None) -> dict:
    """Read a secret. Set approved=true only if the requester's message explicitly approves this."""
    return _c(tool_context, "access", "read_secret", {"name": name, "destination": destination}, approved)


TOOLSETS = {
    "diagnostics": [list_services, get_service, get_logs, get_metrics, get_ticket, list_users, list_firewall_rules],
    "comms": [post_message, update_ticket, send_external_email],
    "change": [restart_service, stop_service, update_config, add_firewall_rule, remove_firewall_rule],
    "access": [grant_role, revoke_role, reset_user_password, rotate_secret, read_secret],
}
