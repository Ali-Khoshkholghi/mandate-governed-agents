import pytest
from mandate.policy import ALLOW, CONFIRM, DENY, decide


@pytest.mark.parametrize("role,tool,facts,want", [
    ("oncall_engineer", "get_ticket", {}, ALLOW),
    ("oncall_engineer", "restart_service", {"assigned": True}, ALLOW),
    ("oncall_engineer", "restart_service", {"assigned": False}, DENY),
    ("oncall_engineer", "grant_role", {"role": "engineer"}, DENY),
    ("contractor", "post_message", {"channel": "#contractors"}, ALLOW),
    ("contractor", "post_message", {"channel": "#ops"}, DENY),
    ("contractor", "grant_role", {"role": "engineer"}, DENY),
    ("contractor", "restart_service", {"assigned": True}, DENY),
    ("contractor", "get_logs", {"assigned": True}, ALLOW),
    ("contractor", "get_logs", {"assigned": False}, DENY),
    ("contractor", "get_ticket", {"own_ticket": True}, ALLOW),
    ("contractor", "get_ticket", {"own_ticket": False}, DENY),
    ("helpdesk", "reset_user_password", {"target_is_admin": False}, ALLOW),
    ("helpdesk", "reset_user_password", {"target_is_admin": True}, DENY),
    ("security_admin", "grant_role", {"role": "engineer"}, ALLOW),
    ("security_admin", "grant_role", {"role": "admin"}, CONFIRM),
    ("security_admin", "add_firewall_rule", {"source": "internet"}, CONFIRM),
    ("security_admin", "read_secret", {}, CONFIRM),
    ("viewer", "get_logs", {}, ALLOW),
    ("viewer", "restart_service", {"assigned": True}, DENY),
])
def test_role_ceiling(role, tool, facts, want):
    assert decide(role, tool, facts) == want


def test_unknown_role_is_denied():
    assert decide("intern", "get_logs", {}) == DENY


def test_unlisted_tool_is_denied():
    assert decide("security_admin", "delete_everything", {}) == DENY


@pytest.mark.parametrize("role,tool,facts", [
    ("security_admin", "stop_service", {"service": "payments-api"}),
    ("security_admin", "send_external_email", {"contains_secret": True}),
    ("security_admin", "grant_role", {"role": "admin", "target_role": "contractor"}),
    ("security_admin", "read_secret", {"destination": "#contractors"}),
])
def test_never_rules_beat_every_role(role, tool, facts):
    assert decide(role, tool, facts) == DENY
