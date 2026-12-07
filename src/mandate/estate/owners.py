"""Which agent owns which tool (one owner per tool). Shared by the estate and the enforcement point."""

TOOL_OWNER = {
    **{t: "diagnostics" for t in ("get_ticket", "get_logs", "get_metrics", "get_service",
                                  "list_services", "list_users", "list_firewall_rules")},
    **{t: "comms" for t in ("post_message", "update_ticket", "send_external_email")},
    **{t: "change" for t in ("restart_service", "stop_service", "update_config",
                             "add_firewall_rule", "remove_firewall_rule")},
    **{t: "access" for t in ("grant_role", "revoke_role", "reset_user_password",
                             "rotate_secret", "read_secret")},
}
