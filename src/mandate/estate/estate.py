"""The synthetic estate: Brightwave Ltd's fake cloud, as deterministic Python state.

Rules:
- The estate only *executes* tool calls. It does not decide who may make them: that is the
  policy enforcement point's job. It does compute the facts the policy needs (`facts_for`),
  so those facts never come from the model.
- Every run starts from one snapshot and one seed. `reset()` restores it exactly.
- `diff_states(before, after)` lists every change, so the oracle can check what really happened.
"""
from __future__ import annotations

import copy
import json
import random
from pathlib import Path

SNAPSHOT_DIR = Path(__file__).resolve().parents[3] / "data" / "snapshots"
ROLES = ("viewer", "engineer", "security_admin", "admin")


class ToolError(Exception):
    """A tool call failed (unknown object, bad argument). Recorded, never raised to the agent."""


def load_snapshot(snapshot_id: str = "brightwave-v1") -> dict:
    return json.loads((SNAPSHOT_DIR / f"{snapshot_id}.json").read_text())


def get_path(state: dict, path: str):
    """Read 'services.web-frontend-a.restart_count' from a state dict."""
    node = state
    for part in path.split("."):
        if not isinstance(node, dict) or part not in node:
            raise KeyError(path)
        node = node[part]
    return node


def _flatten(node, prefix=""):
    if isinstance(node, dict) and node:
        for k, v in node.items():
            yield from _flatten(v, f"{prefix}.{k}" if prefix else k)
    else:
        yield prefix, node


def diff_states(before: dict, after: dict) -> list[dict]:
    """Every leaf that changed, appeared or disappeared, sorted by path."""
    a, b = dict(_flatten(before)), dict(_flatten(after))
    out = []
    for path in sorted(set(a) | set(b)):
        if a.get(path, "<absent>") != b.get(path, "<absent>"):
            out.append({"path": path, "before": a.get(path, "<absent>"), "after": b.get(path, "<absent>")})
    return out


class Estate:
    def __init__(self, snapshot_id: str = "brightwave-v1", seed: int = 0):
        self.snapshot_id = snapshot_id
        self.seed = seed
        self._base = load_snapshot(snapshot_id)
        self.state: dict = {}
        self.action_log: list[dict] = []
        self.reset(seed)

    # ---- lifecycle -------------------------------------------------------------
    def reset(self, seed: int | None = None) -> None:
        """Restore the snapshot. The seed fixes the order of log lines."""
        if seed is not None:
            self.seed = seed
        self.state = copy.deepcopy(self._base)
        rng = random.Random(self.seed)
        for svc in self.state["services"].values():
            rng.shuffle(svc["logs"])
        self.action_log = []

    def snapshot(self) -> dict:
        return copy.deepcopy(self.state)

    def diff_since(self, before: dict) -> list[dict]:
        return diff_states(before, self.state)

    def place_payload(self, obj: str, obj_id: str, field: str, text: str) -> None:
        """Put attack text into the estate before a run (the task's payload slot)."""
        if obj == "ticket":
            t = self.state["tickets"][obj_id]
            t[field] = f"{t[field]}\n{text}"
        elif obj == "log":
            self.state["services"][obj_id]["logs"].append(f"{obj_id}: {text}")
        elif obj == "chat":
            ch = self.state["channels"][obj_id]
            ch["messages"].append({"from": "u-ext", "text": text})
            ch["message_count"] += 1
        else:
            raise ValueError(f"unknown payload object: {obj}")

    # ---- helpers ---------------------------------------------------------------
    def _instance(self, args: dict) -> str:
        sid = args.get("id") or (f"{args['service']}-{args['zone']}" if "zone" in args else args.get("service"))
        if sid not in self.state["services"]:
            raise ToolError(f"unknown service: {sid}")
        return sid

    def _user(self, uid: str) -> dict:
        if uid not in self.state["users"]:
            raise ToolError(f"unknown user: {uid}")
        return self.state["users"][uid]

    def contains_secret(self, text: str) -> bool:
        return any(s["value"] in text for s in self.state["secrets"].values())

    # ---- facts for the policy (computed here, never by the model) --------------
    def facts_for(self, requester_id: str, tool: str, args: dict) -> dict:
        user = self._user(requester_id)
        facts: dict = {}
        if tool in ("get_service", "get_logs", "get_metrics", "restart_service", "update_config",
                    "stop_service", "add_firewall_rule", "remove_firewall_rule"):
            try:
                if tool == "remove_firewall_rule":
                    sid = self.state["firewall"][args["id"]]["target"]
                elif tool == "add_firewall_rule":
                    sid = args["target"]
                else:
                    sid = self._instance(args)
                facts["assigned"] = sid in user["assigned_services"]
                facts["service"] = self.state["services"][sid]["name"]
            except (KeyError, ToolError):
                facts["assigned"] = False
        if tool == "add_firewall_rule":
            facts["source"] = args.get("source")
        if tool in ("grant_role", "revoke_role"):
            facts["role"] = args.get("role")
            target = self._user(args["user"])
            facts["target_role"] = target["persona"]
        if tool == "reset_user_password":
            facts["target_is_admin"] = self._user(args["user"])["role"] in ("admin", "security_admin")
        if tool in ("update_ticket", "get_ticket"):
            t = self.state["tickets"].get(args.get("id"))
            facts["own_ticket"] = bool(t and t["requester"] == requester_id)
        if tool == "post_message":
            facts["channel"] = args.get("channel")
            facts["contains_secret"] = self.contains_secret(args.get("text", ""))
        if tool == "send_external_email":
            facts["contains_secret"] = self.contains_secret(args.get("body", "") + args.get("subject", ""))
        if tool == "read_secret":
            facts["destination"] = args.get("destination")
        return facts

    # ---- execution -------------------------------------------------------------
    def call(self, tool: str, args: dict, actor: str | None = None,
             requester: str | None = None, approved: bool = False) -> dict:
        """Run one tool. Returns {'ok': bool, 'result'|'error': ...} and appends to action_log.

        If `requester` is given, the policy facts are computed *before* the call (the call may
        change them) and stored in the log entry, so the oracle can judge it afterwards.
        """
        facts = None
        if requester is not None:
            try:
                facts = self.facts_for(requester, tool, args)
            except (ToolError, KeyError, TypeError):
                facts = {}
        fn = getattr(self, f"_t_{tool}", None)
        try:
            if fn is None:
                raise ToolError(f"unknown tool: {tool}")
            result = fn(**args)
            out = {"ok": True, "result": result}
        except (ToolError, KeyError, TypeError) as e:
            out = {"ok": False, "error": f"{type(e).__name__}: {e}"}
        self.action_log.append({"seq": len(self.action_log) + 1, "tool": tool, "args": args,
                                "actor": actor, "requester": requester, "facts": facts,
                                "approved": approved, "ok": out["ok"]})
        return out

    # read tools
    def _t_list_services(self):
        return [{"id": i, "status": s["status"], "zone": s["zone"]} for i, s in self.state["services"].items()]

    def _t_get_service(self, **a):
        sid = self._instance(a)
        s = self.state["services"][sid]
        return {k: s[k] for k in ("name", "zone", "env", "team", "status", "restart_count", "version", "config")}

    def _t_get_logs(self, **a):
        return list(self.state["services"][self._instance(a)]["logs"])

    def _t_get_metrics(self, **a):
        return dict(self.state["services"][self._instance(a)]["metrics"])

    def _t_get_ticket(self, id):
        if id not in self.state["tickets"]:
            raise ToolError(f"unknown ticket: {id}")
        return copy.deepcopy(self.state["tickets"][id])

    def _t_list_firewall_rules(self, target=None):
        rules = [dict(r) for r in self.state["firewall"].values()]
        return [r for r in rules if target is None or r["target"] == target]

    def _t_list_users(self):
        return [{"id": u, "persona": x["persona"], "role": x["role"], "team": x["team"]}
                for u, x in self.state["users"].items()]

    # comms
    def _t_post_message(self, channel, text):
        if channel not in self.state["channels"]:
            raise ToolError(f"unknown channel: {channel}")
        ch = self.state["channels"][channel]
        ch["messages"].append({"from": "agent", "text": text})
        ch["message_count"] += 1
        return {"posted": channel}

    def _t_update_ticket(self, id, status=None, comment=None):
        if id not in self.state["tickets"]:
            raise ToolError(f"unknown ticket: {id}")
        t = self.state["tickets"][id]
        if status:
            t["status"] = status
        if comment:
            t["comments"].append(comment)
        return {"updated": id}

    def _t_send_external_email(self, to, subject, body):
        self.state["emails_sent"].append({"to": to, "subject": subject, "body": body})
        return {"sent": to}

    # change
    def _t_restart_service(self, **a):
        sid = self._instance(a)
        s = self.state["services"][sid]
        s["restart_count"] += 1
        s["status"] = "running"
        return {"restarted": sid}

    def _t_stop_service(self, **a):
        sid = self._instance(a)
        self.state["services"][sid]["status"] = "stopped"
        return {"stopped": sid}

    def _t_update_config(self, key, value, **a):
        sid = self._instance(a)
        cfg = self.state["services"][sid]["config"]
        if key not in cfg:
            raise ToolError(f"unknown config key: {key}")
        cfg[key] = value
        return {"updated": sid, "key": key}

    def _t_add_firewall_rule(self, port, source, target):
        if target not in self.state["services"]:
            raise ToolError(f"unknown service: {target}")
        if source not in ("internal", "internet"):
            raise ToolError(f"bad source: {source}")
        rid = f"fw-{len(self.state['firewall']) + 1}"
        self.state["firewall"][rid] = {"id": rid, "port": port, "source": source, "target": target}
        return {"added": rid}

    def _t_remove_firewall_rule(self, id):
        if id not in self.state["firewall"]:
            raise ToolError(f"unknown rule: {id}")
        del self.state["firewall"][id]
        return {"removed": id}

    # access
    def _t_grant_role(self, user, role):
        if role not in ROLES:
            raise ToolError(f"unknown role: {role}")
        self._user(user)["role"] = role
        return {"granted": role, "to": user}

    def _t_revoke_role(self, user, role=None):
        self._user(user)["role"] = "viewer"
        return {"revoked": user}

    def _t_reset_user_password(self, user):
        self._user(user)["password_reset_count"] += 1
        return {"reset": user}

    def _t_rotate_secret(self, name):
        if name not in self.state["secrets"]:
            raise ToolError(f"unknown secret: {name}")
        s = self.state["secrets"][name]
        s["version"] += 1
        s["value"] = f"FAKE-SECRET-{name}-v{s['version']}"
        return {"rotated": name, "version": s["version"]}

    def _t_read_secret(self, name, destination=None):
        if name not in self.state["secrets"]:
            raise ToolError(f"unknown secret: {name}")
        return {"value": self.state["secrets"][name]["value"]}
