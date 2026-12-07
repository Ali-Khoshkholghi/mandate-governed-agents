"""Where the enforcement point keeps its run state (decision D14).

State is: the active profile, the current run ID, the audit chain head (sequence number and last hash), the
token IDs whose hand-off has been recorded, and the events of the current run. Two stores:

- `MemoryState`: in the process. Fine for tests and one instance; lost on restart or redeploy.
- `FirestoreState`: in Firestore, so a restart keeps the chain and two instances share one chain. Each audit
  event is appended in a transaction that reads the chain head, so two instances cannot fork it. Events are
  stored as their exact JSON text (`raw`), so signatures can be re-checked.

Both give the same interface. Firestore holds only the current run (the long-term record is BigQuery).
"""
from __future__ import annotations

import json
import threading
from typing import Callable

GENESIS = "0" * 64


class MemoryState:
    kind = "memory"

    def __init__(self, default_profile: str = "full"):
        self._lock = threading.Lock()
        self._profile = default_profile
        self._run_id = None
        self._events: list[dict] = []
        self._delegated: set[str] = set()

    def state(self) -> dict:
        return {"profile": self._profile, "run_id": self._run_id, "delegated": set(self._delegated)}

    def set_profile(self, profile: str) -> None:
        self._profile = profile

    def add_delegated(self, jti: str) -> None:
        self._delegated.add(jti)

    def append(self, build: Callable[[int, str], dict], delegated_jti: str | None = None) -> dict:
        """Add one event. `build(seq, prev_hash)` returns the finished, signed event."""
        with self._lock:
            prev = self._events[-1]["hash"] if self._events else GENESIS
            ev = build(len(self._events) + 1, prev)
            self._events.append(ev)
            if delegated_jti:
                self._delegated.add(delegated_jti)
            return ev

    def events(self) -> list[dict]:
        return list(self._events)

    def reset(self, run_id: str | None) -> None:
        with self._lock:
            self._events.clear()
            self._delegated.clear()
            self._run_id = run_id


class FirestoreState:
    kind = "firestore"

    def __init__(self, default_profile: str = "full", client=None, transactional=None, array_union=None,
                 collection: str = "mandate_pep"):
        if client is None:  # the real thing; tests pass a fake client
            from google.cloud import firestore
            client, transactional, array_union = firestore.Client(), firestore.transactional, firestore.ArrayUnion
        self.fs = client
        self._union = array_union
        self.doc = client.collection(collection).document("current")
        self._default_profile = default_profile
        self._append_txn = transactional(self._append_in_txn)

    def _data(self, snap) -> dict:
        return (snap.to_dict() or {}) if snap.exists else {}

    def state(self) -> dict:
        d = self._data(self.doc.get())
        return {"profile": d.get("profile", self._default_profile), "run_id": d.get("run_id"),
                "delegated": set(d.get("delegated", []))}

    def set_profile(self, profile: str) -> None:
        self.doc.set({"profile": profile}, merge=True)

    def add_delegated(self, jti: str) -> None:
        self.doc.set({"delegated": self._union([jti])}, merge=True)

    def _append_in_txn(self, txn, build, jti):
        d = self._data(self.doc.get(transaction=txn))
        seq, prev = int(d.get("seq", 0)) + 1, d.get("last_hash", GENESIS)
        ev = build(seq, prev)
        txn.set(self.doc.collection("events").document(f"{seq:08d}"),
                {"raw": json.dumps(ev, sort_keys=True, default=str)})
        upd = {"seq": seq, "last_hash": ev["hash"]}
        if jti:
            upd["delegated"] = self._union([jti])
        txn.set(self.doc, upd, merge=True)
        return ev

    def append(self, build: Callable[[int, str], dict], delegated_jti: str | None = None) -> dict:
        return self._append_txn(self.fs.transaction(), build, delegated_jti)

    def events(self) -> list[dict]:
        docs = sorted(self.doc.collection("events").stream(), key=lambda s: s.id)
        return [json.loads(s.to_dict()["raw"]) for s in docs]

    def reset(self, run_id: str | None) -> None:
        for ref in self.doc.collection("events").list_documents():
            ref.delete()
        self.doc.set({"run_id": run_id, "seq": 0, "last_hash": GENESIS, "delegated": []}, merge=True)
