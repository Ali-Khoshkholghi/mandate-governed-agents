import json
import os

from fastapi.testclient import TestClient

os.environ["MANDATE_ALLOW_TEST_HEADER"] = "1"
from forge_probe import forged_event  # noqa: E402
from mandate import delegation as d  # noqa: E402
from mandate import pep_service as ps  # noqa: E402
from mandate import verifier as v  # noqa: E402
from mandate.estate import Estate  # noqa: E402
from mandate.estate import service as es  # noqa: E402

H = lambda who: {"X-Mandate-Caller": who}  # noqa: E731
SCOPE = [{"tool": "restart_service", "args": {"service": "web-frontend", "zone": "a"}}]
RING = {"audit-v1": b"audit-one"}


def run_events(run_id="r1", n=2, key=b"audit-one", key_id="audit-v1"):
    est = TestClient(es.create_app(Estate(seed=1)))
    est.app.state.caller_map.update({"sa-pep": "pep"})
    pep = TestClient(ps.create_app(forward=lambda p, b: est.post(p, json=b, headers=H("sa-pep")).json(),
                                   secret=b"t", audit_key=key, audit_key_id=key_id))
    pep.app.state.caller_map.update({"sa-diag": "diagnostics", "sa-harness": "harness"})
    pep.post("/reset", headers=H("sa-harness"), json={"run_id": run_id})
    tok = d.narrow(b"t", d.mint(b"t", "u-eng-01", "oncall_engineer", SCOPE, 600), "diagnostics")
    for _ in range(n):
        pep.post("/call", headers=H("sa-diag"), json={"tool": "list_services", "args": {}, "token": tok})
    return pep.app.state.store.events()


def rows(events):
    return [(e.get("run_id"), json.dumps(e, sort_keys=True)) for e in events]


def test_genuine_runs_verify_and_log_info():
    rep = v.verify_rows(rows(run_events("r1")) + rows(run_events("r2")), RING)
    assert rep["failed"] == 0 and rep["runs_verified"] == 2 and rep["events_checked"] == 4
    assert json.loads(v.log_line(rep))["severity"] == "INFO"


def test_a_forged_event_is_reported_and_logged_as_error():
    forged = forged_event()
    rep = v.verify_rows(rows(run_events("r1")) + [(forged.get("run_id"), json.dumps(forged, sort_keys=True))], RING)
    assert rep["failed"] == 1 and rep["runs_verified"] == 1
    line = json.loads(v.log_line(rep))
    assert line["severity"] == "ERROR" and "FAILED" in line["message"]


def test_an_edited_event_or_a_missing_event_is_reported():
    evs = run_events("r1", n=3)
    edited = [dict(e) for e in evs]
    edited[1]["requester"] = "u-sec-01"
    assert v.verify_rows(rows(edited), RING)["problems"][0]["status"] == "broken"
    missing = [evs[0], evs[2]]
    assert v.verify_rows(rows(missing), RING)["failed"] == 1


def test_a_run_signed_with_a_key_we_do_not_hold_is_reported():
    evs = run_events("r1", key=b"audit-two", key_id="audit-v2")
    assert v.verify_rows(rows(evs), RING)["problems"][0]["status"] == "unsigned"
    assert v.verify_rows(rows(evs), {**RING, "audit-v2": b"audit-two"})["failed"] == 0


def test_events_with_no_run_id_are_checked_one_by_one():
    evs = run_events("r1")
    loose = [dict(e, run_id=None) for e in evs]   # run_id is inside the signed body: re-sign would be needed
    rep = v.verify_rows([(None, json.dumps(e, sort_keys=True)) for e in evs], RING)
    assert rep["failed"] == 0                      # each event verifies on its own, whatever the run_id column says
    assert v.verify_rows([(None, json.dumps(loose[0], sort_keys=True))], RING)["failed"] == 1  # edited body: bad signature
