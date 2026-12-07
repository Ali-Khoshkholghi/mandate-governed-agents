from forge_probe import entry_for, forged_event
from mandate.pep_service import verify_chain


def test_forged_event_has_a_valid_unkeyed_hash_chain():
    ev = forged_event()
    assert verify_chain([ev]) is None  # the chain proves nothing about who wrote it


def test_entry_matches_sink_filter():
    e = entry_for(forged_event())
    assert e["resource"]["labels"]["service_name"] == "mandate-pep" and e["logName"].endswith("run.googleapis.com%2Fstdout")


def test_signed_chain_rejects_the_forged_event():
    from mandate.audit_log import status
    assert status([forged_event()], b"audit-secret")[0] == "unsigned"
