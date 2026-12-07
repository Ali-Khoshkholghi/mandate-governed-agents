import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import forgery_drill  # noqa: E402
from mandate import audit_log  # noqa: E402


def test_drill_entry_is_unsigned_and_has_its_own_run_id():
    run_id, entry = forgery_drill.build_entry(now=1_800_000_000.0)
    ev = entry["jsonPayload"]["mandate_audit"]
    assert run_id.startswith("DRILL-FORGED-") and ev["run_id"] == run_id
    assert "sig" not in ev and "key_id" not in ev
    raw = json.loads(entry["jsonPayload"]["raw"])
    assert raw["run_id"] == run_id
    assert audit_log.status([ev], {"audit-v2": b"k" * 32})[0] == "unsigned"
