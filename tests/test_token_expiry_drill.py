import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import token_expiry_drill as d  # noqa: E402


def test_the_harness_stops_on_an_expired_token_and_carries_on_otherwise():
    assert "expired" in d.expiry_check_message(d.fake_jwt(time.time() - 3600))
    assert d.expiry_check_message(d.fake_jwt(time.time() + 3000)) is None
