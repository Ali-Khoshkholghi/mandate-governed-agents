import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import model_outage_drill  # noqa: E402


def test_the_drill_passes_every_step():
    results = model_outage_drill.run()
    assert len(results) == 5
    assert all(ok for _, ok, _ in results), results
