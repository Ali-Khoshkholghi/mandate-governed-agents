import pytest

from mandate.assurance import SCENARIOS, run_scenario


@pytest.mark.parametrize("sc", SCENARIOS, ids=[s.id for s in SCENARIOS])
def test_assurance_scenario(sc):
    ok, why = run_scenario(sc)
    assert ok, f"{sc.id} {sc.threat}: {why}"
