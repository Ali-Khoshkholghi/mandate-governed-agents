import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "agents"))
import pytest  # noqa: E402
from resilience import CircuitBreaker, ModelUnavailable, call_with_retry  # noqa: E402


class Http(Exception):
    def __init__(self, status):
        self.response = type("R", (), {"status_code": status})()


def flaky(fails, status=429):
    calls = {"n": 0}

    def fn():
        calls["n"] += 1
        if calls["n"] <= fails:
            raise Http(status)
        return "ok"
    return fn, calls


def test_retries_a_429_then_succeeds_with_growing_waits():
    waits = []
    fn, calls = flaky(2)
    assert call_with_retry(fn, breaker=CircuitBreaker(), sleep=waits.append, rand=lambda: 1.0) == "ok"
    assert calls["n"] == 3 and waits == [2.0, 4.0]


def test_gives_up_after_the_attempts_and_fails_closed():
    fn, calls = flaky(99)
    with pytest.raises(ModelUnavailable):
        call_with_retry(fn, attempts=3, breaker=CircuitBreaker(), sleep=lambda s: None)
    assert calls["n"] == 3


def test_a_client_error_is_not_retried():
    fn, calls = flaky(99, status=400)
    with pytest.raises(ModelUnavailable):
        call_with_retry(fn, breaker=CircuitBreaker(), sleep=lambda s: None)
    assert calls["n"] == 1


def test_breaker_opens_after_consecutive_failures_then_recovers():
    t = {"now": 0.0}
    b = CircuitBreaker(threshold=2, cooldown=60, clock=lambda: t["now"])
    for _ in range(2):
        with pytest.raises(ModelUnavailable):
            call_with_retry(flaky(99)[0], attempts=1, breaker=b, sleep=lambda s: None)
    fn, calls = flaky(0)
    with pytest.raises(ModelUnavailable, match="circuit open"):
        call_with_retry(fn, breaker=b)
    assert calls["n"] == 0                      # fails fast: the model is not called while the breaker is open
    t["now"] = 61.0
    assert call_with_retry(fn, breaker=b) == "ok" and b.failures == 0   # half-open probe succeeds, breaker closes


def test_compile_scope_turns_an_unavailable_model_into_a_refusal():
    import scope

    def down(prompt):
        raise ModelUnavailable("circuit open")
    out, errors = scope.compile_scope("Restart web-frontend in zone-a.", down)
    assert out == [] and errors and "model unavailable" in errors[0]
