"""Drill: the model is unavailable (quota exhausted or an outage). Runs the real retry and circuit-breaker code (which wraps the scope compiler's model call only) and the
real scope compiler against a stub model that answers 429, on a fake clock (no waiting, no cost, nothing deployed).

    python scripts/model_outage_drill.py           # prints the timeline and PASS or FAIL

It shows the five behaviours the runbook expects: (1) transient 429s are retried and the request succeeds, (2) a longer
outage ends in a refusal and no scope is issued (fail closed), (3) after five failed requests the breaker opens, (4) while
it is open, requests fail fast without calling the model, (5) after the cooldown one probe goes through and a recovered
model closes the breaker. A live outage cannot be forced without changing the deployed agents, so this is a simulation
of the code path, not of Google's service; the runbook says what to look for live.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "agents"))
from resilience import CircuitBreaker, call_with_retry  # noqa: E402
from scope import compile_scope  # noqa: E402


class Http(Exception):
    def __init__(self, status):
        self.response = type("R", (), {"status_code": status})()


class FakeModel:
    """Answers 429 while `down`; counts every call that reaches it."""

    def __init__(self):
        self.down, self.calls = True, 0

    def __call__(self):
        self.calls += 1
        if self.down:
            raise Http(429)
        return json.dumps([{"tool": "restart_service", "args": {"service": "web-frontend", "zone": "zone-a"}}])


def run() -> list[tuple[str, bool, str]]:
    now = [0.0]
    breaker = CircuitBreaker(threshold=5, cooldown=60.0, clock=lambda: now[0])
    model, waits = FakeModel(), []

    def request():
        before = model.calls
        gen = lambda prompt: call_with_retry(model, breaker=breaker, sleep=lambda s: waits.append(s))  # noqa: E731
        scope, problems = compile_scope("Restart web-frontend in zone-a", gen)
        return scope, problems, model.calls - before

    out = []
    # 1. transient: two 429s then success
    model.down, flaky = False, {"n": 0}
    real = model.__call__

    def transient():
        flaky["n"] += 1
        if flaky["n"] <= 2:
            raise Http(429)
        return real()
    gen = lambda prompt: call_with_retry(transient, breaker=breaker, sleep=lambda s: waits.append(s))  # noqa: E731
    scope, problems = compile_scope("Restart web-frontend in zone-a", gen)
    out.append(("1 transient 429s are retried and the request succeeds", bool(scope) and not problems,
                f"scope issued, {flaky['n']} model calls, waits {[round(w, 1) for w in waits]}"))

    # 2. outage: retries are used up, request is refused, no scope
    model.down = True
    scope, problems, calls = request()
    out.append(("2 outage ends in a refusal, no scope issued (fail closed)",
                scope == [] and "request refused (no scope was issued)" in problems[0] and calls == 4,
                f"{calls} model calls, message: {problems[0][:70]}"))

    # 3. the breaker counts one failure per request (after its retries are used up); the fifth opens it
    for _ in range(4):  # step 2 was the first failed request
        request()
    out.append(("3 the breaker opens after 5 consecutive failed requests", breaker.opened_at is not None,
                f"failures={breaker.failures}"))

    # 4. open breaker: fail fast, the model is not called
    scope, problems, calls = request()
    out.append(("4 while open, requests fail fast and the model is not called",
                scope == [] and calls == 0 and "circuit open" in problems[0], f"{calls} model calls"))

    # 5. after the cooldown, one probe; a recovered model closes the breaker
    now[0] += 61
    model.down = False
    scope, problems, calls = request()
    out.append(("5 after the cooldown a probe goes through; recovery closes the breaker",
                bool(scope) and breaker.opened_at is None and breaker.failures == 0, f"{calls} model call, scope issued"))
    return out


if __name__ == "__main__":
    results = run()
    for name, ok, detail in results:
        print(("PASS " if ok else "FAIL ") + name + "  |  " + detail)
    ok = all(r[1] for r in results)
    print("DRILL " + ("PASS" if ok else "FAIL"))
    sys.exit(0 if ok else 1)
