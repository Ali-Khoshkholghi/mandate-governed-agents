"""Retries with backoff and a circuit breaker for model calls (copied into the orchestrator app by the build script).

Why: the model API answers 429 (RESOURCE_EXHAUSTED) in bursts, and 5xx or timeouts now and then. A transient error
should be retried with growing, jittered waits; a model that keeps failing should stop being called for a while (the
breaker opens) so requests fail fast with a clear message instead of piling up. Nothing here ever lets a request
through on failure: the caller gets `ModelUnavailable` and must refuse the request (fail closed).
"""
import random
import time


class ModelUnavailable(Exception):
    """The model could not be reached after retries, or the circuit breaker is open."""


RETRYABLE_STATUS = {408, 429, 500, 502, 503, 504}


def is_retryable(exc) -> bool:
    status = getattr(getattr(exc, "response", None), "status_code", None)
    if status is not None:
        return status in RETRYABLE_STATUS
    return type(exc).__name__ in ("Timeout", "ReadTimeout", "ConnectTimeout", "ConnectionError", "TimeoutError")


class CircuitBreaker:
    """Opens after `threshold` consecutive failed calls; stays open `cooldown` seconds; then lets one call through
    (half-open). A success closes it."""

    def __init__(self, threshold: int = 5, cooldown: float = 60.0, clock=time.monotonic):
        self.threshold, self.cooldown, self.clock = threshold, cooldown, clock
        self.failures, self.opened_at = 0, None

    def allow(self) -> bool:
        if self.opened_at is None:
            return True
        return self.clock() - self.opened_at >= self.cooldown  # half-open: one probe call

    def success(self):
        self.failures, self.opened_at = 0, None

    def failure(self):
        self.failures += 1
        if self.failures >= self.threshold:
            self.opened_at = self.clock()


BREAKER = CircuitBreaker()


def call_with_retry(fn, attempts: int = 4, base_delay: float = 2.0, max_delay: float = 30.0,
                    breaker: CircuitBreaker | None = None, sleep=time.sleep, rand=random.random):
    """Call fn(); retry retryable errors with exponential backoff and jitter. Raises ModelUnavailable on failure."""
    breaker = BREAKER if breaker is None else breaker
    if not breaker.allow():
        raise ModelUnavailable("model temporarily unavailable (circuit open); try again shortly")
    last = None
    for i in range(attempts):
        try:
            out = fn()
            breaker.success()
            return out
        except Exception as e:  # noqa: BLE001
            last = e
            if not is_retryable(e):
                breaker.failure()
                raise ModelUnavailable(f"model call failed: {type(e).__name__}") from e
            if i < attempts - 1:
                sleep(min(max_delay, base_delay * 2 ** i) * (0.5 + rand() / 2))
    breaker.failure()
    raise ModelUnavailable(f"model unavailable after {attempts} attempts: {type(last).__name__}") from last
