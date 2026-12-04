"""A per-dependency circuit breaker with a single half-open probe."""

from threading import Lock
from time import monotonic

from service_errors import DependencyUnavailable


class CircuitOpen(DependencyUnavailable):
    """The dependency call was suppressed by the circuit breaker."""


class CircuitBreaker:
    def __init__(self, name, threshold, recovery_seconds, logger, clock=monotonic):
        self.name = name
        self.threshold = threshold
        self.recovery_seconds = recovery_seconds
        self.logger = logger
        self.clock = clock
        self._lock = Lock()
        self._state = "closed"
        self._failures = 0
        self._opened_at = 0
        self._generation = 0

    @property
    def state(self):
        with self._lock:
            return self._state

    def _transition(self, state):
        self.logger.info("Circuit %s transitioned %s -> %s", self.name, self._state, state)
        self._state = state
        self._generation += 1

    def _acquire(self):
        with self._lock:
            if self._state == "half-open":
                raise CircuitOpen(f"{self.name}: recovery probe in progress")
            if self._state == "open":
                if self.clock() - self._opened_at < self.recovery_seconds:
                    raise CircuitOpen(f"{self.name}: circuit open")
                self._transition("half-open")
            return self._generation

    def _complete(self, generation, succeeded):
        with self._lock:
            if generation != self._generation:
                return
            if succeeded:
                self._failures = 0
                if self._state == "half-open":
                    self._transition("closed")
                return
            self._failures += 1
            if self._state == "half-open" or self._failures >= self.threshold:
                self._opened_at = self.clock()
                self._transition("open")

    def call(self, operation, *args):
        generation = self._acquire()
        try:
            result = operation(*args)
        except Exception:
            # Always release a half-open probe, including unexpected downstream errors.
            self._complete(generation, False)
            raise
        self._complete(generation, True)
        return result
