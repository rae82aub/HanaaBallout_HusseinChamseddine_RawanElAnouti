"""Per-process fixed-window quotas for authenticated threat requests."""

from functools import wraps
from math import ceil
from threading import Lock
from time import monotonic

from flask import current_app, g, jsonify


class RateLimiter:
    def __init__(self, clock=monotonic):
        self.clock = clock
        self.lock = Lock()
        self.window = None
        self.counts = {}

    def check(self, key, limit, seconds):
        with self.lock:
            now = self.clock()
            bucket = int(now // seconds)
            window = (seconds, bucket)
            if window != self.window:
                self.window = window
                self.counts.clear()

            count = self.counts.get(key, 0)
            if count >= limit:
                return max(1, ceil((bucket + 1) * seconds - now))

            self.counts[key] = count + 1
            return None


def throttle(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        app = current_app
        retry_after = app.extensions["threat_rate_limiter"].check(
            (g.current_user["user_id"], view.__name__),
            app.config["THREAT_RATE_LIMIT"],
            app.config["THREAT_RATE_WINDOW_SECONDS"],
        )
        if retry_after is not None:
            return jsonify(message="Request rate limit exceeded"), 429, {"Retry-After": str(retry_after)}
        return view(*args, **kwargs)

    return wrapper
