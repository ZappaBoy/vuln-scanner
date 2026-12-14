"""Global per-host noise governor for tool launches."""

from __future__ import annotations

import random
import re
import threading
import time
from dataclasses import dataclass
from typing import Callable
from urllib.parse import urlsplit

from vuln_scanner.config.models import ThrottleConfig

_DEFAULT_PORTS = {"http": 80, "https": 443}
_STATUS = re.compile(r"\b(429|503)\b")


def host_key(target: str) -> str:
    """Reduce a target to host:port for independent per-host pacing."""
    raw = (target or "").strip()
    if not raw or raw.startswith(("/", ".", "~")):
        return "local"
    parsed = urlsplit(raw if "://" in raw else f"//{raw}")
    host = (parsed.hostname or "local").lower()
    if ":" in host:
        host = f"[{host}]"
    port = parsed.port or _DEFAULT_PORTS.get(parsed.scheme.lower())
    return f"{host}:{port}" if port is not None else host


@dataclass
class _HostState:
    tokens: float
    last: float
    in_flight: int = 0
    backoff: float = 0.0
    backoff_until: float = 0.0


class HostRateLimiter:
    """Token bucket + in-flight cap + jitter + exponential 429/503 backoff."""

    def __init__(
        self,
        config: ThrottleConfig,
        *,
        default_rate: float | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.config = config
        self._rate = config.requests_per_second if config.requests_per_second is not None else default_rate
        self._burst = max(1, config.burst)
        self._max_in_flight = max(0, config.max_in_flight_per_host)
        self._clock = clock
        self._sleep = sleep
        self._condition = threading.Condition()
        self._states: dict[str, _HostState] = {}

    def _state(self, host: str) -> _HostState:
        state = self._states.get(host)
        if state is None:
            state = _HostState(tokens=float(self._burst), last=self._clock())
            self._states[host] = state
        return state

    def acquire(self, host: str) -> None:
        if not self.config.enabled:
            return
        while True:
            with self._condition:
                state = self._state(host)
                now = self._clock()
                if now < state.backoff_until:
                    wait: float | None = state.backoff_until - now
                elif self._max_in_flight and state.in_flight >= self._max_in_flight:
                    wait = None
                else:
                    self._refill(state, now)
                    if state.tokens >= 1.0:
                        state.tokens -= 1.0
                        state.in_flight += 1
                        jitter = random.uniform(0, self.config.jitter_ms / 1000) if self.config.jitter_ms else 0.0
                        break
                    rate = self._rate or 0
                    wait = (1.0 - state.tokens) / rate if rate > 0 else 1.0
            if wait is None:
                self._condition.wait(timeout=0.05)
            elif wait > 0:
                self._sleep(wait)
        if jitter:
            self._sleep(jitter)

    def _refill(self, state: _HostState, now: float) -> None:
        if self._rate is None:
            state.tokens = float(self._burst)
        else:
            state.tokens = min(float(self._burst), state.tokens + (now - state.last) * self._rate)
        state.last = now

    def release(self, host: str) -> None:
        if not self.config.enabled:
            return
        with self._condition:
            state = self._state(host)
            state.in_flight = max(0, state.in_flight - 1)
            self._condition.notify_all()

    def record_status(self, host: str, status: int) -> None:
        if not self.config.enabled:
            return
        with self._condition:
            state = self._state(host)
            if status in (429, 503):
                state.backoff = min(
                    self.config.max_backoff_seconds,
                    state.backoff * 2 if state.backoff else self.config.backoff_seconds,
                )
                state.backoff_until = self._clock() + state.backoff
            elif 200 <= status < 400:
                state.backoff = 0.0
                state.backoff_until = 0.0
            self._condition.notify_all()

    def observe_result(self, host: str, text: str) -> None:
        match = _STATUS.search(text or "")
        if match:
            self.record_status(host, int(match.group(1)))

    def in_flight(self, host: str) -> int:
        with self._condition:
            return self._state(host).in_flight
