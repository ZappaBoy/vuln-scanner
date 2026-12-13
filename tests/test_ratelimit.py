"""Per-host noise governor: rate, burst, in-flight, jitter and backoff."""

import threading

from vuln_scanner.config.models import ThrottleConfig
from vuln_scanner.ratelimit import HostRateLimiter, host_key


class FakeClock:
    def __init__(self):
        self.now = 0.0
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def _limiter(clock: FakeClock, **kwargs) -> HostRateLimiter:
    return HostRateLimiter(ThrottleConfig(enabled=True, **kwargs), clock=clock, sleep=clock.sleep)


def test_host_key_includes_port():
    assert host_key("https://Lab.Test:8443/a") == "lab.test:8443"
    assert host_key("https://lab.test/a") == "lab.test:443"
    assert host_key("/src/app") == "local"


def test_disabled_limiter_never_sleeps():
    clock = FakeClock()
    limiter = HostRateLimiter(ThrottleConfig(enabled=False, requests_per_second=1), clock=clock, sleep=clock.sleep)
    limiter.acquire("lab.test")
    assert clock.sleeps == []


def test_token_bucket_rate_and_burst():
    clock = FakeClock()
    limiter = _limiter(clock, requests_per_second=2, burst=1)
    limiter.acquire("lab.test")
    limiter.acquire("lab.test")
    assert len(clock.sleeps) == 1
    assert clock.sleeps[0] == 0.5
    limiter.release("lab.test")
    limiter.release("lab.test")

    clock2 = FakeClock()
    burst = _limiter(clock2, requests_per_second=2, burst=2)
    burst.acquire("lab.test")
    burst.acquire("lab.test")
    assert clock2.sleeps == []
    burst.acquire("lab.test")
    assert len(clock2.sleeps) == 1


def test_jitter_is_bounded():
    clock = FakeClock()
    limiter = _limiter(clock, requests_per_second=None, jitter_ms=100)
    limiter.acquire("lab.test")
    assert len(clock.sleeps) == 1
    assert 0 <= clock.sleeps[0] <= 0.1


def test_429_sets_backoff():
    clock = FakeClock()
    limiter = _limiter(clock, requests_per_second=None, backoff_seconds=5, max_backoff_seconds=20)
    limiter.record_status("lab.test", 429)
    limiter.acquire("lab.test")
    assert clock.sleeps and clock.sleeps[0] >= 5


def test_backoff_is_capped():
    clock = FakeClock()
    limiter = _limiter(clock, requests_per_second=None, backoff_seconds=5, max_backoff_seconds=8)
    for _ in range(5):
        limiter.record_status("lab.test", 503)
    limiter.acquire("lab.test")
    assert clock.sleeps[0] <= 8


def test_max_in_flight_blocks_until_release():
    limiter = HostRateLimiter(ThrottleConfig(enabled=True, max_in_flight_per_host=1))
    started = threading.Event()

    def worker():
        limiter.acquire("lab.test")
        started.set()

    thread = threading.Thread(target=worker)
    thread.start()
    assert started.wait(1)
    assert limiter.in_flight("lab.test") == 1
    limiter.release("lab.test")
    thread.join(timeout=1)
    assert not thread.is_alive()
    assert limiter.in_flight("lab.test") == 0


def test_throttle_config_toml_env_and_cli(monkeypatch, tmp_path):
    from argparse import Namespace

    from vuln_scanner.config.loader import build_arg_parser, load_config

    monkeypatch.chdir(tmp_path)
    cfg = tmp_path / "config.toml"
    cfg.write_text("[scan.throttle]\nenabled = true\nrequests_per_second = 2.5\nburst = 4\n")
    args = build_arg_parser().parse_args(["--config", str(cfg)])
    config = load_config(args)
    assert config.scan.throttle.enabled is True
    assert config.scan.throttle.requests_per_second == 2.5
    assert config.scan.throttle.burst == 4

    monkeypatch.setenv("VS_THROTTLE_ENABLED", "true")
    monkeypatch.setenv("VS_THROTTLE_RATE", "7")
    config = load_config(build_arg_parser().parse_args([]))
    assert config.scan.throttle.enabled is True
    assert config.scan.throttle.requests_per_second == 7

    args = build_arg_parser().parse_args(["--no-throttle", "--throttle-burst", "9"])
    config = load_config(args)
    assert config.scan.throttle.enabled is False
    assert config.scan.throttle.burst == 9

    args: Namespace = build_arg_parser().parse_args(["--throttle-rate", "3.5"])
    config = load_config(args)
    assert config.scan.throttle.requests_per_second == 3.5
