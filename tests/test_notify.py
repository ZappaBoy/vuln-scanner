"""Webhook/Slack notifications for completed runs."""

from vuln_scanner.config.models import AppConfig
from vuln_scanner.model import Assessment
from vuln_scanner.notify import send_notifications
from vuln_scanner.tools.enums import Severity
from vuln_scanner.tools.models import Finding, ScanResult


class _Response:
    status_code = 200

    def raise_for_status(self):
        return None


def _assessment() -> Assessment:
    result = ScanResult(
        tool="scanner",
        target="https://lab.test/a?q=1",
        findings=[
            Finding(
                title="Critical XSS",
                severity=Severity.CRITICAL,
                description="x",
                tool="scanner",
                target="https://lab.test",
            ),
            Finding(
                title="Low info", severity=Severity.LOW, description="low", tool="scanner", target="https://lab.test"
            ),
        ],
    )
    return Assessment.from_results([result])


class _Post:
    def __init__(self, fail=False):
        self.calls = []
        self.fail = fail

    def __call__(self, url, **kwargs):
        self.calls.append((url, kwargs))
        if self.fail:
            raise RuntimeError("webhook down")
        return _Response()


def test_disabled_sends_nothing():
    post = _Post()
    assert send_notifications(AppConfig().notifications, _assessment(), "run_1", post=post) == []
    assert post.calls == []


def test_webhook_and_slack_payloads():
    config = AppConfig().notifications
    config.enabled = True
    config.webhook_url = "https://hooks.test/run"
    config.slack_webhook_url = "https://hooks.slack.test/run"
    config.min_severity = "high"
    post = _Post()
    delivered = send_notifications(config, _assessment(), "run_1", post=post)
    assert set(delivered) == {"webhook", "slack"}
    assert len(post.calls) == 2
    webhook_payload = post.calls[0][1]["json"]
    assert webhook_payload["run_id"] == "run_1"
    assert webhook_payload["by_severity"]["critical"] == 1
    assert [f["title"] for f in webhook_payload["findings"]] == ["Critical XSS"]
    slack_payload = post.calls[1][1]["json"]
    assert "Critical XSS" in slack_payload["text"]


def test_failure_is_non_fatal(caplog):
    config = AppConfig().notifications
    config.enabled = True
    config.webhook_url = "https://hooks.test/run"
    assert send_notifications(config, _assessment(), "run_1", post=_Post(fail=True)) == []
