"""Non-blocking webhook/Slack notifications for completed runs."""

from __future__ import annotations

import logging
from typing import Any, Callable

import requests

from vuln_scanner.agents.scrub import scrub_text
from vuln_scanner.config.models import NotificationConfig
from vuln_scanner.model import Assessment
from vuln_scanner.tools.enums import severity_passes

log = logging.getLogger(__name__)


def build_payload(assessment: Assessment, run_id: str, min_severity: str) -> dict[str, Any]:
    findings = []
    for group in assessment.deduplicated_findings:
        finding = group.finding
        if not severity_passes(finding.severity, min_severity):
            continue
        findings.append(
            {
                "title": scrub_text(finding.title),
                "severity": finding.severity.value,
                "target": finding.target,
                "tool": finding.tool,
                "cve": finding.cve,
                "cwe": finding.cwe,
                "fingerprint": finding.fingerprint,
            }
        )
    return {
        "run_id": run_id,
        "by_severity": assessment.stats.by_severity,
        "unique_findings": assessment.stats.unique_findings,
        "findings": findings,
    }


def send_notifications(
    config: NotificationConfig,
    assessment: Assessment,
    run_id: str,
    *,
    post: Callable[..., Any] = requests.post,
) -> list[str]:
    """Deliver configured notifications.  Failures log and never abort a scan."""
    if not config.enabled:
        return []
    payload = build_payload(assessment, run_id, config.min_severity)
    delivered: list[str] = []

    if config.webhook_url:
        try:
            response = post(config.webhook_url, json=payload, timeout=config.timeout)
            response.raise_for_status()
            delivered.append("webhook")
        except Exception as exc:  # noqa: BLE001 - notifications are best-effort
            log.warning("Webhook notification failed: %s", exc)

    if config.slack_webhook_url:
        counts = ", ".join(f"{count} {sev}" for sev, count in sorted(payload["by_severity"].items()))
        titles = "\n".join(f"- [{item['severity']}] {item['title']}" for item in payload["findings"][:10])
        text = f"vuln-scanner {run_id}: {counts or 'no findings'}"
        if titles:
            text += f"\n{titles}"
        try:
            response = post(config.slack_webhook_url, json={"text": text}, timeout=config.timeout)
            response.raise_for_status()
            delivered.append("slack")
        except Exception as exc:  # noqa: BLE001
            log.warning("Slack notification failed: %s", exc)

    return delivered
