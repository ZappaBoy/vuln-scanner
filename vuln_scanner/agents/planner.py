"""Deterministic planner: turn coverage gaps and findings into intents.

No LLM is required for the first step.  The planner answers "what should we do
next?" from persisted evidence, and the existing role agents execute each
intent.  An LLM planner can later rank or expand this list without changing
the queue contract.
"""

from __future__ import annotations

from vuln_scanner.agents.intents import Intent, IntentQueue
from vuln_scanner.model import Assessment
from vuln_scanner.tools.enums import CoverageReason, Severity


def _role_for_target(target: str) -> str:
    value = (target or "").lower()
    if value.startswith(("http://", "https://")):
        return "web"
    if value.startswith("/") or value.startswith("."):
        return "web"
    if any(char.isdigit() for char in value) and ("." in value or ":" in value):
        return "network"
    return "recon"


class Planner:
    def __init__(self, max_intents: int = 20) -> None:
        self._max_intents = max_intents

    def plan(self, assessment: Assessment) -> list[Intent]:
        """Return prioritized, deduplicated intents for this assessment."""
        self._queue = IntentQueue(max_intents=self._max_intents)
        for gap in assessment.coverage.gaps:
            if gap.reason in (CoverageReason.OUT_OF_SCOPE, CoverageReason.TYPE_GATED):
                continue
            if gap.tool:
                detail = f" Detail: {gap.detail}" if gap.detail else ""
                objective = f"Retry failed tool '{gap.tool}' on {gap.target} and capture evidence.{detail}"
            else:
                objective = f"Investigate untested asset {gap.target} and record coverage evidence."
            self._queue.add(
                Intent(
                    role=_role_for_target(gap.target),
                    objective=objective,
                    target=gap.target,
                    rationale=f"coverage:{gap.reason.value}",
                    priority=3,
                )
            )

        for group in assessment.deduplicated_findings:
            finding = group.finding
            if finding.severity not in (Severity.CRITICAL, Severity.HIGH):
                continue
            role = "exploit" if finding.severity == Severity.CRITICAL else _role_for_target(finding.target)
            self._queue.add(
                Intent(
                    role=role,
                    objective=f"Validate and prove: {finding.title} on {finding.target}.",
                    target=finding.target,
                    rationale=f"finding:{finding.fingerprint[:12]}",
                    priority=0 if finding.severity == Severity.CRITICAL else 1,
                )
            )

        return sorted(self._queue.all(), key=lambda intent: (intent.priority, intent.id))
