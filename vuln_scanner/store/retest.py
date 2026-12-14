"""Retest one stored finding by rebuilding its tool command."""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, Field

from vuln_scanner.agents.guards import is_in_container
from vuln_scanner.config.models import AppConfig
from vuln_scanner.model import finding_fingerprint
from vuln_scanner.store.db import Store
from vuln_scanner.tools.abstract import AbstractTool
from vuln_scanner.tools.enums import ScanStatus
from vuln_scanner.tools.models import ScanInput


class RetestVerdict(str, Enum):
    REPRODUCED = "reproduced"
    NOT_REPRODUCED = "not_reproduced"
    INCONCLUSIVE = "inconclusive"
    ERROR = "error"


class RetestResult(BaseModel):
    finding_id: int
    fingerprint: str = ""
    tool: str = ""
    target: str = ""
    verdict: RetestVerdict = RetestVerdict.ERROR
    notes: str = Field(default="", description="Human-readable reason for the verdict.")


def _scan_input(config: AppConfig, target: str) -> ScanInput:
    return ScanInput(
        targets=[target],
        timeout=config.scan.timeout,
        mode=config.scan.mode,
        rate_limit=config.scan.rate_limit,
        auth=config.auth.for_target(target),
        proxy=config.scan.proxy,
    )


def _matches(stored: dict, result: object) -> bool:
    if stored.get("fingerprint_version", 1) >= 2:
        return any(finding_fingerprint(f) == stored["fingerprint"] for f in result.findings)
    return any(f.target == stored["target"] and f.title == stored["title"] for f in result.findings)


def retest_finding(
    store: Store,
    finding_id: int,
    config: AppConfig,
    registry: dict[str, type[AbstractTool]],
) -> RetestResult:
    """Re-run the originating tool and classify the result.

    ``not_reproduced`` means only that the tool no longer reports a matching
    fingerprint.  It is not proof of remediation, so the stored finding status
    is never changed here.
    """
    if not is_in_container():
        raise RuntimeError("Retest executes real tools and requires the container (VS_IN_CONTAINER=1).")

    stored = store.get_finding(finding_id)
    result = RetestResult(
        finding_id=finding_id,
        fingerprint=stored["fingerprint"],
        tool=stored["tool"],
        target=stored["target"],
    )

    if stored["tool"].startswith("agent:"):
        result.notes = "Agent findings have no registry tool to re-run; use a PoC or verifier instead."
        return result

    tool_cls = registry.get(stored["tool"])
    if tool_cls is None:
        result.notes = f"Tool '{stored['tool']}' is not registered."
        return result

    tool = tool_cls()
    if not tool.applies_to(stored["target"]):
        result.notes = f"Tool '{stored['tool']}' does not apply to target '{stored['target']}'."
        return result

    scan_result = tool.run(stored["target"], _scan_input(config, stored["target"]))
    if scan_result.status != ScanStatus.SUCCESS:
        result.verdict = RetestVerdict.INCONCLUSIVE
        result.notes = f"Tool run was {scan_result.status.value}: {scan_result.error or 'no detail'}"
        store.record_retest(
            fingerprint=result.fingerprint,
            run_id=stored["run_id"],
            verdict=result.verdict.value,
            notes=result.notes,
        )
        return result

    if _matches(stored, scan_result):
        result.verdict = RetestVerdict.REPRODUCED
        result.notes = f"Tool reported a finding matching fingerprint {stored['fingerprint'][:12]}."
    else:
        result.verdict = RetestVerdict.NOT_REPRODUCED
        result.notes = "Tool ran successfully but reported no matching fingerprint; this is not proof of remediation."

    store.record_retest(
        fingerprint=result.fingerprint,
        run_id=stored["run_id"],
        verdict=result.verdict.value,
        notes=result.notes,
    )
    return result
