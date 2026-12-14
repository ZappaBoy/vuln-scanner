"""Deterministic planner: coverage gaps and findings become intents."""

from vuln_scanner.agents.planner import Planner
from vuln_scanner.model import Assessment, CoverageGap, build_coverage_summary
from vuln_scanner.tools.enums import CoverageReason, ScanStatus, Severity
from vuln_scanner.tools.models import Finding, ScanResult


def _finding(title="SQL injection in id", severity=Severity.CRITICAL) -> Finding:
    return Finding(
        title=title,
        severity=severity,
        description=title,
        tool="sqlmap",
        target="https://lab.test/item?id=1",
        cwe=["CWE-89"],
    )


def test_failed_tool_becomes_intent():
    result = ScanResult(
        tool="nikto",
        target="https://lab.test",
        status=ScanStatus.FAILED,
        error="tool died",
    )
    assessment = Assessment.from_results([result])
    intents = Planner(max_intents=5).plan(assessment)
    assert any("nikto" in intent.objective for intent in intents)
    assert any(intent.target == "https://lab.test" for intent in intents)


def test_critical_finding_becomes_intent():
    result = ScanResult(
        tool="sqlmap",
        target="https://lab.test/item?id=1",
        findings=[_finding()],
        status=ScanStatus.SUCCESS,
    )
    assessment = Assessment.from_results([result])
    intents = Planner(max_intents=5).plan(assessment)
    assert any("SQL injection" in intent.objective for intent in intents)
    assert any(intent.role == "exploit" for intent in intents)


def test_intents_are_deduplicated_and_capped():
    finding = _finding()
    result = ScanResult(tool="sqlmap", target=finding.target, findings=[finding], status=ScanStatus.SUCCESS)
    assessment = Assessment.from_results([result, result])
    intents = Planner(max_intents=1).plan(assessment)
    assert len(intents) == 1


def test_out_of_scope_gap_does_not_become_intent():
    coverage = build_coverage_summary(
        [],
        targets=["https://lab.test"],
        gaps=[CoverageGap(tool="x", target="https://lab.test", reason=CoverageReason.OUT_OF_SCOPE)],
    )
    assessment = Assessment.from_results([], coverage=coverage)
    assert Planner().plan(assessment) == []


def test_planner_worker_runs_intents(tmp_path):
    import asyncio

    from vuln_scanner.agents.budgets import UsageLedger
    from vuln_scanner.agents.models import AgentReport, AgentStatus
    from vuln_scanner.agents.runner import AgentOrchestrator
    from vuln_scanner.config.models import AppConfig

    result = ScanResult(
        tool="nikto",
        target="https://lab.test",
        status=ScanStatus.FAILED,
        error="tool died",
    )
    assessment = Assessment.from_results([result])

    orchestrator = AgentOrchestrator.__new__(AgentOrchestrator)
    config = AppConfig().build_agents_config()
    config.orchestration.enabled = True
    config.orchestration.mode = "planner_worker"
    orchestrator._cfg = config
    orchestrator._ledger = UsageLedger()
    orchestrator._run_dir = tmp_path
    calls = []

    async def fake_run_role(role, prompt, **kwargs):
        calls.append((role.name, prompt))
        return AgentReport(
            agent_name=role.name,
            kind=role.kind,
            status=AgentStatus.COMPLETED,
            summary="done",
            tokens_used=10,
        )

    orchestrator.run_role_agent = fake_run_role
    reports = asyncio.run(orchestrator._run_planner(assessment))
    assert len(reports) == 1
    assert "nikto" in calls[0][1]
