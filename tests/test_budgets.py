"""Whole-task budget ledger and sequential enforcement."""

import asyncio
from pathlib import Path

from vuln_scanner.agents.budgets import UsageLedger
from vuln_scanner.agents.models import AgentConfig, AgentKind, AgentReport, AgentStatus, OrchestrationConfig
from vuln_scanner.config.loader import build_arg_parser, load_config


def test_ledger_counts_and_exhausts():
    ledger = UsageLedger(task_budget_tokens=1000, task_budget_turns=2)
    assert ledger.can_start(estimated_tokens=400, estimated_turns=1)
    ledger.record(600, 1)
    assert ledger.remaining_tokens == 400
    assert ledger.turns_used == 1
    assert ledger.can_start(estimated_tokens=300, estimated_turns=1)
    assert not ledger.can_start(estimated_tokens=500, estimated_turns=1)
    ledger.record(400, 1)
    assert ledger.exhausted
    assert not ledger.can_start()


def test_ledger_wrap_up_fraction():
    ledger = UsageLedger(task_budget_tokens=1000, wrap_up_fraction=0.9)
    ledger.record(950, 1)
    assert ledger.near_limit
    ledger2 = UsageLedger(task_budget_tokens=1000, wrap_up_fraction=0.9)
    ledger2.record(100, 1)
    assert not ledger2.near_limit


def test_ledger_unbounded():
    ledger = UsageLedger()
    ledger.record(10**9, 100)
    assert not ledger.exhausted
    assert ledger.can_start()


def test_orchestration_config_parses_budgets(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    cfg = tmp_path / "config.toml"
    cfg.write_text(
        "[agents]\nenabled = true\n[agents.orchestration]\nenabled = true\n"
        "task_budget_tokens = 1234\ntask_budget_turns = 5\nwrap_up_fraction = 0.8\n"
    )
    config = load_config(build_arg_parser().parse_args(["--config", str(cfg)]))
    orchestration = config.build_agents_config().orchestration
    assert orchestration.task_budget_tokens == 1234
    assert orchestration.task_budget_turns == 5
    assert orchestration.wrap_up_fraction == 0.8


def test_sequential_path_stops_when_budget_is_spent(tmp_path):
    from vuln_scanner.agents.runner import AgentOrchestrator
    from vuln_scanner.config.models import AppConfig

    orchestrator = AgentOrchestrator.__new__(AgentOrchestrator)
    orchestrator._cfg = AppConfig().build_agents_config()
    orchestrator._ledger = UsageLedger(task_budget_tokens=100, task_budget_turns=10)
    from types import SimpleNamespace

    orchestrator._llm = SimpleNamespace(log_responses=False)

    calls = 0

    async def fake_run_one(agent_cfg, assessment):
        nonlocal calls
        calls += 1
        return AgentReport(
            agent_name=agent_cfg.name,
            kind=agent_cfg.kind,
            status=AgentStatus.COMPLETED,
            summary="done",
            tokens_used=80,
        )

    orchestrator._run_one = fake_run_one
    agents = [AgentConfig(name=f"a{i}", kind=AgentKind.BUG_BOUNTY) for i in range(3)]
    reports = asyncio.run(orchestrator._run_all(agents, None))
    assert calls == 2  # 80 tokens, then 160 > 100; third is not started
    assert len(reports) == 2
