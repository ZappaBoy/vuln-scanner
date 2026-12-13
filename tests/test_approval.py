"""Interactive approval gate for live agent actions."""

import io
from pathlib import Path

from vuln_scanner.agents.agent_tools import run_code, run_tool
from vuln_scanner.agents.approval import console_approval
from vuln_scanner.agents.audit import ActionLog
from vuln_scanner.agents.deps import AgentDeps
from vuln_scanner.agents.models import (
    AgentConfig,
    AgentKind,
    AgentsConfig,
    ApprovalDecision,
    ApprovalRequest,
)
from vuln_scanner.scope import ScopeValidator
from vuln_scanner.tools.abstract import AbstractTool
from vuln_scanner.tools.models import ExecResult


class _FakeTool(AbstractTool):
    name: str = "fake_tool"
    category: str = "test"

    def build_command(self, target: str, scan_input) -> list[str]:
        return ["fake_tool"]

    def parse_output(self, raw: str, target: str) -> list:
        return []

    def exec(self, argv, *, timeout, target=None) -> ExecResult:
        return ExecResult(
            tool=self.name,
            binary="fake_tool",
            argv=argv,
            stdout="ok",
            stderr="",
            exit_code=0,
        )


def _deps(tmp_path: Path, *, mode="auto", callback=None, kind=AgentKind.BUG_BOUNTY) -> AgentDeps:
    return AgentDeps(
        agent=AgentConfig(name="hunter", kind=kind),
        agents_cfg=AgentsConfig(),
        scope=ScopeValidator(include=[], exclude=[], strict=False),
        audit=ActionLog(tmp_path, "hunter"),
        artifact_dir=Path(tmp_path),
        allowlist={"t.lab"},
        approval_mode=mode,
        approval_callback=callback,
    )


def _register_fake(monkeypatch):
    from vuln_scanner import tools

    monkeypatch.setitem(tools.TOOL_REGISTRY, "fake_tool", _FakeTool)


def test_auto_mode_does_not_call_callback(tmp_path, monkeypatch):
    _register_fake(monkeypatch)
    monkeypatch.setenv("VS_IN_CONTAINER", "1")

    def callback(request):
        raise AssertionError("callback must not run in auto mode")

    out = run_tool(_deps(tmp_path, callback=callback), "fake_tool", ["-x"], target="t.lab")
    assert "ok" in out["stdout"]


def test_interactive_allow_executes(tmp_path, monkeypatch):
    _register_fake(monkeypatch)
    monkeypatch.setenv("VS_IN_CONTAINER", "1")
    seen: list[ApprovalRequest] = []

    def callback(request):
        seen.append(request)
        return ApprovalDecision.ALLOW

    out = run_tool(_deps(tmp_path, mode="interactive", callback=callback), "fake_tool", ["-x"], target="t.lab")
    assert "ok" in out["stdout"]
    assert seen[0].action == "run_tool"
    assert "fake_tool" in seen[0].detail


def test_interactive_deny_blocks_execution(tmp_path, monkeypatch):
    _register_fake(monkeypatch)
    monkeypatch.setenv("VS_IN_CONTAINER", "1")
    deps = _deps(tmp_path, mode="interactive", callback=lambda request: ApprovalDecision.DENY)
    out = run_tool(deps, "fake_tool", ["-x"], target="t.lab")
    assert "approval" in out["error"].lower()
    audit = (tmp_path / "hunter.jsonl").read_text()
    assert '"approval": "deny"' in audit


def test_interactive_without_callback_fails_closed(tmp_path, monkeypatch):
    _register_fake(monkeypatch)
    monkeypatch.setenv("VS_IN_CONTAINER", "1")
    out = run_tool(_deps(tmp_path, mode="interactive"), "fake_tool", ["-x"], target="t.lab")
    assert "approval" in out["error"].lower()


def test_console_approval_denies_non_tty():
    request = ApprovalRequest(action="run_code", detail="print(1)")
    assert console_approval(request, stdin=io.StringIO()) == ApprovalDecision.DENY


def test_run_code_gate_blocks_before_sandbox(tmp_path):
    deps = _deps(tmp_path, mode="interactive", callback=lambda request: ApprovalDecision.DENY)
    out = run_code(deps, "python", "print('x')")
    assert out["executed"] is False
    assert "approval" in out["error"].lower()


def test_agents_config_approval_mode(tmp_path, monkeypatch):
    from vuln_scanner.config.loader import build_arg_parser, load_config

    monkeypatch.chdir(tmp_path)
    cfg = tmp_path / "config.toml"
    cfg.write_text('[agents]\napproval_mode = "interactive"\n')
    args = build_arg_parser().parse_args(["--config", str(cfg)])
    config = load_config(args)
    assert config.build_agents_config().approval_mode == "interactive"


def test_cli_interactive_overrides_config(tmp_path, monkeypatch):
    from vuln_scanner.config.loader import build_arg_parser, load_config

    monkeypatch.chdir(tmp_path)
    args = build_arg_parser().parse_args(["--interactive"])
    config = load_config(args)
    assert config.build_agents_config().approval_mode == "interactive"
