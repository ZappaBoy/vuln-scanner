"""Resume support: reconstruct completed results and skip finished pairs."""

import asyncio
from pathlib import Path

from vuln_scanner.config.models import AppConfig
from vuln_scanner.model import deduplicate_findings
from vuln_scanner.orchestrator import ScanOrchestrator
from vuln_scanner.store import open_store
from vuln_scanner.tools.abstract import AbstractTool
from vuln_scanner.tools.enums import ScanStatus, Severity
from vuln_scanner.tools.models import Finding, ScanInput, ScanResult


def _store(tmp_path: Path):
    store = open_store(tmp_path / "runs.db")
    store.start_run(
        "run_1",
        mode="passive",
        targets=["https://lab.test"],
        config_json="{}",
        config_hash="h",
        report_dir=str(tmp_path),
    )
    return store


def _record_run(store, tool: str, target: str, *, status="success", findings=()):
    store.record_tool_run(
        "run_1",
        tool=tool,
        target=target,
        status=status,
        started_at="2026-12-13T00:00:00+00:00",
        duration=1.0,
        exit_code=0,
        command=[tool, target],
        stdout_path=None,
        stderr_path=None,
        raw_sha256=None,
        error=None,
        log_path=None,
    )
    if findings:
        store.record_findings("run_1", list(findings))


def _finding(title="XSS in q") -> Finding:
    return Finding(
        title=title,
        severity=Severity.HIGH,
        description=title,
        tool="nmap",
        target="https://lab.test/a?q=1",
        cwe=["CWE-79"],
    )


def test_load_results_reconstructs_findings_and_empty_tools(tmp_path):
    store = _store(tmp_path)
    group = deduplicate_findings([("nmap", _finding())])[0]
    _record_run(store, "nmap", "https://lab.test/a?q=1", findings=[group])
    _record_run(store, "nikto", "https://lab.test", findings=[])

    results = store.load_results("run_1")
    assert [r.tool for r in results] == ["nmap", "nikto"]
    assert results[0].findings[0].title == "XSS in q"
    assert results[0].command == ["nmap", "https://lab.test/a?q=1"]
    assert results[1].findings == []
    assert results[0].status == ScanStatus.SUCCESS
    store.close()


def test_load_results_excludes_failed_by_default(tmp_path):
    store = _store(tmp_path)
    _record_run(store, "broken", "https://lab.test", status="failed")
    assert store.load_results("run_1") == []
    assert [r.tool for r in store.load_results("run_1", only_completed=False)] == ["broken"]
    store.close()


def test_completed_pairs_and_latest_incomplete(tmp_path):
    store = _store(tmp_path)
    _record_run(store, "nmap", "https://lab.test", status="success")
    _record_run(store, "nikto", "https://lab.test", status="failed")
    assert store.completed_pairs("run_1") == {("nmap", "https://lab.test")}

    store.finish_run("run_1", status="failed", exit_code=1)
    assert store.latest_incomplete()["id"] == "run_1"
    store.close()


class _CountingTool(AbstractTool):
    name: str = "counting"
    category: str = "test"
    calls: int = 0

    def build_command(self, target: str, scan_input: ScanInput) -> list[str]:
        return ["true"]

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        return []

    def run(self, target: str, scan_input: ScanInput) -> ScanResult:
        self.calls += 1
        return ScanResult(tool=self.name, target=target)


def test_orchestrator_skips_completed_pairs(tmp_path):
    config = AppConfig()
    config.scan.targets = ["https://lab.test"]
    tool = _CountingTool()
    orchestrator = ScanOrchestrator(
        config=config,
        tools=[tool],
        skip_pairs={("counting", "https://lab.test")},
    )

    async def _run():
        return await orchestrator._run_flat([tool], ["https://lab.test"], 1)

    assert asyncio.run(_run()) == []
    assert tool.calls == 0


_CALLS = {"fake_tool": 0}


class _ResumeFakeTool(AbstractTool):
    name: str = "fake_tool"
    category: str = "test"

    def build_command(self, target: str, scan_input: ScanInput) -> list[str]:
        return ["fake_tool", target]

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        return []

    def run(self, target: str, scan_input: ScanInput) -> ScanResult:
        _CALLS["fake_tool"] += 1
        finding = Finding(
            title="Fake finding",
            severity=Severity.HIGH,
            description="new",
            tool=self.name,
            target=target,
        )
        return ScanResult(tool=self.name, target=target, findings=[finding], status=ScanStatus.SUCCESS)


class _NoopDefectDojo:
    def __init__(self, *args, **kwargs):
        pass

    def push(self, results):
        return None


def _prepare_run(tmp_path: Path, *, complete_fake: bool):
    from vuln_scanner.tools.models import Finding as F

    db = tmp_path / "runs.db"
    run_dir = tmp_path / "reports" / "run_resume"
    run_dir.mkdir(parents=True)
    store = open_store(db)
    store.start_run(
        "run_resume",
        mode="passive",
        targets=["127.0.0.1"],
        config_json="{}",
        config_hash="h",
        report_dir=str(run_dir),
    )
    store.finish_run("run_resume", status="failed", exit_code=1)

    if complete_fake:
        tool, title = "fake_tool", "Prior fake"
    else:
        tool, title = "prior_tool", "Prior finding"
    prior = F(
        title=title,
        severity=Severity.MEDIUM,
        description="prior",
        tool=tool,
        target="127.0.0.1",
    )
    group = deduplicate_findings([(tool, prior)])[0]
    store.record_tool_run(
        "run_resume",
        tool=tool,
        target="127.0.0.1",
        status="success",
        started_at="2026-12-13T00:00:00+00:00",
        duration=1.0,
        exit_code=0,
        command=[tool, "127.0.0.1"],
        stdout_path=None,
        stderr_path=None,
        raw_sha256=None,
        error=None,
        log_path=None,
    )
    store.record_findings("run_resume", [group])
    store.close()
    return db, run_dir


def _run_resume(monkeypatch, tmp_path: Path, db: Path):
    import sys

    import main as cli

    _CALLS["fake_tool"] = 0
    monkeypatch.setattr(cli, "TOOL_REGISTRY", {"fake_tool": _ResumeFakeTool})
    monkeypatch.setattr(cli, "DefectDojoClient", _NoopDefectDojo)
    monkeypatch.setattr(
        ScanOrchestrator, "_filter_tools", lambda self: [t for t in self._tools if t.name == "fake_tool"]
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "vuln-scanner",
            "--resume",
            "run_resume",
            "--no-recon",
            "--no-plugins",
            "--no-llm",
            "--formats",
            "json",
            "--db",
            str(db),
        ],
    )
    cli.main()


def test_resume_runs_pending_and_merges_prior_results(monkeypatch, tmp_path):
    db, run_dir = _prepare_run(tmp_path, complete_fake=False)
    _run_resume(monkeypatch, tmp_path, db)

    assert _CALLS["fake_tool"] == 1
    store = open_store(db)
    assert store.get_run("run_resume")["status"] == "completed"
    assert {r["tool"] for r in store.list_tool_runs("run_resume")} == {"prior_tool", "fake_tool"}
    store.close()
    report = (run_dir / "report.json").read_text()
    assert "Prior finding" in report
    assert "Fake finding" in report


def test_resume_skips_completed_pair(monkeypatch, tmp_path):
    db, run_dir = _prepare_run(tmp_path, complete_fake=True)
    _run_resume(monkeypatch, tmp_path, db)

    assert _CALLS["fake_tool"] == 0
    store = open_store(db)
    tools = store.list_tool_runs("run_resume")
    assert len(tools) == 1
    assert tools[0]["tool"] == "fake_tool"
    store.close()
    assert "Prior fake" in (run_dir / "report.json").read_text()
