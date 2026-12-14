"""End-to-end, host-safe test of main() with a fake tool and the run store."""

import sys

import main as cli
from vuln_scanner.orchestrator import ScanOrchestrator
from vuln_scanner.store import open_store
from vuln_scanner.tools.abstract import AbstractTool
from vuln_scanner.tools.enums import ScanStatus, Severity
from vuln_scanner.tools.models import Finding, ScanInput, ScanResult


class _FakeTool(AbstractTool):
    name: str = "fake_tool"
    category: str = "test"

    def build_command(self, target: str, scan_input: ScanInput) -> list[str]:
        return ["fake_tool", target]

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        return []

    def run(self, target: str, scan_input: ScanInput) -> ScanResult:
        finding = Finding(
            title="Fake finding",
            severity=Severity.HIGH,
            description="proves persistence",
            tool=self.name,
            target=target,
        )
        return ScanResult(
            tool=self.name,
            target=target,
            findings=[finding],
            status=ScanStatus.SUCCESS,
            command=["fake_tool", target],
            stdout="fake output",
            stderr="",
            exit_code=0,
        )


class _NoopDefectDojo:
    def __init__(self, *args, **kwargs):
        pass

    def push(self, results):
        return None


def _run_main(monkeypatch, tmp_path, extra_args=None):
    monkeypatch.setattr(cli, "TOOL_REGISTRY", {"fake_tool": _FakeTool})
    monkeypatch.setattr(cli, "DefectDojoClient", _NoopDefectDojo)
    monkeypatch.setattr(
        ScanOrchestrator, "_filter_tools", lambda self: [t for t in self._tools if t.name == "fake_tool"]
    )
    argv = [
        "vuln-scanner",
        "--targets",
        "127.0.0.1",
        "--no-recon",
        "--no-plugins",
        "--no-llm",
        "--formats",
        "json",
        "--output-dir",
        str(tmp_path / "reports"),
        "--db",
        str(tmp_path / "runs.db"),
    ] + list(extra_args or [])
    monkeypatch.setattr(sys, "argv", argv)
    cli.main()


def test_main_persists_run_evidence_findings_and_coverage(monkeypatch, tmp_path):
    _run_main(monkeypatch, tmp_path)

    store = open_store(tmp_path / "runs.db")
    runs = [store.get_run(run_id) for run_id in _run_ids(tmp_path)]
    assert runs and runs[0]["status"] == "completed"
    run_id = runs[0]["id"]

    tools = store.list_tool_runs(run_id)
    assert len(tools) == 1
    assert tools[0]["tool"] == "fake_tool"
    assert tools[0]["stdout_path"]
    assert "fake output" in open(tools[0]["stdout_path"]).read()

    findings = store.list_findings(run_id)
    assert len(findings) == 1
    assert findings[0]["title"] == "Fake finding"
    store.close()

    report = next((tmp_path / "reports").glob("run_*/report.json"))
    payload = report.read_text()
    assert "Fake finding" in payload
    assert '"coverage"' in payload
    assert '"tested_targets": 1' in payload

    import json

    manifest_path = next((tmp_path / "reports").glob("run_*/manifest.json"))
    manifest = json.loads(manifest_path.read_text())
    assert manifest["run_id"] == run_id
    assert manifest["reports"]
    assert manifest["config_hash"]
    assert "fake output" not in manifest_path.read_text()


def test_main_no_store_creates_no_database(monkeypatch, tmp_path):
    _run_main(monkeypatch, tmp_path, extra_args=["--no-store"])
    assert not (tmp_path / "runs.db").exists()


def _run_ids(tmp_path) -> list[str]:
    import sqlite3

    conn = sqlite3.connect(tmp_path / "runs.db")
    try:
        return [row[0] for row in conn.execute("SELECT id FROM runs")]
    finally:
        conn.close()
