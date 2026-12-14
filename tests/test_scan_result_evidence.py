"""ScanResult carries execution evidence without changing report serialization."""

import json
from unittest.mock import MagicMock, patch

from vuln_scanner.tools.abstract import AbstractTool
from vuln_scanner.tools.enums import ScanMode
from vuln_scanner.tools.models import Finding, ScanInput, ScanResult


class _EchoTool(AbstractTool):
    name: str = "echo_tool"
    category: str = "test"

    def build_command(self, target: str, scan_input: ScanInput) -> list[str]:
        return ["echo", "hello"]

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        return []


def _scan_input() -> ScanInput:
    return ScanInput(targets=["http://example.com"], timeout=10, mode=ScanMode.ACTIVE)


def test_evidence_fields_default_empty():
    result = ScanResult(tool="nmap", target="10.0.0.1")
    assert result.command == []
    assert result.stdout == ""
    assert result.stderr == ""
    assert result.exit_code is None


def test_evidence_excluded_from_model_dump():
    result = ScanResult(
        tool="nmap",
        target="10.0.0.1",
        command=["nmap", "--script", "http-title"],
        stdout="raw stdout",
        stderr="raw stderr",
        exit_code=0,
    )
    dumped = result.model_dump(mode="json")
    assert "command" not in dumped
    assert "stdout" not in dumped
    assert "stderr" not in dumped
    assert "exit_code" not in dumped
    assert "raw stdout" not in json.dumps(dumped)


def test_success_populates_evidence():
    tool = _EchoTool()
    proc = MagicMock()
    proc.communicate.return_value = ("hello world", "warning")
    proc.returncode = 0
    proc.pid = 1234

    with patch("subprocess.Popen", return_value=proc):
        result = tool.run("http://example.com", _scan_input())

    assert result.command == ["echo", "hello"]
    assert result.stdout == "hello world"
    assert result.stderr == "warning"
    assert result.exit_code == 0


def test_nonzero_exit_populates_evidence():
    tool = _EchoTool()
    proc = MagicMock()
    proc.communicate.return_value = ("", "boom")
    proc.returncode = 2
    proc.pid = 1234

    with patch("subprocess.Popen", return_value=proc):
        result = tool.run("http://example.com", _scan_input())

    assert result.command == ["echo", "hello"]
    assert result.stderr == "boom"
    assert result.exit_code == 2
    assert result.status.value == "failed"


def test_missing_binary_populates_command():
    tool = _EchoTool()
    with patch("subprocess.Popen", side_effect=FileNotFoundError):
        result = tool.run("http://example.com", _scan_input())

    assert result.command == ["echo", "hello"]
    assert result.exit_code is None
    assert result.status.value == "failed"


def test_json_report_contains_no_execution_evidence(tmp_path):
    from vuln_scanner.model import Assessment
    from vuln_scanner.reports.json_reporter import JSONReporter

    result = ScanResult(
        tool="nmap",
        target="10.0.0.1",
        command=["nmap", "-sV"],
        stdout="open port 22",
        stderr="warning",
        exit_code=0,
    )
    out = tmp_path / "report.json"
    JSONReporter().generate(Assessment.from_results([result]), out)
    payload = json.loads(out.read_text())
    serialized = json.dumps(payload)
    assert "command" not in serialized
    assert "open port 22" not in serialized
    assert "warning" not in serialized
    assert "exit_code" not in serialized
