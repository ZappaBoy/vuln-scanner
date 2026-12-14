"""The orchestrator hands every finished tool result to the recorder."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import MagicMock

from vuln_scanner.config.models import AppConfig
from vuln_scanner.orchestrator import ScanOrchestrator
from vuln_scanner.progress import ProgressTracker
from vuln_scanner.tools.abstract import AbstractTool
from vuln_scanner.tools.enums import ScanStatus
from vuln_scanner.tools.models import Finding, ScanInput, ScanResult


class _FakeTool(AbstractTool):
    name: str = "fake"
    category: str = "test"

    def build_command(self, target: str, scan_input: ScanInput) -> list[str]:
        return ["fake", target]

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        return []

    def run(self, target: str, scan_input: ScanInput) -> ScanResult:
        return ScanResult(
            tool=self.name,
            target=target,
            status=ScanStatus.SUCCESS,
            command=["fake", target],
            stdout="out",
            exit_code=0,
        )


def test_run_task_records_result(tmp_path: Path):
    recorder = MagicMock()
    orchestrator = ScanOrchestrator(
        config=AppConfig(),
        tools=[_FakeTool()],
        log_dir=tmp_path / "logs",
        recorder=recorder,
    )
    tool = _FakeTool()
    scan_input = ScanInput(targets=["10.0.0.1"], timeout=5)
    tracker = ProgressTracker(1)

    async def _run() -> ScanResult:
        loop = asyncio.get_running_loop()
        with ThreadPoolExecutor(max_workers=1) as executor:
            return await orchestrator._run_task(loop, executor, tool, "10.0.0.1", scan_input, tracker)

    result = asyncio.run(_run())
    recorder.record_result.assert_called_once_with(result)


def test_no_recorder_is_allowed(tmp_path: Path):
    orchestrator = ScanOrchestrator(config=AppConfig(), tools=[_FakeTool()], log_dir=tmp_path / "logs")
    assert orchestrator._recorder is None
