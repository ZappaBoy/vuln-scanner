"""Finding retest: reproduced / not_reproduced / inconclusive, never fixed."""

from pathlib import Path

import pytest

from vuln_scanner.config.models import AppConfig
from vuln_scanner.model import deduplicate_findings
from vuln_scanner.store import open_store
from vuln_scanner.store.retest import RetestVerdict, retest_finding
from vuln_scanner.tools.abstract import AbstractTool
from vuln_scanner.tools.enums import ScanStatus, Severity
from vuln_scanner.tools.models import Finding, ScanInput, ScanResult


class _FakeRetestTool(AbstractTool):
    name: str = "fake_retest"
    category: str = "test"

    scenario: str = "match"

    def build_command(self, target: str, scan_input: ScanInput) -> list[str]:
        return ["fake_retest", target]

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        return []

    def run(self, target: str, scan_input: ScanInput) -> ScanResult:
        if self.scenario == "fail":
            return ScanResult(tool=self.name, target=target, status=ScanStatus.FAILED, error="tool died")
        if self.scenario == "different":
            finding = Finding(
                title="Unrelated info leak",
                severity=Severity.LOW,
                description="different",
                tool=self.name,
                target=target,
            )
            return ScanResult(tool=self.name, target=target, findings=[finding], status=ScanStatus.SUCCESS)
        finding = Finding(
            title="Reflected XSS in q parameter",
            severity=Severity.HIGH,
            description="still reflected",
            tool=self.name,
            target=target,
            cwe=["CWE-79"],
        )
        return ScanResult(tool=self.name, target=target, findings=[finding], status=ScanStatus.SUCCESS)


def _finding() -> Finding:
    return Finding(
        title="Reflected XSS in q parameter",
        severity=Severity.HIGH,
        description="reflected",
        tool="fake_retest",
        target="https://lab.test/search?q=1",
        cwe=["CWE-79"],
    )


def _store_with_finding(tmp_path: Path):
    store = open_store(tmp_path / "runs.db")
    store.start_run(
        "run_1",
        mode="passive",
        targets=["https://lab.test"],
        config_json="{}",
        config_hash="h",
        report_dir=str(tmp_path),
    )
    group = deduplicate_findings([("fake_retest", _finding())])[0]
    store.record_tool_run(
        "run_1",
        tool="fake_retest",
        target=_finding().target,
        status="success",
        started_at="2026-12-13T00:00:00+00:00",
        duration=1.0,
        exit_code=0,
        command=["fake_retest"],
        stdout_path=None,
        stderr_path=None,
        raw_sha256=None,
        error=None,
        log_path=None,
    )
    store.record_findings("run_1", [group])
    row = store.list_findings("run_1")[0]
    return store, int(row["id"])


def _config() -> AppConfig:
    config = AppConfig()
    config.scan.targets = ["https://lab.test"]
    return config


def test_reproduced_when_fingerprint_matches(tmp_path, monkeypatch):
    monkeypatch.setattr("vuln_scanner.store.retest.is_in_container", lambda: True)
    store, finding_id = _store_with_finding(tmp_path)
    result = retest_finding(store, finding_id, _config(), {"fake_retest": _FakeRetestTool})
    assert result.verdict == RetestVerdict.REPRODUCED
    rows = store.list_retests(result.fingerprint)
    assert len(rows) == 1
    assert rows[0]["verdict"] == "reproduced"
    store.close()


def test_not_reproduced_when_tool_runs_clean(tmp_path, monkeypatch):
    monkeypatch.setattr("vuln_scanner.store.retest.is_in_container", lambda: True)
    store, finding_id = _store_with_finding(tmp_path)

    class Different(_FakeRetestTool):
        scenario: str = "different"

    result = retest_finding(store, finding_id, _config(), {"fake_retest": Different})
    assert result.verdict == RetestVerdict.NOT_REPRODUCED
    assert "not proof" in result.notes.lower()
    store.close()


def test_inconclusive_on_tool_failure(tmp_path, monkeypatch):
    monkeypatch.setattr("vuln_scanner.store.retest.is_in_container", lambda: True)
    store, finding_id = _store_with_finding(tmp_path)

    class Failing(_FakeRetestTool):
        scenario: str = "fail"

    result = retest_finding(store, finding_id, _config(), {"fake_retest": Failing})
    assert result.verdict == RetestVerdict.INCONCLUSIVE
    store.close()


def test_unknown_or_agent_tool_is_error(tmp_path, monkeypatch):
    monkeypatch.setattr("vuln_scanner.store.retest.is_in_container", lambda: True)
    store, finding_id = _store_with_finding(tmp_path)
    result = retest_finding(store, finding_id, _config(), {})
    assert result.verdict == RetestVerdict.ERROR

    with store._lock:
        store._conn.execute("UPDATE findings SET tool='agent:hunter' WHERE id=?", (finding_id,))
        store._conn.commit()
    result = retest_finding(store, finding_id, _config(), {"fake_retest": _FakeRetestTool})
    assert result.verdict == RetestVerdict.ERROR
    store.close()


def test_requires_container(tmp_path, monkeypatch):
    monkeypatch.setattr("vuln_scanner.store.retest.is_in_container", lambda: False)
    store, finding_id = _store_with_finding(tmp_path)
    with pytest.raises(RuntimeError, match="container"):
        retest_finding(store, finding_id, _config(), {"fake_retest": _FakeRetestTool})
    store.close()
