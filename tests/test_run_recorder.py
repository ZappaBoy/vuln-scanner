"""RunRecorder: fail-soft persistence of tool evidence and findings."""

from pathlib import Path

from vuln_scanner.config.models import AppConfig
from vuln_scanner.model import Assessment
from vuln_scanner.store.recorder import RunRecorder
from vuln_scanner.tools.enums import ScanStatus, Severity
from vuln_scanner.tools.models import Finding, ScanResult


def _config(tmp_path: Path, *, enabled: bool = True) -> AppConfig:
    config = AppConfig()
    config.store.enabled = enabled
    config.store.path = tmp_path / "runs.db"
    config.llm.api_key = "sk-canary-abcdefghijklmnopqrstuvwxyz"
    config.auth.password = "canary-password"
    return config


def _result() -> ScanResult:
    finding = Finding(
        title="Reflected XSS",
        severity=Severity.HIGH,
        description="Payload reflected",
        tool="dalfox",
        target="https://lab.test/search?q=1",
        request="GET /search?q=1 HTTP/1.1\nCookie: session=canary-cookie",
        response="HTTP/1.1 200 OK",
    )
    return ScanResult(
        tool="dalfox",
        target="https://lab.test/search?q=1",
        findings=[finding],
        duration=0.5,
        status=ScanStatus.SUCCESS,
        command=["dalfox", "url", "https://lab.test/search?q=1", "--password=canary-password"],
        stdout="found xss with Authorization: Bearer canary-token-value",
        stderr="",
        exit_code=0,
    )


def test_disabled_store_writes_nothing(tmp_path):
    config = _config(tmp_path, enabled=False)
    run_dir = tmp_path / "run_1"
    recorder = RunRecorder.from_config(config, run_id="run_1", run_dir=run_dir, targets=["https://lab.test"])
    recorder.start()
    recorder.record_result(_result())
    recorder.record_assessment(Assessment.from_results([_result()]))
    recorder.finish(status="completed", exit_code=0)
    assert recorder.store is None
    assert not (tmp_path / "runs.db").exists()
    assert not (run_dir / "artifacts").exists()


def test_enabled_store_records_run_tools_findings_and_artifacts(tmp_path):
    config = _config(tmp_path)
    run_dir = tmp_path / "run_1"
    recorder = RunRecorder.from_config(config, run_id="run_1", run_dir=run_dir, targets=["https://lab.test"])
    recorder.start()
    recorder.record_result(_result())
    recorder.record_assessment(Assessment.from_results([_result()]))
    recorder.finish(status="completed", exit_code=0)

    store = recorder.store
    assert store is not None
    assert store.get_run("run_1")["status"] == "completed"
    tools = store.list_tool_runs("run_1")
    assert len(tools) == 1
    assert tools[0]["tool"] == "dalfox"
    assert tools[0]["stdout_path"]
    findings = store.list_findings("run_1")
    assert len(findings) == 1
    assert findings[0]["request"]
    artifacts = store.list_artifacts("run_1")
    assert {a["kind"] for a in artifacts} == {"stdout", "stderr"}
    recorder.close()


def test_store_contains_no_canary_secret(tmp_path):
    config = _config(tmp_path)
    config.llm.api_key = "sk-canary-abcdefghijklmnopqrstuvwxyz"
    config.auth.password = "canary-password"
    run_dir = tmp_path / "run_1"
    recorder = RunRecorder.from_config(config, run_id="run_1", run_dir=run_dir, targets=["https://lab.test"])
    recorder.start()
    recorder.record_result(_result())
    recorder.record_assessment(Assessment.from_results([_result()]))
    recorder.finish(status="completed", exit_code=0)
    recorder.close()

    db_bytes = (tmp_path / "runs.db").read_bytes()
    artifact_bytes = b"".join(p.read_bytes() for p in (run_dir / "artifacts").rglob("*") if p.is_file())
    blob = db_bytes + artifact_bytes
    assert b"canary-password" not in blob
    assert b"sk-canary-abcdefghijklmnopqrstuvwxyz" not in blob
    assert b"canary-token-value" not in blob
    assert b"canary-cookie" not in blob


def test_store_failure_is_fail_soft(tmp_path, monkeypatch, caplog):
    config = _config(tmp_path)
    run_dir = tmp_path / "run_1"
    recorder = RunRecorder.from_config(config, run_id="run_1", run_dir=run_dir, targets=["t"])
    recorder.start()

    def boom(*args, **kwargs):
        raise RuntimeError("disk on fire")

    monkeypatch.setattr(recorder.store, "record_tool_run", boom)
    recorder.record_result(_result())  # must not raise
    assert any("store" in record.message.lower() for record in caplog.records)
    recorder.close()


def test_store_open_failure_is_fail_soft(tmp_path, monkeypatch, caplog):
    config = _config(tmp_path)

    def broken_open(*args, **kwargs):
        raise RuntimeError("schema too new")

    monkeypatch.setattr("vuln_scanner.store.recorder.open_store", broken_open)
    recorder = RunRecorder.from_config(config, run_id="run_1", run_dir=tmp_path / "run_1", targets=["t"])
    recorder.start()
    recorder.record_result(_result())
    assert recorder.store is None
    assert any("store" in record.message.lower() for record in caplog.records)
