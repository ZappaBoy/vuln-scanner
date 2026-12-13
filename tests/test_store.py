"""SQLite run store: lifecycle, idempotent tool runs, findings and artifacts."""

import sqlite3
from pathlib import Path

import pytest

from vuln_scanner.model import FindingGroup
from vuln_scanner.store import Store, open_store
from vuln_scanner.tools.enums import Confidence, Severity
from vuln_scanner.tools.models import Finding


def _store(tmp_path: Path) -> Store:
    return open_store(path=tmp_path / "runs.db")


def _finding(title="SQL injection", target="https://lab.test/item?id=1", tool="sqlmap") -> Finding:
    return Finding(
        title=title,
        severity=Severity.HIGH,
        description="Injectable parameter",
        tool=tool,
        target=target,
        cwe=["CWE-89"],
        request="GET /item?id=1 HTTP/1.1",
        response="HTTP/1.1 200 OK",
        confidence=Confidence.HIGH,
    )


def test_open_store_creates_schema(tmp_path):
    store = _store(tmp_path)
    assert store.schema_version() == 1
    store.close()


def test_open_store_uses_0600_permissions(tmp_path):
    path = tmp_path / "runs.db"
    store = open_store(path=path)
    store.close()
    assert path.stat().st_mode & 0o777 == 0o600


def test_run_lifecycle(tmp_path):
    store = _store(tmp_path)
    store.start_run(
        "run_1",
        mode="passive",
        targets=["https://lab.test"],
        config_json="{}",
        config_hash="abc",
        report_dir=str(tmp_path),
    )
    row = store.get_run("run_1")
    assert row["status"] == "running"
    assert row["mode"] == "passive"

    store.finish_run("run_1", status="completed", exit_code=0)
    row = store.get_run("run_1")
    assert row["status"] == "completed"
    assert row["finished_at"]
    store.close()


def test_tool_run_is_idempotent(tmp_path):
    store = _store(tmp_path)
    store.start_run("run_1", mode="passive", targets=["t"], config_json="{}", config_hash="h", report_dir=".")
    for _ in range(2):
        store.record_tool_run(
            "run_1",
            tool="nmap",
            target="10.0.0.1",
            status="success",
            started_at="2026-12-13T00:00:00+00:00",
            duration=1.25,
            exit_code=0,
            command=["nmap", "-sV", "10.0.0.1"],
            stdout_path="/tmp/out.txt",
            stderr_path="/tmp/err.txt",
            raw_sha256="deadbeef",
            error=None,
            log_path="/tmp/tool.log",
        )
    rows = store.list_tool_runs("run_1")
    assert len(rows) == 1
    assert rows[0]["command_json"] == '["nmap", "-sV", "10.0.0.1"]'
    assert rows[0]["exit_code"] == 0
    store.close()


def test_record_findings_deduplicates_and_links_tools(tmp_path):
    store = _store(tmp_path)
    store.start_run("run_1", mode="passive", targets=["t"], config_json="{}", config_hash="h", report_dir=".")
    for tool in ("sqlmap", "ghauri"):
        store.record_tool_run(
            "run_1",
            tool=tool,
            target="https://lab.test/item?id=1",
            status="success",
            started_at="2026-12-13T00:00:00+00:00",
            duration=1.0,
            exit_code=0,
            command=[tool],
            stdout_path=None,
            stderr_path=None,
            raw_sha256=None,
            error=None,
            log_path=None,
        )

    group = FindingGroup(finding=_finding(), found_by=["sqlmap", "ghauri"])
    assert store.record_findings("run_1", [group]) == 1
    # Re-recording must not duplicate.
    assert store.record_findings("run_1", [group]) == 1

    findings = store.list_findings("run_1")
    assert len(findings) == 1
    assert findings[0]["title"] == "SQL injection"
    assert findings[0]["severity"] == "high"
    assert findings[0]["fingerprint"]
    linked = store.list_finding_tools(findings[0]["id"])
    assert {row["tool"] for row in linked} == {"sqlmap", "ghauri"}
    store.close()


def test_artifacts_are_recorded(tmp_path):
    store = _store(tmp_path)
    store.start_run("run_1", mode="passive", targets=["t"], config_json="{}", config_hash="h", report_dir=".")
    store.record_artifact(run_id="run_1", kind="stdout", path="/tmp/out.txt", sha256="abc", size=3)
    rows = store.list_artifacts("run_1")
    assert len(rows) == 1
    assert rows[0]["kind"] == "stdout"
    store.close()


def test_cascade_delete(tmp_path):
    store = _store(tmp_path)
    store.start_run("run_1", mode="passive", targets=["t"], config_json="{}", config_hash="h", report_dir=".")
    store.record_tool_run(
        "run_1",
        tool="nmap",
        target="t",
        status="success",
        started_at="x",
        duration=0.0,
        exit_code=0,
        command=["nmap"],
        stdout_path=None,
        stderr_path=None,
        raw_sha256=None,
        error=None,
        log_path=None,
    )
    store.delete_run("run_1")
    assert store.list_tool_runs("run_1") == []
    store.close()


def test_reopen_preserves_data(tmp_path):
    path = tmp_path / "runs.db"
    store = open_store(path=path)
    store.start_run("run_1", mode="passive", targets=["t"], config_json="{}", config_hash="h", report_dir=".")
    store.close()

    reopened = open_store(path=path)
    assert reopened.get_run("run_1")["id"] == "run_1"
    reopened.close()


def test_schema_version_mismatch_fails(tmp_path):
    path = tmp_path / "runs.db"
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE schema_version (version INTEGER NOT NULL)")
    conn.execute("INSERT INTO schema_version (version) VALUES (999)")
    conn.commit()
    conn.close()

    with pytest.raises(RuntimeError, match="schema"):
        open_store(path=path)
