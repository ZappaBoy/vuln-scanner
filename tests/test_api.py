"""Read-only FastAPI over the run store."""

import json

from fastapi.testclient import TestClient

from vuln_scanner.api.app import create_app
from vuln_scanner.model import deduplicate_findings
from vuln_scanner.store import open_store
from vuln_scanner.tools.enums import FindingStatus, Severity
from vuln_scanner.tools.models import Finding


def _setup(tmp_path):
    db = tmp_path / "runs.db"
    store = open_store(db)
    store.start_run(
        "run_1",
        mode="passive",
        targets=["https://lab.test"],
        config_json="{}",
        config_hash="h",
        report_dir=str(tmp_path),
    )
    store.record_tool_run(
        "run_1",
        tool="scanner",
        target="https://lab.test/a?q=1",
        status="success",
        started_at="x",
        duration=1.0,
        exit_code=0,
        command=["scanner"],
        stdout_path=None,
        stderr_path=None,
        raw_sha256=None,
        error=None,
        log_path=None,
    )
    finding = Finding(
        title="XSS in q",
        severity=Severity.HIGH,
        description="x",
        tool="scanner",
        target="https://lab.test/a?q=1",
        cwe=["CWE-79"],
    )
    group = deduplicate_findings([("scanner", finding)])[0]
    store.record_findings("run_1", [group])
    store.set_waiver(group.finding.fingerprint, FindingStatus.RISK_ACCEPTED.value, "accepted", "sec")
    (tmp_path / "manifest.json").write_text(json.dumps({"run_id": "run_1"}))
    return db, store


def test_api_endpoints(tmp_path):
    db, store = _setup(tmp_path)
    client = TestClient(create_app(store))
    assert client.get("/health").json() == {"status": "ok"}
    runs = client.get("/runs").json()
    assert [run["id"] for run in runs] == ["run_1"]
    detail = client.get("/runs/run_1").json()
    assert detail["run"]["id"] == "run_1"
    assert detail["tools"] == 1
    assert detail["findings"] == 1
    assert client.get("/runs/run_1/findings").json()[0]["title"] == "XSS in q"
    assert client.get("/runs/run_1/tools").json()[0]["tool"] == "scanner"
    assert client.get("/waivers").json()[0]["status"] == "risk_accepted"
    assert client.get("/runs/run_1/manifest").json()["run_id"] == "run_1"
    assert client.get("/runs/no_such_run").status_code == 404
    store.close()


def test_api_diff_endpoint(tmp_path):
    db, store = _setup(tmp_path)
    store.start_run(
        "run_2",
        mode="passive",
        targets=["https://lab.test"],
        config_json="{}",
        config_hash="h",
        report_dir=str(tmp_path),
    )
    client = TestClient(create_app(store))
    diff = client.get("/diff", params={"old": "run_1", "new": "run_2"}).json()
    assert len(diff["resolved"]) == 1
    store.close()
