"""Cross-run suppressions and risk acceptances with expiry."""

from datetime import datetime, timedelta, timezone
from pathlib import Path

from vuln_scanner.model import Assessment, deduplicate_findings
from vuln_scanner.store import open_store
from vuln_scanner.store.waivers import Waiver, waiver_is_active
from vuln_scanner.tools.enums import FindingStatus, Severity
from vuln_scanner.tools.models import Finding


def _finding(title="XSS in q") -> Finding:
    return Finding(
        title=title,
        severity=Severity.HIGH,
        description=title,
        tool="scanner",
        target="https://lab.test/a?q=1",
        cwe=["CWE-79"],
    )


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


def test_set_get_and_expire_waiver(tmp_path):
    store = _store(tmp_path)
    future = (datetime.now(tz=timezone.utc) + timedelta(days=30)).date().isoformat()
    past = (datetime.now(tz=timezone.utc) - timedelta(days=1)).date().isoformat()
    store.set_waiver("fp_future", FindingStatus.RISK_ACCEPTED.value, "accepted", "owner", future)
    store.set_waiver("fp_past", FindingStatus.FALSE_POSITIVE.value, "old", "owner", past)
    assert store.get_waiver("fp_future")["status"] == "risk_accepted"
    assert [w["fingerprint"] for w in store.list_waivers()] == ["fp_future"]
    assert len(store.list_waivers(include_expired=True)) == 2
    store.close()


def test_waiver_model_expiry():
    past = (datetime.now(tz=timezone.utc) - timedelta(days=1)).isoformat()
    waiver = Waiver(fingerprint="f", status="open", expires_at=past, updated_at="x")
    assert waiver_is_active(waiver) is False
    future = (datetime.now(tz=timezone.utc) + timedelta(days=1)).isoformat()
    assert waiver_is_active(Waiver(fingerprint="f", status="open", expires_at=future, updated_at="x")) is True


def test_record_findings_applies_active_waiver(tmp_path):
    store = _store(tmp_path)
    group = deduplicate_findings([("scanner", _finding())])[0]
    fp = group.finding.fingerprint
    store.set_waiver(fp, FindingStatus.FALSE_POSITIVE.value, "not a bug", "analyst")
    store.record_findings("run_1", [group])
    row = store.list_findings("run_1")[0]
    assert row["status"] == "false_positive"
    store.close()


def test_expired_waiver_does_not_apply(tmp_path):
    store = _store(tmp_path)
    group = deduplicate_findings([("scanner", _finding())])[0]
    past = (datetime.now(tz=timezone.utc) - timedelta(days=1)).date().isoformat()
    store.set_waiver(group.finding.fingerprint, FindingStatus.RISK_ACCEPTED.value, "expired", "owner", past)
    store.record_findings("run_1", [group])
    assert store.list_findings("run_1")[0]["status"] == "open"
    store.close()


def test_report_shows_waiver_section(tmp_path):
    from vuln_scanner.reports.markdown import MarkdownReporter

    waiver = Waiver(
        fingerprint="abc123",
        status="risk_accepted",
        note="accepted until migration",
        owner="security",
        expires_at="2027-01-01",
        updated_at="2026-12-13T00:00:00+00:00",
    )
    assessment = Assessment.from_results([], waivers=[waiver])
    out = tmp_path / "report.md"
    MarkdownReporter().generate(assessment, out)
    text = out.read_text()
    assert "Waivers" in text
    assert "risk_accepted" in text
    assert "security" in text


def test_cli_waive_and_list(tmp_path, monkeypatch, capsys):
    import sys

    import main as cli
    from vuln_scanner.tools.enums import FindingStatus

    store = _store(tmp_path)
    group = deduplicate_findings([("scanner", _finding())])[0]
    store.record_findings("run_1", [group])
    finding_id = store.list_findings("run_1")[0]["id"]
    store.close()

    db = tmp_path / "runs.db"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "vuln-scanner",
            "--no-plugins",
            "--db",
            str(db),
            "--waive",
            str(finding_id),
            "--reason",
            "accepted risk",
            "--owner",
            "security",
            "--until",
            "2027-01-01",
        ],
    )
    try:
        cli.main()
    except SystemExit as exc:
        assert exc.code == 0

    reopened = open_store(db)
    waiver = reopened.get_waiver(group.finding.fingerprint)
    assert waiver["status"] == FindingStatus.RISK_ACCEPTED.value
    assert waiver["owner"] == "security"
    reopened.close()

    monkeypatch.setattr(sys, "argv", ["vuln-scanner", "--no-plugins", "--db", str(db), "--waivers"])
    try:
        cli.main()
    except SystemExit as exc:
        assert exc.code == 0
    assert "risk_accepted" in capsys.readouterr().out
