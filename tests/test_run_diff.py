"""Run diff: classify fingerprints as new, resolved, reopened or unchanged."""

from pathlib import Path

from vuln_scanner.model import FindingGroup, deduplicate_findings
from vuln_scanner.store import open_store
from vuln_scanner.store.diff import diff_runs
from vuln_scanner.tools.enums import Severity
from vuln_scanner.tools.models import Finding


def _finding(title: str, target="https://lab.test/a?id=1", tool="scanner") -> Finding:
    return Finding(
        title=title,
        severity=Severity.HIGH,
        description=title,
        tool=tool,
        target=target,
        cwe=["CWE-79"],
    )


def _group(finding: Finding, tool="scanner") -> FindingGroup:
    return deduplicate_findings([(tool, finding)])[0]


def _store_with_runs(tmp_path: Path):
    store = open_store(tmp_path / "runs.db")
    for run_id in ("run_a", "run_b"):
        store.start_run(
            run_id,
            mode="passive",
            targets=["https://lab.test"],
            config_json="{}",
            config_hash="h",
            report_dir=str(tmp_path),
            started_at="2026-12-01T00:00:00+00:00" if run_id == "run_a" else "2026-12-08T00:00:00+00:00",
        )
    return store


def test_new_resolved_and_unchanged(tmp_path):
    store = _store_with_runs(tmp_path)
    a = _group(_finding("XSS in q"))
    b = _group(_finding("Open redirect in next", target="https://lab.test/go?next=1"))
    c = _group(_finding("SQL injection in id", target="https://lab.test/item?id=1"))

    store.record_findings("run_a", [a, b])
    store.record_findings("run_b", [b, c])

    result = diff_runs(store, "run_a", "run_b")
    assert [f.title for f in result.new] == ["SQL injection in id"]
    assert [f.title for f in result.resolved] == ["XSS in q"]
    assert [f.title for f in result.reopened] == []
    assert result.unchanged == 1
    assert result.mean_age_hours is not None
    store.close()


def test_reopened_finding_is_detected(tmp_path):
    store = _store_with_runs(tmp_path)
    finding = _group(_finding("XSS in q"))
    store.record_findings("run_a", [finding])
    store.record_findings("run_b", [finding])
    store.set_finding_status("run_a", finding.finding.fingerprint, "fixed")
    store.set_finding_status("run_b", finding.finding.fingerprint, "open")

    result = diff_runs(store, "run_a", "run_b")
    assert len(result.reopened) == 1
    assert result.reopened[0].title == "XSS in q"
    store.close()


def test_identical_runs_have_no_changes(tmp_path):
    store = _store_with_runs(tmp_path)
    finding = _group(_finding("XSS in q"))
    store.record_findings("run_a", [finding])
    store.record_findings("run_b", [finding])
    result = diff_runs(store, "run_a", "run_b")
    assert result.new == []
    assert result.resolved == []
    assert result.reopened == []
    assert result.unchanged == 1
    store.close()


def test_missing_run_raises(tmp_path):
    import pytest

    store = _store_with_runs(tmp_path)
    try:
        with pytest.raises(KeyError):
            diff_runs(store, "run_a", "no_such_run")
    finally:
        store.close()
