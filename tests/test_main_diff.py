"""CLI --diff prints a run comparison without scanning."""

import sys

import main as cli


def test_diff_cli_prints_summary(tmp_path, monkeypatch, capsys):
    from vuln_scanner.model import deduplicate_findings
    from vuln_scanner.store import open_store
    from vuln_scanner.tools.enums import Severity
    from vuln_scanner.tools.models import Finding

    db = tmp_path / "runs.db"
    store = open_store(db)
    for run_id in ("run_a", "run_b"):
        store.start_run(
            run_id,
            mode="passive",
            targets=["https://lab.test"],
            config_json="{}",
            config_hash="h",
            report_dir=str(tmp_path),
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
    store.record_findings("run_a", [group])
    store.close()

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["vuln-scanner", "--db", str(db), "--diff", "run_a", "run_b"])
    try:
        cli.main()
    except SystemExit as exc:
        assert exc.code == 0
    out = capsys.readouterr().out
    assert "Run diff: run_a -> run_b" in out
    assert "resolved=1" in out
