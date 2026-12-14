"""Report provenance manifests: hashes, config identity, no secrets."""

import json

from vuln_scanner.config.models import AppConfig
from vuln_scanner.reports.provenance import write_manifest


def test_manifest_hashes_reports_and_artifacts(tmp_path):
    config = AppConfig()
    config.llm.api_key = "sk-canary-abcdefghijklmnopqrstuvwxyz"
    report = tmp_path / "report.json"
    report.write_text('{"ok": true}')
    artifact = tmp_path / "artifacts" / "stdout.txt"
    artifact.parent.mkdir()
    artifact.write_text("tool output")

    manifest_path = write_manifest(
        tmp_path / "manifest.json",
        run_id="run_1",
        config=config,
        report_paths=[report],
        artifacts=[{"path": str(artifact), "sha256": "abc", "size": 11}],
    )
    manifest = json.loads(manifest_path.read_text())
    assert manifest["run_id"] == "run_1"
    assert manifest["config_hash"]
    assert len(manifest["config_hash"]) == 64
    assert manifest["reports"][0]["path"] == str(report)
    assert len(manifest["reports"][0]["sha256"]) == 64
    assert manifest["artifacts"][0]["path"] == str(artifact)
    assert "sk-canary" not in manifest_path.read_text()


def test_manifest_is_stable_for_same_inputs(tmp_path):
    config = AppConfig()
    report = tmp_path / "report.json"
    report.write_text("{}")
    first = json.loads(
        write_manifest(tmp_path / "m1.json", run_id="r", config=config, report_paths=[report], artifacts=[])
        .read_text()
    )
    second = json.loads(
        write_manifest(tmp_path / "m2.json", run_id="r", config=config, report_paths=[report], artifacts=[])
        .read_text()
    )
    assert first["config_hash"] == second["config_hash"]
    assert first["reports"] == second["reports"]
    assert first["run_id"] == second["run_id"]
