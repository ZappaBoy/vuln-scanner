"""SARIF 2.1.0 and CycloneDX exports."""

import json

from vuln_scanner.config.models import ReportFormat
from vuln_scanner.model import Assessment
from vuln_scanner.reports import get_reporter
from vuln_scanner.reports.cyclonedx import CycloneDXReporter
from vuln_scanner.reports.sarif import SARIFReporter
from vuln_scanner.tools.enums import Severity
from vuln_scanner.tools.models import Finding, ScanResult


def _finding(title="SQL injection in id", severity=Severity.HIGH) -> Finding:
    return Finding(
        title=title,
        severity=severity,
        description="Injectable parameter",
        tool="sqlmap",
        target="https://lab.test/item?id=1",
        cve=["CVE-2024-1234"],
        cwe=["CWE-89"],
        cvss_score=9.8,
        remediation="Use parameterized queries.",
    )


def _assessment() -> Assessment:
    result = ScanResult(
        tool="sqlmap",
        target="https://lab.test/item?id=1",
        findings=[_finding(), _finding("Info leak", Severity.LOW)],
    )
    return Assessment.from_results([result])


def test_sarif_shape(tmp_path):
    out = tmp_path / "report.sarif"
    SARIFReporter().generate(_assessment(), out)
    data = json.loads(out.read_text())
    assert data["version"] == "2.1.0"
    assert data["$schema"].endswith("sarif-schema-2.1.0.json")
    run = data["runs"][0]
    assert run["tool"]["driver"]["name"] == "vuln-scanner"
    assert len(run["results"]) == 2
    high = next(item for item in run["results"] if item["level"] == "error")
    assert high["message"]["text"].startswith("SQL injection")
    assert high["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "https://lab.test/item?id=1"
    assert high["properties"]["cwe"] == ["CWE-89"]


def test_sarif_min_severity_filters(tmp_path):
    out = tmp_path / "report.sarif"
    SARIFReporter(min_severity="medium").generate(_assessment(), out)
    results = json.loads(out.read_text())["runs"][0]["results"]
    assert len(results) == 1


def test_cyclonedx_shape(tmp_path):
    out = tmp_path / "report.cdx.json"
    CycloneDXReporter().generate(_assessment(), out)
    data = json.loads(out.read_text())
    assert data["bomFormat"] == "CycloneDX"
    assert data["specVersion"] == "1.5"
    assert data["components"]
    vulnerability = data["vulnerabilities"][0]
    assert vulnerability["id"] == "CVE-2024-1234"
    assert vulnerability["ratings"][0]["severity"] == "high"
    assert vulnerability["affects"]


def test_registry_resolves_new_formats():
    assert isinstance(get_reporter(ReportFormat.SARIF), SARIFReporter)
    assert isinstance(get_reporter(ReportFormat.CYCLONEDX), CycloneDXReporter)
