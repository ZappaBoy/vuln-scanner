"""Coverage ledger: in-scope vs tested, with explicit gaps."""

from vuln_scanner.config.models import AppConfig
from vuln_scanner.model import Assessment, CoverageGap, build_coverage_summary
from vuln_scanner.orchestrator import ScanOrchestrator
from vuln_scanner.reports.html import HTMLReporter
from vuln_scanner.reports.markdown import MarkdownReporter
from vuln_scanner.tools.abstract import AbstractTool
from vuln_scanner.tools.enums import CoverageReason, ScanStatus, TargetType
from vuln_scanner.tools.models import Finding, ScanInput, ScanResult


def _result(tool="nmap", target="10.0.0.1", status=ScanStatus.SUCCESS, error=None) -> ScanResult:
    return ScanResult(tool=tool, target=target, status=status, error=error)


def test_summary_counts_tested_and_untested():
    coverage = build_coverage_summary(
        [_result(target="10.0.0.1")],
        targets=["10.0.0.1", "10.0.0.2"],
    )
    assert coverage.in_scope_targets == 2
    assert coverage.tested_targets == 1
    assert coverage.untested_assets == 1
    assert coverage.tools_run == 1


def test_failed_tool_becomes_gap():
    coverage = build_coverage_summary(
        [_result(tool="nikto", status=ScanStatus.FAILED, error="binary missing")],
        targets=["https://lab.test"],
    )
    assert coverage.tools_failed == 1
    assert any(g.reason == CoverageReason.FAILED and "nikto" in g.tool for g in coverage.gaps)


def test_type_gated_gap_is_preserved_and_deduplicated():
    gaps = [
        CoverageGap(tool="wpscan", target="10.0.0.1", reason=CoverageReason.TYPE_GATED),
        CoverageGap(tool="wpscan", target="10.0.0.1", reason=CoverageReason.TYPE_GATED),
    ]
    coverage = build_coverage_summary([], targets=["10.0.0.1"], gaps=gaps)
    assert len(coverage.gaps) == 1
    assert coverage.tools_skipped == 1


def test_assessment_has_coverage_and_json_roundtrip():
    coverage = build_coverage_summary([_result()], targets=["10.0.0.1"])
    assessment = Assessment.from_results([_result()], coverage=coverage)
    payload = assessment.model_dump(mode="json")
    assert payload["coverage"]["tested_targets"] == 1


class _UrlOnlyTool(AbstractTool):
    name: str = "url_only"
    category: str = "test"
    applicable_targets: frozenset[TargetType] = frozenset({TargetType.URL})

    def build_command(self, target: str, scan_input: ScanInput) -> list[str]:
        return ["true"]

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        return []

    def run(self, target: str, scan_input: ScanInput) -> ScanResult:
        return ScanResult(tool=self.name, target=target)


def test_orchestrator_records_type_gated_gap():
    config = AppConfig()
    config.scan.targets = ["10.0.0.1"]
    config.scan.max_concurrent = 1
    orchestrator = ScanOrchestrator(config=config, tools=[_UrlOnlyTool()])
    assert orchestrator.run() == []
    assert any(g.tool == "url_only" and g.reason == CoverageReason.TYPE_GATED for g in orchestrator.coverage_gaps)


def test_reports_show_coverage_section(tmp_path):
    coverage = build_coverage_summary(
        [_result()],
        targets=["10.0.0.1", "10.0.0.2"],
        gaps=[CoverageGap(tool="wpscan", target="10.0.0.2", reason=CoverageReason.TYPE_GATED)],
    )
    assessment = Assessment.from_results([_result()], coverage=coverage)

    md = tmp_path / "report.md"
    MarkdownReporter().generate(assessment, md)
    text = md.read_text()
    assert "Coverage" in text
    assert "type_gated" in text or "Type-gated" in text

    html = tmp_path / "report.html"
    HTMLReporter().generate(assessment, html)
    assert "Coverage" in html.read_text()
