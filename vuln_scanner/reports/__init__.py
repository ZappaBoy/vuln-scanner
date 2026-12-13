from vuln_scanner.config.models import ReportFormat
from vuln_scanner.reports.base import AbstractReporter
from vuln_scanner.reports.cyclonedx import CycloneDXReporter
from vuln_scanner.reports.html import HTMLReporter
from vuln_scanner.reports.json_reporter import JSONReporter
from vuln_scanner.reports.markdown import MarkdownReporter
from vuln_scanner.reports.pdf import PDFReporter
from vuln_scanner.reports.sarif import SARIFReporter


def get_reporter(fmt: ReportFormat, min_severity: str = "none") -> AbstractReporter:
    reporters: dict[ReportFormat, type[AbstractReporter]] = {
        ReportFormat.MARKDOWN: MarkdownReporter,
        ReportFormat.HTML: HTMLReporter,
        ReportFormat.JSON: JSONReporter,
        ReportFormat.PDF: PDFReporter,
        ReportFormat.SARIF: SARIFReporter,
        ReportFormat.CYCLONEDX: CycloneDXReporter,
    }
    cls = reporters.get(fmt)
    if cls is None:
        raise ValueError(f"Unsupported report format: {fmt!r}")
    return cls(min_severity=min_severity)


__all__ = [
    "AbstractReporter",
    "MarkdownReporter",
    "HTMLReporter",
    "JSONReporter",
    "PDFReporter",
    "SARIFReporter",
    "CycloneDXReporter",
    "get_reporter",
]
