"""SARIF 2.1.0 export for code and scanner findings."""

from __future__ import annotations

import json
import re
from pathlib import Path

from vuln_scanner.model import Assessment
from vuln_scanner.reports.base import AbstractReporter
from vuln_scanner.tools.enums import Severity, severity_passes

_SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/cs01/schemas/sarif-schema-2.1.0.json"
_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def _slug(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-") or "finding"


class SARIFReporter(AbstractReporter):
    def generate(self, assessment: Assessment, output_path: Path) -> Path:
        rules: dict[str, dict] = {}
        results: list[dict] = []
        for group in assessment.deduplicated_findings:
            finding = group.finding
            if not severity_passes(finding.severity, self._min_severity):
                continue
            rule_id = (
                finding.cwe[0]
                if finding.cwe
                else finding.cve[0]
                if finding.cve
                else f"{finding.tool}-{_slug(finding.title)}"
            )
            rules.setdefault(
                rule_id,
                {
                    "id": rule_id,
                    "name": rule_id,
                    "shortDescription": {"text": finding.title},
                    "helpUri": finding.references[0] if finding.references else "",
                },
            )
            results.append(
                {
                    "ruleId": rule_id,
                    "level": _LEVEL.get(finding.severity, "note"),
                    "message": {"text": f"{finding.title}: {finding.description}".strip()},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": finding.target},
                            }
                        }
                    ],
                    "partialFingerprints": {"vulnScanner/v2": finding.fingerprint},
                    "properties": {
                        "tool": finding.tool,
                        "cwe": finding.cwe,
                        "cve": finding.cve,
                        "cvssScore": finding.cvss_score,
                    },
                }
            )

        data = {
            "version": "2.1.0",
            "$schema": _SCHEMA,
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "vuln-scanner",
                            "informationUri": "https://github.com/ZappaBoy/vuln-scanner",
                            "rules": list(rules.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        return output_path
