"""CycloneDX 1.5 export for scanner findings."""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from pathlib import Path

from vuln_scanner.model import Assessment
from vuln_scanner.reports.base import AbstractReporter
from vuln_scanner.tools.enums import severity_passes


def _target_ref(target: str) -> str:
    digest = hashlib.sha1(target.encode("utf-8")).hexdigest()[:12]
    return f"target-{digest}"


def _cwe_number(value: str) -> int | None:
    match = re.search(r"(\d+)", value)
    return int(match.group(1)) if match else None


class CycloneDXReporter(AbstractReporter):
    def generate(self, assessment: Assessment, output_path: Path) -> Path:
        components = []
        seen_targets: set[str] = set()
        vulnerabilities = []
        for group in assessment.deduplicated_findings:
            finding = group.finding
            if not severity_passes(finding.severity, self._min_severity):
                continue
            ref = _target_ref(finding.target)
            if ref not in seen_targets:
                seen_targets.add(ref)
                components.append({"type": "application", "name": finding.target, "bom-ref": ref})

            vulnerability_id = (
                finding.cve[0] if finding.cve else (finding.fingerprint[:16] or f"VS-{abs(hash(finding.title)):08x}")
            )
            vulnerability = {
                "bom-ref": f"vuln-{vulnerability_id}",
                "id": vulnerability_id,
                "source": {"name": "vuln-scanner"},
                "description": finding.description or finding.title,
                "recommendation": finding.remediation or finding.mitigation,
                "ratings": [
                    {
                        "severity": finding.severity.value,
                        "score": finding.cvss_score,
                        "method": "CVSSv31" if finding.cvss_vector else "other",
                    }
                ],
                "cwes": [number for cwe in finding.cwe if (number := _cwe_number(cwe)) is not None],
                "affects": [{"ref": ref}],
                "properties": [
                    {"name": "tool", "value": finding.tool},
                    {"name": "fingerprint", "value": finding.fingerprint},
                ],
            }
            vulnerabilities.append(vulnerability)

        data = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "serialNumber": f"urn:uuid:{uuid.uuid4()}",
            "version": 1,
            "metadata": {
                "timestamp": assessment.stats.generated_at,
                "tools": {
                    "components": [
                        {"type": "application", "name": "vuln-scanner", "version": "0.2.4"},
                    ]
                },
            },
            "components": components,
            "vulnerabilities": vulnerabilities,
        }
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        return output_path
