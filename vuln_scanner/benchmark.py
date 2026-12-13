"""Score a run against a seeded benchmark corpus."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from pydantic import BaseModel, Field

from vuln_scanner.tools.models import Finding


class ExpectedFinding(BaseModel):
    title: str = ""
    target: str = ""
    cve: list[str] = Field(default_factory=list)
    cwe: list[str] = Field(default_factory=list)
    fingerprint: str = ""


class BenchmarkMetrics(BaseModel):
    expected: int = 0
    detected: int = 0
    unique_detected: int = 0
    true_positives: int = 0
    false_positives: int = 0
    duplicates: int = 0
    evidence_backed: int = 0
    recall: float = 1.0
    precision: float = 1.0


def _norm(value: str) -> str:
    return " ".join(re.sub(r"[^a-z0-9]+", " ", value.lower()).split())


def _matches(expected: ExpectedFinding, actual: Finding) -> bool:
    if expected.fingerprint and actual.fingerprint:
        return expected.fingerprint == actual.fingerprint
    if expected.title and _norm(expected.title) not in _norm(actual.title):
        return False
    if expected.target and expected.target != actual.target:
        return False
    if expected.cve and not set(expected.cve).intersection(actual.cve):
        return False
    if expected.cwe and not {cwe.upper() for cwe in expected.cwe}.intersection({cwe.upper() for cwe in actual.cwe}):
        return False
    return True


def score(expected: list[ExpectedFinding], actual: list[Finding]) -> BenchmarkMetrics:
    """Compute recall/precision over unique actual findings, plus duplicate count."""
    unique: dict[str, Finding] = {}
    for finding in actual:
        unique.setdefault(finding.fingerprint or f"{finding.target}::{finding.title}", finding)
    duplicates = len(actual) - len(unique)

    matched_actual: set[str] = set()
    true_positives = 0
    for expectation in expected:
        for key, finding in unique.items():
            if key in matched_actual:
                continue
            if _matches(expectation, finding):
                matched_actual.add(key)
                true_positives += 1
                break

    false_positives = len(unique) - len(matched_actual)
    evidence_backed = sum(1 for finding in unique.values() if finding.request or finding.response)
    recall = true_positives / len(expected) if expected else 1.0
    precision = true_positives / len(unique) if unique else 1.0
    return BenchmarkMetrics(
        expected=len(expected),
        detected=len(actual),
        unique_detected=len(unique),
        true_positives=true_positives,
        false_positives=false_positives,
        duplicates=duplicates,
        evidence_backed=evidence_backed,
        recall=round(recall, 4),
        precision=round(precision, 4),
    )


def _load_findings(path: Path) -> list[Finding]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict):
        data = data.get("findings", data.get("results", []))
    return [Finding.model_validate(item) for item in data]


def main(argv: list[str] | None = None) -> None:
    args = argv or sys.argv[1:]
    if len(args) != 2:
        raise SystemExit("usage: python -m vuln_scanner.benchmark EXPECTED.json FINDINGS.json")
    expected = [ExpectedFinding.model_validate(item) for item in json.loads(Path(args[0]).read_text())]
    findings = _load_findings(Path(args[1]))
    print(score(expected, findings).model_dump_json(indent=2))


if __name__ == "__main__":
    main()
