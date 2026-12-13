"""Benchmark scoring: recall, precision, duplicates and evidence."""

from vuln_scanner.benchmark import ExpectedFinding, score
from vuln_scanner.tools.enums import Severity
from vuln_scanner.tools.models import Finding


def _actual(
    title="SQL injection in id",
    target="https://lab.test/item?id=1",
    request="",
    response="",
    tool="sqlmap",
) -> Finding:
    return Finding(
        title=title,
        severity=Severity.HIGH,
        description=title,
        tool=tool,
        target=target,
        cwe=["CWE-89"],
        request=request,
        response=response,
    )


def test_perfect_match():
    expected = [ExpectedFinding(title="SQL injection in id", target="https://lab.test/item?id=1", cwe=["CWE-89"])]
    metrics = score(expected, [_actual(request="GET / HTTP/1.1", response="200")])
    assert metrics.true_positives == 1
    assert metrics.false_positives == 0
    assert metrics.recall == 1.0
    assert metrics.precision == 1.0
    assert metrics.evidence_backed == 1


def test_false_positive_and_misses():
    expected = [ExpectedFinding(title="SQL injection in id", target="https://lab.test/item?id=1")]
    metrics = score(expected, [_actual(title="Unrelated info leak")])
    assert metrics.true_positives == 0
    assert metrics.false_positives == 1
    assert metrics.recall == 0.0
    assert metrics.precision == 0.0


def test_duplicates_are_counted():
    expected = [ExpectedFinding(title="SQL injection in id", target="https://lab.test/item?id=1")]
    metrics = score(expected, [_actual(), _actual(tool="ghauri")])
    assert metrics.detected == 2
    assert metrics.true_positives == 1
    assert metrics.duplicates == 1


def test_empty_sets():
    assert score([], []).precision == 1.0
    assert score([], []).recall == 1.0
