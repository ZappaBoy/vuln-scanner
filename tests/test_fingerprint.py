"""Fingerprint v2: stable across tools, distinct per occurrence."""

from vuln_scanner.model import FindingGroup, deduplicate_findings, finding_fingerprint
from vuln_scanner.tools.enums import Severity
from vuln_scanner.tools.models import Finding


def _finding(
    title="SQL injection in q parameter",
    target="https://lab.test:8443/item?id=1",
    *,
    tool="sqlmap",
    cve=(),
    cwe=("CWE-89",),
    description="",
    cvss=9.8,
    verified=False,
) -> Finding:
    return Finding(
        title=title,
        severity=Severity.HIGH,
        description=description or title,
        tool=tool,
        target=target,
        cve=list(cve),
        cwe=list(cwe),
        cvss_score=cvss,
        verified=verified,
    )


def test_fingerprint_is_64_hex_and_stable():
    first = finding_fingerprint(_finding())
    second = finding_fingerprint(_finding(tool="ghauri"))
    assert len(first) == 64
    assert first == second


def test_same_cve_two_tools_merge():
    groups = deduplicate_findings(
        [
            ("sqlmap", _finding(cve=("CVE-2024-1234",))),
            ("ghauri", _finding(cve=("CVE-2024-1234",), tool="ghauri")),
        ]
    )
    assert len(groups) == 1
    assert groups[0].found_by == ["ghauri", "sqlmap"]


def test_same_cve_on_two_ports_is_two_findings():
    a = _finding(target="https://lab.test:443/item?id=1", cve=("CVE-2024-1234",))
    b = _finding(target="https://lab.test:8443/item?id=1", cve=("CVE-2024-1234",))
    assert finding_fingerprint(a) != finding_fingerprint(b)


def test_same_cve_on_two_paths_is_two_findings():
    a = _finding(target="https://lab.test/a?id=1", cve=("CVE-2024-1234",))
    b = _finding(target="https://lab.test/b?id=1", cve=("CVE-2024-1234",))
    assert finding_fingerprint(a) != finding_fingerprint(b)


def test_different_parameter_is_two_findings():
    a = _finding(title="XSS in q parameter", target="https://lab.test/search?q=1", cwe=("CWE-79",))
    b = _finding(title="XSS in s parameter", target="https://lab.test/search?q=1", cwe=("CWE-79",))
    assert finding_fingerprint(a) != finding_fingerprint(b)


def test_same_cwe_two_parameters_is_two_findings():
    a = _finding(title="XSS", target="https://lab.test/search?q=1&s=2", cwe=("CWE-79",))
    b = _finding(title="XSS", target="https://lab.test/search?q=1&s=2", cwe=("CWE-79",), description="parameter s")
    assert finding_fingerprint(a) != finding_fingerprint(b)


def test_default_ports_normalize():
    a = _finding(target="https://lab.test/item?id=1")
    b = _finding(target="https://lab.test:443/item?id=1")
    assert finding_fingerprint(a) == finding_fingerprint(b)


def test_title_variants_and_tool_versions_normalize():
    a = _finding(title="Reflected XSS in q parameter", tool="dalfox", cwe=("CWE-79",))
    b = _finding(title="Reflected  XSS in q parameter (dalfox 2.9.1)!!", tool="other", cwe=("CWE-79",))
    assert finding_fingerprint(a) == finding_fingerprint(b)


def test_verified_finding_is_preferred_representative():
    plain = _finding(verified=False, cvss=9.8)
    verified = _finding(verified=True, cvss=7.0)
    groups = deduplicate_findings([("tool-a", plain), ("tool-b", verified)])
    assert len(groups) == 1
    assert groups[0].finding.verified is True
    assert groups[0].found_by == ["tool-a", "tool-b"]


def test_merge_keeps_richer_finding_when_not_verified():
    thin = _finding(cvss=None, cve=())
    rich = _finding(cvss=9.8, cve=("CVE-2024-1234",))
    group = FindingGroup(finding=thin, found_by=["a"])
    group.merge("b", rich)
    assert group.finding.cvss_score == 9.8
    assert group.finding.cve == ["CVE-2024-1234"]


def test_delimiter_collision_does_not_merge():
    a = _finding(title="bc", target="https://a.test/x")
    b = _finding(title="c", target="https://ab.test/x")
    assert finding_fingerprint(a) != finding_fingerprint(b)
