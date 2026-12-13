"""Aggregate assessment model consumed by reporters and the LLM analyzer."""

import hashlib
import json
import re
from dataclasses import dataclass
from dataclasses import field as dc_field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qs, urlsplit

from pydantic import BaseModel, Field

from vuln_scanner.agents.models import AgentReport
from vuln_scanner.tools.enums import CoverageReason, ScanStatus, Severity
from vuln_scanner.tools.models import Finding, ScanResult


class Cluster(BaseModel):
    """A root-cause grouping of related findings across tools/targets."""

    id: str
    title: str
    severity: Severity
    summary: str
    member_ids: list[str] = Field(default_factory=list)
    shared_remediation: str = ""
    tags: list[str] = Field(default_factory=list)


# ── Pipeline-level deduplication ─────────────────────────────────────────────


_DEFAULT_PORTS = {"http": 80, "https": 443}
_PARAMETER_PATTERNS = (
    re.compile(r"(?i)\b(?:parameter|param|argument|arg)\b[ \t]*(?:[:=][ \t]*)?['\"`]?([A-Za-z_][\w\[\].-]*)"),
    re.compile(r"(?i)\b([A-Za-z_][\w-]*)\s+(?:parameter|param)\b"),
    re.compile(r"[?&]([A-Za-z_][\w\[\].-]*)="),
    re.compile(r"\(([A-Za-z_][\w\[\].-]*)\)"),
)


class FindingIdentity(BaseModel):
    """Canonical identity of one vulnerability occurrence."""

    host: str
    path: str = ""
    parameter: str = ""
    cves: list[str] = Field(default_factory=list)
    cwes: list[str] = Field(default_factory=list)
    title_key: str


def _target_parts(target: str) -> tuple[str, str, list[str]]:
    """Return (host_with_port, path, query_parameter_names)."""
    raw = (target or "").strip()
    if not raw:
        return "", "", []
    if raw.startswith(("/", ".", "~")):
        return "", raw.split("?", 1)[0].rstrip("/") or "/", []

    parsed = urlsplit(raw if "://" in raw else f"//{raw}")
    host = (parsed.hostname or "").lower()
    if ":" in host:
        host = f"[{host}]"
    port = parsed.port
    if port is None:
        port = _DEFAULT_PORTS.get(parsed.scheme.lower())
    if port is not None:
        host = f"{host}:{port}"
    path = (parsed.path or "").rstrip("/") or "/"
    query_names = sorted(parse_qs(parsed.query, keep_blank_values=True))
    return host, path, query_names


def _extract_parameter(finding: Finding, query_names: list[str]) -> str:
    text = f"{finding.title}\n{finding.description}"
    for pattern in _PARAMETER_PATTERNS:
        match = pattern.search(text)
        if match:
            return match.group(1).lower()
    return ",".join(query_names)


def _normalize_title(title: str, tool: str) -> str:
    value = title.lower()
    value = re.sub(r"\([^)]*\)", " ", value)  # drop "(dalfox 2.9.1)" and similar
    if tool:
        value = value.replace(tool.lower(), " ")
    value = re.sub(r"\b\d+(?:\.\d+){1,3}\b", " ", value)
    value = re.sub(r"[^a-z0-9]+", " ", value)
    return " ".join(value.split())


def finding_identity(finding: Finding) -> FindingIdentity:
    host, path, query_names = _target_parts(finding.target)
    return FindingIdentity(
        host=host,
        path=path,
        parameter=_extract_parameter(finding, query_names),
        cves=sorted({cve.upper() for cve in finding.cve if cve}),
        cwes=sorted({cwe.upper() for cwe in finding.cwe if cwe}),
        title_key=_normalize_title(finding.title, finding.tool),
    )


def finding_fingerprint(finding: Finding) -> str:
    """Stable SHA-256 of the canonical identity tuple (fingerprint v2)."""
    identity = finding_identity(finding)
    payload = json.dumps(identity.model_dump(), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass
class FindingGroup:
    """One vulnerability occurrence collapsed across tools.

    ``finding`` holds the richest representative (verified first, then CVSS and
    field completeness).  ``found_by`` lists every tool that reported it.
    """

    finding: Finding
    found_by: list[str] = dc_field(default_factory=list)

    def _richer(self, other: Finding) -> bool:
        if other.verified and not self.finding.verified:
            return True
        if self.finding.verified and not other.verified:
            return False
        if other.cvss_score and not self.finding.cvss_score:
            return True
        if self.finding.cvss_score and not other.cvss_score:
            return False
        if other.cve and not self.finding.cve:
            return True
        if self.finding.cve and not other.cve:
            return False
        if other.mitigation and not self.finding.mitigation:
            return True
        fields = ("description", "request", "response", "remediation", "cvss_vector")
        return sum(bool(getattr(other, name)) for name in fields) > sum(
            bool(getattr(self.finding, name)) for name in fields
        )

    def merge(self, tool: str, other: Finding) -> None:
        """Absorb another report of the same finding from a different tool."""
        if tool not in self.found_by:
            self.found_by.append(tool)
            self.found_by.sort()
        if self._richer(other):
            self.finding = other


def deduplicate_findings(pairs: list[tuple[str, Finding]]) -> list[FindingGroup]:
    """Collapse findings by fingerprint v2, preserving first-seen order."""
    seen: dict[str, FindingGroup] = {}
    for tool, finding in pairs:
        fingerprint = finding.fingerprint or finding_fingerprint(finding)
        finding.fingerprint = fingerprint
        if fingerprint in seen:
            seen[fingerprint].merge(tool, finding)
        else:
            seen[fingerprint] = FindingGroup(finding=finding, found_by=[tool])
    return list(seen.values())


# ── Stats ─────────────────────────────────────────────────────────────────────


class ChainEdge(BaseModel):
    """One chaining hop: asset discovered by source_tool triggered triggered_tool."""

    source_tool: str
    asset_type: str
    asset_value: str
    triggered_tool: str
    wave: int


class AssessmentStats(BaseModel):
    total_findings: int = 0
    unique_findings: int = 0  # after cross-tool deduplication
    by_severity: dict[str, int] = Field(default_factory=dict)
    by_tool: dict[str, int] = Field(default_factory=dict)
    targets_scanned: int = 0
    tools_run: int = 0
    tools_skipped: int = 0
    tools_failed: int = 0
    total_duration: float = 0.0
    generated_at: str = Field(default_factory=lambda: datetime.now(tz=timezone.utc).isoformat())
    assets_by_type: dict[str, int] = Field(default_factory=dict)
    waves_run: int = 0


def _compute_stats(results: list[ScanResult]) -> AssessmentStats:
    stats = AssessmentStats()
    seen_targets: set[str] = set()
    seen_tools: set[str] = set()
    all_pairs: list[tuple[str, Finding]] = []

    for r in results:
        seen_targets.add(r.target)
        seen_tools.add(r.tool)
        stats.total_duration += r.duration

        if r.status == ScanStatus.SKIPPED:
            stats.tools_skipped += 1
        elif r.status == ScanStatus.FAILED:
            stats.tools_failed += 1

        for f in r.findings:
            stats.total_findings += 1
            sev = f.severity.value
            stats.by_severity[sev] = stats.by_severity.get(sev, 0) + 1
            stats.by_tool[f.tool] = stats.by_tool.get(f.tool, 0) + 1
            all_pairs.append((r.tool, f))

    stats.targets_scanned = len(seen_targets)
    stats.tools_run = len(seen_tools)
    stats.unique_findings = len(deduplicate_findings(all_pairs))
    return stats



class Waiver(BaseModel):
    """A cross-run disposition for one fingerprint."""

    fingerprint: str
    status: str
    note: str = ""
    owner: str = ""
    expires_at: str | None = None
    updated_at: str = ""


def waiver_is_active(waiver: Waiver, now: datetime | None = None) -> bool:
    if not waiver.expires_at:
        return True
    try:
        expiry = datetime.fromisoformat(waiver.expires_at.replace("Z", "+00:00"))
    except ValueError:
        return False
    if len(waiver.expires_at) == 10:
        expiry = expiry.replace(hour=23, minute=59, second=59)
    if expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=timezone.utc)
    current = now or datetime.now(tz=timezone.utc)
    return expiry >= current


class CoverageGap(BaseModel):
    """One target/tool that was not covered, with the reason why."""

    tool: str = ""
    target: str
    reason: CoverageReason
    detail: str = ""


class CoverageSummary(BaseModel):
    """Answers "what did we test, and what did we miss?"."""

    in_scope_targets: int = 0
    tested_targets: int = 0
    assets_by_type: dict[str, int] = Field(default_factory=dict)
    tested_assets: int = 0
    untested_assets: int = 0
    gaps: list[CoverageGap] = Field(default_factory=list)
    tools_run: int = 0
    tools_failed: int = 0
    tools_skipped: int = 0


def build_coverage_summary(
    results: list[ScanResult],
    targets: list[str],
    gaps: list[CoverageGap] | None = None,
    assets_by_type: dict[str, int] | None = None,
) -> CoverageSummary:
    """Derive a coverage summary from results and explicit gap records."""
    target_set = set(targets) | {r.target for r in results}
    successful = {r.target for r in results if r.status == ScanStatus.SUCCESS}
    failed_tools = {r.tool for r in results if r.status in (ScanStatus.FAILED, ScanStatus.TIMEOUT)}

    unique: dict[tuple[str, str, CoverageReason], CoverageGap] = {}
    for gap in gaps or []:
        unique[(gap.tool, gap.target, gap.reason)] = gap
    for result in results:
        if result.status in (ScanStatus.FAILED, ScanStatus.TIMEOUT):
            gap = CoverageGap(
                tool=result.tool,
                target=result.target,
                reason=CoverageReason.FAILED,
                detail=result.error or result.status.value,
            )
            unique.setdefault((gap.tool, gap.target, gap.reason), gap)

    skipped_tools = {
        gap.tool
        for gap in unique.values()
        if gap.reason in (CoverageReason.TYPE_GATED, CoverageReason.NOT_APPLICABLE) and gap.tool
    }
    return CoverageSummary(
        in_scope_targets=len(target_set),
        tested_targets=len(successful),
        assets_by_type=assets_by_type or {},
        tested_assets=len(successful),
        untested_assets=max(len(target_set) - len(successful), 0),
        gaps=list(unique.values()),
        tools_run=len({r.tool for r in results}),
        tools_failed=len(failed_tools),
        tools_skipped=len(skipped_tools),
    )


class Assessment(BaseModel):
    """Top-level result produced by a full scan, passed to reporters."""

    results: list[ScanResult] = Field(default_factory=list)
    clusters: list[Cluster] = Field(default_factory=list)
    executive_summary: str = ""
    stats: AssessmentStats = Field(default_factory=AssessmentStats)
    poc_asset_paths: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
    chain_edges: list[ChainEdge] = Field(default_factory=list)
    agent_reports: list[AgentReport] = Field(default_factory=list)
    coverage: CoverageSummary = Field(default_factory=CoverageSummary)
    waivers: list[Waiver] = Field(default_factory=list)

    @classmethod
    def from_results(
        cls,
        results: list[ScanResult],
        *,
        clusters: list[Cluster] | None = None,
        executive_summary: str = "",
        poc_asset_paths: list[str] | None = None,
        metadata: dict[str, Any] | None = None,
        chain_edges: list[ChainEdge] | None = None,
        assets_by_type: dict[str, int] | None = None,
        waves_run: int = 0,
        agent_reports: list[AgentReport] | None = None,
        coverage: CoverageSummary | None = None,
        coverage_gaps: list[CoverageGap] | None = None,
        targets: list[str] | None = None,
        waivers: list[Waiver] | None = None,
    ) -> "Assessment":
        stats = _compute_stats(results)
        if assets_by_type:
            stats.assets_by_type = assets_by_type
        stats.waves_run = waves_run
        return cls(
            results=results,
            clusters=clusters or [],
            executive_summary=executive_summary,
            stats=stats,
            poc_asset_paths=poc_asset_paths or [],
            metadata=metadata or {},
            chain_edges=chain_edges or [],
            agent_reports=agent_reports or [],
            waivers=waivers or [],
            coverage=coverage
            or build_coverage_summary(
                results,
                targets or sorted({r.target for r in results}),
                coverage_gaps,
                assets_by_type,
            ),
        )

    def refresh_stats(self) -> None:
        """Recompute stats from current results, preserving chaining fields.

        Call after mutating ``results`` (e.g. bridging in agent findings) so
        severity counts, tool counts, and dedup totals stay correct.
        """
        assets_by_type = self.stats.assets_by_type
        waves_run = self.stats.waves_run
        self.stats = _compute_stats(self.results)
        self.stats.assets_by_type = assets_by_type
        self.stats.waves_run = waves_run

    @property
    def all_findings(self) -> list[tuple[str, Finding]]:
        """Flat list of (tool_name, Finding) across all results, sorted by severity."""
        pairs = [(r.tool, f) for r in self.results for f in r.findings]
        pairs.sort(key=lambda x: x[1].severity.sort_order)
        return pairs

    @property
    def deduplicated_findings(self) -> list[FindingGroup]:
        """All findings deduplicated across tools, sorted by severity."""
        groups = deduplicate_findings(self.all_findings)
        groups.sort(key=lambda g: g.finding.severity.sort_order)
        return groups
