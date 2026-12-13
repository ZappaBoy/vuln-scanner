"""Compare two persisted runs by fingerprint."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field

from vuln_scanner.store.db import Store

_CLOSED_STATUSES = {"fixed", "false_positive", "risk_accepted", "duplicate"}


class FindingDiff(BaseModel):
    fingerprint: str
    title: str
    severity: str
    target: str
    status: str = "open"


class RunDiff(BaseModel):
    old_run: str
    new_run: str
    new: list[FindingDiff] = Field(default_factory=list)
    resolved: list[FindingDiff] = Field(default_factory=list)
    reopened: list[FindingDiff] = Field(default_factory=list)
    unchanged: int = 0
    mean_age_hours: float | None = None


def _seconds_between(start: str, end: str) -> float | None:
    try:
        first = datetime.fromisoformat(start)
        last = datetime.fromisoformat(end)
    except (TypeError, ValueError):
        return None
    return max((last - first).total_seconds(), 0.0)


def diff_runs(store: Store, old_run_id: str, new_run_id: str) -> RunDiff:
    """Classify findings between two runs.

    ``resolved`` means "no longer reported", not "proven fixed".  A finding is
    ``reopened`` only when its stored status moved from a closed state back to
    ``open``.
    """
    store.get_run(old_run_id)
    new_run = store.get_run(new_run_id)
    old = {row["fingerprint"]: row for row in store.list_findings(old_run_id)}
    new = {row["fingerprint"]: row for row in store.list_findings(new_run_id)}

    added = [
        FindingDiff(**{k: new[fp][k] for k in ("fingerprint", "title", "severity", "target", "status")})
        for fp in new
        if fp not in old
    ]
    removed = [
        FindingDiff(**{k: old[fp][k] for k in ("fingerprint", "title", "severity", "target", "status")})
        for fp in old
        if fp not in new and old[fp]["status"] not in _CLOSED_STATUSES
    ]
    reopened = [
        FindingDiff(**{k: new[fp][k] for k in ("fingerprint", "title", "severity", "target", "status")})
        for fp in new
        if fp in old and old[fp]["status"] in _CLOSED_STATUSES and new[fp]["status"] == "open"
    ]
    unchanged = sum(
        1 for fp in new if fp in old and not (old[fp]["status"] in _CLOSED_STATUSES and new[fp]["status"] == "open")
    )

    ages = [
        age
        for fp in old
        if fp not in new
        for age in [_seconds_between(old[fp]["first_seen_at"], new_run["started_at"])]
        if age is not None
    ]
    mean_age = round(sum(ages) / len(ages) / 3600, 1) if ages else None
    return RunDiff(
        old_run=old_run_id,
        new_run=new_run_id,
        new=added,
        resolved=removed,
        reopened=reopened,
        unchanged=unchanged,
        mean_age_hours=mean_age,
    )


def format_diff(result: RunDiff) -> str:
    lines = [
        f"Run diff: {result.old_run} -> {result.new_run}",
        f"  new={len(result.new)} resolved={len(result.resolved)} "
        f"reopened={len(result.reopened)} unchanged={result.unchanged}",
    ]
    if result.mean_age_hours is not None:
        lines.append(f"  mean age of resolved findings: {result.mean_age_hours}h")
    for label, items in (("NEW", result.new), ("RESOLVED", result.resolved), ("REOPENED", result.reopened)):
        for item in items:
            lines.append(f"  {label:<9} [{item.severity.upper()}] {item.title} ({item.target})")
    return "\n".join(lines)
