"""SQLite persistence for runs, tool executions, findings and artifacts."""

from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from vuln_scanner.config.models import StoreConfig
from vuln_scanner.model import FindingGroup, Waiver, waiver_is_active

log = logging.getLogger(__name__)

SCHEMA_VERSION = 4

_SCHEMA = """
CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL);

CREATE TABLE IF NOT EXISTS runs (
  id TEXT PRIMARY KEY,
  started_at TEXT NOT NULL,
  finished_at TEXT,
  status TEXT NOT NULL,
  mode TEXT NOT NULL,
  targets_json TEXT NOT NULL,
  config_json TEXT NOT NULL,
  config_hash TEXT NOT NULL,
  tool_versions_json TEXT NOT NULL DEFAULT '{}',
  report_dir TEXT,
  exit_code INTEGER
);

CREATE TABLE IF NOT EXISTS tool_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  tool TEXT NOT NULL,
  target TEXT NOT NULL,
  status TEXT NOT NULL,
  started_at TEXT NOT NULL,
  finished_at TEXT,
  duration REAL NOT NULL DEFAULT 0,
  exit_code INTEGER,
  command_json TEXT NOT NULL DEFAULT '[]',
  stdout_path TEXT,
  stderr_path TEXT,
  raw_sha256 TEXT,
  error TEXT,
  log_path TEXT,
  UNIQUE(run_id, tool, target)
);
CREATE INDEX IF NOT EXISTS idx_tool_runs_run ON tool_runs(run_id);

CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  tool TEXT NOT NULL DEFAULT '',
  fingerprint TEXT NOT NULL,
  fingerprint_version INTEGER NOT NULL DEFAULT 2,
  title TEXT NOT NULL,
  severity TEXT NOT NULL,
  target TEXT NOT NULL,
  cve_json TEXT NOT NULL DEFAULT '[]',
  cwe_json TEXT NOT NULL DEFAULT '[]',
  cvss_score REAL,
  cvss_vector TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '',
  request TEXT NOT NULL DEFAULT '',
  response TEXT NOT NULL DEFAULT '',
  mitigation TEXT NOT NULL DEFAULT '',
  remediation TEXT NOT NULL DEFAULT '',
  confidence TEXT NOT NULL DEFAULT 'unknown',
  verified INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'open',
  first_seen_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  raw_json TEXT NOT NULL DEFAULT '{}',
  UNIQUE(run_id, fingerprint)
);
CREATE INDEX IF NOT EXISTS idx_findings_run ON findings(run_id, severity);
CREATE INDEX IF NOT EXISTS idx_findings_fp ON findings(fingerprint);

CREATE TABLE IF NOT EXISTS finding_tool_runs (
  finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  tool_run_id INTEGER NOT NULL REFERENCES tool_runs(id) ON DELETE CASCADE,
  PRIMARY KEY (finding_id, tool_run_id)
);

CREATE TABLE IF NOT EXISTS artifacts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  finding_id INTEGER REFERENCES findings(id) ON DELETE SET NULL,
  kind TEXT NOT NULL,
  path TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  size INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_artifacts_run ON artifacts(run_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_artifacts_unique ON artifacts(run_id, kind, path);

CREATE TABLE IF NOT EXISTS finding_status (
  fingerprint TEXT PRIMARY KEY,
  status TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  owner TEXT NOT NULL DEFAULT '',
  expires_at TEXT,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS finding_retests (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  fingerprint TEXT NOT NULL,
  run_id TEXT REFERENCES runs(id) ON DELETE SET NULL,
  verdict TEXT NOT NULL,
  notes TEXT NOT NULL DEFAULT '',
  evidence_path TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_retests_fp ON finding_retests(fingerprint);
"""


def _now() -> str:
    return datetime.now(tz=timezone.utc).isoformat()


class Store:
    """Thread-safe SQLite store.  One connection, serialised writes."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        existed = self.path.exists()
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.execute("PRAGMA busy_timeout=5000")
            self._migrate()
            self._conn.commit()
        if not existed:
            self.path.chmod(0o600)

    def _migrate(self) -> None:
        row = self._conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='schema_version'"
        ).fetchone()
        if row is not None:
            version = self._conn.execute("SELECT version FROM schema_version LIMIT 1").fetchone()
            if version is not None and version["version"] != SCHEMA_VERSION:
                raise RuntimeError(f"Unsupported store schema version {version['version']} (expected {SCHEMA_VERSION})")
        self._conn.executescript(_SCHEMA)
        count = self._conn.execute("SELECT COUNT(*) AS n FROM schema_version").fetchone()["n"]
        if count == 0:
            self._conn.execute("INSERT INTO schema_version (version) VALUES (?)", (SCHEMA_VERSION,))

    def schema_version(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT version FROM schema_version LIMIT 1").fetchone()
        return int(row["version"])

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> "Store":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # ── runs ──────────────────────────────────────────────────────────────

    def start_run(
        self,
        run_id: str,
        *,
        mode: str,
        targets: Iterable[str],
        config_json: str,
        config_hash: str,
        report_dir: str,
        tool_versions: dict[str, str] | None = None,
        started_at: str | None = None,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO runs (id, started_at, status, mode, targets_json, config_json,
                                  config_hash, tool_versions_json, report_dir)
                VALUES (?, ?, 'running', ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                  mode=excluded.mode, targets_json=excluded.targets_json,
                  config_json=excluded.config_json, config_hash=excluded.config_hash,
                  tool_versions_json=excluded.tool_versions_json,
                  report_dir=excluded.report_dir
                """,
                (
                    run_id,
                    started_at or _now(),
                    mode,
                    json.dumps(list(targets)),
                    config_json,
                    config_hash,
                    json.dumps(tool_versions or {}),
                    report_dir,
                ),
            )
            self._conn.commit()

    def finish_run(self, run_id: str, *, status: str, exit_code: int | None = None) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE runs SET status=?, finished_at=?, exit_code=? WHERE id=?",
                (status, _now(), exit_code, run_id),
            )
            self._conn.commit()

    def list_runs(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM runs ORDER BY started_at DESC").fetchall()
        return [dict(row) for row in rows]

    def latest_incomplete(self) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM runs WHERE status IN ('running','failed','aborted') ORDER BY started_at DESC LIMIT 1"
            ).fetchone()
        return dict(row) if row is not None else None

    def get_run(self, run_id: str) -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
        if row is None:
            raise KeyError(run_id)
        return dict(row)

    def delete_run(self, run_id: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM runs WHERE id=?", (run_id,))
            self._conn.commit()

    # ── tool runs ─────────────────────────────────────────────────────────

    def record_tool_run(
        self,
        run_id: str,
        *,
        tool: str,
        target: str,
        status: str,
        started_at: str,
        duration: float,
        exit_code: int | None,
        command: list[str],
        stdout_path: str | None,
        stderr_path: str | None,
        raw_sha256: str | None,
        error: str | None,
        log_path: str | None,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO tool_runs (run_id, tool, target, status, started_at, finished_at,
                                       duration, exit_code, command_json, stdout_path,
                                       stderr_path, raw_sha256, error, log_path)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(run_id, tool, target) DO UPDATE SET
                  status=excluded.status, finished_at=excluded.finished_at,
                  duration=excluded.duration, exit_code=excluded.exit_code,
                  command_json=excluded.command_json, stdout_path=excluded.stdout_path,
                  stderr_path=excluded.stderr_path, raw_sha256=excluded.raw_sha256,
                  error=excluded.error, log_path=excluded.log_path
                """,
                (
                    run_id,
                    tool,
                    target,
                    status,
                    started_at,
                    _now(),
                    duration,
                    exit_code,
                    json.dumps(command),
                    stdout_path,
                    stderr_path,
                    raw_sha256,
                    error,
                    log_path,
                ),
            )
            self._conn.commit()

    def completed_pairs(self, run_id: str) -> set[tuple[str, str]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT tool, target FROM tool_runs WHERE run_id=? AND status IN ('success','skipped')",
                (run_id,),
            ).fetchall()
        return {(row["tool"], row["target"]) for row in rows}

    def load_results(self, run_id: str, *, only_completed: bool = True) -> list:
        """Reconstruct ScanResult objects from persisted tool runs and findings."""
        from vuln_scanner.tools.enums import Confidence, ScanStatus, Severity
        from vuln_scanner.tools.models import Finding, ScanResult

        results = []
        for row in self.list_tool_runs(run_id):
            if only_completed and row["status"] not in ("success", "skipped"):
                continue
            findings = []
            for frow in self.findings_for_tool_run(int(row["id"])):
                findings.append(
                    Finding(
                        title=frow["title"],
                        severity=Severity(frow["severity"]),
                        description=frow["description"],
                        tool=frow["tool"],
                        target=frow["target"],
                        cve=json.loads(frow["cve_json"]),
                        cwe=json.loads(frow["cwe_json"]),
                        raw=json.loads(frow["raw_json"]),
                        request=frow["request"],
                        response=frow["response"],
                        mitigation=frow["mitigation"],
                        remediation=frow["remediation"],
                        confidence=Confidence(frow["confidence"]),
                        cvss_vector=frow["cvss_vector"],
                        cvss_score=frow["cvss_score"],
                        fingerprint=frow["fingerprint"],
                        verified=bool(frow["verified"]),
                    )
                )
            stdout = ""
            stderr = ""
            if row["stdout_path"]:
                try:
                    stdout = Path(row["stdout_path"]).read_text(encoding="utf-8")
                except OSError:
                    pass
            if row["stderr_path"]:
                try:
                    stderr = Path(row["stderr_path"]).read_text(encoding="utf-8")
                except OSError:
                    pass
            results.append(
                ScanResult(
                    tool=row["tool"],
                    target=row["target"],
                    findings=findings,
                    duration=row["duration"],
                    status=ScanStatus(row["status"]),
                    error=row["error"],
                    raw_output=stdout + stderr,
                    log_path=row["log_path"] or "",
                    command=json.loads(row["command_json"]),
                    stdout=stdout,
                    stderr=stderr,
                    exit_code=row["exit_code"],
                )
            )
        return results

    def findings_for_tool_run(self, tool_run_id: int) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT f.* FROM findings f
                JOIN finding_tool_runs l ON l.finding_id = f.id
                WHERE l.tool_run_id=? ORDER BY f.id
                """,
                (tool_run_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def list_tool_runs(self, run_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM tool_runs WHERE run_id=? ORDER BY id", (run_id,)).fetchall()
        return [dict(row) for row in rows]

    # ── findings ──────────────────────────────────────────────────────────

    @staticmethod
    def fingerprint(target: str, title: str) -> str:
        return hashlib.sha256(f"{target}::{title}".encode("utf-8")).hexdigest()

    def record_findings(self, run_id: str, groups: list[FindingGroup]) -> int:
        with self._lock:
            for group in groups:
                finding = group.finding
                fingerprint = finding.fingerprint or self.fingerprint(finding.target, finding.title)
                fingerprint_version = 2 if finding.fingerprint else 1
                status = self._waiver_status(fingerprint) or "open"
                now = _now()
                verified = int(bool(finding.raw.get("verified", False)))
                self._conn.execute(
                    """
                    INSERT INTO findings (
                      run_id, tool, fingerprint, fingerprint_version, title, severity, target,
                      cve_json, cwe_json, cvss_score, cvss_vector, description, request,
                      response, mitigation, remediation, confidence, verified, status,
                      first_seen_at, last_seen_at, raw_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(run_id, fingerprint) DO UPDATE SET
                      tool=excluded.tool, fingerprint_version=excluded.fingerprint_version,
                      title=excluded.title, severity=excluded.severity,
                      cve_json=excluded.cve_json, cwe_json=excluded.cwe_json,
                      cvss_score=excluded.cvss_score, cvss_vector=excluded.cvss_vector,
                      description=excluded.description, request=excluded.request,
                      response=excluded.response, mitigation=excluded.mitigation,
                      remediation=excluded.remediation, confidence=excluded.confidence,
                      verified=excluded.verified, status=excluded.status,
                      last_seen_at=excluded.last_seen_at,
                      raw_json=excluded.raw_json
                    """,
                    (
                        run_id,
                        finding.tool,
                        fingerprint,
                        fingerprint_version,
                        finding.title,
                        finding.severity.value,
                        finding.target,
                        json.dumps(finding.cve),
                        json.dumps(finding.cwe),
                        finding.cvss_score,
                        finding.cvss_vector,
                        finding.description,
                        finding.request,
                        finding.response,
                        finding.mitigation,
                        finding.remediation,
                        finding.confidence.value,
                        verified,
                        status,
                        now,
                        now,
                        json.dumps(finding.raw, default=str),
                    ),
                )
                row = self._conn.execute(
                    "SELECT id FROM findings WHERE run_id=? AND fingerprint=?",
                    (run_id, fingerprint),
                ).fetchone()
                finding_id = int(row["id"])
                for tool in group.found_by:
                    tool_rows = self._conn.execute(
                        "SELECT id FROM tool_runs WHERE run_id=? AND tool=? AND target=?",
                        (run_id, tool, finding.target),
                    ).fetchall()
                    for tool_row in tool_rows:
                        self._conn.execute(
                            "INSERT OR IGNORE INTO finding_tool_runs (finding_id, tool_run_id) VALUES (?, ?)",
                            (finding_id, int(tool_row["id"])),
                        )
            self._conn.commit()
        return len(groups)

    def get_finding(self, finding_id: int) -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
        if row is None:
            raise KeyError(finding_id)
        return dict(row)

    def list_findings(self, run_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM findings WHERE run_id=? ORDER BY id", (run_id,)).fetchall()
        return [dict(row) for row in rows]

    def set_finding_status(self, run_id: str, fingerprint: str, status: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE findings SET status=? WHERE run_id=? AND fingerprint=?",
                (status, run_id, fingerprint),
            )
            self._conn.commit()

    def list_finding_tools(self, finding_id: int) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT tr.* FROM tool_runs tr
                JOIN finding_tool_runs ftr ON ftr.tool_run_id = tr.id
                WHERE ftr.finding_id=? ORDER BY tr.id
                """,
                (finding_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    # ── waivers ───────────────────────────────────────────────────────────

    def set_waiver(
        self,
        fingerprint: str,
        status: str,
        note: str = "",
        owner: str = "",
        expires_at: str | None = None,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO finding_status (fingerprint, status, note, owner, expires_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(fingerprint) DO UPDATE SET
                  status=excluded.status, note=excluded.note, owner=excluded.owner,
                  expires_at=excluded.expires_at, updated_at=excluded.updated_at
                """,
                (fingerprint, status, note, owner, expires_at, _now()),
            )
            self._conn.commit()

    def get_waiver(self, fingerprint: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM finding_status WHERE fingerprint=?", (fingerprint,)).fetchone()
        return dict(row) if row is not None else None

    def list_waivers(self, *, include_expired: bool = False) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM finding_status ORDER BY updated_at DESC").fetchall()
        waivers = [dict(row) for row in rows]
        if include_expired:
            return waivers
        now = datetime.now(tz=timezone.utc)
        return [row for row in waivers if waiver_is_active(Waiver(**row), now)]

    def _waiver_status(self, fingerprint: str) -> str | None:
        row = self.get_waiver(fingerprint)
        if row is None:
            return None
        waiver = Waiver(**row)
        return waiver.status if waiver_is_active(waiver) else None

    # ── retests ───────────────────────────────────────────────────────────

    def record_retest(
        self,
        *,
        fingerprint: str,
        run_id: str | None,
        verdict: str,
        notes: str = "",
        evidence_path: str | None = None,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO finding_retests (fingerprint, run_id, verdict, notes, evidence_path, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (fingerprint, run_id, verdict, notes, evidence_path, _now()),
            )
            self._conn.commit()

    def list_retests(self, fingerprint: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM finding_retests WHERE fingerprint=? ORDER BY id", (fingerprint,)
            ).fetchall()
        return [dict(row) for row in rows]

    # ── artifacts ─────────────────────────────────────────────────────────

    def record_artifact(
        self,
        *,
        run_id: str,
        kind: str,
        path: str,
        sha256: str,
        size: int,
        finding_id: int | None = None,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR IGNORE INTO artifacts (run_id, finding_id, kind, path, sha256, size, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (run_id, finding_id, kind, path, sha256, size, _now()),
            )
            self._conn.commit()

    def list_artifacts(self, run_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM artifacts WHERE run_id=? ORDER BY id", (run_id,)).fetchall()
        return [dict(row) for row in rows]


def open_store(path: str | Path | StoreConfig) -> Store:
    if isinstance(path, StoreConfig):
        path = path.path
    return Store(path)
