"""RunRecorder: fail-soft bridge between a scan and the run store."""

from __future__ import annotations

import atexit
import json
import logging
from datetime import datetime, timezone
from pathlib import Path

from vuln_scanner.config.models import AppConfig
from vuln_scanner.model import Assessment, FindingGroup
from vuln_scanner.store.artifacts import ArtifactWriter
from vuln_scanner.store.db import Store, open_store
from vuln_scanner.store.redact import SecretRedactor, config_fingerprint
from vuln_scanner.tools.models import ScanResult

log = logging.getLogger(__name__)


def _now() -> str:
    return datetime.now(tz=timezone.utc).isoformat()


class RunRecorder:
    """Persist a run, tool evidence, findings and artifacts.

    Every store operation is best-effort: a broken database logs a warning and
    never aborts the scan.  ``store=None`` makes the recorder a no-op.
    """

    def __init__(
        self,
        *,
        store: Store | None,
        run_id: str,
        run_dir: Path,
        targets: list[str],
        config: AppConfig,
        redactor: SecretRedactor,
    ) -> None:
        self.store = store
        self.run_id = run_id
        self.run_dir = Path(run_dir)
        self.targets = list(targets)
        self.config = config
        self.redactor = redactor
        self.writer = (
            ArtifactWriter(self.run_dir / "artifacts") if store is not None and config.store.keep_artifacts else None
        )
        self._finished = False

    @classmethod
    def from_config(
        cls,
        config: AppConfig,
        *,
        run_id: str,
        run_dir: Path,
        targets: list[str],
    ) -> "RunRecorder":
        store = None
        if config.store.enabled:
            try:
                store = open_store(config.store.path)
            except Exception as exc:  # noqa: BLE001 - a broken store must not abort scanning
                log.warning("Store unavailable (%s); continuing without persistence.", exc)
        return cls(
            store=store,
            run_id=run_id,
            run_dir=run_dir,
            targets=targets,
            config=config,
            redactor=SecretRedactor.from_config(config),
        )

    # ── lifecycle ─────────────────────────────────────────────────────────

    def start(self, *, existing: bool = False) -> None:
        if self.store is None:
            return
        atexit.register(self._finish_if_running)
        if existing:
            return
        config_json = self.redactor.redact_obj(self.config.model_dump(mode="json"))
        self._guard(
            "start run",
            lambda: self.store.start_run(
                self.run_id,
                mode=self.config.scan.mode.value,
                targets=self.redactor.redact_obj(self.targets),
                config_json=json.dumps(config_json, default=str),
                config_hash=config_fingerprint(self.config),
                report_dir=str(self.run_dir),
            ),
        )

    def finish(self, *, status: str, exit_code: int | None = None) -> None:
        if self.store is None or self._finished:
            return
        self._finished = True
        self._guard("finish run", lambda: self.store.finish_run(self.run_id, status=status, exit_code=exit_code))

    def close(self) -> None:
        if self.store is not None:
            self.finish(status="aborted", exit_code=1)
            self.store.close()

    def _finish_if_running(self) -> None:
        if not self._finished:
            self.finish(status="aborted", exit_code=1)

    # ── evidence ──────────────────────────────────────────────────────────

    def record_result(self, result: ScanResult) -> None:
        if self.store is None:
            return

        command = self.redactor.redact_argv(list(result.command))
        stdout = self.redactor.redact_text(result.stdout or result.raw_output)
        stderr = self.redactor.redact_text(result.stderr)
        error = self.redactor.redact_text(result.error) if result.error else None

        stdout_record = None
        stderr_record = None
        raw_sha256 = None
        if self.writer is not None:
            stdout_record = self.writer.write(tool=result.tool, target=result.target, kind="stdout", content=stdout)
            stderr_record = self.writer.write(tool=result.tool, target=result.target, kind="stderr", content=stderr)
            raw_sha256 = stdout_record.sha256

        def _write() -> None:
            self.store.record_tool_run(
                self.run_id,
                tool=result.tool,
                target=result.target,
                status=result.status.value,
                started_at=_now(),
                duration=result.duration,
                exit_code=result.exit_code,
                command=command,
                stdout_path=str(stdout_record.path) if stdout_record else None,
                stderr_path=str(stderr_record.path) if stderr_record else None,
                raw_sha256=raw_sha256,
                error=error,
                log_path=result.log_path or None,
            )
            if self.writer is not None:
                for record, kind in ((stdout_record, "stdout"), (stderr_record, "stderr")):
                    if record is not None:
                        self.store.record_artifact(
                            run_id=self.run_id,
                            kind=kind,
                            path=str(record.path),
                            sha256=record.sha256,
                            size=record.size,
                        )

        self._guard("record tool run", _write)

    def record_assessment(self, assessment: Assessment) -> None:
        if self.store is None:
            return
        groups: list[FindingGroup] = []
        for group in assessment.deduplicated_findings:
            finding = group.finding.model_copy(deep=True)
            finding.title = self.redactor.redact_text(finding.title)
            finding.description = self.redactor.redact_text(finding.description)
            finding.request = self.redactor.redact_text(finding.request)
            finding.response = self.redactor.redact_text(finding.response)
            finding.mitigation = self.redactor.redact_text(finding.mitigation)
            finding.remediation = self.redactor.redact_text(finding.remediation)
            finding.target = self.redactor.redact_text(finding.target)
            finding.raw = self.redactor.redact_obj(finding.raw)
            groups.append(FindingGroup(finding=finding, found_by=list(group.found_by)))
        self._guard("record findings", lambda: self.store.record_findings(self.run_id, groups))

    # ── helpers ───────────────────────────────────────────────────────────

    def _guard(self, action: str, operation) -> None:
        try:
            operation()
        except Exception as exc:  # noqa: BLE001 - store failures must never abort a scan
            log.warning("Store write failed (%s): %s", action, exc)
