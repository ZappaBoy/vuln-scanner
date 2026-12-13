"""Reproducibility manifest for a completed run."""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from vuln_scanner.config.models import AppConfig
from vuln_scanner.store.redact import config_fingerprint


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _version() -> str:
    try:
        from importlib.metadata import version

        return version("vuln-scanner")
    except Exception:  # noqa: BLE001 - metadata may be absent in a source checkout
        return ""


def write_manifest(
    path: Path,
    *,
    run_id: str,
    config: AppConfig,
    report_paths: list[Path],
    artifacts: list[dict[str, Any]],
) -> Path:
    """Write a manifest of report and artifact hashes for *run_id*."""
    reports = [
        {"path": str(report), "sha256": _sha256(report), "size": report.stat().st_size}
        for report in report_paths
        if report.exists()
    ]
    manifest = {
        "run_id": run_id,
        "generated_at": datetime.now(tz=timezone.utc).isoformat(),
        "tool_version": _version(),
        "image_digest": os.environ.get("VS_IMAGE_DIGEST", ""),
        "config_hash": config_fingerprint(config),
        "reports": reports,
        "artifacts": artifacts,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    return path
