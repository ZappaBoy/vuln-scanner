"""Content-addressed execution artifacts under a run directory."""

from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass
from pathlib import Path

_SAFE_RE = re.compile(r"[^A-Za-z0-9_-]+")


def safe_component(value: str, *, limit: int = 80) -> str:
    """Reduce an arbitrary tool/target string to a safe path component."""
    cleaned = _SAFE_RE.sub("_", value).strip("_")
    if not cleaned or cleaned in {".", ".."}:
        cleaned = "unknown"
    if len(cleaned) > limit:
        digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:8]
        cleaned = f"{cleaned[:limit]}_{digest}"
    return cleaned


@dataclass(frozen=True)
class ArtifactRecord:
    path: Path
    sha256: str
    size: int


class ArtifactWriter:
    """Write redacted stdout/stderr with restrictive permissions."""

    def __init__(self, root: Path) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.root.chmod(0o700)

    def write(self, *, tool: str, target: str, kind: str, content: str) -> ArtifactRecord:
        directory = self.root / safe_component(tool) / safe_component(target)
        directory.mkdir(parents=True, exist_ok=True)
        directory.chmod(0o700)
        path = directory / f"{safe_component(kind)}.txt"
        data = content.encode("utf-8")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        path.chmod(0o600)
        return ArtifactRecord(
            path=path,
            sha256=hashlib.sha256(data).hexdigest(),
            size=len(data),
        )
