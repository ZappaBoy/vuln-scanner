"""Resolve credential references without putting secrets in config files."""

from __future__ import annotations

import os
from pathlib import Path


def resolve_secret(ref: str) -> str:
    """Resolve ``env:NAME``, ``file:PATH`` or return a literal value.

    Missing references fail closed with ValueError rather than silently running
    an unauthenticated scan.
    """
    value = (ref or "").strip()
    if not value:
        return ""
    if value.startswith("env:"):
        name = value[4:]
        resolved = os.environ.get(name)
        if resolved is None:
            raise ValueError(f"Secret environment variable '{name}' is not set.")
        return resolved
    if value.startswith("file:"):
        path = Path(value[5:]).expanduser()
        try:
            return path.read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise ValueError(f"Secret file '{path}' could not be read: {exc}") from exc
    return value
