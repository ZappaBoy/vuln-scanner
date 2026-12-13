"""Nonce-tagged framing for tool output that reaches an agent."""

from __future__ import annotations

import secrets

_BOUNDARY = "VS-UNTRUSTED"


def frame_untrusted(text: str, *, label: str = "tool output") -> str:
    """Wrap *text* in unique markers so a model can treat it as data.

    The nonce makes it hard for hostile output to close the block early or
    forge a matching boundary.  Empty output stays empty to avoid noise.
    """
    if not text:
        return ""
    nonce = secrets.token_hex(8)
    return f"<<<{_BOUNDARY} {nonce} {label} BEGIN>>>\n{text}\n<<<{_BOUNDARY} {nonce} {label} END>>>"
