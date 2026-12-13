"""Operator approval prompts for interactive agent runs."""

from __future__ import annotations

import sys
from typing import TextIO

from vuln_scanner.agents.models import ApprovalDecision, ApprovalRequest


def console_approval(request: ApprovalRequest, *, stdin: TextIO | None = None) -> ApprovalDecision:
    """Prompt on the terminal; non-TTY input fails closed with DENY."""
    stream = stdin or sys.stdin
    if not stream.isatty():
        return ApprovalDecision.DENY
    print("\nAgent approval required")
    print(f"  action: {request.action}")
    print(f"  target: {request.target or '—'}")
    print(f"  detail: {request.detail}")
    answer = input("Allow this action? [y/N] ").strip().lower()
    return ApprovalDecision.ALLOW if answer in {"y", "yes"} else ApprovalDecision.DENY
