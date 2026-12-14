"""Whole-task budget accounting shared by sequential and supervisor paths."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class UsageLedger:
    """Token/turn ceilings for one agent phase.

    ``task_budget_tokens`` / ``task_budget_turns`` are whole-run caps.  A zero
    or negative value means unbounded.  :meth:`can_start` lets callers refuse a
    new worker when the remaining budget cannot cover an estimate, while a
    final worker already in flight can still finish.
    """

    task_budget_tokens: int = 0
    task_budget_turns: int = 0
    wrap_up_fraction: float = 0.9
    tokens_used: int = 0
    turns_used: int = 0

    @property
    def remaining_tokens(self) -> int | None:
        if self.task_budget_tokens <= 0:
            return None
        return max(0, self.task_budget_tokens - self.tokens_used)

    @property
    def remaining_turns(self) -> int | None:
        if self.task_budget_turns <= 0:
            return None
        return max(0, self.task_budget_turns - self.turns_used)

    @property
    def exhausted(self) -> bool:
        tokens_out = self.remaining_tokens is not None and self.remaining_tokens <= 0
        turns_out = self.remaining_turns is not None and self.remaining_turns <= 0
        return tokens_out or turns_out

    @property
    def near_limit(self) -> bool:
        if self.task_budget_tokens <= 0:
            return False
        return self.tokens_used >= self.task_budget_tokens * self.wrap_up_fraction

    def record(self, tokens: int | None, turns: int = 1) -> None:
        self.tokens_used += max(0, tokens or 0)
        self.turns_used += max(0, turns)

    def can_start(self, *, estimated_tokens: int = 0, estimated_turns: int = 1) -> bool:
        if self.exhausted:
            return False
        if self.remaining_tokens is not None and self.remaining_tokens < estimated_tokens:
            return False
        if self.remaining_turns is not None and self.remaining_turns < estimated_turns:
            return False
        return True
