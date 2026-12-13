"""Durable, deduplicated intents for planner/worker mode."""

from __future__ import annotations

import hashlib
import threading
from enum import Enum

from pydantic import BaseModel, Field


class IntentStatus(str, Enum):
    PENDING = "pending"
    CLAIMED = "claimed"
    COMPLETED = "completed"
    FAILED = "failed"


def intent_signature(role: str, target: str, objective: str) -> str:
    payload = f"{role.strip().lower()}|{target.strip().lower()}|{objective.strip().lower()}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class Intent(BaseModel):
    """One planner-produced unit of work."""

    id: str = ""
    role: str = "web"
    objective: str
    target: str = ""
    rationale: str = ""
    priority: int = 5
    budget_tokens: int = 0
    status: IntentStatus = IntentStatus.PENDING
    signature: str = ""


class IntentQueue:
    """Thread-safe intent queue with signature dedup and a hard cap."""

    def __init__(self, max_intents: int = 20) -> None:
        self._lock = threading.RLock()
        self._max = max(1, max_intents)
        self._items: dict[str, Intent] = {}
        self._signatures: set[str] = set()
        self._next = 0

    def add(self, intent: Intent, *, priority: int | None = None) -> Intent | None:
        signature = intent_signature(intent.role, intent.target, intent.objective)
        with self._lock:
            if signature in self._signatures or len(self._items) >= self._max:
                return None
            self._next += 1
            stored = intent.model_copy(
                update={
                    "id": f"intent-{self._next:04d}",
                    "signature": signature,
                    "priority": intent.priority if priority is None else priority,
                }
            )
            self._items[stored.id] = stored
            self._signatures.add(signature)
            return stored

    def claim(self) -> Intent | None:
        with self._lock:
            pending = [item for item in self._items.values() if item.status == IntentStatus.PENDING]
            if not pending:
                return None
            item = min(pending, key=lambda value: (value.priority, value.id))
            item.status = IntentStatus.CLAIMED
            return item

    def complete(self, intent_id: str) -> None:
        with self._lock:
            if intent_id in self._items:
                self._items[intent_id].status = IntentStatus.COMPLETED

    def fail(self, intent_id: str, reason: str = "") -> None:
        with self._lock:
            if intent_id in self._items:
                self._items[intent_id].status = IntentStatus.FAILED
                self._items[intent_id].rationale = reason

    def pending_count(self) -> int:
        with self._lock:
            return sum(1 for item in self._items.values() if item.status == IntentStatus.PENDING)

    def all(self) -> list[Intent]:
        with self._lock:
            return list(self._items.values())
