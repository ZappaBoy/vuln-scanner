"""Agent-layer egress allow/deny policy (defence in depth, not a proxy)."""

from __future__ import annotations

import fnmatch
import ipaddress

from pydantic import BaseModel, Field


class EgressConfig(BaseModel):
    enabled: bool = False
    allow_hosts: list[str] = Field(default_factory=list)
    deny_hosts: list[str] = Field(default_factory=list)
    allow_cidrs: list[str] = Field(default_factory=list)
    deny_cidrs: list[str] = Field(default_factory=list)


class EgressPolicy:
    def __init__(self, config: EgressConfig) -> None:
        self.config = config

    def allows(self, host: str) -> bool:
        if not self.config.enabled:
            return True
        value = (host or "").strip().lower().strip("[]").split(":")[0]
        if any(fnmatch.fnmatch(value, pattern.lower()) for pattern in self.config.deny_hosts):
            return False
        if self._in_cidrs(value, self.config.deny_cidrs):
            return False
        if self.config.allow_hosts and not any(
            fnmatch.fnmatch(value, pattern.lower()) for pattern in self.config.allow_hosts
        ):
            return False
        if self.config.allow_cidrs and not self._in_cidrs(value, self.config.allow_cidrs):
            return False
        return True

    @staticmethod
    def _in_cidrs(host: str, cidrs: list[str]) -> bool:
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            return False
        return any(address in ipaddress.ip_network(cidr, strict=False) for cidr in cidrs)
