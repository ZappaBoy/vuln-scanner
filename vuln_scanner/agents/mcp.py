"""Minimal MCP stdio client (JSON-RPC over newline-delimited messages)."""

from __future__ import annotations

import json
import subprocess
from typing import Any, Callable

from vuln_scanner.agents.models import AgentsConfig, MCPServerConfig


class MCPError(RuntimeError):
    pass


class MCPClient:
    """Speak the MCP stdio handshake and expose list/call operations.

    ``send``/``recv``/``close`` are injectable for host-safe tests; when absent
    the client owns a subprocess.  SSE transport is configured but intentionally
    not implemented here yet.
    """

    def __init__(
        self,
        server: MCPServerConfig,
        *,
        send: Callable[[str], None] | None = None,
        recv: Callable[[], str] | None = None,
        close: Callable[[], None] | None = None,
        timeout: float = 10.0,
    ) -> None:
        self.server = server
        self.timeout = timeout
        self._send = send
        self._recv = recv
        self._close = close
        self._process: subprocess.Popen | None = None
        self._next_id = 0
        self._started = False

    def _ensure_transport(self) -> None:
        if self._send is not None and self._recv is not None:
            return
        if self.server.transport != "stdio":
            raise MCPError(f"MCP transport '{self.server.transport}' is not implemented; use stdio.")
        if not self.server.command:
            raise MCPError(f"MCP server '{self.server.name}' has no command.")
        self._process = subprocess.Popen(
            self.server.command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert self._process.stdin is not None and self._process.stdout is not None
        self._send = lambda line: self._process.stdin.write(line + "\n") or self._process.stdin.flush()
        self._recv = lambda: self._process.stdout.readline()
        self._close = self._process.terminate

    def start(self) -> None:
        if self._started:
            return
        self._ensure_transport()
        self._request(
            "initialize", {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "vuln-scanner"}}
        )
        self._notify("notifications/initialized")
        self._started = True

    def _notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        assert self._send is not None
        payload = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        self._send(json.dumps(payload))

    def _request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        assert self._send is not None and self._recv is not None
        self._next_id += 1
        request_id = self._next_id
        self._send(json.dumps({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}))
        while True:
            line = self._recv()
            if not line:
                raise MCPError(f"MCP server '{self.server.name}' closed the stream.")
            message = json.loads(line)
            if message.get("id") != request_id:
                continue
            if "error" in message:
                raise MCPError(message["error"].get("message", "MCP error"))
            return message.get("result", {})

    def list_tools(self) -> list[dict[str, Any]]:
        self.start()
        return self._request("tools/list", {}).get("tools", [])

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        if self.server.allowed_tools and name not in self.server.allowed_tools:
            raise MCPError(f"Tool '{name}' is not allowed on MCP server '{self.server.name}'.")
        self.start()
        return self._request("tools/call", {"name": name, "arguments": arguments or {}})

    def close(self) -> None:
        if self._close is not None:
            self._close()
        self._close = None


def load_mcp_servers(config: AgentsConfig) -> list[MCPServerConfig]:
    if not config.mcp_enabled:
        return []
    return [server for server in config.mcp_servers if server.enabled]
