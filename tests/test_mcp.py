"""MCP server configuration and a stdio JSON-RPC client."""

import json

import pytest

from vuln_scanner.agents.mcp import MCPClient, MCPError, load_mcp_servers
from vuln_scanner.agents.models import MCPServerConfig
from vuln_scanner.config.models import AppConfig


def _server(**kwargs) -> MCPServerConfig:
    return MCPServerConfig(name="files", command=["mcp-files"], allowed_tools=["read", "search"], **kwargs)


class _FakeTransport:
    def __init__(self, responses):
        self.sent = []
        self.responses = list(responses)
        self.closed = False

    def send(self, line):
        self.sent.append(json.loads(line))

    def recv(self):
        return json.dumps(self.responses.pop(0))

    def close(self):
        self.closed = True


def _client(responses) -> tuple[MCPClient, _FakeTransport]:
    transport = _FakeTransport(responses)
    client = MCPClient(_server(), send=transport.send, recv=transport.recv, close=transport.close)
    return client, transport


def test_mcp_disabled_by_default():
    config = AppConfig()
    assert config.agents.mcp_enabled is False
    assert config.agents.mcp_servers == []
    assert load_mcp_servers(config.build_agents_config()) == []


def test_mcp_config_parses():
    app = AppConfig()
    app.agents.mcp_enabled = True
    app.agents.mcp_servers = [
        {"name": "files", "command": ["mcp-files"], "allowed_tools": ["read"]},
    ]
    cfg = app.build_agents_config()
    assert cfg.mcp_enabled is True
    assert cfg.mcp_servers[0].name == "files"
    assert load_mcp_servers(cfg)[0].command == ["mcp-files"]


def test_list_tools_performs_handshake():
    responses = [
        {"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2024-11-05"}},
        {"jsonrpc": "2.0", "id": 2, "result": {"tools": [{"name": "read"}, {"name": "write"}]}},
    ]
    client, transport = _client(responses)
    tools = client.list_tools()
    assert [tool["name"] for tool in tools] == ["read", "write"]
    assert transport.sent[0]["method"] == "initialize"
    assert transport.sent[1]["method"] == "notifications/initialized"
    assert transport.sent[2]["method"] == "tools/list"


def test_call_tool_enforces_allowlist_and_parses_result():
    responses = [
        {"jsonrpc": "2.0", "id": 1, "result": {}},
        {"jsonrpc": "2.0", "id": 2, "result": {"content": [{"type": "text", "text": "ok"}]}},
    ]
    client, _ = _client(responses)
    result = client.call_tool("read", {"path": "/lab/a"})
    assert result["content"][0]["text"] == "ok"

    with pytest.raises(MCPError, match="not allowed"):
        client.call_tool("write", {"path": "/lab/a"})


def test_jsonrpc_error_is_raised():
    responses = [
        {"jsonrpc": "2.0", "id": 1, "result": {}},
        {"jsonrpc": "2.0", "id": 2, "error": {"code": -32601, "message": "no such tool"}},
    ]
    client, _ = _client(responses)
    with pytest.raises(MCPError, match="no such tool"):
        client.list_tools()
