"""Agent-layer egress policy."""

import pytest

from vuln_scanner.agents.audit import ActionLog
from vuln_scanner.agents.deps import AgentDeps, ScopeViolation
from vuln_scanner.agents.models import AgentConfig, AgentKind, AgentsConfig
from vuln_scanner.egress import EgressConfig, EgressPolicy
from vuln_scanner.scope import ScopeValidator


def test_policy_allows_and_denies():
    policy = EgressPolicy(
        EgressConfig(enabled=True, allow_hosts=["*.lab.test"], deny_hosts=["evil.lab.test"], deny_cidrs=["10.0.0.0/8"])
    )
    assert policy.allows("app.lab.test")
    assert not policy.allows("evil.lab.test")
    assert not policy.allows("other.example.com")
    assert not policy.allows("10.1.2.3")


def test_disabled_policy_allows_everything():
    assert EgressPolicy(EgressConfig()).allows("anything.example.com")


def test_agent_deps_enforces_egress(tmp_path):
    config = AgentsConfig()
    config.egress = EgressConfig(enabled=True, allow_hosts=["*.lab.test"], deny_hosts=["evil.lab.test"])
    deps = AgentDeps(
        agent=AgentConfig(name="hunter", kind=AgentKind.BUG_BOUNTY),
        agents_cfg=config,
        scope=ScopeValidator(include=[], exclude=[], strict=False),
        audit=ActionLog(tmp_path, "hunter"),
        artifact_dir=tmp_path,
        allowlist={"app.lab.test", "evil.lab.test"},
        egress_policy=EgressPolicy(config.egress),
    )
    deps.assert_in_scope("https://app.lab.test/x")
    with pytest.raises(ScopeViolation, match="[Ee]gress"):
        deps.assert_in_scope("https://evil.lab.test/x")
