"""LLM provider profiles, native Anthropic payloads and ordered failover."""


import pytest

from vuln_scanner.config.loader import build_arg_parser, load_config
from vuln_scanner.config.models import AppConfig
from vuln_scanner.llm.client import LLMClient
from vuln_scanner.llm.models import LLMConfig, LLMProfile


def _config(**kwargs) -> LLMConfig:
    values = {
        "model": "flat-model",
        "api_key": "flat-key",
        "profiles": [
            LLMProfile(name="primary", provider="openai", model="gpt-a", api_key="key-a"),
            LLMProfile(name="backup", provider="anthropic", model="claude-b", api_key="key-b"),
        ],
        "active_profile": "primary",
    }
    values.update(kwargs)
    return LLMConfig(**values)


def test_effective_profile_uses_active_name():
    config = _config(active_profile="backup")
    assert config.effective_profile().name == "backup"


def test_effective_profile_falls_back_to_flat_config():
    config = LLMConfig(model="flat-model", api_key="flat-key")
    profile = config.effective_profile()
    assert profile.name == "default"
    assert profile.model == "flat-model"
    assert profile.api_key == "flat-key"


def test_is_active_when_a_profile_has_a_key():
    config = LLMConfig(enabled="auto", profiles=[LLMProfile(name="p", model="m", api_key="k")])
    assert config.is_active is True


def test_validate_active_accepts_profile_model():
    config = LLMConfig(enabled=True, profiles=[LLMProfile(name="p", model="m", api_key="k")])
    config.validate_active()


def test_app_config_preserves_profiles():
    app = AppConfig()
    app.llm.profiles = [
        {"name": "primary", "provider": "openai", "model": "gpt-a", "api_key": "key-a"},
        {"name": "backup", "provider": "anthropic", "model": "claude-b", "api_key": "key-b"},
    ]
    app.llm.active_profile = "backup"
    llm = app.build_llm_config()
    assert [p.name for p in llm.profiles] == ["primary", "backup"]
    assert llm.effective_profile().name == "backup"


def test_cli_and_env_profile_selection(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    args = build_arg_parser().parse_args(["--llm-profile", "backup"])
    config = load_config(args)
    assert config.llm.active_profile == "backup"

    monkeypatch.setenv("VS_LLM_PROFILE", "env-profile")
    config = load_config(build_arg_parser().parse_args([]))
    assert config.llm.active_profile == "env-profile"


def test_failover_uses_next_profile(monkeypatch):
    client = LLMClient(_config())
    calls: list[str] = []

    def fake_call(profile, system, user):
        calls.append(profile.name)
        if profile.name == "primary":
            raise RuntimeError("429 rate limited")
        return '{"ok": true}'

    monkeypatch.setattr(client, "_call_profile", fake_call)
    assert client.complete_json("system", "user") == {"ok": True}
    assert calls == ["primary", "backup"]


def test_failover_disabled_raises(monkeypatch):
    client = LLMClient(_config(failover=False))
    monkeypatch.setattr(client, "_call_profile", lambda *args: (_ for _ in ()).throw(RuntimeError("boom")))
    with pytest.raises(RuntimeError, match="boom"):
        client.complete_json("system", "user")


def test_anthropic_payload_shape():
    client = LLMClient(_config(active_profile="backup"))
    profile = client.config.effective_profile()
    payload = client._anthropic_payload(profile, "sys", "usr")
    assert payload["model"] == "claude-b"
    assert payload["system"] == "sys"
    assert payload["messages"] == [{"role": "user", "content": "usr"}]
