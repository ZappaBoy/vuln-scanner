"""Secrets never reach the store, argv, evidence or artifact files."""

from vuln_scanner.agents.scrub import REDACTION
from vuln_scanner.config.models import AppConfig
from vuln_scanner.store.redact import SecretRedactor, config_fingerprint


def _config() -> AppConfig:
    config = AppConfig()
    config.llm.api_key = "sk-live-abcdefghijklmnopqrstuvwxyz"
    config.defectdojo.api_key = "defectdojo-secret-key"
    config.nuclei.interactsh_token = "interactsh-token-123"
    config.auth.bearer_token = "bearer-secret-value"
    config.auth.password = "hunter2-password"
    config.auth.cookies = {"session": "cookie-secret-value"}
    config.auth.headers = {"Authorization": "Bearer header-secret-value", "X-Api-Key": "header-api-key"}
    config.auth.login_data = {"username": "admin", "password": "login-form-secret"}
    return config


def test_redactor_replaces_configured_values():
    redactor = SecretRedactor.from_config(_config())
    text = (
        "api_key=sk-live-abcdefghijklmnopqrstuvwxyz "
        "token=interactsh-token-123 password=hunter2-password "
        "cookie=cookie-secret-value auth=Bearer bearer-secret-value"
    )
    redacted = redactor.redact_text(text)
    assert "sk-live-abcdefghijklmnopqrstuvwxyz" not in redacted
    assert "interactsh-token-123" not in redacted
    assert "hunter2-password" not in redacted
    assert "cookie-secret-value" not in redacted
    assert "bearer-secret-value" not in redacted
    assert REDACTION in redacted


def test_redactor_handles_argv():
    redactor = SecretRedactor.from_config(_config())
    argv = ["sqlmap", "-u", "https://lab.test", "--password=hunter2-password"]
    assert redactor.redact_argv(argv) == ["sqlmap", "-u", "https://lab.test", f"--password={REDACTION}"]


def test_redactor_handles_nested_objects():
    redactor = SecretRedactor.from_config(_config())
    payload = {
        "headers": {"Authorization": "Bearer bearer-secret-value"},
        "nested": [{"cookie": "session=cookie-secret-value"}],
        "safe": "hello",
    }
    redacted = redactor.redact_obj(payload)
    assert "bearer-secret-value" not in str(redacted)
    assert "cookie-secret-value" not in str(redacted)
    assert redacted["safe"] == "hello"


def test_redactor_catches_unconfigured_secret_shapes():
    redactor = SecretRedactor.from_config(_config())
    redacted = redactor.redact_text("Authorization: Bearer abcdefghijklmnopqrstuvwxyz\nCookie: sid=abc123")
    assert "abcdefghijklmnopqrstuvwxyz" not in redacted
    assert "sid=abc123" not in redacted


def test_config_fingerprint_is_stable_and_ignores_secrets():
    config = _config()
    first = config_fingerprint(config)
    config.llm.api_key = "different-key"
    config.auth.password = "different-password"
    second = config_fingerprint(config)
    assert first == second
    assert len(first) == 64
