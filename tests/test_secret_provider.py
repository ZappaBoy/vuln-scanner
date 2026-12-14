"""Credential refs resolve from env/file and fail closed when missing."""

import pytest

from vuln_scanner.config.models import AppConfig
from vuln_scanner.config.secrets import resolve_secret
from vuln_scanner.store.redact import SecretRedactor
from vuln_scanner.tools.models import AuthConfig


def test_resolve_env_and_file(monkeypatch, tmp_path):
    monkeypatch.setenv("LAB_TOKEN", "env-secret-value")
    assert resolve_secret("env:LAB_TOKEN") == "env-secret-value"
    path = tmp_path / "secret.txt"
    path.write_text("file-secret-value\n")
    assert resolve_secret(f"file:{path}") == "file-secret-value"
    assert resolve_secret("literal-secret") == "literal-secret"


def test_missing_ref_fails_closed(monkeypatch):
    monkeypatch.delenv("NO_SUCH_TOKEN", raising=False)
    with pytest.raises(ValueError, match="NO_SUCH_TOKEN"):
        resolve_secret("env:NO_SUCH_TOKEN")
    with pytest.raises(ValueError, match="file"):
        resolve_secret("file:/no/such/secret")


def test_auth_resolves_refs(monkeypatch):
    monkeypatch.setenv("LAB_TOKEN", "bearer-from-env")
    monkeypatch.setenv("LAB_PASSWORD", "password-from-env")
    auth = AuthConfig(bearer_token_ref="env:LAB_TOKEN", password_ref="env:LAB_PASSWORD")
    resolved = auth.resolved()
    assert resolved.bearer_token == "bearer-from-env"
    assert resolved.password == "password-from-env"
    assert resolved.effective_headers["Authorization"] == "Bearer bearer-from-env"


def test_redactor_includes_resolved_refs(monkeypatch):
    monkeypatch.setenv("LAB_TOKEN", "resolved-canary-token")
    config = AppConfig()
    config.auth.bearer_token_ref = "env:LAB_TOKEN"
    redactor = SecretRedactor.from_config(config)
    assert "resolved-canary-token" not in redactor.redact_text("value=resolved-canary-token")
