"""Redaction of configured secrets before anything is persisted."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from vuln_scanner.agents import scrub as scrubber
from vuln_scanner.agents.scrub import REDACTION
from vuln_scanner.config.models import AppConfig

_URL_USERINFO = re.compile(r"(?i)(https?://)([^/@\s]+)@")
_AUTH_HEADER = re.compile(r"(?i)(authorization\s*:\s*(?:bearer|basic)\s+)[^\s\"',;]+")
_COOKIE_HEADER = re.compile(r"(?i)((?:set-)?cookie\s*:\s*)[^\r\n]+")
_KEYED = re.compile(
    r"(?i)((?:password|passwd|pwd|secret|api[_-]?key|token|authorization)"
    r"\s*[=:]\s*[\"']?)([^\s\"'&]{4,})"
)

_SENSITIVE_HEADER = re.compile(r"(?i)(authorization|cookie|api[_-]?key|token|secret)")


class SecretRedactor:
    """Replace configured values and common secret shapes with ``[REDACTED]``."""

    def __init__(self, values: set[str] | None = None) -> None:
        self._values = sorted({v for v in (values or set()) if len(v) >= 4}, key=len, reverse=True)

    @classmethod
    def from_config(cls, config: AppConfig) -> "SecretRedactor":
        values: set[str] = set()

        def add(value: str | None) -> None:
            if value and len(value) >= 4:
                values.add(value)

        add(config.llm.api_key)
        add(config.defectdojo.api_key)
        add(config.nuclei.interactsh_token)
        add(config.auth.bearer_token)
        add(config.auth.password)
        for ref in (config.auth.bearer_token_ref, config.auth.password_ref):
            if ref:
                try:
                    from vuln_scanner.config.secrets import resolve_secret

                    add(resolve_secret(ref))
                except ValueError:
                    pass
        for cookie in config.auth.cookies.values():
            add(cookie)
        for name, header in config.auth.headers.items():
            if _SENSITIVE_HEADER.search(name):
                add(header)
        for key, value in config.auth.login_data.items():
            if _SENSITIVE_HEADER.search(key) or key.lower() in {"password", "passwd", "pwd"}:
                add(value)
        for header in config.llm.extra_headers.values():
            add(header)
        for target_auth in config.auth.targets.values():
            add(target_auth.bearer_token)
            add(target_auth.password)
            for ref in (target_auth.bearer_token_ref, target_auth.password_ref):
                if ref:
                    try:
                        from vuln_scanner.config.secrets import resolve_secret

                        add(resolve_secret(ref))
                    except ValueError:
                        pass
            for cookie in target_auth.cookies.values():
                add(cookie)
            for name, header in target_auth.headers.items():
                if _SENSITIVE_HEADER.search(name):
                    add(header)
            for key, value in target_auth.login_data.items():
                if _SENSITIVE_HEADER.search(key) or key.lower() in {"password", "passwd", "pwd"}:
                    add(value)
        return cls(values)

    def redact_text(self, text: str) -> str:
        if not text:
            return text
        redacted = text
        for value in self._values:
            redacted = redacted.replace(value, REDACTION)
        redacted = _URL_USERINFO.sub(r"\1" + REDACTION + "@", redacted)
        redacted = _AUTH_HEADER.sub(r"\1" + REDACTION, redacted)
        redacted = _COOKIE_HEADER.sub(r"\1" + REDACTION, redacted)
        redacted = _KEYED.sub(r"\1" + REDACTION, redacted)
        # Apply the shared secret-shape patterns, except the keyed-secret one:
        # that pattern drops the key name, while _KEYED above preserves it.
        for pattern in scrubber._SECRET_PATTERNS:
            if pattern.pattern == scrubber.KEYED_SECRET_PATTERN:
                continue
            redacted = pattern.sub(REDACTION, redacted)
        return redacted

    def redact_argv(self, argv: list[str]) -> list[str]:
        return [self.redact_text(arg) for arg in argv]

    def redact_obj(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.redact_text(value)
        if isinstance(value, list):
            return [self.redact_obj(item) for item in value]
        if isinstance(value, tuple):
            return tuple(self.redact_obj(item) for item in value)
        if isinstance(value, dict):
            return {str(key): self.redact_obj(item) for key, item in value.items()}
        return value


def config_fingerprint(config: AppConfig) -> str:
    """Stable hash of the non-secret effective configuration."""
    redactor = SecretRedactor.from_config(config)
    payload = redactor.redact_obj(config.model_dump(mode="json"))
    # The database location is not part of the scan's reproducibility identity.
    payload.pop("store", None)
    serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()
