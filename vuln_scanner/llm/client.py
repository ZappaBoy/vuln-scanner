"""LLM client with provider profiles and ordered failover."""

from __future__ import annotations

import json
import logging
from typing import Any

log = logging.getLogger(__name__)

_OPENAI_LIKE = {"openai", "openai-compatible", "ollama"}
_ANTHROPIC_VERSION = "2023-06-01"


class LLMClient:
    """Works with OpenAI-compatible endpoints, Ollama and native Anthropic."""

    def __init__(self, config: "LLMConfig") -> None:  # noqa: F821
        self._config = config
        self._profiles = list(config.profiles) or [config.effective_profile()]
        self._active = config.effective_profile()
        self._clients: dict[str, Any] = {}
        self._client = self._openai_client(self._active) if self._is_openai_like(self._active) else None

    @property
    def config(self) -> "LLMConfig":  # noqa: F821
        return self._config

    @staticmethod
    def _provider(profile: "LLMProfile") -> str:  # noqa: F821
        provider = (profile.provider or "openai").lower()
        return "openai-compatible" if provider in _OPENAI_LIKE else provider

    @classmethod
    def _is_openai_like(cls, profile: "LLMProfile") -> bool:  # noqa: F821
        return cls._provider(profile) in _OPENAI_LIKE

    def _openai_client(self, profile: "LLMProfile"):  # noqa: F821
        key = profile.name
        if key in self._clients:
            return self._clients[key]
        from openai import OpenAI

        kwargs: dict[str, Any] = {
            "api_key": profile.api_key or self._config.api_key or "sk-placeholder",
            "timeout": self._config.timeout,
            "max_retries": self._config.max_retries,
        }
        base_url = profile.base_url or (self._config.base_url if key == "default" else "")
        if self._provider(profile) == "ollama" and not base_url:
            base_url = "http://localhost:11434/v1"
        if base_url:
            kwargs["base_url"] = base_url
        if self._config.organization:
            kwargs["organization"] = self._config.organization
        if self._config.extra_headers:
            kwargs["default_headers"] = self._config.extra_headers
        if self._config.extra_query:
            kwargs["default_query"] = self._config.extra_query
        self._clients[key] = OpenAI(**kwargs)
        return self._clients[key]

    def _sampling_kwargs(self, profile: "LLMProfile | None" = None) -> dict[str, Any]:  # noqa: F821
        cfg = self._config
        params = dict(profile.params) if profile is not None else {}
        kw: dict[str, Any] = {}
        for name in ("temperature", "top_p", "max_tokens", "frequency_penalty", "presence_penalty", "seed", "stop"):
            value = params.pop(name, getattr(cfg, name, None))
            if value is not None:
                kw[name] = value
        extra_body = dict(cfg.extra_body)
        if cfg.thinking_effort is not None:
            extra_body["thinking_effort"] = cfg.thinking_effort
        extra_body.update(params.pop("extra_body", {}) or {})
        extra_body.update(params)
        if extra_body:
            kw["extra_body"] = extra_body
        return kw

    def _call_profile(self, profile: "LLMProfile", system: str, user: str) -> str:  # noqa: F821
        if self._provider(profile) == "anthropic":
            return self._call_anthropic(profile, system, user)
        active = getattr(self, "_active", self._config.effective_profile())
        client = self._client if profile == active and self._client is not None else self._openai_client(profile)
        response = client.chat.completions.create(
            model=profile.model or self._config.model,
            messages=[
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            response_format={"type": "json_object"},
            **self._sampling_kwargs(profile),
        )
        return response.choices[0].message.content or "{}"

    def _anthropic_payload(self, profile: "LLMProfile", system: str, user: str) -> dict[str, Any]:  # noqa: F821
        params = profile.params
        payload: dict[str, Any] = {
            "model": profile.model or self._config.model,
            "max_tokens": params.get("max_tokens", self._config.max_tokens or 4096),
            "system": system,
            "messages": [{"role": "user", "content": user}],
        }
        for name in ("temperature", "top_p", "stop"):
            value = params.get(name, getattr(self._config, name, None))
            if value is not None:
                payload[name] = value
        return payload

    def _call_anthropic(self, profile: "LLMProfile", system: str, user: str) -> str:  # noqa: F821
        import requests

        base_url = (profile.base_url or self._config.base_url or "https://api.anthropic.com").rstrip("/")
        response = requests.post(
            f"{base_url}/v1/messages",
            headers={
                "x-api-key": profile.api_key or self._config.api_key,
                "anthropic-version": _ANTHROPIC_VERSION,
                "content-type": "application/json",
            },
            json=self._anthropic_payload(profile, system, user),
            timeout=self._config.timeout,
        )
        response.raise_for_status()
        blocks = response.json().get("content", [])
        for block in blocks:
            if block.get("type") == "text":
                return block.get("text", "{}")
        return "{}"

    def _ordered_profiles(self) -> list["LLMProfile"]:  # noqa: F821
        active = self._config.effective_profile()
        profiles = getattr(self, "_profiles", None) or [active]
        ordered = [active]
        if self._config.failover:
            ordered.extend(profile for profile in profiles if profile.name != active.name)
        return ordered

    def complete_json(self, system: str, user: str) -> dict[str, Any]:
        """Send a completion, failing over across profiles, and parse JSON."""
        last_error: Exception | None = None
        for profile in self._ordered_profiles():
            try:
                content = self._call_profile(profile, system, user)
                return content if isinstance(content, dict) else json.loads(content)
            except json.JSONDecodeError as exc:
                log.warning("LLM profile '%s' returned non-JSON: %s", profile.name, exc)
                last_error = ValueError(f"LLM response was not valid JSON: {exc}")
            except Exception as exc:
                log.error("LLM profile '%s' failed: %s", profile.name, exc)
                last_error = exc
        if last_error is not None:
            raise last_error
        raise RuntimeError("No LLM profile is configured.")
