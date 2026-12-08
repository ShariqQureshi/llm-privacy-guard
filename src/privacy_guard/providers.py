"""LLM provider adapters. They only ever receive already-redacted text."""

from __future__ import annotations

import logging
import os
import re
from abc import ABC, abstractmethod

log = logging.getLogger("privacy_guard.providers")

_MODEL_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$")


class ProviderError(RuntimeError):
    """Safe-to-show error. Upstream bodies are logged, never put in the message."""


def _validate_model(model: str) -> str:
    if not _MODEL_NAME.fullmatch(model):
        raise ProviderError("Invalid model name")
    return model


class LLMProvider(ABC):
    name: str = "base"

    @abstractmethod
    def complete(self, prompt: str, system: str | None = None) -> str: ...


class EchoProvider(LLMProvider):
    """Offline provider for demos and tests: shows exactly what the model would see."""

    name = "echo"

    def __init__(self) -> None:
        self.last_prompt: str | None = None
        self.last_system: str | None = None

    def complete(self, prompt: str, system: str | None = None) -> str:
        self.last_prompt, self.last_system = prompt, system
        return f"[echo] I received: {prompt}"


def _post(url: str, headers: dict, payload: dict, timeout: float) -> dict:
    import httpx  # imported lazily so the core library has no hard dependency

    try:
        resp = httpx.post(url, headers=headers, json=payload, timeout=timeout, follow_redirects=False)
    except httpx.HTTPError as exc:
        log.warning("network error calling LLM provider: %s", type(exc).__name__)
        raise ProviderError("Could not reach the LLM provider") from exc
    if resp.status_code >= 400:
        # The upstream body can echo parts of keys or prompts: log a short excerpt, don't return it.
        log.warning("LLM provider returned %s: %.200s", resp.status_code, resp.text)
        raise ProviderError(f"LLM provider returned HTTP {resp.status_code}")
    try:
        return resp.json()
    except ValueError as exc:
        raise ProviderError("LLM provider returned invalid JSON") from exc


class OpenAIProvider(LLMProvider):
    """OpenAI Chat Completions (also works with any OpenAI-compatible endpoint)."""

    name = "openai"

    def __init__(
        self,
        api_key: str | None = None,
        model: str | None = None,
        base_url: str | None = None,
        timeout: float = 60.0,
    ) -> None:
        self.api_key = api_key or os.getenv("OPENAI_API_KEY")
        if not self.api_key:
            raise ProviderError("OPENAI_API_KEY is not set")
        self.model = _validate_model(model or os.getenv("OPENAI_MODEL", "gpt-4o-mini"))
        self.base_url = (base_url or os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1")).rstrip("/")
        local = self.base_url.startswith(("http://localhost", "http://127.0.0.1"))
        if not (self.base_url.startswith("https://") or local):
            raise ProviderError("OPENAI_BASE_URL must use https:// (plain http only allowed for localhost)")
        self.timeout = timeout

    def complete(self, prompt: str, system: str | None = None) -> str:
        messages = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})
        data = _post(
            f"{self.base_url}/chat/completions",
            {"Authorization": f"Bearer {self.api_key}"},
            {"model": self.model, "messages": messages},
            self.timeout,
        )
        try:
            return data["choices"][0]["message"]["content"]
        except (KeyError, IndexError) as exc:
            raise ProviderError("Unexpected response shape from OpenAI") from exc


class GeminiProvider(LLMProvider):
    """Google Gemini via the Generative Language REST API."""

    name = "gemini"

    def __init__(self, api_key: str | None = None, model: str | None = None, timeout: float = 60.0) -> None:
        self.api_key = api_key or os.getenv("GEMINI_API_KEY")
        if not self.api_key:
            raise ProviderError("GEMINI_API_KEY is not set")
        self.model = _validate_model(model or os.getenv("GEMINI_MODEL", "gemini-2.5-flash"))
        self.timeout = timeout

    def complete(self, prompt: str, system: str | None = None) -> str:
        payload: dict = {"contents": [{"role": "user", "parts": [{"text": prompt}]}]}
        if system:
            payload["systemInstruction"] = {"parts": [{"text": system}]}
        data = _post(
            f"https://generativelanguage.googleapis.com/v1beta/models/{self.model}:generateContent",
            {"x-goog-api-key": self.api_key},
            payload,
            self.timeout,
        )
        try:
            return "".join(p.get("text", "") for p in data["candidates"][0]["content"]["parts"])
        except (KeyError, IndexError) as exc:
            raise ProviderError("Unexpected response shape from Gemini (possibly blocked by safety filters)") from exc


def get_provider(name: str, **kwargs) -> LLMProvider:
    providers = {"echo": EchoProvider, "openai": OpenAIProvider, "chatgpt": OpenAIProvider, "gemini": GeminiProvider}
    try:
        cls = providers[name.lower()]
    except KeyError:
        raise ProviderError(f"Unknown provider '{name}'. Choose from: {', '.join(providers)}") from None
    return cls(**kwargs)
