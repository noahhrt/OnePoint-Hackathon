"""LLM providers behind one interface (see base.py): four hosted ones with the user's key or
token (Claude, ChatGPT, Gemini, GitHub Copilot), and a local model through Ollama.

    client = make_client("anthropic", api_key, model=None)   # None: the provider's default model
    client.list_models()
    client.chat(messages, schema=...)

To add a provider: subclass LLMClient in a new module and register it below.
"""
from __future__ import annotations

import os
from typing import Any

from auditor.llm.anthropic import AnthropicClient
from auditor.llm.copilot import CopilotClient
from auditor.llm.base import (AuthError, LLMClient, LLMError, LLMUnavailable, Message, ModelNotFound,
                              RateLimited)
from auditor.llm.gemini import GeminiClient
from auditor.llm.ollama import OllamaClient
from auditor.llm.openai import OpenAIClient

PROVIDERS: dict[str, type[LLMClient]] = {
    "anthropic": AnthropicClient,
    "openai": OpenAIClient,
    "gemini": GeminiClient,
    "copilot": CopilotClient,
    "ollama": OllamaClient,
}

# Suggested defaults; the user can pick any model their key has access to.
DEFAULT_MODELS = {
    "anthropic": "claude-sonnet-5-5",
    "openai": "gpt-5.4-mini",
    "gemini": "gemini-3.5-flash",
    "copilot": "auto",               # Copilot picks the model; any model of the user's plan can be chosen
    "ollama": "qwen2.5:7b",
}

# Where the command line looks for the key. Never in auditor.json, never as an argument.
ENV_VARS = {
    "anthropic": "ANTHROPIC_API_KEY",
    "openai": "OPENAI_API_KEY",
    "gemini": "GEMINI_API_KEY",
    "copilot": "COPILOT_GITHUB_TOKEN",  # fine-grained GitHub token (github_pat_...) with a Copilot subscription
}


def make_client(provider: str, api_key: str | None, model: str | None = None, *, host: str | None = None,
                num_ctx: int | None = None, **options: Any) -> LLMClient:
    """options: timeout, temperature, max_tokens; host and num_ctx are for Ollama only.
    Raises ValueError (unknown provider) or AuthError (a hosted provider without a key)."""
    if provider not in PROVIDERS:
        raise ValueError(f"Fournisseur inconnu : {provider} (choix : {', '.join(PROVIDERS)})")
    if provider == "ollama":
        if host:
            options["host"] = host
        if num_ctx:
            options["num_ctx"] = num_ctx
    return PROVIDERS[provider](api_key, model or DEFAULT_MODELS[provider], **options)


def needs_key(provider: str) -> bool:
    return PROVIDERS[provider].needs_key


def key_from_env(provider: str) -> str | None:
    return os.environ.get(ENV_VARS[provider]) or None if provider in ENV_VARS else None


def providers_info() -> list[dict[str, Any]]:
    return [{"id": pid, "label": cls.label, "default_model": DEFAULT_MODELS[pid], "needs_key": cls.needs_key,
             "env_var": ENV_VARS.get(pid)} for pid, cls in PROVIDERS.items()]


__all__ = ["AuthError", "DEFAULT_MODELS", "ENV_VARS", "LLMClient", "LLMError", "LLMUnavailable", "Message",
           "ModelNotFound", "PROVIDERS", "RateLimited", "key_from_env", "make_client", "needs_key", "providers_info"]
