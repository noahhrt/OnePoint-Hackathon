"""Settings, in this order: command-line arguments, then auditor.json, then defaults.

The API key is never a setting: it comes from an environment variable (CLI) or from the
audit request (web UI), and auditor.json refuses it.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

from auditor.llm import DEFAULT_MODELS, ENV_VARS, PROVIDERS
from auditor.repo import DEFAULT_EXCLUDE

CONFIG_FILE = Path("auditor.json")


@dataclass
class Config:
    provider: str = "anthropic"         # anthropic | openai | gemini | ollama (local)
    model: str | None = None            # None: the provider's default model
    ollama_host: str = "http://localhost:11434"
    timeout: float = 120.0              # seconds per request to the provider
    temperature: float | None = None    # None: the provider's default (some models refuse any other)
    max_tokens: int = 8192              # per answer; reasoning models also spend it on thinking
    # Local model only: Ollama's context window. 25 steps of observations overflow 16384 tokens;
    # raise it together with max_steps, lower both if the machine runs out of memory.
    num_ctx: int = 32768
    max_steps: int = 25                 # ReAct steps per axis agent (reminded to the agent in its task)
    max_observation_chars: int = 3500   # tool results longer than this are truncated
    axes: list[str] = field(default_factory=lambda: ["accessibility", "security", "green", "privacy"])
    llm: bool = True                    # False: scanners only, no agent (fast, offline, free)
    # Left out of the audit: DEFAULT_EXCLUDE (tests, fixtures, examples) unless default_exclude is
    # False, plus these patterns ('legacy/' a directory, '*.generated.js' a file name glob).
    exclude: list[str] = field(default_factory=list)
    default_exclude: bool = True

    @property
    def resolved_model(self) -> str:
        return self.model or DEFAULT_MODELS[self.provider]

    def exclusions(self) -> list[str]:
        return [*(DEFAULT_EXCLUDE if self.default_exclude else ()), *self.exclude]

    def client_options(self) -> dict[str, Any]:
        return {"timeout": self.timeout, "temperature": self.temperature, "max_tokens": self.max_tokens,
                "host": self.ollama_host, "num_ctx": self.num_ctx}


class ConfigError(Exception):
    pass


def load_config(path: Path | None = None, **overrides: Any) -> Config:
    data: dict[str, Any] = {}
    path = path or CONFIG_FILE
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as e:
            raise ConfigError(f"{path}: invalid JSON ({e})") from e
    secrets = [k for k in data if k != "max_tokens" and ("key" in k.lower() or "token" in k.lower())]
    if secrets:
        raise ConfigError(f"{path}: the API key must not be stored in a file. Remove '{secrets[0]}' and use "
                          f"an environment variable ({', '.join(ENV_VARS.values())}) or the web interface.")
    known = {f.name for f in fields(Config)}
    unknown = set(data) - known
    if unknown:
        raise ConfigError(f"{path}: unknown key(s): {', '.join(sorted(unknown))}")
    data.update({k: v for k, v in overrides.items() if v is not None})
    config = Config(**data)
    if config.provider not in PROVIDERS:
        raise ConfigError(f"unknown provider '{config.provider}' (choose: {', '.join(PROVIDERS)})")
    return config
