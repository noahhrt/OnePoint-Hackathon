"""Settings, in this order: command-line arguments, then auditor.json, then defaults."""
from __future__ import annotations

import json
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

CONFIG_FILE = Path("auditor.json")


@dataclass
class Config:
    model: str = "qwen2.5:7b"
    host: str = "http://localhost:11434"
    timeout: float = 300.0
    keep_alive: str = "30m"
    # num_ctx matters: Ollama's default context is too small for file contents + steps,
    # and 25 steps overflow 16384 tokens. Raise it together with max_steps.
    options: dict[str, Any] = field(default_factory=lambda: {"num_ctx": 32768, "temperature": 0.2})
    max_steps: int = 25                 # ReAct steps per axis agent
    max_observation_chars: int = 3500   # tool results longer than this are truncated
    axes: list[str] = field(default_factory=lambda: ["accessibility", "security", "green"])
    llm: bool = True                    # False: scanners only, no agent (fast, offline)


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
    known = {f.name for f in fields(Config)}
    unknown = set(data) - known
    if unknown:
        raise ConfigError(f"{path}: unknown key(s): {', '.join(sorted(unknown))}")
    data.update({k: v for k, v in overrides.items() if v is not None})
    return Config(**data)
