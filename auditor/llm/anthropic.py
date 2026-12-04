"""Claude, through the Anthropic Messages API."""
from __future__ import annotations

import json
from typing import Any

from auditor.llm.base import LLMClient, LLMError, Message, split_system

API = "https://api.anthropic.com/v1"
VERSION = "2023-06-01"
ANSWER_TOOL = "write_answer"


class AnthropicClient(LLMClient):
    provider = "anthropic"
    label = "Claude (Anthropic)"

    def _headers(self) -> dict[str, str]:
        return {"x-api-key": self._key, "anthropic-version": VERSION}

    def list_models(self) -> list[str]:
        data = self._request("GET", f"{API}/models?limit=1000")
        return [m["id"] for m in data.get("data", [])]

    def chat(self, messages: list[Message], *, schema: dict[str, Any] | None = None) -> str:
        system, turns = split_system(messages)
        payload: dict[str, Any] = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "messages": [{"role": role, "content": content} for role, content in turns],
        }
        if system:
            payload["system"] = system
        if self.temperature is not None:
            payload["temperature"] = self.temperature
        if schema is not None:
            # Structured output: a single tool whose input is the schema, and the model is forced to call it.
            payload["tools"] = [{"name": ANSWER_TOOL, "description": "Write your reply with this tool.",
                                 "input_schema": schema}]
            payload["tool_choice"] = {"type": "tool", "name": ANSWER_TOOL}
        data = self._request("POST", f"{API}/messages", payload)
        blocks = data.get("content") or []
        if schema is not None:
            for block in blocks:
                if block.get("type") == "tool_use":
                    return json.dumps(block.get("input") or {}, ensure_ascii=False)
        text = "".join(b.get("text", "") for b in blocks if b.get("type") == "text")
        if not text and data.get("stop_reason") == "max_tokens":
            raise LLMError(f"Réponse de {self.label} coupée : augmentez max_tokens.")
        return text
