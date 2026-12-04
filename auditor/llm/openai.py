"""ChatGPT models, through the OpenAI Chat Completions API."""
from __future__ import annotations

from typing import Any

from auditor.llm.base import LLMClient, LLMError, Message, merge_turns

API = "https://api.openai.com/v1"
CHAT_PREFIXES = ("gpt-", "chatgpt-", "o1", "o3", "o4")
NOT_CHAT = ("audio", "realtime", "tts", "transcribe", "image", "search", "embedding", "instruct",
            "moderation", "codex", "live")


class OpenAIClient(LLMClient):
    provider = "openai"
    label = "ChatGPT (OpenAI)"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._send_temperature = self.temperature is not None

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self._key}"}

    def list_models(self) -> list[str]:
        data = self._request("GET", f"{API}/models")
        ids = [m["id"] for m in data.get("data", [])]
        return sorted(i for i in ids if i.startswith(CHAT_PREFIXES) and not any(x in i for x in NOT_CHAT))

    def chat(self, messages: list[Message], *, schema: dict[str, Any] | None = None) -> str:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": [{"role": role, "content": content} for role, content in merge_turns(messages)],
            "max_completion_tokens": self.max_tokens,
        }
        if schema is not None:
            payload["response_format"] = {"type": "json_schema",
                                          "json_schema": {"name": "reply", "schema": schema, "strict": True}}
        if self._send_temperature:
            payload["temperature"] = self.temperature
        try:
            data = self._request("POST", f"{API}/chat/completions", payload)
        except LLMError as e:
            # Reasoning models only accept their default temperature: drop it and retry once.
            if "temperature" not in payload or "temperature" not in str(e):
                raise
            self._send_temperature = False
            del payload["temperature"]
            data = self._request("POST", f"{API}/chat/completions", payload)
        choice = (data.get("choices") or [{}])[0]
        message = choice.get("message") or {}
        if message.get("refusal"):
            raise LLMError(f"{self.label} a refusé de répondre : {message['refusal']}")
        content = message.get("content") or ""
        if not content and choice.get("finish_reason") == "length":
            raise LLMError(f"Réponse de {self.label} coupée : augmentez max_tokens.")
        return content
