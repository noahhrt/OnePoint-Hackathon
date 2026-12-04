"""Gemini, through the Google Gemini API (generateContent)."""
from __future__ import annotations

from typing import Any
from urllib.parse import quote

from auditor.llm.base import AuthError, LLMClient, LLMError, Message, split_system

API = "https://generativelanguage.googleapis.com/v1beta"


def response_schema(schema: Any) -> Any:
    """Gemini's responseSchema is an OpenAPI subset: it rejects additionalProperties."""
    if isinstance(schema, dict):
        return {k: response_schema(v) for k, v in schema.items() if k != "additionalProperties"}
    if isinstance(schema, list):
        return [response_schema(v) for v in schema]
    return schema


class GeminiClient(LLMClient):
    provider = "gemini"
    label = "Gemini (Google)"

    def __init__(self, api_key: str, model: str, **kwargs):
        super().__init__(api_key, model.removeprefix("models/"), **kwargs)

    def _headers(self) -> dict[str, str]:
        return {"x-goog-api-key": self._key}  # in a header, so the key never appears in a URL

    def _http_error(self, status: int, message: str) -> LLMError:
        if status == 400 and "api key" in message.lower():  # Gemini answers 400 to an invalid key
            return AuthError(f"Clé API refusée par {self.label} : {message}")
        return super()._http_error(status, message)

    def list_models(self) -> list[str]:
        models, token = [], ""
        for _ in range(10):  # pages
            url = f"{API}/models?pageSize=1000" + (f"&pageToken={quote(token)}" if token else "")
            data = self._request("GET", url)
            for m in data.get("models", []):
                name = m.get("name", "").removeprefix("models/")
                if name.startswith("gemini") and "generateContent" in m.get("supportedGenerationMethods", []):
                    models.append(name)
            token = data.get("nextPageToken") or ""
            if not token:
                break
        return sorted(models)

    def chat(self, messages: list[Message], *, schema: dict[str, Any] | None = None) -> str:
        system, turns = split_system(messages)
        config: dict[str, Any] = {"maxOutputTokens": self.max_tokens}
        if self.temperature is not None:
            config["temperature"] = self.temperature
        if schema is not None:
            config["responseMimeType"] = "application/json"
            config["responseSchema"] = response_schema(schema)
        body: dict[str, Any] = {
            "contents": [{"role": "model" if role == "assistant" else "user", "parts": [{"text": content}]}
                         for role, content in turns],
            "generationConfig": config,
        }
        if system:
            body["systemInstruction"] = {"parts": [{"text": system}]}
        data = self._request("POST", f"{API}/models/{quote(self.model, safe='')}:generateContent", body)
        candidates = data.get("candidates") or []
        if not candidates:
            reason = (data.get("promptFeedback") or {}).get("blockReason")
            raise LLMError(f"{self.label} n'a renvoyé aucune réponse" + (f" (bloquée : {reason})." if reason else "."))
        parts = (candidates[0].get("content") or {}).get("parts") or []
        text = "".join(p.get("text", "") for p in parts if not p.get("thought"))
        if not text and candidates[0].get("finishReason") == "MAX_TOKENS":
            raise LLMError(f"Réponse de {self.label} coupée : augmentez max_tokens.")
        return text
