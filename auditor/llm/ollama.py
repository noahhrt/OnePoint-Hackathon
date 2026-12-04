"""A local model, through Ollama's HTTP API: no key, nothing leaves the machine."""
from __future__ import annotations

from typing import Any

from auditor.llm.base import LLMClient, LLMError, LLMUnavailable, Message, ModelNotFound
from auditor.llm.gemini import response_schema

DEFAULT_HOST = "http://localhost:11434"


class OllamaClient(LLMClient):
    provider = "ollama"
    label = "Local (Ollama)"
    needs_key = False
    retries = 0  # a local server that refuses the connection won't accept it two seconds later

    def __init__(self, api_key: str | None, model: str, *, host: str = DEFAULT_HOST, num_ctx: int = 32768,
                 timeout: float = 120.0, temperature: float | None = None, max_tokens: int = 8192):
        # Local models are slower than hosted ones; a low temperature keeps small models on track.
        super().__init__(None, model, timeout=max(timeout, 300.0),
                         temperature=0.2 if temperature is None else temperature, max_tokens=max_tokens)
        self.host = host.rstrip("/")
        self.num_ctx = num_ctx

    def _headers(self) -> dict[str, str]:
        return {}

    def _http_error(self, status: int, message: str) -> LLMError:
        if status == 404:
            return ModelNotFound(f"Modèle local « {self.model} » non installé : lancez `ollama pull {self.model}`.")
        return super()._http_error(status, message)

    def _request(self, method: str, url: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        try:
            return super()._request(method, url, payload)
        except LLMUnavailable as e:
            if "HTTP" in str(e):
                raise
            raise LLMUnavailable(f"Ollama injoignable sur {self.host} : lancez `ollama serve` "
                                 "(et installez Ollama depuis https://ollama.com si besoin).") from None

    def list_models(self) -> list[str]:
        data = self._request("GET", f"{self.host}/api/tags")
        return sorted(m["name"] for m in data.get("models", []))

    def check(self) -> None:
        installed = self.list_models()
        if self.model not in installed and f"{self.model}:latest" not in installed:
            hint = f" Modèles installés : {', '.join(installed[:6])}." if installed else ""
            raise ModelNotFound(f"Modèle local « {self.model} » non installé : lancez `ollama pull {self.model}`.{hint}")

    def chat(self, messages: list[Message], *, schema: dict[str, Any] | None = None) -> str:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "stream": False,
            "keep_alive": "30m",
            # Ollama's default context is far too short for file contents plus the step history.
            "options": {"num_ctx": self.num_ctx, "temperature": self.temperature, "num_predict": self.max_tokens},
        }
        if schema is not None:
            payload["format"] = response_schema(schema)
        data = self._request("POST", f"{self.host}/api/chat", payload)
        if "error" in data:
            raise LLMError(f"Ollama : {data['error']}")
        return (data.get("message") or {}).get("content", "")
