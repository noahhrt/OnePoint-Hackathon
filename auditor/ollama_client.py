"""Thin client for the Ollama HTTP API.

Standard library only, no LLM framework. Every call to the model goes through
this module, so error handling for the network lives in one place.
"""
from __future__ import annotations

import http.client
import json
import socket
import urllib.error
import urllib.request
from typing import Any, Iterator


class OllamaError(Exception):
    """Base error for anything that went wrong talking to Ollama."""


class OllamaUnavailable(OllamaError):
    """The server can't be reached, or the connection dropped mid-answer."""


class ModelNotFound(OllamaError):
    """The requested model isn't installed."""


def _error_message(err: urllib.error.HTTPError) -> str:
    try:
        return json.loads(err.read())["error"]
    except Exception:
        return str(err.reason)


class OllamaClient:
    def __init__(self, host: str = "http://localhost:11434", timeout: float = 120.0):
        self.host = host.rstrip("/")
        self.timeout = timeout

    def _open(self, path: str, payload: dict[str, Any] | None = None):
        data = None
        if payload is not None:
            # ensure_ascii=False: otherwise non-ASCII text (accents, CJK, emoji) reaches the model as \uXXXX escapes.
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            self.host + path, data=data, headers={"Content-Type": "application/json"}
        )
        try:
            return urllib.request.urlopen(req, timeout=self.timeout)
        except urllib.error.HTTPError as e:  # must come before URLError (subclass)
            message = _error_message(e)
            if e.code == 404:
                raise ModelNotFound(message) from e
            raise OllamaError(f"Ollama returned HTTP {e.code}: {message}") from e
        except (urllib.error.URLError, socket.timeout, ConnectionError) as e:
            reason = getattr(e, "reason", e)
            raise OllamaUnavailable(
                f"Cannot reach Ollama at {self.host} ({reason}). Is it running? Try `ollama serve`."
            ) from e

    def list_models(self) -> list[str]:
        with self._open("/api/tags") as resp:
            return [m["name"] for m in json.loads(resp.read())["models"]]

    def has_model(self, name: str) -> bool:
        models = self.list_models()
        return name in models or f"{name}:latest" in models

    def embed(self, model: str, inputs: list[str]) -> list[list[float]]:
        """One embedding vector per input string, from /api/embed."""
        with self._open("/api/embed", {"model": model, "input": inputs}) as resp:
            data = json.loads(resp.read())
        if "embeddings" not in data:
            raise OllamaError(f"Unexpected /api/embed response: {str(data)[:100]}")
        return data["embeddings"]

    def chat(
        self,
        model: str,
        messages: list[dict[str, Any]],
        *,
        format: str | dict[str, Any] | None = None,
        options: dict[str, Any] | None = None,
        keep_alive: str | None = None,
    ) -> str:
        """One complete answer from /api/chat, without streaming.

        `format` is "json" or a JSON schema the answer must follow (structured output).
        """
        payload: dict[str, Any] = {"model": model, "messages": messages, "stream": False}
        if format is not None:
            payload["format"] = format
        if options:
            payload["options"] = options
        if keep_alive is not None:
            payload["keep_alive"] = keep_alive
        with self._open("/api/chat", payload) as resp:
            try:
                data = json.loads(resp.read())
            except json.JSONDecodeError as e:
                raise OllamaError("Unreadable response from Ollama.") from e
        if "error" in data:
            raise OllamaError(data["error"])
        return data.get("message", {}).get("content", "")

    def chat_stream(
        self,
        model: str,
        messages: list[dict[str, Any]],
        *,
        options: dict[str, Any] | None = None,
        keep_alive: str | None = None,
        tools: list[dict[str, Any]] | None = None,
    ) -> Iterator[dict[str, Any]]:
        """Yield the raw NDJSON chunks of /api/chat. The last one has done=True and the stats."""
        payload: dict[str, Any] = {"model": model, "messages": messages, "stream": True}
        if options:
            payload["options"] = options
        if keep_alive is not None:
            payload["keep_alive"] = keep_alive
        if tools:
            payload["tools"] = tools

        resp = self._open("/api/chat", payload)
        try:
            with resp:
                for line in resp:
                    if not line.strip():
                        continue
                    try:
                        chunk = json.loads(line)
                    except json.JSONDecodeError as e:
                        raise OllamaError(f"Unreadable response from Ollama: {line[:100]!r}") from e
                    if "error" in chunk:
                        raise OllamaError(chunk["error"])
                    yield chunk
                    if chunk.get("done"):
                        return
        except (http.client.IncompleteRead, ConnectionError, socket.timeout) as e:
            raise OllamaUnavailable(f"Connection to Ollama lost during the answer ({e}).") from e
        raise OllamaUnavailable("The stream ended before Ollama finished the answer.")
