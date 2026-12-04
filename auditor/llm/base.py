"""Common interface for the hosted LLM providers.

Every adapter turns the same inputs into one provider's HTTPS API:

    messages  [{"role": "system" | "user" | "assistant", "content": str}, ...]
    schema    optional JSON schema the answer must follow (structured output)

and returns the answer as text (the JSON object as text when a schema is given).
The ReAct loop and the orchestrator only see this interface, never a provider.

Standard library only. The API key lives in the client object for the duration of
an audit: it is sent in a request header, never in a URL, and is scrubbed from
every error message, so nothing we raise, log or show can leak it.
"""
from __future__ import annotations

import json
import socket
import time
import urllib.error
import urllib.request
from typing import Any

Message = dict[str, str]


class LLMError(Exception):
    """Anything that went wrong talking to the provider. The message is safe to show."""


class LLMUnavailable(LLMError):
    """Network error, timeout, or the provider is down / overloaded (after retries)."""


class AuthError(LLMError):
    """The API key is missing or was rejected."""


class ModelNotFound(LLMError):
    """The provider doesn't know this model (or the key has no access to it)."""


class RateLimited(LLMError):
    """Rate limit or quota reached (after retries)."""


RETRY_STATUSES = {429, 500, 502, 503, 504, 529}


def _error_message(err: urllib.error.HTTPError) -> str:
    """The provider's own error text: all three use {"error": {"message": ...}}."""
    try:
        body = err.read()
    except Exception:
        return str(err.reason)
    try:
        data = json.loads(body)
        error = data.get("error", data) if isinstance(data, dict) else data
        if isinstance(error, dict):
            return str(error.get("message") or error)
        return str(error)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return body[:200].decode("utf-8", "replace") or str(err.reason)


def _delay(retry_after: str | None, attempt: int) -> float:
    try:
        return min(float(retry_after), 20.0) if retry_after else 1.5 * 2 ** attempt
    except ValueError:
        return 1.5 * 2 ** attempt


def split_system(messages: list[Message]) -> tuple[str, list[tuple[str, str]]]:
    """(system text, [(role, content), ...]) for APIs that take the system prompt apart."""
    system = "\n\n".join(m["content"] for m in messages if m["role"] == "system")
    return system, merge_turns([m for m in messages if m["role"] != "system"])


def merge_turns(messages: list[Message]) -> list[tuple[str, str]]:
    """Consecutive messages with the same role merged: some APIs require strict alternation."""
    turns: list[tuple[str, str]] = []
    for m in messages:
        if turns and turns[-1][0] == m["role"]:
            turns[-1] = (m["role"], f"{turns[-1][1]}\n\n{m['content']}")
        else:
            turns.append((m["role"], m["content"]))
    return turns


class LLMClient:
    """One provider, one model, one API key. Subclasses implement the three methods below."""

    provider = ""        # id: "anthropic", "openai", "gemini", "copilot", "ollama"
    label = ""           # name shown to the user
    needs_key = True     # False for a local model
    retries = 2          # extra attempts on network errors, 429 and 5xx

    def __init__(self, api_key: str | None, model: str, *, timeout: float = 120.0,
                 temperature: float | None = None, max_tokens: int = 8192):
        if self.needs_key and not (api_key or "").strip():
            raise AuthError(f"Clé API {self.label} manquante.")
        self._key = (api_key or "").strip()
        self.model = model
        self.timeout = timeout
        self.temperature = temperature  # None: the provider's default (some models refuse any other)
        self.max_tokens = max_tokens

    def __repr__(self) -> str:  # never shows the key
        return f"{type(self).__name__}(model={self.model!r})"

    # --- to implement -------------------------------------------------------------
    def _headers(self) -> dict[str, str]:
        raise NotImplementedError

    def list_models(self) -> list[str]:
        """Model ids usable for chat. Also a cheap way to check the key."""
        raise NotImplementedError

    def chat(self, messages: list[Message], *, schema: dict[str, Any] | None = None) -> str:
        raise NotImplementedError

    def check(self) -> None:
        """Raise an LLMError if an audit can't run (key refused, provider down, model missing)."""
        self.list_models()

    def close(self) -> None:
        """Release what the client holds (a background runtime for Copilot). No-op for HTTP providers."""

    # --- shared plumbing ----------------------------------------------------------
    def _redact(self, text: str) -> str:
        return (text.replace(self._key, "***") if self._key else text)[:400]

    def _http_error(self, status: int, message: str) -> LLMError:
        if status in (401, 403):
            return AuthError(f"Clé API refusée par {self.label} : {message}")
        if status == 404:
            return ModelNotFound(f"Modèle « {self.model} » introuvable chez {self.label} : {message}")
        if status == 429:
            return RateLimited(f"Limite de débit ou quota atteint chez {self.label} : {message}")
        if status >= 500:
            return LLMUnavailable(f"{self.label} est indisponible (HTTP {status}) : {message}")
        return LLMError(f"{self.label} a renvoyé HTTP {status} : {message}")

    def _request(self, method: str, url: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        data = None if payload is None else json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers = {"Content-Type": "application/json", **self._headers()}
        for attempt in range(self.retries + 1):
            req = urllib.request.Request(url, data=data, headers=headers, method=method)
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    body = resp.read()
            except urllib.error.HTTPError as e:  # before URLError (subclass)
                message = self._redact(_error_message(e))
                if e.code in RETRY_STATUSES and attempt < self.retries:
                    time.sleep(_delay(e.headers.get("retry-after") if e.headers else None, attempt))
                    continue
                raise self._http_error(e.code, message) from None
            except (urllib.error.URLError, socket.timeout, TimeoutError, ConnectionError) as e:
                if attempt < self.retries:
                    time.sleep(_delay(None, attempt))
                    continue
                reason = self._redact(str(getattr(e, "reason", e)))
                raise LLMUnavailable(f"{self.label} injoignable ({reason}). Vérifiez la connexion internet.") from None
            try:
                return json.loads(body)
            except json.JSONDecodeError:
                raise LLMError(f"Réponse illisible de {self.label}.") from None
        raise LLMUnavailable(f"{self.label} injoignable.")  # not reached
