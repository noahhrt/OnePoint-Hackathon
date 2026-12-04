"""GitHub Copilot, through the official Copilot SDK (`pip install github-copilot-sdk`, Python 3.11+).

The SDK is asynchronous and drives a bundled Copilot runtime. This adapter hides that behind
the same synchronous interface as the other providers:

- one background event loop and one runtime per client (so per audit), started on first use
  and stopped by close();
- one fresh session per chat() call, with our own system prompt (mode "replace") and no
  built-in tools: the model only writes text, it can't edit files or run commands;
- the conversation is sent as a transcript, so each step sees exactly the messages the ReAct
  loop built, like with the other providers;
- `response_schema` asks for the step JSON; every call has a timeout.

Authentication: a fine-grained GitHub personal access token (github_pat_...) whose account has
a Copilot subscription. Usage counts against that Copilot plan.
"""
from __future__ import annotations

import asyncio
import concurrent.futures
import json
import threading
from typing import Any

from auditor.llm.base import AuthError, LLMClient, LLMError, LLMUnavailable, Message, ModelNotFound, split_system

INSTALL_HINT = "SDK GitHub Copilot absent : `pip install github-copilot-sdk` (Python 3.11 ou plus)."


def _transcript(turns: list[tuple[str, str]]) -> str:
    """The conversation as one prompt: a Copilot session starts empty at every step."""
    if len(turns) == 1 and turns[0][0] == "user":
        return turns[0][1]
    parts = ["Conversation so far. You are the assistant: write ONLY your reply to the last user message."]
    for role, content in turns:
        parts.append(f"[{role}]\n{content}")
    return "\n\n".join(parts)


def _model_id(model: Any) -> str | None:
    """list_models() entries may be objects or dicts depending on the SDK version."""
    if isinstance(model, str):
        return model
    if isinstance(model, dict):
        return model.get("id") or model.get("name")
    return getattr(model, "id", None) or getattr(model, "name", None)


def _reply_text(reply: Any) -> str:
    data = getattr(reply, "data", reply)
    content = data.get("content") if isinstance(data, dict) else getattr(data, "content", None)
    if content is None:
        return ""
    return content if isinstance(content, str) else json.dumps(content, ensure_ascii=False)


class CopilotClient(LLMClient):
    provider = "copilot"
    label = "GitHub Copilot"

    def __init__(self, api_key: str | None, model: str, **kwargs: Any):
        super().__init__(api_key, model, **kwargs)
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._sdk = None   # the SDK's CopilotClient, once started
        self._lock = threading.Lock()

    def _headers(self) -> dict[str, str]:  # not an HTTP API
        return {}

    # --- event loop and runtime ----------------------------------------------------
    def _run(self, coro, timeout: float | None = None):
        assert self._loop is not None
        future = asyncio.run_coroutine_threadsafe(coro, self._loop)
        try:
            return future.result(timeout or self.timeout)
        except concurrent.futures.TimeoutError:
            future.cancel()
            raise LLMUnavailable(f"{self.label} n'a pas répondu en {int(timeout or self.timeout)} s.") from None

    def _start(self):
        with self._lock:
            if self._sdk is not None:
                return
            try:
                from copilot import CopilotClient as SDKClient
            except ImportError:
                raise LLMError(INSTALL_HINT) from None
            self._loop = asyncio.new_event_loop()
            self._thread = threading.Thread(target=self._loop.run_forever, name="copilot-sdk", daemon=True)
            self._thread.start()
            sdk = SDKClient(github_token=self._key, use_logged_in_user=False)
            try:
                self._run(sdk.start(), timeout=60)
            except Exception as e:
                self._stop_loop()
                raise e if isinstance(e, LLMError) else self._translate(e) from None
            self._sdk = sdk

    def _stop_loop(self):
        if self._loop is None:
            return
        self._loop.call_soon_threadsafe(self._loop.stop)
        if self._thread is not None:
            self._thread.join(timeout=5)
        if not self._loop.is_running():
            self._loop.close()
        self._loop, self._thread = None, None

    def close(self) -> None:
        """Stop the runtime and the event loop. Safe to call several times."""
        with self._lock:
            if self._loop is None:
                return
            if self._sdk is not None:
                try:
                    self._run(self._sdk.stop(), timeout=15)
                except Exception:
                    pass
            self._sdk = None
            self._stop_loop()

    def _translate(self, err: Exception) -> LLMError:
        text = self._redact(str(err) or type(err).__name__)
        low = text.lower()
        if any(w in low for w in ("401", "403", "unauthorized", "forbidden", "authenticat", "bad credentials",
                                  "invalid token", "not entitled", "copilot subscription", "no copilot")):
            return AuthError(f"Jeton GitHub refusé par {self.label} (abonnement Copilot actif requis) : {text}")
        if "model" in low and ("not found" in low or "unknown" in low or "not available" in low):
            return ModelNotFound(f"Modèle « {self.model} » indisponible chez {self.label} : {text}")
        if any(w in low for w in ("rate limit", "429", "quota")):
            from auditor.llm.base import RateLimited
            return RateLimited(f"Limite atteinte chez {self.label} : {text}")
        return LLMError(f"{self.label} : {text}")

    # --- interface -----------------------------------------------------------------
    def list_models(self) -> list[str]:
        self._start()
        try:
            models = self._run(self._sdk.list_models(), timeout=60)
        except LLMError:
            raise
        except Exception as e:
            raise self._translate(e) from None
        found = sorted({m for m in (_model_id(x) for x in models or []) if m} - {"auto"})
        return ["auto", *found]  # "auto": Copilot chooses the model

    def chat(self, messages: list[Message], *, schema: dict[str, Any] | None = None) -> str:
        self._start()
        system, turns = split_system(messages)
        prompt = _transcript(turns)
        if schema is not None:
            prompt += ("\n\nReply with one JSON object only, no other text, matching this JSON schema:\n"
                       + json.dumps(schema, ensure_ascii=False))
        try:
            return self._run(self._ask(system, prompt, schema))
        except LLMError:
            raise
        except Exception as e:
            raise self._translate(e) from None

    async def _ask(self, system: str, prompt: str, schema: dict[str, Any] | None) -> str:
        options: dict[str, Any] = {
            "available_tools": [],  # text only: no file edits, no shell, no web
            "streaming": False,
        }
        if self.model and self.model != "auto":
            options["model"] = self.model
        if system:
            options["system_message"] = {"mode": "replace", "content": system}
        session = await self._sdk.create_session(**options)
        try:
            if schema is not None:
                try:
                    reply = await session.send_and_wait(prompt, response_schema=schema)
                except TypeError:  # an SDK version without response_schema: the prompt asks for JSON anyway
                    reply = await session.send_and_wait(prompt)
            else:
                reply = await session.send_and_wait(prompt)
        finally:
            try:
                await session.disconnect()
            except Exception:
                pass
        return _reply_text(reply) if reply is not None else ""
