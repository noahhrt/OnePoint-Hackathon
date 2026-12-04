"""Provider adapters, tested against recorded-style responses: no key, no network."""
import io
import json
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

from auditor.config import ConfigError, load_config
from auditor.llm import (AuthError, LLMUnavailable, ModelNotFound, RateLimited, make_client)
from auditor.llm.gemini import response_schema
from auditor.react.loop import step_format
from auditor.react.tools import Tool

KEY = "sk-test-SECRET-1234"
SCHEMA = step_format([Tool("read_file", "Read a file.", lambda s: s)])
MESSAGES = [{"role": "system", "content": "You audit code."},
            {"role": "user", "content": "Begin."},
            {"role": "assistant", "content": '{"thought": "t", "action": "read_file", "input": "a.py"}'},
            {"role": "user", "content": "Observation: ok"}]
STEP = {"thought": "Done.", "action": "answer", "input": "Summary."}


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def http_error(code, body, headers=None):
    return urllib.error.HTTPError("https://x", code, "err", headers or {}, io.BytesIO(json.dumps(body).encode()))


class Recorder:
    """Patches urlopen: records each Request, returns (or raises) the scripted replies in order."""

    def __init__(self, *replies):
        self.replies = list(replies)
        self.requests = []

    def __call__(self, req, timeout=None):
        self.requests.append(req)
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return FakeResponse(json.dumps(reply).encode())

    @property
    def body(self):
        return json.loads(self.requests[-1].data)

    def header(self, name):
        return self.requests[-1].get_header(name.capitalize())


def patched(recorder):
    return mock.patch("auditor.llm.base.urllib.request.urlopen", recorder)


@mock.patch("auditor.llm.base.time.sleep", lambda s: None)
class AdapterTest(unittest.TestCase):
    def test_anthropic_forces_a_tool_for_structured_output(self):
        rec = Recorder({"content": [{"type": "tool_use", "name": "write_answer", "input": STEP}]})
        with patched(rec):
            out = make_client("anthropic", KEY, "claude-test").chat(MESSAGES, schema=SCHEMA)
        self.assertEqual(json.loads(out), STEP)
        self.assertEqual(rec.requests[-1].full_url, "https://api.anthropic.com/v1/messages")
        self.assertEqual(rec.header("x-api-key"), KEY)
        body = rec.body
        self.assertEqual(body["system"], "You audit code.")
        self.assertEqual([m["role"] for m in body["messages"]], ["user", "assistant", "user"])
        self.assertEqual(body["tool_choice"], {"type": "tool", "name": "write_answer"})
        self.assertEqual(body["tools"][0]["input_schema"], SCHEMA)
        self.assertNotIn("temperature", body)  # provider default unless configured

    def test_anthropic_plain_text(self):
        rec = Recorder({"content": [{"type": "text", "text": "Synthèse."}]})
        with patched(rec):
            self.assertEqual(make_client("anthropic", KEY).chat([{"role": "user", "content": "x"}]), "Synthèse.")
        self.assertNotIn("tools", rec.body)

    def test_openai_strict_json_schema(self):
        rec = Recorder({"choices": [{"message": {"content": json.dumps(STEP)}, "finish_reason": "stop"}]})
        with patched(rec):
            out = make_client("openai", KEY, "gpt-test").chat(MESSAGES, schema=SCHEMA)
        self.assertEqual(json.loads(out), STEP)
        self.assertEqual(rec.header("authorization"), f"Bearer {KEY}")
        fmt = rec.body["response_format"]
        self.assertEqual(fmt["type"], "json_schema")
        self.assertTrue(fmt["json_schema"]["strict"])
        self.assertFalse(fmt["json_schema"]["schema"]["additionalProperties"])
        self.assertEqual(rec.body["messages"][0]["role"], "system")

    def test_openai_drops_temperature_when_the_model_refuses_it(self):
        refused = http_error(400, {"error": {"message": "Unsupported value: 'temperature' does not support 0.2"}})
        ok = {"choices": [{"message": {"content": "fine"}, "finish_reason": "stop"}]}
        rec = Recorder(refused, ok, ok)
        client = make_client("openai", KEY, "gpt-test", temperature=0.2)
        with patched(rec):
            self.assertEqual(client.chat([{"role": "user", "content": "x"}]), "fine")
            self.assertNotIn("temperature", rec.body)
            client.chat([{"role": "user", "content": "x"}])  # remembered: no second failure
        self.assertEqual(len(rec.requests), 3)

    def test_openai_lists_only_chat_models(self):
        rec = Recorder({"data": [{"id": i} for i in
                                 ["gpt-test", "text-embedding-3-small", "gpt-test-realtime", "dall-e-3", "o4-mini"]]})
        with patched(rec):
            self.assertEqual(make_client("openai", KEY).list_models(), ["gpt-test", "o4-mini"])

    def test_gemini_schema_roles_and_key_header(self):
        rec = Recorder({"candidates": [{"content": {"parts": [{"text": "thinking…", "thought": True},
                                                              {"text": json.dumps(STEP)}]}}]})
        with patched(rec):
            out = make_client("gemini", KEY, "gemini-test").chat(MESSAGES, schema=SCHEMA)
        self.assertEqual(json.loads(out), STEP)
        req = rec.requests[-1]
        self.assertNotIn(KEY, req.full_url)
        self.assertTrue(req.full_url.endswith("/models/gemini-test:generateContent"))
        self.assertEqual(rec.header("x-goog-api-key"), KEY)
        body = rec.body
        self.assertEqual(body["systemInstruction"]["parts"][0]["text"], "You audit code.")
        self.assertEqual([c["role"] for c in body["contents"]], ["user", "model", "user"])
        self.assertNotIn("additionalProperties", json.dumps(body["generationConfig"]["responseSchema"]))
        self.assertEqual(body["generationConfig"]["responseMimeType"], "application/json")

    def test_gemini_invalid_key_is_an_auth_error(self):
        rec = Recorder(http_error(400, {"error": {"message": "API key not valid. Please pass a valid API key."}}))
        with patched(rec), self.assertRaises(AuthError):
            make_client("gemini", KEY).list_models()

    def test_gemini_lists_generate_content_models(self):
        rec = Recorder({"models": [
            {"name": "models/gemini-test", "supportedGenerationMethods": ["generateContent"]},
            {"name": "models/text-embedding-004", "supportedGenerationMethods": ["embedContent"]}]})
        with patched(rec):
            self.assertEqual(make_client("gemini", KEY).list_models(), ["gemini-test"])

    def test_errors_never_contain_the_key(self):
        rec = Recorder(http_error(401, {"error": {"message": f"Incorrect API key provided: {KEY}"}}))
        with patched(rec), self.assertRaises(AuthError) as ctx:
            make_client("openai", KEY).list_models()
        self.assertNotIn(KEY, str(ctx.exception))
        self.assertIn("***", str(ctx.exception))
        self.assertNotIn(KEY, repr(make_client("openai", KEY)))

    def test_rate_limit_is_retried_then_reported(self):
        limited = lambda: http_error(429, {"error": {"message": "slow down"}}, {"retry-after": "0"})
        rec = Recorder(limited(), {"data": [{"id": "claude-test"}]})
        with patched(rec):
            self.assertEqual(make_client("anthropic", KEY).list_models(), ["claude-test"])
        rec = Recorder(limited(), limited(), limited())
        with patched(rec), self.assertRaises(RateLimited):
            make_client("anthropic", KEY).list_models()

    def test_unknown_model_and_network_errors(self):
        rec = Recorder(http_error(404, {"type": "error", "error": {"message": "model: nope"}}))
        with patched(rec), self.assertRaises(ModelNotFound):
            make_client("anthropic", KEY, "nope").chat([{"role": "user", "content": "x"}])
        rec = Recorder(*[urllib.error.URLError("no route")] * 3)
        with patched(rec), self.assertRaises(LLMUnavailable):
            make_client("openai", KEY).list_models()

    def test_client_needs_a_key_and_a_known_provider(self):
        with self.assertRaises(AuthError):
            make_client("anthropic", "  ")
        with self.assertRaises(ValueError):
            make_client("mistral", KEY)

    def test_ollama_needs_no_key_and_stays_local(self):
        rec = Recorder({"message": {"content": json.dumps(STEP)}})
        client = make_client("ollama", None, "qwen-test", host="http://localhost:11434")
        with patched(rec):
            out = client.chat(MESSAGES, schema=SCHEMA)
        self.assertEqual(json.loads(out), STEP)
        req = rec.requests[-1]
        self.assertEqual(req.full_url, "http://localhost:11434/api/chat")
        self.assertIsNone(req.get_header("Authorization"))
        body = rec.body
        self.assertEqual(body["options"]["num_ctx"], 16384)
        self.assertEqual(body["options"]["temperature"], 0.2)  # low by default for small models
        self.assertEqual(body["messages"][0]["role"], "system")
        self.assertNotIn("additionalProperties", json.dumps(body["format"]))

    def test_ollama_check_reports_a_missing_model(self):
        rec = Recorder({"models": [{"name": "llama3.1:8b"}]}, {"models": [{"name": "qwen-test:latest"}]})
        with patched(rec):
            with self.assertRaises(ModelNotFound) as ctx:
                make_client("ollama", None, "qwen-test").check()
            self.assertIn("ollama pull qwen-test", str(ctx.exception))
            make_client("ollama", None, "qwen-test").check()  # ":latest" counts as installed

    def test_ollama_not_running_fails_fast_with_a_hint(self):
        rec = Recorder(urllib.error.URLError("Connection refused"))
        with patched(rec), self.assertRaises(LLMUnavailable) as ctx:
            make_client("ollama", None).list_models()
        self.assertIn("ollama serve", str(ctx.exception))
        self.assertEqual(len(rec.requests), 1)  # no retries on a local server

    def test_response_schema_strips_additional_properties(self):
        self.assertEqual(response_schema({"type": "object", "additionalProperties": False,
                                          "properties": {"a": {"type": "object", "additionalProperties": False}}}),
                         {"type": "object", "properties": {"a": {"type": "object"}}})


class ConfigTest(unittest.TestCase):
    def write(self, data):
        f = Path(tempfile.mkdtemp()) / "auditor.json"
        f.write_text(json.dumps(data))
        return f

    def test_key_is_refused_in_the_config_file(self):
        with self.assertRaises(ConfigError) as ctx:
            load_config(self.write({"provider": "openai", "api_key": KEY}))
        self.assertNotIn(KEY, str(ctx.exception))

    def test_defaults_and_unknown_provider(self):
        cfg = load_config(self.write({"provider": "gemini", "max_tokens": 4096}))
        self.assertEqual(cfg.resolved_model, "gemini-3.5-flash")
        with self.assertRaises(ConfigError):
            load_config(self.write({"provider": "mistral"}))


if __name__ == "__main__":
    unittest.main()
