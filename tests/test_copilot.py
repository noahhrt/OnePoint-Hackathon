"""GitHub Copilot adapter, against a fake `copilot` SDK module: no token, no runtime, no network."""
import asyncio
import json
import sys
import types
import unittest
from unittest import mock

from auditor.llm import AuthError, LLMError, LLMUnavailable, make_client
from auditor.react.loop import step_format
from auditor.react.tools import Tool

TOKEN = "github_pat_SECRET123"
SCHEMA = step_format([Tool("read_file", "Read a file.", lambda s: s)])
STEP = {"thought": "Done.", "action": "answer", "input": "Summary."}


class FakeSession:
    def __init__(self, sdk, options):
        self.sdk, self.options, self.disconnected = sdk, options, False

    async def send_and_wait(self, prompt, **kwargs):
        self.sdk.sent.append((prompt, kwargs, self.options))
        if self.sdk.fail_send:
            raise self.sdk.fail_send
        if self.sdk.delay:
            await asyncio.sleep(self.sdk.delay)
        return types.SimpleNamespace(data=types.SimpleNamespace(content=self.sdk.reply))

    async def disconnect(self):
        self.disconnected = True


class FakeSDKClient:
    instances = []

    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.started = self.stopped = False
        self.sent, self.sessions = [], []
        self.reply, self.fail_send, self.fail_start, self.delay = json.dumps(STEP), None, None, 0
        FakeSDKClient.instances.append(self)

    async def start(self):
        if self.fail_start:
            raise self.fail_start
        self.started = True

    async def stop(self):
        self.stopped = True

    async def list_models(self):
        return [types.SimpleNamespace(id="gpt-5"), {"id": "claude-sonnet-4.5"}, "auto"]

    async def create_session(self, **options):
        session = FakeSession(self, options)
        self.sessions.append(session)
        return session


def fake_sdk():
    module = types.ModuleType("copilot")
    module.CopilotClient = FakeSDKClient
    return mock.patch.dict(sys.modules, {"copilot": module})


class CopilotTest(unittest.TestCase):
    def setUp(self):
        FakeSDKClient.instances.clear()
        self.patch = fake_sdk()
        self.patch.start()
        self.addCleanup(self.patch.stop)

    def client(self, model="auto", **kw):
        c = make_client("copilot", TOKEN, model, **kw)
        self.addCleanup(c.close)
        return c

    def test_needs_a_token(self):
        with self.assertRaises(AuthError):
            make_client("copilot", "")

    def test_token_and_no_fallback_to_the_logged_in_user(self):
        self.client().list_models()
        kwargs = FakeSDKClient.instances[0].kwargs
        self.assertEqual(kwargs, {"github_token": TOKEN, "use_logged_in_user": False})

    def test_list_models_handles_every_shape_and_offers_auto_first(self):
        self.assertEqual(self.client().list_models(), ["auto", "claude-sonnet-4.5", "gpt-5"])

    def test_chat_is_text_only_with_our_system_prompt(self):
        messages = [{"role": "system", "content": "You audit code."},
                    {"role": "user", "content": "Begin."},
                    {"role": "assistant", "content": '{"action": "read_file"}'},
                    {"role": "user", "content": "Observation: ok"}]
        out = self.client("gpt-5").chat(messages, schema=SCHEMA)
        self.assertEqual(json.loads(out), STEP)
        sdk = FakeSDKClient.instances[0]
        prompt, kwargs, options = sdk.sent[0]
        self.assertEqual(options["available_tools"], [])                       # no file edits, no shell
        self.assertEqual(options["system_message"], {"mode": "replace", "content": "You audit code."})
        self.assertEqual(options["model"], "gpt-5")
        self.assertEqual(kwargs["response_schema"], SCHEMA)
        self.assertIn("[assistant]", prompt)
        self.assertTrue(prompt.index("Begin.") < prompt.index("Observation: ok"))
        self.assertTrue(sdk.sessions[0].disconnected)                          # one session per step

    def test_auto_model_is_not_forced_and_single_message_sent_as_is(self):
        self.client().chat([{"role": "user", "content": "Synthèse ?"}])
        prompt, kwargs, options = FakeSDKClient.instances[0].sent[0]
        self.assertEqual(prompt, "Synthèse ?")
        self.assertNotIn("model", options)
        self.assertNotIn("response_schema", kwargs)

    def test_one_runtime_per_client_and_close_stops_it(self):
        c = self.client()
        c.chat([{"role": "user", "content": "a"}])
        c.chat([{"role": "user", "content": "b"}])
        self.assertEqual(len(FakeSDKClient.instances), 1)
        sdk = FakeSDKClient.instances[0]
        c.close()
        c.close()  # twice is fine
        self.assertTrue(sdk.stopped)

    def test_refused_token_is_an_auth_error_without_the_token(self):
        def failing(**kw):
            sdk = FakeSDKClient(**kw)
            sdk.fail_start = RuntimeError(f"401 Unauthorized: bad credentials for {TOKEN}")
            return sdk
        with mock.patch.object(sys.modules["copilot"], "CopilotClient", failing):
            with self.assertRaises(AuthError) as ctx:
                self.client().check()
        self.assertNotIn(TOKEN, str(ctx.exception))

    def test_errors_and_timeouts_during_a_step(self):
        c = self.client(timeout=0.2)
        c.list_models()
        sdk = FakeSDKClient.instances[0]
        sdk.fail_send = RuntimeError("something broke")
        with self.assertRaises(LLMError):
            c.chat([{"role": "user", "content": "x"}])
        sdk.fail_send, sdk.delay = None, 2
        with self.assertRaises(LLMUnavailable):
            c.chat([{"role": "user", "content": "x"}])

    def test_missing_sdk_says_how_to_install_it(self):
        with mock.patch.dict(sys.modules, {"copilot": None}):
            with self.assertRaises(LLMError) as ctx:
                make_client("copilot", TOKEN).check()
        self.assertIn("pip install github-copilot-sdk", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
