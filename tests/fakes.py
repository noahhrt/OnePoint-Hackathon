"""A scripted stand-in for an LLM provider: no key, no network, no cost."""
import json


class ScriptedClient:
    """Returns the given steps in order for ReAct calls (schema=...), and `summary` otherwise."""

    provider = "fake"
    label = "Fake"

    def __init__(self, steps=None, summary="Synthèse de test.", models=("fake-model",), error=None):
        self.model = "fake-model"
        self.steps = list(steps or [])
        self.summary = summary
        self.models = list(models)
        self.error = error
        self.calls = []

    def list_models(self):
        if self.error:
            raise self.error
        return self.models

    def check(self):
        self.list_models()

    def close(self):
        pass

    def chat(self, messages, schema=None):
        self.calls.append(messages)
        if self.error:
            raise self.error
        if schema is None:
            return self.summary
        if not self.steps:
            return json.dumps({"thought": "done", "action": "answer", "input": "Fin."})
        step = self.steps.pop(0)
        return step if isinstance(step, str) else json.dumps(step)


def step(action, input="", thought="..."):
    return {"thought": thought, "action": action, "input": input if isinstance(input, str) else json.dumps(input)}
