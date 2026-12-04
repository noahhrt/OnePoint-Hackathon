"""A scripted stand-in for Ollama: no model needed to test the agents."""
import json


class ScriptedClient:
    """Returns the given steps in order for ReAct calls (format=...), and `summary` otherwise."""

    def __init__(self, steps=None, summary="Synthèse de test.", models=("qwen2.5:7b",), error=None):
        self.steps = list(steps or [])
        self.summary = summary
        self.models = list(models)
        self.error = error
        self.calls = []

    def list_models(self):
        if self.error:
            raise self.error
        return self.models

    def has_model(self, name):
        return name in self.list_models()

    def chat(self, model, messages, format=None, **kwargs):
        self.calls.append(messages)
        if self.error:
            raise self.error
        if format is None:
            return self.summary
        if not self.steps:
            return json.dumps({"thought": "done", "action": "answer", "input": "Fin."})
        step = self.steps.pop(0)
        return step if isinstance(step, str) else json.dumps(step)


def step(action, input="", thought="..."):
    return {"thought": thought, "action": action, "input": input if isinstance(input, str) else json.dumps(input)}
