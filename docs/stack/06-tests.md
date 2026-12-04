# 06: Tests

## Decision
- **`unittest`** (standard library): `python3 -m unittest discover -s tests -t .`
- **Scripted fake LLM client** (`tests/fakes.py`, `ScriptedClient`): it replays a predefined sequence of ReAct
  steps, which tests the whole chain (tools, guards, report) **without calling any provider**: no key, no cost, no network.
- `samples/demo-shop`: a small site deliberately full of issues on all three axes, used as the demo and test
  target.

## Rationale
- Deterministic, fast and free tests that run anywhere (including CI, with no secrets to configure).
- Each provider adapter is tested against recorded sample responses (success, invalid key, rate limit), not
  against the live API.
- The model's behaviour can't be tested reliably; what we test is that our code reacts correctly to any step
  (unknown tool, non-existent line, invalid JSON…).
- No pytest: one less dependency, and `unittest` is enough at this scale.

## Consequences
- The real quality of findings is checked by hand, by running an audit on `demo-shop` with a real key, ideally once per provider.
