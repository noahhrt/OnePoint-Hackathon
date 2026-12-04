# 06: Tests and continuous integration

## Context
The audit chain mixes deterministic code (repository ingestion, scanners, guards, report) with a language
model whose answers vary from one run to the next. Tests must run anywhere, for free, with no API key, while
still exercising the whole chain.

## Decision
- **Test runner: `pytest`** (with `pytest-cov` for coverage). The tests themselves are written with
  `unittest.TestCase`, so they also run with the standard library alone:
  `python3 -m unittest discover -s tests -t .`. `pytest.ini` sets `testpaths = tests` and `pythonpath = .`.
- **Dev dependencies** are kept apart in `requirements-dev.txt` (`pytest`, `pytest-cov`, and `httpx` for
  FastAPI's `TestClient`); the app itself only needs `requirements.txt`.
- **Scripted fake LLM client** (`tests/fakes.py`, `ScriptedClient`): it replays a predefined sequence of ReAct
  steps, which tests the whole chain (tools, guards, report) **without calling any provider**: no key, no
  cost, no network. Provider adapters are tested against recorded sample responses (success, invalid key,
  rate limit, overload), and the Copilot adapter against a fake SDK.
- **Reference repositories**:
  - `samples/demo-shop`: a small site deliberately full of issues on all three axes (demo and test target).
  - `tests/fixtures/clean-site`: a site with no known issue; no scanner may raise an alert on it
    (false-positive guard).
  - `tests/expected_demo_shop.json`: what only the agent can find on the demo, used by `scripts/eval_demo.py`.
- **Regression tests from real audits**: `test_self_audit.py` (false positives found by auditing this
  repository itself) and `test_report_quality.py` (wording and dedup issues found on a real site) lock in each
  fix.
- **Continuous integration** (`.github/workflows/ci.yml`, GitHub Actions), on every pull request and every
  push to `main` that touches code:
  - job *Tests and coverage*: Python 3.11 (the lowest supported version), `pip install -r requirements-dev.txt`,
    `pytest` with JUnit and coverage reports, results and coverage posted as a comment on the PR, HTML coverage
    report uploaded as an artifact;
  - job *Build web interface*: Node 22, `npm ci && npm run build`, file sizes posted on the PR, built
    interface uploaded as an artifact.
  - A new push to the same PR cancels the run in progress.

| File | What it covers |
|---|---|
| `test_repo.py` | zip extraction guards (zip slip, symlinks, size caps), Git URL validation, default exclusions |
| `test_common.py` | helpers shared by the scanners (file selection, code views, minified files) |
| `test_security.py` · `test_accessibility.py` · `test_green.py` | each axis' rules: hits on bad code, silence on good code |
| `test_agents.py` | ReAct loop and orchestration with the scripted client: tools, guards, degraded mode |
| `test_llm.py` · `test_copilot.py` | provider adapters, error mapping, key scrubbing, Copilot SDK session handling |
| `test_server.py` | API routes (upload, SSE, downloads, models); skipped if FastAPI is not installed |
| `test_report_html.py` | standalone HTML report, escaping of repository content |
| `test_report_quality.py` · `test_self_audit.py` | regressions found on real audits |
| `test_eval_demo.py` | the evaluation script and its expectations stay consistent with the scanners |

## Rationale
- Deterministic, fast (about half a second for the whole suite) and free tests that run anywhere, including
  CI with no secret to configure.
- The model's behaviour can't be tested reliably; what we test is that our code reacts correctly to any step
  (unknown tool, non-existent file or line, invalid JSON, false claims in the final answer…).
- `pytest` gives coverage, JUnit output for the PR comment and readable failures, while `unittest`-style tests
  keep a zero-dependency fallback.
- PR comments make test, coverage and build results visible to the whole team without opening the CI logs.

## Alternatives considered
| Option | Why not |
|---|---|
| `unittest` only | Was the first choice; coverage and JUnit reports for CI were worth one dev dependency |
| Tests against the live APIs | Need a key in CI, cost money, are slow and non-deterministic |
| Frontend unit tests (Vitest) | Three components with little logic; the CI build catches breakage, the demo covers the rest |

## Consequences
- The real quality of findings is measured separately with a real model:
  `python3 scripts/eval_demo.py --runs 3` audits `samples/demo-shop` and scores the result against
  `tests/expected_demo_shop.json` (runs are saved in `eval_runs/`, git-ignored). Results vary between runs:
  compare averages.
- The frontend has no automated tests besides the build.
