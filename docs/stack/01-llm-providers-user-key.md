# 01: Hosted LLM providers with the user's own API key, or a local model

## Context
The agents read a repository's source code and produce findings on three axes. We need a model that is good
at reading code, follows instructions and reliably outputs JSON. The team has no shared budget, and users
(companies, developers) usually already have an account with one of the major providers.

## Decision
- **Online mode** (default): the user picks a provider among **Anthropic (Claude)**, **OpenAI (ChatGPT)**,
  **Google (Gemini)** and **GitHub Copilot**, then a model offered by that provider, and enters **their own API key** ("bring your own
  key").
- **Local mode** (the "Modèle en ligne" box unticked, or `--provider ollama`): a model installed in **Ollama**
  on the machine, no key, nothing sent outside. Default `qwen2.5:7b`, larger context (`num_ctx` 32768, enough for 25 steps) and a low
  temperature (0.2) to keep a small model on track; one local audit at a time on the server.
- One thin adapter per provider in `auditor/llm/` (`anthropic.py`, `openai.py`, `gemini.py`, `copilot.py`, `ollama.py`),
  behind a common interface
  (`chat(messages, schema=None) -> str`, `list_models()`, in `auditor/llm/base.py`). The ReAct loop does not
  know which provider it talks to.
- Default models: `claude-sonnet-5-5`, `gpt-5.4-mini`, `gemini-3.5-flash`, `auto` (Copilot), `qwen2.5:7b` (local); the user can
  pick any model their key can use, or any model installed in Ollama.
- Before the agents start, `check()` validates the key (hosted) or that Ollama runs and the model is installed
  (local), so a misconfiguration falls back to the rules at once instead of failing on the first axis.
- Adapters call the providers' HTTP APIs directly with `urllib` (no SDK), except Copilot (see below).
- Each adapter uses its provider's **structured output** feature so every agent step follows the step JSON
  schema (see record 02): a forced tool call for Claude, `response_format: json_schema` (strict) for OpenAI,
  `responseSchema` for Gemini, `response_schema` for Copilot and `format` for Ollama (the last two reuse the
  Gemini conversion, which strips `additionalProperties`).
- Network errors, rate limits (429) and provider overloads (5xx) are retried twice with backoff, then turned
  into a common error type (`AuthError`, `RateLimited`, `ModelNotFound`, `LLMUnavailable`).
- Key handling:
  - **Web UI**: the key is entered in a password field and sent in an `X-Api-Key` header (never in a URL,
    since access logs record URLs). It is held in memory by the audit's client object and dropped when the
    audit ends. It is never stored, logged, echoed in SSE events or reports, and adapters scrub it from every
    error message.
  - **CLI**: the key is read from an environment variable (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`,
    `GEMINI_API_KEY`, `COPILOT_GITHUB_TOKEN`), never from a command-line argument (which would end up in shell
    history).
  - `auditor.json` is rejected if it contains any key whose name looks like a secret (`*key*`, `*token*`).
  - `auditor.json` holds the provider, model and options, **never the key**.
- The model list in the UI is fetched from the provider's list-models endpoint with the user's key, which
  also validates the key before the audit starts.
- `temperature` left to the provider's default unless configured: reasoning models refuse other values, and
  Gemini 3 models are tuned for the default.

- **GitHub Copilot** has no public HTTP API (GitHub Models, the former inference API, was retired on
  July 30, 2026), so `copilot.py` uses the official **Copilot SDK** (`github-copilot-sdk`, Python 3.11+). The
  user gives a fine-grained GitHub token (`github_pat_…`) from an account with a Copilot subscription; usage
  counts against that plan. Each agent step is a fresh SDK session with the agent's system prompt (mode
  `replace`), **no built-in tools** (`available_tools=[]`: no file edits or commands) and `response_schema`
  for the step JSON. One background runtime per audit, stopped by `close()`; every call has a timeout. Default
  model `auto` (Copilot chooses). Unofficial routes (reusing an editor's Copilot token) were ruled out: they
  break without notice and may violate GitHub's terms.

## Rationale
- **Quality**: frontier hosted models are much better than small local models at reading code and spotting
  security, accessibility and efficiency issues, and they offer large context windows that fit whole files.
- **No infrastructure**: no GPU, no multi-GB model download, no local inference server to install on demo day.
- **No cost for the team**: each user pays for their own usage, and there is no shared key to leak.
- **User choice**: companies are often already contracted with one provider and its data policy; letting
  them choose removes a blocker to adoption.
- **Adapters over SDKs**: three official SDKs would add three dependency trees; the calls we need (chat with a
  JSON schema, list models) are 50 to 75 lines each over HTTPS. Copilot is the only exception, because it has
  no public HTTP API.
- **Common interface**: adding a provider (Mistral…) means writing one adapter and registering it in
  `auditor/llm/__init__.py`; that is how Copilot and Ollama were added.
- **Provider-default temperature**: forcing a value breaks some models; the OpenAI adapter drops a refused
  temperature and retries once.

## Alternatives considered
| Option | Why not |
|---|---|
| Local model only | Code stays on the machine, but much weaker analysis with what runs on a laptop: kept as an option, not the default |
| A single provider with a team key | Shared secret to protect, the team pays for every audit, users can't use their own contract |
| Official SDKs (`anthropic`, `openai`, `google-genai`) | Convenient, but three dependency trees for a handful of calls |
| An LLM gateway library (LiteLLM…) | One more large dependency and abstraction layer for three providers |

## Consequences
- **In online mode, the audited code is sent to the chosen provider.** The UI and README must say so clearly; the provider's
  data-usage policy for API traffic applies. Users auditing sensitive code can switch to local mode.
- Local mode needs Ollama installed and a model pulled; its findings are less reliable than a hosted model's,
  which the UI says next to the checkbox.
- An internet connection and a valid key with credit are required for the agents. If the provider is
  unreachable, the key is rejected or the quota is exhausted, the audit continues with `scan()` results only
  (degraded mode, flagged in the report) and the error is shown to the user.
- Audits cost the user money: the step budget (`max_steps`) and the truncation of observations also cap the
  number of tokens sent.
- Each provider has its own rate limits and error formats; adapters translate them into a common error type
  with a readable message.
- Results can vary between providers and models; the report records which provider and model produced it.
- The Copilot provider adds the only third-party dependency of the core (`github-copilot-sdk`) and raises the
  minimum Python version to 3.11.
