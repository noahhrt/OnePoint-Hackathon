# 01: Hosted LLM providers with the user's own API key

## Context
The agents read a repository's source code and produce findings on three axes. We need a model that is good
at reading code, follows instructions and reliably outputs JSON. The team has no shared budget, and users
(companies, developers) usually already have an account with one of the major providers.

## Decision
- The user picks a provider among **Anthropic (Claude)**, **OpenAI (ChatGPT)** and **Google (Gemini)**, then
  a model offered by that provider, and enters **their own API key** ("bring your own key").
- One thin adapter per provider in `auditor/llm/`, behind a common interface
  (`chat(messages, schema) -> dict`, `list_models()`). The ReAct loop does not know which provider it talks to.
- Adapters call the providers' HTTPS APIs directly with `urllib` (no SDK).
- Each adapter uses its provider's **structured output** feature so every agent step follows the step JSON
  schema (see record 02).
- Key handling:
  - **Web UI**: the key is entered in a password field, sent with the audit request, held in memory by the
    audit job and dropped when the audit ends. It is never stored, logged, echoed in SSE events or reports.
  - **CLI**: the key is read from an environment variable (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`,
    `GEMINI_API_KEY`), never from a command-line argument (which would end up in shell history).
  - `auditor.json` holds the provider, model and options, **never the key**.
- The model list in the UI is fetched from the provider's list-models endpoint with the user's key, which
  also validates the key before the audit starts.
- Low `temperature` by default (where the model supports it).

## Rationale
- **Quality**: frontier hosted models are much better than small local models at reading code and spotting
  security, accessibility and efficiency issues, and they offer large context windows that fit whole files.
- **No infrastructure**: no GPU, no multi-GB model download, no local inference server to install on demo day.
- **No cost for the team**: each user pays for their own usage, and there is no shared key to leak.
- **User choice**: companies are often already contracted with one provider and its data policy; letting
  them choose removes a blocker to adoption.
- **Adapters over SDKs**: three official SDKs would add three dependency trees; the calls we need (chat with a
  JSON schema, list models) are a few dozen lines each over HTTPS.
- **Common interface**: adding a fourth provider (Mistral, a local model…) means writing one adapter.
- **Low temperature**: an audit should be reproducible, not creative.

## Alternatives considered
| Option | Why not |
|---|---|
| Local model (Ollama) | Code stays on the machine, but much weaker analysis with what runs on a laptop, and heavy setup |
| A single provider with a team key | Shared secret to protect, the team pays for every audit, users can't use their own contract |
| Official SDKs (`anthropic`, `openai`, `google-genai`) | Convenient, but three dependency trees for a handful of calls |
| An LLM gateway library (LiteLLM…) | One more large dependency and abstraction layer for three providers |

## Consequences
- **The audited code is sent to the chosen provider.** The UI and README must say so clearly; the provider's
  data-usage policy for API traffic applies. Users auditing sensitive code should pick a provider and account
  whose terms they accept.
- An internet connection and a valid key with credit are required for the agents. If the provider is
  unreachable, the key is rejected or the quota is exhausted, the audit continues with `scan()` results only
  (degraded mode, flagged in the report) and the error is shown to the user.
- Audits cost the user money: the step budget (`max_steps`) and the truncation of observations also cap the
  number of tokens sent.
- Each provider has its own rate limits and error formats; adapters translate them into a common error type
  with a readable message.
- Results can vary between providers and models; the report records which provider and model produced it.
