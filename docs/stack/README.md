# Tech stack: choices and rationale

This folder documents the **Auditor** stack and why each choice was made. One file per decision, in a short
ADR format (context, decision, rationale, alternatives considered, consequences).

## Overview

| Layer | Choice | Record |
|---|---|---|
| Language model | Hosted provider chosen by the user (Claude, ChatGPT, Gemini or GitHub Copilot) with their own key or token, or a local model through Ollama | [01](01-llm-providers-user-key.md) |
| Agents | Custom ReAct loop, no LLM framework | [02](02-react-agents-no-framework.md) |
| Backend | Python 3.11+ (standard library, plus the Copilot SDK) + FastAPI / Uvicorn, SSE | [03](03-backend-python-fastapi.md) |
| Frontend | React 19 + Vite, no UI library | [04](04-frontend-react-vite.md) |
| Repository ingestion | Zip or shallow Git clone, never executed | [05](05-repository-ingestion.md) |
| Tests and CI | `pytest` + coverage, scripted fake LLM client, GitHub Actions | [06](06-tests.md) |
| Report | One JSON model, rendered as Markdown and standalone HTML | [07](07-report-formats.md) |

## Diagram

```
Browser (React/Vite)
   │  POST /api/audits (zip or Git URL + provider, model, API key)
   │  GET  /api/audits/{id}/events (SSE)
   ▼
server.py (FastAPI) ── audit thread ──► auditor/agents.py
                                           ├─ repo.py        safe extraction, repository overview
                                           ├─ axes/*.scan()  deterministic rules (optional)
                                           ├─ react/loop.py  one ReAct agent per axis
                                           │     └─ llm/     one adapter per provider ──HTTPS──► Anthropic / OpenAI / Google API
                                           │                                          ├─SDK────► GitHub Copilot
                                           │                                          └─HTTP───► Ollama (localhost:11434)
                                           └─ report.py      JSON report → Markdown / standalone HTML
```

## Guiding principles

1. **The user stays in control of the model, the cost and their data.** They pick the provider they already
   use and trust and pay for it with their own key, or run a local model when the code must not leave the
   machine. The project needs no account, no shared key and no budget.
2. **The API key is a secret, handled as one.** It is kept in memory for the duration of the audit only:
   never written to disk, logged, put in a report or sent anywhere other than the chosen provider.
3. **Few dependencies.** The core uses only the Python standard library (provider adapters are plain HTTPS
   calls), except GitHub Copilot, which has no public HTTP API and goes through its official SDK; the web backend adds FastAPI and Uvicorn, the frontend React and Vite. Less to install on demo day,
   and a tool that judges other projects' Green IT stays consistent with itself.
4. **Reliability whatever the provider.** Structured output (JSON schema), guards on findings (file and line
   are checked), degraded mode without the LLM.
5. **Reuse of proven code.** The ReAct loop comes from earlier work by the team, already written and tested:
   no starting from scratch during a hackathon.
