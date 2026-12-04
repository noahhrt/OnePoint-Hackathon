# 03: Python backend, FastAPI and Uvicorn

## Context
The audit must be available from the command line and through a web API: upload a repository, follow
progress live, download the report.

## Decision
- **Python 3.11+** (the minimum of the Copilot SDK), with the core (`auditor/`) using **only the standard library**
  apart from that SDK (`urllib`, `zipfile`,
  `subprocess`, `dataclasses`, `json`…).
- **FastAPI + Uvicorn** for the API (`server.py`); with the Copilot SDK, the only runtime Python
  dependencies (`requirements.txt`). Test tools are in `requirements-dev.txt`.
- Progress streamed with **Server-Sent Events** (`GET /api/audits/{id}/events`).
- Each audit runs in a **thread**. The provider and model arrive in the query string, the API key in the
  `X-Api-Key` header; the key lives only in the client object handed to that audit's thread.
- `POST /api/models` lists the models a key can use, which lets the UI validate the key before an audit. For
  `ollama`, it lists the locally installed models, without a key.
- A lock (`local_lock`) lets only one audit use the local model at a time; others wait their turn. Hosted
  audits never wait.
- Reports are downloadable as Markdown, standalone HTML or JSON (`/api/audits/{id}/report.md|html|json`,
  see record 07).
- Limits: uploads capped at 100 MB, the last 50 audits kept in memory (finished ones are pruned first); the
  uploaded code is deleted and the provider client closed as soon as an audit ends.
- The server also serves the built UI (`frontend/dist`): a single command in production.
- Two entry points on the same core: CLI (`python3 -m auditor`) and API.

## Rationale
- **Python**: the team's language, ideal for working with text and files.
- **Standard library**: nothing to install for the CLI; no version conflicts on demo day.
- **FastAPI**: concise routes, built-in validation, automatic OpenAPI docs (`/docs`) that are handy for the
  jury, native streaming support.
- **SSE rather than WebSocket**: communication is one-way (server → browser); SSE runs over plain HTTP,
  reconnects on its own and is consumed with `EventSource` without any library.
- **Threads**: the ReAct loop is synchronous and blocking (HTTPS calls to the provider); a thread avoids
  rewriting everything as `async`. Since each audit uses its own key and a hosted API, audits no longer need
  to wait for one another.
- **Key in the job, not in the server**: the server never stores keys, so a restart or a crash leaves no
  secret behind, and one user's key can't be used for another user's audit.
- **CLI + API on the same core**: the CLI is for testing and debugging, the API for the demo.

## Alternatives considered
| Option | Why not |
|---|---|
| Flask | Streaming and validation are not as simple |
| Node/Express | Would have split the backend from the existing Python agent code |
| Celery + Redis (task queue) | Infrastructure out of proportion for a local, single-user tool |
| WebSocket | Bidirectional is unnecessary here, and it means more client code |

## Consequences
- Jobs live in memory: restarting the server loses running audits (acceptable locally).
- The key travels from the browser to the server: on anything other than `localhost`, the server must be
  served over HTTPS.
- Request logging must exclude the audit request body, and error messages from providers must be checked so
  they never echo the key.
