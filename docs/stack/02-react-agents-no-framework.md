# 02: Custom ReAct agents, no LLM framework

## Context
Each axis (accessibility, security, Green IT) is handled by an agent that explores the repository on its own
and then reports located issues. We need a reliable, readable "think → call a tool → observe" loop that works
the same way with Claude, ChatGPT and Gemini.

## Decision
- A hand-written **ReAct** loop (`auditor/react/loop.py`), generic and independent of the provider.
- At each step the model replies with **one JSON object** `{"thought", "action", "input"}`. The JSON schema
  passed through the provider's structured output feature restricts `action` to an enum of the tool names
  plus `answer`.
- Steps are sent as alternating assistant/user messages, not as one ever-growing prompt.
- Tools: `list_files`, `read_file` (150 lines at a time), `search_code` (40 matches max) for exploration;
  `list_candidates`, `dismiss_candidate` (triage of the scanner alerts) and `report_finding`.
- One agent per axis, orchestrated by `agents.py`; a budget of `max_steps` (25) steps per agent, reminded to
  the agent in its task and again when two steps are left; observations truncated to 3,500 characters.
- Loop guards:
  - the same call twice in a row gets a warning in the observation; a third time stops the agent;
  - an **answer check** may refuse the final answer (twice at most) if the agent claims dismissals it never
    made, or tries to finish after fewer than 3 checks while candidates are waiting and steps remain.
- Axes as **plug-ins** (`auditor/axes/*.py`): `LABEL`, `MISSION`, `scan()`.

## Rationale
- **Same behaviour on every provider**: the three providers expose tool calling differently, but all support
  a JSON schema for the answer. Using one step schema keeps a single loop and a single prompt for all of them,
  instead of three tool-calling formats.
- **Reliability**: the enum prevents invented tool names and unparseable replies.
- **Cost and latency**: each step only appends to the previous request, so providers' prompt caching applies to
  the repeated prefix (mission, tool list, earlier steps).
- **Control and readability**: about 200 lines the whole team understands and can debug. Each step is an
  event streamed as-is to the UI (thought, action, observation).
- **Guards are easy to place**: `report_finding` rejects a file or line that doesn't exist; `read_file`
  refuses to leave the repository; the answer check stops an agent that would quit too early or misreport
  its work (both seen with small local models). In a framework, these checks would be scattered.
- **Already proven** in a previous team project: a direct time saver during the hackathon.
- **One plug-in per axis**: each team member can own an axis without Git conflicts.
- **Rules + agent hybrid**: `scan()` proposes fast, reliable candidates, and the agent triages them and looks
  for what no regular expression can see (logic, input validation).

## Alternatives considered
| Option | Why not |
|---|---|
| LangChain / LangGraph | Heavy abstraction layer, many dependencies, harder to debug, nothing to gain for 5 tools |
| CrewAI / AutoGen (multi-agent) | Agent-to-agent conversations multiply tokens, and therefore the user's bill |
| Each provider's native tool calling | Three formats to support and test; the step schema works identically everywhere |
| A single agent for all three axes | Mixed missions and a longer context per call; one agent per axis stays focused |

## Consequences
- No ready-made integration ecosystem: every new tool is written by hand (it's short).
- Since hosted APIs handle concurrent requests, the three axis agents could run in parallel to cut audit time,
  within the user's rate limits.
