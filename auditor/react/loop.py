"""The ReAct loop used by the audit agents, independent of the LLM provider.

    1. The model gets its mission and the tool list, and replies with one JSON step:
       {"thought", "action", "input"}. The provider's structured output (a JSON schema whose
       "action" is an enum of the tool names + "answer") makes the step parseable and the
       tool name valid, with Claude, ChatGPT and Gemini alike.
    2. Our code runs the tool and sends its result back as "Observation: ...".
    3. Repeat until action == "answer", or the step budget is spent.

Steps are sent as alternating assistant/user messages rather than one growing prompt:
each step only appends to the previous request, so the provider's prompt cache applies
to the repeated prefix (lower cost and latency).
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Callable, Iterator

from auditor.react.tools import Tool

ANSWER = "answer"  # the action that ends the loop
MAX_REPEATS = 3    # the same call this many times in a row ends the loop (small models get stuck)
MAX_REFUSALS = 2   # final answers the answer_check may refuse; the next one is accepted

STEP_RULES = """\
Work step by step. Reply with ONE JSON object per step:
- "thought": what you know so far and what you will do next (one or two sentences).
- "action": the name of one tool, or "answer" when your work is done.
- "input": the tool's input; for "answer", a short summary of what you did and found.
After each tool call you receive "Observation: <result>". Then write the next step.
Never write an observation yourself, and never call a tool twice with the same input.

Tools:
{tools}"""


class ReactError(Exception):
    """The loop could not continue (unreadable steps). The message is ready to show."""


@dataclass(frozen=True)
class Step:
    """One iteration. observation is None for the final "answer" step."""
    number: int
    thought: str
    action: str
    input: str
    observation: str | None = None
    failed: bool = False  # the observation is an error or a guard message, not a result

    @property
    def is_answer(self) -> bool:
        return self.action == ANSWER


def step_format(tools: list[Tool]) -> dict[str, Any]:
    """JSON schema each step must follow (the provider's structured output)."""
    return {
        "type": "object",
        "properties": {
            "thought": {"type": "string"},
            "action": {"type": "string", "enum": [t.name for t in tools] + [ANSWER]},
            "input": {"type": "string"},
        },
        "required": ["thought", "action", "input"],
        "additionalProperties": False,
    }


def tool_listing(tools: list[Tool]) -> str:
    return STEP_RULES.format(tools="\n".join(f"- {t.name}: {t.description}" for t in tools))


def _parse(reply: str) -> dict[str, str] | None:
    try:
        data = json.loads(reply)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict) or not isinstance(data.get("action"), str):
        return None
    out = {}
    for key in ("thought", "action", "input"):
        value = data.get(key, "")
        # models sometimes send the input as an object: keep it as JSON text
        out[key] = (json.dumps(value, ensure_ascii=False) if isinstance(value, (dict, list)) else str(value)).strip()
    return out


def _truncate(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[:limit].rstrip() + f"\n… (truncated, {len(text) - limit} more characters)"


class ReactLoop:
    def __init__(self, client, tools: list[Tool], *, max_steps: int = 15, max_observation_chars: int = 3500,
                 answer_check: Callable[[str, list[Step], int], str | None] | None = None):
        """answer_check(answer, steps so far, steps left): a reason to refuse the final answer
        (it becomes the observation and the agent goes on), or None to accept it."""
        self.client = client  # an auditor.llm.LLMClient (any provider)
        self.answer_check = answer_check
        self.tools = {t.name: t for t in tools}
        self.max_steps = max_steps
        self.max_observation_chars = max_observation_chars
        self.steps: list[Step] = []
        self.answered = False  # False after run(): the step budget ran out, or the model got stuck
        self.stuck = False     # True if the loop ended because the model repeated the same call

    def _next_step(self, messages: list[dict[str, Any]], fmt: dict[str, Any]) -> dict[str, str]:
        """Ask for one step. A reply that isn't a valid step gets one retry."""
        reply = ""
        for attempt in range(2):
            reply = self.client.chat(messages, schema=fmt)
            step = _parse(reply)
            if step is not None:
                messages.append({"role": "assistant", "content": json.dumps(step, ensure_ascii=False)})
                return step
            if attempt == 0:
                messages.append({"role": "assistant", "content": reply})
                messages.append({"role": "user", "content":
                                 'That was not a valid step. Reply with one JSON object with '
                                 '"thought", "action" and "input".'})
        raise ReactError(f"The model's reasoning step was unreadable: {reply[:80]!r}")

    def _act(self, action: str, text: str, seen: dict[tuple[str, str], int]) -> tuple[str, bool]:
        """Run a tool; return (observation, failed). Problems become observations, so
        the model can see them and change course instead of the loop crashing."""
        tool = self.tools.get(action)
        if tool is None:
            names = ", ".join([*self.tools, ANSWER])
            return f"Error: there is no tool '{action}'. Choose one of: {names}.", True
        key = (action, " ".join(text.lower().split()))
        if key in seen:
            return (f"You already called {action} with this input at step {seen[key]}; its result "
                    "is above. Use it, try a different input, or answer."), True
        try:
            result = tool.run(text)
        except Exception as e:  # a tool bug must not end the agent's run
            return f"Error: {action} failed ({e}).", True
        result = result.strip() or "(empty result)"
        # tools report bad input as "Error: ...": a failed step, which the model may retry
        return _truncate(result, self.max_observation_chars), result.startswith("Error:")

    def run(self, system: str, task: str) -> Iterator[Step]:
        """Yield each step as it completes.

        Raises ReactError for unreadable steps, LLMError if the provider fails.
        self.steps keeps everything yielded, even if the loop is interrupted.
        """
        tools = list(self.tools.values())
        fmt = step_format(tools)
        messages = [{"role": "system", "content": f"{system}\n\n{tool_listing(tools)}"},
                    {"role": "user", "content": task}]
        seen: dict[tuple[str, str], int] = {}
        previous, repeats, refusals = None, 0, 0
        for number in range(1, self.max_steps + 1):
            step = self._next_step(messages, fmt)
            problem = None
            if step["action"] == ANSWER and self.answer_check and refusals < MAX_REFUSALS:
                problem = self.answer_check(step["input"], self.steps, self.max_steps - number)
            if problem:
                refusals += 1
                done = Step(number, step["thought"], ANSWER, step["input"], problem, True)
                self.steps.append(done)
                yield done
                messages.append({"role": "user", "content": f"Observation: {problem}"})
                continue
            if step["action"] == ANSWER:
                done = Step(number, step["thought"], ANSWER, step["input"])
                self.steps.append(done)
                self.answered = True
                yield done
                return
            key = (step["action"], " ".join(step["input"].lower().split()))
            repeats = repeats + 1 if key == previous else 1
            previous = key
            if repeats >= MAX_REPEATS:
                # A small model that copies its last step ignores every hint: stop here rather
                # than spend the rest of the budget on the same call.
                done = Step(number, step["thought"], step["action"], step["input"],
                            f"Stopped: the same call was made {repeats} times in a row.", True)
                self.steps.append(done)
                self.stuck = True
                yield done
                return
            observation, failed = self._act(step["action"], step["input"], seen)
            if not failed:
                seen[key] = number
            if repeats == MAX_REPEATS - 1:
                observation += ("\nYou just made exactly the same call twice. Your next step MUST use another "
                                "tool or another input (another file, another search), or be \"answer\". "
                                "Repeating it once more ends your audit.")
            done = Step(number, step["thought"], step["action"], step["input"], observation, failed)
            self.steps.append(done)
            yield done
            left = self.max_steps - number
            reminder = f"\n\n({left} step{'s' if left != 1 else ''} left.)" if left <= 2 else ""
            messages.append({"role": "user", "content": f"Observation: {observation}{reminder}"})
