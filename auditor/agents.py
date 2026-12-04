"""The audit workflow.

    1. Explore   the repository is walked once (tree, languages, manifests): shared context.
    2. For each axis (plug-ins in auditor/axes/):
         a. Scan   the axis' optional deterministic checks produce *candidates* (file, line, evidence).
         b. Agent  a ReAct agent explores the repository with list_files / read_file /
                   search_code, triages the candidates (dismiss_candidate for false
                   positives) and reports what the rules can't catch (report_finding).
    3. Report    remaining candidates + agent findings, sorted, with an executive summary.

The scanners make the report reliable (exact lines, no hallucinated files); the agents
make it intelligent (context, false positives, issues no regex sees). If the provider is
unreachable or the key is refused, the audit still finishes with scanner findings only, and
says so.
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from typing import Any, Iterator

from auditor.config import Config
from auditor.findings import AXES, Finding, FindingStore
from auditor.llm import LLMClient, LLMError
from auditor.react import ReactError, ReactLoop, Tool
from auditor.repo import Repo, RepoError, clean_path, human_size
from auditor.repo_tools import repo_tools
from auditor.report import build_report, fallback_summary
from auditor.axes import AXES as AXIS_MODULES


@dataclass
class Event:
    type: str
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"type": self.type, **self.data}


METHOD = """\
You audit the code repository described below, on your axis only: problems of the other axes \
are handled by other agents, ignore them.
Every tool call costs one step, report_finding included: keep about a third of your steps for reporting.

1. Scanner candidates (if any) come from deterministic rules and stay in the report unless you \
dismiss them. Check with read_file the ones that may be false positives (test data, placeholders, \
examples, safe usage) and dismiss_candidate them with a reason. Never re-report a candidate.
2. Then explore by yourself the places your mission points to. Use search_code to find patterns \
across the repository, then read_file around the hits to confirm them.
3. For each real problem you confirm, call report_finding once, with the exact file path and line \
number you saw in read_file or search_code. If the same problem repeats, report its most \
representative occurrence and list the other locations in the description.
4. When the important files are covered, or 2 steps are left, use "answer" with a two-sentence \
summary in French.

Severity (your mission says what it means on your axis): "critical" = exploitable or blocking now; \
"major" = clear violation of the standard with real impact; "minor" = good practice, low impact.
Write in French: title (under 10 words), description (what is wrong and why it matters), \
fix (a concrete change, ideally the corrected code)."""


def _is_binary(path) -> bool:
    """An image, a font, an archive…: a NUL byte in the first 8 KB."""
    try:
        with open(path, "rb") as fh:
            return b"\0" in fh.read(8192)
    except OSError:
        return False


def _system(axis: str) -> str:
    return f"{AXIS_MODULES[axis].MISSION}\n\n{METHOD}"


def _compact_candidates(cands, limit: int = 40) -> str:
    if not cands:
        return "(no candidate: the rules found nothing on this axis, so explore carefully.)"
    lines = [f"- {c.id} [{c.finding.severity}] {c.finding.title} @ {c.finding.location}"
             + (f" :: {c.finding.evidence[:90]}" if c.finding.evidence else "") for c in cands[:limit]]
    if len(cands) > limit:
        lines.append(f"… {len(cands) - limit} more (use list_candidates).")
    return "\n".join(lines)


def _overview_text(repo: Repo, overview: dict) -> str:
    exts = ", ".join(f"{k} ({v})" for k, v in overview["extensions"].items())
    text = (f"Repository: {overview['files']} files, {human_size(overview['bytes'])}.\n"
            f"File types: {exts}.\n"
            f"Manifests: {', '.join(overview['manifests']) or 'none'}.\n"
            f"Top level: {', '.join(overview['top_level'])}.")
    groups = (overview.get("excluded") or {}).get("groups")
    if groups:
        text += (f"\nExcluded from the audit (tests, fixtures, examples, often wrong on purpose): "
                 f"{', '.join(groups)}. Do not audit them: they are not in list_files or search_code, and "
                 "findings in them are refused. Spend your steps on the application code.")
    return text


def _readable(text: str) -> str:
    """JSON tool inputs re-serialised without \\uXXXX escapes, for the live log."""
    try:
        return json.dumps(json.loads(text), ensure_ascii=False)
    except (json.JSONDecodeError, TypeError):
        return text


class AxisAgent:
    """Tools for one axis agent, bound to the shared repository and finding store."""

    def __init__(self, axis: str, repo: Repo, store: FindingStore, emit):
        self.axis = axis
        self.repo = repo
        self.store = store
        self.emit = emit  # callback(Event)
        self.reported = 0
        self.dismissed = 0

    # --- final answer check ---------------------------------------------------------------
    _DISMISS_WORDS = re.compile(r"écart|dismiss|rejet|retir|faux positif|false positive|removed|discard", re.I)
    _NEGATION = re.compile(r"\b(?:pas|not|no|aucun|none|n'ai|ne)\b", re.I)

    def claimed_dismissals(self, text: str) -> list[str]:
        """Candidate ids the answer says were dismissed but are still in the report."""
        prefix = next((c.id[0] for c in self.store.candidates.values() if c.finding.axis == self.axis), None)
        if prefix is None:
            return []
        claimed: list[str] = []
        for sentence in re.split(r"(?<=[.;!?])\s+|\n", text):
            if not self._DISMISS_WORDS.search(sentence) or self._NEGATION.search(sentence):
                continue
            for a, b in re.findall(rf"\b{prefix}(\d+)\s*(?:[-–—]|à|to)\s*{prefix}?(\d+)\b", sentence):
                claimed += [f"{prefix}{k}" for k in range(int(a), int(b) + 1)] if int(b) - int(a) < 50 else []
            claimed += re.findall(rf"\b{prefix}\d+\b", sentence)
        false = []
        for cid in dict.fromkeys(claimed):
            cand = self.store.candidates.get(cid)
            if cand is not None and cand.finding.axis == self.axis and not cand.dismissed:
                false.append(cid)
        return false

    def check_answer(self, text: str, steps: list, left: int) -> str | None:
        """Refuse an answer that ends the audit before any check, or that claims dismissals not made."""
        false = self.claimed_dismissals(text)
        if false:
            return (f"Error: your answer says you dismissed {', '.join(false)}, but you did not call "
                    "dismiss_candidate for them: they are still in the report. Dismiss them now (one call: "
                    f"'{', '.join(false)}: reason'), or remove that claim from your answer.")
        worked = sum(1 for st in steps if not st.failed and not st.is_answer)
        cands = [c for c in self.store.candidates.values() if c.finding.axis == self.axis]
        if worked < 3 and left > 3 and cands:
            return (f"Error: you have only made {worked} check(s) and {len(cands)} candidates are waiting, with "
                    f"{left} steps left. Read the flagged files, dismiss the false positives and look for what "
                    "the rules miss before answering.")
        return None

    def tools(self) -> list[Tool]:
        return repo_tools(self.repo) + [
            Tool("list_candidates", "Show the scanner candidates of your axis with their evidence. Input: '' "
                 "or a candidate id prefix.", self.list_candidates),
            Tool("dismiss_candidate", "Remove false-positive candidates from the report. Input: 'ID: reason' "
                 "or 'ID1, ID2: reason', e.g. 'S4: test fixture, not a real key'.", self.dismiss_candidate),
            Tool("report_finding", "Add a problem you confirmed in the code. Input: JSON object "
                 '{"file": "path", "line": 12, "severity": "critical|major|minor", "title": "...", '
                 '"description": "...", "fix": "..."} (French text).', self.report_finding),
        ]

    def list_candidates(self, text: str) -> str:
        prefix = text.strip().upper()
        mine = [c for c in self.store.candidates.values()
                if c.finding.axis == self.axis and c.id.startswith(prefix or "")]
        if not mine:
            return "No candidate."
        out = []
        for c in mine[:60]:
            state = f" (dismissed: {c.dismissed})" if c.dismissed else ""
            out.append(f"{c.id} [{c.finding.severity}] {c.finding.title} @ {c.finding.location}{state}"
                       + (f"\n    {c.finding.evidence}" if c.finding.evidence else ""))
        return "\n".join(out)

    def dismiss_candidate(self, text: str) -> str:
        ids, _, reason = text.partition(":")
        done, errors = [], []
        for cid in re.split(r"[\s,;]+", ids.strip()):
            if not cid:
                continue
            cand = self.store.candidates.get(cid.upper())
            if cand is None or cand.finding.axis != self.axis:
                errors.append(cid)
                continue
            self.store.dismiss(cid, reason.strip())
            done.append(cand.id)
            self.dismissed += 1
            self.emit(Event("dismissed", {"axis": self.axis, "id": cand.id, "title": cand.finding.title,
                                          "location": cand.finding.location, "reason": reason.strip()}))
        msg = f"Dismissed: {', '.join(done)}." if done else ""
        if errors:
            msg += f" Unknown candidate id(s) on your axis: {', '.join(errors)}."
        return msg.strip() or "Error: give 'ID: reason'."

    def report_finding(self, text: str) -> str:
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return "Error: input must be a JSON object with file, line, severity, title, description, fix."
        if not isinstance(data, dict):
            return "Error: input must be a JSON object."
        path = clean_path(str(data.get("file") or "")) or None
        line = data.get("line")
        if path and self.repo.is_excluded(path):
            return (f"Error: '{path}' is excluded from the audit (tests, fixtures, examples). Report problems "
                    "in the application code only.")
        if path:
            try:
                target = self.repo.resolve(path)
            except RepoError as e:
                return f"Error: {e}"
            if not target.is_file():
                return f"Error: '{path}' does not exist. Only report files you have read (check the path with list_files)."
            try:
                line = int(line) if line not in (None, "") else None
            except (TypeError, ValueError):
                line = None
            if _is_binary(target):
                line = None   # an image, a font…: the finding is about the whole file, it has no lines
            if line is not None:
                count = len(target.read_text(encoding="utf-8", errors="replace").splitlines())
                if not 1 <= line <= count:
                    return f"Error: '{path}' has {count} lines, line {line} does not exist. Check it with read_file."
        cand = next((c for c in self.store.candidates.values() if c.finding.axis == self.axis and not c.dismissed
                     and path and c.finding.file == path and c.finding.line == line), None)
        if cand is not None:
            where = f"{path}:{line}" if line else path
            return (f"Error: candidate {cand.id} ({cand.finding.title}) is already in the report for {where}. "
                    "Do not report it again: move on to another file or another problem.")
        try:
            finding = Finding(self.axis, data.get("severity", "major"), str(data.get("title", "")), path, line,
                              str(data.get("description", "")).strip(), str(data.get("fix", "")).strip(),
                              source="agent")
        except ValueError as e:
            return f"Error: {e}"
        if path and line:
            src = self.repo.read_text(path).splitlines()[line - 1].strip()
            finding.evidence = src[:160]
        if not self.store.add(finding):
            return "Already reported. Move on to something else."
        self.reported += 1
        self.emit(Event("finding", {"finding": finding.to_dict()}))
        return f"Recorded as {finding.id}."


class Auditor:
    def __init__(self, repo: Repo, config: Config, client: LLMClient | None = None, name: str = "dépôt"):
        """client: built by the caller with the user's key (auditor.llm.make_client). Without one,
        the audit runs with the scanners only."""
        self.repo = repo
        self.config = config
        self.client = client
        self.name = name
        self.store = FindingStore()
        self.warnings: list[str] = []
        self.notes: dict[str, str] = {}
        self.llm_ok = config.llm
        self._queue: list[Event] = []

    def _emit(self, event: Event):
        self._queue.append(event)

    def _drain(self) -> Iterator[Event]:
        while self._queue:
            yield self._queue.pop(0)

    def _scan(self, axis: str) -> list[Finding]:
        return AXIS_MODULES[axis].scan(self.repo)

    def run(self) -> Iterator[Event]:
        started = time.time()
        excluded = self.repo.exclude(self.config.exclusions())
        overview = self.repo.overview()
        message = f"Exploration : {overview['files']} fichiers"
        if excluded:
            message += (f" ({len(excluded)} exclus : "
                        + ", ".join(overview["excluded"]["groups"]) + ")")
        yield Event("phase", {"phase": "explore", "message": message})
        yield Event("overview", {"overview": overview})
        if self.llm_ok:
            if self.client is None:
                self.warnings.append("Aucune clé API fournie : audit réalisé par les scanners seuls.")
                self.llm_ok = False
            else:
                try:
                    self.client.check()  # key, provider and model, before any agent starts
                except LLMError as e:
                    self.warnings.append(f"{str(e).rstrip('. ')}. Audit réalisé par les scanners seuls.")
                    self.llm_ok = False
            if not self.llm_ok:
                yield Event("warning", {"message": self.warnings[-1]})

        context = _overview_text(self.repo, overview)
        for axis in self.config.axes:
            yield Event("phase", {"phase": axis, "message": f"{AXES[axis]} : analyse automatique"})
            try:
                found = self._scan(axis)
            except Exception as e:  # a scanner bug must not kill the audit
                found = []
                self.warnings.append(f"Scanner {AXES[axis]} en échec : {e}")
                yield Event("warning", {"message": self.warnings[-1]})
            cands = self.store.add_candidates(axis, found)
            yield Event("candidates", {"axis": axis, "count": len(cands),
                                       "candidates": [{"id": c.id, **c.finding.to_dict()} for c in cands]})
            if self.llm_ok:
                yield Event("phase", {"phase": axis, "message": f"{AXES[axis]} : l'agent explore le dépôt"})
                yield from self._run_agent(axis, context, cands)

        yield Event("phase", {"phase": "report", "message": "Rédaction du rapport"})
        findings = self.store.finalize()
        summary = self._summary(findings) if self.llm_ok else None
        report = build_report(self.name, overview, findings, summary or fallback_summary(findings, self.config.axes),
                              self.notes, self.warnings, self._model_label(),
                              [c for c in self.store.candidates.values() if c.dismissed],
                              time.time() - started, llm_used=self.llm_ok)
        yield Event("report", {"report": report})

    def _model_label(self) -> str | None:
        return f"{self.client.label} · {self.client.model}" if self.client is not None else None

    def _run_agent(self, axis: str, context: str, cands) -> Iterator[Event]:
        agent = AxisAgent(axis, self.repo, self.store, self._emit)
        loop = ReactLoop(self.client, agent.tools(), max_steps=self.config.max_steps,
                         max_observation_chars=self.config.max_observation_chars, answer_check=agent.check_answer)
        task = (f"You have {self.config.max_steps} steps.\n\n"
                f"{context}\n\nScanner candidates for your axis ({len(cands)}):\n{_compact_candidates(cands)}\n\n"
                "Begin the audit.")
        try:
            for step in loop.run(_system(axis), task):
                yield from self._drain()
                yield Event("step", {"axis": axis, "number": step.number, "thought": step.thought,
                                     "action": step.action, "input": _readable(step.input)[:400],
                                     "observation": (step.observation or "")[:600], "failed": step.failed})
            yield from self._drain()
            if loop.answered:
                self.notes[axis] = loop.steps[-1].input
                false = agent.claimed_dismissals(self.notes[axis])
                if false:   # still wrong after the refusals: say so rather than repeat it
                    self.notes[axis] += (f" (À vérifier : l'agent dit avoir écarté {', '.join(false)}, mais ces "
                                         "alertes sont restées dans le rapport.)")
            elif loop.stuck:
                self.notes[axis] = "Agent arrêté : il répétait la même action en boucle."
            else:
                self.notes[axis] = "Budget d'étapes atteint avant la fin de l'exploration."
        except (ReactError, LLMError) as e:
            yield from self._drain()
            self.warnings.append(f"Agent {AXES[axis]} interrompu : {e}")
            yield Event("warning", {"message": self.warnings[-1]})
            if isinstance(e, LLMError):
                self.llm_ok = False  # same key and provider for every axis: don't fail three times
        yield Event("agent_done", {"axis": axis, "reported": agent.reported, "dismissed": agent.dismissed,
                                   "steps": len(loop.steps), "summary": self.notes.get(axis, "")})

    def _summary(self, findings: list[Finding]) -> str | None:
        if not findings:
            return None
        lines = [f"- [{f.axis}/{f.severity}] {f.title} ({f.location})" for f in findings[:80]]
        prompt = ("Voici les problèmes trouvés par l'audit d'un dépôt de code (axe/sévérité, titre, emplacement) :\n"
                  + "\n".join(lines) +
                  "\n\nÉcris en français une synthèse exécutive de 4 à 6 phrases pour l'équipe : état général, "
                  "les risques les plus urgents, et les trois actions prioritaires. Pas de titre, pas de liste.")
        try:
            text = self.client.chat([{"role": "user", "content": prompt}])
            return text.strip() or None
        except LLMError as e:
            self.warnings.append(f"Synthèse non générée : {e}")
            return None
