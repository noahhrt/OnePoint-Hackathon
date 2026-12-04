"""Findings: what the report is made of.

Two sources:
  - "agent":   reported by an LLM agent with the report_finding tool;
  - "scanner": a deterministic check flagged it and the agent did not dismiss it.
"""
from __future__ import annotations

import threading
from dataclasses import asdict, dataclass, field

AXES = {
    "accessibility": "Accessibilité",
    "security": "Sécurité",
    "green": "Green IT",
    "privacy": "Vie privée / RGPD",
}
# Candidate ids are prefixed with the first letter of the axis (S1, A2, G3, P4): it must stay unique.
assert len({a[0] for a in AXES}) == len(AXES), "two axes share the first letter of their id"
SEVERITIES = ("critical", "major", "minor")
SEVERITY_LABELS = {"critical": "Critique", "major": "Majeure", "minor": "Mineure"}


@dataclass
class Finding:
    axis: str
    severity: str
    title: str
    file: str | None = None
    line: int | None = None
    description: str = ""
    fix: str = ""
    rule: str | None = None       # scanner rule id, when it comes from a scanner
    source: str = "agent"         # "agent" | "scanner"
    evidence: str | None = None   # the offending line, trimmed
    id: str = ""

    def __post_init__(self):
        if self.axis not in AXES:
            raise ValueError(f"unknown axis '{self.axis}' (expected: {', '.join(AXES)})")
        self.severity = normalize_severity(self.severity)
        self.title = self.title.strip()
        if not self.title:
            raise ValueError("a finding needs a title")
        if self.line is not None:
            self.line = int(self.line)
            if self.line < 1:
                self.line = None

    @property
    def location(self) -> str:
        if not self.file:
            return "(dépôt)"
        return f"{self.file}:{self.line}" if self.line else self.file

    def to_dict(self) -> dict:
        return asdict(self)


_SEVERITY_ALIASES = {
    "critical": "critical", "critique": "critical", "high": "critical", "blocker": "critical",
    "major": "major", "majeure": "major", "majeur": "major", "medium": "major", "moderate": "major",
    "minor": "minor", "mineure": "minor", "mineur": "minor", "low": "minor", "info": "minor",
}


def normalize_severity(value: str) -> str:
    sev = _SEVERITY_ALIASES.get(str(value).strip().lower())
    if sev is None:
        raise ValueError(f"unknown severity '{value}' (expected: critical, major, minor)")
    return sev


@dataclass
class Candidate:
    """A scanner hit waiting for the agent's triage."""
    id: str
    finding: Finding
    dismissed: str | None = None  # reason, once the agent dismissed it


@dataclass
class FindingStore:
    """Thread-safe collection of findings and candidates for one audit."""
    findings: list[Finding] = field(default_factory=list)
    candidates: dict[str, Candidate] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def add_candidates(self, axis: str, found: list[Finding]) -> list[Candidate]:
        prefix = axis[0].upper()
        added = []
        with self._lock:
            n = sum(1 for c in self.candidates if c.startswith(prefix))
            for f in found:
                if any(self._same(f, c.finding) for c in self.candidates.values()):
                    continue
                n += 1
                cand = Candidate(f"{prefix}{n}", f)
                self.candidates[cand.id] = cand
                added.append(cand)
        return added

    def add(self, finding: Finding) -> bool:
        """False if an equivalent finding is already there."""
        with self._lock:
            if any(self._same(finding, f) for f in self.findings):
                return False
            finding.id = f"F{len(self.findings) + 1}"
            self.findings.append(finding)
            return True

    def dismiss(self, cand_id: str, reason: str) -> Candidate:
        with self._lock:
            cand = self.candidates.get(cand_id.strip().upper())
            if cand is None:
                raise KeyError(cand_id)
            cand.dismissed = reason or "(no reason given)"
            return cand

    def finalize(self) -> list[Finding]:
        """Promote every candidate the agents did not dismiss, then sort."""
        for cand in list(self.candidates.values()):
            if cand.dismissed is None:
                self.add(cand.finding)
        order = {s: i for i, s in enumerate(SEVERITIES)}
        axes = list(AXES)
        self.findings.sort(key=lambda f: (axes.index(f.axis), order[f.severity], f.file or "", f.line or 0))
        for i, f in enumerate(self.findings, start=1):
            f.id = f"F{i}"
        return self.findings

    @staticmethod
    def _same(a: Finding, b: Finding) -> bool:
        if a.axis != b.axis or a.file != b.file:
            return False
        if a.rule and a.rule == b.rule:
            return a.line == b.line
        if a.line is None and b.line is None and a.file and not (a.rule and b.rule):
            return True   # two whole-file findings (an image, a manifest…) from a scanner and an agent
        return a.line is not None and a.line == b.line and a.title.lower() == b.title.lower()
