"""Helpers shared by the axis scanners (standard library only).

    for f, content in iter_text_files(repo, {".html", ".htm"}):
        for line, text in find_lines(content, r"<img\\b(?![^>]*\\balt=)"):
            found.append(make_finding("accessibility", "img-alt", "major", "Image sans alt",
                                      f, line, text, "…", "…"))
"""
from __future__ import annotations

import re
from typing import Iterable, Iterator, Pattern

from auditor.findings import Finding
from auditor.repo import Repo, RepoFile, line_of

MAX_EVIDENCE = 160


def iter_text_files(repo: Repo, exts: Iterable[str] | None = None) -> Iterator[tuple[RepoFile, str]]:
    """(file, content) for the repository's readable text files with one of these extensions.

    Extensions are matched case-insensitively, with or without the leading dot ("js" == ".JS").
    None means every text file. Minified files and lock files are skipped (see Repo.text_files).
    """
    wanted = None
    if exts is not None:
        if isinstance(exts, str):
            exts = [exts]
        wanted = {e.lower() if e.startswith(".") else "." + e.lower() for e in exts}
    yield from repo.text_files(wanted)


def find_lines(content: str, regex: str | Pattern[str], flags: int = 0) -> Iterator[tuple[int, str]]:
    """(line number, full line) where the regex matches, searched over the whole content.

    The search runs on the file, not line by line, so a match may span several lines (a tag
    whose attributes are on the next lines): the line given is the one where the match starts.
    Each line is yielded once, even if several matches start on it. `flags` only applies to
    a string regex.
    """
    rx = re.compile(regex, flags) if isinstance(regex, str) else regex
    lines = content.splitlines()
    seen: set[int] = set()
    for m in rx.finditer(content):
        n = line_of(content, m.start())
        if n in seen:
            continue
        seen.add(n)
        yield n, lines[n - 1] if n <= len(lines) else ""


def evidence(line_text: str | None) -> str | None:
    """The offending line with whitespace collapsed, at most MAX_EVIDENCE characters."""
    text = " ".join((line_text or "").split())
    if not text:
        return None
    return text if len(text) <= MAX_EVIDENCE else text[:MAX_EVIDENCE - 1] + "…"


def make_finding(axis: str, rule: str, severity: str, title: str, file: RepoFile | str | None,
                 line: int | None, line_text: str | None, description: str, fix: str) -> Finding:
    """A scanner Finding (source="scanner") with a clean evidence line."""
    path = file.path if isinstance(file, RepoFile) else file
    return Finding(axis, severity, title, path, line, description.strip(), fix.strip(),
                   rule=rule, source="scanner", evidence=evidence(line_text))


def call_args(content: str, open_paren: int, limit: int = 800) -> list[str]:
    """Top-level arguments of the call whose '(' is at open_paren (strings and brackets respected)."""
    args, depth, quote, start, i = [], 0, None, open_paren + 1, open_paren + 1
    stop = min(len(content), open_paren + limit)
    while i < stop:
        c = content[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == quote:
                quote = None
        elif c in "\"'`":
            quote = c
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif c == "," and depth == 0:
            args.append(content[start:i].strip())
            start = i + 1
        i += 1
    args.append(content[start:i].strip())
    return [a for a in args if a]
