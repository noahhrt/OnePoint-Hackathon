"""Tools the agents use to explore the repository by themselves: list, read, search."""
from __future__ import annotations

import fnmatch
import re
from collections import defaultdict

from auditor.react.tools import Tool
from auditor.repo import Repo, RepoError, human_size

MAX_READ_LINES = 150
MAX_MATCHES = 40


def list_files(repo: Repo, text: str) -> str:
    """Files under a folder, with sizes. Deep trees are summarised per sub-folder."""
    try:
        base = repo.resolve(text or ".")
    except RepoError as e:
        return f"Error: {e}"
    prefix = base.relative_to(repo.root).as_posix()
    prefix = "" if prefix == "." else prefix + "/"
    inside = [f for f in repo.files if f.path.startswith(prefix)]
    if not inside:
        return f"No file under '{text or '.'}'."
    direct, folders = [], defaultdict(lambda: [0, 0])
    for f in inside:
        rest = f.path[len(prefix):]
        if "/" in rest:
            sub = rest.split("/", 1)[0]
            folders[sub][0] += 1
            folders[sub][1] += f.size
        else:
            direct.append(f"{rest}  ({human_size(f.size)})")
    lines = [f"{name}/  ({n} files, {human_size(size)})" for name, (n, size) in sorted(folders.items())]
    lines += direct[:120]
    if len(direct) > 120:
        lines.append(f"… and {len(direct) - 120} more files")
    return f"Contents of '{prefix or '.'}':\n" + "\n".join(lines)


RANGE = re.compile(r"^(?P<path>.+?)(?::(?P<start>\d+)(?:-(?P<end>\d+))?)?$")


def read_file(repo: Repo, text: str) -> str:
    """Numbered lines of a file. Input 'path' or 'path:start-end'."""
    m = RANGE.match(text.strip())
    if not m:
        return "Error: give a path, e.g. 'src/index.html' or 'src/app.js:40-90'."
    path = m["path"].strip()
    try:
        target = repo.resolve(path)
    except RepoError as e:
        return f"Error: {e}"
    if not target.is_file():
        return f"Error: '{path}' is not a file. Use list_files to see what exists."
    if target.stat().st_size > 2_000_000:
        return f"Error: '{path}' is too large to read ({human_size(target.stat().st_size)})."
    raw = target.read_bytes()
    if b"\0" in raw[:4096]:
        return f"'{path}' is a binary file ({human_size(len(raw))})."
    lines = raw.decode("utf-8", errors="replace").splitlines()
    start = max(1, int(m["start"] or 1))
    end = int(m["end"] or start + MAX_READ_LINES - 1)
    end = min(end, len(lines), start + MAX_READ_LINES - 1)
    if start > len(lines):
        return f"'{path}' has only {len(lines)} lines."
    body = "\n".join(f"{n:>5} | {lines[n - 1][:300]}" for n in range(start, end + 1))
    more = f"\n(lines {start}-{end} of {len(lines)}; read further with '{path}:{end + 1}-{end + MAX_READ_LINES}')" \
        if end < len(lines) else ""
    return f"{path} (lines {start}-{end} of {len(lines)}):\n{body}{more}"


def search_code(repo: Repo, text: str) -> str:
    """Regex search. Input 'regex' or 'regex @ glob' (e.g. 'innerHTML @ *.js')."""
    pattern, _, glob = text.partition(" @ ")
    pattern = pattern.strip()
    if not pattern:
        return "Error: give a regular expression, optionally followed by ' @ <glob>'."
    try:
        rx = re.compile(pattern, re.I)
    except re.error as e:
        rx = re.compile(re.escape(pattern), re.I)  # small models often forget to escape
    glob = glob.strip()
    hits = []
    for f, content in repo.text_files():
        if glob and not (fnmatch.fnmatch(f.path, glob) or fnmatch.fnmatch(f.path.rsplit("/", 1)[-1], glob)):
            continue
        for n, line in enumerate(content.splitlines(), start=1):
            if len(line) > 2000:
                continue
            if rx.search(line):
                hits.append(f"{f.path}:{n}: {line.strip()[:200]}")
                if len(hits) >= MAX_MATCHES:
                    return "\n".join(hits) + f"\n(stopped at {MAX_MATCHES} matches: narrow the search)"
    return "\n".join(hits) if hits else f"No match for /{pattern}/" + (f" in {glob}" if glob else "") + "."


def repo_tools(repo: Repo) -> list[Tool]:
    return [
        Tool("list_files", "List files and sub-folders (with sizes) under a folder of the repository. "
             "Input: a folder path, or '.' for the root.", lambda t: list_files(repo, t)),
        Tool("read_file", "Read a file with line numbers (150 lines at a time). Input: 'path' or "
             "'path:start-end', e.g. 'src/app.js:40-120'.", lambda t: read_file(repo, t)),
        Tool("search_code", "Search all text files with a regular expression (case-insensitive). "
             "Input: 'regex' or 'regex @ glob', e.g. 'innerHTML|eval\\( @ *.js'.", lambda t: search_code(repo, t)),
    ]
