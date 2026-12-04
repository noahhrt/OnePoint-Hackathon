"""Helpers shared by the axis scanners (standard library only).

    for f, content in iter_text_files(repo, {".html", ".htm"}):
        for line, text in find_lines(content, r"<img\\b(?![^>]*\\balt=)"):
            found.append(make_finding("accessibility", "img-alt", "major", "Image sans alt",
                                      f, line, text, "…", "…"))
"""
from __future__ import annotations

import re
from functools import lru_cache
from typing import Iterable, Iterator, Pattern

from auditor.findings import Finding
from auditor.repo import Repo, RepoFile, line_of

MAX_EVIDENCE = 160


def iter_text_files(repo: Repo, exts: Iterable[str] | None = None,
                    include_excluded: bool = False) -> Iterator[tuple[RepoFile, str]]:
    """(file, content) for the repository's readable text files with one of these extensions.

    Extensions are matched case-insensitively, with or without the leading dot ("js" == ".JS").
    None means every text file. Minified files and lock files are skipped (see Repo.text_files).
    Files excluded from the audit (tests, examples) are skipped unless include_excluded.
    """
    wanted = None
    if exts is not None:
        if isinstance(exts, str):
            exts = [exts]
        wanted = {e.lower() if e.startswith(".") else "." + e.lower() for e in exts}
    yield from repo.text_files(wanted, include_excluded)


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


# --- code views: comments, docstrings and strings blanked, offsets and lines unchanged ----------

# .vue, .svelte, .astro and .php mix HTML and code (an apostrophe in a text is not a string): left as is.
C_LIKE_EXTS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".java", ".kt", ".cs", ".go", ".rs", ".c", ".h",
               ".cpp", ".hpp"}
_JS_REGEX_EXTS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"}
HASH_COMMENT_EXTS = {".py", ".rb"}
_PY_STRING = re.compile(r"(?i)(rb|br|fr|rf|r|b|f|u)?('''|\"\"\"|'|\")")
_REST_OF_LINE_EMPTY = re.compile(r"[ \t]*(?:#[^\n]*)?(?:\n|$)")
_REGEX_BEFORE = set("(,=:[!&|?{};+-*%<>~^")
_REGEX_KEYWORDS = ("return", "typeof", "case", "do", "else", "in", "of", "void", "yield", "await")


def _py_spans(content: str, docstrings: bool) -> list[tuple[str, int, int, int, int]]:
    """(kind, start, end, inner_start, inner_end) for comments, docstrings ("comment") and strings."""
    spans, i, n, depth, line_start = [], 0, len(content), 0, True
    while i < n:
        c = content[i]
        if c == "#":
            j = content.find("\n", i)
            j = n if j < 0 else j
            spans.append(("comment", i, j, i, j))
            i = j
            continue
        m = _PY_STRING.match(content, i) if (c in "'\"" or c.isalpha()) else None
        if m and (i == 0 or not (content[i - 1].isalnum() or content[i - 1] == "_")):
            q = m.group(2)
            j = m.end()
            while j < n:
                if content[j] == "\\":
                    j += 2
                    continue
                if content.startswith(q, j) or (len(q) == 1 and content[j] == "\n"):
                    break
                j += 1
            end = min(j + (len(q) if content.startswith(q, j) else 0), n)
            doc = (docstrings and len(q) == 3 and depth == 0 and line_start
                   and _REST_OF_LINE_EMPTY.match(content, end) is not None)
            spans.append(("comment" if doc else "string", i, end, m.end(), min(j, n)))
            i, line_start = end, False
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth = max(0, depth - 1)
        if c == "\n":
            line_start = True
        elif not c.isspace():
            line_start = False
        i += 1
    return spans


def _c_spans(content: str, regex: bool) -> list[tuple[str, int, int, int, int]]:
    spans, i, n, last = [], 0, len(content), ""
    while i < n:
        c, nxt = content[i], content[i + 1:i + 2]
        if c == "/" and nxt == "/":
            j = content.find("\n", i)
            j = n if j < 0 else j
            spans.append(("comment", i, j, i, j))
            i = j
            continue
        if c == "/" and nxt == "*":
            j = content.find("*/", i + 2)
            j = n if j < 0 else j + 2
            spans.append(("comment", i, j, i, j))
            i = j
            continue
        before = content[max(0, i - 12):i].rstrip()
        if c in "'\"`" or (c == "/" and regex and (last == "" or last in _REGEX_BEFORE
                                                    or before.endswith(_REGEX_KEYWORDS))):
            j, in_class = i + 1, False
            while j < n:
                d = content[j]
                if d == "\\":
                    j += 2
                    continue
                if c == "/":
                    if d == "[":
                        in_class = True
                    elif d == "]":
                        in_class = False
                    elif d == "/" and not in_class:
                        break
                elif d == c:
                    break
                if d == "\n" and c != "`":
                    break
                j += 1
            end = min(j + 1, n) if j < n and content[j] != "\n" else j
            spans.append(("string", i, end, i + 1, min(j, n)))
            i, last = end, "x"
            continue
        if not c.isspace():
            last = c
        i += 1
    return spans


def _blank(chars: list[str], start: int, end: int) -> None:
    for k in range(start, end):
        if chars[k] != "\n":
            chars[k] = " "


@lru_cache(maxsize=512)
def code_views(content: str, ext: str) -> tuple[str, str]:
    """(no_comments, code_only), same length and lines as `content`.

    no_comments: comments (and Python docstrings) replaced by spaces; strings kept, since SQL, URLs
    and secrets live in them. code_only: string contents blanked too (quotes kept), to find real
    calls (eval, find, setInterval…) and not their mention in a string or a regular expression.
    Other languages are returned unchanged."""
    ext = ext.lower()
    if ext in HASH_COMMENT_EXTS:
        spans = _py_spans(content, docstrings=ext == ".py")
    elif ext in C_LIKE_EXTS:
        spans = _c_spans(content, regex=ext in _JS_REGEX_EXTS)
    else:
        return content, content
    no_comments, code_only = list(content), list(content)
    for kind, start, end, inner_start, inner_end in spans:
        if kind == "comment":
            _blank(no_comments, start, end)
            _blank(code_only, start, end)
        else:
            _blank(code_only, inner_start, inner_end)
    return "".join(no_comments), "".join(code_only)


def string_at(content: str, ext: str, offset: int) -> str | None:
    """Text of the string literal that contains `offset`, or None if it is in code."""
    ext = ext.lower()
    spans = (_py_spans(content, ext == ".py") if ext in HASH_COMMENT_EXTS
             else _c_spans(content, ext in _JS_REGEX_EXTS) if ext in C_LIKE_EXTS else [])
    for kind, start, end, inner_start, inner_end in spans:
        if kind == "string" and inner_start <= offset < inner_end:
            return content[inner_start:inner_end]
    return None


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
