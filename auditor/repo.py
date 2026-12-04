"""The repository under audit: getting it (zip or git URL), walking it, describing it.

The uploaded code is untrusted: it is only ever read, never executed or installed.
Zip extraction refuses absolute paths, '..' segments and symlinks ("zip slip"), and
caps the number of files and the total size.
"""
from __future__ import annotations

import fnmatch
import os
import re
import shutil
import stat
import subprocess
import zipfile
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

IGNORED_DIRS = {
    ".git", "node_modules", "bower_components", "vendor", "dist", "build", "out", ".next",
    ".nuxt", ".svelte-kit", "coverage", "__pycache__", ".venv", "venv", "env", ".tox",
    ".mypy_cache", ".pytest_cache", ".idea", ".vscode", "target", ".gradle", ".cache",
}
TEXT_EXTENSIONS = {
    ".html", ".htm", ".jsx", ".tsx", ".js", ".mjs", ".cjs", ".ts", ".vue", ".svelte", ".astro",
    ".css", ".scss", ".sass", ".less", ".php", ".py", ".rb", ".go", ".java", ".kt", ".cs",
    ".rs", ".c", ".h", ".cpp", ".hpp", ".sh", ".bash", ".zsh", ".ps1", ".sql", ".json",
    ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".env", ".xml", ".md", ".txt", ".csv", ".tsv",
    ".twig", ".hbs", ".ejs", ".erb", ".jinja", ".j2", ".njk", ".properties", ".gradle", ".tf",
}
TEXT_NAMES = {"dockerfile", "makefile", "procfile", ".env", ".htaccess", "nginx.conf",
              ".npmrc", ".gitignore", ".dockerignore", "gemfile", "requirements.txt"}
# Not audited by default: tests, fixtures and examples are often wrong on purpose (a vulnerable demo,
# a test of the rule itself), and they would bury the application's real problems.
DEFAULT_EXCLUDE = (
    "tests/", "test/", "__tests__/", "spec/", "specs/", "fixtures/", "__fixtures__/", "__mocks__/", "testdata/",
    "e2e/", "cypress/", "samples/", "examples/", "example/",
    "test_*.py", "*_test.py", "conftest.py", "*.test.*", "*.spec.*", "*_test.go",
)
MAX_TEXT_BYTES = 1_000_000  # files bigger than this aren't read as text

MAX_ZIP_FILES = 20_000
MAX_ZIP_BYTES = 300 * 1024 * 1024


class RepoError(Exception):
    """Could not get or read the repository. The message is ready to show."""


def extract_zip(archive: Path, dest: Path) -> Path:
    """Extract safely; return the repository root (the single top folder if there is one)."""
    dest.mkdir(parents=True, exist_ok=True)
    root = dest.resolve()
    try:
        zf = zipfile.ZipFile(archive)
    except zipfile.BadZipFile as e:
        raise RepoError("Ce fichier n'est pas une archive zip valide.") from e
    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_ZIP_FILES:
            raise RepoError(f"Archive trop grande ({len(infos)} fichiers, max {MAX_ZIP_FILES}).")
        if sum(i.file_size for i in infos) > MAX_ZIP_BYTES:
            raise RepoError(f"Archive trop grande une fois décompressée (max {MAX_ZIP_BYTES // 2**20} Mo).")
        for info in infos:
            name = PurePosixPath(info.filename.replace("\\", "/"))
            if name.is_absolute() or ".." in name.parts or (name.parts and ":" in name.parts[0]):
                raise RepoError(f"Chemin dangereux dans l'archive : {info.filename}")
            mode = info.external_attr >> 16
            if stat.S_ISLNK(mode):
                continue  # never create symlinks from an upload
            target = (root / name).resolve()
            if not target.is_relative_to(root):
                raise RepoError(f"Chemin dangereux dans l'archive : {info.filename}")
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out)
    entries = [p for p in root.iterdir() if p.name not in {"__MACOSX", ".DS_Store"}]
    if len(entries) == 1 and entries[0].is_dir():
        return entries[0]
    return root


GIT_URL = re.compile(r"^https://[\w.-]+(:\d+)?/[\w./~%+-]+?(\.git)?/?$")


def clone(url: str, dest: Path, timeout: int = 120) -> Path:
    """Shallow clone of a public HTTPS repository. No hooks, no submodules, no LFS."""
    url = url.strip()
    if not GIT_URL.match(url):
        raise RepoError("URL Git invalide : utilisez une URL https://, par ex. https://github.com/org/projet")
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1"}
    try:
        subprocess.run(
            ["git", "-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=never",
             "clone", "--depth", "1", "--no-tags", "--single-branch", "--", url, str(dest)],
            check=True, capture_output=True, text=True, timeout=timeout, env=env,
        )
    except FileNotFoundError as e:
        raise RepoError("git n'est pas installé sur le serveur.") from e
    except subprocess.TimeoutExpired as e:
        raise RepoError("Le clonage a pris trop de temps.") from e
    except subprocess.CalledProcessError as e:
        raise RepoError(f"Échec du clonage : {(e.stderr or '').strip()[-300:]}") from e
    return dest


@dataclass
class RepoFile:
    path: str   # relative, POSIX style
    size: int
    ext: str


def excluded_by(path: str, patterns) -> str | None:
    """The group a path is excluded by ('samples/', 'tests/unit/', '*.test.*'), or None.

    'name/' excludes a directory with that name at any depth ('a/b/' a path prefix); other
    patterns are shell globs on the file name, or on the whole path if they contain a '/'."""
    parts = path.split("/")
    for pattern in patterns:
        if pattern.endswith("/"):
            name = pattern.strip("/")
            if "/" in name:
                if path.startswith(name + "/"):
                    return name + "/"
            elif name in parts[:-1]:
                return "/".join(parts[:parts.index(name) + 1]) + "/"
        elif fnmatch.fnmatch(path if "/" in pattern else parts[-1], pattern):
            return pattern
    return None


@dataclass
class Repo:
    root: Path
    files: list[RepoFile] = field(default_factory=list)
    excluded: list[RepoFile] = field(default_factory=list)       # left out of the audit (exclude())
    excluded_groups: dict[str, int] = field(default_factory=dict)  # 'samples/' -> number of files

    @classmethod
    def load(cls, root: Path) -> "Repo":
        root = root.resolve()
        if not root.is_dir():
            raise RepoError(f"{root} n'est pas un dossier.")
        repo = cls(root)
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS)
            for name in sorted(filenames):
                full = Path(dirpath) / name
                if full.is_symlink():
                    continue
                try:
                    size = full.stat().st_size
                except OSError:
                    continue
                rel = full.relative_to(root).as_posix()
                repo.files.append(RepoFile(rel, size, full.suffix.lower()))
        return repo

    # --- access -----------------------------------------------------------------

    def resolve(self, rel: str) -> Path:
        """Path inside the repo, or RepoError: agents can't read outside it."""
        rel = clean_path(rel)
        target = (self.root / rel).resolve()
        if not target.is_relative_to(self.root):
            raise RepoError(f"'{rel}' est en dehors du dépôt.")
        return target

    def exclude(self, patterns) -> list[RepoFile]:
        """Leave the matching files out of the audit (scanners, list_files, search_code).

        If every file would go (the repository *is* an example), nothing is excluded."""
        keep, out, groups = [], [], {}
        for f in self.files:
            group = excluded_by(f.path, patterns)
            if group:
                out.append(f)
                groups[group] = groups.get(group, 0) + 1
            else:
                keep.append(f)
        if not out or not keep:
            return []
        self.files, self.excluded = keep, self.excluded + out
        for g, n in groups.items():
            self.excluded_groups[g] = self.excluded_groups.get(g, 0) + n
        return out

    def is_excluded(self, rel: str) -> bool:
        rel = clean_path(rel)
        return any(f.path == rel for f in self.excluded)

    def is_text(self, f: RepoFile) -> bool:
        name = PurePosixPath(f.path).name.lower()
        return f.size <= MAX_TEXT_BYTES and (f.ext in TEXT_EXTENSIONS or name in TEXT_NAMES
                                             or name.startswith(".env"))

    def read_text(self, rel: str) -> str:
        return self.resolve(rel).read_text(encoding="utf-8", errors="replace")

    def text_files(self, extensions: set[str] | None = None, include_excluded: bool = False):
        """Yield (RepoFile, content) for readable text files, optionally filtered by extension.
        include_excluded: the excluded files too (to know what the tests import, for instance)."""
        for f in (self.files + self.excluded if include_excluded else self.files):
            if not self.is_text(f) or (extensions is not None and f.ext not in extensions):
                continue
            if f.path.endswith((".min.js", ".min.css")) or f.path.endswith(("package-lock.json", "yarn.lock", "pnpm-lock.yaml")):
                continue
            try:
                yield f, self.read_text(f.path)
            except OSError:
                continue

    def find(self, name: str) -> list[RepoFile]:
        return [f for f in self.files if PurePosixPath(f.path).name == name]

    # --- overview ---------------------------------------------------------------

    def overview(self) -> dict:
        exts = Counter(f.ext or "(none)" for f in self.files)
        manifests = [f.path for f in self.files if PurePosixPath(f.path).name in {
            "package.json", "requirements.txt", "pyproject.toml", "Pipfile", "composer.json",
            "Gemfile", "go.mod", "pom.xml", "build.gradle", "Cargo.toml", "Dockerfile",
            "docker-compose.yml", "docker-compose.yaml"}]
        return {
            "files": len(self.files),
            "bytes": sum(f.size for f in self.files),
            "extensions": dict(exts.most_common(12)),
            "manifests": manifests,
            "top_level": sorted({f.path.split("/")[0] + ("/" if "/" in f.path else "") for f in self.files})[:40],
            "excluded": {"files": len(self.excluded),
                         "groups": dict(sorted(self.excluded_groups.items(), key=lambda kv: -kv[1])[:12])},
        }


def clean_path(rel: str) -> str:
    """'./src/a.js' -> 'src/a.js', '.' -> '', '.env' stays '.env'."""
    rel = rel.strip().strip("'\"`").replace("\\", "/")
    while rel.startswith("./"):
        rel = rel[2:]
    return "" if rel in {".", "/"} else rel


def human_size(n: int) -> str:
    for unit in ("o", "Ko", "Mo", "Go"):
        if n < 1024 or unit == "Go":
            return f"{n:.0f} {unit}" if unit == "o" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n} o"


def line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1
