"""Axe : Sécurité.

Règles déterministes (identifiants stables, repris dans le rapport) :
  SEC-SECRET  secrets commités : fichiers .env, clés AWS, clés privées, chaînes de connexion,
              affectations de mots de passe / jetons / clés d'API ; une clé Google (AIza…) dans du code
              exécuté par le navigateur est « majeure » : elle est publique par nature, il faut la restreindre
  SEC-SQLI    requête SQL construite par f-string, concaténation, % ou ${} passée à execute/query/raw
  SEC-CMDI    os.system, os.popen, subprocess(shell=True), child_process.exec, eval/exec d'une variable
  SEC-XSS     innerHTML & co. avec une valeur non littérale, dangerouslySetInnerHTML, v-html,
              HTML construit par f-string dans une route Python
  SEC-DEBUG   mode debug, écoute sur 0.0.0.0, CORS ouvert à tous
  SEC-HTTP    URL http:// (hors machine locale) dans du code qui fait des requêtes
  SEC-RANDOM  Math.random() / random.* pour un jeton, un secret, une session ou un mot de passe
  SEC-DEPS    dépendances à CVE connue ou abandonnées (table hors ligne), versions non fixées

Tout est hors ligne : aucune requête réseau, aucun code du dépôt n'est exécuté.
"""
from __future__ import annotations

import json
import re
from pathlib import PurePosixPath

from auditor.axes._common import call_args, code_views, find_lines, iter_text_files, make_finding
from auditor.findings import Finding
from auditor.repo import Repo, RepoFile

LABEL = "Sécurité"

MISSION = """\
You are an application security auditor (OWASP Top 10). Look for:
- secrets committed in the code: API keys, passwords, tokens, private keys, connection strings, \
and committed .env files (.env.example with placeholders is fine);
- vulnerable or abandoned dependencies, and versions that are not pinned;
- user input used without validation: request.args / request.form / request.json / req.query / \
req.body / req.params / location / URLSearchParams / form fields;
- injections where that input ends up: SQL built by string formatting, shell commands \
(os.system, subprocess with shell=True, child_process.exec, eval), XSS (innerHTML, \
document.write, HTML built by string formatting, templates marked safe), path traversal \
(a user-supplied name passed to open(), send_file, fs.readFile, path.join);
- permissive configuration: debug mode in production, CORS allowing "*", server listening on \
0.0.0.0, missing authentication on sensitive routes, weak cookie or session settings;
- non-cryptographic randomness (Math.random, random.*) for tokens, session ids or passwords;
- plain HTTP (http://) for API calls or resources, outside localhost.
Where to look: .env and config files, dependency manifests (package.json, requirements.txt, \
pyproject.toml), server entry points, routes and controllers, every place that reads request \
data or the URL, and front-end code that writes into the DOM. Follow a user input from where it \
is read to where it is used: report the line where it becomes dangerous.
Severity on this axis: "critical" = exploitable right now (real secret committed, SQL or command \
injection reachable from a request, XSS, path traversal); "major" = insecure configuration or a \
dependency with a known CVE; "minor" = hardening (pinning, headers, defence in depth).
Out of scope: performance, page weight, energy use and accessibility, even if they are bad.
The fix must be concrete: the parameterised query, the escaping function, the environment \
variable, the safe version to install."""

CODE_EXTS = {".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue", ".svelte", ".php",
             ".rb", ".go", ".java", ".kt", ".cs"}
WEB_EXTS = CODE_EXTS | {".html", ".htm", ".astro", ".ejs", ".hbs", ".twig", ".erb", ".njk"}
CONFIG_EXTS = {".py", ".env", ".ini", ".cfg", ".conf", ".toml", ".yml", ".yaml", ".properties"}


def _f(rule: str, severity: str, title: str, file: RepoFile, line: int, text: str,
       description: str, fix: str) -> Finding:
    return make_finding("security", rule, severity, title, file, line, text, description, fix)


# --- literals and call arguments -------------------------------------------------------------

_LITERAL = re.compile(r"""^\s*[rRbBuU]{0,2}(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\$]|\$(?!\{))*`)""")


def _is_literal(expr: str, end: str = r"\s*(?:[;),]|//.*|#.*)?\s*$") -> bool:
    """True if expr is a single constant string (no f-string, no ${}, no concatenation)."""
    m = _LITERAL.match(expr)
    return bool(m) and re.match(end, expr[m.end():]) is not None


# --- SEC-SECRET -------------------------------------------------------------------------------

ENV_TEMPLATES = {"example", "sample", "template", "dist", "defaults", "default"}

_PLACEHOLDER = re.compile(
    r"xxx|changeme|change[_-]me|your[_-]|<[^>]*>|\$\{|\{\{|%\(|process\.env|os\.environ|getenv|"
    r"example|dummy|placeholder|replace[_-]?me|todo|fixme|\*\*\*|\.\.\.|^(?:password|secret|token|pass)$",
    re.I)

SECRET_PATTERNS = [
    ("aws", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY")),
    ("google", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("conn", re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s:/@\"'<>]+:(?P<value>[^\s@\"'<>/]+)@[^\s\"'<>]+", re.I)),
    ("assign", re.compile(
        r"[\w.-]*(?:secret|password|passwd|pwd|api[_-]?key|apikey|token|access[_-]?key|private[_-]?key)"
        r"[\w-]*[\"']?\s*[:=]\s*[\"'](?P<value>[^\"'\s]{8,})[\"']", re.I)),
]

SECRET_TEXT = {
    "aws": ("Clé d'accès AWS commitée",
            "Une clé d'accès AWS (AKIA…) est écrite en clair. Toute personne qui lit le dépôt ou son "
            "historique peut l'utiliser sur le compte AWS concerné.",
            "Révoquer la clé dans la console IAM, la lire depuis l'environnement "
            "(os.environ[\"AWS_ACCESS_KEY_ID\"]) ou un rôle IAM, et purger l'historique Git."),
    "private_key": ("Clé privée commitée",
                    "Une clé privée est versionnée : quiconque lit le dépôt peut usurper le serveur "
                    "ou l'identité qu'elle protège.",
                    "Retirer le fichier, régénérer la paire de clés, la stocker dans un coffre de "
                    "secrets et ajouter le fichier au .gitignore."),
    "conn": ("Mot de passe dans une chaîne de connexion",
             "Une URL de connexion contient l'identifiant et le mot de passe en clair.",
             "Changer le mot de passe et construire l'URL depuis une variable d'environnement, "
             "par ex. os.environ[\"DATABASE_URL\"]."),
    "google": ("Clé d'API Google commitée",
               "Une clé d'API Google (AIza…) est écrite en clair dans du code serveur. Toute personne qui lit le "
               "dépôt peut l'utiliser, et la facturation des API Google retombe sur le compte du projet.",
               "Révoquer la clé dans la console Google Cloud, en créer une restreinte, la lire depuis "
               "l'environnement (os.environ / process.env) et purger l'historique Git."),
    "google_browser": ("Clé d'API Google non protégée",
                       "Une clé d'API Google (AIza…) est écrite dans du code exécuté par le navigateur. Elle sera "
                       "forcément visible par les visiteurs : ce n'est pas un secret, mais si elle n'est pas "
                       "restreinte, n'importe qui peut la réutiliser sur son propre site, et la facturation des API "
                       "Google retombe sur le compte du projet. Le dépôt ne permet pas de vérifier ces restrictions.",
                       "Dans la console Google Cloud (Identifiants), restreindre la clé aux référents HTTP du site "
                       "(https://mon-site.fr/*) et aux seules API utilisées (ex. Maps JavaScript API), et fixer un "
                       "quota. La déplacer dans un fichier de configuration non versionné reste une bonne pratique."),
    "assign": ("Secret écrit en dur dans le code",
               "Un mot de passe, un jeton ou une clé d'API est écrit en clair. Il est visible par "
               "toute personne ayant accès au dépôt et reste dans l'historique Git.",
               "Révoquer ce secret, le lire depuis l'environnement (os.environ / process.env) ou un "
               "gestionnaire de secrets, et purger l'historique Git."),
}


def _redact(text: str, value: str) -> str:
    """Never copy a full secret into the report."""
    return text.replace(value, value[:4] + "****") if value else text


def _is_env_file(f: RepoFile) -> bool:
    name = PurePosixPath(f.path).name.lower()
    if name != ".env" and not name.startswith(".env."):
        return False
    return not (set(name.split(".")[2:]) & ENV_TEMPLATES)


_BROWSER_EXTS = {".html", ".htm", ".js", ".mjs", ".jsx", ".ts", ".tsx", ".vue", ".svelte"}
_SERVER_JS = re.compile(r"\brequire\(\s*[\"'](?:express|http|https|fs|koa|fastify|pg|mysql2?|mongoose)[\"']|"
                        r"\bfrom\s+[\"'](?:express|koa|fastify|fs|http|node:[\w/]+)[\"']|process\.env|"
                        r"\bapp\.listen\(|module\.exports\b")


def _runs_in_browser(f: RepoFile, content: str) -> bool:
    """Front-end code: a page or a script with no server-side marker (Node modules, process.env…)."""
    if f.ext not in _BROWSER_EXTS:
        return False
    parts = {p.lower() for p in PurePosixPath(f.path).parts[:-1]}
    if parts & {"server", "api", "backend", "routes", "functions", "lambda"}:
        return False
    return f.ext in (".html", ".htm", ".vue", ".svelte") or not _SERVER_JS.search(content)


def scan_secrets(repo: Repo) -> list[Finding]:
    out: list[Finding] = []
    seen: set[tuple[str, int]] = set()
    for f, content in iter_text_files(repo):
        lines = content.splitlines()
        if _is_env_file(f):
            entries = [(n, l) for n, l in enumerate(lines, 1) if re.match(r"\s*(?:export\s+)?\w+\s*=\s*\S", l)]
            if entries:
                n, text = entries[0]
                names = [re.match(r"\s*(?:export\s+)?(\w+)", l)[1] for _, l in entries]
                key, _, value = text.partition("=")
                out.append(_f("SEC-SECRET", "critical", "Fichier .env commité", f, n,
                              _redact(text, value.strip().strip("'\"")),
                              f"Le fichier {f.path} est versionné avec {len(names)} variable(s) "
                              f"({', '.join(names[:8])}{'…' if len(names) > 8 else ''}). Les mots de passe et "
                              "clés qu'il contient sont exposés à toute personne ayant accès au dépôt, "
                              "historique compris.",
                              f"Ajouter {f.path} au .gitignore, le retirer du dépôt (git rm --cached), "
                              "changer tous les secrets qu'il contenait et fournir un .env.example avec des "
                              "valeurs factices."))
                seen.add((f.path, n))
        for kind, rx in SECRET_PATTERNS:
            for m in rx.finditer(content):
                n = content.count("\n", 0, m.start()) + 1
                value = m.groupdict().get("value") or m.group(0)
                if (f.path, n) in seen or (kind in ("conn", "assign") and _PLACEHOLDER.search(value)):
                    continue
                seen.add((f.path, n))
                severity = "critical"
                if kind == "google" and _runs_in_browser(f, content):
                    kind, severity = "google_browser", "major"
                title, desc, fix = SECRET_TEXT[kind]
                out.append(_f("SEC-SECRET", severity, title, f, n, _redact(lines[n - 1], value), desc, fix))
    return out


# --- SEC-SQLI ---------------------------------------------------------------------------------

_SQL = r"(?i:select\b[^\n]*?\bfrom|insert\s+into|update\s+\w+\s+set|delete\s+from|replace\s+into)"
_SQL_UPPER = r"(?:SELECT\b[^\n]*?\bFROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|REPLACE\s+INTO)"
_SQL_CALL = r"\b(?:execute|executemany|executescript|query|raw|mogrify|exec_driver_sql)\s*\(\s*"
SQLI_PATTERNS = [
    re.compile(_SQL_CALL + r"[rRbB]?[fF][\"'](?=[^\n]*" + _SQL + r")[^\n]*\{"),                 # f-string
    re.compile(_SQL_CALL + r"[\"'][^\"'\n]*" + _SQL + r"[^\"'\n]*[\"']\s*(?:\+|%\s*[\w(]|\.format\()"),
    re.compile(_SQL_CALL + r"`[^`]*" + _SQL + r"[^`]*\$\{"),                                     # JS template
    # query built first, then passed: sql = f"SELECT … {x}" / "SELECT …" + x (upper-case SQL only,
    # so that English sentences like "select a file from {dir}" are not taken for queries)
    re.compile(r"=\s*[rRbB]?[fF][\"'](?=[^\n]*" + _SQL_UPPER + r")[^\n]*\{[^}\n]+\}"),
    re.compile(r"=\s*[\"'][^\"'\n]*" + _SQL_UPPER + r"[^\"'\n]*[\"']\s*(?:\+\s*[\w(]|%\s*[\w(]|\.format\()"),
    re.compile(r"=\s*`[^`]*" + _SQL_UPPER + r"[^`]*\$\{"),
]


def scan_sqli(repo: Repo) -> list[Finding]:
    out, seen = [], set()
    for f, content in iter_text_files(repo, CODE_EXTS):
        content = code_views(content, f.ext)[0]   # comments and docstrings don't count
        for rx in SQLI_PATTERNS:
            for n, text in find_lines(content, rx):
                if (f.path, n) in seen:
                    continue
                seen.add((f.path, n))
                out.append(_f("SEC-SQLI", "critical", "Requête SQL construite par concaténation", f, n, text,
                              "La requête SQL est assemblée avec des valeurs insérées dans la chaîne (f-string, "
                              "concaténation, % ou ${}). Si une de ces valeurs vient de l'utilisateur, il peut "
                              "lire, modifier ou supprimer toute la base (injection SQL).",
                              "Utiliser une requête paramétrée : db.execute(\"SELECT * FROM products WHERE id = ?\", "
                              "(pid,)) en Python, db.query(\"… WHERE id = $1\", [id]) en Node."))
    return out


# --- SEC-CMDI ---------------------------------------------------------------------------------

_PY_CMD = re.compile(r"\bos\.(?:system|popen)\s*(\()")
_PY_SUBPROCESS = re.compile(r"\bsubprocess\.(?:run|call|check_call|check_output|Popen|getoutput|getstatusoutput)\s*(\()")
_JS_EXEC = re.compile(r"(?<![\w$])(?:child_process\.|[\w$]+\.)?exec(?:Sync)?\s*(\()")
_EVAL = re.compile(r"(?<![\w.$])(?:eval|exec)\s*(\()(?!\s*\))")


def scan_cmdi(repo: Repo) -> list[Finding]:
    out, seen = [], set()
    for f, content in iter_text_files(repo, CODE_EXTS):
        content, code = code_views(content, f.ext)   # calls are searched in code, not in strings
        checks = []
        if f.ext == ".py":
            checks += [(_PY_CMD, "Commande système lancée via le shell"),
                       (_PY_SUBPROCESS, "subprocess appelé avec shell=True"),
                       (_EVAL, "eval/exec sur une valeur dynamique")]
        else:
            if "child_process" in content:
                checks.append((_JS_EXEC, "Commande lancée avec child_process.exec"))
            if f.ext in {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue", ".svelte", ".php"}:
                checks.append((re.compile(r"(?<![\w.$])eval\s*(\()(?!\s*\))"), "eval sur une valeur dynamique"))
        lines = content.splitlines()
        for rx, title in checks:
            for m in rx.finditer(code):
                n = content.count("\n", 0, m.start()) + 1
                if (f.path, n) in seen or lines[n - 1].lstrip().startswith(("#", "//", "*")):
                    continue
                args = call_args(content, m.start(1))
                if rx is _PY_SUBPROCESS and "getoutput" not in m.group(0) and \
                        not any(re.fullmatch(r"shell\s*=\s*True", a) for a in args):
                    continue  # subprocess without a shell: arguments are not interpreted
                dynamic = not _is_literal(args[0] if args else "", r"\s*$")
                if "eval" in title and not dynamic:
                    continue  # eval("1+1"): odd but not an injection
                seen.add((f.path, n))
                if dynamic:
                    desc = ("La commande exécutée contient une valeur variable. Si elle vient de l'utilisateur, il "
                            "peut ajouter ses propres commandes (; rm -rf …) et prendre la main sur le serveur.")
                else:
                    desc = ("La commande passe par un shell. Elle est constante aujourd'hui, mais le moindre "
                            "paramètre ajouté plus tard ouvrira une injection de commande.")
                out.append(_f("SEC-CMDI", "critical" if dynamic else "major", title, f, n, lines[n - 1], desc,
                              "Passer une liste d'arguments sans shell : subprocess.run([\"tar\", \"czf\", dest, name], "
                              "check=True) en Python, execFile(\"tar\", [\"czf\", dest, name]) en Node, et valider "
                              "la valeur (liste blanche). Ne jamais utiliser eval sur une donnée externe."))
    return out


# --- SEC-XSS ----------------------------------------------------------------------------------

_DOM_SINKS = [
    (re.compile(r"\.(?:innerHTML|outerHTML)\s*\+?=(?!=)\s*(.*)$", re.M), "innerHTML avec une valeur dynamique"),
    (re.compile(r"\.insertAdjacentHTML\s*\(\s*[\"'`][^\"'`]*[\"'`]\s*,\s*(.*)$", re.M),
     "insertAdjacentHTML avec une valeur dynamique"),
    (re.compile(r"\bdocument\.write(?:ln)?\s*\(\s*(.*)$", re.M), "document.write avec une valeur dynamique"),
]
_ALWAYS = [
    (re.compile(r"\bdangerouslySetInnerHTML\s*=", re.M), "dangerouslySetInnerHTML"),
    (re.compile(r"\sv-html\s*=", re.M), "Directive v-html"),
]
_PY_ROUTE = re.compile(r"@\w+\.(?:route|get|post|put|patch|delete)\(|\bHttpResponse\b|\bAPIRouter\b")
_PY_HTML = [
    re.compile(r"\breturn\s+[rRbB]?[fF](\"|')(?=[^\n]*<[a-zA-Z/!])[^\n]*\{[^}\n]+\}"),
    re.compile(r"\breturn\s+[\"'][^\"'\n]*<[a-zA-Z/!][^\"'\n]*[\"']\s*(?:\+|%\s*[\w(]|\.format\()"),
]


def scan_xss(repo: Repo) -> list[Finding]:
    out, seen = [], set()
    desc = ("Une valeur dynamique est insérée comme HTML. Si elle vient de l'URL, d'un formulaire ou de "
            "l'API, un attaquant peut injecter un script qui s'exécute chez la victime (vol de session, "
            "actions à sa place).")
    js_fix = ("Insérer du texte, pas du HTML : element.textContent = valeur. Si du HTML est vraiment "
              "nécessaire, le nettoyer avec DOMPurify.sanitize(valeur).")

    def add(f, n, text, title, fix):
        if (f.path, n) not in seen:
            seen.add((f.path, n))
            out.append(_f("SEC-XSS", "critical", title, f, n, text, desc, fix))

    for f, content in iter_text_files(repo, WEB_EXTS):
        content = code_views(content, f.ext)[0]   # comments and docstrings don't count
        lines = content.splitlines()
        if f.ext != ".py":
            for rx, title in _DOM_SINKS:
                for m in rx.finditer(content):
                    if _is_literal(m.group(1)):
                        continue
                    n = content.count("\n", 0, m.start()) + 1
                    add(f, n, lines[n - 1], title, js_fix)
            for rx, title in _ALWAYS:
                for n, text in find_lines(content, rx):
                    add(f, n, text, title, js_fix)
        elif _PY_ROUTE.search(content):
            for rx in _PY_HTML:
                for n, text in find_lines(content, rx):
                    add(f, n, text, "HTML construit avec une entrée non échappée", (
                        "Rendre un template Jinja (render_template(\"search.html\", q=q), échappement "
                        "automatique) ou échapper la valeur : f\"<h1>{markupsafe.escape(q)}</h1>\"."))
    return out


# --- SEC-DEBUG --------------------------------------------------------------------------------

DEBUG_CHECKS = [
    (re.compile(r"^\s*(?:export\s+)?(?:DEBUG|FLASK_DEBUG|APP_DEBUG)\s*[:=]\s*[\"']?(?:true|1|on|yes)[\"']?\s*(?:#.*)?$",
                re.I | re.M), CONFIG_EXTS, "mode debug activé"),
    (re.compile(r"\.run\s*\([^)\n]*\bdebug\s*=\s*True"), {".py"}, "mode debug activé"),
    (re.compile(r"[\"']0\.0\.0\.0(?::\d+)?[\"']"), CODE_EXTS, "écoute sur 0.0.0.0"),
    (re.compile(r"Access-Control-Allow-Origin[\"']?\s*[,:]\s*[\"']\*[\"']|\borigins?\s*[:=]\s*[\[\s]*[\"']\*[\"']|"
                r"\ballow_origins\s*=\s*\[\s*[\"']\*[\"']|CORS_(?:ORIGIN_)?ALLOW_ALL(?:_ORIGINS)?\s*=\s*True", re.I),
     CODE_EXTS | CONFIG_EXTS, "CORS ouvert à toutes les origines"),
    (re.compile(r"\bcors\(\s*\)|\bCORS\(\s*\w+\s*\)"), CODE_EXTS, "CORS ouvert à toutes les origines"),
]


def scan_debug(repo: Repo) -> list[Finding]:
    out = []
    for f, content in iter_text_files(repo):
        content = code_views(content, f.ext)[0]   # comments and docstrings don't count
        if f.ext not in CODE_EXTS | CONFIG_EXTS and not _is_env_file(f):
            continue
        hits: dict[int, list[str]] = {}
        for rx, exts, label in DEBUG_CHECKS:
            if f.ext not in exts and not (_is_env_file(f) and exts is CONFIG_EXTS):
                continue
            for n, _ in find_lines(content, rx):
                if label not in hits.setdefault(n, []):
                    hits[n].append(label)
        lines = content.splitlines()
        for n, labels in sorted(hits.items()):
            if lines[n - 1].lstrip().startswith(("#", "//")):
                continue
            title = " et ".join(labels)
            out.append(_f("SEC-DEBUG", "major", title[0].upper() + title[1:], f, n, lines[n - 1],
                          "Configuration trop permissive pour la production : le mode debug affiche les traces "
                          "et, avec Flask/Werkzeug, une console qui exécute du code ; l'écoute sur 0.0.0.0 expose "
                          "le service sur toutes les interfaces ; CORS \"*\" laisse n'importe quel site appeler l'API.",
                          "Désactiver le debug hors développement (debug=os.environ.get(\"FLASK_DEBUG\") == \"1\"), "
                          "écouter sur 127.0.0.1 derrière un reverse proxy, et limiter CORS aux origines connues : "
                          "cors({ origin: \"https://shop.example.com\" })."))
    return out


# --- SEC-HTTP ---------------------------------------------------------------------------------

_HTTP_URL = re.compile(r"\bhttp://(?!localhost\b|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1\]|www\.w3\.org|"
                       r"schemas\.|xmlns\.|purl\.org|json-schema\.org)[\w.-]+", re.I)
_REQUEST_API = re.compile(r"\bfetch\s*\(|\baxios\b|XMLHttpRequest|\$\.(?:ajax|get|post|getJSON)\b|\brequests\.|"
                          r"\burllib\b|\bhttpx\b|\baiohttp\b|\bhttps?\.(?:get|request)\s*\(|\bgot\s*\(|"
                          r"\bnew\s+WebSocket\b|\bsuperagent\b|\bHttpClient\b|\bcurl_init\b|\bfile_get_contents\b")


def scan_http(repo: Repo) -> list[Finding]:
    out = []
    for f, content in iter_text_files(repo, CODE_EXTS):
        content = code_views(content, f.ext)[0]   # comments and docstrings don't count
        if not _REQUEST_API.search(content):
            continue
        for n, text in find_lines(content, _HTTP_URL):
            if text.lstrip().startswith(("#", "//", "*", "/*")):
                continue
            out.append(_f("SEC-HTTP", "major", "Requête en HTTP non chiffré", f, n, text,
                          "Les échanges passent en clair : un intermédiaire (Wi-Fi public, proxy) peut lire ou "
                          "modifier les données envoyées (e-mail, jetons, réponses de l'API).",
                          "Utiliser https:// pour tous les appels hors machine locale et activer HSTS côté serveur."))
    return out


# --- SEC-RANDOM -------------------------------------------------------------------------------

_WEAK_RANDOM = re.compile(r"\bMath\.random\s*\(|\brandom\.(?:random|randint|randrange|choice|choices|"
                          r"getrandbits|sample)\s*\(")
_SENSITIVE = re.compile(r"token|secret|session|\bsid\b|passw|pwd|nonce|salt|otp|csrf|api_?key|auth|reset_?code", re.I)


def scan_random(repo: Repo) -> list[Finding]:
    out = []
    for f, content in iter_text_files(repo, CODE_EXTS):
        content = code_views(content, f.ext)[0]   # comments and docstrings don't count
        lines = content.splitlines()
        for n, text in find_lines(content, _WEAK_RANDOM):
            context = [text] + [l for l in lines[max(0, n - 4):n - 1] if re.search(r"\b(?:def|function)\b", l)]
            if not any(_SENSITIVE.search(c) for c in context):
                continue
            out.append(_f("SEC-RANDOM", "major", "Aléatoire prévisible pour un secret", f, n, text,
                          "Math.random() et le module random ne sont pas cryptographiques : leurs valeurs se "
                          "devinent à partir de quelques sorties. Un jeton, un identifiant de session ou un mot "
                          "de passe généré ainsi peut être prédit.",
                          "Utiliser crypto.randomUUID() ou crypto.getRandomValues() côté navigateur/Node, "
                          "secrets.token_urlsafe(32) en Python."))
    return out


# --- SEC-DEPS ---------------------------------------------------------------------------------
# Offline table, NOT exhaustive: a handful of well-known cases so the demo and common stacks are
# covered without network access. Use `npm audit` / `pip-audit` for a real vulnerability database.
# name -> (first safe version or None if abandoned, advisory, replacement / fix)
NPM_ADVISORIES = {
    "lodash": ("4.17.21", "CVE-2021-23337 (injection de commande via template) et CVE-2020-8203 (pollution de prototype)"),
    "moment": ("2.29.4", "CVE-2022-31129 (ReDoS) et CVE-2022-24785 (path traversal)"),
    "express": ("4.17.3", "CVE-2022-24999 (pollution de prototype via qs)"),
    "jquery": ("3.5.0", "CVE-2020-11022 / CVE-2020-11023 (XSS dans htmlPrefilter)"),
    "minimist": ("1.2.6", "CVE-2021-44906 (pollution de prototype)"),
    "node-fetch": ("2.6.7", "CVE-2022-0235 (fuite d'en-têtes vers un autre hôte)"),
    "axios": ("0.21.1", "CVE-2020-28168 (SSRF via redirection)"),
}
NPM_ABANDONED = {
    "request": "paquet déprécié depuis 2020, plus de correctifs de sécurité : utiliser fetch (Node 18+), undici ou axios",
    "node-uuid": "paquet abandonné : utiliser uuid ou crypto.randomUUID()",
}
PYPI_ADVISORIES = {
    "flask": ("1.0", "CVE-2019-1010083 et CVE-2018-1000656 (déni de service)"),
    "requests": ("2.20.0", "CVE-2018-18074 (en-tête Authorization envoyé après redirection)"),
    "pyyaml": ("5.4", "CVE-2020-14343 (exécution de code avec full_load)"),
    "jinja2": ("2.11.3", "CVE-2020-28493 (ReDoS)"),
    "urllib3": ("1.26.5", "CVE-2021-33503 (ReDoS)"),
    "werkzeug": ("2.2.3", "CVE-2023-25577 (déni de service multipart)"),
    "django": ("3.2.25", "nombreuses CVE corrigées après cette version (injections SQL, DoS)"),
}
PYPI_ABANDONED = {
    "pycrypto": "projet abandonné depuis 2013 (CVE-2013-7459, dépassement de tampon) : utiliser pycryptodome ou cryptography",
}


def _version(text: str) -> tuple[int, ...] | None:
    m = re.search(r"\d+(?:\.\d+)*", text)
    return tuple(int(p) for p in m.group(0).split(".")) if m else None


def _older(version: tuple[int, ...], safe: str) -> bool:
    fixed = tuple(int(p) for p in safe.split("."))
    width = max(len(version), len(fixed))
    return version + (0,) * (width - len(version)) < fixed + (0,) * (width - len(fixed))


def _dep_findings(f: RepoFile, n: int, text: str, name: str, spec: str, version, unpinned: bool,
                  advisories: dict, abandoned: dict, install: str) -> list[Finding]:
    key = name.lower()
    if key in abandoned:
        return [_f("SEC-DEPS", "major", f"Dépendance abandonnée : {name}", f, n, text,
                   f"{name} : {abandoned[key].split(' : ')[0]}. Une faille découverte ne sera jamais corrigée.",
                   f"Remplacer {name} : {abandoned[key].split(' : ')[-1]}.")]
    if key in advisories:
        safe, advisory = advisories[key]
        if version is not None and _older(version, safe):
            return [_f("SEC-DEPS", "major", f"{name} {spec.lstrip('=')} vulnérable", f, n, text,
                       f"La version de {name} déclarée ({spec}) est antérieure à {safe} : {advisory}. "
                       "Table de vulnérabilités hors ligne, non exhaustive.",
                       f"Passer à {name} {safe} ou plus récent ({install}) puis relancer les tests.")]
        if unpinned:
            return [_f("SEC-DEPS", "major", f"{name} sans version fixée", f, n, text,
                       f"{name} n'a pas de version fixée alors que des versions anciennes ont des failles connues "
                       f"({advisory}). L'installation n'est pas reproductible et peut tirer une version vulnérable "
                       "en cache ou contrainte par une autre dépendance.",
                       f"Fixer une version sûre, par ex. {install}, et versionner un fichier de verrouillage.")]
    if unpinned:
        return [_f("SEC-DEPS", "minor", f"{name} sans version fixée", f, n, text,
                   f"{name} est déclaré sans version (« {spec or 'aucune'} ») : chaque installation peut tirer une "
                   "version différente, y compris compromise ou incompatible.",
                   f"Fixer la version utilisée ({install}) et versionner un fichier de verrouillage.")]
    return []


def scan_deps(repo: Repo) -> list[Finding]:
    out: list[Finding] = []
    for f in repo.files:
        name = PurePosixPath(f.path).name
        if name == "package.json":
            out += _scan_package_json(repo, f)
        elif re.fullmatch(r"requirements[\w.-]*\.(?:txt|in)", name):
            out += _scan_requirements(repo, f)
    return out


def _scan_package_json(repo: Repo, f: RepoFile) -> list[Finding]:
    try:
        content = repo.read_text(f.path)
        data = json.loads(content)
    except (OSError, ValueError):
        return []
    if not isinstance(data, dict):
        return []
    lines = content.splitlines()
    out = []
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        start = max(content.find(f'"{section}"'), 0)
        for dep, spec in deps.items():
            spec = str(spec).strip()
            m = re.compile(r'"' + re.escape(dep) + r'"\s*:').search(content, start)
            n = content.count("\n", 0, m.start()) + 1 if m else 1
            if re.match(r"^(?:file:|link:|git|https?:|workspace:|npm:|[\w-]+/[\w.-]+)", spec):
                continue
            unpinned = spec in {"", "*", "x", "latest", "next"} or spec.startswith(">")
            version = None if spec.startswith(">") or unpinned else _version(spec)
            out += _dep_findings(f, n, lines[n - 1] if n <= len(lines) else "", dep, spec, version, unpinned,
                                 NPM_ADVISORIES, NPM_ABANDONED, f'"{dep}": "{NPM_ADVISORIES.get(dep, ("x.y.z",))[0]}"'
                                 if dep in NPM_ADVISORIES else f'"{dep}": "^x.y.z"')
    return out


_REQ = re.compile(r"^\s*([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*(.*)$")


def _scan_requirements(repo: Repo, f: RepoFile) -> list[Finding]:
    out = []
    for n, raw in enumerate(repo.read_text(f.path).splitlines(), start=1):
        text = raw.split(" #", 1)[0].strip()
        if not text or text.startswith(("#", "-", "git+", "http")):
            continue
        m = _REQ.match(text)
        if not m:
            continue
        name, spec = m[1], m[2].split(";", 1)[0].strip()
        unpinned = spec == ""
        bounded = re.search(r"(===?|~=|<=?)\s*([\d.]+)", spec)
        version = _version(bounded[2]) if bounded else None
        safe = PYPI_ADVISORIES.get(name.lower(), ("x.y.z",))[0]
        out += _dep_findings(f, n, raw, name, spec or "aucune", version, unpinned,
                             PYPI_ADVISORIES, PYPI_ABANDONED, f"{name}>={safe}" if safe != "x.y.z" else f"{name}==x.y.z")
    return out


# --- entry point ------------------------------------------------------------------------------

SCANNERS = (scan_secrets, scan_sqli, scan_cmdi, scan_xss, scan_debug, scan_http, scan_random, scan_deps)


def scan(repo: Repo) -> list[Finding]:
    found: list[Finding] = []
    for scanner in SCANNERS:
        found += scanner(repo)
    return found
