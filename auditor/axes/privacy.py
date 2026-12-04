"""Axe : Vie privée / RGPD.

Règles déterministes (identifiants stables, repris dans le rapport) :
  PRIV-TRACKER      traceur ou outil d'analyse connu (Google Analytics / Tag Manager, Meta Pixel, Hotjar,
                    Clarity, Segment, Mixpanel, LinkedIn Insight, TikTok Pixel, DoubleClick, Matomo avec
                    cookies) : critique si le dépôt ne gère aucun consentement, mineur si une CMP existe
                    mais que ce chargement-ci n'en dépend pas ; rien s'il est chargé après le consentement
  PRIV-THIRD-PARTY  ressource d'un domaine tiers qui reçoit l'IP du visiteur : Google Fonts (majeur),
                    CDN (mineur), vidéo YouTube ou carte embarquée (majeur) ; un candidat par domaine et fichier
  PRIV-PII-URL      donnée personnelle concaténée ou interpolée dans une URL (fetch, axios, location,
                    redirect, requests…) ; formulaire en GET avec un champ e-mail, téléphone ou mot de passe
  PRIV-PII-LOG      console.log / print / logger d'une donnée personnelle ou d'un objet utilisateur, panier, commande
  PRIV-STORAGE      donnée personnelle ou jeton dans localStorage, sessionStorage ou un cookie ; cookie sans durée
  PRIV-FORM         formulaire qui collecte des données personnelles sans information ni consentement
  PRIV-SENSITIVE    champ ou colonne qui évoque une donnée sensible (art. 9 : santé, religion, opinions
                    politiques, origine ethnique, orientation sexuelle, handicap, biométrie, NIR)
  PRIV-DATA-DUMP    fichier de données avec au moins 5 e-mails, téléphones ou IBAN réels (hors domaines d'exemple)
  PRIV-POLICY       (dépôt) données collectées ou traceurs, mais aucune politique de confidentialité,
                    mentions légales ni page cookies

Les descriptions citent l'article ou la recommandation concernés ; l'audit n'est pas un avis juridique.
Tout est hors ligne : aucune requête réseau, aucun code du dépôt n'est exécuté.
"""
from __future__ import annotations

import re
import zipfile
from pathlib import PurePosixPath

from auditor.axes._common import call_args, code_views, iter_text_files, make_finding
from auditor.axes.accessibility import Node, parse_html, text_content
from auditor.findings import Finding
from auditor.repo import Repo, RepoFile, line_of

LABEL = "Vie privée / RGPD"

MISSION = """\
You are a privacy auditor (GDPR: art. 5 data minimisation, 6 lawful basis, 13 information, 25 data \
protection by design, 44+ transfers outside the EU; ePrivacy directive / art. 82 of the French \
Loi Informatique et Libertés; CNIL cookie guidelines). Look for:
- trackers and analytics loaded without consent; third-party resources that receive the visitor's \
IP address (Google Fonts, CDNs, embedded videos and maps);
- personal data in URLs, logs, localStorage or cookies;
- forms that collect personal data without information or consent; excessive collection \
(minimisation) and sensitive data (health, opinions, ethnic origin, social security number...);
- committed dumps of real personal data;
- no privacy policy, no legal notice, no way to unsubscribe or to ask for deletion.
Where to look: the <head> and the end of <body> of the pages, front-end scripts (fetch, console.log, \
localStorage, document.cookie), forms, server routes that receive or log data, data files (.csv, \
.sql, .json), legal pages.
Check the context before reporting: a tracker is fine if it is only loaded after consent given \
through a CMP (tarteaucitron, Axeptio, Didomi, OneTrust, Cookiebot, Klaro...); a list of emails at \
example.com in a test file is not a leak.
Severity on this axis: "critical" = unlawful processing going on or a personal data leak (tracker \
without consent, real data dump committed, personal data exposed publicly); "major" = a clear \
breach of the GDPR or ePrivacy (form without information, personal data in a URL or a log, remote \
Google Fonts, no privacy policy); "minor" = good practice (third-party CDN, minimisation, cookie \
lifetime).
Out of scope: access control, injections and encryption (Security), script weight (Green IT).
Each description names the article or the CNIL recommendation concerned and stays factual: the \
audit is not legal advice. The fix must be concrete: self-hosted fonts, the consent callback, the \
information text to add."""

WEB_EXTS = {".html", ".htm", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue", ".svelte", ".astro",
            ".ejs", ".hbs", ".twig", ".erb", ".njk", ".jinja", ".j2", ".php"}
HTML_EXTS = {".html", ".htm", ".ejs", ".hbs", ".twig", ".erb", ".njk", ".jinja", ".j2", ".php", ".vue",
             ".svelte", ".astro"}
CODE_EXTS = {".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue", ".svelte", ".php", ".rb"}
DATA_EXTS = {".csv", ".tsv", ".sql", ".json", ".txt", ".xlsx"}


def _f(rule: str, severity: str, title: str, file: RepoFile | str | None, line: int | None, text: str,
       description: str, fix: str) -> Finding:
    return make_finding("privacy", rule, severity, title, file, line, text, description, fix)


def _line(content: str, n: int) -> str:
    lines = content.splitlines()
    return lines[n - 1] if 0 < n <= len(lines) else ""


def _without_html_comments(content: str) -> str:
    """<!-- … --> blanked, lines and offsets kept."""
    return re.sub(r"<!--.*?-->", lambda m: re.sub(r"[^\n]", " ", m[0]), content, flags=re.S)


def _source(f: RepoFile, content: str) -> str:
    """The file with its comments blanked (HTML comments, and // /* */ # in code)."""
    if f.ext in HTML_EXTS:
        return _without_html_comments(content)
    return code_views(content, f.ext)[0]


# =============================================================================================
# Personal data: names of variables, fields and objects
# =============================================================================================

_PII_WORDS = {
    "email", "mail", "courriel", "phone", "tel", "telephone", "mobile", "name", "nom", "prenom", "firstname",
    "lastname", "fullname", "surname", "address", "adresse", "birth", "birthday", "birthdate", "dob",
    "naissance", "datenaissance", "iban", "ssn", "password", "passwd", "pwd", "motdepasse",
}
_PII_PREFIXES = ("user", "customer", "client", "contact", "member", "subscriber", "new", "the", "my", "input")
_STRONG = {"email", "mail", "courriel", "password", "passwd", "pwd", "motdepasse", "iban"}
_USER_OBJECTS = {"user", "users", "customer", "customers", "client", "clients", "member", "account", "profile",
                 "cart", "panier", "order", "orders", "commande", "commandes", "subscriber", "contact"}


def _norm(name: str) -> str:
    return re.sub(r"[_\-\s]", "", name).lower()


def pii_kind(name: str) -> str | None:
    """'userEmail' -> 'email', 'first_name' -> 'firstname', 'fileName' -> None."""
    n = _norm(name)
    if n in _PII_WORDS:
        return n
    for prefix in _PII_PREFIXES:
        if n.startswith(prefix) and n[len(prefix):] in _PII_WORDS:
            return n[len(prefix):]
    for suffix in ("value", "input", "field", "addr"):
        if n.endswith(suffix) and n[:-len(suffix)] in _PII_WORDS:
            return n[:-len(suffix)]
    return None


_NOT_PERSON = {"file", "files", "f", "blob", "path", "p", "module", "pkg", "package", "os", "process", "window",
               "document", "event", "e", "err", "error", "exc", "response", "res", "resp", "repo", "project", "axis",
               "tag", "node", "el", "element", "model", "app", "server", "host", "fn", "func", "cls", "type", "klass",
               "provider", "config", "cfg", "settings", "args", "options", "opts", "env", "branch", "commit", "rule",
               "finding", "f2", "item", "entry", "dir", "folder", "attachment", "upload", "image", "img", "font"}
_NAME = re.compile(r"[A-Za-z_$][\w$]*")


def _names(code: str) -> list[str]:
    """Names used as values: not an object literal key (name: …), not an attribute of an object that
    is not a person (file.name, process.env)."""
    out = []
    for m in _NAME.finditer(code):
        before, after = code[:m.start()].rstrip(), code[m.end():]
        if re.match(r"\s*:(?!:)", after) and not re.search(r"\?[^:]*$", code[:m.start()]):
            continue
        owner = re.search(r"([A-Za-z_$][\w$]*)\s*\??\.$", before)
        if owner and owner[1].lower() in _NOT_PERSON:
            continue
        out.append(m[0])
    return out


def _identifiers(expr: str, python: bool) -> list[str]:
    """Names used as values in an expression: outside string literals, or interpolated in them
    (${…} in JS templates, {…} in Python f-strings). 'user.email' gives 'user' and 'email'."""
    names: list[str] = []
    for inner in re.findall(r"\$\{([^}]*)\}", expr):
        names += _names(inner)
    if python:
        for m in re.finditer(r"""\b[rRbBuU]?[fF][rR]?("|')(.*?)\1""", expr):
            for inner in re.findall(r"\{([^}:!]*)", m[2]):
                names += _names(inner)
    bare = re.sub(r"""`(?:\\.|[^`\\])*`|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'""", " ", expr)
    names += _names(bare)
    return names


def _pii_in(expr: str, python: bool) -> list[str]:
    return list(dict.fromkeys(k for k in (pii_kind(n) for n in _identifiers(expr, python)) if k))


# =============================================================================================
# PRIV-TRACKER
# =============================================================================================

TRACKERS = [
    ("Google Analytics / Tag Manager", re.compile(
        r"googletagmanager\.com|google-analytics\.com|\bgtag\s*\(|\bga\s*\(\s*['\"](?:create|send)", re.I)),
    ("Meta Pixel", re.compile(r"connect\.facebook\.net|\bfbq\s*\(", re.I)),
    ("Hotjar", re.compile(r"hotjar\.com|_hjSettings|\bhj\s*\(\s*['\"]", re.I)),
    ("Microsoft Clarity", re.compile(r"clarity\.ms", re.I)),
    ("Segment", re.compile(r"cdn\.segment\.(?:com|io)|api\.segment\.io|analytics\.load\s*\(", re.I)),
    ("Mixpanel", re.compile(r"cdn\.mxpnl\.com|mixpanel\.(?:init|track)\s*\(|mixpanel\.com/", re.I)),
    ("LinkedIn Insight", re.compile(r"snap\.licdn\.com|px\.ads\.linkedin\.com|_linkedin_partner_id", re.I)),
    ("TikTok Pixel", re.compile(r"analytics\.tiktok\.com|\bttq\.(?:load|page|track)\s*\(", re.I)),
    ("DoubleClick", re.compile(r"doubleclick\.net|googlesyndication\.com|googleadservices\.com", re.I)),
    ("Matomo", re.compile(r"matomo\.(?:js|php)|piwik\.(?:js|php)|\b_paq\.push\s*\(", re.I)),
]
CMP = re.compile(r"tarteaucitron|axeptio|didomi|onetrust|optanon|cookiebot|klaro|cookieconsent|cookie-consent|"
                 r"usercentrics|iubenda|complianz|consentmanager|quantcast\.choice|__tcfapi|orejime", re.I)
CONSENT_GATE = re.compile(
    r"\bif\s*\([^)\n]*consent|consent\w*\s*(?:===?|!==?)|on\w*consent\w*|consent\w*\s*\.\s*(?:granted|given|"
    r"accepted|analytics|statistics)|['\"]consent['\"]\s*,\s*['\"](?:default|update)|consentement\w*\s*\)|"
    r"\bif\s*\([^)\n]*consentement", re.I)
_GATED_TAG = re.compile(r"<script\b[^>]*type\s*=\s*[\"']text/plain[\"'][^>]*(?:data-[\w-]*(?:cookie|consent|"
                        r"category|purpose|service|name)[\w-]*)", re.I)


def _consent_managed(repo: Repo) -> bool:
    """Any CMP, or a tracker loading made conditional on a consent, somewhere in the repository."""
    for f, content in iter_text_files(repo, WEB_EXTS | {".py"}):
        src = _source(f, content)
        if CMP.search(src) or CONSENT_GATE.search(src):
            return True
    return False


def _after_consent(src: str, offset: int) -> bool:
    """Is this tracker loaded in a consent callback, or in a script a CMP blocks until consent
    (<script type="text/plain" data-cookiecategory=…>)?"""
    tag = src.rfind("<script", 0, offset)
    if tag >= 0 and src.find("</script", tag) > offset and _GATED_TAG.match(src, tag):
        return True
    before = src[:offset].splitlines()[-12:]   # the enclosing callback or condition
    return any(CMP.search(l) or CONSENT_GATE.search(l) for l in before)


def scan_trackers(repo: Repo, consent: bool) -> list[Finding]:
    out, seen = [], set()
    for f, content in iter_text_files(repo, WEB_EXTS):
        src = _source(f, content)
        no_cookie_matomo = bool(re.search(r"disableCookies", src))
        for name, rx in TRACKERS:
            if name == "Matomo" and no_cookie_matomo:
                continue   # Matomo without cookies: exempt from consent (CNIL)
            for m in rx.finditer(src):
                if (f.path, name) in seen or _after_consent(src, m.start()):
                    continue
                seen.add((f.path, name))
                n = line_of(src, m.start())
                if consent:
                    out.append(_f("PRIV-TRACKER", "minor", f"Traceur à vérifier : {name}", f, n, _line(content, n),
                                  f"{name} est chargé ici, et le dépôt contient un mécanisme de consentement, mais ce "
                                  "chargement ne semble pas en dépendre. Un traceur non exempté ne peut être déposé "
                                  "qu'après le consentement de l'utilisateur (art. 82 de la loi Informatique et "
                                  "Libertés, directive ePrivacy, recommandation cookies de la CNIL).",
                                  "Vérifier que ce script n'est chargé que dans le callback de consentement de la CMP "
                                  "(par ex. tarteaucitron.services ou l'événement d'acceptation), jamais "
                                  "directement dans la page."))
                else:
                    out.append(_f("PRIV-TRACKER", "critical", f"Traceur chargé sans consentement : {name}", f, n,
                                  _line(content, n),
                                  f"{name} est chargé dès l'ouverture de la page, et le dépôt ne contient aucun "
                                  "mécanisme de recueil du consentement (ni CMP, ni chargement conditionnel). Ses "
                                  "cookies et identifiants sont déposés sans accord préalable : c'est contraire à "
                                  "l'art. 82 de la loi Informatique et Libertés (directive ePrivacy) et aux lignes "
                                  "directrices cookies de la CNIL.",
                                  "Charger le traceur uniquement après consentement, via une CMP (tarteaucitron, "
                                  "Axeptio, Didomi…), avec « Tout refuser » aussi visible que « Tout accepter » ; ou "
                                  "passer à une mesure d'audience exemptée (Matomo avec disableCookies, auto-hébergé)."))
    return out


# =============================================================================================
# PRIV-THIRD-PARTY
# =============================================================================================

_FONTS = re.compile(r"fonts\.(?:googleapis|gstatic)\.com", re.I)
_CDN = re.compile(r"cdn\.jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com|code\.jquery\.com|ajax\.googleapis\.com|"
                  r"(?:stackpath|maxcdn|netdna)\.bootstrapcdn\.com|cdn\.tailwindcss\.com|use\.fontawesome\.com|"
                  r"kit\.fontawesome\.com|cdn\.skypack\.dev|esm\.sh|ajax\.aspnetcdn\.com|cdn\.datatables\.net", re.I)
_VIDEO = re.compile(r"(?:www\.)?youtube\.com/(?:embed|iframe_api)|player\.vimeo\.com|dailymotion\.com/embed", re.I)
_MAP = re.compile(r"google\.[a-z.]+/maps|maps\.google\.|maps\.googleapis\.com|api\.mapbox\.com|"
                  r"openstreetmap\.org/export/embed|api-maps\.yandex", re.I)
_URL_ATTR = re.compile(r"""(?:src|href|data-src)\s*=\s*["']((?:https?:)?//[^"'\s>]+)|@import\s+(?:url\()?\s*["']?"""
                       r"""((?:https?:)?//[^"')\s;]+)|url\(\s*["']?((?:https?:)?//[^"')\s]+)""", re.I)


def _host(url: str) -> str:
    return re.sub(r"^(?:https?:)?//", "", url).split("/")[0].split("?")[0].lower()


def scan_third_party(repo: Repo) -> list[Finding]:
    out, seen = [], set()
    for f, content in iter_text_files(repo, HTML_EXTS | {".css", ".scss", ".jsx", ".tsx"}):
        src = _source(f, content) if f.ext not in (".css", ".scss") else re.sub(
            r"/\*.*?\*/", lambda m: re.sub(r"[^\n]", " ", m[0]), content, flags=re.S)
        for m in _URL_ATTR.finditer(src):
            url = m[1] or m[2] or m[3]
            host = _host(url)
            if (f.path, host) in seen or any(rx.search(url) for _, rx in TRACKERS):
                continue
            n = line_of(src, m.start())
            text = _line(content, n)
            if _FONTS.search(url):
                found = _f("PRIV-THIRD-PARTY", "major", f"Google Fonts chargé depuis Google : {host}", f, n, text,
                           "Les polices sont téléchargées depuis les serveurs de Google : chaque visite transmet "
                           "l'adresse IP du visiteur à Google, aux États-Unis, sans base légale ni information "
                           "(RGPD art. 6 et 44 et suivants ; un tribunal allemand l'a sanctionné en 2022).",
                           "Héberger les polices avec le site (fichiers woff2 servis depuis le même domaine, par ex. "
                           "via google-webfonts-helper ou fontsource), puis retirer ce <link>.")
            elif _VIDEO.search(url):
                found = _f("PRIV-THIRD-PARTY", "major", f"Vidéo embarquée qui suit le visiteur : {host}", f, n, text,
                           "Le lecteur vidéo est chargé avec la page : la plateforme reçoit l'IP du visiteur et dépose "
                           "ses cookies avant toute action ou consentement (art. 82 loi Informatique et Libertés, "
                           "RGPD art. 6).",
                           "Utiliser youtube-nocookie.com, et n'insérer le lecteur qu'au clic sur une miniature "
                           "(ou après consentement via la CMP).")
            elif _MAP.search(url):
                found = _f("PRIV-THIRD-PARTY", "major", f"Carte embarquée qui reçoit l'IP du visiteur : {host}", f, n,
                           text,
                           "La carte est chargée avec la page depuis un service tiers : il reçoit l'adresse IP du "
                           "visiteur, et dépose parfois des cookies, sans information ni consentement (RGPD art. 6 "
                           "et 13, art. 82 loi Informatique et Libertés).",
                           "Afficher une image statique avec un lien « Ouvrir la carte », ou charger la carte au clic "
                           "après information ; préférer un fournisseur européen ou des tuiles auto-hébergées.")
            elif _CDN.search(url):
                found = _f("PRIV-THIRD-PARTY", "minor", f"Ressource chargée depuis un CDN tiers : {host}", f, n, text,
                           f"Ce fichier est servi par {host} : le CDN reçoit l'adresse IP et le navigateur de chaque "
                           "visiteur. C'est un transfert de données personnelles à un tiers, souvent hors UE, rarement "
                           "mentionné dans la politique de confidentialité (RGPD art. 13 et 44 et suivants, "
                           "protection dès la conception art. 25).",
                           "Servir la librairie depuis le site (npm + bundler, ou copie du fichier minifié), ou "
                           "mentionner ce prestataire dans la politique de confidentialité.")
            else:
                continue
            seen.add((f.path, host))
            out.append(found)
    return out


# =============================================================================================
# PRIV-PII-URL, PRIV-PII-LOG, PRIV-STORAGE
# =============================================================================================

_URL_CALLS = re.compile(r"(?<![\w$.])(?:fetch|axios(?:\.(?:get|post|put|patch|delete|request))?|\$\.(?:get|post|ajax|"
                        r"getJSON)|requests\.(?:get|post|put|patch|delete|request)|httpx\.(?:get|post)|redirect|"
                        r"window\.open|navigate|router\.push|urlopen)\s*(\()")
_URL_ASSIGN = re.compile(r"(?:location(?:\.href)?|\.href|\.src|\.action)\s*=(?!=)\s*([^;\n]+)")
_LOG_CALLS = re.compile(r"(?<![\w$.])(?:console\.(?:log|info|debug|warn|error|table)|print|"
                        r"(?:logger|logging|log|app\.logger|current_app\.logger)\.(?:debug|info|warning|warn|error|"
                        r"exception|critical|log))\s*(\()")
_STORE_CALLS = re.compile(r"(?:localStorage|sessionStorage)\s*\.\s*setItem\s*(\()|(?:set_cookie|\.cookie|"
                          r"cookies\.set|Cookies\.set|setcookie)\s*(\()")
_STORE_ASSIGN = re.compile(r"(?:localStorage|sessionStorage)\s*(?:\.\s*([\w$]+)|\[\s*['\"]([^'\"]+)['\"]\s*\])\s*=(?!=)"
                           r"\s*([^;\n]+)|document\.cookie\s*=(?!=)\s*([^;\n]+(?:;[^\n]*)?)")
_TOKEN = re.compile(r"token|jwt|session|auth|bearer|apikey|api_key|secret", re.I)
_SENSITIVE_WORDS = re.compile(r"sante|santé|health|medical|médical|religio|politi|ethni|sexual|sexuel|handicap|"
                              r"disabilit|biometr|secu|nir\b|ssn", re.I)
_LIFETIME = re.compile(r"expires|max-age|max_age|maxage|\bexpires_in\b|\bmaxAge\b", re.I)


def scan_code(repo: Repo) -> list[Finding]:
    out, seen = [], set()

    def add(rule, f, n, *args):
        if (rule, f.path, n) not in seen:
            seen.add((rule, f.path, n))
            out.append(_f(rule, *args[:2], f, n, *args[2:]))

    for f, content in iter_text_files(repo, CODE_EXTS | HTML_EXTS):
        python = f.ext == ".py"
        src = _source(f, content)
        code = code_views(content, f.ext)[1] if f.ext not in HTML_EXTS else src
        # --- PII in URLs
        hits = [(m.start(), call_args(src, m.start(1))[:1]) for m in _URL_CALLS.finditer(code)]
        hits += [(m.start(), [m[1]]) for m in _URL_ASSIGN.finditer(code)]
        for start, args in hits:
            expr = src[start:start + 1] and (args[0] if args else "")
            kinds = _pii_in(expr, python)
            if not kinds or not re.search(r"[+%]|\$\{|\{|\.format\(|URLSearchParams|params=", expr + " "):
                continue
            n = line_of(src, start)
            add("PRIV-PII-URL", f, n, "major", f"Donnée personnelle dans une URL : {', '.join(kinds)}",
                _line(content, n),
                f"La valeur {', '.join(kinds)} est placée dans l'adresse de la requête. Une URL est enregistrée dans "
                "les journaux des serveurs et des proxys, l'historique du navigateur et l'en-tête Referer envoyé aux "
                "tiers : la donnée personnelle est diffusée bien au-delà du besoin (RGPD art. 5.1.c minimisation, "
                "art. 25 et 32).",
                "L'envoyer dans le corps d'une requête POST (fetch(url, { method: 'POST', body: JSON.stringify({ "
                "email }) })), jamais dans l'URL, et en HTTPS.")
        # --- PII in logs
        for m in _LOG_CALLS.finditer(code):
            args = call_args(src, m.start(1))
            names = [x for a in args for x in _identifiers(a, python)]
            kinds = [k for k in dict.fromkeys(pii_kind(x) for x in names) if k]
            logged = " ".join(args)
            objects = [x for x in dict.fromkeys(names) if x.lower() in _USER_OBJECTS
                       and re.search(rf"(?<![\w$.]){re.escape(x)}\b(?!\s*\??\.\s*[A-Za-z_])", logged)
                       or x in ("body", "form", "json") and re.search(r"\b(?:req|request)\.", " ".join(args))]
            if not kinds and not objects:
                continue
            n = line_of(src, m.start())
            what = ", ".join(kinds + objects)
            add("PRIV-PII-LOG", f, n, "major" if set(kinds) & _STRONG else "minor",
                f"Donnée personnelle écrite dans les journaux : {what}", _line(content, n),
                f"« {what} » est écrit dans la console ou les journaux. Les logs sont conservés, copiés et lus par "
                "d'autres personnes que celles qui traitent la donnée, sans durée de conservation maîtrisée (RGPD "
                "art. 5.1.c minimisation et 5.1.e limitation de la conservation, art. 32 sécurité).",
                "Retirer ce log, ou ne journaliser qu'un identifiant technique (id de commande, hash) et jamais "
                "l'e-mail, le mot de passe ou l'objet complet.")
        # --- storage and cookies
        stores = []
        for m in _STORE_CALLS.finditer(code):
            args = call_args(src, (m.start(1) if m[1] else m.start(2)))
            stores.append((m.start(), args, "cookie" if m[2] else "storage"))
        for m in _STORE_ASSIGN.finditer(code):
            if m[4] is not None:
                stores.append((m.start(), [src[m.start(4):m.end(4)]], "document.cookie"))
            else:
                stores.append((m.start(), [m[1] or m[2] or "", src[m.start(3):m.end(3)]], "storage"))
        for start, args, kind in stores:
            n = line_of(src, start)
            text = " ".join(args)
            kinds = _pii_in(text, python) + [k for k in (pii_kind(w) for w in re.findall(r"[A-Za-z_]\w*", text))
                                             if k]
            kinds = list(dict.fromkeys(kinds))
            token = bool(_TOKEN.search(text))
            sensitive = bool(_SENSITIVE_WORDS.search(text)) or bool({"password", "passwd", "pwd", "motdepasse"}
                                                                     & set(kinds))
            if kinds or token:
                what = ", ".join(kinds + (["jeton"] if token else []))
                place = "un cookie" if "cookie" in kind else "le stockage du navigateur"
                add("PRIV-STORAGE", f, n, "major" if sensitive else "minor",
                    f"Donnée personnelle dans {place} : {what}", _line(content, n),
                    f"« {what} » est enregistré dans {place} : il reste sur l'appareil, est lisible par tout script "
                    "de la page (y compris les scripts tiers) et survit à la fin de la visite (RGPD art. 5.1.c et "
                    "5.1.e, art. 25 protection dès la conception, art. 32).",
                    "Ne garder côté navigateur que le strict nécessaire : un identifiant de session dans un cookie "
                    "HttpOnly, Secure, SameSite, avec une durée limitée ; jamais de mot de passe ni de donnée "
                    "sensible.")
            elif "cookie" in kind and not _LIFETIME.search(" ".join(args)):
                add("PRIV-STORAGE", f, n, "minor", "Cookie posé sans durée de vie", _line(content, n),
                    "Ce cookie n'a ni expires ni max-age : sa durée n'est pas maîtrisée. La CNIL recommande une "
                    "durée de vie de 13 mois maximum pour les traceurs, et une durée proportionnée à la finalité "
                    "pour les autres (RGPD art. 5.1.e, recommandation cookies de la CNIL).",
                    "Fixer explicitement la durée : max-age=… (ou expires=…) en rapport avec la finalité.")
    return out


# =============================================================================================
# Forms: PRIV-FORM, PRIV-PII-URL (GET forms), PRIV-SENSITIVE (fields)
# =============================================================================================

_INFO = re.compile(r"donn[ée]es|confidentialit|privacy|rgpd|gdpr|vie priv[ée]e|politique|personal data|cnil|"
                   r"mentions l[ée]gales|consent", re.I)
_CONSENT_LABEL = re.compile(r"accept|consent|j'accepte|j’accepte|newsletter|donn[ée]es|rgpd|gdpr|privacy|"
                            r"confidentialit|cgu|conditions", re.I)
_FIELD_WORDS = re.compile(r"e-?mail|courriel|t[ée]l[ée]?phone|\btel\b|phone|mobile|\bnom\b|\bname\b|pr[ée]nom|"
                          r"first.?name|last.?name|full.?name|adresse|address|street|postal|naissance|birth|\bdob\b",
                          re.I)
_SENSITIVE_FIELD = re.compile(
    r"(?:^|[^a-z])(?:sante|santé|health|medical|médical|maladie|pathologie|religion|religious|confession|"
    r"opinion_?politique|politi(?:que|cal)_?(?:opinion|party|parti)|parti_?politique|political|origine_?ethnique|"
    r"ethnic|ethnie|race|orientation_?sexuelle|sexual_?orientation|handicap|disability|biometr\w*|numero_?secu\w*|"
    r"num_?secu\w*|secu_?sociale|securite_?sociale|social_?security|nir|ssn|syndica\w*|union_?member\w*)"
    r"(?:$|[^a-z])", re.I)


def _field_text(node: Node) -> str:
    return " ".join(node.get(k) or "" for k in ("name", "id", "placeholder", "autocomplete", "aria-label"))


def _personal_fields(form: Node) -> list[Node]:
    out = []
    for node in form.iter():
        if node.tag not in ("input", "select", "textarea") or node is form:
            continue
        kind = (node.get("type") or "text").lower()
        if kind in ("hidden", "submit", "button", "checkbox", "radio", "search", "image", "reset"):
            continue
        if kind in ("email", "tel") or (kind == "date" and re.search(r"naiss|birth", _field_text(node), re.I)) \
                or _FIELD_WORDS.search(_field_text(node)):
            out.append(node)
    return out


_LOGIN = re.compile(r"connexion|login|log-in|sign-?in|se connecter|authentif|session", re.I)


def _is_login(form: Node, fields: list[Node]) -> bool:
    """A sign-in form (identifier + password) collects nothing new: the information was due at sign-up."""
    passwords = [n for n in form.iter() if n.tag == "input" and (n.get("type") or "").lower() == "password"]
    if len(passwords) != 1 or len(fields) > 1:
        return False
    where = " ".join(form.get(k) or "" for k in ("action", "id", "class", "name", "aria-label"))
    buttons = " ".join(text_content(n) + " " + (n.get("value") or "") for n in form.iter()
                       if n.tag == "button" or (n.tag == "input" and (n.get("type") or "") == "submit"))
    return bool(_LOGIN.search(where + " " + buttons))


def _after(form: Node) -> str:
    """Text of the two elements right after the form (an information notice under the button)."""
    parent = form.parent
    if parent is None:
        return ""
    siblings = [c for c in parent.children if isinstance(c, Node)]
    idx = next((i for i, c in enumerate(siblings) if c is form), -1)
    return " ".join(text_content(c) + " " + " ".join(a.get("href") or "" for a in c.iter() if a.tag == "a")
                    for c in siblings[idx + 1:idx + 3])


def _informs(form: Node) -> bool:
    for node in form.iter():
        if node.tag == "input" and (node.get("type") or "").lower() == "checkbox" and _CONSENT_LABEL.search(
                _field_text(node) + " " + (text_content(node.parent) if node.parent else "")):
            return True
        if node.tag == "a" and re.search(r"confidentialit|privacy|rgpd|gdpr|donnees|mentions|cookies",
                                         node.get("href") or "", re.I):
            return True
    return bool(_INFO.search(text_content(form))) or bool(_INFO.search(_after(form)))


def scan_forms(repo: Repo) -> list[Finding]:
    out = []
    for f, content in iter_text_files(repo, HTML_EXTS):
        doc = parse_html(content)
        for form in (n for n in doc.root.iter() if n.tag == "form"):
            fields = _personal_fields(form)
            text = _line(content, form.line)
            if fields and not _informs(form) and not _is_login(form, fields):
                names = ", ".join(dict.fromkeys((n.get("type") if (n.get("type") or "") in ("email", "tel")
                                                 else (n.get("name") or n.get("id") or n.get("type") or n.tag))
                                                for n in fields))
                out.append(_f("PRIV-FORM", "major", "Formulaire sans information sur les données collectées", f,
                              form.line, text,
                              f"Ce formulaire collecte des données personnelles ({names}) sans dire à quoi elles "
                              "servent, qui les reçoit, combien de temps elles sont gardées ni comment exercer ses "
                              "droits, et sans case de consentement. C'est l'obligation d'information de l'art. 13 du "
                              "RGPD, et le consentement est la base légale attendue pour une newsletter (art. 6.1.a).",
                              "Ajouter sous le bouton une mention courte (finalité, destinataire, durée, droits, lien "
                              "vers la politique de confidentialité) et, pour une newsletter, une case à cocher non "
                              "pré-cochée : « J'accepte de recevoir la newsletter ».")
                       )
            method = (form.get("method") or "get").lower()
            sent = [n for n in form.iter() if n.tag == "input" and n.get("name")
                    and ((n.get("type") or "").lower() in ("email", "tel", "password")
                         or pii_kind(n.get("name") or "") in ("email", "mail", "courriel", "password", "tel",
                                                                 "phone", "telephone"))]
            if method == "get" and sent:
                out.append(_f("PRIV-PII-URL", "major", "Formulaire envoyé en GET avec des données personnelles", f,
                              form.line, text,
                              f"Ce formulaire est envoyé en GET (méthode {'absente' if not form.get('method') else 'GET'})"
                              f" : les champs {', '.join(n.get('name') for n in sent)} partent dans l'URL, donc dans "
                              "les journaux, l'historique et le Referer (RGPD art. 5.1.c, art. 25 et 32).",
                              "Ajouter method=\"post\" au <form>."))
            for node in form.iter():
                if node.tag in ("input", "select", "textarea") and _SENSITIVE_FIELD.search(
                        " " + _field_text(node).lower().replace("-", "_") + " "):
                    out.append(_sensitive(f, node.line, _line(content, node.line), node.get("name") or node.get("id")))
    return out


def _sensitive(f: RepoFile, n: int, text: str, name: str | None) -> Finding:
    return _f("PRIV-SENSITIVE", "major", f"Donnée sensible collectée : {name}", f, n, text,
              f"« {name} » évoque une catégorie particulière de données (santé, opinions politiques ou religieuses, "
              "origine, orientation sexuelle, biométrie) ou le NIR. Leur traitement est interdit sauf exceptions "
              "(consentement explicite, obligation légale…) et demande des garanties renforcées (RGPD art. 9 ; "
              "le NIR est encadré par le décret n° 2019-341).",
              "Vérifier que cette donnée est indispensable (minimisation) et sur quelle exception de l'art. 9 repose "
              "sa collecte ; sinon la retirer. Sinon : consentement explicite, accès restreint, chiffrement, AIPD.")


_SQL_COLUMN = re.compile(r"^\s*[`\"\[]?([A-Za-z_]\w*)[`\"\]]?\s+(?:varchar|char|text|int|integer|bigint|date|"
                         r"datetime|timestamp|boolean|bool|json|blob|numeric|decimal|real|float|uuid)\b", re.I | re.M)
_ORM_FIELD = re.compile(r"^\s*([A-Za-z_]\w*)\s*(?::\s*\w+\s*)?=\s*(?:models|db|sa|fields|mongoose\.Schema\.Types)?\.?"
                        r"(?:\w*Field|Column|mapped_column)\s*\(", re.M)
_JS_SCHEMA = re.compile(r"^\s*([A-Za-z_$][\w$]*)\s*:\s*\{\s*type\s*:", re.M)


def scan_sensitive_columns(repo: Repo) -> list[Finding]:
    out = []
    for f, content in iter_text_files(repo, {".sql", ".py", ".js", ".ts", ".prisma"}):
        src = _source(f, content) if f.ext != ".sql" else re.sub(r"--[^\n]*", "", content)
        rxs = [_SQL_COLUMN] if f.ext in (".sql", ".prisma") else [_ORM_FIELD] if f.ext == ".py" else [_JS_SCHEMA]
        if f.ext == ".py":   # CREATE TABLE in a Python string
            rxs.append(_SQL_COLUMN)
        for rx in rxs:
            for m in rx.finditer(src):
                if _SENSITIVE_FIELD.search(" " + m[1].lower() + " "):
                    n = line_of(src, m.start(1))
                    out.append(_sensitive(f, n, _line(content, n), m[1]))
    return out


# =============================================================================================
# PRIV-DATA-DUMP
# =============================================================================================

_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
_PHONE = re.compile(r"(?<![\w.])(?:\+33\s?|0033\s?|0)[1-9](?:[\s.-]?\d{2}){4}(?!\d)|(?<![\w.])\+\d{11,14}(?!\d)")
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){3,7}(?:\s?[A-Z0-9]{1,4})?\b")
_EXAMPLE_DOMAIN = re.compile(r"(?:^|\.)(?:example\.(?:com|org|net)|example|test|invalid|localhost|local)$|^test\.|"
                             r"^(?:domain|domaine|email|mail|acme|foo|bar)\.(?:com|fr)$", re.I)


def _xlsx_text(repo: Repo, f: RepoFile) -> str:
    try:
        with zipfile.ZipFile(repo.resolve(f.path)) as z:
            parts = [n for n in z.namelist() if n.startswith("xl/") and n.endswith(".xml")
                     and ("sharedStrings" in n or "worksheets/" in n)]
            return "\n".join(z.read(n)[:2_000_000].decode("utf-8", "replace") for n in parts[:20])
    except (OSError, zipfile.BadZipFile, KeyError):
        return ""


def scan_dumps(repo: Repo) -> list[Finding]:
    out = []
    files = [(f, c) for f, c in iter_text_files(repo, DATA_EXTS - {".xlsx"})]
    files += [(f, _xlsx_text(repo, f)) for f in repo.files if f.ext == ".xlsx" and f.size <= 20_000_000]
    for f, content in files:
        if PurePosixPath(f.path).name in ("package.json", "package-lock.json", "composer.json", "tsconfig.json"):
            continue
        emails = {m[0].lower(): m for m in _EMAIL.finditer(content) if not _EXAMPLE_DOMAIN.search(m[1])}
        phones = {re.sub(r"\D", "", m[0]): m for m in _PHONE.finditer(content)}
        ibans = {re.sub(r"\s", "", m[0]): m for m in _IBAN.finditer(content)}
        counts = [(len(emails), "adresses e-mail", emails), (len(phones), "numéros de téléphone", phones),
                  (len(ibans), "IBAN", ibans)]
        found = [(n, what, d) for n, what, d in counts if n >= 5]
        if not found:
            continue
        first = min(m.start() for _, _, d in found for m in d.values())
        n = line_of(content, first) if f.ext != ".xlsx" else None
        what = ", ".join(f"{k} {w}" for k, w, _ in found)
        text = re.sub(r"[A-Za-z0-9._%+-]+@", "****@", _line(content, n)) if n else ""
        out.append(_f("PRIV-DATA-DUMP", "critical", f"Données personnelles commitées : {what}", f, n, text,
                      f"{f.path} contient {what} distincts, hors domaines d'exemple. Si ce sont de vraies personnes, "
                      "le dépôt diffuse leurs données à toute personne qui y a accès, historique Git compris : c'est "
                      "une violation de données au sens de l'art. 4.12 du RGPD (sécurité art. 32, notification à la "
                      "CNIL sous 72 h art. 33 si elle présente un risque). À confirmer : fixture ou vraies données ?",
                      "Retirer le fichier et purger l'historique (git filter-repo), le remplacer par des données "
                      "factices (domaines example.com, numéros fictifs), et évaluer s'il faut notifier la CNIL."))
    return out


# =============================================================================================
# PRIV-POLICY
# =============================================================================================

_POLICY = re.compile(r"confidentialit|privacy|mentions[-_ ]?l[ée]gales|\blegal\b|legal[-_]|[-_/]legal|cookies?\b|"
                     r"donnees[-_]personnelles|rgpd|gdpr", re.I)
_ROUTE_OR_LINK = re.compile(r"""(?:href|to|path|route|action)\s*[=:(]\s*["'`]([^"'`]+)["'`]|@\w+\.(?:route|get)\(\s*["']"""
                            r"""([^"']+)""", re.I)


def _has_policy(repo: Repo) -> bool:
    if any(_POLICY.search(PurePosixPath(f.path).stem) for f in repo.files):
        return True
    for f, content in iter_text_files(repo, WEB_EXTS | {".py", ".rb", ".php"}):
        for m in _ROUTE_OR_LINK.finditer(content):
            if _POLICY.search(m[1] or m[2] or ""):
                return True
    return False


def scan_policy(repo: Repo, found: list[Finding]) -> list[Finding]:
    collects = [f for f in found if f.rule in ("PRIV-FORM", "PRIV-TRACKER", "PRIV-PII-URL", "PRIV-STORAGE",
                                                 "PRIV-SENSITIVE")]
    if not collects:   # forms that do inform still collect personal data
        for f, content in iter_text_files(repo, HTML_EXTS):
            doc = parse_html(content)
            if any(_personal_fields(form) for form in doc.root.iter() if form.tag == "form"):
                collects = [True]
                break
    if not collects or _has_policy(repo):
        return []
    what = sorted({f.rule for f in collects if isinstance(f, Finding)})
    return [_f("PRIV-POLICY", "major", "Aucune politique de confidentialité ni mentions légales", None, None, "",
               "Le site collecte des données personnelles ou dépose des traceurs"
               + (f" (voir {', '.join(what)})" if what else "")
               + ", mais le dépôt ne contient aucune page de politique de confidentialité, de mentions légales ni "
               "de gestion des cookies, et aucun lien vers une telle page. L'information des personnes est "
               "obligatoire (RGPD art. 12 à 14), comme les mentions légales (art. 6 de la LCEN) et l'information "
               "sur les cookies (recommandation de la CNIL).",
               "Publier une page « Politique de confidentialité » (responsable, finalités, bases légales, "
               "destinataires, durées, transferts hors UE, droits et contact), une page « Mentions légales », et "
               "les lier depuis le pied de chaque page et depuis chaque formulaire.")]


# =============================================================================================
# Entry point
# =============================================================================================

def scan(repo: Repo) -> list[Finding]:
    found: list[Finding] = []
    found += scan_trackers(repo, consent=_consent_managed(repo))
    found += scan_third_party(repo)
    found += scan_code(repo)
    found += scan_forms(repo)
    found += scan_sensitive_columns(repo)
    found += scan_dumps(repo)
    found += scan_policy(repo, found)
    return found
