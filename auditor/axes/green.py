"""Axe : Green IT (115 bonnes pratiques d'écoconception web de GreenIT.fr, RGESN).

Règles déterministes (identifiants stables, repris dans le rapport) :
  GREEN-ASSET        images lourdes, surdimensionnées, mal compressées ou mal nommées ; vidéos et polices > 2 Mo
  GREEN-IMG-ATTR     <img> sans loading="lazy" ni width/height (un candidat par page)
  GREEN-HEAVY-DEP    librairie lourde pour 3 fonctions ou moins, ou chargée deux fois (CDN + npm)
  GREEN-UNUSED-DEP   dépendance déclarée mais jamais importée
  GREEN-POLLING      setInterval / setTimeout récursif qui interroge le réseau
  GREEN-LOOP-REQUEST requête réseau ou base de données dans une boucle (N+1)
  GREEN-DATA         SELECT *, liste renvoyée sans LIMIT ni pagination, find({})
  GREEN-LOOP-COST    DOM, mise en page, parsing ou lecture de fichier dans une boucle
  GREEN-THIRD-PARTY  scripts tiers bloquants, Google Fonts trop chargé, traceurs, cartes et lecteurs vidéo
                     chargés dès l'ouverture (y compris ajoutés par le JS de la page)
  GREEN-FONT         polices hors woff2, @font-face sans font-display, trop de fichiers de police
  GREEN-DEBUG        console.log / print laissés dans le code applicatif (un candidat par fichier)

Les dimensions des images sont lues dans leur en-tête (PNG, JPEG, GIF, WebP) avec struct : rien n'est
décodé ni installé. Les poids des librairies sont des approximations codées en dur, sans accès réseau.
Les unités sont décimales (1 Ko = 1 000 octets), comme les outils de mesure du web.
"""
from __future__ import annotations

import json
import re
import struct
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import PurePosixPath
from urllib.parse import parse_qs, urlsplit

from auditor.axes._common import call_args, code_views, find_lines, iter_text_files, make_finding, string_at
from auditor.findings import Finding
from auditor.repo import Repo, RepoFile, line_of

LABEL = "Green IT"

MISSION = """\
You are a Green IT auditor (GreenIT.fr's 115 web eco-design best practices, French RGESN). Look for:
- heavy, badly compressed or oversized images and assets; videos and fonts of several MB;
- heavy libraries used for 2 or 3 functions, and dependencies declared but never imported;
- useless, repeated or looping network requests: polling, N+1 queries, identical calls that could \
be grouped or cached; polling that keeps running when the tab is in the background;
- over-fetching: SELECT *, lists returned without LIMIT or pagination, data loaded but never shown;
- costly work in loops: requests, DOM queries, layout reads, parsing, file reads;
- superfluous fonts and third-party scripts (trackers, render-blocking scripts in <head>);
- no HTTP cache and no compression on the server (Cache-Control, ETag, gzip/brotli on responses \
and static files); debug code left in production (console.log, print, debug mode).
Where to look: list_files first (it shows file sizes: the starting point for assets), the \
dependency manifests, the <head> of the pages, front-end code that calls fetch/axios or changes \
the DOM, server code that queries the database, and the server setup (middlewares, response \
headers, static files).
Check the real usage before reporting: how many functions of a library are actually called, \
whether a repeated request could be grouped or cached, whether an image is displayed smaller than \
its real size (compare the width/height or CSS in the page with the file).
Always quantify: current weight, estimated saving in KB, requests per minute per user. Use \
decimal units (1 Ko = 1 000 octets, 1 Mo = 1 000 000 octets) and the scanners' figures, so the \
report gives one number for one file. An image or a font is a whole-file finding: do not report \
a line for it, and do not report again an asset that is already a candidate.
Severity on this axis: "critical" = waste on every page load or continuously for every user \
(image over 1 MB on a page, polling under 5 s, N+1 query on a main route); "major" = clear, \
avoidable overhead (heavy library for a trivial use, requests in a loop, more than 4 font \
weights, oversized image); "minor" = good practice (lazy-loading, console.log, missing \
width/height, woff2).
Out of scope: security and accessibility problems, even on the same lines."""

IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".bmp", ".tif", ".tiff", ".svg"}
VIDEO_EXTS = {".mp4", ".webm", ".mov", ".avi", ".mkv", ".m4v", ".ogv"}
FONT_EXTS = {".ttf", ".otf", ".woff", ".woff2", ".eot"}
JS_EXTS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue", ".svelte"}
SERVER_EXTS = {".py", ".php", ".rb", ".go", ".java", ".kt", ".cs"}
HTML_EXTS = {".html", ".htm", ".jinja", ".j2", ".twig", ".ejs", ".hbs", ".njk", ".erb"}
CSS_EXTS = {".css", ".scss", ".sass", ".less"}

KB, MB = 1000, 1000 * 1000
TARGET_BPP = 0.15   # bytes per pixel of a well-compressed WebP/AVIF photo


def _f(rule: str, severity: str, title: str, file: RepoFile | str | None, line: int | None, text: str | None,
       description: str, fix: str) -> Finding:
    return make_finding("green", rule, severity, title, file, line, text, description, fix)


def fmt_bytes(n: float) -> str:
    """1621158 -> '1,6 Mo', 43398 -> '43 Ko', 2160 -> '2,2 Ko' (decimal units)."""
    if n >= MB:
        return f"{n / MB:.1f} Mo".replace(".", ",")
    if n >= 10 * KB:
        return f"{n / KB:.0f} Ko"
    if n >= KB:
        return f"{n / KB:.1f} Ko".replace(".", ",")
    return f"{n:.0f} o"


def _num(x: float, digits: int = 2) -> str:
    return f"{x:.{digits}f}".replace(".", ",")


_RANK = {"minor": 0, "major": 1, "critical": 2}


def _worst(severities) -> str:
    return max(severities, key=_RANK.get)


# =============================================================================================
# GREEN-ASSET: image headers, read with struct
# =============================================================================================

_SOF = {0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF}


def image_size(data: bytes) -> tuple[str, int, int] | None:
    """(format, width, height) from the first bytes of a PNG, JPEG, GIF or WebP file, else None."""
    try:
        if data[:8] == b"\x89PNG\r\n\x1a\n" and data[12:16] == b"IHDR":
            w, h = struct.unpack(">II", data[16:24])
            return "png", w, h
        if data[:6] in (b"GIF87a", b"GIF89a"):
            w, h = struct.unpack("<HH", data[6:10])
            return "gif", w, h
        if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
            chunk = data[12:16]
            if chunk == b"VP8 ":
                w, h = struct.unpack("<HH", data[26:30])
                return "webp", w & 0x3FFF, h & 0x3FFF
            if chunk == b"VP8L":
                bits = struct.unpack("<I", data[21:25])[0]
                return "webp", (bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1
            if chunk == b"VP8X":
                w = int.from_bytes(data[24:27], "little") + 1
                h = int.from_bytes(data[27:30], "little") + 1
                return "webp", w, h
            return None
        if data[:2] == b"\xff\xd8":
            i = 2
            while i + 9 < len(data):
                if data[i] != 0xFF:
                    i += 1           # padding / garbage between segments
                    continue
                marker = data[i + 1]
                if marker == 0xFF:
                    i += 1
                    continue
                if marker in (0x01, 0xD8) or 0xD0 <= marker <= 0xD7:
                    i += 2           # markers without a length
                    continue
                if marker == 0xD9:
                    return None
                length = struct.unpack(">H", data[i + 2:i + 4])[0]
                if marker in _SOF:
                    h, w = struct.unpack(">HH", data[i + 5:i + 9])
                    return "jpeg", w, h
                i += 2 + length
            return None
    except struct.error:
        return None
    return None


def bytes_per_pixel(size: int, width: int, height: int) -> float:
    return size / (width * height) if width and height else 0.0


def _real_format(data: bytes) -> str | None:
    found = image_size(data)
    if found:
        return found[0]
    if data[4:12] in (b"ftypavif", b"ftypavis"):
        return "avif"
    if data[:2] == b"BM":
        return "bmp"
    return None


_EXT_FORMAT = {".png": "png", ".jpg": "jpeg", ".jpeg": "jpeg", ".gif": "gif", ".webp": "webp", ".avif": "avif",
               ".bmp": "bmp"}


def scan_assets(repo: Repo) -> list[Finding]:
    out = []
    for f in repo.files:
        if f.ext in VIDEO_EXTS | FONT_EXTS:
            if f.size > 2 * MB:
                kind = "Vidéo" if f.ext in VIDEO_EXTS else "Police"
                out.append(_f("GREEN-ASSET", "major", f"{kind} trop lourde : {PurePosixPath(f.path).name} "
                              f"({fmt_bytes(f.size)})", f, None, f"{f.ext[1:].upper()} · {fmt_bytes(f.size)}",
                              f"{f.path} pèse {fmt_bytes(f.size)}, téléchargés par chaque visiteur qui y accède.",
                              "Vidéo : la réencoder (H.265/AV1, 720p, débit adapté), ne pas la lancer "
                              "automatiquement, preload=\"none\". Police : sous-ensemble des glyphes utilisés "
                              "(pyftsubset), format woff2."))
            continue
        if f.ext not in IMAGE_EXTS:
            continue
        name = PurePosixPath(f.path).name
        if f.ext == ".svg":
            if f.size > 300 * KB:
                out.append(_f("GREEN-ASSET", "critical" if f.size > MB else "major",
                              f"SVG trop lourd : {name} ({fmt_bytes(f.size)})", f, None, f"SVG · {fmt_bytes(f.size)}",
                              f"Le SVG pèse {fmt_bytes(f.size)} : il contient sans doute des images embarquées "
                              "ou des tracés non simplifiés.",
                              "L'optimiser avec SVGO, ou l'exporter en WebP s'il s'agit d'une image matricielle."))
            continue
        try:
            data = repo.resolve(f.path).read_bytes() if f.size <= 30 * MB else b""
        except OSError:
            continue
        real = _real_format(data)
        dims = image_size(data)
        issues: list[tuple[str, str]] = []      # (severity, text)
        if f.size > MB:
            issues.append(("critical", f"elle pèse {fmt_bytes(f.size)}, plus de 1 Mo à chaque affichage"))
        elif f.size > 300 * KB:
            issues.append(("major", f"elle pèse {fmt_bytes(f.size)} (au-delà de 300 Ko)"))
        saving = 0.0
        if dims:
            _, w, h = dims
            bpp = bytes_per_pixel(f.size, w, h)
            if w > 2000:
                target_w = 1600
                target = target_w * (h * target_w / w) * TARGET_BPP
                saving = max(saving, f.size - target)
                issues.append(("major", f"elle fait {w} px de large, plus que n'importe quel écran ne l'affiche "
                                        f"(redimensionnée à {target_w} px en WebP : ≈ {fmt_bytes(target)})"))
            if bpp > 1.0 and f.size > 20 * KB:
                target = w * h * TARGET_BPP
                saving = max(saving, f.size - target)
                issues.append(("major" if f.size > 100 * KB else "minor",
                               f"elle est mal compressée : {_num(bpp)} octets par pixel ; en WebP/AVIF vers "
                               f"{_num(TARGET_BPP)} octet par pixel, elle pèserait ≈ {fmt_bytes(target)}, soit "
                               f"{fmt_bytes(f.size - target)} économisés ({100 * (f.size - target) / f.size:.0f} %)"))
        expected = _EXT_FORMAT.get(f.ext)
        if real and expected and real != expected:
            issues.append(("minor", f"c'est un fichier {real.upper()} nommé {f.ext} : le navigateur et les CDN le "
                                    "servent avec un mauvais type, et le choix du format n'est pas maîtrisé"))
        if not issues:
            continue
        severity = _worst(s for s, _ in issues)
        dims_text = f"{dims[1]} × {dims[2]} px, " if dims else ""
        fmt_text = (real or f.ext[1:]).upper()
        heavy = f.size > 300 * KB
        title = (f"Image trop lourde : {name} ({fmt_bytes(f.size)})" if heavy else
                 f"Image mal compressée : {name} ({fmt_bytes(f.size)})" if any("compressée" in t for _, t in issues)
                 else f"Image surdimensionnée : {name}" if any("large" in t for _, t in issues)
                 else f"Format d'image mal nommé : {name}")
        description = (f"{f.path} ({fmt_text}, {dims_text}{fmt_bytes(f.size)}) : " + " ; ".join(t for _, t in issues)
                       + "." + (f" Économie estimée : ≈ {fmt_bytes(saving)} à chaque affichage."
                                if saving and not any("économisés" in t for _, t in issues) else ""))
        bpp_text = f" · {_num(bytes_per_pixel(f.size, dims[1], dims[2]))} o/px" if dims else ""
        out.append(_f("GREEN-ASSET", severity, title, f, None, f"{fmt_text} {dims_text}{fmt_bytes(f.size)}{bpp_text}",
                      description,
                      "Convertir en WebP ou AVIF (cwebp -q 75, avifenc), redimensionner à la taille d'affichage "
                      "réelle et servir plusieurs tailles avec srcset ; garder une extension conforme au format."))
    return out


# =============================================================================================
# HTML: <head> resources and images
# =============================================================================================

@dataclass
class _Tag:
    tag: str
    attrs: dict[str, str]
    line: int
    in_head: bool


class _Collector(HTMLParser):
    TAGS = {"script", "link", "img", "iframe", "video", "audio", "source"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags: list[_Tag] = []
        self.in_head = False

    def handle_starttag(self, tag, attrs):
        if tag == "head":
            self.in_head = True
        elif tag == "body":
            self.in_head = False
        if tag in self.TAGS:
            self.tags.append(_Tag(tag, {k: v or "" for k, v in attrs}, self.getpos()[0], self.in_head))

    handle_startendtag = handle_starttag

    def handle_endtag(self, tag):
        if tag == "head":
            self.in_head = False


def html_tags(content: str) -> list[_Tag]:
    c = _Collector()
    c.feed(content)
    c.close()
    return c.tags


_EXTERNAL = re.compile(r"^(?:https?:)?//", re.I)
_TRACKERS = re.compile(r"googletagmanager|google-analytics|gtag/js|/analytics\.js|hotjar|connect\.facebook\.net|"
                       r"fbevents|facebook\.com/tr|segment\.(?:com|io)|mixpanel|matomo|piwik|clarity\.ms|doubleclick|"
                       r"hs-scripts|intercom|fullstory|plausible\.io|analytics\.tiktok|snap\.licdn", re.I)


def _host(url: str) -> str:
    return urlsplit(url if not url.startswith("//") else "https:" + url).netloc


def google_fonts(url: str) -> list[tuple[str, int]]:
    """[(family, number of weights/styles)] requested by a Google Fonts URL (css and css2 APIs)."""
    parts = urlsplit(url if not url.startswith("//") else "https:" + url)
    families = parse_qs(parts.query).get("family", [])
    out = []
    if parts.path.startswith("/css2"):
        for fam in families:
            name, _, axes = fam.partition(":")
            count = len([t for t in axes.split("@", 1)[1].split(";") if t]) if "@" in axes else 1
            out.append((name.strip(), count))
    else:
        for fam in "|".join(families).split("|"):
            if fam:
                name, _, weights = fam.partition(":")
                out.append((name.strip(), len([w for w in weights.split(",") if w]) if weights else 1))
    return out


def _resource_url(t: _Tag) -> str:
    if t.tag == "link":
        return t.attrs.get("href", "")
    return t.attrs.get("src", "")


def _sentence(text: str) -> str:
    """Upper-case the first letter only (str.capitalize would lower-case DNS, TLS, Ko…)."""
    return text[:1].upper() + text[1:]


def _unminified(url: str) -> bool:
    path = urlsplit(url if not url.startswith("//") else "https:" + url).path.lower()
    return path.endswith(".js") and not path.endswith((".min.js", ".prod.js", ".production.js"))


# Third-party widgets heavy enough to matter on their own: (url pattern, what it is, weight, fix).
HEAVY_EMBEDS = (
    (re.compile(r"maps\.googleapis\.com/maps/api/js|google\.[a-z.]+/maps/embed|api-maps\.yandex|"
                r"api\.mapbox\.com/mapbox-gl-js", re.I),
     "Carte interactive", "plusieurs centaines de Ko de scripts, de tuiles et d'images (approximation), et des "
     "dizaines de requêtes",
     "Afficher une image statique de la carte avec un lien « Ouvrir la carte », ou ne charger la carte qu'au "
     "clic ou quand elle devient visible (IntersectionObserver) ; pour une <iframe>, ajouter loading=\"lazy\"."),
    (re.compile(r"youtube(?:-nocookie)?\.com/(?:embed|iframe_api)|player\.vimeo\.com|"
                r"platform\.twitter\.com/widgets|connect\.facebook\.net/[\w_]+/sdk", re.I),
     "Lecteur ou widget social intégré", "≈ 500 Ko à 1 Mo de scripts avant toute interaction (approximation)",
     "Afficher une miniature ou un lien, et ne charger le lecteur qu'au clic ; pour une <iframe>, ajouter "
     "loading=\"lazy\"."),
)
_DYN_SCRIPT = re.compile(r"""\.src\s*=\s*["'`]((?:https?:)?//[^"'`\s]+)|"""
                         r"""(?:import|getScript|loadScript)\s*\(\s*["'`]((?:https?:)?//[^"'`\s]+)""")


def _heavy_embed(url: str):
    return next((e for e in HEAVY_EMBEDS if e[0].search(url)), None)


def _runs_at_load(content: str, offset: int) -> tuple[bool, str | None]:
    """Is the code at `offset` run when the page loads? (top level, or a function called at top level
    or on DOMContentLoaded/load). Returns (answer, enclosing function name)."""
    fn = None
    for m in re.finditer(r"function\s+([\w$]+)\s*\(|(?:const|let|var)\s+([\w$]+)\s*=\s*(?:async\s*)?"
                         r"(?:function\b|\([^)]*\)\s*=>)", content[:offset]):
        fn = m[1] or m[2]
    if fn is None:
        return True, None
    name = re.escape(fn)
    called = re.search(r"^" + name + r"\s*\(", content, re.M) or re.search(
        r"(?:DOMContentLoaded|[\"']load[\"'])\s*,\s*" + name + r"\b|onload\s*=\s*" + name + r"\b", content)
    return bool(called), fn


def _dynamic_scripts(repo: Repo, page: RepoFile, tags: list[_Tag]):
    """Third-party scripts that the page's own JS files add at run time: [(file, line, url, at_load, fn)]."""
    base = PurePosixPath(page.path).parent
    known = {r.path for r in repo.files}
    out = []
    for t in tags:
        src = t.attrs.get("src", "").split("?")[0]
        if t.tag != "script" or not src or _EXTERNAL.match(src):
            continue
        path = src.lstrip("/") if src.startswith("/") else (base / src).as_posix()
        path = PurePosixPath(*[p for p in PurePosixPath(path).parts if p != "."]).as_posix()
        if path not in known:
            continue
        content = repo.read_text(path)
        js = next(r for r in repo.files if r.path == path)
        for m in _DYN_SCRIPT.finditer(content):
            at_load, fn = _runs_at_load(content, m.start())
            out.append((js, line_of(content, m.start()), m[1] or m[2], at_load, fn, content))
    return out


def scan_html(repo: Repo) -> list[Finding]:
    out = []
    for f, content in iter_text_files(repo, HTML_EXTS):
        lines = content.splitlines()
        tags = html_tags(content)
        external = [t for t in tags if _EXTERNAL.match(_resource_url(t))
                    and not (t.tag == "link" and t.attrs.get("rel", "").lower() in ("preconnect", "dns-prefetch"))]
        dynamic = _dynamic_scripts(repo, f, tags)
        hosts = sorted({_host(_resource_url(t)) for t in external} | {_host(d[2]) for d in dynamic})
        count = len(external) + len(dynamic)
        total = (f" La page charge {count} ressource(s) tierce(s) au total ({', '.join(hosts)})."
                 if count else "")

        # GREEN-THIRD-PARTY: heavy widgets (maps, video players) loaded on every visit
        for js, n, url, at_load, fn, js_content in dynamic:
            embed = _heavy_embed(url)
            if not (embed and at_load):
                continue
            _, what, weight, fix = embed
            js_lines = js_content.splitlines()
            how = f"dans {fn}(), appelée au chargement de la page" if fn else "au chargement de la page"
            out.append(_f("GREEN-THIRD-PARTY", "major", f"{what} chargée dès l'ouverture : {_host(url)}", js, n,
                          js_lines[n - 1] if n <= len(js_lines) else "",
                          f"{js.path} ajoute un script de {_host(url)} {how} : {weight}, téléchargés à chaque "
                          "visite, même si le visiteur ne fait jamais défiler la page jusqu'à ce bloc." + total,
                          fix))
        for t in tags:
            url = t.attrs.get("src", "")
            embed = _heavy_embed(url) if t.tag == "iframe" else None
            if embed and t.attrs.get("loading", "").lower() != "lazy":
                _, what, weight, fix = embed
                out.append(_f("GREEN-THIRD-PARTY", "major", f"{what} chargée dès l'ouverture : {_host(url)}", f,
                              t.line, lines[t.line - 1] if t.line <= len(lines) else "",
                              f"Cette <iframe> de {_host(url)} est chargée avec la page, sans loading=\"lazy\" : "
                              f"{weight}, téléchargés à chaque visite." + total, fix))

        # GREEN-THIRD-PARTY
        for t in tags:
            url = _resource_url(t)
            text = lines[t.line - 1] if t.line <= len(lines) else ""
            if t.tag == "link" and "fonts.googleapis.com" in url:
                fams = google_fonts(url)
                weights = sum(n for _, n in fams)
                if weights > 4 or len(fams) > 2:
                    detail = ", ".join(f"{name} {n}" for name, n in fams)
                    out.append(_f("GREEN-THIRD-PARTY", "major",
                                  f"Google Fonts : {len(fams)} familles, {weights} graisses", f, t.line, text,
                                  f"La page demande {len(fams)} familles et {weights} graisses ou styles ({detail}). "
                                  f"Chaque graisse est un fichier de ≈ 15 à 30 Ko en woff2 (approximation) : ≈ "
                                  f"{fmt_bytes(weights * 15 * KB)} à {fmt_bytes(weights * 30 * KB)} et autant de "
                                  "requêtes vers un domaine tiers, avant l'affichage du texte." + total,
                                  "Garder 1 famille (2 au plus) et 2 ou 3 graisses réellement utilisées, ou une police "
                                  "variable ; l'héberger soi-même en woff2 avec font-display: swap, ou utiliser une "
                                  "pile système : font-family: system-ui, sans-serif."))
                continue
            if t.tag != "script" or not _EXTERNAL.match(url):
                continue
            blocking = t.in_head and "async" not in t.attrs and "defer" not in t.attrs \
                and t.attrs.get("type", "").lower() != "module"
            tracker = bool(_TRACKERS.search(url))
            if not (blocking or tracker):
                continue
            host = _host(url)
            if blocking and tracker:
                title = f"Traceur tiers bloquant : {host}"
            elif blocking:
                title = f"Script tiers bloquant : {host}"
            else:
                title = f"Traceur tiers : {host}"
            why = []
            lib = next((h for h in HEAVY_LIBS.values() if h.lang == "js" and _CDN[h.name].search(urlsplit(url).path)), None)
            raw = lib is not None and _unminified(url)
            if blocking:
                weight = (f" ({lib.weight} en version minifiée ; ici la version non minifiée, environ 3 fois plus "
                          "lourde)" if raw else f" ({lib.weight}, approximation)") if lib else ""
                why.append("ce script externe est chargé dans le <head> sans async ni defer : le navigateur arrête "
                           "l'affichage de la page le temps d'une requête de plus vers un autre domaine (résolution "
                           "DNS et connexion TLS : souvent 100 à 300 ms sur mobile), du téléchargement"
                           + weight + " et de l'exécution du script")
            if tracker:
                why.append("c'est un outil d'analyse ou de suivi : requêtes et calculs supplémentaires à chaque page "
                           "vue, sans bénéfice pour l'utilisateur")
            fix = ("Supprimer le script s'il n'est pas utilisé ; sinon ajouter defer et l'héberger avec le site"
                   + (", en version minifiée (.min.js)" if raw else "") + ".")
            if tracker:
                fix = ("Supprimer le traceur s'il n'est pas indispensable ; sinon le charger en async et préférer "
                       "une mesure d'audience sans cookie et côté serveur (journaux, Matomo auto-hébergé).")
            elif lib is not None:
                fix += f" Mieux : s'en passer ({lib.default_alternative}), voir l'alerte GREEN-HEAVY-DEP."
            out.append(_f("GREEN-THIRD-PARTY", "major" if blocking else "minor", title, f, t.line, text,
                          _sentence(" ; ".join(why) + ".") + total, fix))

        # GREEN-IMG-ATTR
        missing_lazy = [t.line for t in tags if t.tag == "img" and t.attrs.get("loading", "").lower() != "lazy"]
        missing_size = [t.line for t in tags if t.tag == "img" and not ("width" in t.attrs and "height" in t.attrs)]
        if missing_lazy or missing_size:
            first = min(missing_lazy + missing_size)
            sizes = {r.path: r.size for r in repo.files}
            base = PurePosixPath(f.path).parent
            eager = 0
            for t in tags:
                src = t.attrs.get("src", "").split("?")[0]
                if t.tag == "img" and t.line in missing_lazy and src and not _EXTERNAL.match(src):
                    target = PurePosixPath(src.lstrip("/")) if src.startswith("/") else base / src
                    parts_ = []
                    for part in target.parts:          # resolve "..": the path stays inside the repo
                        if part == "..":
                            parts_ = parts_[:-1]
                        elif part != ".":
                            parts_.append(part)
                    eager += sizes.get("/".join(parts_), 0)
            parts = []
            if missing_lazy:
                parts.append(f"{len(missing_lazy)} image(s) sans loading=\"lazy\" (ligne(s) "
                             f"{', '.join(map(str, missing_lazy))})"
                             + (f", soit {fmt_bytes(eager)} téléchargés dès l'ouverture de la page" if eager else ""))
            if missing_size:
                parts.append(f"{len(missing_size)} sans width/height (ligne(s) {', '.join(map(str, missing_size))})")
            out.append(_f("GREEN-IMG-ATTR", "minor", "Images sans lazy-loading ni dimensions", f, first,
                          lines[first - 1],
                          "Dans cette page : " + " ; ".join(parts) + ". Sans lazy-loading, toutes les images sont "
                          "téléchargées même si le visiteur ne fait pas défiler la page ; sans dimensions, la mise "
                          "en page est recalculée à chaque image chargée.",
                          "<img src=\"p1.webp\" width=\"120\" height=\"120\" loading=\"lazy\" alt=\"…\"> "
                          "(sauf l'image principale visible au chargement, qui reste sans lazy)."))
    return out


# =============================================================================================
# Libraries: heavy ones, and the unused ones
# =============================================================================================

@dataclass(frozen=True)
class HeavyLib:
    name: str
    weight: str                 # approximate, hard-coded
    lang: str                   # "js" or "py"
    aliases: tuple[str, ...]    # default global names (CDN) / usual import aliases
    alternatives: dict[str, str]
    default_alternative: str


HEAVY_LIBS = {   # Approximate weights (min+gzip for the browser), not measured: orders of magnitude.
    "moment": HeavyLib("moment", "≈ 70 Ko min+gzip avec les locales (≈ 20 Ko sans)", "js", ("moment",),
                       {"format": "date.toLocaleString('fr-FR', {…}) ou Intl.DateTimeFormat",
                        "fromNow": "Intl.RelativeTimeFormat", "add": "date.setDate(date.getDate() + n)",
                        "diff": "date2 - date1 (millisecondes)", "isBefore": "date1 < date2"},
                       "Intl.DateTimeFormat et Date natifs, ou day.js (≈ 3 Ko)"),
    "lodash": HeavyLib("lodash", "≈ 25 Ko min+gzip pour la librairie entière", "js", ("_",),
                       {"size": "Object.keys(obj).length ou array.length", "get": "obj?.a?.b ?? valeur",
                        "cloneDeep": "structuredClone(obj)", "uniq": "[...new Set(array)]",
                        "isEmpty": "Object.keys(obj).length === 0", "map": "array.map()", "filter": "array.filter()",
                        "forEach": "array.forEach()", "merge": "{ ...a, ...b }", "debounce": "une fonction de 5 lignes",
                        "find": "array.find()", "includes": "array.includes()", "keys": "Object.keys()"},
                       "les méthodes natives d'Array et d'Object, ou un import ciblé (lodash-es/size)"),
    "jquery": HeavyLib("jquery", "≈ 30 Ko min+gzip", "js", ("$", "jQuery"),
                       {"$()": "document.querySelector / querySelectorAll", "ajax": "fetch()", "get": "fetch()",
                        "getJSON": "fetch(url).then(r => r.json())", "post": "fetch(url, { method: 'POST' })",
                        "on": "addEventListener", "off": "removeEventListener", "click": "addEventListener('click')",
                        "addClass": "classList.add", "removeClass": "classList.remove",
                        "toggleClass": "classList.toggle", "hasClass": "classList.contains",
                        "hide": "element.hidden = true", "show": "element.hidden = false",
                        "text": "element.textContent", "html": "element.innerHTML (textContent si c'est du texte)",
                        "val": "input.value", "attr": "getAttribute / setAttribute",
                        "removeAttr": "element.removeAttribute()", "css": "element.style",
                        "append": "element.append()", "remove": "element.remove()", "each": "forEach()",
                        "ready": "<script defer> ou DOMContentLoaded"},
                       "querySelector, addEventListener, classList et fetch natifs"),
    "axios": HeavyLib("axios", "≈ 14 Ko min+gzip", "js", ("axios",),
                      {"get": "fetch(url)", "post": "fetch(url, { method: 'POST', body })", "axios()": "fetch()"},
                      "fetch(), natif dans les navigateurs et Node 18+"),
    "request": HeavyLib("request", "déprécié, ≈ 50 paquets installés avec ses dépendances", "js", ("request",),
                        {"request()": "fetch() (Node 18+)", "get": "fetch()", "post": "fetch(url, { method: 'POST' })"},
                        "fetch(), natif dans Node 18+"),
    "pandas": HeavyLib("pandas", "≈ 60 Mo installés avec numpy, ≈ 0,5 s d'import et plusieurs dizaines de Mo de "
                       "mémoire par processus", "py", ("pd", "pandas"),
                       {"read_csv": "le module csv", "DataFrame": "une liste de dictionnaires",
                        "read_sql": "cursor.fetchall()"},
                       "la bibliothèque standard (csv, statistics, sqlite3) ou des listes de dictionnaires"),
    "numpy": HeavyLib("numpy", "≈ 30 Mo installés", "py", ("np", "numpy"),
                      {"mean": "statistics.mean", "sum": "sum()", "array": "une liste"},
                      "la bibliothèque standard (statistics, math, sum)"),
}


def _js_imports(content: str, name: str) -> list[tuple[int, set[str], set[str]]]:
    """[(offset, aliases, named imports)] for each import/require of the whole package `name`."""
    q = re.escape(name)
    out = []
    for m in re.finditer(r"import\s+(?P<what>[\w$*{}\s,]+?)\s+from\s+[\"']" + q + r"[\"']", content):
        what = m["what"]
        named = set(re.findall(r"(\w+)(?:\s+as\s+\w+)?", (re.search(r"\{([^}]*)\}", what) or [None, ""])[1]))
        aliases = {a for a in re.findall(r"(?:\*\s+as\s+)?([\w$]+)", re.sub(r"\{[^}]*\}", "", what)) if a != "as"}
        out.append((m.start(), aliases, named))
    for m in re.finditer(r"(?:const|let|var)\s+(?P<what>[\w$]+|\{[^}]*\})\s*=\s*require\(\s*[\"']" + q + r"[\"']\s*\)",
                         content):
        what = m["what"]
        if what.startswith("{"):
            out.append((m.start(), set(), set(re.findall(r"(\w+)", what))))
        else:
            out.append((m.start(), {what}, set()))
    return out


def _py_imports(content: str, name: str) -> list[tuple[int, set[str], set[str]]]:
    out = []
    for m in re.finditer(r"^\s*import\s+" + re.escape(name) + r"\b(?:\s+as\s+(\w+))?", content, re.M):
        out.append((m.start(), {m[1] or name}, set()))
    for m in re.finditer(r"^\s*from\s+" + re.escape(name) + r"(?:\.\w+)*\s+import\s+([\w\s,()]+)", content, re.M):
        out.append((m.start(), set(), set(re.findall(r"\w+", m[1])) - {"as"}))
    return out


def count_calls(lib: str, aliases: set[str], code: str) -> set[str]:
    """Distinct functions of a library called in `code`, through the given aliases."""
    used: set[str] = set()
    for alias in aliases:
        a = re.escape(alias)
        start = r"(?<![\w$.])" + a
        for m in re.finditer(start + r"\s*\.\s*([A-Za-z_$][\w$]*)", code):
            used.add(m[1])
        # alias(...).method   (moment().format, $(sel).hide, _(x).map)
        for m in re.finditer(start + r"\s*\((?:[^()]|\([^()]*\))*\)\s*\.\s*([A-Za-z_$][\w$]*)", code):
            used.add(m[1])
        if re.search(start + r"\s*\(", code) and lib in ("jquery", "axios", "request", "moment"):
            if not re.search(start + r"\s*\((?:[^()]|\([^()]*\))*\)\s*\.", code) or lib in ("jquery", "axios", "request"):
                used.add(f"{alias}()" if lib != "moment" else "moment()")
    return used


_CDN = {name: re.compile(r"(?:^|[/@])" + re.escape(name) + r"(?:[@./-]|$)", re.I) for name in HEAVY_LIBS}


def _declared_js(repo: Repo) -> dict[str, tuple[RepoFile, int]]:
    out = {}
    for f in repo.files:
        if PurePosixPath(f.path).name != "package.json":
            continue
        try:
            content = repo.read_text(f.path)
            data = json.loads(content)
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict):
            continue
        for section in ("dependencies",):
            deps = data.get(section)
            if not isinstance(deps, dict):
                continue
            start = max(content.find(f'"{section}"'), 0)
            for dep in deps:
                m = re.compile(r'"' + re.escape(dep) + r'"\s*:').search(content, start)
                out[dep] = (f, line_of(content, m.start()) if m else 1)
    return out


def _requirements(repo: Repo) -> dict[str, tuple[RepoFile, int]]:
    out = {}
    for f in repo.files:
        if not re.fullmatch(r"requirements[\w.-]*\.(?:txt|in)", PurePosixPath(f.path).name):
            continue
        for n, raw in enumerate(repo.read_text(f.path).splitlines(), start=1):
            text = raw.split(" #", 1)[0].strip()
            m = re.match(r"([A-Za-z0-9][\w.-]*)", text)
            if text and not text.startswith(("#", "-")) and m and "://" not in text:
                out[m[1]] = (f, n)
    return out


def scan_heavy_deps(repo: Repo) -> list[Finding]:
    js_files = list(iter_text_files(repo, JS_EXTS))
    py_files = list(iter_text_files(repo, {".py"}))
    html_files = list(iter_text_files(repo, HTML_EXTS))
    js_code = "\n".join(c for _, c in js_files)
    py_code = "\n".join(c for _, c in py_files)
    declared = _declared_js(repo)
    out = []
    for lib in HEAVY_LIBS.values():
        files = js_files if lib.lang == "js" else py_files
        imports = []        # (file, line, aliases, named)
        for f, content in files:
            finder = _js_imports if lib.lang == "js" else _py_imports
            for offset, aliases, named in finder(content, lib.name):
                imports.append((f, line_of(content, offset), aliases, named))
        cdn = []
        if lib.lang == "js":
            for f, content in html_files:
                for t in html_tags(content):
                    if t.tag == "script" and _EXTERNAL.match(t.attrs.get("src", "")) \
                            and _CDN[lib.name].search(urlsplit(t.attrs["src"]).path or t.attrs["src"]):
                        cdn.append((f, t.line, t.attrs["src"]))
        if not imports and not cdn:
            continue  # declared only: GREEN-UNUSED-DEP's job
        aliases = set().union(*(a for _, _, a, _ in imports)) if imports else set()
        named = set().union(*(n for _, _, _, n in imports)) if imports else set()
        if cdn or not aliases:
            aliases |= set(lib.aliases) if (cdn or not named) else set()
        used = count_calls(lib.name, aliases, js_code if lib.lang == "js" else py_code) | named
        used_lines = []
        for f, content in files:
            for n, _ in find_lines(content, r"(?<![\w$.])(?:" + "|".join(re.escape(a) for a in aliases | named)
                                   + r")\s*[.(]") if aliases | named else []:
                if not any(f == g and n == ln for g, ln, _, _ in imports):
                    used_lines.append(f"{f.path}:{n}")
        double = bool(cdn and imports)
        where_import = imports[0] if imports else None
        f0, line0 = (where_import[0], where_import[1]) if where_import else cdn[0][:2]
        content0 = repo.read_text(f0.path).splitlines()
        alts = [f"{fn} → {lib.alternatives[fn.rstrip('()') if fn.endswith('()') and fn.rstrip('()') in lib.alternatives else fn]}"
                for fn in sorted(used) if (fn.rstrip("()") if fn.endswith("()") else fn) in lib.alternatives
                or fn in lib.alternatives]
        covered = {fn for fn in used if fn in lib.alternatives or fn.rstrip("()") in lib.alternatives}
        missing = sorted(used - covered)
        few = len(used) <= 3
        severity = "major" if (few or double) else "minor"
        facts = []
        if double:
            facts.append(f"{lib.name} est chargé deux fois : par un CDN ({', '.join(f'{f.path}:{n}' for f, n, _ in cdn)}) "
                         f"et par npm ({', '.join(f'{f.path}:{n}' for f, n, _, _ in imports) or 'package.json'})")
        raw = [url for _, _, url in cdn if _unminified(url)]
        if raw:
            facts.append(f"la version chargée n'est pas minifiée ({PurePosixPath(urlsplit(raw[0]).path).name}) : "
                         "environ 3 fois plus lourde que la version .min.js")
        if not used:
            facts.append(f"aucune fonction de {lib.name} n'est appelée dans le code")
        else:
            facts.append(f"{len(used)} fonction(s) distincte(s) seulement : {', '.join(sorted(used))}"
                         + (f" (utilisée(s) en {', '.join(used_lines[:6])})" if used_lines else "") if few else
                         f"{len(used)} fonctions distinctes utilisées")
        title = (f"{lib.name} chargé en double (CDN + npm)" if double else
                 f"{lib.name} chargé mais jamais utilisé" if not used else
                 f"{lib.name} entier pour une seule fonction" if len(used) == 1 else
                 f"{lib.name} entier pour {len(used)} fonctions" if few else f"Librairie lourde : {lib.name}")
        out.append(_f("GREEN-HEAVY-DEP", severity, title, f0, line0,
                      content0[line0 - 1] if line0 <= len(content0) else "",
                      f"{lib.name} pèse {lib.weight} (approximation) ; " + " ; ".join(facts) + ".",
                      ("Remplacer par du natif : " + " ; ".join(alts) + "."
                       + (f" Pour {', '.join(missing)} : {lib.default_alternative}." if missing else "")
                       if alts else f"Remplacer par {lib.default_alternative}.")
                      + (" Et ne le charger qu'une fois : retirer le <script> du CDN." if double else "")
                      + ("" if alts or not used else f" Alternative générale : {lib.default_alternative}.")))
    return out


IMPORT_NAMES = {   # PyPI name -> import names, when they differ
    "pyyaml": ["yaml"], "beautifulsoup4": ["bs4"], "pillow": ["PIL"], "python-dateutil": ["dateutil"],
    "scikit-learn": ["sklearn"], "opencv-python": ["cv2"], "opencv-python-headless": ["cv2"],
    "psycopg2-binary": ["psycopg2"], "mysqlclient": ["MySQLdb"], "python-dotenv": ["dotenv"],
    "pycryptodome": ["Crypto"], "pycryptodomex": ["Cryptodome"], "pycrypto": ["Crypto"], "attrs": ["attr", "attrs"],
    "protobuf": ["google.protobuf"], "pyjwt": ["jwt"], "python-jose": ["jose"], "flask-cors": ["flask_cors"],
    "django-cors-headers": ["corsheaders"], "djangorestframework": ["rest_framework"],
    "python-multipart": ["multipart"], "msgpack-python": ["msgpack"], "typing-extensions": ["typing_extensions"],
    "github-copilot-sdk": ["copilot"],
}
# Packages that are used without being imported by name: another package loads them.
IMPLIED_BY = {
    "httpx": {"fastapi.testclient", "starlette.testclient"},   # the TestClient runs on httpx
    "python-multipart": {"fastapi", "starlette"},              # form uploads
    "jinja2": {"fastapi.templating", "starlette.templating", "flask"},
}
PY_TOOLS = {"gunicorn", "uvicorn", "waitress", "hypercorn", "daphne", "pytest", "black", "flake8", "mypy", "ruff",
            "isort", "pylint", "coverage", "tox", "wheel", "setuptools", "pip", "twine", "pre-commit", "ipython",
            "jupyter", "supervisor", "pytest-cov"}


def import_names(requirement: str) -> set[str]:
    """Possible import names of a PyPI package: pyyaml -> {'yaml', …}, Flask-Login -> {'flask_login'}."""
    key = requirement.lower()
    names = {n.lower() for n in IMPORT_NAMES.get(key, [])}
    base = key.replace("-", "_").replace(".", "_")
    names |= {base, base.removeprefix("python_")}
    if key.startswith("py") and len(key) > 4:
        names.add(base[2:])
    return names


def scan_unused_deps(repo: Repo) -> list[Finding]:
    out = []
    # Usage is searched in every file, excluded ones too: tests use the dev dependencies.
    web = "\n".join(c for _, c in iter_text_files(repo, JS_EXTS | HTML_EXTS | CSS_EXTS, include_excluded=True))
    scripts = ""
    for f in repo.files:
        if PurePosixPath(f.path).name == "package.json":
            try:
                scripts += " ".join(str(v) for v in (json.loads(repo.read_text(f.path)).get("scripts") or {}).values())
            except (OSError, ValueError, AttributeError):
                pass
    for dep, (f, n) in _declared_js(repo).items():
        q = re.escape(dep)
        used = re.search(r"(?:from\s*|import\s*\(?\s*|require\s*\(\s*|@import\s+(?:url\()?)[\"'~]*" + q
                         + r"(?:/[^\"']*)?[\"']|node_modules/" + q + r"/", web) or re.search(r"\b" + q + r"\b", scripts)
        if used or dep.startswith("@types/"):
            continue
        text = repo.read_text(f.path).splitlines()[n - 1]
        weight = HEAVY_LIBS[dep].weight + " (approximation)" if dep in HEAVY_LIBS else "son poids et celui de ses dépendances"
        out.append(_f("GREEN-UNUSED-DEP", "minor", f"Dépendance jamais importée : {dep}", f, n, text,
                      f"{dep} est déclaré dans {f.path} mais aucun fichier ne l'importe ni ne le requiert : chaque "
                      f"npm install télécharge et stocke {weight} pour rien, et la surface de mise à jour grandit.",
                      f"npm uninstall {dep}"))
    imported: set[str] = set()
    strings: set[str] = set()
    for _, content in iter_text_files(repo, {".py"}, include_excluded=True):
        for m in re.finditer(r"^\s*(?:import\s+([\w.]+(?:\s*,\s*[\w.]+)*)|from\s+([\w.]+)\s+import)", content, re.M):
            for name in (m[1] or m[2]).split(","):
                parts = name.strip().lower().split(".")
                imported |= {".".join(parts[:i]) for i in range(1, len(parts) + 1)}
        strings |= {s.lower() for s in re.findall(r"[\"']([\w.]+)[\"']", content)}
    for req, (f, n) in _requirements(repo).items():
        if req.lower() in PY_TOOLS:
            continue
        names = import_names(req)
        if names & imported or names & strings or IMPLIED_BY.get(req.lower(), set()) & imported:
            continue
        text = repo.read_text(f.path).splitlines()[n - 1]
        weight = HEAVY_LIBS[req.lower()].weight + " (approximation)" if req.lower() in HEAVY_LIBS else \
            "le paquet et ses dépendances"
        out.append(_f("GREEN-UNUSED-DEP", "minor", f"Dépendance jamais importée : {req}", f, n, text,
                      f"{req} est déclaré dans {f.path} mais aucun module Python ne l'importe (nom d'import "
                      f"attendu : {', '.join(sorted(names))}) : chaque installation et chaque image de déploiement "
                      f"embarquent {weight} pour rien.",
                      f"Retirer la ligne « {text.strip()} » de {f.path}."))
    return out


# =============================================================================================
# Loops, polling, data
# =============================================================================================

def _match(content: str, i: int, limit: int = 20000) -> int:
    """Index of the bracket closing the one at i (quotes respected), or len(content)."""
    pairs = {"(": ")", "{": "}", "[": "]"}
    stack, quote = [pairs[content[i]]], None
    j = i + 1
    stop = min(len(content), i + limit)
    while j < stop:
        c = content[j]
        if quote:
            if c == "\\":
                j += 1
            elif c == quote:
                quote = None
        elif c in "\"'`":
            quote = c
        elif c in pairs:
            stack.append(pairs[c])
        elif c == stack[-1]:
            stack.pop()
            if not stack:
                return j
        j += 1
    return stop


@dataclass
class Loop:
    line: int        # line of the loop head
    start: int       # body offsets
    end: int
    nested: bool = False


_JS_LOOP = re.compile(r"\b(for|while)\s*\(|\.(?:forEach|map|flatMap|filter|reduce|some|every)\s*\(")
_PY_LOOP = re.compile(r"^([ \t]*)(?:async[ \t]+)?(?:for|while)\b[^\n]*:[ \t]*(?:#[^\n]*)?$", re.M)
_PY_COMPREHENSION = re.compile(r"\bfor\s+[\w\s,()]+?\s+in\s")


def _opener(content: str, i: int, limit: int = 600) -> int | None:
    """Index of the unmatched bracket that encloses position i, if any (a comprehension)."""
    depth = 0
    for j in range(i - 1, max(-1, i - limit), -1):
        c = content[j]
        if c in ")]}":
            depth += 1
        elif c in "([{":
            if depth == 0:
                return j
            depth -= 1
    return None


def find_loops(content: str, python: bool) -> list[Loop]:
    loops: list[Loop] = []
    if python:
        lines = content.split("\n")
        offsets = [0]
        for line in lines:
            offsets.append(offsets[-1] + len(line) + 1)
        for m in _PY_LOOP.finditer(content):
            head = line_of(content, m.start())
            indent = len(m[1].expandtabs())
            last = head
            for k in range(head, len(lines)):
                text = lines[k]
                if not text.strip():
                    continue
                if len(text) - len(text.lstrip()) <= indent and len(text.expandtabs()) - len(text.expandtabs().lstrip()) <= indent:
                    break
                last = k + 1
            if last > head:
                loops.append(Loop(head, offsets[head], offsets[last] - 1))
        for m in _PY_COMPREHENSION.finditer(content):
            line_start = content.rfind("\n", 0, m.start()) + 1
            if re.match(r"[ \t]*(?:async[ \t]+)?for\b", content[line_start:]) and \
                    content[line_start:m.start()].strip() in ("", "async"):
                continue      # a for statement, handled above
            opener = _opener(content, m.start())
            if opener is not None:
                loops.append(Loop(line_of(content, m.start()), opener, _match(content, opener)))
    else:
        for m in _JS_LOOP.finditer(content):
            paren = m.end() - 1
            close = _match(content, paren)
            if m[1]:   # for / while: the body follows the parentheses
                j = close + 1
                while j < len(content) and content[j] in " \t\r\n":
                    j += 1
                if j < len(content) and content[j] == "{":
                    start, end = j, _match(content, j)
                elif j < len(content) and content[j] != ";":
                    nl = content.find("\n", j)
                    start, end = j, len(content) if nl < 0 else nl
                else:
                    continue   # do { } while (…);
            else:      # array method: the callback is in the parentheses
                start, end = paren, close
            loops.append(Loop(line_of(content, m.start()), start, end))
    for loop in loops:
        loop.nested = any(o is not loop and o.start < loop.start and loop.end <= o.end for o in loops)
    return loops


_JS_REQUEST = re.compile(r"\bfetch\s*\(|\baxios(?:\.\w+)?\s*\(|\$\.(?:ajax|get|post|getJSON)\s*\(|new\s+XMLHttpRequest"
                         r"|\.(?:query|execute)\s*\(|\b[A-Z]\w*\.(?:find|findOne|findById|findAll|findMany|count)\s*\("
                         r"|\.(?:findOne|findById|findMany|findUnique)\s*\(")
_PY_REQUEST = re.compile(r"\.(?:execute|executemany|query)\s*\(|\b(?:requests|httpx|session|client)\.(?:get|post|put|"
                         r"patch|delete|request)\s*\(|\.objects\.(?:get|filter|all|exclude)\s*\(|\burlopen\s*\("
                         r"|\.find(?:_one)?\s*\(\s*(?:\{|\))"
                         r"|\b(?:db|mongo|collection|coll|\w+_collection)\b[\w.]*\.find(?:_one)?\s*\(")
_LOOP_COST = re.compile(r"\.(?:querySelector(?:All)?|getElementById|getElementsBy\w+)\s*\(|\.(?:offset(?:Height|Width|"
                        r"Top|Left)|client(?:Height|Width)|scroll(?:Height|Top))\b|getBoundingClientRect\s*\(|"
                        r"getComputedStyle\s*\(|JSON\.(?:parse|stringify)\s*\(|new\s+RegExp\s*\(|"
                        r"\bjson\.loads?\s*\(|(?<![\w.])open\s*\(|readFileSync\s*\(|\.read_text\s*\(|\bfs\.readFile\s*\(")
_SERVER_JS = re.compile(r"(?:require\(\s*|from\s+)[\"'](?:express|koa|fastify|@hapi/hapi|http|pg|mysql2?|mongoose|"
                        r"sequelize|@prisma/client|knex|sqlite3|better-sqlite3)[\"']")


def _is_server(f: RepoFile, content: str) -> bool:
    if f.ext in SERVER_EXTS:
        return True
    parts = set(PurePosixPath(f.path).parts[:-1])
    return bool(_SERVER_JS.search(content)) or bool(parts & {"server", "api", "backend", "routes", "controllers"})


_RETRY = re.compile(r"\b(?:attempts?|retr(?:y|ies)|tries|tentatives?|essais?)\b", re.I)
_SLEEP = re.compile(r"\b(?:time\.)?sleep\s*\(|\bsetTimeout\s*\(|\bdelay\s*\(|\bbackoff\b", re.I)
# Parsing and file reads: costly only if the same work is repeated, i.e. if their subject does not
# change from one iteration to the next (a regex built from the item, the item's own file: needed).
_PER_ITEM_OPS = re.compile(r"JSON\.parse|new\s+RegExp|re\.compile|json\.loads?|open|readFileSync|read_text|"
                           r"fs\.readFile")


def _in_iterable(before: str) -> bool:
    """In a comprehension, is this position in the iterable ('for x in <here>'), evaluated once?"""
    m = re.search(r"\bfor\b.+?\bin\b", before, re.S)
    return bool(m) and not re.search(r"\bif\b", before[m.end():])


def _is_retry(code: str, loop: Loop) -> bool:
    """A retry loop (for attempt in range(3), while True + sleep): repeated on failure, not per item."""
    lines = code.splitlines()
    head = lines[loop.line - 1] if loop.line <= len(lines) else ""
    body = code[loop.start:loop.end]
    return bool(_RETRY.search(head)) or (bool(_SLEEP.search(body)) and bool(_RETRY.search(body)))


def _loop_names(code: str, loop: Loop, python: bool) -> set[str]:
    """Names that change at each iteration: the loop variables and what the body assigns."""
    head_start = code.rfind("\n", 0, max(loop.start - 1, 0)) + 1
    head = code[head_start:loop.start + 200] if not python else code[head_start:loop.start]
    body = code[loop.start:loop.end]
    names: set[str] = set()
    if python:
        for target in re.findall(r"\bfor\s+(.+?)\s+in\b", head + "\n" + body):   # nested loops too
            names |= set(re.findall(r"[A-Za-z_]\w*", target))
        names |= set(re.findall(r"^\s*([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*[+\-*/]?=(?!=)", body, re.M))
        names |= set(re.findall(r"\bas\s+([A-Za-z_]\w*)", body))
    else:
        both = head + "\n" + body   # this loop and the nested ones
        for target in re.findall(r"\bfor\s*\(\s*(?:const|let|var)?\s*([^;]+?)\s+(?:of|in)\b", both) \
                + re.findall(r"\bfor\s*\(\s*(?:const|let|var)?\s*([\w$]+)\s*=", both) \
                + [a or b or c for a, b, c in re.findall(
                    r"function\s*\(([^)]*)\)|\(([^()]*)\)\s*=>|([\w$]+)\s*=>", both)]:
            names |= set(re.findall(r"[A-Za-z_$][\w$]*", target))
        names |= set(re.findall(r"\b(?:const|let|var)\s+([\w$]+)\s*=", body))
    return names - {"const", "let", "var", "in", "of"}


def _same_each_time(content: str, code: str, loop: Loop, op_end: int, op: str, python: bool) -> bool:
    """Does this parsing or file read work on the same subject at every iteration?"""
    names = _loop_names(code, loop, python)
    paren = code.find("(", op_end - 1)
    subject = call_args(content, paren)[:1] if paren >= 0 else []
    if op == "read_text":   # path.read_text(): the subject is the receiver
        line_start = content.rfind("\n", 0, op_end) + 1
        subject = [content[line_start:op_end]]
    text = " ".join(subject)
    return bool(text) and not any(re.search(r"(?<![\w$])" + re.escape(n) + r"(?![\w$])", text) for n in names)


def scan_loops(repo: Repo) -> list[Finding]:
    out = []
    for f, content in iter_text_files(repo, JS_EXTS | SERVER_EXTS):
        python = f.ext == ".py"
        content, code = code_views(content, f.ext)   # no comments; strings blanked in `code`
        loops = find_loops(code, python)
        if not loops:
            continue
        lines = content.splitlines()
        server = _is_server(f, content)
        request_rx = _PY_REQUEST if python else _JS_REQUEST
        seen_req: set[int] = set()
        costs: dict[int, tuple[str, Loop, str]] = {}     # line -> (severity, loop, operation): worst one kept
        for loop in sorted(loops, key=lambda lp: lp.start):
            body = code[loop.start:loop.end]
            retry = _is_retry(code, loop)
            for m in (() if retry else request_rx.finditer(body)):
                n = line_of(content, loop.start + m.start())
                if n in seen_req or lines[n - 1].lstrip().startswith(("#", "//", "*")):
                    continue
                seen_req.add(n)
                severity = "critical" if server else "major"
                kind = "base de données" if re.search(r"execute|query|find|objects", m[0]) else "réseau"
                out.append(_f("GREEN-LOOP-REQUEST", severity,
                              "Requête N+1 dans une boucle" if server else "Requêtes réseau dans une boucle",
                              f, n, lines[n - 1],
                              f"Une requête {kind} est lancée à chaque tour de la boucle de la ligne {loop.line} : "
                              f"pour N éléments, N allers-retours au lieu d'un seul, soit 50 requêtes pour 50 éléments"
                              + (" (problème N+1 : la charge de la base croît avec chaque élément demandé)."
                                 if server else
                                 " ; avec await dans la boucle, elles sont en plus faites l'une après l'autre : "
                                 "50 × la latence du réseau avant d'afficher le résultat."),
                              ("Une seule requête pour tous les éléments : SELECT … WHERE user_id IN (?, ?, …) ou une "
                               "jointure." if server else
                               "Un seul appel groupé côté API (/api/prices?ids=1,2,3), ou au minimum "
                               "await Promise.all(ids.map(…)), avec un cache des réponses.")))
            for m in _LOOP_COST.finditer(body):
                n = line_of(content, loop.start + m.start())
                if n in seen_req or lines[n - 1].lstrip().startswith(("#", "//", "*")):
                    continue
                op = _PER_ITEM_OPS.search(m[0])
                if op and not _same_each_time(content, code, loop, loop.start + m.end(), op[0], python):
                    continue   # parses or reads the current item: needed at each iteration
                if python and code[loop.start] in "([{" and _in_iterable(body[:m.start()]):
                    continue   # [x for x in json.loads(…)]: the source is evaluated once
                severity = "major" if loop.nested else "minor"
                if n not in costs or _RANK[severity] > _RANK[costs[n][0]]:
                    costs[n] = (severity, loop, m[0].strip(".( "))
        for n, (severity, loop, operation) in sorted(costs.items()):
            out.append(_f("GREEN-LOOP-COST", severity, "Traitement coûteux répété dans une boucle", f, n,
                          lines[n - 1],
                          f"« {operation} » est exécuté à chaque tour de la boucle de la ligne {loop.line}"
                          + (", elle-même dans une autre boucle" if loop.nested else "")
                          + " : recherche dans le DOM, calcul de mise en page, parsing ou lecture de fichier "
                          "répétés alors que le résultat pourrait être calculé une fois.",
                          "Sortir l'opération de la boucle (mettre l'élément, la regex ou le fichier lu dans une "
                          "variable avant), et grouper les lectures de mise en page avant les écritures."))
    return out


def _delay_ms(text: str) -> int | None:
    t = text.replace("_", "").strip()
    if re.fullmatch(r"\d+(?:\s*\*\s*\d+)*", t):
        value = 1
        for part in t.split("*"):
            value *= int(part)
        return value
    return None


_FUNC_DEF = r"(?:function\s+{name}\s*\(|(?:const|let|var)\s+{name}\s*=\s*(?:async\s*)?(?:function\b|\([^)]*\)\s*=>|[\w$]+\s*=>))"


def _function_body(content: str, name: str) -> tuple[int, int] | None:
    m = re.search(_FUNC_DEF.format(name=re.escape(name)), content)
    if not m:
        return None
    brace = content.find("{", m.end() - 1)
    if brace < 0:
        return None
    return brace, _match(content, brace)


def scan_polling(repo: Repo) -> list[Finding]:
    out = []
    for f, content in iter_text_files(repo, JS_EXTS | HTML_EXTS):
        content, code = code_views(content, f.ext)
        lines = content.splitlines()
        for m in re.finditer(r"\b(setInterval|setTimeout)\s*(\()", code):
            args = call_args(content, m.start(2))
            if len(args) < 2:
                continue
            delay = _delay_ms(args[1])
            if delay is None or delay >= 30000:
                continue
            callback = args[0]
            body = callback
            if re.fullmatch(r"[\w$]+", callback):
                span = _function_body(content, callback)
                if span is None:
                    continue
                body = content[span[0]:span[1]]
                if m[1] == "setTimeout" and not span[0] < m.start() < span[1]:
                    continue      # a single delayed call, not a recursive loop
            elif m[1] == "setTimeout":
                continue
            if not _JS_REQUEST.search(body):
                continue
            n = line_of(content, m.start())
            per_minute = 60000 / delay
            every = "secondes" if delay == 1000 else f"{_num(delay / 1000, 0 if delay % 1000 == 0 else 1)} s"
            out.append(_f("GREEN-POLLING", "critical" if delay < 5000 else "major",
                          f"Polling réseau toutes les {every}", f, n, lines[n - 1],
                          f"{m[1]} interroge le serveur toutes les {every} : {per_minute:.0f} requête(s) par minute et "
                          f"par utilisateur, soit {f'{per_minute * 60:,.0f}'.replace(',', ' ')} par heure et par onglet "
                          "ouvert, même quand rien n'a changé.",
                          "Rafraîchir après une action de l'utilisateur, ou pousser les changements depuis le serveur ; "
                          "à défaut, un intervalle de 30 s ou plus et des réponses 304 avec ETag."))
    return out


_ROUTE = re.compile(r"@\w+\.(?:route|get|post|put|patch|delete)\(|\b(?:app|router)\.(?:get|post|put|patch|delete)\s*\(|"
                    r"\bAPIRouter\b|\burlpatterns\b")


def scan_data(repo: Repo) -> list[Finding]:
    out = []
    for f, content in iter_text_files(repo, JS_EXTS | SERVER_EXTS):
        original = content
        content, code = code_views(content, f.ext)
        lines = content.splitlines()
        route = bool(_ROUTE.search(code))
        hits: dict[int, list[str]] = {}
        for m in re.finditer(r"\bSELECT\s+\*\s+FROM\b", content, re.I):   # a query, not "SELECT * lit…"
            literal = string_at(original, f.ext, m.start())
            if literal and re.search(r"\(\s*\\[\"']\s*SELECT\s+\*", literal, re.I):
                continue   # SQL quoted inside a text (a fix example, documentation), not a query
            n = line_of(content, m.start())
            if "SELECT" not in " ".join(hits.get(n, [])):
                hits.setdefault(n, []).append("SELECT * lit toutes les colonnes, même celles qui ne sont pas utilisées")
        for n, _ in find_lines(code, re.compile(r"\.fetchall\s*\(|\.all\s*\(\s*\)")):
            text = lines[n - 1]
            if not re.search(r"\b(?:LIMIT|OFFSET|FETCH\s+FIRST|TOP\s+\d|paginate)\b", text, re.I):
                hits.setdefault(n, []).append("la liste est renvoyée entière, sans LIMIT ni pagination")
        for n, _ in find_lines(code, re.compile(r"\.find\(\s*(?:\{\s*\})?\s*\)")):
            text = lines[n - 1]
            if f.ext in JS_EXTS and not re.search(r"\[\]|\.find\(\s*\)\s*;?\s*$", text) or "{}" in text:
                hits.setdefault(n, []).append("find({}) sans filtre charge toute la collection")
        for n, reasons in sorted(hits.items()):
            if lines[n - 1].lstrip().startswith(("#", "//", "*")):
                continue
            out.append(_f("GREEN-DATA", "major" if route else "minor",
                          "Données chargées en trop" if len(reasons) > 1 or "SELECT" not in reasons[0]
                          else "SELECT * : colonnes inutiles", f, n, lines[n - 1],
                          "Surconsommation de données : " + " ; ".join(reasons)
                          + (". La requête est dans une route exposée : le surcoût se répète à chaque appel."
                             if route else "."),
                          "Sélectionner seulement les colonnes affichées (SELECT id, name, price FROM …) et paginer "
                          "les listes (LIMIT ? OFFSET ?, ou une pagination par curseur)."))
    return out


# =============================================================================================
# Fonts and debug code
# =============================================================================================

def scan_fonts(repo: Repo) -> list[Finding]:
    out = []
    fonts = [f for f in repo.files if f.ext in FONT_EXTS]
    for f in fonts:
        if f.ext != ".woff2":
            out.append(_f("GREEN-FONT", "minor", f"Police hors woff2 : {PurePosixPath(f.path).name}", f, None,
                          f"{f.ext[1:].upper()} · {fmt_bytes(f.size)}",
                          f"{f.path} ({fmt_bytes(f.size)}) est au format {f.ext[1:]} : le woff2 est ≈ 30 % plus léger "
                          f"que le woff et 50 à 70 % plus léger qu'un ttf/otf (approximation), soit ≈ "
                          f"{fmt_bytes(f.size * 0.5)} économisés ici.",
                          "Convertir en woff2 (fonttools, woff2_compress) et ne garder que les glyphes utilisés."))
    if len(fonts) > 4:
        out.append(_f("GREEN-FONT", "minor", f"{len(fonts)} fichiers de police", None, None, None,
                      f"Le projet contient {len(fonts)} fichiers de police ({fmt_bytes(sum(f.size for f in fonts))}) : "
                      "chaque graisse ou style est un téléchargement de plus.",
                      "Limiter à 2 ou 3 fichiers, ou une police variable ; envisager une pile de polices système."))
    for f, content in iter_text_files(repo, CSS_EXTS | HTML_EXTS):
        lines = content.splitlines()
        for m in re.finditer(r"@font-face\s*\{", content):
            block = content[m.end():_match(content, m.end() - 1)]
            if "font-display" not in block:
                n = line_of(content, m.start())
                out.append(_f("GREEN-FONT", "minor", "@font-face sans font-display", f, n, lines[n - 1],
                              "Sans font-display, le texte reste invisible jusqu'à 3 s pendant le chargement de la "
                              "police.", "Ajouter font-display: swap; dans le bloc @font-face."))
    return out


_DEBUG_EXCLUDED_DIRS = {"test", "tests", "spec", "specs", "__tests__", "scripts", "bin", "tools", "e2e", "cypress"}


def _is_app_code(f: RepoFile, content: str) -> bool:
    p = PurePosixPath(f.path)
    name = p.name.lower()
    if set(part.lower() for part in p.parts[:-1]) & _DEBUG_EXCLUDED_DIRS:
        return False
    if re.search(r"(?:^test_|_test\.py$|\.(?:test|spec)\.[jt]sx?$|^conftest\.py$)", name):
        return False
    if name in ("cli.py", "__main__.py", "manage.py", "setup.py"):
        return False
    return not (f.ext == ".py" and re.search(r"^\s*import\s+(?:argparse|click|typer)\b|^\s*from\s+(?:click|typer)\b",
                                             content, re.M))


def scan_debug(repo: Repo) -> list[Finding]:
    out = []
    for f, content in iter_text_files(repo, JS_EXTS | {".py"}):
        if not _is_app_code(f, content):
            continue
        rx = re.compile(r"^\s*print\s*\(" if f.ext == ".py" else r"\bconsole\.(?:log|debug)\s*\(", re.M)
        content, code = code_views(content, f.ext)
        lines = content.splitlines()
        found = [(n, lines[n - 1]) for n, _ in find_lines(code, rx)]
        if not found:
            continue
        n, text = found[0]
        what = "print()" if f.ext == ".py" else "console.log"
        listed = ", ".join(str(k) for k, _ in found[:10]) + (" …" if len(found) > 10 else "")
        out.append(_f("GREEN-DEBUG", "minor", f"{len(found)} {what} laissé(s) en production", f, n, text,
                      f"{len(found)} appel(s) de debug dans ce fichier (ligne(s) {listed}) : chaque appel sérialise "
                      "ses arguments et écrit dans la console ou les journaux à chaque passage, pour rien en "
                      "production.",
                      "Les supprimer, ou passer par un logger avec un niveau (logging.debug / un logger front "
                      "désactivé en production) ; retirer les console.* au build (esbuild --drop:console)."))
    return out


# =============================================================================================
# Entry point
# =============================================================================================

SCANNERS = (scan_assets, scan_html, scan_heavy_deps, scan_unused_deps, scan_polling, scan_loops, scan_data,
            scan_fonts, scan_debug)


def scan(repo: Repo) -> list[Finding]:
    found: list[Finding] = []
    for scanner in SCANNERS:
        found += scanner(repo)
    return found
