"""Axe : Accessibilité (WCAG 2.1 niveau AA, RGAA 4.1).

Règles déterministes (identifiants stables, repris dans le rapport) :
  A11Y-IMG-ALT       images sans alternative, alt vide ou vague, svg sans nom   (WCAG 1.1.1)
  A11Y-LABEL         champs de formulaire sans étiquette                         (WCAG 1.3.1 / 4.1.2)
  A11Y-AUTOCOMPLETE  champs personnels sans autocomplete                         (WCAG 1.3.5)
  A11Y-HEADINGS      niveau de titre sauté, titre vide, h1 absent ou multiple     (WCAG 1.3.1 / 2.4.6)
  A11Y-LANG          langue de la page absente                                   (WCAG 3.1.1)
  A11Y-TITLE         titre de page ou d'iframe absent                            (WCAG 2.4.2)
  A11Y-ZOOM          zoom bloqué par la meta viewport                            (WCAG 1.4.4)
  A11Y-KEYBOARD      clic sans clavier, faux liens, tabindex > 0, aria-hidden focusable (WCAG 2.1.1 / 4.1.2)
  A11Y-NAME          bouton ou lien sans nom, intitulé vague, nouvel onglet non signalé (WCAG 2.4.4 / 4.1.2)
  A11Y-FOCUS         indicateur de focus supprimé                                (WCAG 2.4.7)
  A11Y-CONTRAST      contraste du texte insuffisant (CSS et styles inline)       (WCAG 1.4.3)
  A11Y-MEDIA         vidéo sans sous-titres, lecture automatique non contrôlable (WCAG 1.2.2 / 2.2.2)

Le HTML (pages et templates) est lu avec html.parser, qui garde les numéros de ligne ; le CSS avec un
petit parseur maison (règles, @media, variables de :root) ; JSX / Vue / Svelte par expressions
régulières, plus prudentes. Ce qui dépend du contexte (zone mise à jour en JavaScript sans aria-live,
ordre de lecture, pièges clavier, pertinence d'un alt) est laissé à l'agent.
"""
from __future__ import annotations

import re
from bisect import bisect_right
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import PurePosixPath
from typing import Iterator

from auditor.axes._common import iter_text_files, make_finding
from auditor.findings import Finding
from auditor.repo import Repo, RepoFile, line_of

LABEL = "Accessibilité"

MISSION = """\
You are a web accessibility auditor (WCAG 2.1 level AA, French RGAA 4.1). Look for:
- images without a relevant text alternative (missing alt, alt that is a file name or "image", \
informative SVG without a name), and media without captions or with autoplay. A missing alt is \
always a problem, even on a decorative image: screen readers then read the file name. Never \
dismiss it because the image "could be decorative": keep it, with alt="" as the fix;
- form fields without a label (a placeholder or a title is not a label), personal fields \
(email, phone, name, address) without autocomplete;
- incoherent heading structure (skipped levels, several or no h1, empty headings);
- insufficient colour contrast (4.5:1, 3:1 for large text) in CSS files and inline styles; a \
candidate titled "Contraste à vérifier" assumed the page background: find where the class is \
used (search_code) and dismiss it if its container's background makes it pass;
- keyboard traps and dead ends: onclick on div/span/li, links without href or with href="#", \
outline removed on focus, positive tabindex, aria-hidden on a focusable element;
- buttons and links without an accessible name (icon-only) or with a vague label alone \
("cliquez ici", "en savoir plus"), links opening a new tab without saying so;
- a page without lang, without title, or with zoom blocked in the viewport meta;
- content updated by JavaScript (innerHTML, textContent, appendChild) in a zone that is not \
announced to screen readers (no aria-live or role="status"/"alert"): read the script, find the \
element it writes into, and check that element in the HTML.
Where to look: *.html and templates (jinja, twig, ejs, hbs), *.jsx / *.tsx / *.vue components, \
CSS files and style attributes, and the JavaScript that changes the DOM.
Judge the context, that is your job: alt="" is right for a decorative image but wrong for a \
product image or one that carries information (keep that candidate and report it as major); a \
clickable div that carries the main action of a form or the navigation is critical.
Severity on this axis: "critical" = a group of users cannot complete a key task (main action or \
form unusable with a keyboard or a screen reader, essential content without an alternative); \
"major" = WCAG A/AA non-conformity; "minor" = good practice or limited nuisance.
Cite the WCAG success criterion in the description (e.g. "WCAG 1.1.1"). The fix must be the \
corrected HTML/CSS.
Out of scope: security and performance problems, even on the same lines."""

HTML_EXTS = {".html", ".htm", ".xhtml", ".jinja", ".j2", ".twig", ".ejs", ".hbs", ".njk", ".erb",
             ".mustache", ".liquid"}
COMPONENT_EXTS = {".jsx", ".tsx", ".vue", ".svelte"}
CSS_EXTS = {".css"}


def _f(rule: str, severity: str, title: str, file: RepoFile, line: int, text: str,
       description: str, fix: str) -> Finding:
    return make_finding("accessibility", rule, severity, title, file, line, text, description, fix)


# =============================================================================================
# Colours and contrast
# =============================================================================================

NAMED_COLORS = {
    "black": (0, 0, 0), "white": (255, 255, 255), "red": (255, 0, 0), "green": (0, 128, 0),
    "lime": (0, 255, 0), "blue": (0, 0, 255), "yellow": (255, 255, 0), "cyan": (0, 255, 255),
    "aqua": (0, 255, 255), "magenta": (255, 0, 255), "fuchsia": (255, 0, 255), "gray": (128, 128, 128),
    "grey": (128, 128, 128), "silver": (192, 192, 192), "maroon": (128, 0, 0), "olive": (128, 128, 0),
    "purple": (128, 0, 128), "teal": (0, 128, 128), "navy": (0, 0, 128), "orange": (255, 165, 0),
    "pink": (255, 192, 203), "gold": (255, 215, 0), "brown": (165, 42, 42), "lightgray": (211, 211, 211),
    "lightgrey": (211, 211, 211), "darkgray": (169, 169, 169), "darkgrey": (169, 169, 169),
    "dimgray": (105, 105, 105), "dimgrey": (105, 105, 105), "gainsboro": (220, 220, 220),
    "whitesmoke": (245, 245, 245), "beige": (245, 245, 220), "ivory": (255, 255, 240),
    "darkblue": (0, 0, 139), "darkred": (139, 0, 0), "darkgreen": (0, 100, 0), "lightyellow": (255, 255, 224),
    "lightblue": (173, 216, 230), "skyblue": (135, 206, 235), "tomato": (255, 99, 71),
    "crimson": (220, 20, 60), "coral": (255, 127, 80), "salmon": (250, 128, 114), "khaki": (240, 230, 140),
    "indigo": (75, 0, 130), "violet": (238, 130, 238), "orchid": (218, 112, 214), "tan": (210, 180, 140),
    "chocolate": (210, 105, 30), "firebrick": (178, 34, 34), "darkorange": (255, 140, 0),
    "lightgreen": (144, 238, 144), "slategray": (112, 128, 144), "slategrey": (112, 128, 144),
    "snow": (255, 250, 250), "linen": (250, 240, 230),
}
WHITE = (255, 255, 255)
RGB = tuple[int, int, int]


def parse_color(value: str | None) -> RGB | None:
    """'#fff', '#ffffff', '#ffffffff', 'rgb(…)', 'rgba(…, 1)' or a common keyword -> (r, g, b).

    None for anything not opaque or not understood (transparent, alpha < 1, hsl(), var()…):
    the contrast check skips it rather than guess.
    """
    if not value:
        return None
    v = value.strip().lower()
    if v in NAMED_COLORS:
        return NAMED_COLORS[v]
    m = re.fullmatch(r"#([0-9a-f]{3,8})", v)
    if m:
        h = m[1]
        if len(h) in (3, 4):
            h = "".join(c * 2 for c in h)
        if len(h) not in (6, 8) or (len(h) == 8 and h[6:] != "ff"):
            return None
        return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
    m = re.fullmatch(r"rgba?\(([^()]*)\)", v)
    if m:
        parts = [p for p in re.split(r"[\s,/]+", m[1].strip()) if p]
        try:
            if len(parts) == 4:
                alpha = float(parts[3][:-1]) / 100 if parts[3].endswith("%") else float(parts[3])
                if alpha < 1:
                    return None
            elif len(parts) != 3:
                return None
            rgb = [float(p[:-1]) * 2.55 if p.endswith("%") else float(p) for p in parts[:3]]
        except ValueError:
            return None
        r, g, b = (max(0, min(255, round(c))) for c in rgb)
        return r, g, b
    return None


def _luminance(rgb: RGB) -> float:
    def channel(c: int) -> float:
        c /= 255
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4
    r, g, b = (channel(c) for c in rgb)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast_ratio(fg: RGB | str, bg: RGB | str) -> float:
    """WCAG contrast ratio, from 1 to 21. Colours as (r, g, b) or CSS strings."""
    a = parse_color(fg) if isinstance(fg, str) else fg
    b = parse_color(bg) if isinstance(bg, str) else bg
    if a is None or b is None:
        raise ValueError("colour not understood")
    hi, lo = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def font_size_px(value: str | None) -> float | None:
    if not value:
        return None
    m = re.fullmatch(r"\s*([\d.]+)\s*(px|pt|rem|em|%)\s*", value.lower())
    if not m:
        return None
    n = float(m[1])
    return {"px": n, "pt": n * 4 / 3, "rem": n * 16, "em": n * 16, "%": n * 16 / 100}[m[2]]


def is_bold(value: str | None) -> bool:
    v = (value or "").strip().lower()
    return v in ("bold", "bolder") or (v.isdigit() and int(v) >= 700)


def is_large_text(size_px: float | None, bold: bool) -> bool:
    """WCAG 'large text': at least 24px (18pt), or 18.66px (14pt) and bold."""
    return size_px is not None and (size_px >= 24 or (bold and size_px >= 18.66))


def required_ratio(large: bool) -> float:
    return 3.0 if large else 4.5


def _contrast_finding(f: RepoFile, line: int, text: str, fg: RGB, bg: RGB, large: bool) -> Finding | None:
    ratio = contrast_ratio(fg, bg)
    needed = required_ratio(large)
    if ratio >= needed:
        return None
    hexa = lambda c: "#%02x%02x%02x" % c  # noqa: E731
    return _f("A11Y-CONTRAST", "critical" if ratio < 3 else "major",
              f"Contraste insuffisant ({ratio:.2f}:1)", f, line, text,
              f"Le texte {hexa(fg)} sur le fond {hexa(bg)} a un contraste de {ratio:.2f}:1, sous le minimum de "
              f"{needed:g}:1 {'pour le grand texte ' if large else ''}(WCAG 1.4.3, RGAA 3.2). Il est difficile à "
              "lire pour les personnes malvoyantes, daltoniennes, ou sur un écran au soleil.",
              _contrast_fix(fg, bg, needed))


def suggest_color(fg: RGB, bg: RGB, needed: float) -> RGB:
    """The colour closest to fg, same hue, darkened (light background) or lightened (dark background)
    just enough to reach the needed contrast on bg."""
    target = (0, 0, 0) if contrast_ratio(bg, (0, 0, 0)) >= contrast_ratio(bg, (255, 255, 255)) else (255, 255, 255)
    for step in range(1, 101):
        t = step / 100
        c = tuple(round(a + (b - a) * t) for a, b in zip(fg, target))
        if contrast_ratio(c, bg) >= needed:
            return c
    return target


def _contrast_fix(fg: RGB, bg: RGB, needed: float) -> str:
    hexa = lambda c: "#%02x%02x%02x" % c  # noqa: E731
    c = suggest_color(fg, bg, needed)
    verb = "Foncer" if sum(c) < sum(fg) else "Éclaircir"
    return (f"{verb} le texte pour atteindre {needed:g}:1 sur ce fond, par ex. color: {hexa(c)} "
            f"({contrast_ratio(c, bg):.2f}:1 sur {hexa(bg)}) : la teinte la plus proche de {hexa(fg)} qui passe. "
            "Sinon, changer la couleur du fond.")


# =============================================================================================
# CSS
# =============================================================================================

@dataclass
class Decl:
    prop: str
    value: str
    line: int


@dataclass
class Rule:
    selector: str
    line: int
    decls: list[Decl]

    def last(self, *props: str) -> Decl | None:
        for d in reversed(self.decls):
            if d.prop in props:
                return d
        return None


class _LineIndex:
    def __init__(self, text: str, first: int = 1):
        self.starts = [0] + [m.end() for m in re.finditer("\n", text)]
        self.first = first

    def line(self, offset: int) -> int:
        return bisect_right(self.starts, offset) - 1 + self.first


def _scan_to(text: str, i: int, end: int, stops: str) -> int:
    """Index of the first char of `stops` at depth 0 (quotes, () and {} respected), or end."""
    depth, quote = 0, None
    while i < end:
        c = text[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == quote:
                quote = None
        elif c in "\"'":
            quote = c
        elif depth == 0 and c in stops:
            return i
        elif c in "({":
            depth += 1
        elif c in ")}":
            depth = max(0, depth - 1)
        i += 1
    return end


def parse_css(text: str, first_line: int = 1) -> list[Rule]:
    """Style rules with their selector, line and declarations; @media & co. are flattened."""
    clean = re.sub(r"/\*.*?\*/", lambda m: re.sub(r"[^\n]", " ", m[0]), text, flags=re.S)
    rules: list[Rule] = []
    _parse_block(clean, 0, len(clean), _LineIndex(clean, first_line), rules)
    return rules


def _parse_block(text: str, i: int, end: int, lines: _LineIndex, rules: list[Rule]) -> None:
    while i < end:
        brace = text.find("{", i, end)
        if brace < 0:
            return
        start = max(i, text.rfind(";", i, brace) + 1, text.rfind("}", i, brace) + 1)
        prelude = text[start:brace]
        close = _scan_to(text, brace + 1, end, "}")
        selector = " ".join(prelude.split())
        if selector.startswith("@"):
            if re.match(r"@(?:media|supports|layer|container|document)\b", selector):
                _parse_block(text, brace + 1, close, lines, rules)
        elif selector:
            offset = start + len(prelude) - len(prelude.lstrip())
            rules.append(Rule(selector, lines.line(offset), parse_declarations(text, brace + 1, close, lines)))
        i = close + 1


def parse_declarations(text: str, start: int = 0, end: int | None = None,
                       lines: _LineIndex | None = None, line: int = 1) -> list[Decl]:
    end = len(text) if end is None else end
    out = []
    i = start
    while i < end:
        stop = _scan_to(text, i, end, ";")
        seg = text[i:stop]
        prop, colon, value = seg.partition(":")
        if colon and prop.strip() and "{" not in seg:
            offset = i + len(seg) - len(seg.lstrip())
            value = re.sub(r"!\s*important", "", value, flags=re.I).strip()
            out.append(Decl(prop.strip().lower(), value, lines.line(offset) if lines else line))
        i = stop + 1
    return out


NOT_SET, UNKNOWN = "not-set", "unknown"
_TOKENS = re.compile(r"(?:[^\s(]+(?:\([^)]*\))?|\([^)]*\))+")


@dataclass
class CssContext:
    variables: dict[str, str] = field(default_factory=dict)
    body_bg: RGB = WHITE
    focus_visible: bool = False   # some :focus-visible rule draws an indicator
    documents: list = field(default_factory=list)   # HTML roots: where each class is really used


def resolve_vars(value: str, variables: dict[str, str]) -> str | None:
    """Replace var(--x, fallback) with the :root value; None if one can't be resolved."""
    pattern = re.compile(r"var\(\s*(--[\w-]+)\s*(?:,\s*([^()]*(?:\([^()]*\))?[^()]*))?\)")
    for _ in range(6):
        if "var(" not in value:
            return value
        missing = False

        def sub(m):
            nonlocal missing
            found = variables.get(m[1].lower(), m[2])
            if found is None:
                missing = True
                return ""
            return found.strip()
        value = pattern.sub(sub, value)
        if missing:
            return None
    return None if "var(" in value else value


def _color_of(decl: Decl | None, ctx: CssContext) -> RGB | None:
    if decl is None:
        return None
    return parse_color(resolve_vars(decl.value, ctx.variables) or "")


def background_of(decls: list[Decl], ctx: CssContext):
    """rgb, NOT_SET (transparent: the parent shows through) or UNKNOWN (image, gradient, var…)."""
    decl = next((d for d in reversed(decls) if d.prop in ("background", "background-color")), None)
    if decl is None:
        return NOT_SET
    value = resolve_vars(decl.value, ctx.variables)
    if value is None:
        return UNKNOWN
    v = value.strip().lower()
    if v in ("", "none", "transparent", "inherit", "initial", "unset", "revert"):
        return NOT_SET
    if decl.prop == "background-color":
        return parse_color(v) or UNKNOWN
    if re.search(r"url\(|gradient\(|image-set\(|element\(", v):
        return UNKNOWN
    for token in _TOKENS.findall(v):
        rgb = parse_color(token)
        if rgb:
            return rgb
        if token.startswith(("#", "rgb", "hsl", "color(", "lab(", "lch(", "oklab(", "oklch(")) \
                or token.isalpha() and token not in _BG_KEYWORDS:
            return UNKNOWN  # a colour we don't understand (hsl, unknown keyword…)
    return NOT_SET


_BG_KEYWORDS = {"none", "no-repeat", "repeat", "repeat-x", "repeat-y", "space", "round", "scroll",
                "fixed", "local", "center", "top", "bottom", "left", "right", "cover", "contain",
                "auto", "border-box", "padding-box", "content-box", "text", "transparent"}


def _is_none(value: str) -> bool:
    return value.strip().lower() in ("none", "0", "0px", "0 none", "none 0", "hidden")


def _has_focus_indicator(decls: list[Decl]) -> bool:
    for d in decls:
        if d.prop in ("outline", "outline-style", "outline-width") and not _is_none(d.value):
            return True
        if d.prop == "box-shadow" and not _is_none(d.value):
            return True
        if d.prop.startswith("border") and not d.prop.endswith("radius") and not _is_none(d.value):
            return True
        if d.prop in ("text-decoration", "text-decoration-line") and "underline" in d.value.lower():
            return True
    return False


def build_context(rules: list[Rule]) -> CssContext:
    ctx = CssContext()
    for r in rules:
        parts = {p.strip() for p in r.selector.split(",")}
        if parts & {":root", "html"}:
            for d in r.decls:
                if d.prop.startswith("--"):
                    ctx.variables.setdefault(d.prop, d.value)
    body = html = None
    for r in rules:
        parts = {p.strip() for p in r.selector.split(",")}
        bg = background_of(r.decls, ctx)
        if isinstance(bg, tuple):
            if "body" in parts:
                body = bg
            elif "html" in parts or ":root" in parts:
                html = bg
        if ":focus-visible" in r.selector and _has_focus_indicator(r.decls):
            ctx.focus_visible = True
    ctx.body_bg = body or html or WHITE
    return ctx


_FOCUSABLE_SELECTOR = re.compile(r"^(?:\*|a|button|input|select|textarea|summary|\[tabindex[^\]]*\])$")
# Containers that only get the focus from a script (tabindex="-1", after a route change): hiding
# their outline is the usual practice, the keyboard user does not tab to them.
_NOT_TABBABLE = {"main", "section", "article", "aside", "header", "footer", "nav", "body", "html", "form",
                 "fieldset", "h1", "h2", "h3", "h4", "h5", "h6", "p", "ul", "ol", "li", "table", "dialog"}


def _subject(selector: str) -> str:
    """The last compound of a selector, pseudo-classes removed: 'nav .menu a:focus' -> 'a'."""
    last = re.split(r"[\s>+~]+", selector.strip())[-1]
    return re.sub(r"::?[\w-]+(?:\([^)]*\))?", "", last)


def _containers(rules: list["Rule"], ctx: "CssContext") -> list[tuple[str, RGB]]:
    """(selector, background) of the rules that paint a background, body and html excepted."""
    out = []
    for r in rules:
        parts = {p.strip() for p in r.selector.split(",")}
        bg = background_of(r.decls, ctx)
        if isinstance(bg, tuple) and not parts & {"body", "html", ":root"}:
            out.append((r.selector, bg))
    return out


def _matches(node: "Node", compound: str) -> bool:
    """Does an element match a simple compound selector ('p', '.a.b', 'header#top.x')?"""
    compound = re.sub(r"::?[\w-]+(?:\([^)]*\))?", "", compound.strip())
    if not compound or "[" in compound or compound == "*":
        return False
    m = re.match(r"([a-zA-Z][\w-]*)?((?:[.#][\w-]+)*)$", compound)
    if not m:
        return False
    tag, rest = m[1], m[2]
    if tag and node.tag != tag.lower():
        return False
    classes = set((node.get("class") or "").split())
    for kind, name in re.findall(r"([.#])([\w-]+)", rest):
        if (kind == "." and name not in classes) or (kind == "#" and node.get("id") != name):
            return False
    return bool(tag or rest)


def _placed_background(selector: str, containers: list[tuple[str, RGB]], ctx: "CssContext"):
    """Background behind the elements this rule styles, read in the HTML pages: the nearest
    ancestor painted by a container rule, else the page. None if no page uses the selector."""
    subject = _subject(selector)
    found = []
    for root in ctx.documents:
        for node in root.iter():
            if not _matches(node, subject):
                continue
            bg = ctx.body_bg
            for ancestor in node.ancestors():
                hit = next((cbg for sel, cbg in containers
                            if any(_matches(ancestor, part) for part in sel.split(","))), None)
                if hit is not None:
                    bg = hit
                    break
            found.append(bg)
    return found or None


def _ancestor_background(selector: str, containers: list[tuple[str, RGB]]):
    """'.topbar .brand': the background of the .topbar rule, if there is one."""
    compounds = re.split(r"[\s>+~]+", selector.strip())[:-1]
    for compound in reversed(compounds):
        for sel, bg in containers:
            if compound in {p.strip() for p in sel.split(",")}:
                return bg, sel
    return None


def check_css(f: RepoFile, content: str, rules: list[Rule], ctx: CssContext) -> list[Finding]:
    lines = content.splitlines()
    out: list[Finding] = []
    containers = _containers(rules, ctx)
    hexa = lambda c: "#%02x%02x%02x" % c  # noqa: E731
    for r in rules:
        # A11Y-CONTRAST
        color = r.last("color")
        if color and not re.search(r":disabled|\[disabled|\[aria-disabled|::selection", r.selector):
            fg = _color_of(color, ctx)
            bg = background_of(r.decls, ctx)
            if fg and bg != UNKNOWN:
                size = r.last("font-size")
                large = is_large_text(font_size_px(size.value if size else None),
                                      is_bold(r.last("font-weight").value if r.last("font-weight") else None))
                assumed = None
                if bg == NOT_SET:   # no background here: the parent's shows through
                    parent = _ancestor_background(r.selector, containers)
                    placed = None if parent else _placed_background(r.selector, containers, ctx)
                    if parent:
                        bg = parent[0]
                    elif placed:   # the pages show where it is: the worst background is the one to fix
                        bg = min(placed, key=lambda b: contrast_ratio(fg, b))
                    else:          # used in components only (JSX…): a guess
                        bg, assumed = ctx.body_bg, "page"
                found = _contrast_finding(f, color.line, lines[color.line - 1], fg, bg, large)
                needed = required_ratio(large)
                passes = [(sel, cbg) for sel, cbg in containers if contrast_ratio(fg, cbg) >= needed]
                if found and assumed and passes and re.search(r"[.#]", _subject(",".join(
                        p for p in r.selector.split(",")))):
                    # Only a guess: this text may well sit in one of the containers where it passes.
                    sel, cbg = passes[0]
                    found.severity = "minor"
                    found.title = f"Contraste à vérifier ({contrast_ratio(fg, bg):.2f}:1 sur le fond de la page)"
                    found.description += (f" Attention : cette règle ne définit pas de fond, le calcul suppose le "
                                          f"fond de la page ({hexa(bg)}). Si l'élément s'affiche dans « {sel} » "
                                          f"(fond {hexa(cbg)}), le contraste est de {contrast_ratio(fg, cbg):.2f}:1 "
                                          "et passe : vérifier où l'élément est utilisé dans les pages.")
                if found:
                    out.append(found)
        # A11Y-FOCUS
        outline = r.last("outline", "outline-style", "outline-width")
        if outline is None or not _is_none(outline.value) or _has_focus_indicator(r.decls):
            continue
        if re.search(r":not\(\s*:focus-visible\s*\)", r.selector):
            continue  # the recommended pattern: outline only for the keyboard
        parts = [p.strip() for p in r.selector.split(",")]
        on_focus = ":focus" in r.selector
        if on_focus and all(_subject(p) in _NOT_TABBABLE for p in parts):
            continue   # main:focus { outline: none } on a container focused by a script
        on_elements = any(_FOCUSABLE_SELECTOR.match(p) for p in parts) and not ctx.focus_visible
        if on_focus or on_elements:
            out.append(_f("A11Y-FOCUS", "major", "Indicateur de focus supprimé", f, outline.line,
                          lines[outline.line - 1],
                          f"« {r.selector} » retire le contour de focus sans le remplacer (ni box-shadow, ni "
                          "bordure). Au clavier, on ne voit plus quel lien ou bouton est actif "
                          "(WCAG 2.4.7, RGAA 10.7).",
                          "Supprimer outline: none, ou le remplacer par un indicateur visible : "
                          ":focus-visible { outline: 3px solid #1a56db; outline-offset: 2px; }"))
    return out


# =============================================================================================
# HTML: a small DOM with line numbers
# =============================================================================================

VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source",
        "track", "wbr"}


@dataclass(eq=False)
class Node:
    tag: str
    attrs: dict[str, str]
    line: int
    parent: "Node | None" = None
    children: list = field(default_factory=list)   # Node or str

    def get(self, name: str, default: str | None = None) -> str | None:
        return self.attrs.get(name, default)

    def ancestors(self) -> Iterator["Node"]:
        p = self.parent
        while p is not None:
            yield p
            p = p.parent

    def iter(self) -> Iterator["Node"]:
        yield self
        for c in self.children:
            if isinstance(c, Node):
                yield from c.iter()

    def elements(self, tag: str) -> list["Node"]:
        return [n for n in self.iter() if n.tag == tag]


@dataclass
class Document:
    root: Node
    styles: list[tuple[str, int]]   # <style> contents and their first line
    doctype: bool

    def __post_init__(self):
        self.by_id = {n.attrs["id"]: n for n in self.root.iter() if n.attrs.get("id")}
        self.label_for = {n.attrs["for"] for n in self.root.iter() if n.tag == "label" and n.attrs.get("for")}

    @property
    def html(self) -> Node | None:
        return next(iter(self.root.elements("html")), None)

    @property
    def is_page(self) -> bool:
        """A complete page, not a partial template."""
        return self.html is not None


class _Builder(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.root = Node("#document", {}, 1)
        self.stack = [self.root]
        self.styles: list[tuple[str, int]] = []
        self.doctype = False

    def _node(self, tag, attrs) -> Node:
        node = Node(tag, {k: (v if v is not None else "") for k, v in attrs}, self.getpos()[0], self.stack[-1])
        self.stack[-1].children.append(node)
        return node

    def handle_starttag(self, tag, attrs):
        node = self._node(tag, attrs)
        if tag not in VOID:
            self.stack.append(node)

    def handle_startendtag(self, tag, attrs):
        self._node(tag, attrs)

    def handle_endtag(self, tag):
        for i in range(len(self.stack) - 1, 0, -1):
            if self.stack[i].tag == tag:
                del self.stack[i:]
                return

    def handle_data(self, data):
        cur = self.stack[-1]
        if cur.tag == "style":
            self.styles.append((data, self.getpos()[0]))
        elif cur.tag not in ("script", "template"):
            cur.children.append(data)

    def handle_decl(self, decl):
        if decl.lower().startswith("doctype"):
            self.doctype = True


def parse_html(content: str) -> Document:
    b = _Builder()
    b.feed(content)
    b.close()
    return Document(b.root, b.styles, b.doctype)


def _clean(text: str) -> str:
    return " ".join(text.split())


def text_content(node: Node, alternatives: bool = True) -> str:
    """Visible text of a node, with image alternatives; aria-hidden subtrees are skipped."""
    parts = []
    for c in node.children:
        if isinstance(c, str):
            parts.append(c)
        elif c.get("aria-hidden") == "true":
            continue
        elif c.tag in ("img", "area") or (c.tag == "input" and c.get("type", "").lower() == "image"):
            if alternatives:
                parts.append(c.get("alt") or c.get("aria-label") or "")
        elif c.tag == "svg":
            if alternatives:
                title = next(iter(c.elements("title")), None)
                parts.append(c.get("aria-label") or (text_content(title) if title else ""))
        else:
            parts.append(text_content(c, alternatives))
    return _clean(" ".join(parts))


def accessible_name(node: Node, doc: Document) -> str:
    if (node.get("aria-label") or "").strip():
        return _clean(node.get("aria-label"))
    ids = (node.get("aria-labelledby") or "").split()
    if ids:
        targets = [doc.by_id.get(i) for i in ids]
        if any(t is None for t in targets):
            return "(aria-labelledby)"   # can't check: don't flag
        name = _clean(" ".join(text_content(t) for t in targets))
        if name:
            return name
    if node.tag == "input":
        kind = node.get("type", "text").lower()
        if kind in ("submit", "reset"):
            return node.get("value") or kind
        if kind == "button":
            return _clean(node.get("value") or "")
        if kind == "image":
            return _clean(node.get("alt") or "")
    name = text_content(node)
    return name or _clean(node.get("title") or "")


# =============================================================================================
# HTML checks
# =============================================================================================

INTERACTIVE = {"a", "button", "input", "select", "textarea", "summary", "option", "label", "details",
               "area", "iframe", "video", "audio", "embed", "object"}
NO_LABEL_TYPES = {"hidden", "submit", "button", "image", "reset"}
_NAV_JS = re.compile(r"location|href|navigate|router|history\.push|window\.open", re.I)

_VAGUE_ALT = {"image", "img", "photo", "picture", "pic", "logo", "icon", "icône", "icone", "illustration",
              "graphic", "graphique", "banner", "bannière", "visuel", "dessin", "placeholder", "untitled",
              "sans titre", "alt", "texte alternatif"}
_VAGUE_LINK = {"cliquez ici", "cliquer ici", "clique ici", "ici", "en savoir plus", "savoir plus", "lire la suite",
               "la suite", "suite", "voir plus", "plus", "click here", "here", "more", "read more",
               "learn more", "link", "lien", "this", "détails", "details", "voir"}
_NEW_TAB = re.compile(r"nouv\w*\s+(?:onglet|fen[êe]tre)|new\s+(?:tab|window)|s'ouvre|opens?\s+in", re.I)
_PERSONAL = re.compile(
    r"(?:^|[^a-z])(?:e-?mail|courriel|mail|tel|phone|telephone|téléphone|mobile|nom|prenom|prénom|"
    r"first[-_]?name|last[-_]?name|full[-_]?name|given[-_]?name|family[-_]?name|surname|address|adresse|"
    r"street|postal|post[-_]?code|zip|zip[-_]?code|code[-_]?postal|city|ville|country|pays|bday|birthday|"
    r"naissance)(?:$|[^a-z])", re.I)
_AUTOCOMPLETE_TYPES = {"", "text", "email", "tel"}


def _focusable(node: Node) -> bool:
    if "disabled" in node.attrs:
        return False
    tabindex = (node.get("tabindex") or "").strip()
    if tabindex.lstrip("-").isdigit():
        return int(tabindex) >= 0
    if node.tag == "a":
        return "href" in node.attrs
    if node.tag == "input":
        return node.get("type", "").lower() != "hidden"
    return node.tag in ("button", "select", "textarea", "summary", "iframe")


def _decls(node: Node) -> list[Decl]:
    return parse_declarations(node.get("style") or "", line=node.line)


def _critical_reason(node: Node) -> str | None:
    if _NAV_JS.search(node.get("onclick") or ""):
        return "la navigation"
    tags = {a.tag for a in node.ancestors()}
    if "nav" in tags:
        return "la navigation"
    if "form" in tags:
        return "l'action d'un formulaire"
    return None


def _attr(value: str) -> str:
    return value.replace('"', "&quot;")


def _keyboard_fix(node: Node, tag: str) -> str:
    """The native element to use instead, built from this element's own text and handler."""
    label = text_content(node)[:60] or "…"
    handler = (node.get("onclick") or "").strip()
    if _NAV_JS.search(handler):
        return f"C'est une navigation : utiliser un vrai lien, <a href=\"/page\">{label}</a>."
    submit = "form" in {a.tag for a in node.ancestors()} and not handler
    kind = "submit" if submit else "button"
    attrs = "".join(f' {k}="{_attr(node.get(k))}"' for k in ("class", "id") if node.get(k))
    attrs += f' onclick="{_attr(handler)}"' if handler else ""
    return ("Utiliser un bouton natif, focusable et activable au clavier (Entrée, Espace) : "
            f"<button type=\"{kind}\"{attrs}>{label}</button> à la place du <{tag}>.")


def _label_fix(node: Node, tag: str, kind: str) -> str:
    """A <label> for this field, reusing its id (or name) and its placeholder as the wording."""
    ident = node.get("id") or node.get("name") or "champ"
    text = (node.get("placeholder") or "").strip() or "Intitulé du champ"
    attrs = "".join(f' {k}="{_attr(v)}"' for k, v in node.attrs.items()
                    if k not in ("id", "placeholder") and v is not None)
    if kind in ("email", "tel") and "autocomplete" not in node.attrs:
        attrs += f' autocomplete="{kind}"'
    return f"<label for=\"{_attr(ident)}\">{text}</label>\n<{tag} id=\"{_attr(ident)}\"{attrs}>"


def check_html(f: RepoFile, content: str, doc: Document, ctx: CssContext) -> list[Finding]:
    lines = content.splitlines()
    out: list[Finding] = []

    def add(rule, severity, title, node_or_line, description, fix):
        line = node_or_line if isinstance(node_or_line, int) else node_or_line.line
        out.append(_f(rule, severity, title, f, line, lines[line - 1] if line <= len(lines) else "",
                      description, fix))

    page = doc.is_page
    html = doc.html
    nodes = list(doc.root.iter())

    # --- A11Y-LANG / A11Y-TITLE / A11Y-ZOOM: page level ---------------------------------------
    if html is not None and not (html.get("lang") or html.get("xml:lang") or "").strip():
        add("A11Y-LANG", "major", "Langue de la page non déclarée", html,
            "La balise <html> n'a pas d'attribut lang : les lecteurs d'écran ne savent pas dans quelle langue lire "
            "la page et la prononcent avec la mauvaise voix (WCAG 3.1.1, RGAA 8.3).",
            "<html lang=\"fr\">")
    if page:
        titles = doc.root.elements("title")
        if not titles or not text_content(titles[0]):
            head = next(iter(doc.root.elements("head")), html)
            add("A11Y-TITLE", "major", "Titre de page absent ou vide", titles[0] if titles else head,
                "La page n'a pas de <title> utile : c'est la première chose annoncée par un lecteur d'écran et "
                "le seul moyen de distinguer les onglets (WCAG 2.4.2, RGAA 8.5).",
                "<title>Nom de la page – Nom du site</title> dans le <head>.")
    for meta in (n for n in nodes if n.tag == "meta" and (n.get("name") or "").lower() == "viewport"):
        settings = dict(re.findall(r"([\w-]+)\s*=\s*([\w.]+)", (meta.get("content") or "").lower()))
        problems = []
        if settings.get("user-scalable") in ("no", "0"):
            problems.append("user-scalable=no")
        try:
            if "maximum-scale" in settings and float(settings["maximum-scale"]) < 2:
                problems.append(f"maximum-scale={settings['maximum-scale']}")
        except ValueError:
            pass
        if problems:
            add("A11Y-ZOOM", "major", "Zoom bloqué sur mobile", meta,
                f"La meta viewport contient {' et '.join(problems)} : les personnes malvoyantes ne peuvent pas "
                "agrandir la page à 200 % sur mobile (WCAG 1.4.4, RGAA 10.4).",
                '<meta name="viewport" content="width=device-width, initial-scale=1">')

    # --- A11Y-HEADINGS -------------------------------------------------------------------------
    headings = [n for n in nodes if re.fullmatch(r"h[1-6]", n.tag)]
    previous = None
    h1_seen = 0
    for h in headings:
        level = int(h.tag[1])
        if not text_content(h) and not h.get("aria-label"):
            add("A11Y-HEADINGS", "major", f"Titre <{h.tag}> vide", h,
                "Ce titre n'a aucun texte : il est annoncé comme un titre vide et casse la navigation par titres "
                "des lecteurs d'écran (WCAG 1.3.1 / 2.4.6, RGAA 9.1).",
                "Donner un texte au titre, ou supprimer la balise si elle ne sert qu'à la mise en forme.")
        elif previous is not None and level > previous + 1:
            add("A11Y-HEADINGS", "major", f"Niveau de titre sauté (h{previous} → h{level})", h,
                f"Un <h{level}> suit directement un <h{previous}> : la structure annoncée aux lecteurs d'écran "
                "laisse croire à des sections manquantes (WCAG 1.3.1, RGAA 9.1).",
                f"Utiliser <h{previous + 1}> ici et régler la taille en CSS si le style ne convient pas.")
        if level == 1:
            h1_seen += 1
            if h1_seen == 2 and page:
                add("A11Y-HEADINGS", "minor", "Plusieurs titres h1 dans la page", h,
                    "La page a plus d'un <h1> : le sujet principal n'est plus identifiable pour qui navigue par "
                    "titres (WCAG 1.3.1 / 2.4.6, RGAA 9.1).",
                    "Garder un seul <h1> (le sujet de la page) et passer les autres en <h2>.")
        previous = level
    if page and headings and h1_seen == 0:
        add("A11Y-HEADINGS", "minor", "Aucun titre h1", headings[0],
            "La page n'a pas de <h1> : le sujet principal n'est pas annoncé (WCAG 1.3.1 / 2.4.6, RGAA 9.1).",
            "Ajouter un <h1> décrivant le contenu principal de la page.")

    for node in nodes:
        tag = node.tag
        kind = (node.get("type") or "").lower()
        role = (node.get("role") or "").lower()
        hidden = node.get("aria-hidden") == "true" or role in ("presentation", "none")

        # --- A11Y-IMG-ALT -------------------------------------------------------------------
        if tag in ("img", "area") or (tag == "input" and kind == "image"):
            alt = node.get("alt")
            labelled = node.get("aria-label") or node.get("aria-labelledby")
            if alt is None and not labelled and not hidden:
                add("A11Y-IMG-ALT", "major", "Image sans attribut alt", node,
                    "L'image n'a pas d'attribut alt : un lecteur d'écran lit le nom du fichier ou l'ignore, et "
                    "l'information qu'elle porte est perdue (WCAG 1.1.1, RGAA 1.1).",
                    "Décrire l'image (alt=\"Chaussures de course rouges\") ou, si elle est purement décorative, "
                    "mettre alt=\"\".")
            elif alt is not None and not alt.strip() and not labelled:
                actionable = tag != "img" or any(a.tag in ("a", "button") for a in node.ancestors())
                add("A11Y-IMG-ALT", "major" if actionable else "minor",
                    "Image cliquable sans alternative" if actionable else "Image avec alt vide (décorative ?)",
                    node,
                    "alt=\"\" signale une image décorative, ignorée par les lecteurs d'écran. C'est correct pour un "
                    "ornement, mais pas pour une image produit, un lien ou une image qui porte une information "
                    "(WCAG 1.1.1, RGAA 1.2).",
                    "Si l'image informe, décrire ce qu'elle montre dans alt ; sinon laisser alt=\"\".")
            elif alt is not None and tag == "img":
                src = PurePosixPath((node.get("src") or "").split("?")[0]).name.lower()
                a = alt.strip().lower()
                if a in _VAGUE_ALT or (src and a in (src, src.rsplit(".", 1)[0])) or \
                        re.fullmatch(r"[\w-]+\.(?:png|jpe?g|gif|svg|webp|avif|bmp)|(?:img|image|photo|dsc|screenshot)[\s_-]*\d+", a):
                    add("A11Y-IMG-ALT", "minor", "Texte alternatif non descriptif", node,
                        f"alt=\"{alt}\" ne décrit pas l'image : le nom de fichier ou un mot générique n'apporte "
                        "rien à qui ne la voit pas (WCAG 1.1.1, RGAA 1.3).",
                        "Décrire le contenu ou la fonction de l'image, par ex. alt=\"Logo de la boutique, "
                        "retour à l'accueil\" pour un logo cliquable.")
        if tag == "svg" and not hidden and not node.get("aria-label") and not node.get("aria-labelledby") \
                and not any(text_content(t) for t in node.elements("title")) \
                and not any(a.tag == "svg" for a in node.ancestors()):
            control = next((a for a in node.ancestors() if a.tag in ("a", "button")), None)
            if control is None or not text_content(control):
                add("A11Y-IMG-ALT", "minor", "SVG sans nom accessible", node,
                    "Ce SVG n'a ni <title>, ni aria-label, ni aria-hidden : s'il porte une information, elle "
                    "n'est pas restituée aux lecteurs d'écran (WCAG 1.1.1, RGAA 1.1).",
                    "SVG informatif : <svg role=\"img\" aria-label=\"…\">. Décoratif : <svg aria-hidden=\"true\">.")

        # --- A11Y-LABEL / A11Y-AUTOCOMPLETE ---------------------------------------------------
        if tag in ("input", "select", "textarea") and kind not in NO_LABEL_TYPES:
            labelled = ((node.get("id") or "") in doc.label_for and node.get("id")) \
                or any(a.tag == "label" for a in node.ancestors()) \
                or (node.get("aria-label") or "").strip() or node.get("aria-labelledby")
            if not labelled:
                hint = " Le placeholder ne remplace pas une étiquette : il disparaît à la saisie et n'est pas " \
                       "toujours lu." if node.get("placeholder") else ""
                add("A11Y-LABEL", "major", "Champ de formulaire sans étiquette", node,
                    f"Ce champ <{tag}> n'a ni <label> associé, ni aria-label : un lecteur d'écran annonce « zone "
                    f"d'édition » sans dire quoi saisir (WCAG 1.3.1 / 4.1.2, RGAA 11.1).{hint}",
                    _label_fix(node, tag, kind))
            if tag == "input" and kind in _AUTOCOMPLETE_TYPES and "autocomplete" not in node.attrs and (
                    kind in ("email", "tel") or _PERSONAL.search(node.get("name") or "")
                    or _PERSONAL.search(node.get("id") or "")):
                add("A11Y-AUTOCOMPLETE", "minor", "Champ personnel sans autocomplete", node,
                    "Ce champ demande une donnée personnelle sans attribut autocomplete : le navigateur ne peut "
                    "pas le pré-remplir, ce qui pénalise les personnes ayant des troubles moteurs ou cognitifs "
                    "(WCAG 1.3.5, RGAA 11.13).",
                    "Ajouter la valeur adaptée : autocomplete=\"email\", \"tel\", \"given-name\", "
                    "\"family-name\", \"street-address\", \"postal-code\"…")

        # --- A11Y-KEYBOARD --------------------------------------------------------------------
        onclick = "onclick" in node.attrs
        if onclick and tag not in INTERACTIVE and tag not in ("body", "html", "form"):
            if not (role and "tabindex" in node.attrs):
                reason = _critical_reason(node)
                add("A11Y-KEYBOARD", "critical" if reason else "major",
                    f"<{tag}> cliquable inaccessible au clavier", node,
                    f"Ce <{tag}> réagit au clic mais ne peut pas recevoir le focus ni être activé au clavier, et "
                    "n'est pas annoncé comme bouton ou lien" + (f" ; il porte {reason}, inaccessible sans souris"
                                                                if reason else "")
                    + " (WCAG 2.1.1 / 4.1.2, RGAA 7.3).",
                    _keyboard_fix(node, tag))
        if tag == "a" and onclick:
            href = (node.get("href") or "").strip().lower()
            if "href" not in node.attrs or href in ("", "#") or href.startswith("javascript:"):
                reason = _critical_reason(node) or ("la navigation" if any(a.tag == "header" for a in node.ancestors())
                                                    else None)
                add("A11Y-KEYBOARD", "critical" if reason else "major", "Faux lien piloté en JavaScript", node,
                    "Ce lien n'a pas de vraie destination (href absent, \"#\" ou javascript:) et dépend d'un "
                    "onclick : il n'est pas toujours atteignable au clavier, et il est annoncé comme un lien alors "
                    "qu'il déclenche une action (WCAG 2.1.1 / 4.1.2, RGAA 7.1).",
                    "Un vrai lien (<a href=\"/page\">) pour naviguer, un <button type=\"button\"> pour une action.")
        tabindex = (node.get("tabindex") or "").strip()
        if tabindex.isdigit() and int(tabindex) > 0:
            add("A11Y-KEYBOARD", "major", f"tabindex positif ({tabindex})", node,
                "Un tabindex supérieur à 0 force un ordre de tabulation différent de l'ordre de lecture : la "
                "navigation au clavier devient imprévisible (WCAG 2.4.3, RGAA 12.8).",
                "Utiliser tabindex=\"0\" (ou rien sur un élément natif) et ordonner le HTML dans l'ordre logique.")
        if node.get("aria-hidden") == "true":
            inner = next((n for n in node.iter() if _focusable(n)), None)
            if inner is not None:
                add("A11Y-KEYBOARD", "major", "aria-hidden sur un élément focusable", node,
                    f"aria-hidden=\"true\" masque aux lecteurs d'écran un <{inner.tag}> qui reste atteignable au "
                    "clavier : le focus arrive sur un élément muet (WCAG 4.1.2, RGAA 10.8).",
                    "Retirer aria-hidden, ou rendre aussi l'élément inactif (attribut inert, tabindex=\"-1\", "
                    "disabled).")

        # --- A11Y-NAME ------------------------------------------------------------------------
        is_link = tag == "a" and "href" in node.attrs
        is_button = tag == "button" or (tag == "input" and kind in ("submit", "button", "reset")) \
            or role in ("button", "link")
        if (is_link or is_button) and node.get("aria-hidden") != "true":
            name = accessible_name(node, doc)
            what = "lien" if is_link or role == "link" else "bouton"
            if not name:
                add("A11Y-NAME", "major", f"{what.capitalize()} sans nom accessible", node,
                    f"Ce {what} n'a ni texte, ni aria-label, ni title (icône seule) : un lecteur d'écran annonce "
                    f"juste « {what} » sans dire à quoi il sert (WCAG 2.4.4 / 4.1.2, RGAA 6.2 / 11.9).",
                    f"Ajouter un nom : <button aria-label=\"Voir le panier\"><i class=\"icon-cart\" "
                    "aria-hidden=\"true\"></i></button>.")
            elif re.sub(r"[^\w\s']", " ", name.lower()).split() and \
                    " ".join(re.sub(r"[^\w\s']", " ", name.lower()).split()) in _VAGUE_LINK:
                add("A11Y-NAME", "minor", f"Intitulé de {what} vague : « {name} »", node,
                    f"« {name} » ne dit pas où mène le {what} : lu hors contexte (liste des liens d'un lecteur "
                    "d'écran), il est incompréhensible (WCAG 2.4.4, RGAA 6.1).",
                    "Un intitulé explicite, par ex. « En savoir plus sur la livraison », ou un aria-label qui "
                    "reprend le texte visible et le complète.")
            elif is_link and (node.get("target") or "").lower() == "_blank" and not node.get("aria-describedby") \
                    and not _NEW_TAB.search(name + " " + (node.get("title") or "")):
                add("A11Y-NAME", "minor", "Ouverture dans un nouvel onglet non signalée", node,
                    "Le lien ouvre un nouvel onglet sans le dire : le bouton « retour » ne fonctionne plus et "
                    "l'utilisateur de lecteur d'écran est désorienté (WCAG 3.2.5, RGAA 13.2).",
                    "Le signaler dans l'intitulé : « Conditions (nouvel onglet) », ou ne pas forcer target=\"_blank\".")

        # --- A11Y-TITLE (iframe) ----------------------------------------------------------------
        if tag == "iframe" and not hidden and "hidden" not in node.attrs and not (
                (node.get("title") or "").strip() or node.get("aria-label") or node.get("aria-labelledby")):
            add("A11Y-TITLE", "major", "Cadre (iframe) sans titre", node,
                "L'iframe n'a pas de title : le lecteur d'écran annonce un cadre sans dire ce qu'il contient "
                "(WCAG 2.4.1 / 4.1.2, RGAA 2.1).",
                "<iframe title=\"Carte d'accès au magasin\" …>")

        # --- A11Y-MEDIA -------------------------------------------------------------------------
        if tag == "video":
            tracks = [t for t in node.elements("track") if (t.get("kind") or "subtitles").lower()
                      in ("captions", "subtitles")]
            if not tracks:
                add("A11Y-MEDIA", "major", "Vidéo sans sous-titres", node,
                    "La vidéo n'a pas de piste de sous-titres : son contenu sonore est inaccessible aux personnes "
                    "sourdes ou malentendantes (WCAG 1.2.2, RGAA 4.3).",
                    "<track kind=\"captions\" src=\"video.fr.vtt\" srclang=\"fr\" label=\"Français\" default>")
        if tag in ("video", "audio") and "autoplay" in node.attrs and \
                ("muted" not in node.attrs or "controls" not in node.attrs):
            add("A11Y-MEDIA", "major", "Lecture automatique non contrôlable", node,
                "Le média démarre seul " + ("avec le son " if "muted" not in node.attrs else "")
                + ("sans commandes pour l'arrêter" if "controls" not in node.attrs else "")
                + " : le son couvre le lecteur d'écran et le mouvement gêne la concentration "
                "(WCAG 1.4.2 / 2.2.2, RGAA 4.10).",
                "Retirer autoplay, ou au minimum ajouter muted et controls.")

        # --- A11Y-CONTRAST (inline style) -------------------------------------------------------
        if "style" in node.attrs and "color" in node.get("style", "").lower():
            decls = _decls(node)
            fg_decl = next((d for d in reversed(decls) if d.prop == "color"), None)
            fg = _color_of(fg_decl, ctx)
            if fg:
                bg = background_of(decls, ctx)
                for a in node.ancestors():
                    if bg != NOT_SET:
                        break
                    if "style" in a.attrs:
                        bg = background_of(_decls(a), ctx)
                if bg != UNKNOWN:
                    size = next((d.value for d in decls if d.prop == "font-size"), None)
                    weight = next((d.value for d in decls if d.prop == "font-weight"), None)
                    px = font_size_px(size) or {"h1": 32, "h2": 24, "h3": 18.72}.get(tag)
                    bold = is_bold(weight) or (weight is None and tag in ("h1", "h2", "h3", "b", "strong", "th"))
                    found = _contrast_finding(f, node.line, lines[node.line - 1], fg,
                                              ctx.body_bg if bg == NOT_SET else bg, is_large_text(px, bold))
                    if found:
                        out.append(found)
    return out


# =============================================================================================
# JSX / Vue / Svelte components (regex: prudent, a subset of the HTML checks)
# =============================================================================================

_ATTR_VALUE = r"(?:\"[^\"]*\"|'[^']*'|\{(?:[^{}]|\{(?:[^{}]|\{[^{}]*\})*\})*\}|[^\s>\"'{}]+)"
_JSX_TAG = re.compile(r"<(?P<tag>[a-z][\w-]*)(?P<attrs>(?:\s+(?:[^\s>\"'{}=/]+(?:\s*=\s*" + _ATTR_VALUE
                      + r")?|\{\.\.\.[^{}]*\}))*)\s*(?P<close>/?)>")
_JSX_ATTR = re.compile(r"([^\s>\"'{}=/]+)(?:\s*=\s*(" + _ATTR_VALUE + r"))?")


def _jsx_attrs(text: str) -> dict[str, str | None]:
    """name -> literal value, or None when the value is an expression ({x}, :alt="x")."""
    attrs: dict[str, str | None] = {}
    for name, raw in _JSX_ATTR.findall(re.sub(r"\{\.\.\.[^{}]*\}", " ", text)):
        n = name.lower()
        bound = n.startswith((":", "v-bind:"))
        n = n.split(":", 1)[1] if bound else n
        if n.startswith(("@click", "v-on:click", "on:click")) or n == "onclick":
            n = "onclick"
        n = {"htmlfor": "for", "classname": "class"}.get(n, n)
        value: str | None = ""
        if raw:
            m = re.fullmatch(r"\"([^\"]*)\"|'([^']*)'|\{\s*[\"'`]([^\"'`$]*)[\"'`]\s*\}|\{\s*(\d+|true|false)\s*\}", raw)
            value = None if bound or not m else next(g for g in m.groups() if g is not None)
        attrs[n] = value
    return attrs


def check_component(f: RepoFile, content: str) -> list[Finding]:
    lines = content.splitlines()
    out: list[Finding] = []
    labels = {v for m in _JSX_TAG.finditer(content) if m["tag"] == "label"
              for k, v in _jsx_attrs(m["attrs"]).items() if k == "for" and v}

    for m in _JSX_TAG.finditer(content):
        tag, attrs = m["tag"], _jsx_attrs(m["attrs"])
        spread = "{..." in m["attrs"]
        line = line_of(content, m.start())
        text = lines[line - 1]

        def add(rule, severity, title, description, fix):
            out.append(_f(rule, severity, title, f, line, text, description, fix))

        if spread:
            continue  # props passed through: attributes unknown
        hidden = ("aria-hidden" in attrs and attrs["aria-hidden"] in ("true", None)) \
            or attrs.get("role") in ("presentation", "none")
        if tag == "img" and not hidden and "aria-label" not in attrs and "aria-labelledby" not in attrs:
            if "alt" not in attrs:
                add("A11Y-IMG-ALT", "major", "Image sans attribut alt",
                    "L'image n'a pas d'attribut alt (WCAG 1.1.1, RGAA 1.1) : son information est perdue pour les "
                    "lecteurs d'écran.", "alt=\"description de l'image\", ou alt=\"\" si elle est décorative.")
            elif attrs["alt"] == "":
                add("A11Y-IMG-ALT", "minor", "Image avec alt vide (décorative ?)",
                    "alt=\"\" signale une image décorative ; à vérifier si elle porte une information "
                    "(WCAG 1.1.1, RGAA 1.2).", "Décrire l'image dans alt si elle informe.")
        if "onclick" in attrs and tag not in INTERACTIVE and not ("role" in attrs and "tabindex" in attrs):
            add("A11Y-KEYBOARD", "major", f"<{tag}> cliquable inaccessible au clavier",
                f"Ce <{tag}> réagit au clic mais n'est ni focusable ni activable au clavier "
                "(WCAG 2.1.1 / 4.1.2, RGAA 7.3).",
                "Utiliser <button type=\"button\"> (action) ou <a href> (navigation).")
        if tag == "a" and "onclick" in attrs and (attrs.get("href") in ("", "#") or "href" not in attrs
                                                  or (attrs.get("href") or "").startswith("javascript:")):
            add("A11Y-KEYBOARD", "major", "Faux lien piloté en JavaScript",
                "Lien sans vraie destination qui dépend d'un onClick (WCAG 2.1.1 / 4.1.2, RGAA 7.1).",
                "Un <a href> pour naviguer, un <button type=\"button\"> pour une action.")
        tabindex = attrs.get("tabindex")
        if tabindex and tabindex.isdigit() and int(tabindex) > 0:
            add("A11Y-KEYBOARD", "major", f"tabindex positif ({tabindex})",
                "Un tabindex supérieur à 0 casse l'ordre de tabulation (WCAG 2.4.3, RGAA 12.8).",
                "tabIndex={0} ou rien, et ordonner le balisage.")
        if attrs.get("aria-hidden") == "true" and tag in ("a", "button", "input", "select", "textarea") \
                and attrs.get("tabindex") != "-1":
            add("A11Y-KEYBOARD", "major", "aria-hidden sur un élément focusable",
                "L'élément est masqué aux lecteurs d'écran mais reste atteignable au clavier (WCAG 4.1.2, RGAA 10.8).",
                "Retirer aria-hidden ou rendre l'élément inactif.")
        dynamic_type = "type" in attrs and attrs["type"] is None
        if tag in ("input", "select", "textarea") and not dynamic_type \
                and (tag != "input" or (attrs.get("type") or "").lower() not in NO_LABEL_TYPES):
            ident = attrs.get("id")
            before = content[:m.start()]
            wrapped = before.rfind("<label") > before.rfind("</label")
            dynamic_id = "id" in attrs and ident is None   # id={x}: can't match it with htmlFor
            if not (wrapped or dynamic_id or "aria-label" in attrs or "aria-labelledby" in attrs
                    or (ident and ident in labels)):
                add("A11Y-LABEL", "major", "Champ de formulaire sans étiquette",
                    f"Ce <{tag}> n'a ni <label htmlFor> associé, ni aria-label (WCAG 1.3.1 / 4.1.2, RGAA 11.1)."
                    + (" Le placeholder ne remplace pas une étiquette." if "placeholder" in attrs else ""),
                    "<label htmlFor=\"email\">Adresse e-mail</label> <input id=\"email\" …/>")
        if tag == "button" and not m["close"] and not any(k in attrs for k in ("aria-label", "aria-labelledby", "title")):
            end = content.find("</button>", m.end())
            inner = content[m.end():end] if end >= 0 else ""
            alts = re.findall(r"\b(?:alt|aria-label|title)\s*=\s*[\"'{]\s*[^\"'}\s]", inner)
            visible = re.sub(r"<[^>]*>", " ", inner).strip()
            if end >= 0 and not visible and not alts:
                add("A11Y-NAME", "major", "Bouton sans nom accessible",
                    "Bouton à icône seule, sans texte ni aria-label (WCAG 4.1.2, RGAA 11.9).",
                    "<button aria-label=\"Fermer\">…</button>")
    return out


# =============================================================================================
# Entry point
# =============================================================================================

def scan(repo: Repo) -> list[Finding]:
    documents = []
    sheets: list[tuple[RepoFile, str, list[Rule]]] = []
    for f, content in iter_text_files(repo, HTML_EXTS):
        doc = parse_html(content)
        documents.append((f, content, doc))
        for css, line in doc.styles:
            sheets.append((f, content, parse_css(css, line)))
    for f, content in iter_text_files(repo, CSS_EXTS):
        sheets.append((f, content, parse_css(content)))
    ctx = build_context([r for _, _, rules in sheets for r in rules])
    ctx.documents = [doc.root for _, _, doc in documents]

    found: list[Finding] = []
    for f, content, rules in sheets:
        found += check_css(f, content, rules, ctx)
    for f, content, doc in documents:
        found += check_html(f, content, doc, ctx)
    for f, content in iter_text_files(repo, COMPONENT_EXTS):
        found += check_component(f, content)
    return found
