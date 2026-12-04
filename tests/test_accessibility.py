import unittest
from pathlib import Path

from auditor.axes import accessibility as a11y
from auditor.repo import Repo
from tests.test_common import make_repo

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "samples" / "demo-shop"
CLEAN = ROOT / "tests" / "fixtures" / "clean-site"


def scan(files: dict[str, str]) -> list:
    return a11y.scan(make_repo(files))


def hits(files: dict[str, str]) -> set[tuple[str, str]]:
    return {(f.rule, f.location) for f in scan(files)}


def page(body: str, head: str = "<title>T</title>") -> str:
    return f'<!DOCTYPE html>\n<html lang="fr">\n<head>{head}</head>\n<body>\n{body}\n</body>\n</html>\n'


def body_hits(body: str, rule: str | None = None) -> list:
    """Findings of a page whose body starts on line 5."""
    return [f for f in scan({"p.html": page(body)}) if rule is None or f.rule == rule]


class DemoShopTest(unittest.TestCase):
    """Acceptance criteria on samples/demo-shop."""

    @classmethod
    def setUpClass(cls):
        cls.findings = a11y.scan(Repo.load(DEMO))
        cls.by_location = {}
        for f in cls.findings:
            cls.by_location.setdefault(f.location, []).append(f)

    def assertHit(self, location, rule, severity=None):
        found = [f for f in self.by_location.get(location, []) if f.rule == rule]
        self.assertTrue(found, f"{rule} expected at {location}, got {self.by_location.get(location)}")
        if severity:
            self.assertEqual(found[0].severity, severity, location)

    def test_page_level(self):
        self.assertHit("public/index.html:2", "A11Y-LANG", "major")
        self.assertHit("public/index.html:5", "A11Y-ZOOM", "major")

    def test_headings(self):
        self.assertHit("public/index.html:16", "A11Y-HEADINGS", "major")   # h1 -> h4
        self.assertHit("public/index.html:31", "A11Y-HEADINGS", "minor")   # second h1

    def test_images(self):
        self.assertHit("public/index.html:17", "A11Y-IMG-ALT", "major")
        self.assertHit("public/index.html:19", "A11Y-IMG-ALT", "major")
        self.assertHit("public/index.html:20", "A11Y-IMG-ALT", "minor")    # alt="": for the agent to triage

    def test_keyboard(self):
        self.assertHit("public/index.html:14", "A11Y-KEYBOARD", "critical")  # logo div navigates
        self.assertHit("public/index.html:26", "A11Y-KEYBOARD", "critical")  # "S'inscrire" div in the form

    def test_form(self):
        self.assertHit("public/index.html:23", "A11Y-LABEL", "major")
        self.assertHit("public/index.html:23", "A11Y-AUTOCOMPLETE", "minor")
        self.assertIn("placeholder", next(f for f in self.by_location["public/index.html:23"]
                                          if f.rule == "A11Y-LABEL").description)
        self.assertHit("public/index.html:27", "A11Y-NAME", "major")         # icon-only button

    def test_contrast_and_focus(self):
        self.assertHit("public/index.html:30", "A11Y-CONTRAST", "critical")  # #aaaaaa on #ffffff
        self.assertIn("2.32", self.by_location["public/index.html:30"][0].title)
        self.assertHit("public/style.css:2", "A11Y-FOCUS", "major")
        self.assertHit("public/style.css:3", "A11Y-CONTRAST", "critical")    # #999 on #fff
        self.assertHit("public/style.css:4", "A11Y-CONTRAST", "critical")    # yellow on white

    def test_nothing_on_correct_lines(self):
        self.assertNotIn("public/index.html:25", self.by_location)  # input with label for="name"
        self.assertNotIn("public/style.css:5", self.by_location)    # #222 on #fff

    def test_findings_are_scanner_candidates(self):
        for f in self.findings:
            self.assertEqual((f.axis, f.source), ("accessibility", "scanner"))
            self.assertTrue(f.rule.startswith("A11Y-") and f.file and f.line and f.fix)
            self.assertIn("WCAG", f.description)


class CleanSiteTest(unittest.TestCase):
    def test_no_candidate(self):
        self.assertEqual([(f.rule, f.location) for f in a11y.scan(Repo.load(CLEAN))], [])


class ContrastTest(unittest.TestCase):
    def test_reference_values(self):
        self.assertAlmostEqual(a11y.contrast_ratio("#777777", "#ffffff"), 4.48, places=2)
        self.assertEqual(a11y.contrast_ratio("#000", "#fff"), 21)
        self.assertEqual(a11y.contrast_ratio("#fff", "#000"), 21)
        self.assertEqual(a11y.contrast_ratio((10, 20, 30), (10, 20, 30)), 1)

    def test_parse_color(self):
        for value in ("#fff", "#ffffff", "#FFFFFFFF", "white", "rgb(255, 255, 255)", "rgba(255,255,255,1)",
                      "rgb(255 255 255 / 100%)", "rgb(100%, 100%, 100%)"):
            with self.subTest(value=value):
                self.assertEqual(a11y.parse_color(value), (255, 255, 255))
        for value in ("rgba(0,0,0,.5)", "#00000080", "transparent", "hsl(0, 0%, 0%)", "var(--x)", "currentColor"):
            with self.subTest(value=value):
                self.assertIsNone(a11y.parse_color(value))

    def test_large_text_threshold(self):
        self.assertFalse(a11y.is_large_text(18, False))
        self.assertTrue(a11y.is_large_text(24, False))
        self.assertFalse(a11y.is_large_text(18.66, False))
        self.assertTrue(a11y.is_large_text(18.66, True))
        self.assertEqual(a11y.font_size_px("18pt"), 24)
        # #777 on white: 4.48 fails normal text but passes large text (3:1)
        self.assertEqual(hits({"a.css": "p { color: #777; }\n"}), {("A11Y-CONTRAST", "a.css:1")})
        self.assertEqual(hits({"a.css": "h1 { color: #777; font-size: 24px; }\n"}), set())
        self.assertEqual(hits({"a.css": "b { color: #777; font-size: 19px; font-weight: 700; }\n"}), set())

    def test_severity(self):
        found = scan({"a.css": "p { color: #777; }\n.x { color: #aaa; }\n"})
        self.assertEqual({f.location: f.severity for f in found}, {"a.css:1": "major", "a.css:2": "critical"})

    def test_root_variables_resolved(self):
        css = ":root {\n  --muted: #999999;\n  --bg: #ffffff;\n}\n.note {\n  color: var(--muted);\n  background: var(--bg);\n}\n"
        self.assertEqual(hits({"a.css": css}), {("A11Y-CONTRAST", "a.css:6")})
        self.assertEqual(hits({"a.css": ".x { color: var(--missing); }\n"}), set())   # unresolved: ignored
        self.assertEqual(hits({"a.css": ".x { color: var(--missing, #aaa); }\n"}), {("A11Y-CONTRAST", "a.css:1")})

    def test_color_only_rule_uses_body_background(self):
        css = "body { background: #000; }\n.a { color: #111; }\n.b { color: #fff; }\n"
        self.assertEqual(hits({"a.css": css}), {("A11Y-CONTRAST", "a.css:2")})

    def test_unknown_background_ignored(self):
        css = ".a { color: #eee; background: url(hero.jpg); }\n.b { color: #eee; background: linear-gradient(#000, #111); }\n"
        self.assertEqual(hits({"a.css": css}), set())

    def test_media_queries_comments_and_style_blocks(self):
        css = "/* .x { color: #eee } */\n@media (min-width: 600px) {\n  .y { color: #eee; }\n}\n"
        self.assertEqual(hits({"a.css": css}), {("A11Y-CONTRAST", "a.css:3")})
        html = page("<p>x</p>", head="<title>T</title>\n<style>\n.z { color: #ddd; }\n</style>")
        self.assertIn(("A11Y-CONTRAST", "p.html:5"), hits({"p.html": html}))

    def test_inline_style_uses_ancestor_background(self):
        found = body_hits('<div style="background: #000">\n<p style="color: #222">x</p>\n</div>', "A11Y-CONTRAST")
        self.assertEqual([f.location for f in found], ["p.html:6"])


class FocusTest(unittest.TestCase):
    def test_outline_removed(self):
        self.assertEqual(hits({"a.css": "button:focus { outline: 0; }\n"}), {("A11Y-FOCUS", "a.css:1")})
        self.assertEqual(hits({"a.css": "a { outline: none; }\n"}), {("A11Y-FOCUS", "a.css:1")})

    def test_replacement_indicator_accepted(self):
        self.assertEqual(hits({"a.css": "a:focus { outline: none; box-shadow: 0 0 0 3px #1a56db; }\n"}), set())
        self.assertEqual(hits({"a.css": ":focus:not(:focus-visible) { outline: none; }\n"}), set())
        css = "a { outline: none; }\na:focus-visible { outline: 3px solid #1a56db; }\n"
        self.assertEqual(hits({"a.css": css}), set())


class HtmlRuleTest(unittest.TestCase):
    def test_vague_link(self):
        found = body_hits('<a href="/livraison">En savoir plus</a>\n<a href="/l">En savoir plus sur la livraison</a>',
                          "A11Y-NAME")
        self.assertEqual([(f.location, f.severity) for f in found], [("p.html:5", "minor")])

    def test_positive_tabindex(self):
        found = body_hits('<button tabindex="3">OK</button>\n<div tabindex="0" role="button" onclick="go()">x</div>')
        self.assertEqual([(f.rule, f.location) for f in found], [("A11Y-KEYBOARD", "p.html:5")])

    def test_aria_hidden_on_button(self):
        found = body_hits('<button aria-hidden="true">Fermer</button>\n'
                          '<div aria-hidden="true"><a href="/">x</a></div>\n'
                          '<span aria-hidden="true"><i class="icon"></i></span>', "A11Y-KEYBOARD")
        self.assertEqual([f.location for f in found], ["p.html:5", "p.html:6"])

    def test_labels(self):
        body = ('<label for="a">A</label><input id="a">\n<label>B <input name="b"></label>\n'
                '<input aria-label="C">\n<input type="hidden" name="d">\n<input type="submit">\n'
                '<input title="Recherche" placeholder="Rechercher">\n<select name="s"></select>')
        found = body_hits(body, "A11Y-LABEL")
        self.assertEqual([f.location for f in found], ["p.html:10", "p.html:11"])

    def test_autocomplete(self):
        body = ('<label for="e">E</label><input id="e" type="email">\n'
                '<label for="n">N</label><input id="n" name="last_name">\n'
                '<label for="t">T</label><input id="t" type="tel" autocomplete="tel">\n'
                '<label for="p">P</label><input id="p" name="product_name">')
        self.assertEqual([f.location for f in body_hits(body, "A11Y-AUTOCOMPLETE")], ["p.html:5", "p.html:6"])

    def test_images(self):
        body = ('<img src="a.png" alt="a.png">\n<img src="b.png" alt="photo">\n<img src="c.png" aria-hidden="true">\n'
                '<a href="/"><img src="logo.png" alt=""></a>\n<svg><path d="M0"/></svg>\n'
                '<button><svg aria-hidden="true"></svg> Fermer</button>\n<svg role="img" aria-label="Note : 4/5"></svg>')
        found = body_hits(body, "A11Y-IMG-ALT")
        self.assertEqual([(f.location, f.severity) for f in found],
                         [("p.html:5", "minor"), ("p.html:6", "minor"), ("p.html:8", "major"), ("p.html:9", "minor")])

    def test_headings(self):
        found = body_hits("<h1>A</h1>\n<h2></h2>\n<h2>B</h2>\n<h3>C</h3>\n<h2>D</h2>", "A11Y-HEADINGS")
        self.assertEqual([f.location for f in found], ["p.html:6"])
        found = scan({"p.html": page("<h2>Seulement h2</h2>")})
        self.assertEqual([(f.rule, f.severity) for f in found], [("A11Y-HEADINGS", "minor")])

    def test_title_iframe_media(self):
        html = '<!DOCTYPE html>\n<html lang="fr">\n<head></head>\n<body>\n<h1>x</h1>\n' \
               '<iframe src="/map"></iframe>\n<video src="v.mp4" controls></video>\n' \
               '<video src="v.mp4" autoplay controls><track kind="captions" src="v.vtt"></video>\n</body>\n</html>\n'
        found = {(f.rule, f.location) for f in scan({"p.html": html})}
        self.assertEqual(found, {("A11Y-TITLE", "p.html:3"), ("A11Y-TITLE", "p.html:6"),
                                 ("A11Y-MEDIA", "p.html:7"), ("A11Y-MEDIA", "p.html:8")})

    def test_new_tab_and_fake_links(self):
        body = ('<a href="/cgv" target="_blank">CGV</a>\n<a href="/cgv" target="_blank">CGV (nouvel onglet)</a>\n'
                '<a href="#" onclick="openCart()">Panier</a>\n<nav><span onclick="go(1)">Page 1</span></nav>')
        found = [(f.rule, f.location, f.severity) for f in body_hits(body)]
        self.assertEqual(found, [("A11Y-NAME", "p.html:5", "minor"), ("A11Y-KEYBOARD", "p.html:7", "major"),
                                 ("A11Y-KEYBOARD", "p.html:8", "critical")])

    def test_partial_template_has_no_page_checks(self):
        self.assertEqual(hits({"partials/card.html.j2": "<div class=\"card\">\n  <h3>{{ title }}</h3>\n</div>\n",
                               "partials/item.hbs": "<li><a href=\"{{url}}\">{{name}}</a></li>\n"}), set())

    def test_lang_and_zoom(self):
        html = '<html lang="">\n<head><title>T</title>\n<meta name="viewport" content="width=device-width, maximum-scale=1.5">' \
               '</head><body><h1>x</h1></body></html>'
        self.assertEqual(hits({"p.html": html}), {("A11Y-LANG", "p.html:1"), ("A11Y-ZOOM", "p.html:3")})


class ComponentTest(unittest.TestCase):
    def test_jsx(self):
        jsx = ('export const Card = ({ item, ...rest }) => (\n'
               '  <div className="card" onClick={() => open(item)}>\n'
               '    <img src={item.src} />\n'
               '    <img src={item.src} alt={item.name} />\n'
               '    <label htmlFor="q">Recherche</label><input id="q" />\n'
               '    <input placeholder="Email" />\n'
               '    <button aria-label="Fermer"><Icon /></button>\n'
               '    <button><svg /></button>\n'
               '    <span tabIndex={2}>x</span>\n'
               '    <Image {...rest} />\n'
               '  </div>\n);\n')
        found = sorted((f.rule, f.location) for f in scan({"Card.jsx": jsx}))
        self.assertEqual(found, [("A11Y-IMG-ALT", "Card.jsx:3"), ("A11Y-KEYBOARD", "Card.jsx:2"),
                                 ("A11Y-KEYBOARD", "Card.jsx:9"), ("A11Y-LABEL", "Card.jsx:6"),
                                 ("A11Y-NAME", "Card.jsx:8")])

    def test_vue(self):
        vue = ('<template>\n  <div @click="toggle">x</div>\n  <img :src="src" :alt="label">\n'
               '  <div role="button" tabindex="0" @click="toggle">ok</div>\n</template>\n')
        self.assertEqual(hits({"C.vue": vue}), {("A11Y-KEYBOARD", "C.vue:2")})


if __name__ == "__main__":
    unittest.main()
