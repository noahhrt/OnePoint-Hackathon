"""Report wording and dedup problems found on a real audit (the "échauffement" bakery site)."""
import unittest

from auditor.axes import accessibility as a11y
from auditor.axes import green, security
from auditor.findings import Finding, FindingStore
from tests.test_accessibility import body_hits
from tests.test_agents import run
from tests.test_common import make_repo
from tests.test_green import scan as green_scan
from tests.fakes import ScriptedClient, step

GOOGLE_KEY = "AIza" + "SyD4f8Kq2Lr7Xw0bN3mJt9Vh1cPzE6uYsQo"   # fake, 39 characters


class ContrastFixTest(unittest.TestCase):
    def test_suggestion_keeps_the_hue_and_passes_on_the_real_background(self):
        fg, bg = a11y.parse_color("#c9bfb3"), a11y.parse_color("#fffaf2")
        c = a11y.suggest_color(fg, bg, 4.5)
        self.assertGreaterEqual(a11y.contrast_ratio(c, bg), 4.5)
        self.assertLess(a11y.contrast_ratio(c, bg), 5)            # just enough, not black
        self.assertGreater(c[0], c[2])                            # still a warm grey

    def test_light_text_on_dark_background_is_lightened(self):
        bg = a11y.parse_color("#222222")
        c = a11y.suggest_color(a11y.parse_color("#555555"), bg, 4.5)
        self.assertGreater(sum(c), 3 * 0x55)
        self.assertGreaterEqual(a11y.contrast_ratio(c, bg), 4.5)

    def test_fix_names_the_real_background(self):
        files = {"p.html": '<!DOCTYPE html><html lang="fr"><head><title>T</title>'
                           '<link rel="stylesheet" href="s.css"></head><body><p class="x">t</p></body></html>',
                 "s.css": "body { background: #fffaf2; }\n.x { color: #c9bfb3; }\n"}
        f = next(f for f in a11y.scan(make_repo(files)) if f.rule == "A11Y-CONTRAST")
        self.assertIn("#fffaf2", f.fix)
        self.assertNotIn("#595959", f.fix)


class ContextualFixTest(unittest.TestCase):
    def test_keyboard_fix_reuses_the_element(self):
        f = body_hits('<div class="bouton" onclick="ouvrirCommande()">Commander</div>', "A11Y-KEYBOARD")[0]
        self.assertIn('<button type="button" class="bouton" onclick="ouvrirCommande()">Commander</button>', f.fix)
        self.assertNotIn("DemoShop", f.fix)
        self.assertNotIn("S'inscrire", f.fix)

    def test_keyboard_fix_for_navigation_is_a_link(self):
        f = body_hits('<span onclick="location.href=\'/a\'">Accueil</span>', "A11Y-KEYBOARD")[0]
        self.assertIn("<a href=", f.fix)
        self.assertIn("Accueil", f.fix)

    def test_label_fix_reuses_the_field(self):
        f = body_hits('<input type="email" name="email" placeholder="Votre e-mail">', "A11Y-LABEL")[0]
        self.assertIn('<label for="email">Votre e-mail</label>', f.fix)
        self.assertIn('autocomplete="email"', f.fix)

    def test_no_demo_name_in_fixes(self):
        f = body_hits('<img src="a.png" alt="image">', "A11Y-IMG-ALT")[0]
        self.assertNotIn("DemoShop", f.fix)


class GoogleKeyTest(unittest.TestCase):
    def test_browser_key_is_major_with_restriction_fix(self):
        f = next(f for f in security.scan(make_repo({"script.js": f'const MAPS_API_KEY = "{GOOGLE_KEY}";\n'}))
                 if f.rule == "SEC-SECRET")
        self.assertEqual(f.severity, "major")
        self.assertIn("référents HTTP", f.fix)
        self.assertNotIn("process.env", f.fix)
        self.assertNotIn(GOOGLE_KEY, f.evidence)

    def test_server_key_stays_critical(self):
        code = f'const express = require("express");\nconst KEY = "{GOOGLE_KEY}";\n'
        f = next(f for f in security.scan(make_repo({"server/index.js": code})) if f.rule == "SEC-SECRET")
        self.assertEqual(f.severity, "critical")
        self.assertEqual(f.location, "server/index.js:2")


PAGE = ('<!DOCTYPE html>\n<html lang="fr">\n<head>\n<title>T</title>\n'
        '<script src="https://code.jquery.com/jquery-3.7.1.js"></script>\n</head>\n<body>\n'
        '<div id="carte"></div>\n<script src="script.js"></script>\n</body>\n</html>\n')
MAPS_AT_LOAD = ('function chargerCarte() {\n  const s = document.createElement("script");\n'
                '  s.src = "https://maps.googleapis.com/maps/api/js?key=K";\n  document.head.appendChild(s);\n}\n'
                '$("#carte").text("");\nchargerCarte();\n')


class ThirdPartyTest(unittest.TestCase):
    def test_map_injected_at_load_is_reported(self):
        found = green_scan({"index.html": PAGE, "script.js": MAPS_AT_LOAD})
        maps = [f for f in found if f.rule == "GREEN-THIRD-PARTY" and "maps.googleapis.com" in f.title]
        self.assertEqual([f.location for f in maps], ["script.js:3"])
        self.assertIn("chargerCarte()", maps[0].description)
        jq = next(f for f in found if f.title == "Script tiers bloquant : code.jquery.com")
        self.assertIn("2 ressource(s) tierce(s) au total (code.jquery.com, maps.googleapis.com)", jq.description)

    def test_map_loaded_on_click_is_not_reported(self):
        lazy = MAPS_AT_LOAD.replace("chargerCarte();\n", 'document.querySelector("#carte")'
                                    '.addEventListener("click", chargerCarte);\n')
        found = green_scan({"index.html": PAGE, "script.js": lazy})
        self.assertFalse([f for f in found if "maps.googleapis.com" in f.title])

    def test_map_iframe_without_lazy(self):
        page = PAGE.replace('<div id="carte"></div>',
                            '<iframe src="https://www.google.com/maps/embed?pb=1" title="Plan"></iframe>')
        found = green_scan({"index.html": page})
        self.assertIn(("GREEN-THIRD-PARTY", "index.html:8"), {(f.rule, f.location) for f in found})
        found = green_scan({"index.html": page.replace('title="Plan"', 'title="Plan" loading="lazy"')})
        self.assertNotIn(("GREEN-THIRD-PARTY", "index.html:8"), {(f.rule, f.location) for f in found})

    def test_wording_keeps_acronyms_and_has_no_tracker_advice_for_a_library(self):
        jq = next(f for f in green_scan({"index.html": PAGE, "script.js": MAPS_AT_LOAD})
                  if f.title == "Script tiers bloquant : code.jquery.com")
        self.assertIn("DNS et connexion TLS", jq.description)
        self.assertIn("non minifiée", jq.description)
        self.assertNotIn("Matomo", jq.fix)
        self.assertIn(".min.js", jq.fix)

    def test_heavy_dep_lists_every_native_replacement(self):
        code = '$("#a").text("x");\n$("#b").removeAttr("hidden");\n$("#f").on("submit", f);\n'
        dep = next(f for f in green_scan({"index.html": PAGE, "script.js": code}) if f.rule == "GREEN-HEAVY-DEP")
        for native in ("textContent", "removeAttribute", "addEventListener", "querySelector"):
            self.assertIn(native, dep.fix)
        self.assertIn("pas minifiée (jquery-3.7.1.js)", dep.description)


class WholeFileDedupTest(unittest.TestCase):
    def test_agent_finding_on_an_image_merges_with_the_scanner(self):
        store = FindingStore()
        scanner = Finding("green", "critical", "Image trop lourde : a.png", "img/a.png", None, rule="GREEN-ASSET",
                          source="scanner")
        self.assertTrue(store.add(scanner))
        self.assertFalse(store.add(Finding("green", "critical", "Photo trop lourde", "img/a.png", None,
                                           source="agent")))

    def test_two_scanner_rules_on_the_same_file_are_kept(self):
        store = FindingStore()
        store.add(Finding("green", "major", "A", "f.ttf", None, rule="GREEN-FONT", source="scanner"))
        self.assertTrue(store.add(Finding("green", "major", "B", "f.ttf", None, rule="GREEN-ASSET",
                                          source="scanner")))


class BinaryReportTest(unittest.TestCase):
    def test_line_in_a_binary_file_is_dropped_and_the_candidate_wins(self):
        heavy = Finding("security", "major", "Image lourde", "public/img/p1.jpg", None, rule="TEST-IMG",
                        source="scanner")
        finding = {"file": "public/img/p1.jpg", "line": 1, "severity": "major", "title": "Photo trop lourde",
                   "description": "d", "fix": "f"}
        from unittest import mock
        with mock.patch("tests.test_agents.fake_scan", lambda repo: [heavy]):
            events, report = run(ScriptedClient(steps=[step("report_finding", finding)]), axes=["security"])
        obs = next(e.data for e in events if e.type == "step")
        self.assertIn("already in the report for public/img/p1.jpg", obs["observation"])
        self.assertEqual([f["title"] for f in report["findings"]], ["Image lourde"])


if __name__ == "__main__":
    unittest.main()
