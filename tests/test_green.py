import struct
import unittest
from pathlib import Path

from auditor.axes import green
from auditor.repo import Repo
from tests.test_common import make_repo

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "samples" / "demo-shop"
CLEAN = ROOT / "tests" / "fixtures" / "clean-site"


def png_header(w: int, h: int) -> bytes:
    return b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 13) + b"IHDR" + struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)


def jpeg_header(w: int, h: int) -> bytes:
    app0 = b"\xff\xe0" + struct.pack(">H", 16) + b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    dqt = b"\xff\xdb" + struct.pack(">H", 67) + bytes(65)
    sof = b"\xff\xc0" + struct.pack(">HBHHB", 17, 8, h, w, 3) + bytes(9)
    return b"\xff\xd8" + app0 + dqt + sof + b"\xff\xd9"


def gif_header(w: int, h: int) -> bytes:
    return b"GIF89a" + struct.pack("<HH", w, h) + bytes(3)


def scan(files: dict) -> list:
    root = make_repo({})
    for name, data in files.items():
        target = root.root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        (target.write_bytes if isinstance(data, bytes) else target.write_text)(data)
    return green.scan(Repo.load(root.root))


def hits(files: dict) -> set:
    return {(f.rule, f.location) for f in scan(files)}


class DemoShopTest(unittest.TestCase):
    """Acceptance criteria on samples/demo-shop."""

    @classmethod
    def setUpClass(cls):
        cls.findings = green.scan(Repo.load(DEMO))

    def get(self, rule, location):
        found = [f for f in self.findings if f.rule == rule and f.location == location]
        self.assertTrue(found, f"{rule} expected at {location}")
        return found[0]

    def test_hero_image(self):
        f = self.get("GREEN-ASSET", "public/img/hero.png")
        self.assertEqual(f.severity, "critical")
        for fact in ("1,6 Mo", "900 × 600 px", "3,00 octets par pixel", "≈ 81 Ko", "1,5 Mo économisés"):
            self.assertIn(fact, f.description)

    def test_product_images(self):
        for name in ("p1.jpg", "p2.jpg", "p3.jpg"):
            f = self.get("GREEN-ASSET", f"public/img/{name}")
            self.assertEqual(f.severity, "minor")
            self.assertIn("120 × 120 px", f.description)
            self.assertIn("43 Ko", f.description)
            self.assertIn("PNG nommé .jpg", f.description)   # one candidate per image, both problems
        self.assertEqual(sum(f.rule == "GREEN-ASSET" for f in self.findings), 4)

    def test_head_third_parties(self):
        fonts = self.get("GREEN-THIRD-PARTY", "public/index.html:7")
        self.assertEqual(fonts.severity, "major")
        self.assertIn("3 familles et 11 graisses", fonts.description)
        for line in (8, 9, 10):
            self.assertEqual(self.get("GREEN-THIRD-PARTY", f"public/index.html:{line}").severity, "major")
        self.assertIn("analyse", self.get("GREEN-THIRD-PARTY", "public/index.html:9").description)
        self.assertIn("4 ressource(s) tierce(s)", fonts.description)

    def test_images_without_lazy_or_size(self):
        f = self.get("GREEN-IMG-ATTR", "public/index.html:17")
        self.assertIn("17, 18, 19, 20", f.description)
        self.assertEqual(sum(f.rule == "GREEN-IMG-ATTR" for f in self.findings), 1)   # one per page

    def test_polling(self):
        f = self.get("GREEN-POLLING", "src/app.js:24")
        self.assertEqual(f.severity, "critical")
        self.assertIn("60 requête(s) par minute et par utilisateur", f.description)

    def test_requests_in_loops(self):
        self.assertEqual(self.get("GREEN-LOOP-REQUEST", "src/app.js:18").severity, "major")       # client
        self.assertEqual(self.get("GREEN-LOOP-REQUEST", "server/app.py:39").severity, "critical")  # N+1

    def test_heavy_libraries(self):
        moment = self.get("GREEN-HEAVY-DEP", "src/app.js:2")
        self.assertEqual(moment.severity, "major")
        self.assertIn("public/index.html:10", moment.description)
        lodash = self.get("GREEN-HEAVY-DEP", "src/app.js:1")
        self.assertEqual(lodash.severity, "major")
        self.assertIn("size", lodash.description)
        self.assertIn("src/app.js:28", lodash.description)
        self.assertIn("Object.keys", lodash.fix)

    def test_debug_and_data(self):
        self.assertEqual(self.get("GREEN-DEBUG", "src/app.js:27").severity, "minor")
        self.assertIn("SELECT *", self.get("GREEN-DATA", "server/app.py:17").description)

    def test_unused_dependencies(self):
        unused = {f.title.rsplit(" ", 1)[-1] for f in self.findings if f.rule == "GREEN-UNUSED-DEP"}
        self.assertTrue({"express", "request", "cors", "pandas", "pyyaml"} <= unused, unused)
        self.assertFalse({"lodash", "moment", "flask"} & unused)

    def test_findings_are_scanner_candidates(self):
        for f in self.findings:
            self.assertEqual((f.axis, f.source), ("green", "scanner"))
            self.assertTrue(f.rule.startswith("GREEN-") and f.file and f.description and f.fix)


class CleanSiteTest(unittest.TestCase):
    def test_no_candidate(self):
        self.assertEqual([(f.rule, f.location) for f in green.scan(Repo.load(CLEAN))], [])

    def test_webp_is_read_and_well_compressed(self):
        data = (CLEAN / "atelier.webp").read_bytes()
        self.assertEqual(green.image_size(data), ("webp", 320, 200))
        self.assertLess(green.bytes_per_pixel(len(data), 320, 200), 0.15)


class ImageHeaderTest(unittest.TestCase):
    def test_png_jpeg_gif(self):
        self.assertEqual(green.image_size(png_header(900, 600)), ("png", 900, 600))
        self.assertEqual(green.image_size(jpeg_header(4032, 3024)), ("jpeg", 4032, 3024))
        self.assertEqual(green.image_size(gif_header(48, 32)), ("gif", 48, 32))
        self.assertIsNone(green.image_size(b"not an image at all"))
        self.assertIsNone(green.image_size(b"\xff\xd8\xff\xe0\x00"))   # truncated JPEG

    def test_bytes_per_pixel(self):
        self.assertAlmostEqual(green.bytes_per_pixel(1_621_158, 900, 600), 3.0, places=2)
        self.assertAlmostEqual(green.bytes_per_pixel(43_398, 120, 120), 3.01, places=2)
        self.assertEqual(green.bytes_per_pixel(100, 0, 0), 0.0)

    def test_asset_rules(self):
        big_jpeg = jpeg_header(4000, 3000) + bytes(400_000)          # 0.03 o/px: oversized, not badly compressed
        found = scan({"img/a.jpg": big_jpeg, "img/b.png": png_header(100, 100) + bytes(15_000),   # small: ok
                      "img/c.png": png_header(200, 200) + bytes(150_000),                          # 3.75 o/px > 100 Ko
                      "img/d.gif": jpeg_header(10, 10), "fonts/big.woff2": bytes(2_100_000)})
        sev = {f.location: f.severity for f in found if f.rule == "GREEN-ASSET"}
        self.assertEqual(sev, {"img/a.jpg": "major", "img/c.png": "major", "img/d.gif": "minor",
                               "fonts/big.woff2": "major"})
        a = next(f for f in found if f.location == "img/a.jpg")
        self.assertIn("4000 px de large", a.description)


class LibraryTest(unittest.TestCase):
    def test_lodash_functions_counted(self):
        code = "_.size(a);\nconst b = _.map(x, f);\n_.size(c);\n_(list).filter(Boolean);\nobj._.size(z);\n"
        self.assertEqual(green.count_calls("lodash", {"_"}, code), {"size", "map", "filter"})

    def test_moment_and_jquery(self):
        self.assertEqual(green.count_calls("moment", {"moment"}, "moment().format('HH:mm'); moment(d).add(1, 'd')"),
                         {"format", "add"})
        self.assertEqual(green.count_calls("jquery", {"$"}, "$('#a').hide(); $.ajax({})"), {"hide", "ajax", "$()"})

    def test_import_names(self):
        self.assertIn("yaml", green.import_names("pyyaml"))
        self.assertIn("bs4", green.import_names("beautifulsoup4"))
        self.assertIn("flask_login", green.import_names("Flask-Login"))
        self.assertIn("dotenv", green.import_names("python-dotenv"))

    def test_unused_python_dependency(self):
        files = {"requirements.txt": "pyyaml==6.0\nflask\nrequests\ngunicorn\npython-dotenv\n",
                 "app.py": "import yaml\nfrom flask import Flask\nfrom dotenv import load_dotenv\n"}
        self.assertEqual(hits(files), {("GREEN-UNUSED-DEP", "requirements.txt:3")})

    def test_unused_js_dependency(self):
        pkg = ('{\n "scripts": {"build": "esbuild a.js"},\n "dependencies": {\n  "esbuild": "^0.25.0",\n'
               '  "dayjs": "^1.11.0",\n  "nanoid": "^5.0.0",\n  "@types/node": "^22.0.0"\n }\n}\n')
        found = hits({"package.json": pkg, "a.js": "import dayjs from 'dayjs';\nconsole.info(dayjs().year());\n"})
        self.assertEqual(found, {("GREEN-UNUSED-DEP", "package.json:6")})   # nanoid only

    def test_library_used_a_lot_is_minor(self):
        code = "import _ from 'lodash';\n" + "".join(f"_.f{i}(x);\n" for i in range(6))
        found = scan({"a.js": code})
        self.assertEqual([(f.rule, f.severity) for f in found], [("GREEN-HEAVY-DEP", "minor")])


class CodeRuleTest(unittest.TestCase):
    def test_polling_variants(self):
        js = ("function poll() {\n  fetch('/api/n');\n  setTimeout(poll, 10000);\n}\n"   # recursive, 10 s: major
              "setTimeout(() => fetch('/once'), 500);\n"                                  # single call: ignored
              "setInterval(refresh, 60000);\nfunction refresh() { fetch('/x'); }\n"      # 1 min: ignored
              "setInterval(() => counter++, 1000);\n")                                    # no request: ignored
        found = scan({"a.js": js})
        self.assertEqual([(f.rule, f.location, f.severity) for f in found],
                         [("GREEN-POLLING", "a.js:3", "major")])
        self.assertIn("6 requête(s) par minute", found[0].description)

    def test_loop_cost_nested(self):
        js = ("for (const row of rows) {\n  rows.forEach(c => {\n    document.querySelector('#t').append(c);\n  });\n}\n"
              "items.forEach(i => { const el = document.getElementById(i); });\n")
        found = scan({"a.js": js})
        self.assertEqual([(f.rule, f.location, f.severity) for f in found],
                         [("GREEN-LOOP-COST", "a.js:3", "major"), ("GREEN-LOOP-COST", "a.js:6", "minor")])

    def test_python_loop_and_comprehension(self):
        py = ("def f(ids):\n    for i in ids:\n        x = 1\n    y = [db.execute('SELECT id FROM t WHERE id=?', (i,)) "
              "for i in ids]\n    return y\n")
        self.assertEqual(hits({"server.py": py}), {("GREEN-LOOP-REQUEST", "server.py:4")})

    def test_data_rules(self):
        js = "app.get('/users', async (req, res) => res.json(await User.find({})));\nconst t = arr.find(x => x);\n"
        found = scan({"routes.js": js})
        self.assertEqual([(f.rule, f.location, f.severity) for f in found], [("GREEN-DATA", "routes.js:1", "major")])

    def test_debug_excludes_tests_and_scripts(self):
        found = hits({"app.js": "console.log(1);\nconsole.log(2);\n", "tests/a.test.js": "console.log(1);\n",
                      "scripts/build.py": "print('ok')\n", "cli.py": "import argparse\nprint('x')\n",
                      "svc.py": "def f():\n    print('debug')\n"})
        self.assertEqual(found, {("GREEN-DEBUG", "app.js:1"), ("GREEN-DEBUG", "svc.py:2")})

    def test_third_party_async_and_fonts_v1(self):
        html = ('<html><head>\n<script async src="https://www.googletagmanager.com/gtag/js?id=G-1"></script>\n'
                '<script defer src="https://cdn.example.com/lib.js"></script>\n'
                '<link href="https://fonts.googleapis.com/css?family=Roboto:400,700|Lato" rel="stylesheet">\n'
                '</head><body></body></html>\n')
        found = scan({"index.html": html})
        self.assertEqual([(f.rule, f.location, f.severity) for f in found],
                         [("GREEN-THIRD-PARTY", "index.html:2", "minor")])   # tracker only; fonts 2 families / 3 weights
        self.assertEqual(green.google_fonts("https://fonts.googleapis.com/css2?family=Open+Sans:ital,wght@0,400;1,700"),
                         [("Open Sans", 2)])

    def test_fonts(self):
        found = hits({"f/a.ttf": b"x", "f/b.woff2": b"x", "s.css": "@font-face {\n  font-family: A;\n  src: url(a.ttf);\n}\n"})
        self.assertEqual(found, {("GREEN-FONT", "f/a.ttf"), ("GREEN-FONT", "s.css:1")})


if __name__ == "__main__":
    unittest.main()
