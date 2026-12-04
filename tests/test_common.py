import re
import tempfile
import unittest
from pathlib import Path

from auditor.axes import AXES
from auditor.axes._common import MAX_EVIDENCE, find_lines, iter_text_files, make_finding
from auditor.findings import Finding
from auditor.repo import Repo, RepoFile

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def make_repo(files: dict[str, str]) -> Repo:
    root = Path(tempfile.mkdtemp())
    for name, content in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(content, encoding="utf-8")
    return Repo.load(root)


class IterTextFilesTest(unittest.TestCase):
    def setUp(self):
        self.repo = make_repo({
            "index.html": "<p>hi</p>", "Page.HTM": "<p>x</p>", "src/app.js": "let a = 1;",
            "lib.min.js": "a()", "style.css": "a{}", "logo.png": "\x89PNG",
        })

    def paths(self, exts):
        return sorted(f.path for f, _ in iter_text_files(self.repo, exts))

    def test_filters_by_extension(self):
        self.assertEqual(self.paths({".html", ".htm"}), ["Page.HTM", "index.html"])
        self.assertEqual(self.paths({".js"}), ["src/app.js"])  # minified file skipped

    def test_extension_without_dot_or_uppercase(self):
        self.assertEqual(self.paths(["JS", "css"]), ["src/app.js", "style.css"])
        self.assertEqual(self.paths("css"), ["style.css"])

    def test_none_means_all_text_files(self):
        self.assertEqual(self.paths(None), ["Page.HTM", "index.html", "src/app.js", "style.css"])

    def test_yields_file_and_content(self):
        (f, content), = iter_text_files(self.repo, {".css"})
        self.assertIsInstance(f, RepoFile)
        self.assertEqual(content, "a{}")


class FindLinesTest(unittest.TestCase):
    CONTENT = "line one\nconst x = el.innerHTML;\nline three\nel.innerHTML = a; el.innerHTML = b;\n"

    def test_line_numbers_and_text(self):
        self.assertEqual(list(find_lines(self.CONTENT, r"innerHTML")),
                         [(2, "const x = el.innerHTML;"), (4, "el.innerHTML = a; el.innerHTML = b;")])

    def test_match_on_first_and_last_line(self):
        self.assertEqual(list(find_lines("abc\nxyz", r"abc|xyz")), [(1, "abc"), (2, "xyz")])

    def test_multiline_match_reports_its_first_line(self):
        html = "<body>\n  <p>ok</p>\n  <img\n    src='a.png'\n    class='x'>\n</body>"
        hits = list(find_lines(html, r"<img\b(?![^>]*\balt=)[^>]*>"))
        self.assertEqual(hits, [(3, "  <img")])

    def test_compiled_pattern_and_flags(self):
        self.assertEqual(list(find_lines("A\nb\n", r"a", re.I)), [(1, "A")])
        self.assertEqual(list(find_lines("A\nb\n", re.compile("B", re.I))), [(2, "b")])

    def test_no_match(self):
        self.assertEqual(list(find_lines(self.CONTENT, r"eval\(")), [])

    def test_crlf_line_endings(self):
        self.assertEqual(list(find_lines("a\r\nb\r\nc", r"c")), [(3, "c")])


class MakeFindingTest(unittest.TestCase):
    def test_scanner_finding(self):
        f = make_finding("security", "inner-html", "major", "innerHTML avec une donnée externe",
                         RepoFile("src/app.js", 10, ".js"), 4, "   el.innerHTML  =\tdata;  ",
                         " Risque XSS. ", " Utiliser textContent. ")
        self.assertIsInstance(f, Finding)
        self.assertEqual((f.axis, f.rule, f.severity, f.source), ("security", "inner-html", "major", "scanner"))
        self.assertEqual((f.file, f.line, f.location), ("src/app.js", 4, "src/app.js:4"))
        self.assertEqual(f.evidence, "el.innerHTML = data;")
        self.assertEqual((f.description, f.fix), ("Risque XSS.", "Utiliser textContent."))

    def test_path_as_string_and_severity_alias(self):
        f = make_finding("green", "polling", "low", "Polling", "app.js", 1, "x", "d", "f")
        self.assertEqual((f.file, f.severity), ("app.js", "minor"))

    def test_evidence_truncated(self):
        f = make_finding("green", "r", "minor", "t", "a.js", 1, "x" * 500, "d", "f")
        self.assertEqual(len(f.evidence), MAX_EVIDENCE)
        self.assertTrue(f.evidence.endswith("…"))
        exact = make_finding("green", "r", "minor", "t", "a.js", 1, "y" * MAX_EVIDENCE, "d", "f")
        self.assertEqual(exact.evidence, "y" * MAX_EVIDENCE)

    def test_empty_line_gives_no_evidence(self):
        self.assertIsNone(make_finding("green", "r", "minor", "t", "a.js", None, "  ", "d", "f").evidence)

    def test_invalid_axis_still_refused(self):
        with self.assertRaises(ValueError):
            make_finding("nope", "r", "minor", "t", "a.js", 1, "x", "d", "f")

    def test_works_with_find_lines(self):
        repo = make_repo({"a.js": "ok();\nsetInterval(poll, 1000);\n"})
        found = [make_finding("green", "polling", "minor", "Polling", f, n, text, "d", "f")
                 for f, content in iter_text_files(repo, {".js"})
                 for n, text in find_lines(content, r"setInterval\(")]
        self.assertEqual([(f.location, f.evidence) for f in found], [("a.js:2", "setInterval(poll, 1000);")])


class CleanFixtureTest(unittest.TestCase):
    def test_fixture_is_loadable(self):
        repo = Repo.load(FIXTURES / "clean-site")
        self.assertEqual(sorted(f.path for f in repo.files),
                         ["app.js", "atelier.webp", "index.html", "package.json", "style.css"])

    def test_scanners_find_nothing(self):
        repo = Repo.load(FIXTURES / "clean-site")
        for axis, module in AXES.items():
            with self.subTest(axis=axis):
                self.assertEqual([f"{f.rule} @ {f.location}" for f in module.scan(repo)], [])


if __name__ == "__main__":
    unittest.main()
