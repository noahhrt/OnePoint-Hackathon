"""False positives found by auditing this repository itself, and the agent guards added after it."""
import unittest
from pathlib import Path
from unittest import mock

from auditor.agents import Auditor
from auditor.axes import AXES
from auditor.axes import accessibility as a11y
from auditor.axes import green, security
from auditor.axes._common import code_views
from auditor.config import Config
from auditor.findings import Finding
from auditor.repo import DEFAULT_EXCLUDE, Repo, excluded_by
from auditor.report import to_markdown
from tests.fakes import ScriptedClient, step
from tests.test_agents import run
from tests.test_common import make_repo


def hits(module, files: dict) -> set:
    return {(f.rule, f.location) for f in module.scan(make_repo(files))}


class CodeViewTest(unittest.TestCase):
    def test_python_docstrings_comments_and_strings(self):
        py = '"""Doc: eval(x)"""\nX = re.compile(r"exec\\s*(")  # eval(y)\ndb.execute(\n    """SELECT * FROM t""")\n'
        no_comments, code = code_views(py, ".py")
        self.assertEqual(len(no_comments), len(py))
        self.assertEqual(no_comments.count("\n"), py.count("\n"))
        self.assertNotIn("Doc", no_comments)
        self.assertNotIn("eval(y)", no_comments)
        self.assertIn("SELECT * FROM t", no_comments)    # a string argument, not a docstring
        self.assertNotIn("exec\\s", code)
        self.assertNotIn("SELECT", code)

    def test_js_comments_strings_and_regex(self):
        js = 'const r = /a"b/; // eval(x)\nconst u = "http://x"; /* eval(y) */\neval(code);\n'
        no_comments, code = code_views(js, ".js")
        self.assertIn("http://x", no_comments)
        self.assertNotIn("eval(x)", no_comments)
        self.assertNotIn("eval(y)", no_comments)
        self.assertIn("eval(code)", code)

    def test_other_languages_unchanged(self):
        self.assertEqual(code_views("<p>l'a // b</p>", ".vue"), ("<p>l'a // b</p>", "<p>l'a // b</p>"))


class SecurityFalsePositiveTest(unittest.TestCase):
    def test_eval_in_a_regex_string_is_not_a_call(self):
        py = 'import re\nRX = re.compile(r"(?:eval|exec)\\s*\\((\\w+)\\)")\n'
        self.assertEqual(hits(security, {"rules.py": py}), set())
        self.assertIn(("SEC-CMDI", "app.py:1"), hits(security, {"app.py": "eval(user_input)\n"}))

    def test_docstring_and_comment_are_not_code(self):
        py = '"""Rule: random.random() for a token is weak."""\n# token = random.random()\n'
        self.assertEqual(hits(security, {"doc.py": py}), set())


class GreenFalsePositiveTest(unittest.TestCase):
    def test_str_find_in_a_loop_is_not_a_query(self):
        py = "def f(content, names):\n    for n in names:\n        i = content.find(n)\n"
        self.assertEqual(hits(green, {"server/a.py": py}), set())
        mongo = "def f(db, ids):\n    for i in ids:\n        db.users.find({'_id': i})\n"
        self.assertEqual(hits(green, {"server/a.py": mongo}), {("GREEN-LOOP-REQUEST", "server/a.py:3")})

    def test_retry_loop_is_not_n_plus_one(self):
        py = ("import time, urllib.request\ndef get(url):\n    for attempt in range(3):\n        try:\n"
              "            return urllib.request.urlopen(url)\n        except OSError:\n            time.sleep(1)\n")
        self.assertEqual(hits(green, {"server/a.py": py}), set())

    def test_per_item_parsing_is_needed_constant_parsing_is_not(self):
        py = ("def f(paths):\n    for p in paths:\n        data = json.loads(p.read_text())\n"
              "        cfg = json.loads(open('config.json').read())\n")
        self.assertEqual(hits(green, {"a.py": py}), {("GREEN-LOOP-COST", "a.py:4")})
        py = "def f(files):\n    for f in files:\n        s = [v for v in json.loads(read(f)).values()]\n"
        self.assertEqual(hits(green, {"a.py": py}), set())   # comprehension source: evaluated once

    def test_select_star_in_a_sentence_or_a_quoted_example(self):
        py = ('MISSION = "over-fetching: SELECT *, lists without LIMIT"\n'
              'FIX = "Use db.execute(\\"SELECT * FROM t WHERE id = ?\\", (i,))"\n'
              'rows = db.execute("SELECT * FROM t").fetchone()\n')
        self.assertEqual(hits(green, {"a.py": py}), {("GREEN-DATA", "a.py:3")})

    def test_import_names_and_implied_dependencies(self):
        files = {"requirements.txt": "github-copilot-sdk\nhttpx\nfastapi\n",
                 "app.py": "def f():\n    from copilot import CopilotClient\nimport fastapi\n",
                 "tests/test_api.py": "from fastapi.testclient import TestClient\n"}
        repo = make_repo(files)
        repo.exclude(DEFAULT_EXCLUDE)
        self.assertEqual({f.rule for f in green.scan(repo)}, set())


class ContrastPlacementTest(unittest.TestCase):
    CSS = ".topbar { background: #12131a; color: #fff; }\n.brand { color: #fff; }\n"

    def test_descendant_selector_uses_the_container(self):
        css = ".topbar { background: #12131a; }\n.topbar .tag { color: #c9cbd3; }\n"
        self.assertEqual(hits(a11y, {"s.css": css}), set())

    def test_html_shows_where_the_element_is(self):
        page = ('<!DOCTYPE html><html lang="fr"><head><title>T</title><link rel="stylesheet" href="s.css">'
                '</head><body><header class="topbar"><a class="brand" href="/">A</a></header></body></html>')
        self.assertEqual(hits(a11y, {"s.css": self.CSS, "index.html": page}), set())
        outside = page.replace('<header class="topbar"><a class="brand" href="/">A</a></header>',
                               '<a class="brand" href="/">A</a>')
        found = [f for f in a11y.scan(make_repo({"s.css": self.CSS, "index.html": outside}))]
        self.assertEqual([(f.location, f.severity) for f in found], [("s.css:2", "critical")])

    def test_no_page_is_a_guess(self):
        f = next(f for f in a11y.scan(make_repo({"s.css": self.CSS})) if f.location == "s.css:2")
        self.assertEqual(f.severity, "minor")
        self.assertTrue(f.title.startswith("Contraste à vérifier"))
        self.assertIn(".topbar", f.description)

    def test_focus_removed_on_a_script_focused_container(self):
        self.assertEqual(hits(a11y, {"s.css": "main:focus { outline: none; }\n"}), set())
        self.assertEqual(hits(a11y, {"s.css": "a:focus { outline: none; }\n"}), {("A11Y-FOCUS", "s.css:1")})


class ExcludeTest(unittest.TestCase):
    def test_patterns(self):
        self.assertEqual(excluded_by("tests/unit/test_a.py", DEFAULT_EXCLUDE), "tests/")
        self.assertEqual(excluded_by("samples/demo/app.py", DEFAULT_EXCLUDE), "samples/")
        self.assertEqual(excluded_by("src/app.test.js", DEFAULT_EXCLUDE), "*.test.*")
        self.assertIsNone(excluded_by("src/testing.py", DEFAULT_EXCLUDE))
        self.assertEqual(excluded_by("a/legacy/x.js", ["legacy/"]), "a/legacy/")
        self.assertEqual(excluded_by("gen/x.js", ["gen/x.js"]), "gen/x.js")

    def test_repository_made_only_of_examples_is_kept(self):
        repo = make_repo({"examples/a.py": "x = 1\n"})
        self.assertEqual(repo.exclude(DEFAULT_EXCLUDE), [])
        self.assertEqual(len(repo.files), 1)

    def test_audit_skips_excluded_files_and_says_so(self):
        root = make_repo({"app.py": "eval(user_input)\n", "tests/test_app.py": "eval(x)\n",
                          "samples/demo.py": "eval(y)\n"}).root
        events = list(Auditor(Repo.load(root), Config(llm=False, axes=["security"]), None, name="r").run())
        report = next(e.data["report"] for e in events if e.type == "report")
        self.assertEqual([f["file"] for f in report["findings"]], ["app.py"])
        self.assertEqual(report["overview"]["excluded"], {"files": 2, "groups": {"tests/": 1, "samples/": 1}})
        self.assertIn("exclu(s) de l'audit", to_markdown(report))
        events = list(Auditor(Repo.load(root), Config(llm=False, axes=["security"], default_exclude=False),
                              None, name="r").run())
        report = next(e.data["report"] for e in events if e.type == "report")
        self.assertEqual(len(report["findings"]), 3)

    def test_agent_cannot_report_in_an_excluded_file(self):
        from tests.test_agents import DEMO  # noqa: F401  (run() audits the demo, which has no tests/)
        finding = {"file": "tests/x.py", "line": 1, "severity": "major", "title": "t", "description": "d",
                   "fix": "f"}
        with mock.patch.object(Repo, "is_excluded", lambda self, rel: rel == "tests/x.py"):
            events, _ = run(ScriptedClient(steps=[step("report_finding", finding)]), axes=["security"])
        obs = next(e.data for e in events if e.type == "step")
        self.assertIn("excluded from the audit", obs["observation"])


class AnswerCheckTest(unittest.TestCase):
    def test_claimed_dismissals_are_refused_then_flagged(self):
        claim = step("answer", "J'ai écarté S1 et S2, des faux positifs.")
        events, report = run(ScriptedClient(steps=[step("read_file", "server/app.py:1-5"),
                                                   step("read_file", "server/app.py:6-10"),
                                                   step("read_file", "server/app.py:11-20"),
                                                   claim, claim, claim]), axes=["security"])
        steps = [e.data for e in events if e.type == "step"]
        self.assertTrue(steps[3]["failed"])
        self.assertIn("did not call dismiss_candidate", steps[3]["observation"])
        self.assertIn("À vérifier", report["axes"]["security"]["agent_notes"])

    def test_true_claim_is_accepted(self):
        events, report = run(ScriptedClient(steps=[
            step("read_file", "server/app.py:1-5"), step("read_file", "server/app.py:6-10"),
            step("dismiss_candidate", "S2: faux positif"), step("answer", "J'ai écarté S2 ; S1 reste au rapport.")]),
            axes=["security"])
        self.assertFalse(any(e.data["failed"] for e in events if e.type == "step"))
        self.assertNotIn("À vérifier", report["axes"]["security"]["agent_notes"])

    def test_answer_before_any_check_is_refused(self):
        events, _ = run(ScriptedClient(steps=[step("answer", "Rien à signaler."),
                                              step("read_file", "server/app.py:1-5")]), axes=["security"])
        first = next(e.data for e in events if e.type == "step")
        self.assertTrue(first["failed"])
        self.assertIn("candidates are waiting", first["observation"])


if __name__ == "__main__":
    unittest.main()
