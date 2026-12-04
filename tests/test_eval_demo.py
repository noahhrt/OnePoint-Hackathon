"""The evaluation script and its expectations stay consistent with the scanners (no model needed)."""
import importlib.util
import json
import unittest
from pathlib import Path

from auditor.config import Config

ROOT = Path(__file__).resolve().parent.parent
spec_ = importlib.util.spec_from_file_location("eval_demo", ROOT / "scripts" / "eval_demo.py")
eval_demo = importlib.util.module_from_spec(spec_)
spec_.loader.exec_module(eval_demo)


class EvalDemoTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec = json.loads(eval_demo.EXPECTED.read_text(encoding="utf-8"))
        cls.audit = eval_demo.run_audit(Config(llm=False), verbose=False)
        cls.ev = eval_demo.evaluate(cls.audit, cls.spec, eval_demo.Repo.load(eval_demo.DEMO))

    def test_scanners_find_every_scanner_expectation(self):
        for axis in ("security", "accessibility", "green", "privacy"):
            found, total = self.ev[axis]["recall_scanner"]
            self.assertEqual(found, total, (axis, self.ev[axis]["missed"]))

    def test_nothing_on_correct_lines_and_no_duplicate(self):
        for axis in ("security", "accessibility", "green", "privacy"):
            self.assertEqual(self.ev[axis]["not_expected_hits"], [], axis)
            self.assertEqual(self.ev[axis]["duplicates"], [], axis)

    def test_agent_finding_matched_by_location_and_keywords(self):
        exp = next(e for e in self.spec["expected"] if e["id"] == "sec-orders-idor")
        idor = {"axis": "security", "file": "server/app.py", "line": 38, "title": "IDOR sur les commandes",
                "description": "Aucune vérification d'autorisation.", "rule": None}
        sqli = dict(idor, title="Injection SQL", description="Requête construite à la main.")
        self.assertIsNotNone(eval_demo.match(exp, idor, 2))
        self.assertIsNone(eval_demo.match(exp, sqli, 2))                  # same place, other problem
        self.assertIsNone(eval_demo.match(exp, dict(idor, line=45), 2))   # outside 34-40 +- 2

    def test_report_checks(self):
        self.assertTrue(eval_demo.english("The user input is not escaped and should be validated."))
        self.assertFalse(eval_demo.english("L'entrée n'est pas échappée : utiliser `escape(q)` dans la réponse."))
        self.assertTrue(eval_demo.UNIT.search("une requête par seconde, soit 60 requêtes par minute"))
        self.assertIsNone(eval_demo.UNIT.search("Polling trop fréquent"))


if __name__ == "__main__":
    unittest.main()
