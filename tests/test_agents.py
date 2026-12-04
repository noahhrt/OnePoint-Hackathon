import contextlib
import unittest
from pathlib import Path
from unittest import mock

from auditor.agents import Auditor
from auditor.axes import AXES
from auditor.config import Config
from auditor.findings import Finding
from auditor.llm import AuthError, LLMUnavailable
from auditor.repo import Repo
from auditor.report import to_markdown
from tests.fakes import ScriptedClient, step

DEMO = Path(__file__).resolve().parent.parent / "samples" / "demo-shop"


def fake_scan(repo):
    return [Finding("security", "critical", "Injection SQL", "server/app.py", 17, rule="TEST-SQL", source="scanner"),
            Finding("security", "minor", "Faux positif", "src/app.js", 31, rule="TEST-FP", source="scanner")]


def run(client, **cfg):
    """Workflow tests: the security axis returns fake_scan, the other scanners nothing."""
    with contextlib.ExitStack() as stack:
        for axis, module in AXES.items():
            stack.enter_context(mock.patch.object(module, "scan", fake_scan if axis == "security" else lambda repo: []))
        events = list(Auditor(Repo.load(DEMO), Config(**cfg), client, name="demo").run())
    report = next(e.data["report"] for e in events if e.type == "report")
    return events, report


class AgentWorkflowTest(unittest.TestCase):
    def test_agent_reports_dismisses_and_explores(self):
        client = ScriptedClient(steps=[
            step("read_file", "server/app.py:20-25"),
            step("report_finding", {"file": "server/app.py", "line": 24, "severity": "critical",
                                    "title": "XSS réfléchi dans /search", "description": "q est renvoyé sans échappement.",
                                    "fix": "Utiliser escape() ou un template Jinja."}),
            step("report_finding", {"file": "server/nope.py", "line": 1, "severity": "major", "title": "Inventé"}),
            step("dismiss_candidate", "S2: aléatoire non utilisé pour un secret"),
            step("answer", "Audit sécurité terminé."),
        ], summary="Tout va mal.")
        events, report = run(client, axes=["security"])
        titles = [f["title"] for f in report["findings"]]
        self.assertEqual(titles, ["Injection SQL", "XSS réfléchi dans /search"])  # candidate kept, FP dismissed
        xss = report["findings"][1]
        self.assertEqual(xss["source"], "agent")
        self.assertIn("{q}", xss["evidence"])
        self.assertEqual([d["id"] for d in report["dismissed"]], ["S2"])
        self.assertEqual(report["summary"], "Tout va mal.")
        refused = next(e for e in events if e.type == "step" and "nope.py" in e.data["input"])
        self.assertTrue(refused.data["failed"])  # hallucinated file refused
        self.assertIn("does not exist", refused.data["observation"])

    def test_every_axis_gets_an_agent(self):
        events, report = run(ScriptedClient())
        done = [e.data["axis"] for e in events if e.type == "agent_done"]
        self.assertEqual(done, list(AXES))
        self.assertEqual(set(report["axes"]), set(AXES))

    def test_scanners_only_when_model_unreachable(self):
        events, report = run(ScriptedClient(error=LLMUnavailable("down")))
        self.assertFalse(report["llm_used"])
        self.assertTrue(report["warnings"])
        self.assertEqual(len(report["findings"]), 2)  # scanner candidates still reported

    def test_scanners_only_when_key_refused(self):
        events, report = run(ScriptedClient(error=AuthError("Clé API refusée")))
        self.assertFalse(report["llm_used"])
        self.assertIn("Clé API refusée", report["warnings"][0])

    def test_scanners_only_without_client(self):
        events, report = run(None)
        self.assertFalse(report["llm_used"])
        self.assertIn("Aucune clé API", report["warnings"][0])

    def test_report_names_provider_and_model(self):
        _, report = run(ScriptedClient(), axes=["security"])
        self.assertEqual(report["model"], "Fake · fake-model")

    def test_unreadable_steps_do_not_kill_the_audit(self):
        events, report = run(ScriptedClient(steps=["not json", "still not json"]), axes=["security"])
        self.assertTrue(any("interrompu" in w for w in report["warnings"]))
        self.assertEqual(len(report["findings"]), 2)

    def test_markdown_report(self):
        _, report = run(ScriptedClient(), llm=False)
        md = to_markdown(report)
        for heading in ("# Rapport d'audit : demo", "## Accessibilité", "## Sécurité", "## Green IT"):
            self.assertIn(heading, md)


class GuardTest(unittest.TestCase):
    def test_repeated_call_stops_the_agent(self):
        same = step("read_file", "server/app.py:1-10")
        client = ScriptedClient(steps=[same, same, same, same, same, step("answer", "jamais atteint")])
        events, report = run(client, axes=["security"])
        steps = [e for e in events if e.type == "step"]
        self.assertEqual(len(steps), 3)                          # stopped at the 3rd identical call
        self.assertIn("MUST use another tool", steps[1].data["observation"])
        self.assertTrue(steps[2].data["failed"])
        self.assertEqual(report["axes"]["security"]["agent_notes"],
                         "Agent arrêté : il répétait la même action en boucle.")

    def test_different_calls_are_not_stopped(self):
        calls = [step("read_file", f"server/app.py:{n}-{n + 5}") for n in range(1, 20, 5)]
        events, _ = run(ScriptedClient(steps=calls), axes=["security"])
        self.assertEqual(sum(e.type == "step" for e in events), 5)   # 4 reads + answer

    def test_candidate_line_cannot_be_reported_again(self):
        finding = {"file": "server/app.py", "line": 17, "severity": "critical", "title": "SQLi",
                   "description": "d", "fix": "f"}
        client = ScriptedClient(steps=[
            step("report_finding", finding),                       # S1 is already at server/app.py:17
            step("dismiss_candidate", "S1: faux positif"),
            step("report_finding", dict(finding, title="Injection SQL confirmée")),  # allowed once dismissed
        ])
        events, report = run(client, axes=["security"])
        steps = [e.data for e in events if e.type == "step"]
        self.assertTrue(steps[0]["failed"])
        self.assertIn("candidate S1", steps[0]["observation"])
        self.assertIn("Recorded", steps[2]["observation"])
        self.assertIn("Injection SQL confirmée", [f["title"] for f in report["findings"]])


class StoreTest(unittest.TestCase):
    def test_dedup_and_finalize_order(self):
        from auditor.findings import FindingStore
        store = FindingStore()
        store.add_candidates("security", [Finding("security", "critical", "A", "x.py", 1, rule="R"),
                                          Finding("security", "critical", "A", "x.py", 1, rule="R")])
        self.assertEqual(list(store.candidates), ["S1"])
        self.assertTrue(store.add(Finding("security", "minor", "B", "x.py", 3)))
        self.assertFalse(store.add(Finding("security", "minor", "b", "x.py", 3)))
        self.assertEqual([f.severity for f in store.finalize()], ["critical", "minor"])

    def test_severity_aliases(self):
        self.assertEqual(Finding("green", "Majeure", "t").severity, "major")
        with self.assertRaises(ValueError):
            Finding("green", "terrible", "t")


if __name__ == "__main__":
    unittest.main()
