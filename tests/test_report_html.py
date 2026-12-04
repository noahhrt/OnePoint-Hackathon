"""The standalone HTML report: complete, and safe whatever the audited repo contains."""
import unittest

from auditor.report import to_html

EVIL = '<script>alert("x")</script>'


def sample_report() -> dict:
    axes = {key: {"label": label, "score": 80, "counts": {"critical": 0, "major": 0, "minor": 0}, "agent_notes": ""}
            for key, label in (("accessibility", "Accessibilité"), ("security", "Sécurité"), ("green", "Green IT"))}
    axes["security"]["counts"]["critical"] = 1
    axes["security"]["agent_notes"] = EVIL
    return {
        "name": f"repo-{EVIL}", "date": "2026-12-04T15:00:00", "duration_s": 12.0, "model": None, "llm_used": False,
        "overview": {"files": 3, "bytes": 2048}, "summary": f"Résumé {EVIL}",
        "counts": {"critical": 1, "major": 0, "minor": 0}, "axes": axes,
        "findings": [{"id": "SEC-1", "axis": "security", "severity": "critical", "title": f"Secret {EVIL}",
                      "file": "src/<b>.js", "line": 4, "source": "rule", "rule": "secret",
                      "evidence": 'const k = "</code><img src=x onerror=alert(1)>"',
                      "description": EVIL, "fix": EVIL}],
        "dismissed": [{"id": "C-2", "title": EVIL, "location": "a.js:1", "reason": EVIL}],
        "warnings": [EVIL],
    }


class HtmlReportTest(unittest.TestCase):
    def setUp(self):
        self.page = to_html(sample_report())

    def test_is_a_standalone_page(self):
        self.assertTrue(self.page.startswith("<!DOCTYPE html>"))
        self.assertIn('<html lang="fr">', self.page)
        self.assertNotIn("http://", self.page)
        self.assertNotIn("https://", self.page)

    def test_contains_the_report(self):
        for text in ("Synthèse", "Sécurité", "80/100", "SEC-1", "Piste de correction", "Alertes écartées",
                     "Limites de cet audit", "src/&lt;b&gt;.js:4"):
            self.assertIn(text, self.page)

    def test_repo_content_is_escaped(self):
        self.assertNotIn("<script", self.page)
        self.assertNotIn("<img", self.page)
        self.assertNotIn("<b>", self.page)
        self.assertIn("&lt;script&gt;", self.page)


if __name__ == "__main__":
    unittest.main()
