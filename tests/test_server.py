"""The web API, through FastAPI's TestClient. Skipped where FastAPI isn't installed (it is in the CI)."""
import io
import time
import unittest
import zipfile
from pathlib import Path
from unittest import mock

try:
    from fastapi.testclient import TestClient
except ImportError:  # pragma: no cover
    TestClient = None

DEMO = Path(__file__).resolve().parent.parent / "samples" / "demo-shop"


def demo_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for f in DEMO.rglob("*"):
            if f.is_file():
                zf.write(f, f.relative_to(DEMO.parent))
    return buf.getvalue()


@unittest.skipIf(TestClient is None, "FastAPI is not installed")
class ServerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import server
        cls.server = server
        cls.client = TestClient(server.app)

    def wait(self, job_id):
        for _ in range(100):
            data = self.client.get(f"/api/audits/{job_id}").json()
            if data["status"] in ("done", "error"):
                return data
            time.sleep(0.1)
        self.fail("audit did not finish")

    def test_providers(self):
        data = self.client.get("/api/providers").json()
        self.assertEqual([p["id"] for p in data["providers"]], ["anthropic", "openai", "gemini", "copilot", "ollama"])
        self.assertFalse(next(p for p in data["providers"] if p["id"] == "ollama")["needs_key"])

    def test_hosted_provider_requires_a_key(self):
        r = self.client.post("/api/models", json={"provider": "openai"})
        self.assertEqual(r.status_code, 400)
        r = self.client.post("/api/audits?provider=openai", json={"git_url": "https://github.com/org/repo"})
        self.assertEqual(r.status_code, 400)
        self.assertEqual(r.json()["detail"], "Clé API manquante")

    def test_unknown_provider(self):
        r = self.client.post("/api/models", headers={"X-Api-Key": "k"}, json={"provider": "mistral"})
        self.assertEqual(r.status_code, 400)

    def test_models_with_a_key(self):
        with mock.patch("auditor.llm.anthropic.AnthropicClient.list_models", return_value=["claude-x"]):
            r = self.client.post("/api/models", headers={"X-Api-Key": "k"}, json={"provider": "anthropic"})
        self.assertEqual(r.json()["models"], ["claude-x"])

    def test_local_models_without_key_and_ollama_down(self):
        from auditor.llm import LLMUnavailable
        with mock.patch("auditor.llm.ollama.OllamaClient.list_models",
                        side_effect=LLMUnavailable("Ollama injoignable")):
            r = self.client.post("/api/models", json={"provider": "ollama"})
        self.assertEqual(r.status_code, 502)

    def test_zip_audit_with_rules_only(self):
        r = self.client.post("/api/audits?llm=false&name=demo.zip", content=demo_zip(),
                             headers={"Content-Type": "application/zip"})
        self.assertEqual(r.status_code, 200)
        data = self.wait(r.json()["id"])
        self.assertEqual(data["status"], "done")
        self.assertFalse(data["report"]["llm_used"])
        md = self.client.get(f"/api/audits/{r.json()['id']}/report.md")
        self.assertIn("# Rapport d'audit : demo", md.text)
        page = self.client.get(f"/api/audits/{r.json()['id']}/report.html")
        self.assertEqual(page.status_code, 200)
        self.assertTrue(page.headers["content-type"].startswith("text/html"))
        self.assertIn("attachment", page.headers["content-disposition"])
        self.assertIn("<h1>Rapport d&#x27;audit : demo", page.text)

    def test_key_never_comes_back(self):
        from tests.fakes import ScriptedClient
        fake = ScriptedClient()
        with mock.patch.object(self.server, "make_client", lambda *a, **k: fake):
            r = self.client.post("/api/audits?provider=openai", content=demo_zip(),
                                 headers={"Content-Type": "application/zip", "X-Api-Key": "sk-SECRET-42"})
            data = self.wait(r.json()["id"])
        self.assertTrue(data["report"]["llm_used"])
        events = self.server.jobs[r.json()["id"]].events
        self.assertNotIn("sk-SECRET-42", str(data) + str(events))

    def test_bad_zip_is_reported(self):
        r = self.client.post("/api/audits?llm=false", content=b"not a zip", headers={"Content-Type": "application/zip"})
        data = self.wait(r.json()["id"])
        self.assertEqual(data["status"], "error")


if __name__ == "__main__":
    unittest.main()
