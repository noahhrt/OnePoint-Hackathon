import unittest
from pathlib import Path

from auditor.axes import security
from auditor.repo import Repo
from tests.test_common import make_repo

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "samples" / "demo-shop"
CLEAN = ROOT / "tests" / "fixtures" / "clean-site"


def hits(repo: Repo) -> set[tuple[str, str]]:
    """{(rule, 'file:line')} found by the security scanner."""
    return {(f.rule, f.location) for f in security.scan(repo)}


def scan_one(name: str, content: str) -> set[tuple[str, str]]:
    return hits(make_repo({name: content}))


class DemoShopTest(unittest.TestCase):
    """Acceptance criteria: what the scanner must find in samples/demo-shop."""

    @classmethod
    def setUpClass(cls):
        cls.findings = security.scan(Repo.load(DEMO))
        cls.hits = {(f.rule, f.location) for f in cls.findings}

    def assertHit(self, rule, location):
        self.assertIn((rule, location), self.hits)

    def test_secrets(self):
        self.assertHit("SEC-SECRET", ".env:1")
        self.assertHit("SEC-SECRET", "server/app.py:9")
        self.assertHit("SEC-SECRET", "server/app.py:10")
        self.assertHit("SEC-SECRET", "src/app.js:4")

    def test_secrets_are_redacted_in_evidence(self):
        evidence = " ".join(f.evidence or "" for f in self.findings)
        for secret in ("Pr0dPassw0rd", "super-secret-flask-key-123", "AKIAIOSFODNN7EXAMPLE",
                       "pk_shop_7f3a9c2e5b8d1f4a6c0e9b2d"):
            self.assertNotIn(secret, evidence)

    def test_injections(self):
        self.assertHit("SEC-SQLI", "server/app.py:17")
        self.assertHit("SEC-XSS", "server/app.py:24")
        self.assertHit("SEC-CMDI", "server/app.py:30")
        self.assertHit("SEC-CMDI", "server/app.py:44")
        self.assertHit("SEC-XSS", "src/app.js:8")

    def test_command_severity_depends_on_variable(self):
        sev = {f.location: f.severity for f in self.findings if f.rule == "SEC-CMDI"}
        self.assertEqual(sev["server/app.py:30"], "critical")  # "tar … " + name
        self.assertEqual(sev["server/app.py:44"], "major")     # constant command, shell=True

    def test_config_http_random(self):
        self.assertHit("SEC-DEBUG", "server/app.py:8")
        self.assertHit("SEC-DEBUG", "server/app.py:48")
        self.assertHit("SEC-HTTP", "src/app.js:12")
        self.assertHit("SEC-RANDOM", "src/app.js:31")

    def test_dependencies(self):
        deps = {f.title.split()[0] if not f.title.startswith("Dépendance") else f.title.split()[-1]: f.location
                for f in self.findings if f.rule == "SEC-DEPS"}
        for name in ("flask", "requests", "pycrypto", "pyyaml"):
            self.assertTrue(deps.get(name, "").startswith("server/requirements.txt:"), name)
        for name in ("lodash", "moment", "express", "request", "cors"):
            self.assertTrue(deps.get(name, "").startswith("package.json:"), name)

    def test_no_false_positive_on_parameterised_query(self):
        self.assertNotIn(("SEC-SQLI", "server/app.py:39"), self.hits)

    def test_findings_are_scanner_candidates(self):
        for f in self.findings:
            self.assertEqual((f.axis, f.source), ("security", "scanner"))
            self.assertTrue(f.rule.startswith("SEC-") and f.file and f.line and f.description and f.fix)


class CleanSiteTest(unittest.TestCase):
    def test_no_candidate(self):
        self.assertEqual(hits(Repo.load(CLEAN)), set())


class SecretRuleTest(unittest.TestCase):
    def test_placeholders_ignored(self):
        for line in ('password = "changeme"', 'API_KEY = "your_api_key_here"', 'token: "<your-token>"',
                     'SECRET = "${SECRET_FROM_ENV}"', 'DATABASE_URL = "postgres://user:password@localhost/db"',
                     'secret = "xxxxxxxxxxxx"'):
            with self.subTest(line=line):
                self.assertEqual(scan_one("config.py", line + "\n"), set())

    def test_env_from_environment_ignored(self):
        self.assertEqual(scan_one("settings.py", 'SECRET_KEY = os.environ["SECRET_KEY"]\n'), set())

    def test_env_example_ignored_but_env_local_reported(self):
        repo = make_repo({".env.example": "API_KEY=changeme\n", ".env.sample": "X=1\n",
                          ".env.local": "API_KEY=sk_live_12345678\n"})
        self.assertEqual(hits(repo), {("SEC-SECRET", ".env.local:1")})

    def test_private_key_and_connection_string(self):
        found = hits(make_repo({"id_rsa": "", "keys/server.pem.txt": "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n",
                                "db.js": 'const url = "mongodb://admin:S3cr3tPwd@db.internal/shop";\n'}))
        self.assertEqual(found, {("SEC-SECRET", "keys/server.pem.txt:1"), ("SEC-SECRET", "db.js:1")})

    def test_short_or_unquoted_values_ignored(self):
        self.assertEqual(scan_one("a.py", 'token = "abc"\npassword = get_password()\n'), set())


class InjectionRuleTest(unittest.TestCase):
    def test_parameterised_sql_ignored(self):
        code = ('cur.execute("SELECT * FROM users WHERE id = ?", (uid,))\n'
                'db.query("SELECT * FROM users WHERE id = $1", [id]);\n')
        self.assertEqual(scan_one("a.py", code), set())

    def test_sql_variants_reported(self):
        code = ('cur.execute("SELECT * FROM users WHERE id = " + uid)\n'
                'cur.execute("SELECT * FROM users WHERE id = %s" % uid)\n'
                'cur.execute("DELETE FROM users WHERE id = {}".format(uid))\n'
                'sql = f"UPDATE users SET name = \'{name}\'"\n')
        self.assertEqual(scan_one("a.py", code), {("SEC-SQLI", f"a.py:{n}") for n in (1, 2, 3, 4)})
        self.assertEqual(scan_one("a.js", "db.query(`SELECT * FROM t WHERE id = ${req.params.id}`);\n"),
                         {("SEC-SQLI", "a.js:1")})

    def test_english_sentence_is_not_sql(self):
        self.assertEqual(scan_one("a.py", 'msg = f"Please select a file from {folder}"\n'), set())

    def test_subprocess_without_shell_ignored(self):
        self.assertEqual(scan_one("a.py", 'subprocess.run(["tar", "czf", dest, name], check=True)\n'), set())

    def test_shell_true_on_another_call_not_mixed_up(self):
        code = 'subprocess.run(["ls"])\nsubprocess.call(cmd, shell=True)\n'
        found = security.scan(make_repo({"a.py": code}))
        self.assertEqual([(f.location, f.severity) for f in found], [("a.py:2", "critical")])

    def test_eval_and_child_process(self):
        self.assertEqual(scan_one("a.py", 'eval(user_input)\nmodel.eval()\neval("1 + 1")\n'),
                         {("SEC-CMDI", "a.py:1")})
        js = 'const { exec } = require("child_process");\nexec("ls " + req.query.dir);\n'
        self.assertEqual(scan_one("a.js", js), {("SEC-CMDI", "a.js:2")})

    def test_literal_inner_html_ignored(self):
        code = ('el.innerHTML = "texte littéral";\nel.innerHTML = \'\';\n'
                'el.innerHTML = `<b>Bonjour</b>`;\nif (el.innerHTML == x) {}\n')
        self.assertEqual(scan_one("a.js", code), set())

    def test_dynamic_dom_sinks_reported(self):
        code = ('el.innerHTML = `<b>${name}</b>`;\nel.insertAdjacentHTML("beforeend", html);\n'
                'document.write(location.hash);\n<div dangerouslySetInnerHTML={{ __html: body }} />\n')
        self.assertEqual(scan_one("a.jsx", code), {("SEC-XSS", f"a.jsx:{n}") for n in (1, 2, 3, 4)})


class ConfigRuleTest(unittest.TestCase):
    def test_cors(self):
        self.assertEqual(scan_one("a.js", "app.use(cors());\n"), {("SEC-DEBUG", "a.js:1")})
        self.assertEqual(scan_one("b.js", 'app.use(cors({ origin: "*" }));\n'), {("SEC-DEBUG", "b.js:1")})
        self.assertEqual(scan_one("c.js", 'app.use(cors({ origin: "https://shop.example.com" }));\n'), set())

    def test_debug_false_ignored(self):
        self.assertEqual(scan_one("settings.py", "DEBUG = False\napp.run(host='127.0.0.1')\n"), set())

    def test_http_localhost_and_namespaces_ignored(self):
        code = ('fetch("http://localhost:3000/api");\nfetch("http://127.0.0.1/x");\n'
                'document.createElementNS("http://www.w3.org/2000/svg", "svg");\n// see http://example.com\n')
        self.assertEqual(scan_one("a.js", code), set())

    def test_http_without_request_ignored(self):
        self.assertEqual(scan_one("a.js", 'const homepage = "http://example.com";\n'), set())

    def test_random_for_non_secret_ignored(self):
        self.assertEqual(scan_one("a.js", "const x = Math.random() * width;\n"), set())
        self.assertEqual(scan_one("a.py", "def make_token():\n    return str(random.random())\n"),
                         {("SEC-RANDOM", "a.py:2")})


class DependencyRuleTest(unittest.TestCase):
    def test_safe_versions_ignored(self):
        repo = make_repo({"package.json": '{"dependencies": {"lodash": "^4.17.21", "express": "4.21.2"}}',
                          "requirements.txt": "flask==3.0.3\nrequests>=2.31\n# comment\n-r base.txt\n"})
        self.assertEqual(hits(repo), set())

    def test_line_numbers_and_sections(self):
        pkg = '{\n  "devDependencies": {\n    "minimist": "1.2.0"\n  }\n}\n'
        self.assertEqual(scan_one("package.json", pkg), {("SEC-DEPS", "package.json:3")})

    def test_invalid_package_json_ignored(self):
        self.assertEqual(scan_one("package.json", "{not json"), set())


if __name__ == "__main__":
    unittest.main()
