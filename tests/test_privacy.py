import io
import unittest
import zipfile
from pathlib import Path

from auditor.axes import AXES, privacy
from auditor.findings import AXES as AXIS_LABELS
from auditor.repo import Repo
from auditor.report import fallback_summary
from tests.test_common import make_repo

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "samples" / "demo-shop"
CLEAN = ROOT / "tests" / "fixtures" / "clean-site"

POLICY_PAGE = {"confidentialite.html": "<!DOCTYPE html><html lang='fr'><title>Confidentialité</title></html>"}


def hits(repo: Repo) -> set[tuple[str, str]]:
    """{(rule, 'file:line')} found by the privacy scanner."""
    return {(f.rule, f.location) for f in privacy.scan(repo)}


def scan(files: dict[str, str], policy: bool = True) -> set[tuple[str, str]]:
    """Scanner hits; with policy, the repository has a privacy page (PRIV-POLICY is tested on its own)."""
    return hits(make_repo({**(POLICY_PAGE if policy else {}), **files}))


def found(files: dict[str, str]):
    return privacy.scan(make_repo({**POLICY_PAGE, **files}))


class WiringTest(unittest.TestCase):
    def test_axis_is_registered(self):
        self.assertIs(AXES["privacy"], privacy)
        self.assertEqual(AXIS_LABELS["privacy"], "Vie privée / RGPD")
        self.assertEqual(privacy.LABEL, "Vie privée / RGPD")

    def test_candidate_prefixes_are_unique(self):
        self.assertEqual(len({a[0].upper() for a in AXIS_LABELS}), len(AXIS_LABELS))

    def test_mission(self):
        self.assertLessEqual(len(privacy.MISSION.splitlines()), 30)
        for word in ("art. 5", "art. 82", "CNIL", "tarteaucitron", "example.com", "critical", "major", "minor",
                     "Security", "Green IT", "not legal advice"):
            self.assertIn(word, privacy.MISSION)

    def test_fallback_summary_counts_the_audited_axes(self):
        self.assertIn("les quatre axes", fallback_summary([], list(AXIS_LABELS)))
        self.assertIn("les deux axes", fallback_summary([], ["security", "privacy"]))
        self.assertIn("le seul axe audité", fallback_summary([], ["privacy"]))


class DemoShopTest(unittest.TestCase):
    """Acceptance criteria: what the scanner must find in samples/demo-shop."""

    @classmethod
    def setUpClass(cls):
        cls.findings = privacy.scan(Repo.load(DEMO))
        cls.by_location = {(f.rule, f.location): f for f in cls.findings}

    def assertHit(self, rule, location, severity):
        self.assertIn((rule, location), self.by_location)
        self.assertEqual(self.by_location[(rule, location)].severity, severity, location)

    def test_tracker_without_any_consent(self):
        self.assertHit("PRIV-TRACKER", "public/index.html:9", "critical")

    def test_third_parties(self):
        self.assertHit("PRIV-THIRD-PARTY", "public/index.html:7", "major")   # Google Fonts
        self.assertHit("PRIV-THIRD-PARTY", "public/index.html:8", "minor")   # code.jquery.com
        self.assertHit("PRIV-THIRD-PARTY", "public/index.html:10", "minor")  # jsdelivr

    def test_newsletter_form(self):
        self.assertHit("PRIV-FORM", "public/index.html:22", "major")

    def test_email_in_url(self):
        self.assertHit("PRIV-PII-URL", "src/app.js:12", "major")

    def test_no_policy(self):
        self.assertHit("PRIV-POLICY", "(dépôt)", "major")
        policy = self.by_location[("PRIV-POLICY", "(dépôt)")]
        self.assertIsNone(policy.file)

    def test_descriptions_cite_the_text(self):
        for f in self.findings:
            self.assertRegex(f.description, r"art\. \d|CNIL|RGPD", f.location)
            self.assertTrue(f.fix, f.location)
            self.assertEqual((f.axis, f.source), ("privacy", "scanner"))

    def test_tracker_is_not_also_a_third_party(self):
        self.assertNotIn(("PRIV-THIRD-PARTY", "public/index.html:9"), self.by_location)


class NegativeTest(unittest.TestCase):
    def test_clean_site(self):
        self.assertEqual(hits(Repo.load(CLEAN)), set())

    def test_example_emails_are_not_a_dump(self):
        emails = "\n".join(f"user{i}@example.com,Nom {i}" for i in range(10))
        self.assertEqual(scan({"fixtures/users.csv": emails}), set())
        self.assertEqual(scan({"data/users.csv": emails.replace("example.com", "test.example.org")}), set())

    def test_tracker_in_a_tarteaucitron_callback(self):
        page = ("<!DOCTYPE html><html lang='fr'><head><title>T</title>\n"
                "<script src='/tarteaucitron/tarteaucitron.js'></script>\n<script>\n"
                "tarteaucitron.services.gtag = {\n  js: function () {\n"
                "    tarteaucitron.addScript('https://www.googletagmanager.com/gtag/js?id=G-1');\n"
                "    gtag('config', 'G-1');\n  }\n};\n</script></head><body></body></html>\n")
        self.assertEqual(scan({"index.html": page}), set())

    def test_script_blocked_by_a_cmp(self):
        page = ('<script type="text/plain" data-cookiecategory="analytics" '
                'src="https://www.googletagmanager.com/gtag/js?id=G-1"></script>\n')
        self.assertEqual(scan({"index.html": page}), set())

    def test_self_hosted_fonts(self):
        css = "@font-face { font-family: Inter; src: url('/fonts/inter.woff2') format('woff2'); }\n"
        page = '<link rel="stylesheet" href="/css/fonts.css">\n<link rel="preload" href="/fonts/inter.woff2">\n'
        self.assertEqual(scan({"fonts.css": css, "index.html": page}), set())

    def test_matomo_without_cookies(self):
        js = "var _paq = window._paq = [];\n_paq.push(['disableCookies']);\n_paq.push(['trackPageView']);\n"
        self.assertEqual(scan({"stats.js": js}), set())

    def test_names_that_are_not_people(self):
        js = ("fetch(`/api/audits?${query({ ...options, name: file.name })}`)\n"
              "console.log(`Agents : ${client.label}`)\nconsole.log('user created')\n")
        self.assertEqual(scan({"api.js": js}), set())


class TrackerTest(unittest.TestCase):
    def test_cmp_elsewhere_makes_it_minor(self):
        files = {"index.html": '<script src="https://connect.facebook.net/en_US/fbevents.js"></script>\n',
                 "consent.js": "window.axeptioSettings = { clientId: 'x' };\n"}
        self.assertEqual([(f.rule, f.severity) for f in found(files)], [("PRIV-TRACKER", "minor")])

    def test_known_trackers(self):
        for snippet in ("https://static.hotjar.com/c/hotjar-1.js", "https://www.clarity.ms/tag/x",
                        "https://snap.licdn.com/li.lms-analytics/insight.min.js",
                        "https://analytics.tiktok.com/i18n/pixel/events.js", "https://cdn.segment.com/a.js",
                        "https://stats.g.doubleclick.net/dc.js"):
            rules = {f.rule for f in found({"a.html": f'<script src="{snippet}"></script>\n'})}
            self.assertEqual(rules, {"PRIV-TRACKER"}, snippet)

    def test_commented_out_tracker(self):
        self.assertEqual(scan({"a.html": '<!-- <script src="https://www.google-analytics.com/a.js"></script> -->\n'}),
                         set())


class ThirdPartyTest(unittest.TestCase):
    def test_one_candidate_per_domain_and_file(self):
        page = ('<link href="https://cdn.jsdelivr.net/a.css" rel="stylesheet">\n'
                '<script src="https://cdn.jsdelivr.net/b.js"></script>\n')
        self.assertEqual(scan({"a.html": page}), {("PRIV-THIRD-PARTY", "a.html:1")})

    def test_youtube_and_maps_are_major(self):
        page = ('<iframe src="https://www.youtube.com/embed/abc" title="Vidéo"></iframe>\n'
                '<iframe src="https://www.google.com/maps/embed?pb=1" title="Plan"></iframe>\n')
        fs = found({"a.html": page})
        self.assertEqual([(f.location, f.severity) for f in fs], [("a.html:1", "major"), ("a.html:2", "major")])
        self.assertIn("youtube-nocookie.com", fs[0].fix)
        self.assertEqual(scan({"a.html": page.replace("youtube.com", "youtube-nocookie.com").replace(
            '<iframe src="https://www.google.com/maps/embed?pb=1" title="Plan"></iframe>\n', "")}), set())

    def test_google_fonts_in_css(self):
        css = "@import url('https://fonts.googleapis.com/css2?family=Inter');\n"
        self.assertEqual(scan({"s.css": css}), {("PRIV-THIRD-PARTY", "s.css:1")})


class PersonalDataTest(unittest.TestCase):
    def test_pii_kind(self):
        self.assertEqual(privacy.pii_kind("userEmail"), "email")
        self.assertEqual(privacy.pii_kind("first_name"), "firstname")
        self.assertEqual(privacy.pii_kind("phoneValue"), "phone")
        self.assertIsNone(privacy.pii_kind("fileName"))
        self.assertIsNone(privacy.pii_kind("telemetry"))

    def test_url(self):
        self.assertEqual(scan({"a.js": "axios.get(`/api/users?phone=${phone}`)\n"}), {("PRIV-PII-URL", "a.js:1")})
        self.assertEqual(scan({"a.py": "requests.get(f'https://crm/api?email={user.email}')\n"}),
                         {("PRIV-PII-URL", "a.py:1")})
        self.assertEqual(scan({"a.js": "window.location.href = '/merci?nom=' + nom\n"}), {("PRIV-PII-URL", "a.js:1")})
        self.assertEqual(scan({"a.js": "fetch('/subscribe', { method: 'POST', body: JSON.stringify({ email }) })\n"}),
                         set())

    def test_get_form_with_named_email(self):
        page = '<form action="/s"><p>Vos données : voir la politique.</p><input type="email" name="email"></form>\n'
        self.assertEqual(scan({"a.html": page}), {("PRIV-PII-URL", "a.html:1")})
        self.assertEqual(scan({"a.html": page.replace('action="/s"', 'action="/s" method="post"')}),
                         set())

    def test_logs(self):
        fs = found({"a.py": "logger.info('login %s %s', email, password)\nprint(order)\nprint(order.id)\n"})
        self.assertEqual([(f.location, f.severity) for f in fs], [("a.py:1", "major"), ("a.py:2", "minor")])

    def test_storage_and_cookies(self):
        js = ("localStorage.setItem('email', email)\nlocalStorage.token = jwt\n"
              "localStorage.setItem('password', pwd)\ndocument.cookie = 'theme=dark'\n"
              "document.cookie = 'theme=dark; max-age=3600'\nlocalStorage.setItem('theme', 'dark')\n")
        fs = found({"a.js": js})
        self.assertEqual([(f.location, f.severity) for f in fs],
                         [("a.js:1", "minor"), ("a.js:3", "major"), ("a.js:2", "minor"), ("a.js:4", "minor")])
        self.assertTrue(all(f.rule == "PRIV-STORAGE" for f in fs))

    def test_form_with_consent_box(self):
        page = ('<form method="post"><input type="email" name="email">'
                '<label><input type="checkbox" name="optin"> J\'accepte de recevoir la newsletter</label></form>\n')
        self.assertEqual(scan({"a.html": page}), set())

    def test_login_form_is_not_a_collection(self):
        page = ('<form action="/compte/connexion" method="post"><input type="email" name="email">'
                '<input type="password" name="mdp"><button>Se connecter</button></form>\n')
        self.assertEqual(scan({"a.html": page}), set())
        signup = page.replace("connexion", "inscription").replace("Se connecter", "Créer mon compte")
        self.assertEqual(scan({"a.html": signup}), {("PRIV-FORM", "a.html:1")})

    def test_form_with_notice_right_after(self):
        page = ('<div><form method="post"><input type="tel" name="tel"></form>\n'
                '<p class="small">Vos données sont utilisées pour vous rappeler.</p></div>\n')
        self.assertEqual(scan({"a.html": page}), set())


class SensitiveTest(unittest.TestCase):
    def test_fields_and_columns(self):
        page = ('<form method="post"><p>Vos données : voir la politique.</p>\n'
                '<input name="numero_secu"><select name="religion"></select></form>\n')
        self.assertEqual(scan({"a.html": page}),
                         {("PRIV-SENSITIVE", "a.html:2")})
        sql = "CREATE TABLE patient (\n  id INT,\n  health_status VARCHAR(50),\n  origine_ethnique TEXT\n);\n"
        self.assertEqual(scan({"schema.sql": sql}), {("PRIV-SENSITIVE", "schema.sql:3"),
                                                      ("PRIV-SENSITIVE", "schema.sql:4")})

    def test_words_that_only_look_sensitive(self):
        sql = ("CREATE TABLE t (\n  politique_retour TEXT,\n  orientation VARCHAR(10),\n  origine_commande TEXT,\n"
               "  security_level INT\n);\n")
        self.assertEqual(scan({"schema.sql": sql}), set())


class DumpTest(unittest.TestCase):
    def test_real_looking_emails(self):
        csv = "email,nom\n" + "\n".join(f"jean{i}@gmail.com,Jean {i}" for i in range(6))
        fs = found({"export/clients.csv": csv})
        self.assertEqual([(f.rule, f.location, f.severity) for f in fs],
                         [("PRIV-DATA-DUMP", "export/clients.csv:2", "critical")])
        self.assertNotIn("jean0@", fs[0].evidence or "")   # the evidence does not copy the address

    def test_phones_and_four_emails(self):
        phones = "\n".join(f"06 12 34 56 {i:02d}" for i in range(5))
        self.assertEqual({f.rule for f in found({"a.txt": phones})}, {"PRIV-DATA-DUMP"})
        four = "\n".join(f"a{i}@gmail.com" for i in range(4))
        self.assertEqual(scan({"a.txt": four}), set())

    def test_xlsx(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("xl/sharedStrings.xml", "<sst>" + "".join(f"<si><t>p{i}@orange.fr</t></si>"
                                                                 for i in range(5)) + "</sst>")
        repo = make_repo({})
        (repo.root / "clients.xlsx").write_bytes(buf.getvalue())
        repo = Repo.load(repo.root)
        self.assertEqual({(f.rule, f.file) for f in privacy.scan(repo)}, {("PRIV-DATA-DUMP", "clients.xlsx")})


class PolicyTest(unittest.TestCase):
    FORM = '<form method="post"><p>Vos données : voir la politique.</p><input type="email" name="email"></form>\n'

    def test_collecting_site_without_policy(self):
        self.assertEqual(scan({"index.html": self.FORM}, policy=False), {("PRIV-POLICY", "(dépôt)")})

    def test_policy_page_or_route(self):
        self.assertEqual(scan({"index.html": self.FORM, "pages/mentions-legales.html": "<p>x</p>"}, policy=False),
                         set())
        self.assertEqual(scan({"index.html": self.FORM, "app.py": "@app.route('/privacy')\ndef p(): ...\n"},
                              policy=False), set())

    def test_site_that_collects_nothing(self):
        self.assertEqual(scan({"index.html": "<p>Bonjour</p>\n"}, policy=False), set())


if __name__ == "__main__":
    unittest.main()
