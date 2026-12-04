import tempfile
import unittest
import zipfile
from pathlib import Path

from auditor.repo import Repo, RepoError, clean_path, extract_zip
from auditor.repo_tools import list_files, read_file, search_code

DEMO = Path(__file__).resolve().parent.parent / "samples" / "demo-shop"


class ZipTest(unittest.TestCase):
    def _zip(self, entries):
        tmp = Path(tempfile.mkdtemp())
        archive = tmp / "a.zip"
        with zipfile.ZipFile(archive, "w") as zf:
            for name, data in entries.items():
                zf.writestr(name, data)
        return tmp, archive

    def test_single_top_folder_is_the_root(self):
        tmp, archive = self._zip({"proj/index.html": "<html></html>", "proj/src/a.js": "x"})
        root = extract_zip(archive, tmp / "out")
        self.assertEqual(root.name, "proj")
        self.assertEqual([f.path for f in Repo.load(root).files], ["index.html", "src/a.js"])

    def test_zip_slip_refused(self):
        for evil in ("../evil.txt", "/etc/evil", "a/../../evil"):
            tmp, archive = self._zip({evil: "x"})
            with self.assertRaises(RepoError):
                extract_zip(archive, tmp / "out")

    def test_not_a_zip(self):
        tmp = Path(tempfile.mkdtemp())
        (tmp / "x.zip").write_text("hello")
        with self.assertRaises(RepoError):
            extract_zip(tmp / "x.zip", tmp / "out")


class RepoToolsTest(unittest.TestCase):
    repo = Repo.load(DEMO)

    def test_clean_path_keeps_dotfiles(self):
        self.assertEqual(clean_path("./.env"), ".env")
        self.assertEqual(clean_path("."), "")

    def test_cannot_escape_the_repo(self):
        self.assertIn("en dehors", read_file(self.repo, "../../etc/passwd"))
        self.assertIn("en dehors", list_files(self.repo, "../"))

    def test_read_file_numbers_lines(self):
        out = read_file(self.repo, "server/app.py:17-17")
        self.assertIn("   17 | ", out)
        self.assertIn("SELECT", out)

    def test_search_with_glob(self):
        out = search_code(self.repo, "innerHTML @ *.js")
        self.assertIn("src/app.js:8:", out)
        self.assertIn("No match", search_code(self.repo, "innerHTML @ *.py"))

    def test_list_files_hides_vendor_dirs(self):
        self.assertIn("public/", list_files(self.repo, "."))


if __name__ == "__main__":
    unittest.main()
