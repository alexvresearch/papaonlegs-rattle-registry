"""tools/stats/check_copies.py against a made-up commit and a made-up rendering."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check_copies  # noqa: E402

FILES = {"bazel_registry.json": "bazel_registry.json", "site/install.sh": "install.sh", "site/app.js": "app.js",
         "site/styles.css": "styles.css", "site/proofs.json": "proofs.json", "modules/m/metadata.json": "modules/m/metadata.json",
         "modules/m/1.0/source.json": "modules/m/1.0/source.json",
         "modules/m/1.0/MODULE.bazel": "modules/m/1.0/MODULE.bazel"}


def put(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)


class Copies(unittest.TestCase):
    def setUp(self):
        top = tempfile.TemporaryDirectory()
        self.addCleanup(top.cleanup)
        self.source, self.public = os.path.join(top.name, "src"), os.path.join(top.name, "public")
        for source, public in FILES.items():
            put(os.path.join(self.source, source), source)
            put(os.path.join(self.public, public), source)
        put(os.path.join(self.public, "index.html"), "a page of its own")

    def wrong(self):
        return check_copies.wrong(self.source, self.public)

    def test_the_commits_own_files_pass(self):
        self.assertEqual(self.wrong(), [])

    def test_a_changed_an_added_and_a_missing_file_are_named(self):
        put(os.path.join(self.public, "install.sh"), "other")
        put(os.path.join(self.public, "modules/m/2.0/source.json"), "new")
        os.unlink(os.path.join(self.public, "modules/m/1.0/MODULE.bazel"))
        self.assertEqual(self.wrong(), ["install.sh", "modules/m/1.0/MODULE.bazel", "modules/m/2.0/source.json"])

    def test_plain_names_only(self):
        self.assertEqual(check_copies.not_plain(self.public), [])
        put(os.path.join(self.public, "a b"), "x")
        os.symlink(os.path.join(self.public, "index.html"), os.path.join(self.public, "other"))
        self.assertEqual(check_copies.not_plain(self.public), ["a b", "other"])

    def test_plain_names_only_also_for_the_folder_of_modules(self):
        moved = self.public + "-modules"
        os.rename(os.path.join(self.public, "modules"), moved)
        os.symlink(moved, os.path.join(self.public, "modules"))
        self.assertEqual(check_copies.not_plain(self.public), ["modules"])
        self.assertEqual(check_copies.main(["", self.source, self.public]), 1)

    def test_a_link_is_not_a_copy(self):
        path = os.path.join(self.public, "app.js")
        os.unlink(path)
        os.symlink(os.path.join(self.source, "site/app.js"), path)
        os.symlink(self.source, os.path.join(self.public, "modules/other"))
        self.assertEqual(self.wrong(), ["app.js", "modules/other"])


if __name__ == "__main__":
    unittest.main()
