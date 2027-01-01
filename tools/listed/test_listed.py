"""The listing time is the merge's, not the one the author wrote on the commit."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import listed  # noqa: E402

DAY = 24 * 3600
NOW = 1800000000


class Listed(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = os.path.join(self.temp.name, "repo")
        self.public = os.path.join(self.temp.name, "public")
        os.makedirs(self.root)
        os.makedirs(self.public)
        self.git("init", "-q", "-b", "main")

    def git(self, *words, at=NOW, root=None):
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t", GIT_COMMITTER_NAME="t",
                   GIT_COMMITTER_EMAIL="t@t", GIT_COMMITTER_DATE="@%d +0000" % at, GIT_AUTHOR_DATE="@%d +0000" % at,
                   GIT_CONFIG_GLOBAL=os.devnull)
        subprocess.run(["git", "-C", root or self.root, *words], check=True, env=env, capture_output=True)

    def add(self, path, at, text="{}"):
        full = os.path.join(self.root, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w") as f:
            f.write(text)
        self.git("add", path, at=at)
        self.git("commit", "-q", "-m", path, at=at)

    def read(self):
        with open(os.path.join(self.public, "listed.js")) as f:
            text = f.read()
        self.assertTrue(text.startswith("window.LISTED = ") and text.endswith(";\n"), text)
        return json.loads(text[len("window.LISTED = "):-2])

    def test_the_merge_dates_a_version_whatever_its_commit_says(self):
        self.add("modules/old_one/1.0.0/source.json", NOW - 30 * DAY)
        self.git("switch", "-q", "-c", "pr")
        # Written long ago by its author, merged an hour ago.
        self.add("modules/new_one/0.2.0/source.json", NOW - 20 * DAY)
        self.git("switch", "-q", "main")
        self.git("merge", "-q", "--no-ff", "-m", "merge", "pr", at=NOW - 3600)
        self.assertTrue(listed.write(self.root, self.public, NOW))
        self.assertEqual(self.read(), {"new_one@0.2.0": NOW - 3600})

    def test_a_later_change_does_not_make_a_version_new_again(self):
        self.add("modules/old_one/1.0.0/source.json", NOW - 30 * DAY)
        self.git("rm", "-q", "modules/old_one/1.0.0/source.json", at=NOW - 2 * DAY)
        self.git("commit", "-q", "-m", "gone", at=NOW - 2 * DAY)
        self.add("modules/old_one/1.0.0/source.json", NOW - DAY)
        self.add("modules/old_one/1.0.0/MODULE.bazel", NOW - DAY)
        self.assertTrue(listed.write(self.root, self.public, NOW))
        self.assertEqual(self.read(), {})

    def test_a_shallow_checkout_writes_nothing(self):
        self.add("modules/a_b/1.0.0/source.json", NOW - DAY)
        self.add("modules/a_b/1.0.1/source.json", NOW - 3600)
        shallow = os.path.join(self.temp.name, "shallow")
        subprocess.run(["git", "clone", "-q", "--depth", "1", "file://" + self.root, shallow], check=True)
        with open(os.path.join(self.public, "listed.js"), "w") as f:
            f.write("window.LISTED = {};\n")  # left from an earlier run
        self.assertFalse(listed.write(shallow, self.public, NOW))
        self.assertEqual(os.listdir(self.public), [])


if __name__ == "__main__":
    unittest.main()
