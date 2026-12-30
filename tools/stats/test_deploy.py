"""tools/deploy.sh with stand-ins for `gcloud` and `curl`: it says "Live" only when the release went through."""

import os
import shutil
import stat
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REFUSED = '{"error":{"code":403}}'
CURL = """#!/bin/sh
echo "$*" >> "$(dirname "$0")/asked"
for a in "$@"; do case "$a" in @*/auth) cat "${a#@}" >> "$(dirname "$0")/read" ;; esac; done
case "$*" in
  *populateFiles*) echo '{"uploadUrl":"https://stub.invalid/u"}' ;;
  *releases*) echo '%s' ;;
  *update_mask*) echo '%s' ;;
  *versions*) echo '{"name":"sites/x/versions/1"}' ;;
esac
"""


@unittest.skipUnless(shutil.which("jq"), "needs jq")
class Deploy(unittest.TestCase):
    def deploy(self, finalized='{"status":"FINALIZED"}', released='{"name":"sites/x/releases/2"}', add=None):
        with tempfile.TemporaryDirectory() as top:
            for name, body in (("curl", CURL % (released, finalized)), ("gcloud", "#!/bin/sh\necho TOKEN\n")):
                path = os.path.join(top, name)
                with open(path, "w") as f:
                    f.write(body)
                os.chmod(path, stat.S_IRWXU)
            public = os.path.join(top, "public")
            os.mkdir(public)
            with open(os.path.join(public, "index.html"), "w") as f:
                f.write("x\n")
            if add:
                add(public)
            done = subprocess.run(["sh", "tools/deploy.sh", public, "x"], cwd=ROOT, capture_output=True, text=True,
                                  env=dict(os.environ, PATH=top + os.pathsep + os.environ["PATH"]), timeout=60)
            for name in ("asked", "read"):
                path = os.path.join(top, name)
                setattr(self, name, "")
                if os.path.exists(path):
                    with open(path) as f:
                        setattr(self, name, f.read())
            return done

    def test_a_release_that_went_through(self):
        done = self.deploy()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("release sites/x/releases/2", done.stdout)
        self.assertIn("Live at", done.stdout)

    def test_plain_names_only(self):
        def modules_elsewhere(public):
            os.mkdir(public + "-modules")
            os.symlink(public + "-modules", os.path.join(public, "modules"))
        for add in (lambda public: open(os.path.join(public, "a b"), "w").close(),
                    lambda public: os.symlink("index.html", os.path.join(public, "other")), modules_elsewhere):
            done = self.deploy(add=add)
            self.assertNotEqual(done.returncode, 0)
            self.assertIn("only real files and folders", done.stderr)
            self.assertEqual(self.asked, "")

    def test_the_token_is_on_no_command_line(self):
        self.deploy()
        self.assertNotIn("TOKEN", self.asked)
        self.assertIn("Authorization: Bearer TOKEN\n", self.read)

    def test_a_refusal_fails_and_says_nothing_of_live(self):
        for refused in ({"finalized": REFUSED}, {"released": REFUSED}, {"released": ""}):
            done = self.deploy(**refused)
            self.assertNotEqual(done.returncode, 0, refused)
            self.assertNotIn("Live at", done.stdout, refused)


if __name__ == "__main__":
    unittest.main()
