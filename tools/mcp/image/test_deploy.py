"""deploy.sh from end to end with stand-ins for gcloud and burst and a registry on this machine."""

import http.server
import os
import shutil
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

from test_image import STATIC, Fake

HERE = Path(__file__).resolve().parent

GCLOUD = """#!/bin/sh
echo "gcloud $*" >> "$CALLS"
case "$*" in
  "auth print-access-token") echo secret-token ;;
  "run services describe"*) [ -z "${NO_SERVICE:-}" ] || exit 1; echo https://example.invalid ;;
esac
"""

BURST = """#!/bin/sh
echo "burst $*" >> "$CALLS"
[ -z "${NOTHING_BACK:-}" ] || exit 0
mkdir -p mcp-out && cp "$PROGRAM" mcp-out/mcp_server && echo '{}' > mcp-out/mcp.json
"""


class Deploy(unittest.TestCase):
    def setUp(self):
        self.top = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.top)
        shutil.copytree(HERE, self.top / "tools" / "mcp" / "image", ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copy(HERE.parent / "deploy.sh", self.top / "tools" / "mcp" / "deploy.sh")
        (self.top / "bin").mkdir()
        for name, text in (("gcloud", GCLOUD), ("burst", BURST)):
            (self.top / "bin" / name).write_text(text)
            (self.top / "bin" / name).chmod(0o755)
        (self.top / "program").write_bytes(STATIC)
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fake)
        self.server.token, self.server.realm, self.server.elsewhere = "secret-token", "", ""
        self.server.blobs, self.server.manifests, self.server.seen = {}, {}, []
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def run_deploy(self, **extra):
        calls = self.top / "calls"
        calls.write_text("")
        env = dict(os.environ, PATH="%s:%s" % (self.top / "bin", os.environ["PATH"]), CALLS=str(calls),
                   PROGRAM=str(self.top / "program"), IMAGE="127.0.0.1:%d/p/r/server" % self.server.server_port, **extra)
        done = subprocess.run(["bash", str(self.top / "tools" / "mcp" / "deploy.sh")], env=env, cwd="/",
                              capture_output=True, text=True, timeout=60)
        return done, calls.read_text().splitlines()

    def test_build_push_and_deploy_by_digest(self):
        done, calls = self.run_deploy()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("burst run --fresh --size m --pull mcp-out -- bash tools/mcp/box-build.sh", calls)
        deploys = [c for c in calls if c.startswith("gcloud run deploy ")]
        self.assertEqual(len(deploys), 1)
        self.assertRegex(deploys[0], r"--image 127\.0\.0\.1:\d+/p/r/server@sha256:[0-9a-f]{64}$")
        self.assertNotIn("allow-unauthenticated", deploys[0])
        self.assertEqual(len(self.server.blobs), 2)
        self.assertNotIn("secret-token", done.stdout + done.stderr + "\n".join(calls))

    def test_without_the_service_no_box_is_paid_for(self):
        done, calls = self.run_deploy(NO_SERVICE="1")
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual([c for c in calls if not c.startswith("gcloud run services describe ")], [])

    def test_a_box_that_returns_nothing_deploys_nothing(self):
        self.run_deploy()
        self.server.blobs.clear()
        done, calls = self.run_deploy(NOTHING_BACK="1")  # what the run before left doesn't count
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual([c for c in calls if c.startswith("gcloud run deploy ")], [])
        self.assertEqual(self.server.blobs, {})


if __name__ == "__main__":
    unittest.main()
