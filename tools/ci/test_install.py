"""site/install.sh against a made-up registry folder, under dash: what it adds, and where.

    python3 -I tools/ci/test_install.py
"""

import json
import os
import subprocess
import tempfile
import unittest

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "site", "install.sh")
MODULE = 'module(name = "w")\n'
REASON = "Leaks a key. Use 0.1.0."


class Install(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.registry, self.project = os.path.join(tmp.name, "registry"), os.path.join(tmp.name, "project")
        os.makedirs(self.project)
        with open(os.path.join(self.project, "MODULE.bazel"), "w") as f:
            f.write(MODULE)

    def publish(self, versions, yanked):
        os.makedirs(os.path.join(self.registry, "modules", "made"))
        with open(os.path.join(self.registry, "modules", "made", "metadata.json"), "w") as f:
            json.dump({"versions": versions, "yanked_versions": yanked}, f, indent=2)

    def install(self, spec):
        """(exit status, output, errors, MODULE.bazel afterwards)"""
        p = subprocess.run(["dash", os.path.abspath(SCRIPT), "--registry", "file://" + self.registry, spec],
                           cwd=self.project, capture_output=True, text=True, timeout=60)
        with open(os.path.join(self.project, "MODULE.bazel")) as f:
            return p.returncode, p.stdout, p.stderr, f.read()

    def added(self, version):
        return MODULE + 'bazel_dep(name = "made", version = "%s")\n' % version

    def test_the_newest_version_is_yanked(self):
        self.publish(["0.1.0", "0.2.0"], {"0.2.0": REASON})
        status, _, errors, module = self.install("made")
        self.assertEqual((status, module), (0, self.added("0.1.0")), errors)

    def test_a_named_version_is_yanked(self):
        self.publish(["0.1.0", "0.2.0"], {"0.2.0": REASON})
        status, _, errors, module = self.install("made@0.2.0")
        self.assertEqual((status, module), (1, MODULE), errors)
        self.assertIn("error: made@0.2.0 was yanked: " + REASON, errors)
        self.assertIn("bazel mod deps --lockfile_mode=refresh", errors)

    def test_a_named_version_that_stands(self):
        self.publish(["0.1.0", "0.2.0"], {"0.2.0": REASON})
        status, _, errors, module = self.install("made@0.1.0")
        self.assertEqual((status, module), (0, self.added("0.1.0")), errors)

    def test_every_version_is_yanked(self):
        self.publish(["0.1.0", "0.2.0"], {"0.1.0": REASON, "0.2.0": REASON})
        status, _, errors, module = self.install("made")
        self.assertEqual((status, module), (1, MODULE), errors)
        self.assertIn("no published version that isn't yanked", errors)

    def test_metadata_cannot_be_read(self):
        status, _, errors, module = self.install("made")
        self.assertEqual((status, module), (1, MODULE), errors)
        status, output, errors, module = self.install("made@0.2.0")
        self.assertEqual((status, module), (0, self.added("0.2.0")), errors)
        self.assertIn("couldn't check whether made@0.2.0 was yanked", output)

    def rc(self, text=None):
        path = os.path.join(self.project, ".bazelrc")
        if text is not None:
            with open(path, "w", newline="") as f:
                f.write(text)
        if not os.path.exists(path):
            return None
        with open(path, newline="") as f:
            return f.read()

    def both(self):
        """(the line of this registry, the line of the central one)"""
        return "common --registry=file://%s" % self.registry, "common --registry=https://bcr.bazel.build"

    def active(self):
        return [line for line in self.rc().splitlines() if line.startswith("common ")]

    def test_a_new_project(self):
        self.publish(["0.1.0"], {})
        status, _, errors, _ = self.install("made")
        self.assertEqual((status, self.active()), (0, list(self.both())), errors)

    def test_this_registry_goes_above_the_central_one(self):
        self.publish(["0.1.0"], {})
        ours, central = self.both()
        self.rc("build -c opt\n" + central + "/\nbuild -k\n")
        status, _, errors, _ = self.install("made")
        self.assertEqual(status, 0, errors)
        self.assertEqual(self.rc(), "build -c opt\n# Rattle Registry --- file://%s\n%s\n%s/\nbuild -k\n"
                         % (self.registry, ours, central))

    def test_the_wrong_order_stops_and_changes_nothing(self):
        self.publish(["0.1.0"], {})
        ours, central = self.both()
        for text in (central + "\n" + ours + "\n", central + " " + ours[len("common "):] + "\n"):
            self.rc(text)
            status, _, errors, module = self.install("made")
            self.assertEqual((status, module, self.rc()), (1, MODULE, text), errors)
            self.assertIn("Nothing was changed.", errors)

    def test_a_line_that_goes_on_in_the_next(self):
        self.publish(["0.1.0"], {})
        ours, central = self.both()
        start = "build -k\ncommon \\\r\n    " + central[len("common "):] + "\n"
        self.rc(start)
        status, _, errors, _ = self.install("made")
        self.assertEqual(status, 0, errors)
        self.assertEqual(self.rc(), "build -k\n# Rattle Registry --- file://%s\n%s\n%s" % (
            self.registry, ours, start[len("build -k\n"):]))

    def test_a_comment_names_no_registry(self):
        self.publish(["0.1.0"], {})
        ours, central = self.both()
        self.rc("# " + ours + "\ncommon --color=no # " + ours[len("common "):] + "\n")
        status, _, errors, _ = self.install("made")
        self.assertEqual((status, self.active()[1:]), (0, [ours, central]), errors)

    def test_no_newline_at_the_end(self):
        self.publish(["0.1.0"], {})
        ours, central = self.both()
        self.rc("build -k")
        with open(os.path.join(self.project, "MODULE.bazel"), "w") as f:
            f.write(MODULE.rstrip("\n") + '\n# bazel_dep(name = "made", version = "0.0.1")')
        status, _, errors, module = self.install("made")
        self.assertEqual(status, 0, errors)
        self.assertTrue(self.rc().startswith("build -k\n\n# Rattle Registry"), self.rc())
        self.assertTrue(module.endswith('"0.0.1")\nbazel_dep(name = "made", version = "0.1.0")\n'), module)

    def test_a_dry_run_makes_no_file(self):
        self.publish(["0.1.0"], {})
        status, _, errors, module = self.install("--dry-run")
        self.assertEqual((status, module, self.rc()), (0, MODULE, None), errors)

    def test_a_download_cut_short_does_nothing(self):
        with open(SCRIPT, encoding="utf-8") as f:
            text = f.read()
        # Here and there, and at every place in the last lines.
        for end in [*range(200, len(text) - 40, 97), *range(len(text) - 40, len(text) - 1)]:
            part = os.path.join(self.project, "part.sh")
            with open(part, "w", encoding="utf-8") as f:
                f.write(text[:end])
            subprocess.run(["dash", part], cwd=self.project, capture_output=True, timeout=60)
            self.assertIsNone(self.rc(), "cut after %d characters" % end)



if __name__ == "__main__":
    unittest.main()
