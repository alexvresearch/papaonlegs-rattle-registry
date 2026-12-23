#!/usr/bin/env python3
"""Exercise the fuzzer's work directory and scanner comparison without running Bazel or unpacking archives.

    python3 -I tools/scan/testdata/test_fuzz_tar.py
"""

from pathlib import Path
import importlib.util
import subprocess
from unittest import mock
import sys
import tempfile
import unittest

FUZZ = Path(__file__).resolve().with_name("fuzz_tar.py")
ROOT = FUZZ.parents[3]

# Reject every archive during selection. It must still reach the comparison.
SCANNER = """from types import SimpleNamespace
compat = SimpleNamespace(gunzip=lambda raw: None)

def Version(module, version):
    return SimpleNamespace(findings=set())

if __name__ == "__main__":
    print("alternate scanner")
"""


class FuzzTarTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.scan = self.work / "alternate.py"
        self.scan.write_text(SCANNER)
        self.rattle = self.work / "rattle"
        self.rattle.write_text("#!/usr/bin/env python3\nprint('alternate scanner')\n")
        self.rattle.chmod(0o700)

    def fuzz(self):
        return subprocess.run([sys.executable, "-I", FUZZ, ROOT, self.work, "--archives", "3", "--batch", "2",
                               "--show", "0", "--scan", self.scan, "--rattle", self.rattle],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

    def test_extractor_signal_is_fatal_and_names_the_input(self):
        spec = importlib.util.spec_from_file_location("fuzz_tar", FUZZ)
        fuzz = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fuzz)
        with mock.patch.object(fuzz.subprocess, "run", return_value=subprocess.CompletedProcess([], -9, stderr=b"")):
            with self.assertRaisesRegex(SystemExit, "signal 9.*input.tar.gz"):
                fuzz.unpack("tar", "input.tar.gz", self.work)

    def test_override_agrees_and_existing_files_survive(self):
        paths = [self.work / name for name in ("in/keep", "out/keep", "differ/keep", "catalog.json", "allowlist.json")]
        for path in paths:
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(b"keep")
        result = self.fuzz()
        for path in paths:
            self.assertEqual(path.read_bytes(), b"keep")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("3 archives, 0 accepted", result.stdout)

    def test_mismatch_keeps_each_batch_even_with_show_zero(self):
        self.scan.write_text(SCANNER + "    print('extra line')\n")
        result = self.fuzz()
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("extra line", result.stdout)
        saved, = self.work.glob("fuzz-tar-*/differ")
        self.assertIn(str(saved), result.stdout)
        for i, start in enumerate((0, 0, 2)):
            archive = saved / ("scanners-%07d" % start) / ("%07d.tar.gz" % i)
            self.assertTrue(archive.read_bytes().startswith(b"\x1f\x8b"))

        self.scan.write_text(SCANNER)
        result = self.fuzz()
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(len(list(saved.glob("*/*.tar.gz"))), 3)


if __name__ == "__main__":
    unittest.main()
