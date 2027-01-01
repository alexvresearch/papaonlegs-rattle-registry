#!/usr/bin/env python3
"""Exercise the fuzzer without running Bazel. Only the known good control archive gets unpacked.

    python3 -I tools/scan/testdata/test_fuzz_tar.py
"""

from contextlib import redirect_stdout
import importlib.util
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

FUZZ = Path(__file__).resolve().with_name("fuzz_tar.py")
ROOT = FUZZ.parents[3]
spec = importlib.util.spec_from_file_location("fuzz_tar", FUZZ)
fuzz = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fuzz)

# Reject every archive during selection. It must still reach the comparison.
SCANNER = """from types import SimpleNamespace
compat = SimpleNamespace(gunzip=lambda raw: None)

def Version(module, version):
    return SimpleNamespace(findings=set())
"""

REPORT_ROWS = """import sys
if __name__ == "__main__":
    print("Report uses percent-escaped names.")
    for i, arg in enumerate(sys.argv):
        if arg == "--fixture":
            version = sys.argv[i + 2]
            print("scan fx@%s: caps=pure unconfined=0 partial=0" % version)
"""
REPORT = REPORT_ROWS + """    print()
    print("PASS - 0 allowlisted finding(s), no unallowlisted finding")
"""


class FuzzTarTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.scan = self.work / "alternate.py"
        self.rattle = self.work / "rattle"
        self.scanners(REPORT)

    def scanners(self, report):
        self.scan.write_text(SCANNER + report)
        self.rattle.write_text("#!/usr/bin/env python3\n" + report)
        self.rattle.chmod(0o700)

    def fuzz(self):
        return subprocess.run([sys.executable, "-I", FUZZ, ROOT, self.work, "--archives", "3", "--batch", "2",
                               "--show", "0", "--scan", self.scan, "--rattle", self.rattle],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

    def test_extractor_signal_is_fatal_and_names_the_input(self):
        with mock.patch.object(fuzz.subprocess, "run", return_value=subprocess.CompletedProcess([], -9, stderr=b"")):
            with self.assertRaisesRegex(SystemExit, "signal 9.*input.tar.gz"):
                fuzz.unpack("tar", "input.tar.gz", self.work)

    def test_a_program_that_skips_a_member_and_exits_0_has_said_so(self):
        for status, said, want in ((0, b"", ""), (0, b"can't", "exit 0: can't"), (1, b"", "exit 1: ")):
            with self.subTest(status=status, said=said), \
                    mock.patch.object(fuzz.subprocess, "run", return_value=subprocess.CompletedProcess([], status, stderr=said)):
                self.assertEqual(fuzz.unpack("busybox", "input.tar.gz", self.work), want)

    def test_fifo_counts_as_a_difference_even_after_an_error(self):
        (self.work / "out").mkdir()

        def partial(program, archive, into):
            os.mkfifo(Path(into) / "pipe")
            return "failed after creating a pipe"

        with mock.patch.object(fuzz, "unpack", partial), mock.patch("builtins.open", side_effect=AssertionError("opened FIFO")):
            self.assertEqual(list(fuzz.with_program("tar", self.work, ["input"], {})),
                             [("input", {b"pipe": "special file"}, "")])

    def test_a_program_that_never_ends_is_fatal_and_names_the_input(self):
        with mock.patch.object(fuzz, "PATIENCE", 0.2):
            with self.assertRaisesRegex(SystemExit, "did not end in 0.2 seconds.*input.tar.gz"):
                fuzz.patient([sys.executable, "-I", "-c", "import time; time.sleep(60)"], "input.tar.gz")

    def test_a_scanner_that_never_ends_is_fatal(self):
        self.rattle.write_text("#!/usr/bin/env python3\nimport time\ntime.sleep(60)\n")
        argv = [str(FUZZ), str(ROOT), str(self.work), "--archives", "1", "--scan", str(self.scan), "--rattle", str(self.rattle)]
        real = fuzz.patient

        def hurried(cmd, inputs, *times, **more):
            # Only the scanner gets little time: the programs that unpack can be slow on a busy machine.
            with mock.patch.object(fuzz, "PATIENCE", 0.5 if cmd[0] == str(self.rattle) else fuzz.PATIENCE):
                return real(cmd, inputs, *times, **more)

        with mock.patch.object(sys, "argv", argv), mock.patch.object(fuzz, "patient", hurried), redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(SystemExit, "rattle did not end in 5 seconds"):
                fuzz.main()

    def test_what_a_failed_program_left_behind(self):
        want = {b"d": "folder", b"d/a": ("file", b"hello\n"), b"d/l": ("link", b"a")}
        for tree in ({}, {b"d": "folder"}, want, {b"d/a": ("file", b"hel")}):
            with self.subTest(tree=tree):
                self.assertEqual(fuzz.left_behind(want, tree), {})
        for tree in ({b"x": "folder"}, {b"d/a": ("file", b"help")}, {b"d/a": "folder"}, {b"d/l": ("link", b"")},
                     {b"d/l": ("file", b"a")}):
            with self.subTest(tree=tree):
                self.assertEqual(fuzz.left_behind(want, tree), tree)

    def test_other_files_from_a_program_that_then_fails_are_a_difference(self):
        fx = fuzz.load("make_fixtures", FUZZ.with_name("make_fixtures.py"))
        archive = fx.gz(fx.member(fuzz.P + "/a.txt", "hello\n") + fx.END)
        real_unpack = fuzz.unpack
        for text, error, status, counts in (
                (b"hel", "failed after a file", 0, "0 differ, 1 refused"), (b"other", "failed after a file", 1, "1 differ, 0 refused"),
                (b"hello\n", "exit 0: a remark", 0, "0 differ, 0 refused"), (b"hel", "exit 0: skipped a part", 0, "0 differ, 1 refused"),
                (b"other", "exit 0: a remark", 1, "1 differ, 0 refused"), (b"hel", "", 1, "1 differ, 0 refused")):
            def unpack(program, path, into):
                if Path(path).name == "control.tar.gz":
                    return real_unpack("tarfile", path, into)
                (Path(into) / fuzz.P).mkdir()
                (Path(into) / fuzz.P / "a.txt").write_bytes(text)
                return error

            out = io.StringIO()
            argv = [str(FUZZ), str(ROOT), str(self.work), "--archives", "1"]
            with self.subTest(text=text, error=error), mock.patch.object(sys, "argv", argv), redirect_stdout(out), \
                    mock.patch.object(fuzz.shutil, "which", return_value=None), \
                    mock.patch.object(fuzz.Maker, "archive", return_value=archive), mock.patch.object(fuzz, "unpack", unpack):
                self.assertEqual(fuzz.main(), status, out.getvalue())
            self.assertEqual(out.getvalue().count(counts), 2, out.getvalue())

    def test_a_long_link_target_is_told_from_a_long_name(self):
        fx = fuzz.load("make_fixtures", FUZZ.with_name("make_fixtures.py"))
        for kind, want in (("K", True), ("L", False)):
            with self.subTest(kind=kind):
                self.assertEqual(fuzz.has_long_target(fx.member("././@LongLink", "a\0", kind, gnu=True) + fx.END), want)

    def test_control_rejects_both_a_broken_extractor_and_a_no_op(self):
        for error in ("tar: applet not found", ""):
            with self.subTest(error=error), mock.patch.object(fuzz, "unpack", return_value=error):
                argv = [str(FUZZ), str(ROOT), str(self.work), "--archives", "1"]
                with mock.patch.object(sys, "argv", argv), redirect_stdout(io.StringIO()):
                    with self.assertRaisesRegex(SystemExit, "tar failed to unpack .*control.tar.gz"):
                        fuzz.main()

    def test_bazel_version_must_match(self):
        box = fuzz.Bazel(str(self.work), "9.4.0")
        for status, text in [(0, b"bazel 9.3.1\n"), (1, b"bazel 9.4.0\n"), (0, b""), (0, b"Bazelisk v1.31.0\n"),
                             (0, b"Bazelisk v1.31.0\nbazel 9.3.1\n"), (0, b"bazel 9.3.1\nbazel 9.4.0\n")]:
            result = subprocess.CompletedProcess([], status, stdout=text, stderr=b"")
            with self.subTest(status=status, text=text), mock.patch.object(box, "bazel", return_value=result):
                with self.assertRaisesRegex(SystemExit, "Expected bazel"):
                    box.check_version()
        for text in (b"bazel 9.4.0\n", b"Bazelisk v1.31.0\nbazel 9.4.0\n"):
            result = subprocess.CompletedProcess([], 0, stdout=text, stderr=b"")
            with self.subTest(text=text), mock.patch.object(box, "bazel", return_value=result):
                box.check_version()

    def test_forward_and_missing_hard_links(self):
        scan = mock.Mock()
        scan.walk.return_value = ([
            {"name": b"a", "kind": 49, "link": b"b"},
            {"name": b"b", "kind": 49, "link": b"c"},
            {"name": b"c", "kind": 48, "link": b"", "data": b"ok"},
            {"name": b"d", "kind": 49, "link": b"missing"},
            {"name": b"e", "kind": 49, "link": b"e"},
        ], [])
        tree = fuzz.scan_tree(scan, b"")
        self.assertEqual(tree[b"a"], ("file", b"ok"))
        self.assertEqual(tree[b"b"], tree[b"c"])
        self.assertEqual(tree[b"e"], "unresolved hard link")
        self.assertIn("unresolved hard link", fuzz.first_difference({b"d": tree[b"d"]}, {}))

    def test_bazel_refusal_requires_an_extraction_error_naming_one_input(self):
        box = fuzz.Bazel(str(self.work), "test")
        names = ["0000000.tar.gz", "0000001.tar.gz"]
        for text in [
            b"ERROR: server crashed while processing 0000000.tar.gz",
            b"Loading 0000000.tar.gz\nError in extract: no input specified",
            b"Error in extract: archive /in/10000000.tar.gz is empty",
            b"Error in extract: both 0000000.tar.gz and 0000001.tar.gz",
        ]:
            run = subprocess.CompletedProcess([], 7, stderr=text)
            with self.subTest(text=text), mock.patch.object(box, "bazel", return_value=run):
                with self.assertRaisesRegex(SystemExit, "bazel test exited with status 7.*Inputs retained"):
                    list(box.unpack(names))

        error = "Error in extract: archive /in/0000001.tar.gz is empty"
        run = subprocess.CompletedProcess([], 7, stderr=("Loading 0000000.tar.gz\n" + error).encode())
        with mock.patch.object(box, "bazel", return_value=run):
            self.assertEqual(next(box.unpack(names)), (names[1], {}, error))

    def test_empty_and_prefix_only_archives_reach_all_extractors(self):
        fx = fuzz.load("make_fixtures", FUZZ.with_name("make_fixtures.py"))
        empty = fx.gz(fx.END)
        folder = fx.gz(fx.member(fuzz.P + "/", kind="5") + fx.END)
        names = ["0000000.tar.gz", "0000001.tar.gz", "0000002.tar.gz"]
        seen = []
        real_unpack = fuzz.unpack

        def unpack(program, archive, into):
            name = Path(archive).name
            seen.append((program, name))
            if name == "control.tar.gz":
                return real_unpack("tarfile", archive, into)
            prefix = Path(into) / fuzz.P
            if name == names[1]:
                prefix.mkdir()
            elif name == names[0] and program == "tar":
                prefix.write_bytes(b"unexpected file at the prefix")
            elif name == names[0]:
                return "empty archive refused"
            return ""

        def bazel(box, action, *args):
            if action == "version":
                return subprocess.CompletedProcess([], 0, stdout=b"bazel test\n", stderr=b"")
            if action == "query":
                batch = (Path(box.dir) / "list.txt").read_text().splitlines()
                repo = Path(box.base) / "external/+ext+all"
                if box.runs == 1:
                    self.assertEqual(batch, ["control.tar.gz"])
                    control = Path(box.dir).parent / "in" / batch[0]
                    self.assertEqual(real_unpack("tarfile", control, repo / batch[0]), "")
                    return subprocess.CompletedProcess([], 0)
                self.assertEqual(batch, names)
                # No output for the prefix-only input. An empty wrapper for
                # the first empty input and a hidden child for the second.
                (repo / names[0] / fuzz.P).mkdir(parents=True)
                (repo / names[2] / fuzz.P).mkdir(parents=True)
                (repo / names[2] / fuzz.P / "extra").write_bytes(b"unexpected child")
            return subprocess.CompletedProcess([], 0)

        out = io.StringIO()
        argv = [str(FUZZ), str(ROOT), str(self.work), "--archives", "3", "--bazel", "test"]
        with mock.patch.object(sys, "argv", argv), mock.patch.object(fuzz.shutil, "which", return_value=None), \
                mock.patch.object(fuzz.Maker, "archive", side_effect=[empty, folder, empty]), \
                mock.patch.object(fuzz, "unpack", unpack), mock.patch.object(fuzz.Bazel, "bazel", bazel), redirect_stdout(out):
            self.assertEqual(fuzz.main(), 1)
        self.assertEqual(seen, [("tar", "control.tar.gz"), ("tarfile", "control.tar.gz")] +
                         [(p, n) for p in ("tar", "tarfile") for n in names])
        self.assertIn("3 archives, 3 accepted", out.getvalue())
        saved, = self.work.glob("fuzz-tar-*/differ")
        self.assertEqual(sorted(p.name for p in saved.iterdir()),
                         ["bazel-test-" + names[2], "tar-" + names[0], "tarfile-" + names[0]])

    def test_matching_scanner_failures_keep_inputs(self):
        for script, reason in [
            ('if __name__ == "__main__": raise SystemExit(2)', "exited with status 2"),
            ("", "report missing or incomplete"),
            ('if __name__ == "__main__":\n    print("usage")\n    raise SystemExit(1)', "report missing or incomplete"),
            (REPORT_ROWS + '    print("PASS - truncated")', "report missing or incomplete"),
            (REPORT.replace(" unconfined=0 partial=0", ""), "report missing or incomplete"),
        ]:
            with self.subTest(script=script):
                self.scanners(script + "\n")
                result = self.fuzz()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(reason, result.stdout)
                inputs = Path(result.stdout.split("Inputs retained at ")[1].splitlines()[0])
                self.assertEqual(len(list(inputs.glob("*.tar.gz"))), 2)

    def test_matching_scans_can_report_findings(self):
        self.scanners(REPORT_ROWS + """    print("  unacknowledged fx@%s artifact-not-gzip" % version)
    print()
    print("FAILED - 1 unallowlisted finding(s)")
    raise SystemExit(1)
""")
        result = self.fuzz()
        self.assertEqual(result.returncode, 0, result.stdout)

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
        self.scan.write_text(SCANNER + REPORT.replace('    print("PASS', '    print("extra line")\n    print("PASS'))
        result = self.fuzz()
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("extra line", result.stdout)
        saved, = self.work.glob("fuzz-tar-*/differ")
        self.assertIn(str(saved), result.stdout)
        for i, start in enumerate((0, 0, 2)):
            archive = saved / ("scanners-%07d" % start) / ("%07d.tar.gz" % i)
            self.assertTrue(archive.read_bytes().startswith(b"\x1f\x8b"))

        self.scan.write_text(SCANNER + REPORT)
        result = self.fuzz()
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(len(list(saved.glob("*/*.tar.gz"))), 3)


if __name__ == "__main__":
    unittest.main()
