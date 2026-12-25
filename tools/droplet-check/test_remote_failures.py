"""The box's result and the verdict it leads to. All commands and downloads are replaced."""
import errno
import hashlib
import io
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import droplet_check as dc  # noqa: E402
import remote  # noqa: E402


class RemoteFailures(unittest.TestCase):
    plan = dict(dc.plan_main("a" * 40, "k"), differential=False)
    owner = dict(plan, trust="owner", workspace="src-pr", tools_label="this pull request's own", compare_main=True)
    fetched = subprocess.CompletedProcess([], 0, b"ok   m@1: done\n")
    passed = subprocess.CompletedProcess([], 0, "PASS — 1 check\n".encode())
    failed = subprocess.CompletedProcess([], 1, "FAIL n@1: gone\nFAILED — 1 problem(s)\n".encode())
    contradictory = subprocess.CompletedProcess([], 0, (
        "  ok   registry: fine\nmalicious-code scan\n  unacknowledged zeta@1 cap-net\n"
        "FAILED - 1 unallowlisted finding(s)\nPASS — 1 check\n").encode())

    def job(self, *commands, baseline=False, build_error=None, differential=False, compare=False):
        tools = io.BytesIO()
        with tarfile.open(fileobj=tools, mode="w:gz"):
            pass
        data = dc.pack({"modules/m/1/a": b"new"})
        main = dc.pack({"modules/m/1/a": b"old"}) if baseline else None
        plan = dict(self.owner if compare else self.plan, differential=differential)
        bundle = dc.bundle(plan, tools.getvalue(), data, main_tgz=tools.getvalue() if compare else None,
                           main_key="main" if compare else None, baseline=main)
        with tempfile.TemporaryDirectory() as base:
            path = Path(base, "bundle.tar")
            path.write_bytes(bundle)
            build = mock.Mock(return_value=dict(ok=True, bindir=base, log=""), side_effect=build_error)
            art = mock.Mock(return_value=dict(fetched=0, reused=0, notes=[], failed=[], failed_versions=[], unanswered=[]))
            with mock.patch.multiple(remote, BASE=base, build=build, fetch_artifacts=art), \
                    mock.patch.object(remote.subprocess, "run", side_effect=commands) as run:
                result = remote.run(path, hashlib.sha256(bundle).hexdigest())
            self.assertEqual(run.call_count, len(commands))
            self.assertFalse(path.exists())
            self.assertEqual(list(Path(base, "runs").iterdir()), [])
            self.assertNotIn(base, str(result))
            return result

    def test_data_path_errors_refuse_the_data(self):
        for number in (errno.ENAMETOOLONG, errno.ENOTDIR, errno.EISDIR, errno.EEXIST):
            def cannot_write(dest, **kwargs):
                raise OSError(number, "cannot write", str(Path(dest, "modules/m/1/a")))
            with self.subTest(number=number), mock.patch.object(tarfile.TarFile, "extractall", side_effect=cannot_write):
                result = self.job()
                self.assertIn("modules/m/1/a", result["refused"])
                for verdict in (dc.scoped_verdict, dc.verdict):
                    state, desc, notes = verdict(self.plan, result)[:3]
                    self.assertEqual((state, desc), ("failure", "the droplet could not safely extract the data"))
                    self.assertIn("modules/m/1/a", "\n".join(notes))

    def test_names_no_disk_takes_refuse_the_data(self):
        """With the real tarfile."""
        for files, says in (({"modules/m/1/a": b"", "modules/m/1/a/b": b""}, "modules/m/1/a"),
                            ({"modules/m/1/" + "x" * 300: b""}, "xxx"),
                            ({"modules/m/1/" + "a/" * 1500 + "f": b""}, "a path of 1504 parts, and the limit is 64")):
            with self.subTest(says=says), tempfile.TemporaryDirectory() as dest:
                with self.assertRaisesRegex(ValueError, says) as raised:
                    remote.extract(dc.pack(files), dest, data_only=True, compressed=False)
                self.assertNotIn(dest, str(raised.exception))
        with tempfile.TemporaryDirectory() as dest:
            deep = "modules/m/1/" + "a/" * (remote.DEPTH - 4) + "f"
            remote.extract(dc.pack({deep: b"x"}), dest, data_only=True, compressed=False)
            self.assertEqual(Path(dest, deep).read_bytes(), b"x")
        with tempfile.TemporaryDirectory() as dest:  # main's own tree has no such limit
            deep = "tools/" + "a/" * remote.DEPTH + "f"
            remote.extract(dc.pack({deep: b"x"}), dest, data_only=False, compressed=False)
            self.assertEqual(Path(dest, deep).read_bytes(), b"x")

    def test_a_fetch_that_is_stopped_keeps_what_it_printed(self):
        with tempfile.TemporaryDirectory() as tree:
            script = Path(tree, "tools", "scan", "fetch_upstream.py")
            script.parent.mkdir(parents=True)
            script.write_text("import time\nprint('FAIL n@1: missing tag')\ntime.sleep(60)\n")
            result = remote.fetch_upstream(tree, tree, tree, [], timeout=2)
        self.assertEqual((result["timeout"], result["output"]), (2, "FAIL n@1: missing tag\nTime limit of 2 seconds reached"))

    def test_both_fetches_share_one_time_limit(self):
        limits = []

        def fetch(tree, data, out, notes, timeout=remote.FETCH_TIME):
            limits.append(timeout)
            now[0] += spent
            return {"exit": 0, "output": ""}
        for spent, left in ((0, 1800), (700, 1100), (1790, 60)):
            now = [0]
            with self.subTest(spent=spent), mock.patch.object(remote, "fetch_upstream", fetch), \
                    mock.patch.object(remote.time, "monotonic", lambda: now[0]):
                self.job(self.passed, self.passed, baseline=True)
            self.assertEqual(limits[-2:], [1800, left])

    def test_a_report_cut_off_by_the_time_limit_has_the_same_size_limit(self):
        for size, long in ((4999, False), (5000, True)):  # a line end is added
            timeout = subprocess.TimeoutExpired(["validate"], 1200, output=b"x" * size)
            with self.subTest(size=size), mock.patch.object(remote, "REPORT", 5000):
                result = self.job(self.fetched, timeout)
            self.assertEqual(result.get("error"), "the validator's report is too long (5001 characters)" if long else None)
            self.assertEqual("xxxx" in str(result), not long)

    def test_a_bad_path_in_main_is_not_a_refusal_of_the_pull_request(self):
        with mock.patch.object(tarfile.TarFile, "extractall", side_effect=[None, None, OSError(errno.ENOTDIR, "x")]):
            result = self.job(self.fetched, self.passed, baseline=True)
        self.assertIn("main's data could not be taken", result["notes"][0])
        self.assertEqual(dc.scoped_verdict(self.plan, result)[0], "success")

    def test_a_full_disk_or_an_error_in_the_tools_tree_is_retryable(self):
        def inside(number):
            def cannot_write(dest, **kwargs):
                raise OSError(number, "cannot write", str(Path(dest, "modules/m/1/a")))
            return cannot_write
        for errors in ([OSError(errno.ENOSPC, "x", "/private/path")], [None, OSError(errno.EISDIR, "x")],
                       [OSError(errno.ENOTDIR, "x", "/private/path")], inside(errno.ENOSPC), inside(errno.EACCES)):
            with self.subTest(errors=errors), mock.patch.object(tarfile.TarFile, "extractall", side_effect=errors):
                result = self.job()
                self.assertNotIn("/private/path", result["error"])
                self.assertEqual(dc.scoped_verdict(self.plan, result)[0], "error")

    def test_validator_timeout_keeps_partial_output_and_cannot_pass(self):
        for output in (None, b"unfinished \xff", self.passed.stdout):
            with self.subTest(output=output):
                timeout = subprocess.TimeoutExpired(["validate"], 1200, output=output)
                result = self.job(self.fetched, timeout, self.fetched, self.passed, baseline=True)
                run, = result["runs"]
                self.assertNotEqual(run["exit"], 0)
                self.assertTrue(run["output"].startswith((output or b"").decode(errors="replace")))
                state, _, _, _, lines = dc.scoped_verdict(self.plan, result)
                self.assertEqual(state, "failure")
                self.assertIn("the validator did not finish", "\n".join(lines))
                self.assertIn("Time limit of 1200 seconds reached", "\n".join(lines))
                self.assertEqual(dc.verdict(self.plan, result)[0], "error")  # main is checked again
                self.assertEqual(dc.verdict(self.owner, result)[0], "failure")

    def test_main_counts_as_failing_by_its_exit_or_its_summary(self):
        """Without a summary there is nothing to compare with, whatever the exit."""
        failed = "  FAIL m: bad\nFAILED — 1 problem\n".encode()
        for code, output, expected, says in (
                (0, failed, ("pending", "success"), "main is failing"),
                (0, "FAILED — 1 problem\n".encode(), ("failure", "success"), "main is failing"),
                (1, self.passed.stdout, ("failure", "success"), "main is failing"),
                (1, b"  FAIL m: bad\npanic", ("error", "success"), "did not finish"),
                (0, b"partial", ("error", "success"), "did not finish")):
            for run, want in zip((subprocess.CompletedProcess([], 1, failed), self.passed), expected):
                with self.subTest(main=(code, output), merged=run.returncode):
                    main = subprocess.CompletedProcess([], code, output)
                    result = self.job(self.fetched, run, self.fetched, main, baseline=True)
                    state, desc, notes, _, _ = dc.scoped_verdict(self.plan, result)
                    self.assertEqual(state, want)
                    self.assertIn(says, " ".join([desc] + notes))

    def test_a_timeout_on_main_leaves_no_comparison_for_a_failing_run(self):
        failed = subprocess.CompletedProcess([], 1, "  FAIL m: bad\nFAILED — 1 problem\n".encode())
        cut = subprocess.TimeoutExpired(["validate"], 1200, output=b"  FAIL m: bad\n")
        timeout = subprocess.TimeoutExpired(["validate"], 1200, output=self.passed.stdout)
        for run, timeout, expected in ((failed, timeout, "error"), (self.passed, timeout, "success"),
                                       (failed, cut, "error"), (self.passed, cut, "success")):
            result = self.job(self.fetched, run, self.fetched, timeout, baseline=True)
            state, desc, notes, blocks, _ = dc.scoped_verdict(self.plan, result)
            self.assertEqual(state, expected)
            self.assertIn("timed out on main's own data", " ".join([desc] + notes))
            self.assertNotIn("main is failing", desc)
            self.assertIn("Time limit of 1200 seconds reached", blocks[1][1])

    def test_both_timeouts_keep_both_partial_logs_out_of_the_status(self):
        merged = subprocess.TimeoutExpired(["validate"], 1200, output=b"partial merged log")
        main = subprocess.TimeoutExpired(["validate"], 1200, output=b"partial main log")
        result = self.job(self.fetched, merged, self.fetched, main, baseline=True)
        state, desc, _, blocks, _ = dc.scoped_verdict(self.plan, result)
        self.assertEqual((state, desc), ("error", "the validator timed out on both the merged data and main's own data"))
        self.assertEqual([text for _, text in blocks], [
            "partial merged log\nTime limit of 1200 seconds reached\n",
            "partial main log\nTime limit of 1200 seconds reached\n",
        ])

    def test_only_completed_checks_can_disagree_with_the_owners_tools(self):
        for output in (None, self.passed.stdout):
            timeout = subprocess.TimeoutExpired(["validate"], 1200, output=output)
            for first, other, expected, who in ((self.passed, timeout, "success", "main's validator"),
                                                (timeout, self.passed, "failure", "this pull request's validator"),
                                                (timeout, timeout, "failure", "both validators")):
                with self.subTest(output=output, who=who):
                    result = self.job(self.fetched, first, other, compare=True)
                    state, _, notes, blocks = dc.verdict(self.owner, result)
                    self.assertEqual(state, expected)
                    self.assertIn("because %s timed out" % who, " ".join(notes))
                    self.assertNotIn("disagree", " ".join(notes))
                    self.assertIn("Time limit of 1200 seconds reached", "".join(text for _, text in blocks))
        for code in (-9, 0):
            silent = subprocess.CompletedProcess([], code, b"partial")
            for first, other, expected in ((self.passed, silent, "success"), (silent, self.passed, "failure")):
                with self.subTest(code=code, expected=expected):
                    result = self.job(self.fetched, first, other, compare=True)
                    state, _, notes, _ = dc.verdict(self.owner, result)
                    self.assertEqual(state, expected)
                    self.assertIn("no summary", " ".join(notes))
                    self.assertNotIn("disagree", " ".join(notes))
        for code in (1, 0):
            failed = subprocess.CompletedProcess([], code, "FAILED — 1 problem\n".encode())
            result = self.job(self.fetched, self.passed, failed, compare=True)
            state, _, notes, _ = dc.verdict(self.owner, result)
            self.assertEqual(state, "success")
            self.assertIn("tools disagree", " ".join(notes))

    def test_a_timeout_after_a_summary_still_names_the_time_limit(self):
        partial = "FAILED — 1 problem\n".encode()
        timeout = subprocess.TimeoutExpired(["validate"], 1200, output=partial)
        result = self.job(self.fetched, timeout)
        state, desc, _, blocks = dc.verdict(self.owner, result)
        self.assertEqual(state, "failure")
        self.assertIn("timed out", desc)
        self.assertNotIn("1 problem", desc)
        self.assertIn(partial.decode(), blocks[0][1])

    def test_a_signal_after_a_summary_does_not_establish_disagreement(self):
        killed = subprocess.CompletedProcess([], -9, self.passed.stdout)
        for first, other, expected in ((self.passed, killed, "success"), (killed, self.passed, "failure")):
            result = self.job(self.fetched, first, other, compare=True)
            state, _, notes, _ = dc.verdict(self.owner, result)
            self.assertEqual(state, expected)
            self.assertIn("did not finish", " ".join(notes))
            self.assertNotIn("disagree", " ".join(notes))
        self.assertEqual(dc.verdict(self.plan, self.job(self.fetched, killed))[0], "error")  # main is checked again
        result = self.job(self.fetched, self.passed, self.fetched, killed, baseline=True)
        state, desc, notes, _, _ = dc.scoped_verdict(self.plan, result)
        self.assertEqual(state, "success")
        self.assertNotIn("main is failing", desc)
        self.assertIn("did not finish", " ".join(notes))

    def test_direct_success_needs_both_the_pass_summary_and_a_clean_exit(self):
        for code, output, says in ((0, b"partial", "FAILED: validator returned no summary"),
                                   (0, "FAILED — 1 problem\n".encode(), "FAILED: 1 problem(s)"),
                                   (1, self.passed.stdout, "FAILED (exit 1)")):
            run = subprocess.CompletedProcess([], code, output)
            for plan in (self.plan, self.owner):
                with self.subTest(code=code, output=output, trust=plan["trust"]):
                    result = self.job(self.fetched, run)
                    state, desc, _, blocks = dc.verdict(plan, result)
                    self.assertEqual(state, "failure")
                    self.assertIn(says, desc)
                    self.assertIn(output.decode(), blocks[0][1])

    def test_direct_pass_cannot_overrule_failures_in_the_same_report(self):
        for run in (self.contradictory,
                    subprocess.CompletedProcess([], 0, b"  FAIL m: bad metadata\n" + self.passed.stdout),
                    subprocess.CompletedProcess([], 0, b"  unacknowledged m@1 cap-net\n" + self.passed.stdout),
                    subprocess.CompletedProcess([], 0, b"FAILED - 1 unallowlisted finding(s)\n" + self.passed.stdout)):
            result = self.job(self.fetched, run)
            for plan in (self.plan, self.owner):
                with self.subTest(output=run.stdout, trust=plan["trust"]):
                    state, desc, _, blocks = dc.verdict(plan, result)
                    self.assertEqual(state, "failure")
                    self.assertIn("reported failures", desc)
                    self.assertNotIn("exit 0", desc)
                    self.assertEqual(blocks[0][1], run.stdout.decode())

    def test_an_inconsistent_pass_prevents_a_tools_comparison(self):
        for first, other, expected, who in (
            (self.passed, self.contradictory, "success", "main's validator"),
            (self.contradictory, self.passed, "failure", "this pull request's validator"),
            (self.contradictory, self.contradictory, "failure", "both validators"),
        ):
            with self.subTest(who=who):
                result = self.job(self.fetched, first, other, compare=True)
                state, _, notes, blocks = dc.verdict(self.owner, result)
                self.assertEqual(state, expected)
                self.assertIn(who + " reported failures", " ".join(notes))
                self.assertNotIn("disagree", " ".join(notes))
                self.assertEqual([text for _, text in blocks], [first.stdout.decode(), other.stdout.decode()])

    def test_a_contradictory_pass_still_needs_a_completed_baseline(self):
        timeout = subprocess.TimeoutExpired(["validate"], 1200, output=self.passed.stdout)
        for merged, main, expected in ((self.contradictory, self.contradictory, "pending"),
                                       (self.passed, self.contradictory, "success"),
                                       (self.contradictory, self.passed, "failure"),
                                       (self.contradictory, timeout, "error")):
            with self.subTest(expected=expected):
                result = self.job(self.fetched, merged, self.fetched, main, baseline=True)
                state, desc, _, _, _ = dc.scoped_verdict(self.plan, result)
                self.assertEqual(state, expected)
                if expected == "error":
                    self.assertIn("timed out on main's own data", desc)
                elif expected in ("pending", "success"):
                    self.assertIn("main is failing", desc)

    def test_a_partial_pass_with_failures_still_reports_the_interruption(self):
        for interruption, reason in (
            (subprocess.TimeoutExpired(["validate"], 1200, output=self.contradictory.stdout), "timed out"),
            (subprocess.CompletedProcess([], -9, self.contradictory.stdout), "signal"),
        ):
            result = self.job(self.fetched, interruption, self.passed, compare=True)
            state, desc, notes, _ = dc.verdict(self.owner, result)
            self.assertEqual(state, "failure")
            self.assertIn(reason, desc)
            self.assertIn(reason, " ".join(notes))
            self.assertNotIn("disagree", " ".join(notes))

    def test_direct_success_can_include_allowed_findings_and_stale_notes(self):
        clean = subprocess.CompletedProcess([], 0, (
            b"malicious-code scan (see SECURITY.md)\nscan m@1: caps=net unconfined=0 partial=0\n"
            b"  allowed m@1 cap-net\n  note stale allowlist entry old@1 binary:FAILED - 1\n"
            b"PASS - 1 allowlisted finding(s), no unallowlisted finding\n" + self.passed.stdout))
        result = self.job(self.fetched, clean, self.passed, compare=True)
        state, _, notes, _ = dc.verdict(self.owner, result)
        self.assertEqual(state, "success")
        self.assertEqual(notes, [])

    def test_a_fetch_timeout_is_no_verdict(self):
        partial = b"ok   m@1: done\nFAIL n@1: missing tag"
        timeout = subprocess.TimeoutExpired(["fetch"], 1800, output=partial)
        result = self.job(timeout, baseline=True)  # nothing runs after it
        self.assertEqual(result["fetch_upstream"]["output"], "FAIL n@1: missing tag\nTime limit of 1800 seconds reached")
        for verdict in (dc.scoped_verdict, dc.verdict):
            state, desc, _, blocks = verdict(self.plan, result)[:4]
            self.assertEqual((state, desc), ("error", dc.FETCH_TIMEOUT))
            self.assertIn("Time limit of 1800 seconds reached", str(blocks))
        # On main's data it matters only if there is something to compare. What main fails is not known either way.
        missing = subprocess.CompletedProcess([], 1, b"FAIL x@1: missing tag\n")
        for fetched, merged, main, want in ((self.fetched, self.passed, self.passed, "success"),
                                            (self.fetched, self.passed, self.failed, "success"),
                                            (self.fetched, self.failed, self.passed, "error"),
                                            (self.fetched, self.contradictory, self.passed, "error"),
                                            (missing, self.passed, self.passed, "error")):
            result = self.job(fetched, merged, timeout, main, baseline=True)
            plan = dict(self.plan, mains=None)
            state, desc, notes = dc.scoped_verdict(plan, result)[:3]
            self.assertFalse(plan["mains"])  # so the error counts, and the tries come to an end
            self.assertEqual(state, want)
            self.assertNotIn("main is failing", desc)
            self.assertEqual("exceeded its time limit on main's own data" in " ".join(notes), want == "success")

    def test_a_timeout_outside_the_data_checks_is_retryable(self):
        timeout = subprocess.TimeoutExpired(["/private/command"], 1800)
        for result in (self.job(build_error=timeout), self.job(self.fetched, self.passed, timeout, differential=True)):
            self.assertNotIn("/private/command", result["error"])
            self.assertEqual(dc.verdict(self.plan, result)[0], "error")


if __name__ == "__main__":
    unittest.main()
