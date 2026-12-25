"""Synthetic data only. Exercise comment generation without git, a box or GitHub."""

import json
import os
import re
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.dont_write_bytecode = True

import droplet_check as dc  # noqa: E402
from test_droplet_check import live  # noqa: E402


def plan(**extra):
    return dict({"trust": "fork", "sha": "1" * 40, "tools_sha": "2" * 40, "tools_label": "main's",
                 "merge": True, "notes": []}, **extra)


def result(**extra):
    return dict({"builds": {"tools": {"ok": True}}, "runs": [{"exit": 0, "output": "PASS — 1 check\n"}]}, **extra)


def report(p, r):
    return dc.comment_body(p, *dc.scoped_verdict(p, r))


class InconsistentReports(unittest.TestCase):
    def judge(self, merged, main, exit=1, main_exit=1):
        r = result(runs=[{"exit": exit, "output": merged}], baseline={"exit": main_exit, "output": main})
        state, _, _, _, sections = dc.scoped_verdict(plan(), r)
        return state, "\n".join(sections)

    def test_equal_shortfalls_do_not_excuse_different_contradictions(self):
        a, b = ("  FAIL %s@1: no source.json\n" % m for m in "ab")
        main = a + b + "FAILED — 1 problem\n"
        merged = b + "PASS — 1 check\n"
        state, text = self.judge(merged, main, exit=0)
        self.assertEqual(state, "failure")
        self.assertIn("counted 0 failure(s) in the entries", text)
        scan = "  ok   registry: fine\nmalicious-code scan\n"
        main = scan + a + b + "FAILED - 1 finding\nFAILED — 1 problem\n"
        merged = scan + b + "PASS - 0 findings\nPASS — 1 check\n"
        self.assertEqual(self.judge(merged, main, exit=0)[0], "failure")

    def test_same_contradictory_pass_is_not_a_success(self):
        broken = "  FAIL b@1: no source.json\nPASS — 1 check\n"
        state, text = self.judge(broken, broken, exit=0, main_exit=0)
        self.assertEqual(state, "pending")
        self.assertIn("#### main is failing", text)
        self.assertEqual(self.judge("PASS — 1 check\n", broken, exit=0, main_exit=0)[0], "success")

    def test_a_scan_that_says_it_failed_is_believed(self):
        for scan in ("FAILED - 1 unallowlisted finding(s)\n", "FAILED - 0 unallowlisted finding(s)\n",
                     "malicious-code scan\nFAILED - 0 unallowlisted finding(s)\n"):
            with self.subTest(scan=scan):
                text = scan + "PASS — 3 checks\n"
                self.assertEqual(self.judge(text, "PASS — 3 checks\n", exit=0, main_exit=0)[0], "failure")
                self.assertNotEqual(self.judge(text, text, exit=0, main_exit=0)[0], "success")
        line = "  FAIL m@1: no source.json\n"
        text = line + "FAILED - 2 unallowlisted finding(s)\nPASS — 3 checks\n"
        self.assertEqual(self.judge(text, line + "FAILED — 1 problem(s)\n", exit=0)[0], "failure")

    def test_repairing_a_separate_failure_does_not_claim_an_unread_line(self):
        unknown = "  BLOCKED m@1: unknown failure\n"
        main = "  FAIL a@1: no source.json\n  info extra detail\n" + unknown + "FAILED — 2 problems\n"
        self.assertEqual(self.judge(unknown + "FAILED — 1 problem\n", main)[0], "pending")

    def test_unknown_failures_keep_their_own_continuations(self):
        def blocked(name, value):
            return ("  BLOCKED %s@1: integrity mismatch\n" % name
                    + " " * 11 + "recorded sha256-original\n"
                    + " " * 11 + "actual sha256-" + value + "\n")

        a, b = blocked("m", "a"), blocked("n", "b")
        for summary in ("FAILED — 1 problem\n", "PASS — 1 check\n"):
            with self.subTest(summary=summary):
                state, text = self.judge(blocked("m", "b") + summary, a + summary)
                self.assertEqual(state, "failure")
                self.assertIn("actual sha256-b", text)
        summary = "FAILED — 2 problems\n"
        self.assertEqual(self.judge(b + a + summary, a + b + summary)[0], "pending")
        swapped = blocked("m", "b") + blocked("n", "a")
        self.assertEqual(self.judge(swapped + summary, a + b + summary)[0], "failure")

    def test_a_line_that_only_starts_like_a_usual_one_is_compared(self):
        for start in ("FAILED - ", "FAILED — ", "PASS - ", "PASS — ", "scan ", "malicious-code scan "):
            with self.subTest(start=start):
                main, merged = (start + "missing %s\nFAILED — 1 problem\n" % x for x in ("alpha", "beta"))
                state, text = self.judge(merged, main)
                self.assertEqual(state, "failure")
                self.assertIn("it does not know " + dc.code(start + "missing beta"), text)
                self.assertEqual(self.judge(merged, merged)[0], "pending")

    def test_the_usual_lines_of_another_run_are_no_difference(self):
        def printed(n):
            return ("  ok   m: metadata lists %d version(s)\n\nmalicious-code scan (see SECURITY.md)\n"
                    "scan m@%d: caps=io unconfined=0 partial=0\n  allowed m@%d cap-io\n"
                    "  note stale allowlist entry m@%d cap-net\n\n"
                    "PASS - %d allowlisted finding(s), no unallowlisted finding\n"
                    "  BLOCKED m@1: unknown failure\n\nFAILED — 1 problem(s)\n") % ((n,) * 5)
        self.assertEqual(self.judge(printed(2), printed(1))[0], "pending")


class Delimiters(unittest.TestCase):
    def test_the_reader_honours_both_gfm_limits(self):
        ticks = "`" * 81
        self.assertIn("@reader", live("item " + ticks + " @reader " + ticks))
        ticks = "`" * 255
        self.assertIn("@reader", live(ticks + "`text\n" + ticks + "\n@reader"))

    def test_code_and_logs_keep_their_delimiters(self):
        for n in (79, 80, 81, 159, 160, 254, 255, 256, 300):
            with self.subTest(n=n):
                ticks = "`" * n
                span = dc.code(ticks + " @reader")
                self.assertNotRegex(span, r"`{81}")
                self.assertNotIn("@reader", live("item " + span))
                log = "first\n" + ticks + "\n@reader\nlast"
                body = dc.comment_body(plan(), "failure", "test", [span], [("log", log)])
                self.assertIn("@reader", body)
                self.assertNotIn("@reader", live(body))
                self.assertIn("</details>", live(body))

    def test_only_backticks_in_a_row_are_written_out(self):
        self.assertEqual(dc.printable("`x" * 200), "`x" * 200)
        self.assertEqual(dc.printable("`" * 160 + "x" + "`" * 79), ("`" * 79 + r"\u0060") * 2 + "x" + "`" * 79)

    def test_json_entries_round_trip(self):
        for n in (79, 80, 255, 600):
            text = "a\\\\b\\" + "`" * n + "@reader"
            stub, left = dc.allowlist_stub(text, [(text, text)])
            self.assertEqual(left, 0)
            self.assertLessEqual(len(dc.fence(stub)), 255)
            self.assertEqual(json.loads(stub), {"module": text, "version": text, "finding": text, "reason": ""})


class ReportLimits(unittest.TestCase):
    def test_log_and_span_escaping_only_see_the_visible_part(self):
        # A little over the two limits suffices to detect formatting the entire input.
        raw = "first" + "x" * dc.BLOCK + "last\n"
        with mock.patch.object(dc, "escaped", wraps=dc.escaped) as shown:
            body = dc.comment_body(plan(), "failure", "test", [], [("log", raw)])
            self.assertGreater(len(shown.call_args_list), 0)
            for args, _ in shown.call_args_list:
                self.assertLessEqual(len(args[0]), dc.BLOCK)
        self.assertIn("first", body)
        self.assertIn("[... 9 characters cut ...]", body)
        self.assertIn("last\n```", body)
        with mock.patch.object(dc, "escaped", wraps=dc.escaped) as shown:
            span = dc.code("`" + "x" * 500, 12)
            self.assertGreater(len(shown.call_args_list), 0)
            for args, _ in shown.call_args_list:
                self.assertLessEqual(len(args[0]), 13)
        self.assertEqual(span, "`` `" + "x" * 11 + "… ``")

    def test_what_is_cut_is_counted_in_the_characters_of_the_log(self):
        def cut(log, limit=dc.BLOCK):
            """What is shown of the log's start and end, read back, and how much it says is missing between them."""
            head, n, tail = re.fullmatch(r"(.*)\n\[\.{3} (\d+) characters cut \.{3}\]\n(.*)", dc.clip(log, limit),
                                         re.S).groups()
            for part in (head, tail):
                self.assertLessEqual(len(part), limit - limit // 2)
                self.assertNotIn("`" * 80, part)
                self.assertTrue(all(c.isprintable() or c in "\n\t" for c in part))
            return [x.encode("latin-1", "backslashreplace").decode("unicode_escape") for x in (head, tail)] + [int(n)]

        self.assertEqual(cut("\x01" * 10000), ["\x01" * 2500, "\x01" * 2500, 5000])
        for log in ("\x01" * 5001, "x" * 19999 + "\u202e", "\u202e" + "x" * 19999, "`" * 20000, "`" * 90000,
                    "é\n\t" * 9000, "\U000e0001" * 2001, "x" * 9999 + "`\x01" * 12000 + "\u2028" * 9999):
            with self.subTest(start=log[:3], length=len(log)):
                head, tail, n = cut(log)
                self.assertGreater(n, 0)
                self.assertEqual(log, head + log[len(head):len(head) + n] + tail)
        self.assertEqual([dc.clip(log, 4) for log in ("", "\n", "abcd\n\n", "\x01")], ["", "", "abcd", "\\x01"])
        self.assertEqual(cut("abcde\n", 4), ["ab", "de", 1])
        self.assertEqual(cut("\x01", 3), ["", "", 1])

    def test_log_limit_survives_escaping_at_both_ends(self):
        log = "first\n" + "\u202e" * (dc.BLOCK // 2) + "\n" + "`" * dc.BLOCK + "\n@reader\nlast\n"
        body = dc.comment_body(plan(), "failure", "test", [], [("log", log)])
        self.assertNotIn("\u202e", body)
        self.assertIn("first\n", body)
        self.assertIn("\n@reader\nlast\n", body)
        self.assertNotIn("@reader", live(body))
        self.assertIn("</details>", live(body))
        self.assertLess(len(body), dc.BLOCK + 2000)

    def test_a_missing_result_reaches_both_verdicts(self):
        for verdict in (dc.verdict, dc.scoped_verdict):
            self.assertEqual(verdict(plan(), dc.address_free(None))[:2], ("error", dc.UNREACHABLE))

    def test_rejected_folders_distinguish_a_line_break_from_a_backslash(self):
        names = ["a\nb/1", r"a\nb/1"]
        head = {"modules/%s/source.json" % name: b"{}" for name in names}
        files, info = dc.merge_data({}, head, {}, sorted(head))
        self.assertEqual(files, {})
        self.assertEqual(len(set(info["problems"])), 2)
        for name, problem in zip(names, info["problems"]):
            self.assertIn(dc.code(json.dumps(name)), problem)
            self.assertNotIn("\n", problem)

    def merge(self, additions, owner=False):
        def tree(names):
            return {dc.ALLOWLIST: json.dumps({"bcr_modules": names, "entries": []}).encode()}
        main = tree(["platforms"])
        head = tree(["platforms"] + additions)
        files, info = dc.merge_data(main, head, main, [dc.ALLOWLIST], owner=owner)
        return json.loads(files[dc.ALLOWLIST])["bcr_modules"], info

    def test_every_name_applied_is_shown_in_full_even_with_long_notes(self):
        requested = ["m%02d" % i + "x" * 157 for i in range(50)]
        names, info = self.merge(requested[::-1] + ["platforms", requested[-1]], owner=True)
        self.assertEqual(names, ["platforms"] + requested)
        self.assertEqual(info["problems"], [])
        flood = [dc.code("📁" * 300)] * 50
        info["notes"] += flood
        info["conflicts"] = ["modules/m/metadata.json"]
        p = plan(merge_info=info, notes=flood, conflicted_files=["tools/file"])
        body = report(p, result(notes=flood, live_hooks=1))
        self.assertLessEqual(len(body.encode()), dc.COMMENT)
        self.assertIn(", ".join("`" + n + "`" for n in requested), body)
        self.assertIn("confirm each is needed", body)
        self.assertIn("git hook(s)", body)
        self.assertIn("conflicts with main (`tools/file`)", body)
        self.assertIn("`modules/m/metadata.json`", body)
        self.assertEqual(len(re.findall(r"^- and \d+ more$", body, re.M)), 3)

    def test_a_limit_refuses_the_whole_batch(self):
        for owner in (False, True):
            for additions in (["m%d" % i for i in range(51)], ["ok", "x" * 161], ["ok", "📁" * 14]):
                with self.subTest(owner=owner, additions=additions):
                    names, info = self.merge(additions, owner)
                    self.assertEqual(names, ["platforms"])
                    self.assertEqual(info["notes"], [])
                    body = report(plan(merge_info=info), result())
                    self.assertIn("FAILED", body)
                    self.assertIn("None of these additions were applied", body)

    def test_escaped_bcr_names_remain_distinguishable(self):
        values = ["line\nbreak", r"line\nbreak", " spaced ", "`", ""]
        for owner in (False, True):
            names, info = self.merge(values, owner)
            self.assertEqual(names, ["platforms"] + (sorted(values) if owner else []))
            body = report(plan(merge_info=info), result())
            for name in values:
                self.assertIn("`" + json.dumps(name).replace("`", r"\u0060") + "`", body)

    def test_run_and_file_diagnostics_survive_both_lists_of_problems(self):
        info = {"problems": ["merge problem " + "x" * 240] * 100, "notes": [], "touched": [], "conflicts": []}
        p = plan(merge_info=info, nonplain="The data paths hold entries that are not plain files.")
        output = ("  FAIL unknown " + "x" * 240 + "\n") * 100 + "stopped early"
        r = result(runs=[{"exit": 2, "output": output}], fetch_upstream={"exit": 2, "output": "unfinished"})
        body = report(p, r)
        for text in (p["nonplain"], "the validator did not finish", "fetch_upstream.py did not finish"):
            self.assertLess(body.index(text), body.index("- and "))
        self.assertIn("**Problems** (203): ", body)
        # Both lists are cut, each in its own place.
        self.assertRegex(body, r"(?s)- a failing line.*\n- and \d+ more\n- merge problem x.*\n- and \d+ more\n")
        refused = report(p, {"refused": "box refused the data"})
        self.assertIn(p["nonplain"], refused)
        self.assertIn("`box refused the data`", refused)

    def test_what_is_not_applied_is_listed_whatever_the_data_prints(self):
        said = "It changes `bazel_registry.json`, which only a maintainer may change; that was not applied."
        info = {"problems": [said], "notes": [], "touched": ["m"], "conflicts": []}
        output = ("  unacknowledged " + "\u4e00" * 300 + "\n") * 200 + "FAILED — 200 problem(s)\n"
        body = report(plan(merge_info=info), result(runs=[{"exit": 1, "output": output}]))
        self.assertIn("\n- " + said + "\n", body)
        only = report(plan(merge_info=info), result())
        self.assertIn("**Problems** (1): ", only)
        self.assertIn("\n- " + said + "\n", only)

    def test_entries_to_paste_are_left_out_whole(self):
        found = [("1", "cap-%04d" % n) for n in range(600)]
        stub, left = dc.allowlist_stub("m", found)
        shown = json.loads("[" + stub + "]")
        self.assertEqual([e["finding"] for e in shown], [f for _, f in found[:600 - left]])
        self.assertTrue(0 < left < 600 and len(stub.encode()) <= dc.BLOCK)
        # A long name of wide characters, or of ones that are written out, is not built first to be cut after.
        for c in ("\u4e00", "\x01"):
            with mock.patch.object(dc.json, "dumps", side_effect=AssertionError("built it")):
                self.assertEqual(dc.allowlist_stub("m", [("1", "hatch-axiom:" + c * dc.BLOCK)]), ("", 1))
        self.assertEqual(dc.allowlist_stub("m", [("1", "hatch-axiom:" + "\u4e00" * (dc.BLOCK // 4))])[1], 1)
        run = "malicious-code scan\n" + "".join("  unacknowledged m@1 %s\n" % f for _, f in found)
        run += "FAILED - 600 unallowlisted finding(s)\nFAILED — 1 problem(s)\n"
        body = report(plan(), result(runs=[{"exit": 1, "output": run}]))
        self.assertIn("\n%d more entries are too long to show here.\n" % left, body)
        self.assertNotIn("its end is missing", body)
        run = "malicious-code scan\n  unacknowledged m@1 hatch-axiom:" + "x" * dc.BLOCK
        run += "\nFAILED - 1 unallowlisted finding(s)\nFAILED — 1 problem(s)\n"
        body = report(plan(), result(runs=[{"exit": 1, "output": run}]))
        self.assertIn("\n1 more entry is too long to show here.\n", body)
        self.assertNotIn("Entries to add", body)

    def test_differential_and_hooks_precede_remote_notes_in_both_reports(self):
        r = result(notes=["remote note " + "x" * 300] * 100,
                   differential={"exit": 1, "output": "disagreement"}, live_hooks=2)
        for merge in (False, True):
            p = plan(merge=merge, trust="owner", differential=True)
            verdict = dc.scoped_verdict if merge else dc.verdict
            body = dc.comment_body(p, *verdict(p, r))
            for text in ("git hook(s)", "Python port in tools/ci disagrees"):
                self.assertLess(body.index(text), body.index("remote note"))
            self.assertRegex(body, r"- and \d+ more\n")

    def test_accepted_disclosures_have_their_own_limit(self):
        _, info = self.merge(["rules_java"])
        info["accepted"] = ["It accepts " + dc.code("x" * 300)] * 300
        p = plan(merge_info=info, nonplain="The data paths hold a symlink.")
        body = report(p, result(notes=["remote note"]))
        self.assertIn("`rules_java`", body)
        self.assertIn("It accepts ", body)
        self.assertRegex(body, r"- and \d+ more\n")
        self.assertIn("`remote note`", body)
        self.assertIn(p["nonplain"], body)

    def test_wide_paths_leave_both_service_warnings_visible(self):
        paths = ["tools/ci/%02d/" % i + "📁" * 110 for i in range(30)]
        p = dc.plan_pr({"head": {"sha": "1" * 40}}, paths, "2" * 40, "k", "k2")
        p["notes"] += [dc.code("x" * 300)] * 100
        body = report(p, result())
        self.assertIn("Those changes were **not run**", body)
        self.assertIn("It changes 30 files outside", body)
        self.assertIn("The checks on GitHub ran", body)


if __name__ == "__main__":
    unittest.main()
