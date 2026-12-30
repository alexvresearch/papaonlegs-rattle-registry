"""Synthetic registry data and validator reports. No repositories, boxes or network."""
import json
from pathlib import Path
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import droplet_check as dc  # noqa: E402


def data(**fields):
    return json.dumps(fields).encode()


class Attribution(unittest.TestCase):
    meta = "modules/zeta/metadata.json"
    src = "modules/zeta/1/source.json"
    homepage = "https://github.com/o/zeta"
    pin = {"mirror": True, "mirror_pin": "a" * 40}
    entry = dict(module="zeta", version="1", finding="provenance-unavailable", reason="The pinned commit was removed")
    fetch = "FAIL zeta@1: " + "a" * 40 + " is on no branch or tag of o/zeta\n"
    finding = "  unacknowledged zeta@1 provenance-unavailable\n"

    def setUp(self):
        self.main = {self.meta: data(versions=["1"], homepage=self.homepage), self.src: b"{}",
                     dc.CATALOG: data(modules={"zeta": self.pin}), dc.ALLOWLIST: data(entries=[])}

    def merge(self, changes, owner=True, base=None):
        base = self.main if base is None else base
        return dc.merge_data(self.main, {**base, **changes}, base, list(changes), owner=owner)

    @staticmethod
    def report(fetch="", finding="", problem=""):
        scan = "FAILED - 1 unallowlisted finding(s)" if finding else "PASS - 0 unallowlisted finding(s)"
        n = int(bool(problem)) + int(bool(finding))
        summary = "FAILED — %d problem(s)" % n if n else "PASS — 1 check"
        text = "  ok   registry: fine\n" + problem + "malicious-code scan\n" + finding + scan + "\n" + summary + "\n"
        return dict(output=text, exit=int(bool(n)), fetch_upstream=dict(output=fetch, exit=int(bool(fetch))))

    def judge(self, info, merged, baseline):
        plan = dict(notes=[], tools_label="main's", merge_info=info)
        result = dict(builds={"tools": {"ok": True}}, runs=[merged], baseline=baseline, fetch_upstream=merged["fetch_upstream"])
        return dc.scoped_verdict(plan, result)[0]

    def test_versions_use_sets_of_strings(self):
        # Catch a quadratic list search without a timing threshold or a large input.
        class Versions(list):
            def __contains__(self, value):
                raise AssertionError("searched the whole versions list")

        def read(raw):
            if raw is None:
                return None
            return dict(versions=Versions(json.loads(raw)))

        with mock.patch.object(dc, "_json", read):
            before = {self.meta: b'["1", "1", "2", {}, []]'}
            after = {self.meta: b'["2", "3", "2", null]'}
            self.assertEqual(dc.versions_changed(before, after), {"zeta": ["1", "3"]})

    def test_deep_metadata_keeps_its_bytes_without_ending_the_local_check(self):
        depth = sys.getrecursionlimit() + 100
        raw = b'{"versions":["1"],"maintainers":' + b"[" * depth + b"]" * depth + b"}"
        with self.assertRaisesRegex(ValueError, "nested too deep"):
            dc._json(raw)
        files, info = self.merge({self.meta: raw}, owner=False)
        self.assertEqual(files[self.meta], raw)
        self.assertEqual(info["changed"], {"zeta": [None]})
        self.assertEqual(info["upstream_changed"], {"zeta": [None]})

    def test_each_refusal_reason_is_compared_with_main(self):
        def refusal(*reasons):
            run = self.report()
            run["fetch_upstream"] = dict(exit=None, output="refused to run fetch_upstream.py:\n" + "\n".join(reasons))
            return run

        a = "a: homepage 'https://github.com/../a' names a path outside the clone cache"
        c = "c: homepage 'https://github.com/c/.' names a path outside the clone cache"
        _, info = self.merge({})
        both = refusal(a, c)
        self.assertEqual(self.judge(info, refusal(a), both), "success")
        self.assertEqual(self.judge(info, refusal(c, a), both), "success")
        self.assertEqual(self.judge(info, both, refusal(c)), "failure")
        self.assertEqual(self.judge(info, refusal(a, a, c), both), "failure")
        self.assertEqual(self.judge(info, both, self.report()), "failure")
        log = refusal("FAIL" + a, c)["fetch_upstream"]["output"]
        items = dc.run_items(dict(self.report(), upstream=log, upstream_exit=None))
        self.assertEqual([i["type"] for i in items], ["run", "run"])
        self.assertIn(dc.code("FAIL" + a), items[0]["text"])
        self.assertIn(dc.code(c), items[1]["text"])

    def test_progress_lines_do_not_identify_a_fetch_termination(self):
        def stopped(status, module):
            run = self.report()
            run["fetch_upstream"] = dict(exit=status, output="skip %s: homepage '' is not a GitHub repository" % module)
            return run
        _, info = self.merge({})
        self.assertEqual(self.judge(info, stopped(-9, "other"), stopped(-9, "old")), "success")
        self.assertEqual(self.judge(info, stopped(-9, "other"), stopped(1, "other")), "failure")
        # Only a shared validator failure makes the pull request wait for main.
        failed = dict(self.report(finding=self.finding), fetch_upstream=stopped(-9, "old")["fetch_upstream"])
        self.assertEqual(self.judge(info, failed, failed), "pending")

    def test_progress_flushed_after_a_traceback_cannot_hide_the_exception(self):
        def crash(why, progress):
            return self.report("Traceback (most recent call last):\nTypeError: " + why + "\n" + progress)

        _, info = self.merge({})
        skip = "skip zeta: no homepage\n"
        main = crash("a list", skip)
        self.assertEqual(self.judge(info, crash("an int", skip), main), "failure")
        self.assertEqual(self.judge(info, crash("a list", "ok   other@1: o/other\n"), main), "success")
        log = main["fetch_upstream"]["output"]
        items = dc.run_items(dict(main, upstream=log, upstream_exit=1))
        self.assertIn(dc.code("TypeError: a list"), items[0]["text"])

    def test_a_colon_does_not_shorten_a_listed_version(self):
        bad = "1.0.0: bad"
        self.main[self.meta] = data(versions=["1", bad], homepage=self.homepage)
        _, info = self.merge({self.meta: data(versions=["1", bad, "1.0.0"], homepage=self.homepage),
                              "modules/zeta/1.0.0/source.json": b"{}"})
        run = self.report(problem="  FAIL zeta@1.0.0: bad: listed in metadata.json but has no directory\n")
        self.assertEqual(self.judge(info, run, run), "pending")
        self.assertEqual(self.judge(dict(info, changed={"zeta": [bad]}), run, run), "failure")
        self.assertEqual(self.judge(info, self.report(problem="  FAIL zeta@1.0.0: no source.json\n"),
                                    self.report(problem="  FAIL zeta@1.0.0: no source.json\n")), "failure")

    def test_multiline_metadata_failures_keep_the_complete_version(self):
        def missing(version):
            return self.report(problem="  FAIL zeta@%s: listed in metadata.json but has no directory\n" % version)

        old = "9\nold"
        self.main[self.meta] = data(versions=["1", old], homepage=self.homepage)
        for new in ("9\nnew", "9\n\nmore: text\n           new"):
            with self.subTest(version=new):
                _, info = self.merge({self.meta: data(versions=["1", new], homepage=self.homepage)})
                self.assertEqual(self.judge(info, missing(new), missing(old)), "failure")
                item, = dc.run_items(missing(new))
                self.assertEqual((item["module"], item["version"]), ("zeta", new))
                self.assertEqual(self.judge(info, missing(new), missing(new)), "failure")
                self.assertEqual(self.judge(dict(info, changed={"zeta": ["9"]}), missing(new), missing(new)),
                                 "pending")

    def test_progress_lines_in_raw_versions_participate_in_the_comparison(self):
        for old, new in (("9\n  ok   old", "9\n  ok   new"), ("9\n  note old", "9\n  note new"),
                         ("9\n  ok   x\n  note  old", "9\n  ok   x\n  note   old"),
                         ("9\rname", "9\u2028name"), ("9\n           x ", "9\n           x  ")):
            with self.subTest(old=old, new=new):
                self.main[self.meta] = data(versions=["1", old], homepage=self.homepage)
                _, info = self.merge({self.meta: data(versions=["1", new], homepage=self.homepage)})
                first, second = (self.report(problem="  FAIL zeta@%s: listed in metadata.json but has no directory\n" % v)
                                 for v in (old, new))
                self.assertEqual(self.judge(info, second, first), "failure")
                self.assertEqual(self.judge(dict(info, changed={}), second, first), "failure")
                self.assertEqual(self.judge(dict(info, changed={}), second, second), "pending")
                self.assertEqual(dc.run_items(second)[0]["version"], new)

    def test_raw_version_is_still_about_its_module_when_the_homepage_changes(self):
        _, info = self.merge({self.meta: data(versions=["1"], homepage=self.homepage + "2")})
        self.assertEqual(info["changed"], {"zeta": [None]})
        for suffix in (": listed in metadata.json but has no directory",
                       ": mirror_patch in site/catalog.json names a version metadata.json does not list"):
            for version in ("1 bad", " 1 bad ", "1 bad: part", "1\tbad", "1\n  ok   other: fine\n  note x"):
                with self.subTest(version=version, suffix=suffix):
                    run = self.report(problem="  FAIL zeta@" + version + suffix + "\n")
                    self.assertEqual(self.judge(info, run, run), "failure")
                    self.assertEqual(self.judge(dict(info, changed={"zeta": ["1"]}), run, run), "pending")
                    item, = dc.run_items(run)
                    self.assertEqual((item["type"], item["module"], item["version"]), ("check", "zeta", version))

    def test_an_interrupted_structure_check_never_suggests_a_disclosure(self):
        for suffix in (": listed in metadata.json but has no directory",
                       ": mirror_patch in site/catalog.json names a version metadata.json does not list"):
            with self.subTest(suffix=suffix):
                output = "  FAIL zeta@1 cap-net" + suffix + "\n"
                dead = dict(output=output, exit=-9, upstream="", upstream_exit=0)
                items = dc.run_items(dead)
                self.assertEqual([i["type"] for i in items], ["check", "run"])
                self.assertEqual((items[0]["version"], items[1]["key"]), ("1 cap-net", "unfinished"))
                groups = dc.attribute(dead, None, {})[0]
                self.assertEqual(groups["zeta"]["disclosures"], [])
                self.assertEqual(len(groups["zeta"]["problems"]), 1)
                self.assertEqual(len(groups[""]["problems"]), 1)
        # Older scanners still use FAIL and may omit the heading entirely.
        for prefix in ("  FAIL ", "  unacknowledged "):
            item, = dc.failing_items(prefix + "zeta@1 cap-net\n")
            self.assertEqual(item["type"], "finding")

    def test_a_raw_version_cannot_swallow_another_failure(self):
        output = ("  FAIL zeta@1: no source.json\n  ok   zeta@2: fine\n"
                  "  FAIL other@3\n  note missing: listed in metadata.json but has no directory\n"
                  "  FAIL zeta@2 cap-net\nmalicious-code scan\n  unacknowledged zeta@1 cap-net\n")
        items = dc.failing_items(output)
        self.assertEqual([i["type"] for i in items], ["check", "check", "unread", "finding"])
        self.assertEqual(items[0]["version"], "1")
        self.assertEqual((items[1]["module"], items[1]["version"]), ("other", "3\n  note missing"))

    def test_module_names_can_coincide_with_registry_diagnostics(self):
        _, info = self.merge({})
        for name, detail in (("scan", "--scan needs --artifacts: the scan reads every artifact"),
                             ("registry", "bazel_registry.json is missing"),
                             ("catalog", "site/catalog.json is missing, not valid JSON, or has no modules object"),
                             ("allowlist", "security/allowlist.json is missing"),
                             ("allowlist", "1 entr(y/ies) lack module, version, finding or a reason with ten letters (a to z) or digits or more"),
                             ("internal", "per-finding and overall verdicts disagree")):
            with self.subTest(module=name, detail=detail):
                module = self.report(problem="  FAIL %s: missing metadata.json\n" % name)
                global_ = self.report(problem="  FAIL %s: %s\n" % (name, detail))
                changed = dict(info, changed={name: [None]})
                self.assertEqual(self.judge(changed, module, module), "failure")
                self.assertEqual(self.judge(info, module, module), "pending")
                self.assertEqual(self.judge(changed, global_, global_), "pending")
                self.assertIsNone(dc.run_items(global_)[0]["module"])

    def test_continuations_do_not_rebuild_the_entire_item_per_line(self):
        # Count characters assigned, avoiding a timing threshold or a huge input.
        output = "  FAIL zeta@9\n" + "           x\n" * 1000
        class Measured(dict):
            assigned = 0

            def __setitem__(self, key, value):
                if key in ("key", "text"):
                    self.assigned += len(value)
                    if self.assigned > 4 * len(output):
                        raise AssertionError("repeatedly copied the accumulated report")
                super().__setitem__(key, value)

        parse = dc.failing_item
        def measured(line, scan):
            item = parse(line, scan)
            return Measured(item) if item else None

        with mock.patch.object(dc, "failing_item", measured):
            item, = dc.failing_items(output)
        self.assertEqual(item["key"], "unread   FAIL zeta@9" + "\nx" * 1000)
        self.assertEqual(item["text"], "FAIL zeta@9" + "; x" * 1000)

    def test_a_version_cannot_start_the_scan(self):
        heading = "malicious-code scan (see SECURITY.md)"
        for version in ("0\nmalicious-code scan", "0\n" + heading + "\nmore"):
            with self.subTest(version=version):
                errors = "".join("  FAIL zeta@%s: listed in metadata.json but has no directory\n" % v
                                 for v in (version, "1.0.0 cap-x"))
                output = ("  ok   registry: fine\n" + errors + "\n" + heading + "\n"
                          "PASS - 0 allowlisted finding(s), no unallowlisted finding\nFAILED — 2 problem(s)\n")
                items = dc.run_items(dict(output=output, exit=1))
                self.assertEqual(len(items), 2)
                self.assertTrue(all(i["type"] in ("check", "unread") for i in items))

    def test_oversized_counts_leave_the_run_unfinished(self):
        huge = "9" * 4301
        for output in ("FAILED - " + huge + " x\n", "FAILED — " + huge + " problem(s)\n",
                       "FAILED - " + huge + " x\nPASS — 1 check\n"):
            items = dc.run_items(dict(output=output, exit=-9))
            self.assertEqual([i["key"] for i in items], ["unfinished"])
        self.assertEqual(dc.summary_line("PASS — 25 checks\n"), ("PASS", 25))

    def test_unknown_or_empty_fetch_refusals_still_count(self):
        header = "refused to run fetch_upstream.py:"
        _, info = self.merge({})
        for output in ("", header, header + "\n", header + "\n \n", "other refusal:\nx"):
            with self.subTest(output=output):
                run = self.report()
                run["fetch_upstream"] = dict(exit=None, output=output)
                self.assertEqual(self.judge(info, run, self.report()), "failure")
        known, unknown = self.report(), self.report()
        known["fetch_upstream"] = dict(exit=None, output=header + "\nx")
        unknown["fetch_upstream"] = dict(exit=None, output="other refusal:\nx")
        self.assertEqual(self.judge(info, unknown, known), "failure")
        # A program that actually ran and exited 1 is not remote.py's refusal.
        known["fetch_upstream"]["exit"] = 1
        known["fetch_upstream"]["output"] = header + "\nx\ny"
        self.assertEqual(self.judge(info, known, self.report()), "failure")
        items = dc.run_items(dict(known, upstream=known["fetch_upstream"]["output"], upstream_exit=1))
        self.assertEqual(len(items), 1)
        self.assertIn("did not finish", items[0]["text"])

    def test_a_new_version_and_a_yank_leave_earlier_failures_on_main(self):
        meta = data(versions=["1", "2"], homepage=self.homepage, yanked_versions={"1": "withdrawn"})
        _, info = self.merge({self.meta: meta, "modules/zeta/2/source.json": b"{}"})
        self.assertEqual(info["changed"], {"zeta": ["2"]})
        run = self.report(self.fetch, self.finding, "  FAIL zeta: unrelated module problem\n")
        self.assertEqual(self.judge(info, run, run), "pending")
        _, info = self.merge({self.meta: data(versions=["1"], homepage=self.homepage, maintainers=["new"])})
        self.assertEqual(info["changed"], {})
        self.assertEqual(self.judge(info, run, run), "pending")
        self.assertEqual(self.judge(info, run, self.report()), "failure")

    def test_acknowledging_a_lost_pin_repairs_main(self):
        _, info = self.merge({dc.ALLOWLIST: data(entries=[self.entry])})
        self.assertEqual(info["changed"], {"zeta": ["1"]})
        main = self.report(self.fetch, self.finding)
        self.assertEqual(self.judge(info, self.report(self.fetch), main), "success")
        # The validator's own finding still counts if the acknowledgement didn't work.
        self.assertEqual(self.judge(info, main, main), "failure")
        for fetch in (self.fetch * 2, "FAIL zeta@1: another error\n", "FAIL zeta@2: another error\n"):
            self.assertEqual(self.judge(info, self.report(fetch), main), "failure")
        self.assertEqual(self.judge(info, self.report(self.fetch), None), "failure")

    def test_fetch_failures_depend_on_the_version_files_homepage_and_mirror(self):
        run = self.report(self.fetch)
        for changes in ({dc.CATALOG: data(modules={"zeta": dict(self.pin, tests="passed")})},
                        {dc.CAPABILITIES: data(zeta={"1": ["io"]})},
                        {self.meta: data(versions=["2"], homepage=self.homepage)},
                        {"modules/zeta/2/source.json": b"{}"}):
            with self.subTest(changes=changes):
                _, info = self.merge(changes)
                self.assertEqual(self.judge(info, run, run), "success")
        for changes in ({self.src: b'{"url": "changed"}'},
                        {self.meta: data(versions=["1"], homepage=self.homepage + "2")},
                        {dc.CATALOG: data(modules={"zeta": dict(self.pin, mirror=False)})},
                        {dc.CATALOG: data(modules={"zeta": dict(self.pin, mirror_pin="b" * 40)})}):
            with self.subTest(changes=changes):
                _, info = self.merge(changes)
                self.assertEqual(self.judge(info, run, run), "failure")

    def test_with_a_pin_for_each_version_only_a_changed_one_counts(self):
        run, old = self.report(self.fetch), self.pin["mirror_pin"]
        two = {self.meta: data(versions=["1", "2"], homepage=self.homepage), "modules/zeta/2/source.json": b"{}"}
        for was in (old, {"1": old}):
            self.main[dc.CATALOG] = data(modules={"zeta": dict(self.pin, mirror_pin=was)})
            for pins, state in (({"1": old}, "success"), ({"1": old, "2": "b" * 40}, "success"),
                                ({"1": "b" * 40}, "failure"), ({"2": old}, "failure"), ("b" * 40, "failure")):
                with self.subTest(was=was, pins=pins):
                    _, info = self.merge({**two, dc.CATALOG: data(modules={"zeta": dict(self.pin, mirror_pin=pins)})})
                    self.assertEqual(self.judge(info, run, run), state)
            _, info = self.merge({**two, dc.CATALOG: data(modules={"zeta": dict(self.pin, mirror=False, mirror_pin={"1": old})})})
            self.assertEqual(self.judge(info, run, run), "failure")

    def test_the_paths_are_read_once_however_many_modules_have_pins(self):
        count, real = [0], dc.module_of

        def counted(path):
            count[0] += 1
            return real(path)
        for n in (20, 200):
            files = {"modules/m%d/1/x" % i: b"" for i in range(n)}
            files[dc.CATALOG] = data(modules={"m%d" % i: {"mirror": True, "mirror_pin": {"1": "a"}} for i in range(n)})
            count[0] = 0
            with mock.patch.object(dc, "module_of", counted):
                changed = dc.versions_changed({}, files, upstream=True)
            self.assertEqual(changed, {"m%d" % i: ["1"] for i in range(n)})
            self.assertLess(count[0], 10 * n)

    def test_a_new_catalogue_text_does_not_take_over_a_lost_artifact(self):
        lost = self.report(finding="  unacknowledged zeta@1 artifact-missing\n",
                           problem="  FAIL zeta@1: artifact is not in the cache, so its integrity could not be checked\n")
        both = {self.meta: data(versions=["1", "2"], homepage=self.homepage), "modules/zeta/2/source.json": b"{}",
                dc.CATALOG: data(modules={"zeta": dict(self.pin, description="New words")})}
        _, info = self.merge(both)
        self.assertEqual((info["changed"], info["catalogue_only"]), ({"zeta": [None, "2"]}, ["zeta"]))
        self.assertEqual(self.judge(info, lost, lost), "pending")
        for line in ("zeta@2: no source.json", "zeta: mirror_patch in site/catalog.json must be an object",
                     "zeta@1: mirror_patch in site/catalog.json names a version metadata.json does not list"):
            run = self.report(problem="  FAIL " + line + "\n")
            self.assertEqual(self.judge(info, run, run), "failure", line)
        for rule, state in (("claim-root-mark:src/lib.rt", "failure"), ("provenance-differs:x", "pending"), ("cap-net", "pending")):
            run = self.report(finding="  unacknowledged zeta@1 " + rule + "\n")
            self.assertEqual(self.judge(info, run, run), state, rule)
        # A new version's origin is the pull request's, whatever else it changes.
        run = self.report(finding="  unacknowledged zeta@2 provenance-unavailable\n")
        self.assertEqual(self.judge(info, run, run), "failure")
        # Another pin decides where the version comes from.
        _, info = self.merge({**both, dc.CATALOG: data(modules={"zeta": dict(self.pin, mirror_pin="b" * 40)})})
        run = self.report(finding=self.finding)
        self.assertEqual((info["catalogue_only"], self.judge(info, run, run)), (["zeta"], "failure"))
        # With one for each version, only that of the version itself.
        self.main[dc.CATALOG] = data(modules={"zeta": dict(self.pin, mirror_pin={"1": "a" * 40})})
        for pins, state in (({"1": "b" * 40}, "failure"), ({"1": "a" * 40, "2": "b" * 40}, "pending")):
            _, info = self.merge({**both, dc.CATALOG: data(modules={"zeta": dict(self.pin, mirror_pin=pins)})})
            self.assertEqual((info["catalogue_only"], self.judge(info, run, run)), (["zeta"], state))
        self.main[dc.CATALOG] = data(modules={"zeta": self.pin})
        # Another homepage, too, or another archive for version 1: then the old line is the pull request's.
        for more in ({self.meta: data(versions=["1", "2"], homepage=self.homepage + "2")}, {self.src: b'{"url": "changed"}'}):
            _, info = self.merge({**both, **more})
            self.assertEqual(self.judge(info, lost, lost), "failure")

    def test_repairing_some_malformed_entries_leaves_the_rest_to_main(self):
        def run(n, *places):
            lines = "".join("  FAIL allowlist: allowlist entry %d lacks module, version, finding or a reason\n" % p for p in places)
            text = "  ok   registry: fine\n  FAIL allowlist: %d entr(y/ies) lack a reason\nmalicious-code scan\n%s" \
                "FAILED - %d unallowlisted finding(s)\nFAILED — 2 problem(s)\n" % (n, lines, len(places))
            return dict(output=text, exit=1, fetch_upstream=dict(output="", exit=0))
        _, info = self.merge({})
        self.assertEqual(self.judge(info, run(1, 3), run(2, 3, 5)), "pending")
        self.assertEqual(self.judge(info, run(1, 4), run(1, 5)), "pending")
        self.assertEqual(self.judge(info, run(2, 1, 4), run(3, 1, 2, 5)), "pending")
        self.assertEqual(self.judge(info, run(3, 1, 2, 3), run(2, 3, 5)), "failure")
        self.assertEqual(self.judge(info, run(2, 1), run(1, 1)), "failure")
        self.assertEqual(self.judge(info, run(1, 1, 2), run(1, 1)), "failure")

    @staticmethod
    def malformed(*places, bcr=False):
        lines = "".join("  FAIL allowlist: allowlist entry %d lacks module, version, finding or a reason\n" % p
                        for p in places + (2**64 - 1,) * bcr)
        text = "  ok   registry: fine\n  FAIL allowlist: %d entr(y/ies) lack module, version, finding or a reason with ten " \
            "letters (a to z) or digits or more%s\nmalicious-code scan\n%sFAILED - %d unallowlisted finding(s)\nFAILED — 2 problem(s)\n" \
            % (len(places), "; bcr_modules is not a list of strings" if bcr else "", lines, len(places) + bcr)
        return dict(output=text, exit=1, fetch_upstream=dict(output="", exit=0))

    def problems(self, info, merged, baseline):
        plan = dict(notes=[], tools_label="main's", merge_info=info)
        result = dict(builds={"tools": {"ok": True}}, runs=[merged], baseline=baseline, fetch_upstream=merged["fetch_upstream"])
        state, _, _, _, sections = dc.scoped_verdict(plan, result)
        return state, "\n".join(sections).partition("#### main is failing")[0]

    def test_a_repair_does_not_hide_a_new_malformed_entry(self):
        good, bad = dict(self.entry, reason="Acknowledged, with a reason"), dict(self.entry, reason="")
        new = dict(self.entry, version="0", reason="")
        self.main[dc.ALLOWLIST] = data(entries=[bad])
        _, info = self.merge({dc.ALLOWLIST: data(entries=[good, new])})
        self.assertEqual(info["new_entries"], [0, 1])
        state, text = self.problems(info, self.malformed(1), self.malformed(0))
        self.assertEqual(state, "failure")
        self.assertIn("allowlist entry 1 lacks", text)
        # Only an entry of its own counts, also one that is on main as well, but not as often.
        other = dict(self.entry, version="3", reason="")
        self.main[dc.ALLOWLIST] = data(entries=[bad, other])
        _, info = self.merge({dc.ALLOWLIST: data(entries=[good, other])})
        self.assertEqual((info["new_entries"], self.judge(info, self.malformed(1), self.malformed(0, 1))), ([0], "pending"))
        self.main[dc.ALLOWLIST] = data(entries=[None, self.entry])
        _, info = self.merge({"modules/zeta/2/source.json": b"{}"})
        self.assertEqual(info["new_entries"], [])

    def test_the_malformed_entry_that_is_named_is_the_pull_requests(self):
        bad = dict(self.entry, version="2", reason="")
        self.main[dc.ALLOWLIST] = data(entries=[self.entry, bad])
        _, info = self.merge({dc.ALLOWLIST: data(entries=[dict(self.entry, reason=""), bad])})
        state, text = self.problems(info, self.malformed(0, 1), self.malformed(1))
        self.assertEqual(state, "failure")
        self.assertIn("allowlist entry 0 lacks", text)
        self.assertNotIn("allowlist entry 1 lacks", text)
        self.main[dc.ALLOWLIST] = data(entries=[self.entry], bcr_modules=["platforms", 5])
        bad = dict(bad, finding="cap-net")
        _, info = self.merge({self.meta: data(versions=["1", "2"], homepage=self.homepage), "modules/zeta/2/source.json": b"{}",
                              dc.ALLOWLIST: data(entries=[self.entry, bad], bcr_modules=["platforms", 5])}, owner=False)
        self.assertEqual((info["problems"], info["new_entries"]), ([], [1]))
        state, text = self.problems(info, self.malformed(1, bcr=True), self.malformed(bcr=True))
        self.assertEqual(state, "failure")
        self.assertIn("allowlist entry 1 lacks", text)
        self.assertNotIn(str(2**64 - 1), text)
        self.assertNotIn("bcr_modules", text)

    def test_entries_and_bcr_modules_can_be_repaired_apart(self):
        _, info = self.merge({})
        both, entries, bcr = self.malformed(0, bcr=True), self.malformed(0), self.malformed(bcr=True)
        for run in (entries, bcr):
            self.assertEqual(self.judge(info, run, both), "pending")
            self.assertEqual(self.judge(info, both, run), "failure")
        self.assertEqual(self.judge(info, bcr, entries), "failure")
        self.assertEqual(self.judge(info, entries, bcr), "failure")
        _, text = self.problems(info, bcr, self.report())
        self.assertIn("`allowlist: bcr_modules is not a list of strings`", text)
        self.assertNotIn("0 entr(y/ies)", text)
        # Nor in the list of what main fails on.
        self.assertEqual([i["text"] for i in dc.failing_items(bcr["output"])][0], "allowlist: bcr_modules is not a list of strings")

    def test_a_version_that_looks_like_an_address_keeps_its_fetch_failures(self):
        version = "0.1.0-1.8.9.2"
        self.main = {self.meta: data(versions=[version], homepage=self.homepage),
                     "modules/zeta/%s/source.json" % version: b"{}", dc.ALLOWLIST: data(entries=[])}
        run = self.report(dc.ipv4_free("FAIL zeta@%s: no such tag\n" % version))
        self.assertIn("zeta@0.1.0-<address>: ", run["fetch_upstream"]["output"])
        for change, state in (({"modules/zeta/%s/source.json" % version: b'{"url": "x"}'}, "failure"),
                              ({self.meta: data(versions=[version], homepage=self.homepage + "2")}, "failure"),
                              ({"modules/zeta/2/source.json": b"{}"}, "success")):
            _, info = self.merge(change)
            self.assertEqual(self.judge(info, run, run), state, change)

    def test_an_unknown_line_about_a_changed_version_is_not_left_to_main(self):
        run = self.report()
        run.update(exit=1, output="  ok   registry: fine\n  BLOCKED zeta@1: missing signature\nmalicious-code scan\n"
                                  "PASS - 0 findings\nFAILED — 1 problem(s)\n")
        for change, state in (({self.src: b'{"url": "x"}'}, "failure"),
                              ({self.meta: data(versions=["1"], homepage=self.homepage + "2")}, "failure"),
                              ({"modules/zeta/1.0/source.json": b"{}"}, "pending"), ({}, "pending")):
            _, info = self.merge(change)
            self.assertEqual(self.judge(info, run, run), state, change)
        for name, state in (("zeta@1.", "failure"), ("zeta@10:", "pending"), ("zeta@1.0,", "pending"), ("(zeta@1)", "failure")):
            _, info = self.merge({self.src: b'{"url": "x"}'})
            other = dict(run, output=run["output"].replace("zeta@1:", name))
            self.assertEqual(self.judge(info, other, other), state, name)
        silent = dict(run, output=run["output"].replace("FAILED — 1 problem(s)", "PASS — 1 check"))
        _, info = self.merge({self.src: b'{"url": "x"}'})
        self.assertEqual(self.judge(info, silent, silent), "failure")

    def test_a_failed_download_uses_the_scope_of_each_line(self):
        fetch = "FAIL zeta@1: fetch failed, connection timed out\n"
        _, info = self.merge({dc.ALLOWLIST: data(entries=[self.entry])})
        self.assertEqual(self.judge(info, self.report(fetch), self.report()), "error")
        self.assertEqual(self.judge(info, self.report(fetch, self.finding), self.report()), "failure")
        _, info = self.merge({self.src: b'{"url": "changed"}'})
        self.assertEqual(self.judge(info, self.report(fetch), self.report()), "failure")

    def test_only_the_owner_can_remove_an_entry_without_a_key(self):
        for malformed in (dict(self.entry, module=None), dict(self.entry, finding=[]), dict(self.entry, version={}), None):
            with self.subTest(malformed=malformed):
                self.main[dc.ALLOWLIST] = data(entries=[malformed, self.entry])
                changes = {dc.ALLOWLIST: data(entries=[self.entry])}
                files, info = self.merge(changes, owner=False)
                self.assertEqual(files, self.main)
                self.assertEqual(len(info["problems"]), 1)
                files, info = self.merge(changes)
                self.assertEqual(info["problems"], [])
                self.assertEqual(json.loads(files[dc.ALLOWLIST])["entries"], [self.entry])

    def test_correcting_an_entry_reindexes_the_remaining_entries(self):
        bad = dict(self.entry, module=None, version="2")
        revised = dict(self.entry, reason="An updated reason")
        fixed = dict(bad, module="zeta")
        self.main[dc.ALLOWLIST] = data(entries=[bad, self.entry])
        files, info = self.merge({dc.ALLOWLIST: data(entries=[fixed, revised])})
        self.assertEqual(info["problems"], [])
        self.assertEqual(json.loads(files[dc.ALLOWLIST])["entries"], [revised, fixed])
        # A correction on main since the branch point is not the entry being removed.
        base = dict(self.main)
        self.main[dc.ALLOWLIST] = data(entries=[fixed, self.entry])
        files, info = self.merge({dc.ALLOWLIST: data(entries=[self.entry])}, base=base)
        self.assertEqual((files, info["problems"]), (self.main, []))

    def test_malformed_replacements_are_not_the_same_key(self):
        old = dict(self.entry, module=None)
        new = dict(self.entry, module=[])
        self.main[dc.ALLOWLIST] = data(entries=[old])
        changes = {dc.ALLOWLIST: data(entries=[new])}
        files, info = self.merge(changes, owner=False)
        self.assertEqual(files, self.main)
        self.assertEqual(len(info["problems"]), 2)
        files, info = self.merge(changes)
        self.assertEqual(info["problems"], [])
        self.assertEqual(json.loads(files[dc.ALLOWLIST])["entries"], [new])


if __name__ == "__main__":
    unittest.main()
