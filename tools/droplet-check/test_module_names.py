"""The trusted name check, with no Git process, GitHub connection or build job."""
import contextlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import droplet_check as dc  # noqa: E402
from test_delivery import GitHub, HEAD, MAIN  # noqa: E402


TREE = "repos/bazelbuild/bazel-central-registry/git/trees/main:modules"
BASE, MERGED = "1" * 40, "2" * 40


def modules(*names):
    metadata = json.dumps({"versions": [], "maintainers": [{"github": "author", "github_user_id": 1}]}).encode()
    return {"modules/%s/metadata.json" % m: metadata for m in names}


def listing(*names):
    return {"truncated": False, "tree": [{"path": name, "type": "tree"} for name in names]}


class RegistryGitHub(GitHub):
    def __init__(self):
        super().__init__()
        self.reply, self.lookups, self.owner = listing("re2", "rules_cc"), [], False

    def detail(self):
        pr = super().detail()
        pr["user"]["id"] = 1
        if self.owner:
            pr["user"]["login"] = dc.OWNER
            pr["head"]["repo"]["full_name"] = dc.REPO
        return pr

    def api(self, method, path, body=None):
        if path == TREE:
            self.lookups.append((method, path, body))
            if isinstance(self.reply, Exception):
                raise self.reply
            return self.reply
        if method == "GET" and path.endswith("/pulls/4"):
            return dict(self.detail(), number=4)
        return super().api(method, path, body)


class OwnNames(unittest.TestCase):
    """Names that are easily taken for one that this registry has."""

    def judge(self, main, new, owner=False, gone=()):
        trees = modules(*main), modules(*(set(main) | set(new)) - set(gone))
        changed = sorted(set(trees[0]) ^ set(trees[1]))
        problems, notes, _ = dc.published(*trees, trees[0], changed, {"login": "author", "id": 1}, owner)
        return [[x for x in found if "easily taken for the other" in x] for found in (problems, notes)]

    def test_a_new_name_that_looks_like_one_on_main(self):
        for new in ("rattle-crypto", "rattle.crypto", "Rattle-Crypto", "rattle__crypto", "rattle.-_crypto"):
            with self.subTest(new=new):
                (problem,), notes = self.judge(["rattle_crypto", "zlib"], [new])
                self.assertTrue(problem.startswith("It adds the module `%s`, and main has `rattle_crypto`." % new), problem)
                self.assertIn("Choose another name", problem)
                self.assertEqual(notes, [])
                problems, (note,) = self.judge(["rattle_crypto", "zlib"], [new], owner=True)
                self.assertEqual(problems, [])
                self.assertNotIn("Choose another name", note)

    def test_two_new_names_that_look_alike(self):
        (problem,), _ = self.judge(["zlib"], ["a.b", "a_b"])
        self.assertTrue(problem.startswith("It adds the module `a_b`, and also `a.b`."), problem)

    def test_a_renamed_module(self):
        (problem,), _ = self.judge(["a_b"], ["a-b"], gone=["a_b"])
        self.assertTrue(problem.startswith("It adds the module `a-b`, and main has `a_b`."), problem)

    def test_other_names_and_those_that_main_has_already(self):
        self.assertEqual(self.judge(["rattle_crypto"], ["rattlecrypto", "rattle_crypto2", "crypto"]), [[], []])
        self.assertEqual(self.judge(["a_b", "a-b"], ["c"]), [[], []])

    def test_a_name_that_differs_only_in_case_is_reported_once(self):
        for owner in (False, True):
            trees = modules("a_b"), modules("a_b", "A_B")
            problems, notes, _ = dc.published(*trees, trees[0], ["modules/A_B/metadata.json"], {"login": "author", "id": 1}, owner)
            self.assertEqual(len([x for x in problems if "such as a Mac's" in x]), 1, problems)
            self.assertFalse([x for x in problems + notes if "easily taken for the other" in x])

    def test_a_twin_in_case_does_not_hide_the_other(self):
        (problem,), _ = self.judge(["a_b"], ["A_B", "a-b"])
        self.assertTrue(problem.startswith("It adds the module `a-b`, and main has `a_b`."), problem)
        _, (note,) = self.judge(["A-B", "a.b"], ["a-b"], owner=True, gone=["A-B"])
        self.assertTrue(note.startswith("It adds the module `a-b`, and main has `a.b`."), note)

    def test_a_module_with_only_a_version(self):
        main = modules("a_b")
        after = dict(main, **{"modules/a-b/1.0.0/source.json": b"{}"})
        problems, _, _ = dc.published(main, after, main, ["modules/a-b/1.0.0/source.json"], {"login": "author", "id": 1}, False)
        self.assertEqual(len([x for x in problems if "easily taken for the other" in x]), 1, problems)


class ModuleNames(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.db = dc.open_db(os.path.join(root.name, "state", "checks.db"))
        self.addCleanup(self.db.close)
        self.gh, self.logs = RegistryGitHub(), []
        self.box = mock.Mock(metered=True)
        self.box.reachable.return_value = True
        run = {"exit": 0, "output": "malicious-code scan\nPASS - 0 unallowlisted finding(s)\nPASS — 1 check\n"}
        self.box.run.return_value = {"runs": [run], "baseline": run, "builds": {"tools": {"ok": True}},
                                     "differential": {"exit": 0, "output": "same"}}
        self.mirror = mock.Mock(spec=dc.Mirror)
        self.mirror.scratch = contextlib.nullcontext
        self.mirror.fetch.return_value = {}
        self.mirror.rev.side_effect = lambda ref: MAIN if ref == "main" else HEAD
        self.mirror.first_parent.return_value = [MAIN]
        self.mirror.on_main.side_effect = lambda sha: sha == MAIN
        self.mirror.tools_key.return_value = "tools"
        self.mirror.archive.return_value = b"tools"
        self.mirror.merge_base.return_value = BASE
        self.mirror.merge.return_value = MERGED, []
        self.files = {MAIN: {}, BASE: {}, HEAD: {}, MERGED: {}, dc.EMPTY_TREE: {}}
        self.mirror.data_files.side_effect = self.mirror.mains_files.side_effect = lambda ref: (self.files[ref], [])
        self.mirror.removed.return_value, self.mirror.named_since.return_value = set(), 0
        self.mirror.changed.side_effect = self.changed

    def changed(self, a, b):
        old, new = self.files[a], self.files[b]
        return sorted(p for p in set(old) | set(new) if old.get(p) != new.get(p))

    def poll(self, dry=False, only="3"):
        checker = dc.Checker(self.gh, self.box, self.mirror, self.db, self.logs.append, dry, script=b"test")
        return checker.run(only=only)

    def test_only_new_folders_are_new_modules(self):
        main = modules("old")
        proposed = {**modules("old", "new"), "modules/re2": b"a file, not a folder"}
        self.assertEqual(dc.added_modules(main, proposed, [p for p in proposed if p not in main]), {"new"})
        # On a conflict the head stands in for the merge. A module that main has removed since is not new there,
        # and neither is one that both sides removed.
        self.assertEqual(dc.added_modules(main, modules("old", "re2"), []), set())
        self.assertEqual(dc.added_modules(main, main, list(modules("re2"))), set())

    def test_a_long_list_of_conflicts_is_cut_and_counted(self):
        names = ["m%02d" % n for n in range(23)]
        self.files[HEAD] = self.files[MERGED] = modules(*names)
        self.gh.reply = listing(*names)
        self.assertEqual(self.poll(), {"pr/3": "failure"})
        body = self.gh.comments[1]["body"]
        self.assertEqual([n for n in names if dc.code(n) in body], names[:20])
        self.assertIn("\n- and 3 more\n", body)

    def test_one_fixed_lookup_for_all_new_names(self):
        self.files[HEAD] = self.files[MERGED] = modules("argsmith", "can.basilisk", "new")
        self.gh.reply["tree"].append({"path": "new", "type": "blob"})
        self.assertEqual(self.poll(), {"pr/3": "success"})
        self.assertEqual(self.gh.lookups, [("GET", TREE, None)])
        self.box.run.assert_called_once()

    def test_one_lookup_per_poll_even_during_an_outage(self):
        self.files[HEAD] = self.files[MERGED] = modules("re2")
        checker = dc.Checker(self.gh, self.box, self.mirror, self.db, self.logs.append, dry_run=True, script=b"test")
        todo = [("pr/%s" % n, dict(self.gh.detail(), number=n)) for n in (3, 4)]
        checker.targets = mock.Mock(return_value=(MAIN, todo, [], set()))
        self.gh.reply = RuntimeError("offline")
        self.assertEqual(checker.run(), {"pr/3": "error", "pr/4": "error"})
        self.assertEqual(len(self.gh.lookups), 1)
        self.gh.reply = listing("re2")
        self.assertEqual(checker.run(), {"pr/3": "failure", "pr/4": "failure"})
        self.assertEqual(len(self.gh.lookups), 2)
        self.assertEqual((self.gh.statuses, self.gh.writes), ([], []))
        self.assertIsNone(dc.previous(self.db, "pr/3", HEAD))
        self.box.run.assert_not_called()

    def test_exact_and_folded_names_fail_before_a_paid_run(self):
        self.files[HEAD] = self.files[MERGED] = modules("re2", "rules.-_cc", "my_lib", "fine")
        self.gh.reply = listing("re2", "rules_cc", "my.-lib")
        self.assertEqual(self.poll(), {"pr/3": "failure"})
        self.assertEqual(self.gh.lookups, [("GET", TREE, None)])
        self.box.run.assert_not_called()
        self.mirror.archive.assert_not_called()
        self.assertEqual(self.gh.statuses[-1][1]["state"], "failure")
        body = self.gh.comments[1]["body"]
        self.assertTrue(body.startswith(dc.MARKER))
        self.assertIn("Bazel Central Registry", body)
        for name in ("re2", "rules.-_cc", "rules_cc", "my_lib", "my.-lib"):
            self.assertIn(dc.code(name), body)
        self.assertNotIn(dc.code("fine"), body)
        self.assertEqual(self.poll(), {})
        self.assertEqual(len(self.gh.lookups), 1)

    def test_a_version_of_an_existing_module_needs_no_lookup(self):
        self.gh.reply = RuntimeError("offline")
        self.files[MAIN] = self.files[BASE] = modules("re2")
        self.files[HEAD] = self.files[MERGED] = {
            "modules/re2/metadata.json": b'{"versions":["1"],"maintainers":[{"github":"author","github_user_id":1}]}',
            "modules/re2/1/source.json": b'{"url":"https://example.invalid/re2.tar.gz","integrity":"i"}',
            dc.CAPABILITIES: b'{"re2":{"1":["pure"]}}'}
        run = self.box.run.return_value["runs"][0]
        run["output"] = run["output"].replace("PASS -", "scan re2@1: caps=pure unconfined=0 partial=0\nPASS -")
        self.assertEqual(self.poll(), {"pr/3": "success"})
        self.assertEqual(self.poll(only="main"), {"main": "success"})
        self.assertEqual(self.gh.lookups, [])

    def advance(self, sha, main):
        self.files[sha] = main
        self.mirror.rev.side_effect = lambda ref: sha if ref == "main" else HEAD

    def test_refresh_reuses_the_same_additions_until_they_change(self):
        self.files[HEAD] = self.files[MERGED] = modules("example")
        self.assertEqual(self.poll(), {"pr/3": "success"})
        self.advance("4" * 40, {})
        self.gh.reply = RuntimeError("offline")
        self.assertEqual(self.poll(), {})
        self.assertEqual(len(self.gh.lookups), 1)
        self.box.run.assert_called_once()

    def test_refresh_retries_a_new_name_without_another_build(self):
        self.files[HEAD] = self.files[MERGED] = self.files[MAIN] = modules("rules-cc")
        self.assertEqual(self.poll(), {"pr/3": "success"})
        self.assertEqual(self.gh.lookups, [])
        # The same proposed tree now adds a name that used to be on main.
        self.advance("4" * 40, {})
        self.gh.reply = RuntimeError("offline")
        self.assertEqual(self.poll(), {"pr/3": "error"})
        self.assertEqual(self.gh.statuses[-1][1]["state"], "error")
        self.gh.reply = listing("rules_cc")
        self.assertEqual(self.poll(), {"pr/3": "failure"})
        self.assertIn("rules-cc", self.gh.comments[1]["body"])
        self.assertIn("rules_cc", self.gh.comments[1]["body"])
        self.assertEqual(len(self.gh.lookups), 2)
        self.box.run.assert_called_once()

    def test_refresh_compares_a_name_that_is_new_because_main_dropped_it(self):
        """It changes no other file than before, so the pass is not withdrawn: this comparison is the only one."""
        self.gh.owner = True
        page = {"modules/rules-cc/README": b"docs"}
        self.files[MAIN] = self.files[BASE] = modules("rules-cc")
        self.files[HEAD] = self.files[MERGED] = {**modules("rules-cc"), **page}
        self.assertEqual(self.poll(), {"pr/3": "success"})
        self.assertEqual(self.gh.lookups, [])
        self.advance("4" * 40, {})
        self.files[MERGED] = page
        self.gh.reply = dict(listing("rules_cc"), truncated=True)
        self.assertEqual(self.poll(), {"pr/3": "error"})
        self.gh.reply = listing("rules_cc")
        self.assertEqual(self.poll(), {"pr/3": "failure"})
        self.assertIn("New module `rules-cc` conflicts with `rules_cc`", self.gh.comments[1]["body"])
        self.assertEqual(len(self.gh.lookups), 2)
        self.box.run.assert_called_once()

    def test_refresh_sees_a_name_like_one_that_main_has_by_now(self):
        self.files[HEAD] = self.files[MERGED] = modules("a-b")
        self.assertEqual(self.poll(), {"pr/3": "success"})
        self.advance("4" * 40, modules("a_b"))
        self.files[MERGED] = modules("a-b", "a_b")
        self.assertEqual(self.poll(), {"pr/3": "failure"})
        self.assertIn("It adds the module `a-b`, and main has `a_b`.", self.gh.comments[1]["body"])
        self.box.run.assert_called_once()

    def test_an_existing_module_edit_or_removal_needs_no_lookup(self):
        self.files[MAIN] = self.files[BASE] = modules("re2", "rules_cc")
        self.files[HEAD] = self.files[MERGED] = dict(modules("re2"), **{"modules/re2/README": b"docs"})
        self.gh.owner = True
        self.assertEqual(self.poll(), {"pr/3": "success"})
        self.assertEqual(self.gh.lookups, [])

    def test_the_owner_is_checked_against_the_merge_even_with_new_tools(self):
        self.gh.owner = True
        self.mirror.tools_key.side_effect = lambda ref: ref
        self.files[HEAD] = self.files[BASE] = modules("re2")
        self.assertEqual(self.poll(dry=True), {"pr/3": "success"})  # main removed the stale name
        self.assertEqual(self.gh.lookups, [])
        self.files[MERGED] = modules("rules-cc")
        self.assertEqual(self.poll(dry=True), {"pr/3": "failure"})
        self.assertIn("rules-cc", self.logs[-1])
        self.box.run.assert_called_once()
        self.assertEqual((self.gh.statuses, self.gh.writes), ([], []))
        self.assertIsNone(dc.previous(self.db, "pr/3", HEAD))

    def test_no_common_base_and_conflicts(self):
        self.files[MAIN] = modules("re2")
        self.files[HEAD] = modules("re2", "rules-cc")
        self.mirror.merge_base.return_value = None
        self.assertEqual(self.poll(dry=True), {"pr/3": "failure"})
        self.assertIn("rules-cc", self.logs[-1])
        self.assertNotIn(dc.code("re2"), self.logs[-1])
        self.mirror.merge.assert_not_called()
        self.mirror.merge_base.return_value = BASE
        self.mirror.merge.return_value = None, ["README.md"]
        self.files[BASE] = modules("re2")
        self.assertEqual(self.poll(dry=True), {"pr/3": "failure"})
        self.assertIn("rules-cc", self.logs[-1])
        self.box.run.assert_not_called()

    def test_missing_or_incomplete_list_is_retryable_at_no_cost(self):
        self.files[HEAD] = self.files[MERGED] = modules("re2")
        for reply in (None, [], {}, {"tree": []}, listing(), dict(listing("re2"), truncated=True),
                      dict(listing("re2"), truncated=0), {"truncated": False, "tree": "bad"},
                      {"truncated": False, "tree": [{"path": "re2", "type": "tree"}, {}]},
                      {"truncated": False, "tree": [{"path": "re2", "type": "tree"}, {"path": "a", "type": "commit"}]},
                      listing("re2", "invalid/path"), listing("re2", "a\nb"), listing("re2", ""), listing("re2", "."),
                      listing("re2", ".."), listing("duplicate", "duplicate"), RuntimeError("service unavailable"),
                      subprocess.TimeoutExpired("gh", 120), ValueError("malformed response")):
            with self.subTest(reply=reply):
                self.gh.reply = reply
                self.assertEqual(self.poll(), {"pr/3": "error"})
                state, desc, attempts = dc.previous(self.db, "pr/3", HEAD)
                self.assertEqual((state, attempts), ("error", 0))
                self.assertIn("Bazel Central Registry", desc)
        self.assertEqual(self.gh.writes, [])
        self.box.run.assert_not_called()
        self.mirror.archive.assert_not_called()
        self.gh.reply = listing("unrelated")
        self.assertEqual(self.poll(), {"pr/3": "success"})
        self.box.run.assert_called_once()

    def test_an_outage_preserves_previous_paid_attempts_without_triggering_a_cooldown(self):
        self.files[HEAD] = self.files[MERGED] = modules("fresh")
        for _ in range(dc.BURST_TRIES - 1):
            dc.record(self.db, "pr/3", HEAD, "error", "earlier paid attempt", tried=True)
        self.gh.reply = None
        for _ in range(dc.BURST_TRIES):
            self.assertEqual(self.poll(), {"pr/3": "error"})
        self.assertEqual(dc.previous(self.db, "pr/3", HEAD)[2], dc.BURST_TRIES - 1)
        self.assertEqual(len(self.gh.statuses), 1)
        self.assertFalse(dc.cooling(self.db, "pr/3", HEAD))
        self.box.run.assert_not_called()

    def test_an_outage_after_the_last_try_starts_no_new_wait(self):
        self.files[HEAD] = self.files[MERGED] = modules("fresh")
        for _ in range(dc.BURST_TRIES):
            dc.record(self.db, "pr/3", HEAD, "error", "earlier paid attempt", tried=True)
        self.db.execute("UPDATE checks SET updated='2000-01-01T00:00:00Z'")
        self.gh.reply = None
        self.assertEqual(self.poll(), {"pr/3": "error"})
        self.gh.reply = listing("unrelated")
        self.assertEqual(self.poll(), {"pr/3": "success"})

    def test_an_outage_of_the_other_registry_is_no_turn(self):
        self.files[HEAD] = self.files[MERGED] = modules("rules-cc")
        for reply, turns in ((None, []), (listing("rules_cc"), [3])):
            self.gh.reply = reply
            self.poll()
            self.assertEqual([n for n, in self.db.execute("SELECT pr FROM turns")], turns)

    def test_names_that_differ_only_in_case_are_the_same(self):
        for ours, theirs in (("Rules_CC", "rules_cc"), ("re2", "RE2")):
            with self.subTest(ours=ours):
                self.files[HEAD] = self.files[MERGED] = modules(ours)
                self.gh.reply = listing(theirs)
                self.assertEqual(self.poll(), {"pr/3": "failure"})
                self.db.execute("DELETE FROM checks")
                self.db.execute("DELETE FROM reports")
        self.box.run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
