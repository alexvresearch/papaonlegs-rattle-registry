"""Shared-file repairs and direct owner checks with synthetic trees and a passing validator."""
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import droplet_check as dc  # noqa: E402


def data(**fields):
    return json.dumps(fields).encode()


class Repairs(unittest.TestCase):
    def merge(self, path, before, after, main=None, owner=True):
        current = before if main is None else main
        files, info = dc.merge_data({path: current}, {path: after}, {path: before}, [path], owner=owner)
        return files[path], info

    def test_invalid_values_are_rejected_even_when_shadowed(self):
        for raw in (b'{"entries":[],"_comment":1e9999,"_comment":[]}',
                    br'{"entries":[],"_comment":"\ud800","_comment":[]}',
                    br'{"entries":[],"_comment":[{"\udc00":0}],"_comment":[]}',
                    br'{"entries":[],"_comment":[["\ud800"]],"_comment":[]}',
                    br'{"entries":[],"_comment":[{"\udc00":0}]}',
                    br'{"entries":[],"_comment":[["\ud800"]]}',
                    b'{"entries":[],"_comment":-1e9999}'):
            with self.subTest(raw=raw):
                before = data(entries=[])
                actual, info = self.merge(dc.ALLOWLIST, before, raw)
                self.assertEqual(actual, before)
                self.assertIn("not valid JSON", "\n".join(info["problems"]))
        valid = br'{"entries":[],"_comment":{"\ud83d\ude00":[1e20,"\ud83d\ude00"]}}'
        self.assertEqual(dc._json(valid, strict=True), json.loads(valid))
        duplicate = br'{"entries":false,"\u0065ntries":[],"_comment":{"a":1,"a":2}}'
        self.assertEqual(dc._json(duplicate, strict=True), {"entries": [], "_comment": {"a": 2}})
        self.assertEqual(list(dc._json(b'{"a":1,"b":2,"a":3}', strict=True).items()), [("b", 2), ("a", 3)])

    def test_the_depth_limit_counts_objects_and_lists_alike(self):
        def nested(kinds):
            return "".join('{"a":' if k == "o" else "[" for k in kinds) + "0" + "".join("}" if k == "o" else "]" for k in kinds[::-1])
        for kinds in ("o" * 100, "l" * 100, "ol" * 50):
            with self.subTest(kinds=kinds[:4]):
                self.assertEqual(dc._json(nested(kinds[1:]).encode(), strict=True), json.loads(nested(kinds[1:])))
                with self.assertRaisesRegex(ValueError, "nested too deep"):
                    dc._json(nested(kinds).encode(), strict=True)

    def test_owner_can_repair_strict_json_failures_only_on_the_unchanged_file(self):
        fixed = data(entries=[], _comment="fixed")
        for raw in (b'{"entries":[],"_comment":NaN}', b'{"entries":[],"_comment":1e9999}',
                    br'{"entries":[],"_comment":"\ud800"}', br'{"entries":"\ud800","entries":[]}'):
            with self.subTest(raw=raw):
                actual, info = self.merge(dc.ALLOWLIST, raw, fixed)
                self.assertEqual((actual, info["problems"]), (fixed, []))
                self.assertIn("replaces a malformed", "\n".join(info["notes"]))
                actual, info = self.merge(dc.ALLOWLIST, raw, fixed, owner=False)
                self.assertEqual(actual, raw)
                self.assertTrue(info["problems"])

    def test_an_owner_repair_counts_changed_and_removed_modules_only(self):
        for path, before, after in (
                (dc.CAPABILITIES, data(alpha={}, beta={"1": ["io"]}), data(alpha={"1": ["io"]}, beta={"1": ["io"]})),
                (dc.CAPABILITIES, data(alpha={}), data()),
                (dc.CATALOG, data(modules={"alpha": None, "beta": {}}), data(modules={"alpha": {}, "beta": {}})),
                (dc.ALLOWLIST, data(entries=[{"module": "beta"}], bcr_modules=None),
                 data(entries=[{"module": "alpha"}, {"module": "beta"}], bcr_modules=[]))):
            with self.subTest(path=path, before=before):
                actual, info = self.merge(path, before, after)
                self.assertEqual((actual, info["problems"]), (after, []))
                self.assertEqual(info["touched"], ["alpha"])

    def test_allowlist_repair_counts_duplicate_entries_but_ignores_order(self):
        a = dict(module="alpha", version="1", finding="cap-net", reason="uses a network client")
        b = dict(a, module="beta")
        for entries, touched in (([a, b], ["alpha"]), ([b, a, a], []), ([dict(a, reason="another"), a, b], ["alpha"])):
            with self.subTest(entries=entries):
                before = data(entries=[a, a, b], bcr_modules=None)
                after = data(entries=entries, bcr_modules=[])
                actual, info = self.merge(dc.ALLOWLIST, before, after)
                self.assertEqual((actual, info["problems"], info["touched"]), (after, [], touched))

    def test_a_repair_may_not_repeat_anything_new(self):
        a = dict(module="alpha", version="1", finding="cap-net", reason="uses a network client")
        before = data(entries=[a, a], bcr_modules=None)
        for after in (data(entries=[a, a, a]), data(entries=[a, dict(a, module="beta"), dict(a, module="beta")]),
                      data(entries=[a], bcr_modules=["zlib", "zlib"])):
            with self.subTest(after=after):
                actual, info = self.merge(dc.ALLOWLIST, before, after)
                self.assertEqual(actual, before)
                self.assertIn("may stand there only once", "\n".join(info["problems"]))

    def test_a_repair_notes_every_other_key_of_the_catalogue(self):
        actual, info = self.merge(dc.CATALOG, data(modules={"alpha": None}, gone=1, same=2), data(modules={"alpha": {}}, same=2, new=None))
        self.assertEqual(info["problems"], [])
        self.assertIn("It changes `gone`, `new` in `site/catalog.json`.", info["notes"])

    def test_concurrent_edits_cannot_be_overwritten_by_a_repair_or_serialized_with_nan(self):
        after = data(alpha={"1": ["io"]})
        concurrent = data(alpha={"1": ["pure"]})
        actual, info = self.merge(dc.CAPABILITIES, data(alpha={}), after, main=concurrent)
        self.assertEqual(actual, concurrent)
        self.assertTrue(info["problems"])
        # Main's own file can be malformed by then. An edit must not replace all of it.
        for concurrent in (b"{", b"[]", data(beta=5)):
            actual, info = self.merge(dc.CAPABILITIES, data(), after, main=concurrent)
            self.assertEqual(actual, concurrent)
            self.assertIn("its current file is malformed", "\n".join(info["problems"]))
        concurrent = b'{"entries":[],"_comment":NaN}'
        actual, info = self.merge(dc.ALLOWLIST, data(entries=[]), data(entries=[], bcr_modules=["new"]), main=concurrent)
        self.assertEqual(actual, concurrent)
        self.assertTrue(info["problems"])

    def test_replacing_a_malformed_allowlist_checks_all_bcr_names(self):
        before = data(entries=[], bcr_modules=None)
        for names in (["zlib", None], [5], ["m"] * 2, ["m", "x" * 161], [str(n) for n in range(51)]):
            with self.subTest(names=names):
                actual, info = self.merge(dc.ALLOWLIST, before, data(entries=[], bcr_modules=names))
                self.assertEqual(actual, before)
                self.assertTrue(info["problems"])
        fixed = data(entries=[], bcr_modules=["zlib"])
        actual, info = self.merge(dc.ALLOWLIST, before, fixed)
        self.assertEqual((actual, info["problems"]), (fixed, []))
        self.assertIn("zlib", "\n".join(info["notes"]))


class DirectHead(unittest.TestCase):
    def check(self, main, head, changed, merged=None):
        sha, target = "a" * 40, "b" * 40
        pr = dict(number=3, user=dict(login=dc.OWNER), mergeable=True,
                  head=dict(sha=sha, repo=dict(full_name=dc.REPO)))
        gh, box, mirror = mock.Mock(), mock.Mock(metered=False), mock.Mock()
        gh.api.return_value = pr
        mirror.rev.return_value = sha
        mirror.tools_key.side_effect = lambda ref: ref
        mirror.data_files.return_value = head, []
        mirror.removed.return_value = set()
        mirror.archive.return_value = b"tools"
        box.run.return_value = dict(builds={"tools": {"ok": True}},
                                    runs=[dict(exit=0, output="PASS — 1 check\n")],
                                    differential=dict(exit=0, output="same"))
        logs = []
        checker = dc.Checker(gh, box, mirror, None, logs.append, dry_run=True, script=b"script")
        paths = ["tools/validate/BUILD.bazel", *changed]
        trees = main, head if merged is None else merged, main, paths
        checker.trees = mock.Mock(return_value=(trees, [], []))
        with mock.patch.object(dc, "previous", return_value=None):
            state = checker.check("pr/3", pr, target)
        return state, logs[-1]

    def test_an_old_head_does_not_delete_a_shared_file_added_on_main(self):
        main = {dc.ALLOWLIST: data(entries=[])}
        state, body = self.check(main, {}, [], merged=main)
        self.assertEqual(state, "success")
        self.assertNotIn("It deletes", body)
        self.assertEqual(self.check(main, {}, [dc.ALLOWLIST])[0], "failure")

    def test_a_changed_file_is_checked_at_the_head_even_when_the_merge_is_valid(self):
        main = {dc.ALLOWLIST: data(entries=[])}
        head = {dc.ALLOWLIST: data(entries=None)}
        merged = {dc.ALLOWLIST: data(entries=[], _comment="merged")}
        state, body = self.check(main, head, [dc.ALLOWLIST], merged)
        self.assertEqual(state, "failure")
        self.assertIn("shared registry data is malformed", body)

    def test_a_merge_is_read_in_full_too(self):
        for path, root in ((dc.ALLOWLIST, {"entries": []}), (dc.CATALOG, {"modules": {}}), (dc.CAPABILITIES, {})):
            with self.subTest(path=path):
                state, body = self.check({path: data(**root)}, {path: data(**root)}, [path], {path: data(**root) + b"}"})
                self.assertEqual(state, "failure")
                self.assertIn("shared registry data is malformed", body)

    def test_what_main_changed_since_is_not_the_heads_change(self):
        """The head still has main's old values, and the merge has the new ones."""
        for path, root, new in ((dc.CATALOG, {"modules": {}}, {"modules": {"alpha": {}}}),
                                (dc.ALLOWLIST, {"entries": []}, {"entries": [], "bcr_modules": ["zlib"]})):
            for old, now in ((dict(_comment="old", other=1), dict(_comment="new", other=2)), (dict(_comment="old", other=1), {})):
                with self.subTest(path=path, now=now):
                    state, body = self.check({path: data(**root, **now)}, {path: data(**new, **old)}, [path],
                                             {path: data(**new, **now)})
                    self.assertEqual(state, "success")
                    self.assertNotIn("_comment", body)
                    self.assertNotIn("`other`", body)

    def test_the_capabilities_are_checked_at_the_head_too(self):
        state, body = self.check({dc.CAPABILITIES: b"{}"}, {dc.CAPABILITIES: b'{"alpha":null}'}, [dc.CAPABILITIES])
        self.assertEqual(state, "failure")
        self.assertIn("shared registry data is malformed", body)

    def test_the_owner_can_repair_a_file_and_change_the_tools_at_once(self):
        main = {dc.ALLOWLIST: data(entries=[], bcr_modules=None)}
        state, body = self.check(main, {dc.ALLOWLIST: data(entries=[], bcr_modules=["zlib"])}, [dc.ALLOWLIST])
        self.assertEqual(state, "success")
        self.assertIn("replaces a malformed", body)
        self.assertIn("zlib", body)

    def test_a_comment_is_reported_without_claiming_the_head_was_edited(self):
        for path, root in ((dc.ALLOWLIST, {"entries": []}), (dc.CATALOG, {"modules": {}})):
            with self.subTest(path=path):
                main = {path: data(**root, _comment="old")}
                head = {path: data(**root, _comment="new")}
                state, body = self.check(main, head, [path])
                self.assertEqual(state, "success")
                self.assertIn("_comment", body)
                self.assertNotIn("were left out", body)
                self.assertNotIn("_comment", self.check(main, head, [], merged=main)[1])
        state, body = self.check({dc.CATALOG: data(modules={})}, {dc.CATALOG: data(modules={}, other=1)}, [dc.CATALOG])
        self.assertEqual(state, "success")
        self.assertIn("It changes `other` in", body)

    def test_bcr_names_are_checked_even_when_the_owners_tools_pass(self):
        main = {dc.ALLOWLIST: data(entries=[], bcr_modules=["had_before"])}
        for names in (["had_before", None], ["had_before", "x" * 161], [str(n) for n in range(51)]):
            with self.subTest(names=names):
                head = {dc.ALLOWLIST: data(entries=[], bcr_modules=names)}
                self.assertEqual(self.check(main, head, [dc.ALLOWLIST])[0], "failure")
        head = {dc.ALLOWLIST: data(entries=[], bcr_modules=["had_before", "new_bcr"])}
        state, body = self.check(main, head, [dc.ALLOWLIST])
        self.assertEqual(state, "success")
        self.assertIn("new_bcr", body)
        self.assertNotIn("had_before", body)

    def test_only_bcr_names_added_by_the_merge_count_towards_the_limit(self):
        # Main removed the branch point's names. The owner's head still has them.
        inherited = ["inherited_%d" % i for i in range(51)]
        main = {dc.ALLOWLIST: data(entries=[], bcr_modules=[], _comment="old")}
        for added in ([], ["fresh"], ["new_%d" % i for i in range(51)]):
            with self.subTest(added=added):
                head = {dc.ALLOWLIST: data(entries=[], bcr_modules=inherited + added, _comment="new")}
                merged = {dc.ALLOWLIST: data(entries=[], bcr_modules=added, _comment="new")}
                state, body = self.check(main, head, [dc.ALLOWLIST], merged)
                self.assertEqual(state, "failure" if len(added) > 50 else "success")
                self.assertNotIn("inherited_", body)
                if state == "success":
                    self.assertIn("_comment", body)
                    self.assertEqual("in `bcr_modules`" in body, bool(added))
                    if added:
                        self.assertIn("`fresh`", body)

    def test_a_valid_merge_does_not_hide_a_nontext_bcr_name_on_the_head(self):
        main = {dc.ALLOWLIST: data(entries=[], bcr_modules=[])}
        head = {dc.ALLOWLIST: data(entries=[], bcr_modules=[False], _comment="new")}
        merged = {dc.ALLOWLIST: data(entries=[], bcr_modules=[], _comment="new")}
        state, body = self.check(main, head, [dc.ALLOWLIST], merged)
        self.assertEqual(state, "failure")
        self.assertIn("must all be text", body)


if __name__ == "__main__":
    unittest.main()
