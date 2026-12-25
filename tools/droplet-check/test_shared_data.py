"""The proposed shared files must still be checkable after the data-level merge."""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import droplet_check as dc  # noqa: E402


def encoded(x):
    return json.dumps(x).encode()


class SharedData(unittest.TestCase):
    meta = "modules/alpha/metadata.json"

    def setUp(self):
        self.main = {dc.ALLOWLIST: encoded({"entries": []}), dc.CATALOG: encoded({"modules": {}}),
                     dc.CAPABILITIES: encoded({})}

    def merge(self, path, raw, owner=False):
        head = dict(self.main)
        head[self.meta] = b'{"versions":["1"]}'
        if raw is None:
            del head[path]
        else:
            head[path] = raw
        return dc.merge_data(self.main, head, self.main, [path, self.meta], owner=owner)

    def rejected(self, path, raw):
        for owner in (False, True):
            with self.subTest(path=path, owner=owner, data=raw):
                files, info = self.merge(path, raw, owner)
                self.assertIn(self.meta, files)
                self.assertIn(path, "\n".join(info["problems"]))
                self.assertEqual(files.get(path), self.main[path])

    def test_missing_and_nonobject_shared_files(self):
        for path in self.main:
            for raw in (None, b"null", b"false", b"[]"):
                self.rejected(path, raw)
        for raw in (b"{}", b'{"modules":null}'):
            self.rejected(dc.CATALOG, raw)
        for raw in (b"{}", b'{"entries":null}', b'{"entries":{}}'):
            self.rejected(dc.ALLOWLIST, raw)

    def test_an_explicit_null_is_not_a_deleted_or_absent_entry(self):
        for entry in (None, [], 42, *({"mirror": True, "mirror_pin": pin} for pin in (None, [], ["a"], {}, {"1": None}, {"1": "a", "2": 5}))):
            self.rejected(dc.CATALOG, encoded({"modules": {"alpha": entry}}))
        self.main[dc.CATALOG] = encoded({"modules": {"alpha": {"repo": "o/a"}}})
        self.rejected(dc.CATALOG, encoded({"modules": {"alpha": None}}))
        files, info = self.merge(dc.CATALOG, encoded({"modules": {}}), owner=True)
        self.assertEqual((json.loads(files[dc.CATALOG]), info["problems"]), ({"modules": {}}, []))
        for pin in ("a", {"1": "a"}, {"1": "a", "2": "b"}):
            entry = {"repo": "o/a", "mirror": True, "mirror_pin": pin}
            files, info = self.merge(dc.CATALOG, encoded({"modules": {"alpha": entry}}))
            self.assertEqual((json.loads(files[dc.CATALOG])["modules"]["alpha"], info["problems"]), (entry, []))
        # Only a mirror needs its pin.
        entry = {"repo": "o/a", "mirror_pin": None}
        files, info = self.merge(dc.CATALOG, encoded({"modules": {"alpha": entry}}))
        self.assertEqual((json.loads(files[dc.CATALOG])["modules"]["alpha"], info["problems"]), (entry, []))
        files, info = self.merge(dc.CATALOG, encoded({"modules": {"alpha": {"repo": "o/a"}}, "extra": None}))
        self.assertIn("outside `modules` (`extra`) were not applied", "\n".join(info["notes"]))

    def test_non_json_constants_and_unpaired_surrogates(self):
        for x in (b"NaN", b"Infinity", b"-Infinity", b"1e9999", br'"\ud800"', br'{"\udc00":false}'):
            self.rejected(dc.CATALOG, b'{"modules":{"alpha":{"proof":' + x + b'}}}')
            self.rejected(dc.ALLOWLIST, b'{"entries":[],"_comment":' + x + b'}')
        self.rejected(dc.ALLOWLIST, b'{"entries":[],"_comment":NaN,"_comment":[]}')
        files, info = self.merge(dc.CATALOG, br'{"modules":{"alpha":{"proof":"\ud83d\ude00"}}}')
        self.assertFalse(info["problems"])
        self.assertEqual(json.loads(files[dc.CATALOG])["modules"]["alpha"]["proof"], "😀")

    def test_new_allowlist_keys_are_reported_and_comments_are_informational(self):
        for x in (False, None, []):
            self.rejected(dc.ALLOWLIST, encoded({"entries": [], "other": x}))
        for path in (dc.ALLOWLIST, dc.CATALOG):
            for before, after in (({}, {"_comment": ["text"]}), ({}, {"_comment": None}), ({"_comment": None}, {}),
                                  ({"_comment": "a"}, {"_comment": "b"})):
                with self.subTest(path=path, before=before, after=after):
                    root = {"entries": []} if path == dc.ALLOWLIST else {"modules": {}}
                    self.main[path] = encoded(dict(root, **before))
                    files, info = self.merge(path, encoded(dict(root, **after)))
                    self.assertFalse(info["problems"])
                    self.assertIn("_comment", "\n".join(info["notes"]))
                    self.assertEqual(files[path], self.main[path])
        # A key that main has already may stay, but not change.
        self.main[dc.ALLOWLIST] = encoded({"entries": [], "other": 1})
        self.rejected(dc.ALLOWLIST, encoded({"entries": [], "other": 2}))
        files, info = self.merge(dc.ALLOWLIST, encoded({"entries": [], "other": 1, "bcr_modules": ["zlib"]}), owner=True)
        self.assertEqual(json.loads(files[dc.ALLOWLIST]), {"entries": [], "other": 1, "bcr_modules": ["zlib"]})
        self.assertFalse(info["problems"])

    def test_nothing_may_be_repeated_that_main_does_not_repeat(self):
        """If one of the copies were removed later, the other would stay unseen."""
        a = {"module": "alpha", "version": "1", "finding": "cap-net", "reason": "a"}
        for path, raw in ((dc.ALLOWLIST, encoded({"entries": [a, a]})), (dc.ALLOWLIST, encoded({"entries": [a, dict(a, reason="b")]})),
                          (dc.ALLOWLIST, encoded({"entries": [5, 5]})), (dc.ALLOWLIST, encoded({"entries": [], "bcr_modules": ["x", "x"]})),
                          (dc.ALLOWLIST, b'{"entries":[{"module":"beta"}],"entries":[]}'),
                          (dc.CATALOG, b'{"modules":{"alpha":{"proof":"x","proof":"y"}}}'),
                          (dc.CAPABILITIES, b'{"alpha":{"1":["net"],"1":["io"]}}')):
            self.rejected(path, raw)
            self.assertIn("may stand there only once", "\n".join(self.merge(path, raw)[1]["problems"]))
        # What main repeats already may stay.
        self.main[dc.ALLOWLIST] = b'{"entries":[5,5],"_comment":1,"_comment":2,"bcr_modules":["x","x"]}'
        files, info = self.merge(dc.ALLOWLIST, self.main[dc.ALLOWLIST].replace(b"[5,5]", b"[5," + encoded(a) + b",5]"), owner=True)
        self.assertEqual(info["problems"], [])
        self.assertIn(a, json.loads(files[dc.ALLOWLIST])["entries"])

    def test_invalid_capabilities_and_removing_the_last_version(self):
        for x in (None, [], {}, {"1": None}, {"1": []}, {"1": [None]}, {"1": "io"}):
            self.rejected(dc.CAPABILITIES, encoded({"alpha": x}))
        self.main[dc.CAPABILITIES] = encoded({"alpha": {"1": ["io"]}})
        files, info = self.merge(dc.CAPABILITIES, b"{}", owner=True)
        self.assertEqual((json.loads(files[dc.CAPABILITIES]), info["problems"]), ({}, []))

    def test_owner_repairs_a_malformed_allowlist(self):
        for raw in (b'{"entries":[],"bcr_modules":null}', b'{"entries":2}', b"null", b"{"):
            with self.subTest(old=raw):
                self.main[dc.ALLOWLIST] = raw
                replacement = {"entries": [], "bcr_modules": []}
                files, info = self.merge(dc.ALLOWLIST, encoded(replacement), owner=True)
                self.assertEqual((json.loads(files[dc.ALLOWLIST]), info["problems"]), (replacement, []))


if __name__ == "__main__":
    unittest.main()
