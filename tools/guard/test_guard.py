"""tools/guard/guard.py against a made-up registry and a made-up tool.

    python3 -m unittest discover -s tools/guard
"""
import base64
import hashlib
import io
import json
import os
import stat
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import guard  # noqa: E402

# Says what `lib.rt` holds, so that the test sees the tool ran in the unpacked library.
TOOL = """#!/usr/bin/env python3
import json
text = open("src/lib.rt").read()
print(json.dumps({"version": "%s", "trust_score": 12, "grade": "F", "summary": {"critical": 1, "medium": 1},
    "metrics": {"fn_count": 3, "contract_coverage_pct": 5.0}, "not_parsed": [], "findings": [
    {"rule_id": "RG2", "severity": "medium", "title": "t", "file": "src/lib.rt", "line": 2, "message": text,
     "snippet": "s"},
    {"rule_id": "RG1", "severity": "critical", "title": "u", "file": "src/lib.rt", "line": 9, "message": "m"}]}))
raise SystemExit(1)
"""


def put(root, path, value):
    full = os.path.join(root, path)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w") as f:
        f.write(value if isinstance(value, str) else json.dumps(value))


def archive(body):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tar:
        info = tarfile.TarInfo("p-1/src/lib.rt")
        info.size = len(body)
        tar.addfile(info, io.BytesIO(body))
    return out.getvalue()


class Run(unittest.TestCase):
    def registry(self, top, data):
        integrity = "sha256-" + base64.b64encode(hashlib.sha256(data).digest()).decode()
        put(top, "site/catalog.json", {"modules": {"mine": {"repo": "papaonlegs/mine"},
                                                   "theirs": {"repo": "someone/theirs"}}})
        put(top, "modules/mine/metadata.json", {"versions": ["0.2.0", "0.10.0", "0.11.0"],
                                                "yanked_versions": {"0.11.0": "x"}})
        put(top, "modules/mine/0.10.0/source.json", {"url": "u", "integrity": integrity, "strip_prefix": "p-1"})

    def tool(self, top, version):
        path = os.path.join(top, "tool")
        put(top, "tool", TOOL % version)
        os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)
        return path

    def test_our_newest_version_that_is_not_yanked_and_the_tools_words_without_its_scores(self):
        data = archive(b"hello")
        with tempfile.TemporaryDirectory() as top:
            self.registry(top, data)
            result = guard.run(top, self.tool(top, guard.VERSION), [], get=lambda url: data)
        self.assertEqual(sorted(result["libraries"]), ["mine"])
        entry = result["libraries"]["mine"]
        self.assertEqual(entry["version"], "0.10.0")
        self.assertEqual(entry["summary"], {"critical": 1, "high": 0, "medium": 1, "low": 0, "info": 0})
        self.assertEqual(entry["counts"], {"fn_count": 3})
        # The critical one has no note: its number is there, and nothing that it says.
        self.assertEqual([f["rule_id"] for f in entry["findings"]], ["RG2"])
        self.assertEqual(entry["not_read_yet"], {"critical": 1})
        self.assertEqual(entry["findings"][0]["message"], "hello")
        self.assertNotIn("RG1", json.dumps(result))
        text = json.dumps(result)
        for word in ("trust_score", "grade", "snippet", "coverage_pct"):
            self.assertNotIn(word, text)

    def test_a_note_of_ours_stands_beside_its_finding_in_its_version_alone(self):
        report = {"summary": {}, "metrics": {}, "findings": [
            {"rule_id": "RG1", "severity": "low", "file": "a.rt", "line": 1},
            {"rule_id": "RG1", "severity": "low", "file": "b.rt", "line": 1}]}
        looked = [{"library": "mine", "version": "1.0.0", "rule_id": "RG1", "file": "b.rt", "severity": "low",
                   "line": 1, "note": "n"}]
        found = guard.kept(report, "mine", "1.0.0", looked)["findings"]
        self.assertEqual([f.get("our_note") for f in found], [None, "n"])
        found = guard.kept(report, "mine", "1.0.1", looked)["findings"]
        self.assertEqual([f.get("our_note") for f in found], [None, None])

    def test_a_high_finding_is_shown_only_once_it_has_been_read(self):
        report = {"summary": {}, "metrics": {}, "findings": [
            {"rule_id": "RG1", "severity": s, "file": f, "line": 1, "message": f}
            for s, f in (("critical", "a.rt"), ("high", "b.rt"), ("grave", "c.rt"), ("high", "d.rt"))]}
        looked = [{"library": "mine", "version": "1.0.0", "rule_id": "RG1", "file": "d.rt", "severity": "high",
                   "line": 1, "note": "n"}]
        entry = guard.kept(report, "mine", "1.0.0", looked)
        self.assertEqual([f["file"] for f in entry["findings"]], ["d.rt"])
        self.assertEqual(entry["not_read_yet"], {"critical": 1, "high": 1, "grave": 1})
        entry = guard.kept(report, "mine", "1.0.1", looked)
        self.assertEqual((entry["findings"], entry["not_read_yet"]["high"]), ([], 2))

    def test_a_note_covers_one_finding_and_no_other_of_its_rule_in_its_file(self):
        report = {"summary": {}, "metrics": {}, "findings": [
            {"rule_id": "RG1", "severity": s, "file": "a.rt", "line": n}
            for s, n in (("high", 80), ("high", 95), ("low", 80))]}
        note = {"library": "mine", "version": "1.0.0", "rule_id": "RG1", "file": "a.rt", "severity": "high",
                "line": 80, "note": "n"}
        entry = guard.kept(report, "mine", "1.0.0", [note])
        self.assertEqual([(f["severity"], f["line"], f.get("our_note")) for f in entry["findings"]],
                         [("high", 80, "n"), ("low", 80, None)])
        self.assertEqual(entry["not_read_yet"], {"high": 1})

    def test_refuses_a_note_that_does_not_say_which_finding_it_is_about(self):
        note = {"library": "mine", "version": "1.0.0", "rule_id": "RG1", "file": "a.rt", "severity": "high",
                "line": 80, "note": "n"}
        for key in note:
            short = {k: v for k, v in note.items() if k != key}
            with self.assertRaisesRegex(ValueError, "lacks " + key):
                guard.kept({"summary": {}, "metrics": {}, "findings": []}, "mine", "1.0.0", [short])

    def test_stops_at_other_bytes_and_at_another_version_of_the_tool(self):
        data = archive(b"hello")
        with tempfile.TemporaryDirectory() as top:
            self.registry(top, data)
            with self.assertRaisesRegex(ValueError, "not the one"):
                guard.run(top, self.tool(top, guard.VERSION), [], get=lambda url: data + b"x")
            with self.assertRaisesRegex(RuntimeError, "not " + guard.VERSION):
                guard.run(top, self.tool(top, "9.9.9"), [], get=lambda url: data)


if __name__ == "__main__":
    unittest.main()
