#!/usr/bin/env python3
"""Tests for tools/droplet-check, against recorded GitHub responses and a fake droplet.

No network, no droplet, no Bazel: GitHub is answered from testdata/ (recorded
from the live API for open pull request #3, a fork's), the droplet by a fake
that keeps the bundle it was sent and answers with a recorded result, and the
repository by a local git repository built here.

    python3 -m unittest discover -s tools/droplet-check -v
"""

import collections
import contextlib
import copy
import glob
import gzip
import hashlib
import http.client
import io
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
import unittest.mock
import urllib.error

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.dont_write_bytecode = True

import droplet_check as dc  # noqa: E402
import remote  # noqa: E402

remote.WAITS = (0, 0)  # no test waits for a download that fails
DATA = os.path.join(HERE, "testdata")


def setUpModule():
    """Every folder that these tests make goes into one, which is deleted after them."""
    top = tempfile.TemporaryDirectory(prefix="droplet-check-tests-")
    unittest.addModuleCleanup(top.cleanup)
    unittest.addModuleCleanup(setattr, tempfile, "tempdir", tempfile.tempdir)
    tempfile.tempdir = top.name


def recorded(name):
    with open(os.path.join(DATA, name)) as f:
        return json.load(f)


def git(*args, cwd=None):
    env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
               GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid",
               GIT_AUTHOR_DATE="2000-01-01T00:00:00Z", GIT_COMMITTER_DATE="2000-01-01T00:00:00Z",
               GIT_CONFIG_NOSYSTEM="1", HOME=cwd or "/nonexistent")
    return subprocess.run(["git", *args], cwd=cwd, env=env, check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout.decode().strip()


def write(root, path, text):
    p = os.path.join(root, path)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as f:
        f.write(text)


def members(tar_bytes, compressed=False):
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz" if compressed else "r:") as t:
        return {m.name: m for m in t.getmembers()}


class FakeGitHub:
    """Answers GETs from recorded responses; keeps every write."""

    def __init__(self, responses):
        self.responses = responses
        self.writes = []
        self.next_comment = 1000

    def api(self, method, path, body=None):
        if method == "GET":
            key = path.split("per_page=")[0].rstrip("?&")
            if key not in self.responses:
                raise RuntimeError("no recorded response for " + key)
            return copy.deepcopy(self.responses[key])
        self.writes.append((method, path, body))
        if path.endswith("/comments") and method == "POST":
            self.next_comment += 1
            return {"id": self.next_comment, "html_url": "https://github.com/x/y/pull/3#issuecomment-%d" % self.next_comment}
        if "/issues/comments/" in path:
            cid = int(path.rsplit("/", 1)[1])
            return {"id": cid, "html_url": "https://github.com/x/y/pull/3#issuecomment-%d" % cid}
        return {}

    def pages(self, path):
        return self.api("GET", path)

    def statuses(self):
        return [(p.rsplit("/", 1)[1][:7], b["state"], b["description"]) for m, p, b in self.writes if "/statuses/" in p]

    def comment_writes(self):
        return [(m, p) for m, p, b in self.writes if "comments" in p]


class FakeDroplet:
    metered = False

    def __init__(self, result, up=True):
        self.result, self.up = result, up
        self.bundles = []

    def reachable(self):
        return self.up

    def run(self, script, bundle):
        assert script.startswith(b"#!/usr/bin/env python3")
        parts = {}
        with tarfile.open(fileobj=io.BytesIO(bundle), mode="r:") as t:
            for m in t.getmembers():
                parts[m.name] = t.extractfile(m).read()
        parts["job"] = json.loads(parts["job.json"])
        self.bundles.append(parts)
        return copy.deepcopy(self.result)


class Plans(unittest.TestCase):
    """Who gets whose tools: the recorded fork pull request #3, and variations on it."""

    main_sha, main_key, pr_key = "m" * 40, "main-key", "pr-key"

    def test_recorded_fork_pr_gets_mains_tools_and_is_merged_onto_main(self):
        pr, files = recorded("pull-3.json"), recorded("pull-3-files.json")
        self.assertFalse(dc.is_owner_pr(pr))
        plan = dc.plan_pr(pr, files, self.main_sha, self.main_key, self.pr_key)
        self.assertEqual(plan["trust"], "fork")
        self.assertEqual((plan["tools_sha"], plan["tools_key"]), (self.main_sha, self.main_key))
        self.assertFalse(plan["differential"])
        self.assertFalse(plan["compare_main"])
        self.assertTrue(plan["merge"])
        self.assertIs(plan["mergeable"], False)
        self.assertEqual(plan["notes"], [])  # the conflict is reported by the verdict, as not mattering
        self.assertEqual(dc.changed_build_paths(files), [])

    def test_fork_pr_changing_tools_does_not_get_its_tools_run(self):
        pr, files = recorded("pull-3.json"), recorded("pull-3-files.json")
        files += [{"filename": "tools/ci/validate.py", "status": "modified"},
                  {"filename": "tools/check/src/lib.rt", "status": "modified"},
                  {"filename": "MODULE.bazel", "status": "modified"},
                  {"filename": "tools/scan/new.rt", "previous_filename": "tools/scan/old.rt", "status": "renamed"}]
        plan = dc.plan_pr(pr, files, self.main_sha, self.main_key, self.pr_key)
        self.assertEqual(plan["tools_sha"], self.main_sha)
        self.assertEqual(plan["tools_key"], self.main_key)
        self.assertEqual(plan["workspace"], "src-main")
        self.assertFalse(plan["differential"])
        note = [n for n in plan["notes"] if "not run" in n]
        self.assertEqual(len(note), 1)
        for f in ("tools/ci/validate.py", "tools/check/src/lib.rt", "MODULE.bazel", "tools/scan/old.rt"):
            self.assertIn(f, note[0])

    def test_owner_branch_pr_is_checked_by_its_own_tools(self):
        pr = recorded("pull-3.json")
        pr["user"]["login"] = dc.OWNER
        pr["head"]["repo"]["full_name"] = dc.REPO
        pr["mergeable"] = True
        files = [{"filename": "tools/ci/validate.py"}]
        plan = dc.plan_pr(pr, files, self.main_sha, self.main_key, self.pr_key)
        self.assertEqual(plan["trust"], "owner")
        self.assertEqual((plan["tools_sha"], plan["tools_key"]), (pr["head"]["sha"], self.pr_key))
        self.assertEqual((plan["workspace"], plan["output_base"]), ("src-pr", "registry-check-pr"))
        self.assertTrue(plan["differential"])
        self.assertTrue(plan["compare_main"])
        self.assertFalse(plan["merge"])  # its own tools: self-hosting, its head as it is
        self.assertEqual(plan["notes"], [])
        same = dc.plan_pr(pr, files, self.main_sha, self.main_key, self.main_key)
        self.assertEqual(same["workspace"], "src-main")
        self.assertFalse(same["compare_main"])
        self.assertTrue(same["merge"])  # main's tools: merged onto main like anyone's

    def test_owner_login_from_a_fork_or_another_author_on_a_branch_is_not_trusted(self):
        pr = recorded("pull-3.json")
        pr["user"]["login"] = dc.OWNER  # the owner's login, but the head is someone's fork
        self.assertFalse(dc.is_owner_pr(pr))
        self.assertEqual(dc.plan_pr(pr, [], self.main_sha, self.main_key, self.pr_key)["tools_sha"], self.main_sha)
        pr = recorded("pull-3.json")
        pr["head"]["repo"]["full_name"] = dc.REPO  # a branch here, by someone else
        self.assertFalse(dc.is_owner_pr(pr))
        plan = dc.plan_pr(pr, [{"filename": "tools/x"}], self.main_sha, self.main_key, self.pr_key)
        self.assertEqual((plan["trust"], plan["tools_sha"]), ("other", self.main_sha))

    def test_deleted_head_repository_is_not_trusted(self):
        pr = recorded("pull-3.json")
        pr["head"]["repo"] = None
        self.assertFalse(dc.is_owner_pr(pr))


class Verdicts(unittest.TestCase):
    """The whole-output verdict, still used for main and for an owner's pull
    request that changes the tools."""

    def plan(self):
        pr = recorded("pull-3.json")
        pr["user"]["login"] = dc.OWNER
        pr["head"]["repo"]["full_name"] = dc.REPO
        return dc.plan_pr(pr, recorded("pull-3-files.json"), "m" * 40, "k", "k2")

    def test_recorded_failure(self):
        state, desc, notes, blocks = dc.verdict(self.plan(), dict(recorded("result-pull-3.json"), differential={
            "exit": 0, "output": "all 59 runs identical, byte for byte (1 lines)\n"}))
        self.assertEqual(state, "failure")
        self.assertTrue(desc.startswith("FAILED: 2 problem(s), PR's own tools"), desc)
        self.assertIn("conflicts with main", desc)
        self.assertLessEqual(len(desc), 140)
        body = dc.comment_body(self.plan(), state, desc, notes, blocks)
        self.assertTrue(body.startswith(dc.MARKER))
        self.assertIn("<details>", body)
        self.assertIn("FAILED — 2 problem(s)", body)

    def test_unreachable_and_build_failures(self):
        self.assertEqual(dc.verdict(self.plan(), None)[:2], ("error", dc.UNREACHABLE))
        r = {"builds": {"tools": {"ok": False, "log": "ERROR: x"}}}
        fork = dc.plan_pr(recorded("pull-3.json"), [], "m" * 40, "k", "k2")
        self.assertEqual(dc.scoped_verdict(fork, r)[0], "error")
        self.assertEqual(dc.scoped_verdict(fork, None)[:2], ("error", dc.UNREACHABLE))
        owner = dict(self.plan(), trust="owner", workspace="src-pr")
        self.assertEqual(dc.verdict(owner, r)[:2], ("failure", "this PR's tools/validate does not build"))

    def test_pass_and_differential(self):
        ok = {"builds": {"tools": {"ok": True}}, "notes": [],
              "runs": [{"exit": 0, "output": "  ok   a\n\nPASS — 7 check(s), every module entry checks out\n"}],
              "differential": {"exit": 0, "output": "same x\nall 1 runs identical, byte for byte (1 lines)\n"}}
        main = dc.plan_main("a" * 40, "k")
        self.assertEqual(dc.verdict(main, ok)[:2], ("success", "PASS: 7 checks, main's tools"))
        bad = copy.deepcopy(ok)
        bad["differential"] = {"exit": 1, "output": "DIFF x\n1 of 1 run(s) differ (1 lines compared)\n"}
        state, desc, notes, _ = dc.verdict(main, bad)
        self.assertEqual(state, "failure")
        self.assertIn("Python port", desc)

    def test_a_run_that_fails_only_for_what_the_box_could_not_fetch_is_an_error(self):
        """A failure is final: main stayed one for good after a single network error."""
        scan, stale = "  unacknowledged curdle@0.1.0 provenance-unavailable\n", "  note stale allowlist entry other@1 cap-net\n"
        gone = "  FAIL %s@0.2.1: artifact is not in the cache, so its integrity could not be checked\n"
        fetch = {"exit": 1, "output": "FAIL curdle@0.1.0: fetch failed, so cannot archive 1 (1): no answer after 134 ms"}
        same, differs = {"exit": 0, "output": "all 1 runs identical"}, {"exit": 1, "output": "1 of 1 run(s) differ"}
        again = "no verdict: something could not be fetched on the box for %s; checked again"

        def judge(plan, *lines, fetch=fetch, unfetched=("tar",), differential=same, **more):
            run = failing_run(*lines, **more)
            state, desc, _, _ = dc.verdict(plan, {"builds": {"tools": {"ok": True}}, "notes": [], "runs": [run],
                                                  "fetch_upstream": fetch, "unfetched": list(unfetched),
                                                  "differential": differential})
            self.assertLessEqual(len(desc), 140)
            return state, desc
        for plan in (dc.plan_main("a" * 40, "k"), self.plan()):
            self.assertEqual(judge(plan, scan + stale), ("error", again % "curdle"))
            self.assertEqual(judge(plan, scan, gone % "tar" + gone % "a", unfetched=["tar", "a"]),
                             ("error", again % "a, curdle, tar"))
            five = ["tar", "a", "d", "c", "b"]
            self.assertEqual(judge(plan, "", "".join(gone % m for m in five), unfetched=five, fetch={}),
                             ("error", again % "a, b, c and 2 more"))
            # Anything else that fails is a failure as before, also if the network failed as well.
            for lines, more in (((scan + "  unacknowledged coilson@0.1.2 binary:x\n",), {}),
                                ((scan, gone % "tar"), {"unfetched": ()}),
                                ((scan, "  FAIL x\n"), {}),
                                ((scan,), {"more": 1}),
                                ((scan,), {"fetch": dict(fetch, output=fetch["output"] + "\nFAIL coilson@0.1.2: no tag v0.1.2")}),
                                ((scan,), {"fetch": {"exit": 1, "output": "FAIL curdle@0.1.0: o/curdle has no tag v0.1.0"}}),
                                ((scan,), {"differential": differs}), ((scan,), {"differential": None})):
                self.assertEqual(judge(plan, *lines, **more)[0], "failure", (lines, more))
            # What is acknowledged fails nothing.
            self.assertEqual(judge(plan)[0], "success")

    def test_fence_outgrows_backticks_in_output(self):
        self.assertEqual(dc.fence("a ```` b"), "`````")
        self.assertNotIn("10.1.2.3", dc.ipv4_free("from 10.1.2.3 and 100.64.0.1"))
        self.assertIn("rattle_x@1.2.3.4", dc.ipv4_free("rattle_x@1.2.3.4"))


def j(obj):
    return (json.dumps(obj, indent=2) + "\n").encode()


def entry(module, version, finding, reason="a reason long enough"):
    return {"module": module, "version": version, "finding": finding, "reason": reason}


class MergeData(unittest.TestCase):
    """merge_data: main's data, with only what the pull request may change laid over it."""

    def trees(self):
        base = {
            "bazel_registry.json": b"{}\n",
            "modules/coilson/metadata.json": b'{"versions": ["0.1.2"]}\n',
            "modules/coilson/0.1.2/source.json": b'{"url": "u", "integrity": "i"}\n',
            "site/catalog.json": j({"modules": {"coilson": {"caveats": "old"}}}),
        }
        main = dict(base)
        main["site/catalog.json"] = j({"_comment": ["x"], "modules": {
            "coilson": {"caveats": "fixed: Rust dialect, IO"}, "curdle": {"proof": "#![total]"}}})
        main["security/allowlist.json"] = j({"bcr_modules": ["platforms"], "entries": [
            entry("coilson", "0.1.2", "cap-io"), entry("curdle", "0.1.0", "cap-net")]})
        main["security/capabilities.json"] = j({"coilson": {"0.1.2": ["dialect", "io"]}})
        main["modules/curdle/metadata.json"] = b'{"versions": ["0.1.0"]}\n'
        return main, base

    def test_stale_fork_gets_mains_allowlist_and_catalogue(self):
        """PR #3's shape: branched before security/allowlist.json and main's catalogue fixes."""
        main, base = self.trees()
        head = dict(base)
        head["modules/rattle_parallel/metadata.json"] = b'{"versions": ["0.1.0"]}\n'
        head["modules/rattle_parallel/0.1.0/source.json"] = b'{"url": "p", "integrity": "q"}\n'
        head["site/catalog.json"] = j({"modules": {"coilson": {"caveats": "old"},
                                                   "rattle_parallel": {"proof": "#![total]"}}})
        changed = ["README.md", "modules/rattle_parallel/0.1.0/source.json",
                   "modules/rattle_parallel/metadata.json", "site/catalog.json"]
        files, info = dc.merge_data(main, head, base, changed)
        self.assertEqual(info["touched"], ["rattle_parallel"])
        self.assertEqual(info["problems"], [])
        self.assertEqual(info["conflicts"], [])
        self.assertEqual(files["security/allowlist.json"], main["security/allowlist.json"])  # byte for byte
        self.assertEqual(files["security/capabilities.json"], main["security/capabilities.json"])
        cat = json.loads(files["site/catalog.json"])
        self.assertEqual(cat["modules"]["coilson"], {"caveats": "fixed: Rust dialect, IO"})  # main's fix kept
        self.assertEqual(cat["modules"]["rattle_parallel"], {"proof": "#![total]"})
        self.assertIn("curdle", cat["modules"])  # main's newer entry kept
        self.assertEqual(cat["_comment"], ["x"])
        self.assertEqual(files["modules/rattle_parallel/0.1.0/source.json"], b'{"url": "p", "integrity": "q"}\n')
        self.assertIn("modules/curdle/metadata.json", files)
        self.assertNotIn("README.md", files)

    def test_fork_may_add_entries_for_its_own_modules_only(self):
        main, base = self.trees()
        head = dict(main)  # up to date with main this time
        base = dict(main)
        head["modules/coilson/metadata.json"] = b'{"versions": ["0.1.2", "0.1.3"]}\n'
        head["modules/coilson/0.1.3/source.json"] = b'{"url": "v", "integrity": "w"}\n'
        al = json.loads(main["security/allowlist.json"])
        al["entries"].append(entry("coilson", "0.1.3", "cap-io"))  # new version of a touched module: fine
        head["security/allowlist.json"] = j(al)
        caps = json.loads(main["security/capabilities.json"])
        caps["coilson"]["0.1.3"] = ["io"]
        head["security/capabilities.json"] = j(caps)
        changed = ["modules/coilson/0.1.3/source.json", "modules/coilson/metadata.json",
                   "security/allowlist.json", "security/capabilities.json"]
        files, info = dc.merge_data(main, head, base, changed)
        self.assertEqual(info["problems"], [])
        self.assertIn(entry("coilson", "0.1.3", "cap-io"), json.loads(files["security/allowlist.json"])["entries"])
        self.assertEqual(json.loads(files["security/capabilities.json"])["coilson"]["0.1.3"], ["io"])

    def test_fork_editing_mains_allowlist_is_a_problem_and_not_applied(self):
        main, base = self.trees()
        base = dict(main)
        head = dict(main)
        head["modules/coilson/0.1.3/source.json"] = b"{}\n"
        al = json.loads(main["security/allowlist.json"])
        al["entries"][0]["reason"] = "trust me, it is fine"  # main's entry for a module it touches
        al["entries"] = [e for e in al["entries"] if e["module"] != "curdle"]  # main's entry, untouched module
        al["entries"].append(entry("rattle_crypto", "0.1.0", "cap-dialect"))  # untouched module
        al["bcr_modules"] = ["rules_cc"]  # drops platforms, adds rules_cc
        head["security/allowlist.json"] = j(al)
        caps = json.loads(main["security/capabilities.json"])
        caps["coilson"]["0.1.2"] = ["pure"]
        caps["curdle"] = {"0.1.0": ["pure"]}
        head["security/capabilities.json"] = j(caps)
        cat = json.loads(main["site/catalog.json"])
        cat["modules"]["curdle"]["caveats"] = "none"
        head["site/catalog.json"] = j(cat)
        head["bazel_registry.json"] = b'{"mirrors": ["https://evil.example/"]}\n'
        changed = ["bazel_registry.json", "modules/coilson/0.1.3/source.json", "security/allowlist.json",
                   "security/capabilities.json", "site/catalog.json"]
        files, info = dc.merge_data(main, head, base, changed)
        problems = "\n".join(info["problems"])
        for want in ("changes main's allowlist entry `coilson@0.1.2 cap-io`",
                     "removes main's allowlist entry `curdle@0.1.0 cap-net`",
                     "allowlist entry for `rattle_crypto`, a module it does not touch",
                     "removes `platforms` from `bcr_modules`",
                     "changes main's capabilities for `coilson@0.1.2`",
                     "capabilities of `curdle@0.1.0`",
                     "`site/catalog.json` entry of `curdle`",
                     "changes `bazel_registry.json`"):
            self.assertIn(want, problems)
        self.assertEqual(len(info["problems"]), 8, problems)
        al = json.loads(files["security/allowlist.json"])
        self.assertEqual(al["entries"], json.loads(main["security/allowlist.json"])["entries"])  # untouched
        self.assertEqual(al["bcr_modules"], ["platforms", "rules_cc"])  # an addition is applied, and noted
        self.assertTrue(any("rules_cc" in n for n in info["notes"]))
        self.assertEqual(files["security/capabilities.json"], main["security/capabilities.json"])
        self.assertEqual(files["site/catalog.json"], main["site/catalog.json"])
        self.assertEqual(files["bazel_registry.json"], main["bazel_registry.json"])

    def test_deleting_the_allowlist_is_not_applied(self):
        main, base = self.trees()
        base = dict(main)
        head = {k: v for k, v in main.items() if k != "security/allowlist.json"}
        files, info = dc.merge_data(main, head, base, ["security/allowlist.json"])
        self.assertEqual(files["security/allowlist.json"], main["security/allowlist.json"])
        self.assertIn("deletes `security/allowlist.json`", info["problems"][0])

    def test_unparseable_head_files_are_problems(self):
        main, base = self.trees()
        base = dict(main)
        head = dict(main, **{"site/catalog.json": b"{not json", "security/allowlist.json": b"[1,"})
        files, info = dc.merge_data(main, head, base, ["site/catalog.json", "security/allowlist.json"])
        self.assertEqual(len(info["problems"]), 2)
        self.assertEqual(files["site/catalog.json"], main["site/catalog.json"])

    def test_json_that_cannot_be_written_again(self):
        """Nested too deep, or with half a surrogate pair, it used to end the check of every pull request."""
        main, base = self.trees()
        base = dict(main)
        own = {"modules/m/metadata.json": b"{}"}
        added = {dc.CATALOG: lambda x: x["modules"].update(m="DEEP"), dc.CAPABILITIES: lambda x: x.update(m={"1": "DEEP"}),
                 dc.ALLOWLIST: lambda x: x["entries"].append(dict(entry("m", "1", "cap-io"), more="DEEP"))}
        for depth, applied in ((90, True), (400, False), (3000, False), (300000, False)):
            for path, add in added.items():
                x = json.loads(main[path])
                add(x)
                deep = j(x).replace(b'"DEEP"', b"[" * depth + b"]" * depth)
                files, info = dc.merge_data(main, dict(main, **own, **{path: deep}), base, [path, *own])
                self.assertIn("modules/m/metadata.json", files)
                if applied:
                    self.assertEqual((json.loads(files[path]), info["problems"]), (json.loads(deep), []))
                else:
                    self.assertEqual(files[path], main[path])
                    self.assertIn("nested too deep", info["problems"][0])
        with unittest.mock.patch.object(dc, "MAX_JSON", len(main[dc.CATALOG]) - 1):
            files, info = dc.merge_data(main, dict(main, **own, **{dc.CATALOG: b"{}"}), base, [dc.CATALOG, *own])
        self.assertIn("too large", info["problems"][0])
        half = json.loads(main[dc.CATALOG])
        half["modules"]["m"] = {"proof": "\ud800 \u00e9 \udfff", "\udc00": "\U0001f600"}
        files, info = dc.merge_data(main, dict(main, **own, **{dc.CATALOG: j(half)}), base, [dc.CATALOG, *own])
        self.assertEqual((json.loads(files[dc.CATALOG]), info["problems"]), (half, []))
        self.assertIn('"\\ud800 \u00e9 \\udfff"'.encode(), files[dc.CATALOG])

    def test_owner_may_change_mains_entries_and_those_modules_count_as_touched(self):
        main, base = self.trees()
        base = dict(main)
        head = dict(main)
        al = json.loads(main["security/allowlist.json"])
        al["entries"][1]["reason"] = "a better reason, after review"
        head["security/allowlist.json"] = j(al)
        files, info = dc.merge_data(main, head, base, ["security/allowlist.json"], owner=True)
        self.assertEqual(info["problems"], [])
        self.assertEqual(info["touched"], ["curdle"])
        self.assertEqual(json.loads(files["security/allowlist.json"])["entries"][1]["reason"],
                         "a better reason, after review")

    def test_a_folder_name_that_would_garble_a_line_is_not_applied(self):
        main, base = self.trees()
        base = dict(main)
        for bad in ("two words/1.0.0", "coilson/1.0.0 cap-x", "good@1.0.0 cap-io x/1.0.0", "zeta/0.1.0:", "\u00e9/1",
                    "curdle@0.1.0 cap-net\nzz/1.0.0", "coilson/1\u2028", "coilson/1\r", "coilson/`1`"):
            path = "modules/%s/source.json" % bad
            for owner in (False, True):
                files, info = dc.merge_data(main, dict(main, **{path: b"{}\n"}), base, [path], owner=owner)
                self.assertEqual(files, main, bad)
                self.assertEqual(len(info["problems"]), 1, bad)
                self.assertIn("may hold only letters, digits", info["problems"][0])
                self.assertIn(dc.code(json.dumps(bad)), info["problems"][0])
                self.assertEqual((info["touched"], info["changed"]), ([], {}), bad)
        # One that is already on main can be taken away, and an ordinary name is taken.
        worse = dict(main, **{"modules/two words/metadata.json": b"{}\n"})
        files, info = dc.merge_data(worse, main, worse, ["modules/two words/metadata.json"])
        self.assertEqual((files, info["problems"]), (main, []))
        good = {"modules/a.b_C-9/1.0.0-rc.1+b/source.json": b"{}\n", "modules/a.b_C-9/metadata.json": b"{}\n"}
        files, info = dc.merge_data(main, dict(main, **good), base, sorted(good))
        self.assertEqual((files, info["problems"], info["touched"]), (dict(main, **good), [], ["a.b_C-9"]))

    def test_a_bcr_modules_value_that_is_not_text_is_a_problem(self):
        """It used to be left out, so the check passed what makes main fail once merged."""
        main, base = self.trees()
        base = dict(main)
        al = json.loads(main["security/allowlist.json"])
        for value in (5, None, True, ["rules_cc"], {"name": "rules_cc"}):
            head = dict(main, **{"security/allowlist.json": j(dict(al, bcr_modules=["platforms", value, "rules_cc"]))})
            for owner in (False, True):
                files, info = dc.merge_data(main, head, base, ["security/allowlist.json"], owner=owner)
                self.assertEqual([p[:33] for p in info["problems"]], ["It adds a value that is not text "], value)
                self.assertEqual(json.loads(files["security/allowlist.json"])["bcr_modules"], ["platforms", "rules_cc"])
        for value in ("platforms", {"platforms": 1}, None, 5):
            head = dict(main, **{"security/allowlist.json": j(dict(al, bcr_modules=value))})
            files, info = dc.merge_data(main, head, base, ["security/allowlist.json"], owner=True)
            self.assertEqual(len(info["problems"]), 1, value)
            self.assertIn("something other than a list of names", info["problems"][0])
            self.assertEqual(files, main)
        # The owner can take one away from main.
        broken = dict(main, **{"security/allowlist.json": j(dict(al, bcr_modules=["platforms", 5]))})
        files, info = dc.merge_data(broken, main, broken, ["security/allowlist.json"], owner=True)
        self.assertEqual((json.loads(files["security/allowlist.json"]), info["problems"]), (al, []))

    def test_which_versions_a_pull_request_changes(self):
        main, _ = self.trees()
        meta, src = "modules/coilson/metadata.json", "modules/coilson/0.1.2/source.json"
        al, caps, cat = (json.loads(main[p]) for p in (dc.ALLOWLIST, dc.CAPABILITIES, dc.CATALOG))
        for change, want in (
                ({}, {}),
                ({"modules/coilson/0.1.3/source.json": b"{}", meta: b'{"versions": ["0.1.2", "0.1.3"]}'}, ["0.1.3"]),
                ({meta: b'{"versions": ["0.1.2", "0.1.3"]}'}, ["0.1.3"]),
                ({meta: b'{"versions": []}'}, ["0.1.2"]),
                ({src: b"{}"}, ["0.1.2"]),
                ({src: None}, ["0.1.2"]),
                ({meta: b'{"homepage": "https://github.com/o/r", "versions": ["0.1.2"]}'}, [None]),
                ({meta: b'{"versions": "0.1.2"}'}, [None]),
                ({meta: b"{"}, [None]),
                ({meta: None}, [None]),
                ({"modules/coilson/README": b"x"}, [None]),
                ({dc.CATALOG: j(dict(cat, modules=dict(cat["modules"], coilson={"mirror_pin": "abc"})))}, [None]),
                ({dc.ALLOWLIST: j(dict(al, entries=al["entries"] + [entry("coilson", "0.1.2", "cap-net")]))}, ["0.1.2"]),
                ({dc.ALLOWLIST: j(dict(al, entries=[entry("coilson", "0.1.2", "cap-io", "another reason")] +
                                       al["entries"][1:]))}, ["0.1.2"]),
                ({dc.ALLOWLIST: j(dict(al, entries=al["entries"][1:]))}, ["0.1.2"]),
                ({dc.CAPABILITIES: j({"coilson": {"0.1.2": caps["coilson"]["0.1.2"], "0.1.3": ["io"]}})}, ["0.1.3"])):
            merged = {k: v for k, v in dict(main, **change).items() if v is not None}
            self.assertEqual(dc.versions_changed(main, merged), {"coilson": want} if want else {}, change)

    def test_module_files_changed_on_both_sides_are_noted_and_the_heads_used(self):
        main, base = self.trees()
        main["modules/coilson/metadata.json"] = b'{"versions": ["0.1.2", "0.2.0"]}\n'
        head = dict(base, **{"modules/coilson/metadata.json": b'{"versions": ["0.1.2", "0.1.3"]}\n'})
        files, info = dc.merge_data(main, head, base, ["modules/coilson/metadata.json"])
        self.assertEqual(info["conflicts"], ["modules/coilson/metadata.json"])
        self.assertEqual(files["modules/coilson/metadata.json"], head["modules/coilson/metadata.json"])
        # A file the head deletes goes; one it leaves alone stays main's.
        head = {k: v for k, v in base.items() if k != "modules/coilson/0.1.2/source.json"}
        files, _ = dc.merge_data(main, head, base, ["modules/coilson/0.1.2/source.json"])
        self.assertNotIn("modules/coilson/0.1.2/source.json", files)
        self.assertEqual(files["modules/coilson/metadata.json"], main["modules/coilson/metadata.json"])


def failing_run(scan="", entries="", more=0, fetch=None):
    """Main's recorded run, but these lines are in it too, where the validator prints them, and it counts them:
    each failing line is one failure, and `more` lines in the scan are failures in a form not known here."""
    text = recorded("result-pull-3-merged.json")["baseline"]["output"]
    in_scan, problems = (sum(line.startswith(("  FAIL", "  unacknowledged")) for line in x.splitlines())
                         for x in (scan, entries))
    in_scan += more
    problems += in_scan > 0
    text = text.replace("\nmalicious-code scan", entries + "\nmalicious-code scan").replace("\nPASS - ", scan + "\nPASS - ")
    if in_scan:
        text = re.sub(r"\nPASS - .*", "\nFAILED - %d unallowlisted finding(s)" % in_scan, text)
    if problems:
        text = re.sub(r"\nPASS — .*", "\nFAILED — %d problem(s)" % problems, text)
    return {"output": text, "exit": 1 if problems else 0, "fetch_upstream": fetch or {"exit": 0, "output": ""}}


class Attribution(unittest.TestCase):
    """What a pull request is responsible for, from the recorded run on PR #3 merged onto main."""

    NOTHING = "3 modules: 0 problems, 0 disclosures needed; conflicts with main"
    ONE = "3 modules: 1 problem, 0 disclosures needed; conflicts with main"
    WAITS = NOTHING + "; main is failing, not this PR: checked again once main passes"
    REPAIRS = NOTHING + "; main is failing, and passes with this PR merged"

    def plan(self, files=None, changed=None):
        plan = dc.plan_pr(recorded("pull-3.json"), files or recorded("pull-3-files.json"), "9" * 40, "k", "k2")
        plan["merge_info"] = {"touched": ["rattle_dataframe", "rattle_machine_learning", "rattle_parallel"],
                              "problems": [], "notes": [], "conflicts": [], "changed": changed or {}}
        plan["conflicted_files"] = ["README.md", "site/catalog.json"]
        return plan

    def judge(self, merged, main=None, changed=None, *, main_lines=None):
        """((state, description), the report) for a run on the merged data and one on main's own."""
        main = main or failing_run()
        result = dict(recorded("result-pull-3-merged.json"), runs=[merged], baseline=main,
                      fetch_upstream=merged["fetch_upstream"])
        state, desc, _, blocks, sections = dc.scoped_verdict(self.plan(changed=changed), result)
        if main_lines is not None:
            listed = dict(blocks).get("what main's own data fails on", "")
            self.assertCountEqual(listed.splitlines(), main_lines)
        self.assertLessEqual(len(desc), 140)
        return (state, desc), "\n".join(sections)

    def test_recorded_pull_3_merged_onto_main(self):
        result = recorded("result-pull-3-merged.json")
        self.assertIn("rattle_crypto@0.1.0 cap-dialect", result["runs"][0]["output"])  # allowed, on main
        state, desc, notes, blocks, sections = dc.scoped_verdict(self.plan(), result)
        self.assertEqual(state, "failure")
        self.assertEqual(desc, "3 modules: 0 problems, 12 disclosures needed; conflicts with main")
        body = dc.comment_body(self.plan(), state, desc, notes, blocks, sections)
        text = "\n".join(sections)
        for m in ("rattle_dataframe", "rattle_machine_learning", "rattle_parallel"):
            self.assertIn("#### `%s`" % m, text)
        for other in ("coilson", "curdle", "rattle_crypto", "rattle_journal", "allowlist: security"):
            self.assertNotIn(other, text)
        self.assertNotIn("**Problems**", text)
        self.assertEqual(text.count('"reason": ""'), 12)
        self.assertIn('"finding": "hatch-proved-false:BUILD.bazel"', text)
        self.assertIn("SECURITY.md#acknowledging-a-finding", text)
        self.assertIn("conflicts with main (`README.md`, `site/catalog.json`)", body)
        self.assertNotIn("main is failing", body)
        self.assertLess(len(body), 65000)

    def test_complete_paths_in_findings_and_stale_entries(self):
        out = ("  unacknowledged rattle_parallel@1 hatch-axiom:two words.antt\n"
               "  note stale allowlist entry rattle_parallel@1 tar-link:old link\n")
        self.assertEqual([x["finding"] for x in dc.failing_items(out)], ["hatch-axiom:two words.antt", "tar-link:old link"])
        result = recorded("result-pull-3-merged.json")
        result["runs"][0]["output"] = out + "\nFAILED — 1 problem(s)\n"
        state, desc, _, _, sections = dc.scoped_verdict(self.plan(), result)
        self.assertEqual(state, "failure")
        self.assertIn("1 disclosure needed", desc)
        self.assertIn('"finding": "hatch-axiom:two words.antt"', "\n".join(sections))
        self.assertIn("tar-link:old link", "\n".join(sections))

    def test_a_stale_entry_with_another_space_is_mentioned(self):
        for version in ("1.0.0\u00a0", "\u20281", "1:0"):
            item, = dc.failing_items("  note stale allowlist entry m@%s cap-net\n" % version)
            self.assertEqual((item["type"], item["module"], item["version"], item["finding"]), ("stale", "m", version, "cap-net"))

    def test_an_entry_is_measured_as_it_is_written(self):
        name = "hatch-axiom:" + "%" * 7000
        stub, left = dc.allowlist_stub("m", [("1", name.replace("%", "%25")), ("1", "cap-net")], report_escaped=True)
        self.assertEqual(([e["finding"] for e in json.loads("[%s]" % stub)], left), ([name, "cap-net"], 0))

    def test_allowlist_stubs_decode_report_bytes_once(self):
        findings = [("1", "tar-link:a%250Ab"), ("1", "tar-link:a%0Ab")]
        entries = json.loads("[%s]" % dc.allowlist_stub("m", findings, report_escaped=True)[0])
        self.assertEqual([e["finding"] for e in entries], ["tar-link:a%0Ab", "tar-link:a\nb"])

        entry, _ = dc.allowlist_stub("fx%25", [("1%0A", "tar-link:a%250A")], report_escaped=True)
        self.assertEqual(json.loads(entry), {"module": "fx%", "version": "1\n", "finding": "tar-link:a%0A", "reason": ""})

    def test_escaped_names_are_compared_with_the_changes_in_their_real_form(self):
        out = dc.ESCAPED_REPORT + "\n  unacknowledged fx%25@1%2B2 cap-net\n"
        for text, changed, theirs in ((out, {"fx%": ["1+2"]}, True), (out, {"fx%": [None]}, True), (out, {"fx%25": ["1+2"]}, False),
                                      (out, {"fx%": ["1%2B2"]}, False), (out.split("\n", 1)[1], {"fx%": ["1+2"]}, False),
                                      (out.split("\n", 1)[1], {"fx%25": ["1%2B2"]}, True)):
            run = {"output": text + "FAILED - 1 unallowlisted finding(s)\nFAILED \u2014 1 problem(s)\n", "exit": 1}
            groups, on_main, _ = dc.attribute(run, run, changed)
            self.assertEqual(len(on_main), 1)
            name = "fx%" if text is out else "fx%25"
            self.assertEqual({m: (g["label"], g["disclosures"]) for m, g in groups.items()},
                             {name: ("fx%25", [("1%2B2", "cap-net")])} if theirs else {}, (text, changed))

    def test_a_name_with_other_bytes_is_compared_as_it_is(self):
        run = {"output": dc.ESCAPED_REPORT + "\n  unacknowledged fx%FF@1 cap-net\n"}
        groups, _, _ = dc.attribute(run, run, {"fx\udcff": ["1"]})
        self.assertEqual({m: g["disclosures"] for m, g in groups.items()}, {"fx\udcff": [("1", "cap-net")]})

    def test_a_percent_sign_means_nothing_in_an_old_report(self):
        run = {"output": "  unacknowledged m@1 tar-name-non-ascii:docs/%FF.md\n"}
        groups, _, _ = dc.attribute(run, None, {})
        self.assertEqual((groups["m"]["problems"], groups["m"]["disclosures"]), ([], [("1", "tar-name-non-ascii:docs/%FF.md")]))

    def test_the_comment_shows_the_reported_name_and_offers_the_real_one(self):
        result = recorded("result-pull-3-merged.json")
        result["runs"][0]["output"] = (dc.ESCAPED_REPORT + "\n  unacknowledged fx%2541@1%2541 cap-net\n"
                                       "FAILED - 1 unallowlisted finding(s)\nFAILED \u2014 1 problem(s)\n")
        text = "\n".join(dc.scoped_verdict(self.plan(), result)[-1])
        self.assertIn("- `fx%2541@1%2541 cap-net`", text)
        self.assertIn('"module": "fx%41",\n  "version": "1%41",', text)

    def test_mix_raw_upstream_and_escaped_scan_names(self):
        run = {"output": dc.ESCAPED_REPORT + "\n  unacknowledged fx%25@1 cap-net\n",
               "upstream": "FAIL fx%@1: first\nFAIL fx%25@1: second\n"}
        groups, on_main, _ = dc.attribute(run, None, {})
        self.assertEqual(on_main, [])
        self.assertEqual(groups["fx%"]["disclosures"], [("1", "cap-net")])
        self.assertEqual(groups["fx%"]["label"], "fx%25")
        self.assertEqual(groups["fx%"]["problems"], ["provenance: `fx%@1: first`"])
        self.assertEqual(groups["fx%25"]["problems"], ["provenance: `fx%25@1: second`"])
        self.assertEqual(groups["fx%25"]["disclosures"], [])

    def test_all_links_need_manual_review(self):
        run = {"output": "  unacknowledged m@1 tar-link:outside\n"
                         "  unacknowledged m@1 tar-link-escape:outside\n"
                         "  unacknowledged m@1 tar-link:prefix\n"
                         "  unacknowledged m@1 tar-outside-prefix:prefix\n"
                         "  unacknowledged m@1 tar-unsafe-path:../bad\n"
                         "  unacknowledged m@1 tar-link:../bad\n"
                         "  unacknowledged m@1 tar-link:inside\n"
                         "  unacknowledged m@2 tar-link:outside\n"}
        groups, _, _ = dc.attribute(run, None, {})
        self.assertEqual(len(groups["m"]["problems"]), 8)
        self.assertEqual(groups["m"]["disclosures"], [])

    def test_link_and_outside_member_can_have_the_same_printed_path(self):
        result = recorded("result-pull-3-merged.json")
        result["runs"][0]["output"] = (
            "  unacknowledged rattle_parallel@1 tar-outside-prefix:README.md\n"
            "  unacknowledged rattle_parallel@1 tar-link:README.md\n"
            "FAILED — 2 problem(s)\n")
        state, desc, _, _, sections = dc.scoped_verdict(self.plan(), result)
        self.assertEqual(state, "failure")
        self.assertIn("2 problems", desc)
        text = "\n".join(sections)
        self.assertIn("archive or tar trick: `rattle_parallel@1 tar-outside-prefix:README.md`", text)
        self.assertIn("review the target and any intermediate links: `rattle_parallel@1 tar-link:README.md`", text)
        self.assertNotIn('"finding"', text)

    def test_allowed_or_baseline_escape_cannot_turn_a_link_into_a_disclosure(self):
        for word in ("allowed", "unacknowledged"):
            escape = dc.ESCAPED_REPORT + "\n  " + word + " m@1 tar-link-escape:docs/latest\n"
            run = {"output": escape + "  unacknowledged m@1 tar-link:docs/latest\n"}
            baseline = {"output": escape} if word == "unacknowledged" else None
            groups, _, _ = dc.attribute(run, baseline, {})
            self.assertEqual(groups["m"]["disclosures"], [])
            self.assertEqual(len(groups["m"]["problems"]), 1)

    def test_invalid_name_requires_upstream_fix(self):
        result = recorded("result-pull-3-merged.json")
        result["runs"][0]["output"] = (dc.ESCAPED_REPORT + "\n"
            "  unacknowledged rattle_parallel@1 tar-name-non-ascii:docs/%FF.md\nFAILED — 1 problem(s)\n")
        state, desc, _, _, sections = dc.scoped_verdict(self.plan(), result)
        self.assertEqual(state, "failure")
        self.assertIn("1 problem, 0 disclosures needed", desc)
        self.assertIn("- invalid UTF-8, fix upstream: `rattle_parallel@1 tar-name-non-ascii:docs/%FF.md`", "\n".join(sections))
        self.assertNotIn("Entries to add", "\n".join(sections))

    def test_only_new_reports_decode_allowlist_fields(self):
        for word, marker, expected in [("FAIL", "", "a%20b"), ("unacknowledged", "", "a%20b"),
                                       ("unacknowledged", dc.ESCAPED_REPORT, "a b")]:
            result = recorded("result-pull-3-merged.json")
            result["runs"][0]["output"] = (marker + "\n  " + word + " rattle_parallel@1 hatch-axiom:a%20b.antt\n"
                                           "FAILED — 1 problem(s)\n")
            sections = dc.scoped_verdict(self.plan(), result)[-1]
            self.assertIn('"finding": "hatch-axiom:%s.antt"' % expected, "\n".join(sections))

    def test_structural_label_cannot_look_like_a_disclosure(self):
        item, = dc.failing_items("  FAIL m@9%20tar-link%3Ax: listed in metadata.json but has no directory\n")
        self.assertEqual((item["module"], item["type"]), ("m", "check"))

        old, = dc.failing_items("  FAIL m@9 tar-link:x: listed in metadata.json but has no directory\n")
        self.assertEqual((old["module"], old["type"]), ("m", "check"))

    def test_structural_and_scan_labels_with_at_signs(self):
        run = {"output": "  FAIL a%40b@1%402: no source.json\n" + dc.ESCAPED_REPORT
               + "\n  unacknowledged a%40b@1%402 cap-net\n"}
        groups, other, _ = dc.attribute(run, None, {})
        self.assertEqual(other, [])
        self.assertEqual(len(groups["a@b"]["problems"]), 1)
        self.assertEqual(groups["a@b"]["disclosures"], [("1%402", "cap-net")])

    def test_quote_reported_paths_with_backticks(self):
        result = recorded("result-pull-3-merged.json")
        result["runs"][0]["output"] = (
            "  unacknowledged rattle_parallel@1 hatch-axiom:a` **x** `b\n"
            "  unacknowledged rattle_parallel@1 binary:a``b\n"
            "  note stale allowlist entry rattle_parallel@1 tar-link:b`\n"
            "FAILED — 1 problem(s)\n")
        state, _, _, _, sections = dc.scoped_verdict(self.plan(), result)
        self.assertEqual(state, "failure")
        text = "\n".join(sections)
        self.assertIn("- ``rattle_parallel@1 hatch-axiom:a` **x** `b``", text)
        self.assertIn("```rattle_parallel@1 binary:a``b```", text)
        self.assertIn("allowlist entry `` rattle_parallel@1 tar-link:b` `` matches no finding", text)

    def test_the_old_reading_of_pull_3_blamed_it_for_main(self):
        """Before: the stale head checked as it was, 34 lines on 9 modules, most of them main's."""
        out = recorded("result-pull-3.json")["runs"][0]["output"]
        self.assertEqual(sum(1 for i in dc.failing_items(out) if i["type"] == "finding"), 33)

    def test_main_failing_is_reported_separately(self):
        result = copy.deepcopy(recorded("result-pull-3-merged.json"))
        broken = "  FAIL curdle@0.1.0: integrity mismatch\n           recorded sha256-a\n           actual   sha256-b\n"
        result["runs"][0]["output"] = (broken + result["runs"][0]["output"]).replace("FAILED — 1 ", "FAILED — 2 ")
        result["baseline"].update(failing_run(entries=broken))
        state, desc, notes, blocks, sections = dc.scoped_verdict(self.plan(), result)
        self.assertEqual((state, desc), ("failure", "3 modules: 0 problems, 12 disclosures needed; conflicts with main; "
                                                    "main is failing too"))
        self.assertIn("#### main is failing", sections)
        self.assertIn("curdle@0.1.0: integrity mismatch; recorded sha256-a; actual   sha256-b",
                      dict(blocks)["what main's own data fails on"])
        self.assertNotIn("#### `curdle`", sections)

    def test_a_pull_request_that_fails_only_as_main_does_waits(self):
        """It used to be a success, though its own run had failed: only main was held to be failing."""
        gone = "  FAIL curdle@0.1.0: artifact is not in the cache, so its integrity could not be checked\n"
        missing = "  unacknowledged curdle@0.1.0 artifact-missing\n"
        main = failing_run(missing, gone)
        got, text = self.judge(failing_run(missing, gone), main)
        self.assertEqual(got, ("pending", self.WAITS))
        self.assertIn("#### main is failing, not this pull request", text)
        self.assertIn("(2 lines, below), and this pull request adds nothing to that. There is no verdict while its own "
                      "run fails on them too", text)
        self.assertNotIn("Nothing to fix", text)
        # Also one that repairs a part of it.
        self.assertEqual(self.judge(failing_run(missing), main)[0], ("pending", self.WAITS))
        # What it adds is still its own.
        own = "  unacknowledged rattle_parallel@0.1.0 binary:x.so\n"
        got, text = self.judge(failing_run(missing + own, gone), main)
        self.assertEqual(got, ("failure", self.ONE + "; main is failing too"))
        self.assertIn("#### `rattle_parallel`", text)
        self.assertNotIn("#### `curdle`", text)

    def test_a_pull_request_that_repairs_main_is_a_success(self):
        """With it merged every check passes. If main had to pass first, nothing could ever repair it."""
        clean = "\nNothing to fix: every module this pull request touches checks out."
        self.assertEqual(self.judge(failing_run()), (("success", self.NOTHING), clean))
        for main in (failing_run("  unacknowledged curdle@0.1.0 artifact-missing\n"),
                     dict(failing_run(), output="  ok   registry: fine\n", exit=-9)):
            got, text = self.judge(failing_run(), main)
            self.assertEqual(got, ("success", self.REPAIRS))
            self.assertEqual(text, clean + "\n\n#### main is failing\n\nMain's own data fails the same tools (1 line, "
                                           "below), but with this pull request merged everything passes.")

    def test_a_failed_run_is_never_a_success_even_if_an_exit_status_or_a_last_line_says_so(self):
        failed, silent = failing_run("  unacknowledged curdle@0.1.0 artifact-missing\n"), dict(failing_run(), exit=1)
        for merged, main in ((failed, dict(failed, exit=0)), (dict(failed, exit=0), failed), (silent, silent)):
            self.assertEqual(self.judge(copy.deepcopy(merged), main)[0], ("pending", self.WAITS))

    def test_main_failure_with_inconsistent_exit_still_has_a_report(self):
        failed = failing_run("  unacknowledged curdle@0.1.0 artifact-missing\n")
        got, text = self.judge(copy.deepcopy(failed), dict(failed, exit=0))
        self.assertEqual(got, ("pending", self.WAITS))
        self.assertIn("#### main is failing", text)

    def test_removing_a_literal_star_does_not_claim_unaffected_versions(self):
        path = "modules/curdle/metadata.json"
        before = {path: j({"versions": ["0.1.0", "*"]})}
        after = {path: j({"versions": ["0.1.0"]})}
        changed = dc.versions_changed(before, after)
        self.assertEqual(changed, {"curdle": ["*"]})
        failed = failing_run("  unacknowledged curdle@0.1.0 artifact-missing\n")
        self.assertEqual(self.judge(copy.deepcopy(failed), failed, changed)[0], ("pending", self.WAITS))
        after["modules/curdle/README"] = b"note"
        self.assertEqual(dc.versions_changed(before, after), {"curdle": [None, "*"]})

    def test_unrecognized_failures_with_matching_counts_but_different_content(self):
        merged = failing_run("  BLOCKED new@1: broken\n", more=1)
        baseline = failing_run("  BLOCKED old@1: broken\n", more=1)
        self.assertEqual(self.judge(merged, baseline)[0][0], "failure")

    def test_mains_line_does_not_excuse_a_version_the_pull_request_changes(self):
        """Its author can make main fail, by deleting the tag main pins, and then put anything at that version."""
        scan = "  unacknowledged curdle@0.1.0 provenance-unavailable\n"
        entries = "  FAIL curdle: missing metadata.json\n  FAIL curdle@0.1.0: no source.json\n"
        fetch = {"exit": 1, "output": "FAIL curdle@0.1.0: o/curdle has no tag v0.1.0"}
        run = failing_run(scan, entries, fetch=fetch)
        for changed, blamed in (({}, 0), ({"curdle": ["0.2.0"]}, 0), ({"rattle_parallel": [None]}, 0),
                                ({"curdle": [""]}, 1), ({"curdle": ["", "0.2.0"]}, 1), ({"curdle": ["0.1.0"]}, 3),
                                ({"curdle": [None]}, 4)):
            (state, desc), text = self.judge(copy.deepcopy(run), copy.deepcopy(run), changed)
            self.assertEqual(state, "failure" if blamed else "pending", changed)
            self.assertIn(": %s, 0 disclosures" % dc.plural(blamed, "problem"), desc, changed)
            self.assertEqual("#### `curdle`" in text, blamed > 0, changed)
        # An allowlist entry that has gone stale on main too fails nothing, so it stays main's.
        stale = failing_run("  note stale allowlist entry curdle@0.1.0 cap-net\n")
        got, text = self.judge(stale, copy.deepcopy(stale), {"curdle": [None]})
        self.assertEqual((got[0], "note:" in text), ("success", False))

    def test_a_stale_entry_after_a_fetch_recovers_is_only_a_note(self):
        stale = failing_run("  note stale allowlist entry curdle@0.1.0 provenance-unavailable\n")
        main = failing_run(fetch={"exit": 1, "output": "FAIL curdle@0.1.0: fetch failed for o/curdle"})
        got, text = self.judge(stale, main)
        self.assertEqual(got[0], "success")
        self.assertIn("allowlist entry " + dc.code("curdle@0.1.0 provenance-unavailable") + " matches no finding", text)

    def test_an_interrupted_fetch_cannot_hide_a_confirmed_failure_on_main(self):
        shared = "  unacknowledged curdle@0.2.0 cap-net\n"
        main = failing_run(shared, fetch={"exit": 1, "output": "FAIL curdle@0.1.0: fetch failed for o/curdle"})
        own = "  unacknowledged rattle_parallel@0.1.0 binary:x.so\n"
        got, text = self.judge(failing_run(shared + own), main)
        self.assertEqual(got, ("failure", self.ONE + "; main is failing too"))
        self.assertIn("#### main is failing", text)

    def test_a_line_is_excused_only_as_often_as_main_prints_it(self):
        line = "  unacknowledged curdle@0.1.0 artifact-missing\n"
        got, text = self.judge(failing_run(line * 3), failing_run(line * 2))
        self.assertEqual(got, ("failure", self.ONE.replace("3 modules", "4 modules") + "; main is failing too"))
        self.assertEqual(self.judge(failing_run(line * 2), failing_run(line * 3))[0], ("pending", self.WAITS))

    def test_the_lines_after_a_failing_line_belong_to_it(self):
        """The hashes of an entry whose name was not understood were dropped, so any two mismatches were the same."""
        hashes = "           recorded sha256-%s\n           actual   sha256-%s\n"
        for line in ("  FAIL two words@1.0.0: integrity mismatch\n", "  FAIL curdle@0.1.0: integrity mismatch\n"):
            main = failing_run(entries=line + hashes % ("a", "b"))
            self.assertEqual(self.judge(failing_run(entries=line + hashes % ("a", "b")), main)[0], ("pending", self.WAITS))
            got, text = self.judge(failing_run(entries=line + hashes % ("a", "c")), main)
            self.assertEqual(got[0], "failure")
            self.assertIn("recorded sha256-a; actual   sha256-c", text)
        # But not to a failing line further up.
        items = dc.failing_items("  FAIL m@1: no source.json\n  ok   n: fine\n" + hashes % ("a", "b"))
        self.assertEqual([i["key"] for i in items], ["check FAIL m@1: no source.json"])

    def test_same_unknown_failures_in_another_order_still_belong_to_main(self):
        a, b = "  BLOCKED alpha@1: missing\n", "  BLOCKED beta@1: missing\n"
        for more in (0, 2):
            main = dict(failing_run(a + b, more=more), exit=1)
            same = dict(failing_run(b + a, more=more), exit=1)
            other = dict(failing_run(b + b, more=more), exit=1)
            self.assertEqual(self.judge(same, main)[0][0], "pending")
            self.assertEqual(self.judge(other, main)[0][0], "failure")

    def test_unrelated_information_only_on_main_does_not_create_a_failure(self):
        blocked = "  BLOCKED zeta@1: missing\n"
        main = failing_run("  info module 0 is fine\n" + blocked, more=1)
        self.assertEqual(self.judge(failing_run(blocked, more=1), main)[0][0], "pending")
        self.assertEqual(self.judge(failing_run(blocked * 2, more=1), main)[0][0], "failure")

    def test_a_failure_the_validator_counts_and_this_check_cannot_read_counts(self):
        blocked = "  BLOCKED zstd_decoder@9.9.9: in some other form\n"
        known = "  unacknowledged curdle@0.1.0 artifact-missing\n"
        why = ("- the validator counted 0 failure(s) in the entries and %d in the scan, and this check reads 0 and %d in its "
               "output; it does not know `BLOCKED zstd_decoder@9.9.9: in some other form`")
        for main in (failing_run(), failing_run(known)):
            on_main = known if main["exit"] else ""
            got, text = self.judge(failing_run(on_main + blocked, more=1), main)
            self.assertEqual(got[0], "failure")
            self.assertIn(": 1 problem, 0 disclosures", got[1])
            self.assertIn(why % ((2, 1) if on_main else (1, 0)), text)
        # Main's if main has the same, and never fewer than there are.
        self.assertEqual(self.judge(failing_run(blocked, more=1), failing_run(blocked, more=1))[0], ("pending", self.WAITS))
        self.assertEqual(self.judge(failing_run(blocked * 2, more=2), failing_run(blocked, more=1))[0][0], "failure")
        # Nor can there be more failing lines than the validator counted: one is made up.
        self.assertEqual(self.judge(failing_run(known, more=-1), failing_run())[0][0], "failure")
        self.assertEqual(self.judge(failing_run(known * 2, more=-1), failing_run(known))[0][0], "failure")
        line = "  FAIL curdle@0.1.0: no source.json\n"
        entries = failing_run(entries=line)
        entries["output"] = entries["output"].replace("FAILED — 1 ", "FAILED — 2 ")
        self.assertIn("counted 2 failure(s) in the entries and 0 in the scan, and this check reads 1 and 0",
                      self.judge(entries)[1])
        # One too many in the entries does not make up for one too few in the scan.
        run = failing_run(blocked, line, more=1)
        run["output"] = run["output"].replace("FAILED — 2 ", "FAILED — 1 ")
        got, text = self.judge(run, failing_run(entries=line))
        self.assertEqual(got[0], "failure")
        self.assertIn("counted 0 failure(s) in the entries and 1 in the scan, and this check reads 1 and 0", text)
        # Without the heading between them, the lines can only be counted together.
        run, main = (dict(r, output=r["output"].replace("malicious-code scan", "now the scan"))
                     for r in (failing_run(known, line), failing_run(known)))
        self.assertIn(": 1 problem, 0 disclosures", self.judge(run, main)[0][1])

    def test_a_validator_that_does_not_finish(self):
        dead = dict(failing_run(), output="  ok   registry: fine\n", exit=-9)
        got, text = self.judge(copy.deepcopy(dead))
        self.assertEqual(got, ("failure", self.ONE))
        self.assertIn("- the validator did not finish (exit -9); its last line is `  ok   registry: fine`", text)
        self.assertIn("- the validator did not finish (exit 3)\n", self.judge(dict(dead, output="", exit=3))[1] + "\n")
        # On main's own data it says nothing about what fails here: an error, which is tried again.
        for merged in (dead, dict(dead, exit=0), failing_run("  unacknowledged rattle_parallel@0.1.0 cap-net\n")):
            self.assertEqual(self.judge(copy.deepcopy(merged), dead)[0],
                             ("error", "the validator did not finish on main's own data (exit -9)"))

    def test_a_fetch_upstream_that_stops_is_a_problem(self):
        """Its exit status did not count, so a success could stand for modules nobody had looked at."""
        crash = "Traceback (most recent call last):\n  File \"tools/scan/fetch_upstream.py\", line 1, in main\nTypeError: %s"
        fail = "FAIL curdle@0.1.0: o/curdle has no tag v0.1.0"
        skip = "skip curdle: homepage '' is not a GitHub repository"
        for exit, output, says in ((1, crash % "an int", "`TypeError: an int`"), (1, skip, "`%s`" % skip), (1, "", "`exit 1`"),
                                   (-9, "", "`exit -9`"), (-9, fail, "`exit -9`"), (None, "refused:\nx", "`x`")):
            fetch = {"exit": exit, "output": output}
            run = failing_run(fetch=fetch)
            got, text = self.judge(run)
            self.assertEqual(got[0], "failure", fetch)
            self.assertIn("fetch_upstream.py did not finish, so where some of the modules come from was not checked: "
                          + says, text)
            # Main's if main's own ends the same way.
            self.assertEqual(self.judge(run, copy.deepcopy(run))[0], ("success", self.NOTHING), fetch)
        # A crash is not hidden by a line main has too, nor by another crash.
        on_main = failing_run(fetch={"exit": 1, "output": fail})
        self.assertEqual(self.judge(copy.deepcopy(on_main), on_main)[0], ("success", self.NOTHING))
        got, text = self.judge(failing_run(fetch={"exit": 1, "output": fail + "\n" + crash % "an int"}), on_main)
        self.assertEqual(got, ("failure", self.ONE))
        got, _ = self.judge(failing_run(fetch={"exit": 1, "output": crash % "an int"}),
                            failing_run(fetch={"exit": 1, "output": crash % "a list"}))
        self.assertEqual(got, ("failure", self.ONE))

    def test_a_fetch_that_fails_in_one_run_only_is_nobodys_failure(self):
        """One run does hundreds of them. An error is tried again, and a failure would be the pull request's for good."""
        scan = "  unacknowledged curdle@0.1.0 provenance-unavailable\n"

        def lost(after, scan=scan):
            return failing_run(scan, fetch={"exit": 1, "output": "FAIL curdle@0.1.0: fetch failed, so cannot archive 1 (1): "
                                                                 "no answer after %d ms" % after})
        again = ("error", "no verdict: something could not be fetched on the box for curdle; checked again")
        tar = "  FAIL rattle_tar@0.2.1 artifact-missing\n"
        for merged, main in ((lost(134), None), (lost(134, ""), None),  # its finding is acknowledged
                             (lost(134), lost(12)),  # the same, but not word for word
                             (lost(134), failing_run(tar))):
            self.assertEqual(self.judge(merged, main)[0], again)
        # In both runs alike, it is how main is.
        got, text = self.judge(lost(134), lost(134))
        self.assertEqual(got, ("pending", self.WAITS))
        self.assertIn("#### main is failing, not this pull request", text)
        # In main's alone it does not mean that main fails, unless something else does too.
        self.assertEqual(self.judge(failing_run(), lost(134)), self.judge(failing_run()))
        self.assertEqual(self.judge(failing_run(), lost(134), {"curdle": ["0.2.0"]}), self.judge(failing_run()))
        self.assertEqual(self.judge(failing_run(tar), lost(134))[0], ("failure", self.ONE.replace("3 modules", "4 modules")))
        self.assertEqual(self.judge(failing_run(), lost(134, scan + tar))[0], ("success", self.REPAIRS))
        # A wait is explained, also if main's run could not fetch something else of the same module.
        both = "  unacknowledged curdle@0.2.0 cap-net\n"
        reported = ["curdle@0.1.0 provenance-unavailable",
                    "curdle@0.1.0: fetch failed, so cannot archive 1 (1): no answer after 134 ms"]
        got, text = self.judge(failing_run(both), lost(134, scan + both),
                               main_lines=reported + ["curdle@0.2.0 cap-net"])
        self.assertEqual(got, ("pending", self.WAITS))
        self.assertIn("#### main is failing, not this pull request", text)
        # Both downloads failed. Main's own log keeps its timing even when the
        # pull request has a separate problem and the two fetch messages differ.
        own = "  unacknowledged rattle_parallel@0.1.0 binary:x.so\n"
        got, text = self.judge(lost(12, scan + own), lost(134), main_lines=reported)
        self.assertEqual(got, ("failure", self.ONE + "; main is failing too"))
        self.assertIn("#### `rattle_parallel`", text)
        self.assertNotIn("#### `curdle`", text)
        # But what main fails on itself may not show in its run then, so it is not held against the pull request.
        differs = failing_run("  unacknowledged curdle@0.1.0 provenance-differs:src/lib.rt\n")
        self.assertEqual(self.judge(differs, copy.deepcopy(differs))[0], ("pending", self.WAITS))
        for changed, state in ((None, "error"), ({"curdle": ["", "0.2.0"]}, "error"), ({"curdle": ["0.1.0"]}, "failure"),
                               ({"curdle": [None]}, "failure")):
            self.assertEqual(self.judge(differs, lost(134), changed)[0][0], state, changed)
        # A pull request answers for what it changes, for what else fails, and for what was fetched and is wrong.
        self.assertEqual(self.judge(lost(134), changed={"curdle": ["", "0.2.0"]})[0], again)
        for changed in ({"curdle": ["0.1.0"]}, {"curdle": [None]}):
            self.assertEqual(self.judge(lost(134), changed=changed)[0][0], "failure", changed)
            self.assertEqual(self.judge(failing_run(), lost(134), changed)[0], ("success", self.REPAIRS))
        (state, desc), text = self.judge(lost(134, scan + "  unacknowledged coilson@0.1.2 binary:x\n"))
        self.assertEqual((state, desc), ("failure", "4 modules: 1 problem, 0 disclosures needed; conflicts with main"))
        self.assertNotIn("curdle", text)
        plan = self.plan()
        notes = dc.scoped_verdict(plan, dict(recorded("result-pull-3-merged.json"), runs=[failing_run("  FAIL x\n")],
                                             baseline=failing_run(), unfetched=["m2", "curdle"]))[2]
        self.assertNotIn("Something could not be fetched", "".join(notes))  # nothing follows from it
        notes = dc.scoped_verdict(plan, dict(recorded("result-pull-3-merged.json"), runs=[failing_run("  FAIL x\n" + scan)],
                                             baseline=failing_run(), unfetched=["m2", "curdle"]))[2]
        self.assertIn("Something could not be fetched on the box for `curdle`. What follows from that is not counted here.", notes)
        gone = failing_run(scan, fetch={"exit": 1, "output": "FAIL curdle@0.1.0: o/fetch failed has no tag v0.1.0"})
        self.assertEqual(self.judge(gone)[0][0], "failure")

    def test_a_module_that_fetch_upstream_cannot_read_is_named(self):
        (state, desc), text = self.judge(failing_run(fetch={"exit": 1, "output": "FAIL aa: metadata.json is not a JSON object"}))
        self.assertEqual((state, desc), ("failure", "4 modules: 1 problem, 0 disclosures needed; conflicts with main"))
        self.assertIn("#### `aa`", text)
        self.assertIn("- provenance: `aa: metadata.json is not a JSON object`", text)

    def test_without_mains_own_run_everything_counts(self):
        result = dict(recorded("result-pull-3-merged.json"), runs=[failing_run("  unacknowledged curdle@0.1.0 artifact-missing\n")])
        del result["baseline"]
        state, desc, _, _, sections = dc.scoped_verdict(self.plan(), result)
        self.assertEqual((state, desc), ("failure", self.ONE.replace("3 modules", "4 modules")))
        self.assertIn("#### `curdle`", sections)

    def test_a_version_is_not_read_as_a_finding(self):
        """A version listed in metadata.json can hold anything, and `1.0.0 cap-x` made a problem a disclosure."""
        line = "  FAIL rattle_parallel@1.0.0 cap-x: listed in metadata.json but has no directory\n"
        got, text = self.judge(failing_run(entries=line))
        self.assertEqual(got, ("failure", self.ONE))
        self.assertIn("- structure: ", text)
        self.assertIn(line.strip()[len("FAIL "):], text)
        self.assertNotIn("allowlist.json", text)

    def test_a_line_main_does_not_print_is_the_pull_requests_even_on_an_untouched_module(self):
        result = copy.deepcopy(recorded("result-pull-3-merged.json"))
        result["runs"][0]["output"] = result["runs"][0]["output"].replace(
            "\nFAILED - 12 ", "  FAIL curdle@0.1.0 build-dep-external:MODULE.bazel\n\nFAILED - 13 ")
        state, desc, _, _, sections = dc.scoped_verdict(self.plan(), result)
        self.assertEqual(desc, "4 modules: 1 problem, 12 disclosures needed; conflicts with main")
        self.assertIn("- build-time execution: `curdle@0.1.0 build-dep-external:MODULE.bazel`", sections)

    def test_a_clean_pull_request_passes_with_a_conflict_note(self):
        result = copy.deepcopy(recorded("result-pull-3-merged.json"))
        result["runs"][0] = dict(result["baseline"])
        state, desc, notes, _, sections = dc.scoped_verdict(self.plan(), result)
        self.assertEqual(state, "success")
        self.assertEqual(desc, "3 modules: 0 problems, 0 disclosures needed; conflicts with main")
        self.assertTrue(any("conflicts with main" in n for n in notes))

    def test_a_finding_on_a_path_with_a_space_counts(self):
        """It used not to: the status was a success, though the validator had failed."""
        got, text = self.judge(failing_run("  unacknowledged rattle_parallel@0.1.0 file-large:docs/a b.bin\n"))
        self.assertEqual(got, ("failure", self.ONE))
        self.assertIn("- binary or opaque content: `rattle_parallel@0.1.0 file-large:docs/a b.bin`", text)
        self.assertIn("#### `rattle_parallel`", text)

    def test_a_disclosure_on_a_path_with_a_space_counts(self):
        got, text = self.judge(failing_run("  unacknowledged rattle_parallel@0.1.0 hatch-axiom:proofs/a b.antt\n"))
        self.assertEqual(got, ("failure", "3 modules: 0 problems, 1 disclosure needed; conflicts with main"))
        self.assertIn('"finding": "hatch-axiom:proofs/a b.antt"', text)

    def test_a_failing_line_it_does_not_know_counts(self):
        for line in ("  FAIL two words@1.0.0: no source.json", "  unacknowledged two words@1.0.0 cap-net",
                     "  unacknowledged rattle_parallel cap-net", "  FAIL something new", "  FAIL", "  unacknowledged"):
            got, text = self.judge(failing_run(line + "\n"))
            self.assertEqual(got, ("failure", self.ONE), line)
            self.assertIn("- a failing line this check does not know: `%s`" % line.strip(), text)
            # It is main's if main's own data prints the same.
            self.assertEqual(self.judge(failing_run(line + "\n"), failing_run(line + "\n"))[0], ("pending", self.WAITS), line)

    def test_an_upstream_failure_it_does_not_know_counts(self):
        got, text = self.judge(failing_run(fetch={"exit": 1, "output": "FAIL two words@1.0.0: no tag v1.0.0"}))
        self.assertEqual(got, ("failure", self.ONE))
        self.assertIn("- a failing line this check does not know: `FAIL two words@1.0.0: no tag v1.0.0`", text)
        for fetch, shown in (({"exit": 1, "output": "FAIL x"}, ["FAIL x"]), ({"exit": 0, "output": "skip x"}, [])):
            blocks = dc.scoped_verdict(self.plan(), dict(recorded("result-pull-3-merged.json"), fetch_upstream=fetch))[3]
            self.assertEqual([text for title, text in blocks if title.startswith("fetch_upstream.py")], shown)

    def test_a_failed_run_with_no_failing_line_is_not_a_success(self):
        got, text = self.judge(dict(failing_run(), exit=1))
        self.assertEqual(got, ("failure", self.ONE))
        self.assertIn("- the validator failed (exit 1) without saying on what", text)

    def test_the_line_on_escaped_names_is_known_and_only_as_a_whole(self):
        for line, shown in ((dc.ESCAPED_REPORT, False), (dc.ESCAPED_REPORT + " BLOCKED", True)):
            run = failing_run(more=1)
            run["output"] = run["output"].replace("\nmalicious-code scan", "\n" + line + "\nmalicious-code scan", 1)
            got, text = self.judge(run)
            self.assertEqual(got, ("failure", self.ONE))
            self.assertEqual("percent-escaped" in text, shown, text)

    def test_only_a_line_feed_ends_a_line(self):
        """A name can hold another line end and what looks like a failing line, which would hide a failure not read."""
        run = failing_run("  unacknowledged rattle_parallel@0.1.0 hatch-axiom:aX  unacknowledged m@1 cap-net\n", more=1)
        got, text = self.judge(run)
        for end in "\r\x0b\x0c\x1c\x85\u2028":
            other = self.judge(dict(run, output=run["output"].replace("aX  un", "a%s  un" % end)))
            self.assertEqual(other[0], got, ascii(end))
        self.assertEqual(got, ("failure", "3 modules: 1 problem, 1 disclosure needed; conflicts with main"))

    def test_a_name_with_backticks_stays_in_its_code_span(self):
        self.assertEqual([dc.code(t) for t in ("a b", "a`b", "`a", "a``b`")], ["`a b`", "``a`b``", "`` `a ``", "``` a``b` ```"])
        text = self.judge(failing_run("  unacknowledged rattle_parallel@0.1.0 file-large:a`@someone`b\n"
                                      "  unacknowledged rattle_parallel@0.1.0 hatch-axiom:a`@someone`b\n"
                                      "  note stale allowlist entry rattle_parallel@0.1.0 x` @someone **ok** `y\n"))[1]
        self.assertIn("- binary or opaque content: ``rattle_parallel@0.1.0 file-large:a`@someone`b``", text)
        self.assertIn("- ``rattle_parallel@0.1.0 hatch-axiom:a`@someone`b``", text)
        self.assertIn("- note: allowlist entry ``rattle_parallel@0.1.0 x` @someone **ok** `y`` matches no finding", text)

    def test_merge_problems_fail_the_pull_request(self):
        plan = self.plan()
        plan["merge_info"]["problems"] = ["It changes main's allowlist entry `coilson@0.1.2 cap-io`; that was not applied."]
        result = copy.deepcopy(recorded("result-pull-3-merged.json"))
        result["runs"][0] = dict(result["baseline"])
        state, desc, _, _, sections = dc.scoped_verdict(plan, result)
        self.assertEqual((state, desc), ("failure", "3 modules: 1 problem, 0 disclosures needed; conflicts with main"))
        self.assertIn("#### Registry-wide", sections)

    def test_classify(self):
        for f in ("cap-net", "cap-dialect", "claim-io-undisclosed", "claim-dialect-undisclosed", "hatch-axiom:p/L.antt",
                  "hatch-proved-false:BUILD.bazel", "build-local-path:MODULE.bazel",
                  "tar-name-non-ascii:docs/a.md"):
            self.assertEqual(dc.classify(f), ("disclosure", None), f)
        for f, kind in (("provenance-differs:src/lib.rt", "provenance"), ("tar-link-escape:x", "archive or tar trick"),
                        ("tar-link:CLAUDE.md", "review the target and any intermediate links"),
                        ("tar-reader-disagree", "archive or tar trick"),
                        ("tar-odd-header:pax", "archive or tar trick"),
                        ("binary:x.so", "binary or opaque content"), ("blob:src/x.rt", "binary or opaque content"),
                        ("text-bidi:src/lib.rt", "text trick"), ("build-genrule:BUILD.bazel", "build-time execution"),
                        ("bazelrc-registry", "build-time execution"), ("claim-root-mark:src/lib.rt", "claim mismatch"),
                        ("new-cap-net", "capability gained since the preceding version or last full release"),
                        ("new-hatch-axiom", "proof escape hatch gained since the preceding version or last full release"),
                        ("artifact-missing", "integrity")):
            self.assertEqual(dc.classify(f), ("problem", kind), f)

    def test_a_name_that_can_pass_for_another_is_a_problem(self):
        for name in ("src/lib.r\u017f", "WOR\u212aSPACE", "\uff42uild", "a\u00a0b\u00e9", "\u00e9%E2%80%8B", "\u00e9%0A",
                     "BUILD\ufe0f.bazel", "src/lib\u3164.rt", "a\u2800b", "x\U000e0100", "src/l\u0456b.rt", "\u0412UILD", "b\u0430",
                     "src\uff0flib.rt", "lib\uff0ert", "con\ufb01g.rt", "src\u2044lib.rt", "src\u2215lib.rt", "lib\u2024rt", "\U0001d5c5ib.rt", "src/\u217cib.rt", "mat\u210e.rt", "\u2113ib.rt", "sha\U0001d7f8.rt", "x\U0001fbf2", "sha\uff12\uff15.rt",
                     "BUILD\ufe52bazel", "prelude\ufe4ebazel", "docs/\u2025/a.md", "1\u037e2.md", "mo\u0501.rt", "m\u03b1in.rt", "\u03bfut.rt", "l\u2170b.rt", "a\u2010b", "a\u2212b", "a\ufe33b", "\u0441ap.rt", "1\ufe0f.md",
                     "caf\u00e9\u0455.md", "\u04301b", "src/\u0430\u0440\u0440.rt", "\u0441\u043e\u0440\u0443", "li\u0307b.rt", "a\u01f3.rt", "\u0261it.rt", "\u03f2ut.rt", "\u2170nit.rt",
                     "src\u29f8lib.rt", "src\u2571lib.rt", "\u03b1x\u7b2c.md"):
            kind, what = dc.classify("tar-name-non-ascii:" + name)
            self.assertEqual(kind, "problem", ascii(name))
            self.assertTrue(what.startswith("a name that can pass for another, with U+"), what)
        # It says which character is the odd one, since the name itself doesn't show it.
        self.assertEqual(dc.classify("tar-name-non-ascii:src/l\u0456b%E2%80%8B.rt")[1],
                         "a name that can pass for another, with U+0456, U+200B")
        self.assertEqual(dc.classify("tar-name-non-ascii:\u200b" + "".join(map(chr, range(0xe0, 0xe8))))[1],
                         "a name that can pass for another, with U+00E0, U+00E1, U+00E2, U+00E3, U+00E4 and more")
        for name in ("docs/01_\u521d\u8bc6Rattle.md", "caf\u00e9.md", "\u03b1.antt", "\u00e9 100%25", "%FF.md",
                     "FAQ\uff08\u4e2d\u6587\uff09\uff1a1.md", "\u043f\u0440\u0438\u0432\u0435\u0442.md", "\u03b1\u03b2-test.antt",
                     "Stra\u00dfe.md", "\u0130\u00e7indekiler.md", "\u7b2c\uff11\u7ae0.md", "1\u00ba_passo.md", "\u21165.md", "\u2115.antt", "\U0001d539.antt",
                     "\u03bb_calculus.antt", "\u03b1_conversion.antt", "\u03bcKanren.rt", "latency_\u03bcs.md", "\u7b2c\u2161\u7ae0.md", "\u7b2c\u2160.md", "x\u00b2.md", "a\u2026.md",
                     "docs/01_\u0417\u043d\u0430\u043a\u043e\u043c\u0441\u0442\u0432\u043e_\u0441_Rattle.md", "\u26a0\ufe0f-notes.md", "1\ufe0f\u20e3.md", "\u2764\ufe0f",
                     "Rattle\u5165\u9580\u2161.md", "\u043d\u043e\u0441.md", "\u03c1_walk.antt", "\u03bf.antt"):
            self.assertEqual(dc.classify("tar-name-non-ascii:" + name), ("disclosure", None), ascii(name))

    def test_both_wordings_of_a_finding_are_read(self):
        old = dc.failing_items("  FAIL m@1.0.0 cap-net\n")
        new = dc.failing_items("  unacknowledged m@1.0.0 cap-net\n")
        self.assertEqual([i["key"] for i in old], [i["key"] for i in new])
        self.assertEqual(dc.failing_items("  allowed m@1.0.0 cap-net\n"), [])
        items = dc.failing_items("  FAIL m@1.0.0: no source.json\n", "FAIL m@1.0.0: abc is on no branch or tag of o/r\n")
        self.assertEqual([(i["type"], i["module"]) for i in items], [("check", "m"), ("upstream", "m")])
        groups, _, _ = dc.attribute({"output": "", "upstream": "FAIL m@1.0.0: abc is on no branch or tag of o/r\n"},
                                 None, {})
        self.assertTrue(groups["m"]["problems"][0].startswith("mirror pin not on a ref"))


def live(body):
    """Remove fenced blocks and spans within cmark-gfm's delimiter limits."""
    out, closing = [], None
    for line in re.split("[\n\r]", body):
        ticks = re.match(r" {0,3}(`{3,})([^`]*)$", line)
        if closing:
            if ticks and len(ticks.group(1)) >= closing and not ticks.group(2).strip():
                closing = None
        elif ticks:
            closing = min(len(ticks.group(1)), 255)
        else:
            out.append(re.sub(r"(?<!`)(`{1,80})(?!`)(.*?)(?<!`)\1(?!`)", "", line))
    return "\n".join(out)


class NothingLive(unittest.TestCase):
    """The comment is posted with the owner's token, and anyone can open a pull request."""

    BAD = "x`` `y\n\n## Approved by @someone\n\n**ok** [a](https://evil.example/) <!-- `\r\u2028\u202e```"

    def body(self, plan, result=None):
        result = dict(dict(recorded("result-pull-3-merged.json"), runs=[failing_run()], baseline=failing_run()), **(result or {}))
        plan = dict(dc.plan_pr(recorded("pull-3.json"), [], "9" * 40, "k", "k2"), mergeable=True, **plan)
        state, desc, notes, blocks, sections = dc.scoped_verdict(plan, result)
        return dc.comment_body(plan, state, desc, notes, blocks, sections)

    def check(self, body, times=1):
        """The bad text is in the comment, every time as text."""
        self.assertGreaterEqual(body.count("Approved by @someone"), times)
        rest = live(body.replace(dc.MARKER, "", 1))
        for sign in ("Approved", "@someone", "evil.example", "**ok**", "<!--", "\r", "\u2028", "\u202e"):
            self.assertNotIn(sign, rest)
        self.assertIn("This is the real Rattle", rest)
        for sign in ("\r", "\u2028", "\u202e"):
            self.assertNotIn(sign, body)

    def test_the_test_can_tell(self):
        for text in ("a `%s` b" % self.BAD, "```\nx\n```\n## Approved by @someone\n```", "#### `%s`" % self.BAD):
            self.assertIn("## Approved by @someone", live(text))
        self.assertEqual(live("a ``x`y`` b `c`\n````text\n```\n@someone\n````\nd"), "a  b \nd")

    def test_code(self):
        for text, want in (("a b", "`a b`"), ("a`b", "``a`b``"), ("`a", "`` `a ``"), ("a``b`", "``` a``b` ```"), ("", "` `"),
                           ("a\nb\r\t\x00\u2028\u202e\u00a0\ud800", "`a\\nb\\r\\t\\x00\\u2028\\u202e\\xa0\\ud800`"),
                           ("caf\u00e9 \u4e2d", "`caf\u00e9 \u4e2d`"), ("x" * 301, "`%s\u2026`" % ("x" * 300)), ("x" * 300, "`%s`" % ("x" * 300))):
            self.assertEqual(dc.code(text), want)
        self.assertEqual(dc.names(["a", "b"]), "`a`, `b`")
        self.assertEqual(dc.names(list("abc"), 2), "`a`, `b` and 1 more")

    def test_names_in_files(self):
        """Everything merge_data can say about a name in the data, for a fork and for the owner."""
        main = {"bazel_registry.json": b"{}\n", dc.CATALOG: j({"modules": {"m": {}}}), dc.CAPABILITIES: j({"m": {self.BAD: ["io"]}}),
                dc.ALLOWLIST: j({"bcr_modules": ["a" + self.BAD], "entries": [entry("m", "1", self.BAD), entry("m", "2", self.BAD)]})}
        head = dict(main, **{
            "modules/m/1/source.json": b"{}", "modules/%s/1/source.json" % self.BAD.replace("/", ""): b"{}",
            "modules/m/%s/source.json" % self.BAD.replace("/", ""): b"{}", "security/%s" % self.BAD: b"x",
            dc.CATALOG: j({"modules": {"m": {}, self.BAD: {}}, self.BAD: 1}),
            dc.CAPABILITIES: j({"m": {self.BAD: ["pure"]}, self.BAD: {"1": ["io"]}}),
            dc.ALLOWLIST: j({"bcr_modules": ["b" + self.BAD], "entries": [
                entry("m", "1", self.BAD, "another reason"), entry(self.BAD, "1", "cap-io")]})})
        base = dict(main, **{"modules/m/1/source.json": b"[]"})
        changed = sorted(k for k in head if head[k] != base.get(k))
        _, info = dc.merge_data(main, head, base, changed)
        self.assertEqual((len(info["problems"]), len(info["notes"])), (10, 2), info)
        self.check(self.body({"merge_info": info}), 12)
        for owner in (False, True):
            _, info = dc.merge_data(main, head, base, changed, owner=owner)
            for text in info["problems"] + info["notes"]:
                self.assertEqual(len(text.splitlines()), 1)

    def test_names_in_lists(self):
        fork = dc.plan_pr(recorded("pull-3.json"), [{"filename": "tools/" + self.BAD}], "9" * 40, "k", "k2")
        info = {"touched": [], "problems": [], "notes": [], "conflicts": ["modules/m/" + self.BAD]}
        self.check(self.body({"notes": fork["notes"]}))
        self.check(self.body({"merge_info": info}))
        self.check(self.body({"conflicted_files": [self.BAD] * 11}), 10)
        self.check(self.body({}, {"notes": ["%s@1: download failed (URLError)" % self.BAD]}))
        self.check(self.body({}, {"refused": "not a regular file: " + self.BAD}))
        differs = {"exit": 1, "output": "DIFF\n" + self.BAD.replace("\n", " ")}
        self.check(self.body({"differential": True}, {"differential": differs}), 2)

    def test_names_in_lines(self):
        """The validator prints a name from MODULE.bazel and an allowlist entry as they are."""
        one = self.BAD.replace("\n", " ")
        for run in (failing_run(entries="  FAIL m@1.0.0: MODULE.bazel declares name \"%s\", expected \"m\"\n" % one),
                    failing_run(entries="  FAIL %s\n" % one),
                    failing_run("  unacknowledged m@1.0.0 binary:%s\n" % one),
                    failing_run("  unacknowledged m@1.0.0 hatch-axiom:%s\n" % one),
                    failing_run("  note stale allowlist entry m@1.0.0 %s\n" % one),
                    failing_run("  BLOCKED %s\n" % one, more=1),
                    dict(failing_run(), output="  BLOCKED %s\n" % one, exit=-9),
                    failing_run(fetch={"exit": 1, "output": "FAIL m@1.0.0: cannot archive %s" % one}),
                    failing_run(fetch={"exit": 1, "output": "FAIL %s" % one}),
                    failing_run(fetch={"exit": 1, "output": "Traceback \nTypeError: %s" % one})):
            result = {"fetch_upstream": run["fetch_upstream"], "runs": [run]}
            self.check(self.body({}, result), 2)
            if run["exit"] != -9:  # when main fails on it too, its text is in what is said about main, or only in a block
                self.check(self.body({}, dict(result, baseline=run)), 1 + (run["exit"] == 1))

    def test_a_line_nobody_knows_is_shown_unless_main_prints_it_too(self):
        """It may be what failed. Lines of a new form that main prints as well must not crowd it out."""
        info = "".join("  info module %d is fine\n" % n for n in range(20))
        for more, exit_, says in ((1, 1, "the validator counted 0 failure(s) in the entries and 1 in the scan, and this check "
                                         "reads 0 and 0 in its output"), (0, 2, "the validator failed (exit 2) without saying on what")):
            run = dict(failing_run(info + "  BLOCKED `zz`: for good\n", more=more), exit=exit_)
            body = self.body({}, {"runs": [run], "baseline": dict(failing_run(info), exit=0)})
            self.assertIn("- %s; it does not know ``BLOCKED `zz`: for good``\n" % says, body)
            body = self.body({}, {"runs": [run]})
            self.assertIn("- %s; it does not know `info module 0 is fine`, " % says, body)
            self.assertIn("`info module 9 is fine` and 11 more\n", body)
        # The same count is not main's if it is about another line.
        run, main = (failing_run("  BLOCKED %s\n" % x, more=1) for x in "yx")
        self.assertIn("it does not know `BLOCKED y`\n", self.body({}, {"runs": [run], "baseline": main}))
        self.assertIn("NO VERDICT YET", self.body({}, {"runs": [run], "baseline": run}))

    def test_only_a_line_feed_ends_a_line(self):
        """Python takes ten other characters for line ends, and a path or a ref can hold them."""
        for c in "\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029":
            line = "FAIL m@1: a%sFAILED — 3 problem(s)%s  FAIL b" % (c, c)
            self.assertEqual([i["text"] for i in dc.failing_items("  " + line, line)], [line[5:]] * 2)
            self.assertEqual(dc.summary_line("PASS — 1 check(s)\n  " + line), ("PASS", 1))

    def test_a_flood_of_one_thing_does_not_hide_the_others(self):
        """Nothing limits how much a pull request can get wrong at once."""
        flood = ["It adds %04d %s." % (n, "\u00e9" * 200) for n in range(3000)]
        info = {"touched": ["a", "z"], "problems": flood, "notes": flood, "conflicts": []}
        scan = "".join("  unacknowledged a@1.0.0 binary:%04d%s\n" % (n, "x" * 200) for n in range(3000))
        run = failing_run(scan + "  unacknowledged z@1.0.0 binary:a.so\n")
        body = self.body({"merge_info": info}, {"runs": [run], "notes": ["note %d" % n for n in range(500)]})
        self.assertIn("`z@1.0.0 binary:a.so`", body)
        self.assertIn("2 modules: 6001 problems", body)
        self.assertEqual(len(re.findall("^- and [0-9]+ more$", body, re.M)), 3)
        self.assertEqual(dc.bullets(["ab", "cd"], 10), ["- ab", "- cd"])
        self.assertEqual(dc.bullets(["ab", "cd"], 9), ["- ab", "- and 1 more"])
        self.assertEqual(dc.bullets(["ab", "\u00e9d"], 10), ["- ab", "- and 1 more"])
        self.assertEqual(dc.bullets([]), [])

    def test_a_comment_is_cut_after_a_whole_line(self):
        """Half a code span is live Markdown. GitHub takes 65,536 characters, however it counts the wide ones."""
        plan = dict(dc.plan_pr(recorded("pull-3.json"), [], "9" * 40, "k", "k2"), mergeable=True)
        note = "its end is missing"
        for shift in range(0, 60, 7):
            for one, times in (("@someone ", 600), ("@someone \U0001f600 ", 600), ("@someone \U0001f600 ", 215)):
                sections = ["- " + dc.code("x" * shift)] + ["- " + dc.code(one * 25)] * times
                if times == 215:  # this one is too long only in bytes
                    self.assertTrue(len("\n".join(sections)) < 62000 and len("\n".join(sections).encode()) > 65000)
                body = dc.comment_body(plan, "failure", "d", [], [("t", "x")], sections)
                self.assertNotIn("@someone", live(body))
                self.assertLessEqual(len(body.encode()), 65000)
                self.assertGreater(len(body.encode()), 64000)
                self.assertTrue(body.endswith("`\n"))
                self.assertLess(body.index(note), 400)
        self.assertNotIn(note, dc.comment_body(plan, "failure", "d", [], [("t", "x")], ["- `a`"]))

    def test_problems_come_before_what_a_long_comment_loses(self):
        """The comment is cut at the end. Problems about the registry as a whole used to come last."""
        scan = "".join("  unacknowledged a@1.0.0 hatch-axiom:proofs/%03d%s.antt\n" % (n, "x" * 90) for n in range(400))
        run = failing_run(scan + "  unacknowledged z@1.0.0 binary:a.so\n  FAIL something new\nFAILED to read zz\n", more=1)
        info = {"touched": ["a"], "problems": ["It is not allowed."], "notes": [], "conflicts": []}
        body = self.body({"merge_info": info}, {"runs": [run], "baseline": failing_run("  FAIL old\n")})
        first = body.index("**Disclosures needed** (400)")
        for text in ("It is not allowed.", "`FAIL something new`", "it does not know `FAILED to read zz`", "`z@1.0.0 binary:a.so`",
                     "#### main is failing"):
            self.assertLess(body.index(text), first)
        self.assertLess(body.index("#### Registry-wide"), body.index("#### `z`"))

    def test_the_owners_own_verdict(self):
        """An owner's pull request that changes the tools goes through verdict(); the same rules, though it is trusted."""
        plan = dict(dc.plan_main("a" * 40, "k"), trust="owner")
        result = {"builds": {"tools": {"ok": True}}, "notes": [self.BAD], "runs": [dict(failing_run(), tools="x")],
                  "differential": {"exit": 1, "output": "DIFF\n<img src=x> " + self.BAD.replace("\n", " ")}}
        state, desc, notes, blocks = dc.verdict(plan, result)
        body = dc.comment_body(plan, state, desc, notes, blocks)
        self.check(body, 3)
        self.assertEqual(body.count("<img"), 2)
        self.assertNotIn("<img", live(body))
        state, desc, notes, blocks = dc.verdict(plan, {"refused": self.BAD})
        self.assertNotIn("someone", live(dc.comment_body(plan, state, desc, notes, blocks)))


class RealLines(unittest.TestCase):
    """The same with what a validator really prints: tools/ci/validate.py, whose output is the Rattle one's byte for
    byte, on a small registry. Main has the modules good and zeta."""

    VALIDATE = os.path.join(HERE, "..", "ci", "validate.py")

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="droplet-check-real-")
        self.addCleanup(shutil.rmtree, self.t)
        self.assets = {}  # what each URL downloads; any other fails
        self.runs = {}
        self.main = {"bazel_registry.json": b"{}\n", dc.CATALOG: j({"modules": {}}), dc.CAPABILITIES: b"{}\n",
                     dc.ALLOWLIST: j({"bcr_modules": ["platforms"], "entries": []})}
        for m, v in (("good", "1.0.0"), ("zeta", "0.1.0")):
            self.main.update(self.version(m, v))

    def version(self, module, version, files=None, listed=(), older=()):
        """The files of modules/ for one version of a module, whose release artifact holds these files. `older` are the
        versions listed before it, and `listed` what comes after."""
        own = ('module(name = "%s", version = "%s")\n' % (module, version)).encode()
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as t:
            for name, data in dict(files or {}, **{"MODULE.bazel": own}).items():
                info = tarfile.TarInfo("p/" + name)
                info.size, info.mode = len(data), 0o644
                t.addfile(info, io.BytesIO(data))
        data, d = gzip.compress(raw.getvalue(), mtime=0), "modules/%s/" % module
        url = "https://github.com/o/r/releases/download/v1/%s.tar.gz" % hashlib.sha256(data).hexdigest()[:16]
        self.assets[url] = data
        return {d + "metadata.json": j({"homepage": "", "versions": [*older, version, *listed]}), d + version + "/MODULE.bazel": own,
                d + version + "/source.json": j({"url": url, "integrity": remote.integrity_of(data), "strip_prefix": "p"})}

    def lose(self, module, version):
        """The release artifact of a version of main's is gone, so main fails: two lines."""
        del self.assets[json.loads(self.main["modules/%s/%s/source.json" % (module, version)])["url"]]

    def validate(self, files, lost=()):
        """The validator's run on this data, where the downloads for the modules in `lost` fail. Main's own is asked
        for again and again, and run once."""
        key = hashlib.sha256(repr((sorted(files.items()), sorted(self.assets), lost)).encode()).hexdigest()
        if key not in self.runs:
            self.runs[key] = self.validator(os.path.join(self.t, key), files, lost)
        return self.runs[key]

    def validator(self, d, files, lost):
        # What is in `lost` got no answer, and what is not in `assets` is not there.
        gone = [json.loads(files[p])["url"] for p in files if p.endswith("/source.json") and p.split("/")[1:3] in lost]

        def fetch(url):
            if url in gone:
                raise urllib.error.URLError("no answer")
            if url not in self.assets:
                raise urllib.error.HTTPError(url, 404, "", {}, None)
            return self.assets[url]
        remote.extract(dc.pack(files), d + "/data", data_only=True, compressed=False)
        got = remote.fetch_artifacts(d + "/data", d + "/artifacts", d + "/cache", fetch=fetch)
        p = subprocess.run([sys.executable, "-I", "-B", self.VALIDATE, d + "/data", "--artifacts", d + "/artifacts", "--scan"],
                           stdout=subprocess.PIPE)
        return {"exit": p.returncode, "output": p.stdout.decode(), "unfetched": got["failed"], "unfetched_versions": got["failed_versions"],
                "unanswered": got["unanswered"]}

    def judge(self, *changes, owner=False, lost=(), main_lost=()):
        """(state, description, report) for a pull request that makes these changes to main's data. `lost` and
        `main_lost` are the [module, version]s that could not be downloaded in only one of the two runs."""
        head = dict(self.main)
        for c in changes:
            head.update(c)
        head = {k: v for k, v in head.items() if v is not None}
        changed = sorted(k for k in set(self.main) | set(head) if self.main.get(k) != head.get(k))
        files, info = dc.merge_data(self.main, head, self.main, changed, owner=owner)
        plan = dc.plan_pr(recorded("pull-3.json"), [], "9" * 40, "k", "k2")
        plan.update(merge_info=info, mergeable=True)
        run = dict(self.validate(files, lost))
        result = {"builds": {"tools": {"ok": True, "log": ""}}, "notes": [], "unfetched": run.pop("unfetched"),
                  "unfetched_versions": run.pop("unfetched_versions"), "unanswered": run.pop("unanswered"), "runs": [run],
                  "baseline": dict(self.validate(self.main, main_lost))}
        remote.clean(result, "/run")
        state, desc, _, _, sections = dc.scoped_verdict(plan, dc.address_free(result))
        return state, desc, "\n".join(sections)

    def allow(self, *entries, **more):
        return {dc.ALLOWLIST: j(dict({"bcr_modules": ["platforms"], "entries": list(entries)}, **more))}

    def test_a_clean_module_passes_and_waits_while_main_fails(self):
        new = self.version("new", "1.0.0")
        self.assertEqual(self.judge(new)[:2], ("success", "1 module: 0 problems, 0 disclosures needed"))
        self.lose("zeta", "0.1.0")
        state, desc, text = self.judge(new)
        self.assertEqual((state, desc), ("pending", "1 module: 0 problems, 0 disclosures needed; main is failing, not this "
                                                    "PR: checked again once main passes"))
        self.assertIn("(2 lines, below)", text)
        # Its own problems are still told apart from main's.
        state, desc, text = self.judge(self.version("new", "1.0.0", {"x.so": b"\x7fELF\0"}))
        self.assertEqual((state, desc), ("failure", "1 module: 1 problem, 0 disclosures needed; main is failing too"))
        self.assertIn("- binary or opaque content: `new@1.0.0 binary:x.so`", text)
        # The one that repairs main does not have to wait for it, and is judged like any other.
        for files, want in (({"README": b"again\n"}, ("success", "1 module: 0 problems, 0 disclosures needed; main is "
                                                                 "failing, and passes with this PR merged")),
                            ({"x.so": b"\x7fELF\0"}, ("failure", "1 module: 1 problem, 0 disclosures needed; main is "
                                                                 "failing too"))):
            self.assertEqual(self.judge(self.version("zeta", "0.1.0", files))[:2], want)

    def test_a_download_that_fails_in_one_run_only_is_nobodys_failure(self):
        new, zeta = self.version("new", "1.0.0"), (["zeta", "0.1.0"],)
        again = ("error", "no verdict: something could not be fetched on the box for zeta; checked again")
        self.assertEqual(self.judge(new, lost=zeta)[:2], again)
        self.assertEqual(self.judge(new, main_lost=zeta), self.judge(new))
        self.assertEqual(self.judge(new, lost=zeta, main_lost=zeta)[0], "pending")
        # What main lacks may be what the one that changes the module repairs.
        self.assertEqual(self.judge(self.version("zeta", "0.1.0", {"README": b"again\n"}), main_lost=zeta)[:2],
                         ("success", "1 module: 0 problems, 0 disclosures needed; main is failing, and passes with this PR merged"))
        # The pull request's own problems are its own, and only those; so is its own download.
        state, desc, text = self.judge(self.version("new", "1.0.0", {"x.so": b"\x7fELF\0"}), lost=zeta)
        self.assertEqual((state, desc), ("failure", "1 module: 1 problem, 0 disclosures needed"))
        self.assertNotIn("zeta", text)
        nothing = ("error", "no verdict: something could not be fetched on the box for new; checked again")
        own = (["new", "1.0.0"],)
        self.assertEqual(self.judge(new, lost=own)[:2], nothing)
        self.assertEqual(self.judge(dict(new, **self.allow(entry("new", "1.0.0", "cap-fs"))), lost=own)[:2], nothing)
        # What is wrong with it apart from that still counts, and so does an artifact that is not there.
        address = self.version("new", "2.0-10.0.0.1")
        self.assertEqual(self.judge(address, lost=(["new", "2.0-10.0.0.1"],))[:2], nothing)
        state, _, text = self.judge(dict(new, **{"modules/new/1.0.0/extra": b"x", "modules/new/metadata.json": b"{}"}), lost=own)
        self.assertEqual(state, "failure")
        self.assertNotIn("not in the cache", text)
        wrong = dict(new, **self.allow(entry("new", "1.0.0", "cap-fs")),
                     **{"modules/new/1.0.0/MODULE.bazel": b'module(name = "new", version = "9")\n'})
        state, _, text = self.judge(wrong, lost=own)  # what is said of that very version, without its bytes
        self.assertEqual(state, "failure")
        self.assertNotIn("not in the cache", text)
        self.assertNotIn("matches no finding", text)
        url = json.loads(new["modules/new/1.0.0/source.json"])["url"]
        asset = self.assets.pop(url)
        self.assertEqual(self.judge(new)[:2], ("failure", "1 module: 2 problems, 0 disclosures needed"))
        self.assets[url] = asset
        # Another version of the same module, which main has, is not.
        later = self.version("zeta", "0.2.0", older=["0.1.0"])
        self.assertEqual(self.judge(later, lost=zeta)[:2], again)
        self.assertEqual(self.judge(later, main_lost=zeta), self.judge(later))
        # Bytes that are not the recorded ones are main's own fault, and its run cannot say so without them.
        at = "modules/zeta/0.1.0/source.json"
        self.main[at] = j(dict(json.loads(self.main[at]), integrity="sha256-" + "A" * 43 + "="))
        self.assertEqual(self.judge(new)[0], "pending")
        self.assertEqual(self.judge(new, main_lost=zeta)[:2], again)

    def test_without_one_version_the_next_seems_to_gain_what_it_can_do(self):
        source = {"src/lib.rt": b"use std::fs;\npub fn f() { let _ = fs::read(\"x\"); }\n"}
        self.main.update(self.version("duo", "1.0.0", source))
        self.main.update(self.version("duo", "2.0.0", source, older=["1.0.0"]))
        entries = [entry("duo", v, f) for v in ("1.0.0", "2.0.0") for f in ("cap-fs", "cap-io")]
        self.main.update(self.allow(*entries))
        new, first = self.version("new", "1.0.0"), (["duo", "1.0.0"],)
        self.assertEqual(self.judge(new)[0], "success")
        self.assertIn("duo@2.0.0 new-cap-fs", self.validate(self.main, first)["output"])
        again = ("error", "no verdict: something could not be fetched on the box for duo; checked again")
        self.assertEqual(self.judge(new, lost=first)[:2], again)
        # So does a new version of the same module, although that one is the pull request's own.
        third = dict(self.version("duo", "3.0.0", source, older=["1.0.0", "2.0.0"]),
                     **self.allow(*entries, *[entry("duo", "3.0.0", f) for f in ("cap-fs", "cap-io")]))
        second = (["duo", "2.0.0"],)
        self.assertEqual(self.judge(third)[0], "success")
        for main_lost in ((), second):
            self.assertEqual(self.judge(third, lost=second, main_lost=main_lost)[:2], again)
        # What it gained compared with a version that is there, and anything else about it, still counts.
        net = {"src/lib.rt": b"use std::{fs, net};\npub fn f() { let _ = fs::read(\"x\"); }\n"}
        self.assertEqual(self.judge(dict(third, **self.version("duo", "3.0.0", net, older=["1.0.0", "2.0.0"])), lost=second)[0], "failure")
        self.assertEqual(self.judge(dict(third, **self.version("duo", "3.0.0", net, older=["1.0.0", "2.0.0"])))[0], "failure")
        self.assertEqual(self.judge(third, lost=(["duo", "3.0.0"],))[0], "error")
        self.assertEqual(self.judge(dict(third, **self.version("duo", "3.0.0", net, older=["1.0.0", "2.0.0"])), lost=(["zeta", "0.1.0"],))[0],
                         "failure")

    def test_what_another_module_lacks_does_not_excuse_a_gain(self):
        """Here the sources of duo could not be fetched, but all of its versions are there."""
        line = "  unacknowledged duo@3.0.0 new-cap-net\n"
        for gone, want in (("duo@2.0.0", []), ("zeta@0.1.0", ["duo"])):
            run = dict(failing_run(line), unfetched=["duo", "zeta"], unfetched_versions=[gone])
            groups, _, lost = dc.attribute(run, failing_run(), {"duo": {"3.0.0"}})
            self.assertEqual((sorted(groups), "duo" in lost), (want, not want))

    def test_what_a_pull_request_crowds_out_is_its_own_doing(self):
        """Nothing failed on the network then."""
        with unittest.mock.patch.object(remote, "MAX_ARTIFACTS", 2):
            state, _, text = self.judge(self.version("new", "1.0.0"))
        self.assertEqual(state, "failure")
        self.assertIn("#### `zeta`", text)
        # The same file name as zeta's artifact, in a module that comes later.
        name = json.loads(self.main["modules/zeta/0.1.0/source.json"])["url"].rsplit("/", 1)[1]
        new = self.version("zz", "1.0.0")
        source = json.loads(new["modules/zz/1.0.0/source.json"])
        data = self.assets[source["url"]]
        source["url"] = "https://github.com/o/other/releases/download/v1/" + name
        self.assets[source["url"]] = data
        state, _, text = self.judge(dict(new, **{"modules/zz/1.0.0/source.json": j(source)}))
        self.assertEqual(state, "failure")
        self.assertIn("#### `zeta`", text)

    def test_a_version_that_main_fails_on_cannot_be_swapped(self):
        """The checks of it that main fails did not run for the pull request either, but its bytes are other ones."""
        self.lose("zeta", "0.1.0")
        at = "modules/zeta/0.1.0/source.json"
        state, desc, text = self.judge({at: j(dict(json.loads(self.main[at]), url="https://evil.example/zeta.tar.gz"))})
        self.assertEqual((state, desc), ("failure", "1 module: 2 problems, 0 disclosures needed; main is failing too"))
        self.assertIn("#### `zeta`", text)
        # One that only adds a version next to it is not blamed for it.
        new = self.version("zeta", "0.2.0", older=["0.1.0"])
        self.assertEqual(self.judge(new)[:2], ("pending", "1 module: 0 problems, 0 disclosures needed; main is failing, "
                                                          "not this PR: checked again once main passes"))

    def test_a_folder_name_cannot_pass_problems_off(self):
        bad = {"x.so": b"\x7fELF\0", "src/lib.rt": "// \u202e\n".encode()}
        for lost in (False, True):
            if lost:
                self.lose("zeta", "0.1.0")
            for module, version in (("evil", "1.0.0 cap-x"), ("good@1.0.0 cap-io x", "1"), ("two words", "1"),
                                    ("zeta@0.1.0 artifact-missing\nx", "1"), ("zeta@0.1.0 artifact-missing\u2028x", "1")):
                state, desc, text = self.judge(self.version(module, version, bad))
                self.assertEqual(state, "failure", module)
                self.assertIn(" 0 disclosures needed", desc)
                self.assertIn("may hold only letters, digits", text)

    def test_text_that_holds_lines_cannot_pass_problems_off(self):
        """Any text can be a version in metadata.json or in an allowlist entry, and the validator prints it."""
        self.lose("zeta", "0.1.0")
        line = "  unacknowledged zeta@0.1.0 artifact-missing"
        for text in ("9\n" + line, "9 cap-x", "9\n" + line + "\n" + line, "9\r" + line, "9\u2028" + line):
            state, desc, report = self.judge(self.version("new", "1.0.0", listed=[text]))
            self.assertEqual(state, "failure", text)
            self.assertIn(" 0 disclosures needed", desc)
        new, stale = self.version("new", "1.0.0"), self.allow(entry("new", "1.0.0", "cap-net\n" + line))
        # A validator that prints the line break as something else leaves nothing to pass off.
        twice = self.validate(dict(self.main, **new, **stale))["output"].split("\n").count(line) == 2
        self.assertEqual(self.judge(new, stale)[0], "failure" if twice else "pending")
        self.assertEqual(self.judge(new, self.allow(entry("new", "1.0.0", "cap-net")))[0], "pending")

    def test_the_entries_it_offers_are_the_exact_ones(self):
        """Pasted with a reason, they make the next run pass, whatever the version and the paths look like."""
        paths = ["third_party/zlib/1.2.11.1/a.antt", "a b.antt", "100%.antt", "100%25.antt", "\u00e9``.antt", "%s.antt" % ("long/" * 80)]
        start = "  unacknowledged mimalloc@1.8.9.2 "
        for control in ([], ["a\u2028b.antt"], ["a\x0cb.antt", "a\r  FAIL b.antt"]):
            new = self.version("mimalloc", "1.8.9.2", {path: b"axiom x : Nat\n" for path in paths + control})
            printed = self.validate(dict(self.main, **new))
            real = dc.unescaped if dc.is_escaped(printed) else str
            found = [real(x[len(start):]) for x in printed["output"].split("\n") if x.startswith(start)]
            # A validator may print something else for a character that does not show ...
            self.assertEqual({re.sub("[\r\x0c\u2028]", "?", x) for x in found if x.startswith("hatch-")},
                             {"hatch-axiom:" + re.sub("[\r\x0c\u2028]", "?", path) for path in paths + control})
            # ... and refuse an archive with one in a name, or take the name for one that passes for another. Neither
            # is anything to disclose.
            needed = [x for x in found if not (control and x.startswith(("tar-odd-header:", "tar-name-non-ascii:a")))]
            refused = len(found) - len(needed)
            state, desc, text = self.judge(new)
            self.assertEqual((state, desc), ("failure", "1 module: %d problem%s, %d disclosures needed"
                                             % (refused, "" if refused == 1 else "s", len(needed))))
            offered = json.loads("[%s]" % re.search(r"\n(`{3,})json\n(.*?)\n\1\n", text, re.S).group(2))
            self.assertEqual(sorted(e["finding"] for e in offered), sorted(needed))
            self.assertEqual(self.judge(new, self.allow(*(dict(e, reason="stated in the caveats") for e in offered)))[:2],
                             ("failure" if refused else "success",
                              "1 module: %d problem%s, 0 disclosures needed" % (refused, "" if refused == 1 else "s")))

    def test_a_bcr_modules_value_that_makes_main_fail_is_found_before(self):
        new = self.version("new", "1.0.0")
        self.assertEqual(self.judge(new, self.allow(bcr_modules=["platforms", 5]))[0], "failure")
        self.assertEqual(self.judge(new, self.allow(bcr_modules=["platforms", "rules_cc"]))[0], "success")

    def test_the_counts_of_a_real_run_add_up(self):
        """With a failure of every kind that one registry can have at once, each line is read and none is missing."""
        broken = dict(self.main, **self.version("m1", "1.0.0", {"x.so": b"\x7fELF\0"}, listed=["2.0.0"]))
        broken.update(self.version("m2", "1.0.0"))
        broken["modules/m2/1.0.0/source.json"] = broken["modules/m1/1.0.0/source.json"].replace(b"sha256-", b"sha256-AAAA")
        broken["modules/m3/metadata.json"] = b"{"
        broken["modules/m4/1.0.0/source.json"] = b"{}"
        broken[dc.CATALOG] = j({"modules": {"good": {"mirror_patch": {"7": "x"}, "author_approval": "no"}}})
        broken[dc.ALLOWLIST] = j({"bcr_modules": [5], "entries": [{}, entry("good", "1.0.0", "cap-net")]})
        for k in (None, "bazel_registry.json", dc.ALLOWLIST, dc.CATALOG):
            broken.pop(k, None)
            run = self.validate(broken)
            self.assertEqual(run["exit"], 1)
            items = dc.run_items(run)
            self.assertGreater(len(items), 8)
            self.assertEqual({i["type"] for i in items} - {"check", "finding", "stale"}, set())


class EndToEnd(unittest.TestCase):
    """The whole local side, with a real git mirror, recorded GitHub and a fake droplet."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="droplet-check-test-")
        up = os.path.join(self.t, "up")
        git("init", "-q", "-b", "main", up)
        write(up, "MODULE.bazel", "module(name = 'x')\n")
        write(up, "tools/validate/BUILD.bazel", "# main's tools\n")
        write(up, "bazel_registry.json", "{}\n")
        write(up, "modules/m/metadata.json", '{"versions": ["1.0.0"]}\n')
        write(up, "site/catalog.json", '{"modules": {}}\n')
        write(up, "site/app.js", "// not data\n")
        write(up, "security/allowlist.json", '{"entries": []}\n')
        git("add", ".", cwd=up)
        git("commit", "-q", "-m", "main", cwd=up)
        self.main = git("rev-parse", "HEAD", cwd=up)
        # The fork's revision: changes data, adds a symlink, and changes the tools.
        git("checkout", "-q", "-b", "fork", cwd=up)
        write(up, "modules/m2/metadata.json", '{"versions": []}\n')
        write(up, "tools/validate/BUILD.bazel", "# THE FORK'S TOOLS\n")
        os.symlink("/root/.ssh/id_ed25519", os.path.join(up, "modules", "m2", "source.json"))
        git("add", ".", cwd=up)
        git("commit", "-q", "-m", "fork", cwd=up)
        self.head = git("rev-parse", "HEAD", cwd=up)
        git("update-ref", "refs/pull/3/head", self.head, cwd=up)
        git("checkout", "-q", "main", cwd=up)
        self.up = up
        self.mirror = dc.Mirror(os.path.join(self.t, "mirror.git"), "file://" + up)
        self.db = dc.open_db(os.path.join(self.t, "state", "droplet-check.db"))
        pr = recorded("pull-3.json")
        pr["head"]["sha"] = self.head
        files = recorded("pull-3-files.json") + [{"filename": "tools/validate/BUILD.bazel"}]
        listed = recorded("pulls-open.json")
        listed[0]["head"]["sha"] = self.head
        self.gh = FakeGitHub({
            "repos/%s/pulls?state=open" % dc.REPO: listed,
            "repos/%s/pulls/3" % dc.REPO: pr,
            "repos/%s/pulls/3/files" % dc.REPO: files,
            "repos/%s/issues/3/comments" % dc.REPO: [],
            "user": {"login": dc.OWNER},
        })
        self.result = recorded("result-pull-3.json")
        self.logs = []

    def checker(self, droplet):
        return dc.Checker(self.gh, droplet, self.mirror, self.db, log=self.logs.append, script=dc.remote_script())

    def test_fork_pr_ships_mains_tools_and_only_plain_data(self):
        d = FakeDroplet(self.result)
        out = self.checker(d).run()
        self.assertEqual(out, {"main": "failure", "pr/3": "failure"})
        sent = d.bundles[1]
        self.assertEqual(sent["job"]["tools_key"], self.mirror.tools_key(self.main))
        self.assertNotEqual(sent["job"]["tools_key"], self.mirror.tools_key(self.head))
        tools = members(sent["tools.tar.gz"], compressed=True)
        with tarfile.open(fileobj=io.BytesIO(sent["tools.tar.gz"]), mode="r:gz") as t:
            build = t.extractfile("tools/validate/BUILD.bazel").read()
        self.assertEqual(build, b"# main's tools\n")
        self.assertNotIn("modules/m2/metadata.json", tools)  # main's tree, not the fork's
        data = members(sent["data.tar"])
        self.assertEqual(sorted(data), ["bazel_registry.json", "modules/m/metadata.json", "modules/m2/metadata.json",
                                        "security/allowlist.json", "site/catalog.json"])
        self.assertTrue(all(m.isreg() for m in data.values()))
        self.assertNotIn("main.tar.gz", sent)
        self.assertFalse(sent["job"]["differential"])
        # main's own data goes too, so what main already fails is not blamed on the pull request
        self.assertEqual(sorted(members(sent["baseline.tar"])), ["bazel_registry.json", "modules/m/metadata.json",
                                                                 "security/allowlist.json", "site/catalog.json"])
        # pending, then the verdict, on the PR's head
        self.assertEqual([s[:2] for s in self.gh.statuses() if s[0] == self.head[:7]],
                         [(self.head[:7], "pending"), (self.head[:7], "failure")])
        posts = [b for m, p, b in self.gh.writes if p.endswith("/issues/3/comments")]
        self.assertEqual(len(posts), 1)
        body = posts[0]["body"]
        self.assertIn("were **not run**", body)
        self.assertIn("modules/m2/source.json (symlink)", body)
        self.assertIn("conflicts with main", body)

    def test_a_symlink_fails_a_run_that_passes(self):
        passing = dict(recorded("result-pull-3-merged.json"), runs=[failing_run()], baseline=failing_run())
        for result, state in ((passing, "failure"),
                              (dict(passing, runs=[failing_run("  FAIL x\n")], baseline=failing_run("  FAIL x\n")), "failure")):
            self.assertEqual(self.checker(FakeDroplet(result)).run(only="3", recheck="3"), {"pr/3": state})
            body = [b for m, p, b in self.gh.writes if "comments" in p][-1]["body"]
            self.assertIn("**Problems** (1)", body)
            self.assertIn("which the droplet does not take: `modules/m2/source.json (symlink)`", body)
            self.assertNotIn("Nothing to fix", body)
            self.assertIn(": 1 problem, 0 disclosures needed", self.gh.statuses()[-1][2])

    def test_each_sha_once_and_the_comment_is_edited_not_reposted(self):
        d = FakeDroplet(self.result)
        self.checker(d).run()
        n = len(self.gh.writes)
        self.assertEqual(self.checker(d).run(), {})
        self.assertEqual(len(self.gh.writes), n)
        # A new revision of the pull request: checked again, same comment edited.
        write(self.up, "modules/m3/metadata.json", "{}\n")
        git("checkout", "-q", "fork", cwd=self.up)
        write(self.up, "modules/m3/metadata.json", "{}\n")
        git("add", ".", cwd=self.up)
        git("commit", "-q", "-m", "again", cwd=self.up)
        new = git("rev-parse", "HEAD", cwd=self.up)
        git("update-ref", "refs/pull/3/head", new, cwd=self.up)
        git("checkout", "-q", "main", cwd=self.up)
        for k in ("repos/%s/pulls?state=open" % dc.REPO,):
            self.gh.responses[k][0]["head"]["sha"] = new
        self.gh.responses["repos/%s/pulls/3" % dc.REPO]["head"]["sha"] = new
        self.assertEqual(self.checker(d).run(), {"pr/3": "failure"})
        comments = self.gh.comment_writes()
        self.assertEqual([m for m, p in comments], ["POST", "PATCH"])
        # --recheck of the PR checks its head again
        self.assertEqual(self.checker(d).run(recheck="3"), {"pr/3": "failure"})

    def test_a_box_that_was_refused_is_no_try(self):
        """burst can be out of boxes or money although it answers: that is found out only when one is asked for."""
        dc.record(self.db, "pr/3", self.head, "error", "no result", tried=True)
        d = FakeDroplet(None)
        d.metered = True
        for _ in range(dc.BURST_TRIES + 1):
            self.assertEqual(self.checker(d).run(), {"main": "unreachable", "pr/3": "unreachable"})
            self.assertEqual(self.gh.statuses(), [(self.main[:7], "pending", "running the Rattle validator"),
                                                  (self.main[:7], "error", dc.UNREACHABLE),
                                                  (self.head[:7], "error", dc.UNREACHABLE)])  # once, however long it lasts
        self.assertEqual(dc.previous(self.db, "main", self.main), ("error", dc.UNREACHABLE, 0))
        self.assertEqual(dc.previous(self.db, "pr/3", self.head), ("error", dc.UNREACHABLE, 1))
        self.assertEqual(len(d.bundles), dc.BURST_TRIES + 1)  # after main's, no other is asked for
        self.assertEqual(self.gh.comment_writes(), [])
        self.assertEqual(self.checker(FakeDroplet(self.result)).run(), {"main": "failure", "pr/3": "failure"})

    def test_a_try_counts_once(self):
        for desc, tried, tries in ((dc.STARTED, False, 1), ("it broke", True, 1), ("it broke", True, 2), (dc.STARTED, False, 3),
                                   ("it broke", False, 3)):
            dc.record(self.db, "pr/3", self.head, "error", desc, tried=tried)
            self.assertEqual(dc.previous(self.db, "pr/3", self.head), ("error", desc, tries))

    def test_an_outage_gives_no_try_back_and_ends_no_wait(self):
        """A run that was stopped may have paid for its box, and one that failed three times waits its six hours."""
        dc.record(self.db, "main", self.main, "error", dc.STARTED)
        for _ in range(dc.BURST_TRIES):
            dc.record(self.db, "pr/3", self.head, "error", dc.STARTED)
        for d, got in ((FakeDroplet(self.result, up=False), "unreachable"), (FakeDroplet(None), "unreachable")):
            d.metered = True
            self.assertEqual(self.checker(d).run(), {"main": got, "pr/3": "waiting"})
            self.assertEqual(dc.previous(self.db, "main", self.main), ("error", dc.UNREACHABLE, 1))
            self.assertEqual(dc.previous(self.db, "pr/3", self.head), ("error", dc.STARTED, dc.BURST_TRIES))
            self.assertTrue(dc.cooling(self.db, "pr/3", self.head))

    def test_unreachable_droplet_reports_error_once_and_retries(self):
        down = FakeDroplet(self.result, up=False)
        self.assertEqual(self.checker(down).run(), {"main": "unreachable", "pr/3": "unreachable"})
        errors = [s for s in self.gh.statuses() if s[1] == "error"]
        self.assertEqual(sorted(e[2] for e in errors), [dc.UNREACHABLE] * 2)
        self.checker(down).run()
        self.assertEqual(len([s for s in self.gh.statuses() if s[1] == "error"]), 2)  # not posted again
        self.assertEqual(self.checker(FakeDroplet(self.result)).run(), {"main": "failure", "pr/3": "failure"})

    def test_refused_outage_status_does_not_stop_the_poll_or_cost_a_try(self):
        checker = self.checker(FakeDroplet(self.result, up=False))
        status = checker.status

        def refuse(sha, state, desc, url=None):
            if sha != self.main:
                raise RuntimeError("status refused")
            return status(sha, state, desc, url)

        checker.status = refuse
        self.assertEqual(checker.run(), {"main": "unreachable", "pr/3": "unreachable"})
        for target, sha in (("main", self.main), ("pr/3", self.head)):
            self.assertEqual(dc.previous(self.db, target, sha), ("error", dc.UNREACHABLE, 0))

    def test_a_metered_box_is_not_paid_for_again_and_again(self):
        broken = FakeDroplet({"error": "no result"})
        broken.metered = True
        for _ in range(dc.BURST_TRIES):
            self.assertEqual(self.checker(broken).run(only="main"), {"main": "error"})
        self.assertEqual(self.checker(broken).run(only="main"), {"main": "waiting"})
        self.assertEqual(len(broken.bundles), dc.BURST_TRIES)
        self.assertFalse(dc.cooling(self.db, "main", self.main, now=time.time() + dc.BURST_WAIT + 5))
        broken.metered = False  # an always-on droplet costs nothing extra: keep trying, as before
        self.assertEqual(self.checker(broken).run(only="main"), {"main": "error"})

    def test_unreachable_costs_nothing_so_it_never_starts_the_wait(self):
        down = FakeDroplet(self.result, up=False)
        down.metered = True
        for _ in range(dc.BURST_TRIES + 2):
            self.assertEqual(self.checker(down).run(only="main"), {"main": "unreachable"})
        broken = FakeDroplet({"error": "no result"})
        broken.metered = True
        for _ in range(dc.BURST_TRIES):  # and the paid tries are still all there
            self.assertEqual(self.checker(broken).run(only="main"), {"main": "error"})
        self.assertEqual(self.checker(broken).run(only="main"), {"main": "waiting"})
        self.db.execute("UPDATE checks SET updated='2020-01-01T00:00:00Z'")
        self.assertEqual(self.checker(down).run(only="main"), {"main": "unreachable"})
        self.assertEqual(self.checker(broken).run(only="main"), {"main": "error"})  # not another wait first

    def test_only_the_head_of_main_is_tried_for_ever(self):
        """While an asset of main's is gone every commit of main is an error, and each try of one takes ten minutes."""
        dc.record(self.db, "main", "0" * 40, "success", "")
        for n in "12":
            write(self.up, "modules/m/metadata.json", '{"versions": ["1.0.%s"]}\n' % n)
            git("commit", "-q", "-a", "-m", n, cwd=self.up)
        head, broken = git("rev-parse", "HEAD", cwd=self.up), FakeDroplet({"error": "no result"})
        broken.metered = True
        for paid in [3 * (n + 1) for n in range(dc.BURST_TRIES)] + [3 * dc.BURST_TRIES + 1]:
            self.gh.writes.clear()
            self.db.execute("UPDATE checks SET updated='2020-01-01T00:00:00Z'")
            self.assertEqual(self.checker(broken).run(only="main"), {"main": "error"})
            self.assertEqual(len(broken.bundles), paid)
        self.assertEqual({s[0] for s in self.gh.statuses()}, {head[:7]})

    def second(self):
        """Another pull request, #2. GitHub lists the newest first, but it is checked before #3."""
        git("checkout", "-q", "-b", "fork2", self.main, cwd=self.up)
        write(self.up, "modules/m4/metadata.json", '{"versions": []}\n')
        git("add", ".", cwd=self.up)
        git("commit", "-q", "-m", "fork2", cwd=self.up)
        head = git("rev-parse", "HEAD", cwd=self.up)
        git("update-ref", "refs/pull/2/head", head, cwd=self.up)
        git("checkout", "-q", "main", cwd=self.up)
        repo = "repos/%s/" % dc.REPO
        listed = copy.deepcopy(self.gh.responses[repo + "pulls?state=open"][0])
        listed["number"], listed["head"]["sha"] = 2, head
        self.gh.responses[repo + "pulls?state=open"].append(listed)
        self.gh.responses[repo + "pulls/2"] = dict(copy.deepcopy(self.gh.responses[repo + "pulls/3"]), number=2, mergeable=True)
        self.gh.responses[repo + "pulls/2"]["head"]["sha"] = head
        self.gh.responses[repo + "pulls/2/files"] = [{"filename": "modules/m4/metadata.json"}]
        self.gh.responses[repo + "issues/2/comments"] = []
        dc.record(self.db, "main", self.main, "success", "")
        return head

    def test_one_pull_request_cannot_stop_the_others(self):
        """Whatever goes wrong with #3, #2 is checked, and #3 is not paid for again and again."""
        self.second()
        real, files = self.gh.api, self.mirror.data_files

        def refusing(part):
            def api(method, path, body=None):
                if part in path:
                    raise RuntimeError("gh api: Body is too long\nor so")
                return real(method, path, body)
            return unittest.mock.patch.object(self.gh, "api", api)

        def data_files(sha):
            if sha == self.head:
                raise RuntimeError("data paths exceed 5 bytes")
            return files(sha)
        for broken, paid, tries in (
                (unittest.mock.patch.object(self.mirror, "data_files", data_files), 0, dc.BURST_TRIES),
                (refusing("/pulls/3/files"), 0, 0),  # before a box is asked for, so it costs nothing and is no try
                (refusing("/issues/3/comments"), dc.BURST_TRIES, dc.BURST_TRIES),
                (refusing("/statuses/" + self.head), 0, dc.BURST_TRIES)):
            self.db.execute("DELETE FROM checks WHERE target != 'main'")
            self.gh.writes.clear()
            d = FakeDroplet(dict(recorded("result-pull-3-merged.json"), runs=[failing_run()], baseline=failing_run()))
            d.metered = True
            with broken:
                polls = [self.checker(d).run() for _ in range(dc.BURST_TRIES + 1)]
            self.assertEqual(polls, [{"pr/3": "error", "pr/2": "success"}] + [{"pr/3": "error"}] * (dc.BURST_TRIES - 1)
                             + [{"pr/3": "waiting" if tries else "error"}])
            self.assertEqual(len(d.bundles), 1 + paid)
            state, desc, tried = dc.previous(self.db, "pr/3", self.head)
            self.assertEqual((state, tried), ("error", tries))
            self.assertRegex(desc, r"^the check itself broke: RuntimeError$")
            said = [s for s in self.gh.statuses() if s[0] == self.head[:7]]
            self.assertEqual(said[-1:], [] if paid == 0 and not said else [(self.head[:7], "error", desc)])
            if not tries:
                self.assertEqual(len(said), 1)  # GitHub takes a thousand statuses for one commit
        self.assertEqual(said, [])  # the last one could not say it
        self.assertTrue(any("Traceback" in line for line in self.logs))

    def test_a_dry_run_that_breaks_records_and_posts_nothing(self):
        self.second()
        checker = dc.Checker(self.gh, FakeDroplet(None), self.mirror, self.db, log=self.logs.append, script=dc.remote_script(),
                             dry_run=True)
        with unittest.mock.patch.object(checker.droplet, "run", side_effect=ValueError("no JSON")):
            self.assertEqual(checker.run(), {"pr/3": "error", "pr/2": "error"})
        self.assertEqual((self.gh.writes, dc.previous(self.db, "pr/3", self.head)), ([], None))

    def test_an_error_of_the_state_file_ends_the_run(self):
        """Without it, nothing would stop the next run from paying again."""
        self.second()
        d = FakeDroplet(self.result)
        with unittest.mock.patch.object(dc, "record", side_effect=sqlite3.OperationalError("disk full")):
            for _ in range(2):
                with self.assertRaises(sqlite3.OperationalError):
                    self.checker(d).run()
        self.assertEqual(len(d.bundles), 0)

    def test_a_try_that_never_ends_counts(self):
        """The machine can be stopped at any moment, and so can this program: nothing in it sees that."""
        self.second()
        d = FakeDroplet(self.result)
        d.metered = True
        for stop, tries in zip((KeyboardInterrupt, SystemExit, KeyboardInterrupt), (1, 2, 3)):
            with unittest.mock.patch.object(d, "run", side_effect=stop), self.assertRaises(stop):
                self.checker(d).run(only="3")
            self.assertEqual(dc.previous(self.db, "pr/3", self.head), ("error", dc.STARTED, tries))
        self.assertEqual(self.checker(d).run(only="3"), {"pr/3": "waiting"})
        self.db.execute("DELETE FROM checks WHERE target='pr/3'")
        with unittest.mock.patch.object(d, "run", side_effect=SystemExit), self.assertRaises(SystemExit):
            self.checker(d).run(only="3")
        failing = FakeDroplet({"error": "no result"})
        self.checker(failing).run(only="3")
        self.assertEqual(dc.previous(self.db, "pr/3", self.head)[2], 2)  # and one that ends counts once

    def test_main_that_passed_by_itself_is_not_waited_for(self):
        self.second()
        gone = failing_run("  unacknowledged curdle@0.1.0 provenance-unavailable\n")
        d = FakeDroplet(dict(recorded("result-pull-3-merged.json"), runs=[gone], baseline=dict(gone)))
        for main_state, want in (("success", ("error", "no verdict: main passed by itself, but failed in this run (`curdle`); checked again")),
                                 ("failure", ("pending", unittest.mock.ANY)), ("error", ("pending", unittest.mock.ANY))):
            self.db.execute("DELETE FROM checks")
            dc.record(self.db, "main", self.main, main_state, "")
            self.checker(d).run(only="2")
            row = [r for r in self.db.execute("SELECT state, description FROM checks WHERE target='pr/2'")]
            self.assertEqual(row, [want], main_state)
        self.assertEqual([l for l in self.logs if l.startswith("main: ")], ["main: curdle@0.1.0 provenance-unavailable"])

    def test_a_lock_that_a_stopped_run_left_stops_no_later_one(self):
        self.checker(FakeDroplet(self.result)).run()
        git("checkout", "-q", "main", cwd=self.up)
        git("commit", "-q", "--allow-empty", "-m", "more", cwd=self.up)
        locks = [os.path.join(self.mirror.path, p + ".lock") for p in ("refs/heads/main", "refs/pull/3", "packed-refs")]
        for f in locks:
            write(os.path.dirname(f), os.path.basename(f), "")
        with self.assertRaises(dc.GitFailed):  # git may still be using one that is new
            self.mirror.fetch({3: self.head})
        for f in locks:
            os.utime(f, (time.time() - dc.STALE_LOCK - 5,) * 2)
        self.assertEqual(self.mirror.fetch({3: self.head}), {})
        self.assertEqual([f for f in locks if os.path.exists(f)], [])
        self.assertEqual(self.mirror.rev("main"), git("rev-parse", "main", cwd=self.up))

    def test_a_head_that_cannot_be_fetched_is_its_own_error(self):
        """Not for want of trying: a huge one takes at most FETCH_TIME, and only as often as a paid try."""
        self.second()
        real, tried = self.mirror.run, []

        def run(*args, **more):
            if args[0] == "fetch" and "pull/3" in args[-1]:
                tried.append(more["timeout"])
                write(self.mirror.path, "objects/pack/tmp_pack_x", "half of it")
                raise dc.GitFailed("git fetch: no end after 120 seconds")
            return real(*args, **more)
        d = FakeDroplet(dict(recorded("result-pull-3-merged.json"), runs=[failing_run()], baseline=failing_run()))
        d.metered = True
        with unittest.mock.patch.object(self.mirror, "run", run):
            checker = self.checker(d)
            polls = [checker.run()] + [self.checker(d).run() for _ in range(dc.BURST_TRIES)]
            self.assertTrue(checker.broke)
            self.assertEqual([p.get("pr/2") for p in polls], ["success"] + [None] * dc.BURST_TRIES)
            self.assertEqual(tried, [dc.FETCH_TIME] * dc.BURST_TRIES)
            self.assertEqual(dc.previous(self.db, "pr/3", self.head),
                             ("error", "the check itself broke: git fetch: no end after 120 seconds", dc.BURST_TRIES))
            self.checker(d).run(recheck="3")
            self.checker(d).run(recheck=self.head[:9])
            self.assertEqual(len(tried), dc.BURST_TRIES + 2)
        self.assertFalse(os.path.exists(os.path.join(self.mirror.path, "objects/pack/tmp_pack_x")))
        checker = self.checker(d)
        self.assertIn(checker.run(recheck="3")["pr/3"], ("success", "failure"))
        self.assertFalse(checker.broke)

    def test_a_head_is_fetched_once_and_one_that_is_not_there_yet_is_no_error(self):
        self.second()
        real, asked = self.mirror.run, []

        def run(*args, **more):
            if args[0] == "fetch":
                asked.append(args[-1])
            return real(*args, **more)
        d = FakeDroplet({"error": "no result"})
        git("update-ref", "-d", "refs/pull/3/head", cwd=self.up)
        with unittest.mock.patch.object(self.mirror, "run", run):
            checker = self.checker(d)
            checker.run()
            self.assertFalse(checker.broke)
            self.assertIsNone(dc.previous(self.db, "pr/3", self.head))
            self.assertEqual([a.split(":")[0] for a in asked], ["+refs/heads/main", "+refs/pull/2/head", "+refs/pull/3/head"])
            git("update-ref", "refs/pull/3/head", self.head, cwd=self.up)
            del asked[:]
            self.checker(d).run()
            self.checker(d).run()
        self.assertEqual([a.split(":")[0] for a in asked], ["+refs/heads/main", "+refs/pull/3/head", "+refs/heads/main"])
        self.assertEqual(dc.previous(self.db, "pr/3", self.head)[0], "error")

    def test_a_finished_verdict_stays_when_its_head_cannot_be_fetched(self):
        """A pull request that goes back to a revision it had is not fetched for it, and one that waits for main waits."""
        self.second()
        d = FakeDroplet(self.result)
        for state in ("success", "failure", "pending"):
            self.db.execute("DELETE FROM checks WHERE target != 'main'")
            dc.record(self.db, "pr/3", self.head, state, "as it was")
            dc.record(self.db, "pr/2", "0" * 40, "success", "")
            self.db.execute("UPDATE checks SET updated='2020-01-01T00:00:00Z' WHERE target='main'")
            fetched = []

            def fetch(prs, skip, missed):
                dc.Mirror.fetch(self.mirror, {})
                due = [n for n, sha in prs.items() if not skip(n, sha)]
                fetched.extend(due)
                return {n: dc.GitFailed("gone") for n in due}
            with unittest.mock.patch.object(self.mirror, "fetch", fetch):
                self.checker(d).run()
            self.assertEqual(fetched, [2])
            self.assertEqual(dc.previous(self.db, "pr/3", self.head), (state, "as it was", 0))

    def test_a_waiting_head_is_not_fetched_until_it_is_due(self):
        self.mirror.fetch({})
        dc.record(self.db, "pr/3", self.head, "pending", "main is failing")
        self.db.execute("UPDATE checks SET updated='2020-01-01T00:00:00Z' WHERE target='main'")
        asked, real = [], self.mirror.run

        def run(*args, **more):
            asked.append(args[-1].split(":")[0]) if args[0] == "fetch" else None
            return real(*args, **more)
        with unittest.mock.patch.object(self.mirror, "run", run):
            self.checker(FakeDroplet(self.result)).run()
            self.assertEqual(asked, ["+refs/heads/main"])
            self.checker(FakeDroplet(self.result)).run(recheck=self.head[:7])
        self.assertEqual(asked[1:], ["+refs/heads/main", "+refs/pull/3/head"])
        self.assertEqual(dc.previous(self.db, "pr/3", self.head)[0], "failure")

    def test_the_last_one_served_goes_last(self):
        """Whatever it pushed since: a new head doesn't bring it to the front, and neither does being new."""
        self.second()
        d = FakeDroplet({"error": "no result"})

        def order(turns, opened=()):
            self.db.execute("DELETE FROM checks WHERE target != 'main'")
            self.db.execute("DELETE FROM turns")
            for n, year in turns.items():
                self.db.execute("INSERT INTO turns VALUES (?, ?)", (n, "%d-01-01T00:00:00Z" % year))
            for p in self.gh.responses["repos/%s/pulls?state=open" % dc.REPO]:
                p["created_at"] = "%d-06-01T00:00:00Z" % dict(opened).get(p["number"], 2020)
            got = list(self.checker(d).run())
            self.assertEqual(self.turns(), [2, 3])  # both have had one now
            return got
        self.assertEqual(order({}), ["pr/2", "pr/3"])
        self.assertEqual(order({}, {2: 2022, 3: 2021}), ["pr/3", "pr/2"])
        self.assertEqual(order({2: 2022, 3: 2021}), ["pr/3", "pr/2"])
        self.assertEqual(order({2: 2021, 3: 2022}), ["pr/2", "pr/3"])
        self.assertEqual(order({2: 2021}, {3: 2022}), ["pr/2", "pr/3"])
        self.assertEqual(order({2: 2022}, {3: 2021}), ["pr/3", "pr/2"])
        self.db.execute("DELETE FROM turns")
        for n, part in ((3, .25), (2, .5)):  # of the same second
            with unittest.mock.patch.object(dc.time, "time", lambda: 1.8e9 + part):
                self.checker(d).had_turn(n)
        self.assertEqual([n for n, in self.db.execute("SELECT pr FROM turns ORDER BY at, pr")], [3, 2])

    def test_one_author_has_one_place(self):
        """However many pull requests they have, and however often they push."""
        pr = lambda n, author, year: {"number": n, "user": {"login": "a%s" % author, "id": author} if author else None,  # noqa: E731
                                      "created_at": "%d-06-01T00:00:00Z" % year, "head": {"sha": "%040d" % n, "repo": None}}
        prs = [pr(1, 7, 2020), pr(2, 7, 2020), pr(3, 7, 2020), pr(4, 8, 2021), pr(5, None, 2022), pr(6, None, 2022), pr(9, 7, 2020)]
        checker = self.checker(FakeDroplet(None))

        def order(prs=prs):
            return [p["number"] for p in checker.queue(prs, lambda n, sha: n != 9)]
        self.assertEqual(order(), [1, 4, 5, 6, 2, 3, 9])
        last = checker.had_turn(1)  # and that holds in the next run, also for one that they open then
        self.assertEqual(order(), [4, 5, 6, 2, 3, 1, 9])
        self.assertEqual(order([pr(10, 7, 2019), pr(4, 8, 2021)]), [4, 10])
        order()
        checker.no_turn(1, last)
        self.assertEqual(order(), [1, 4, 5, 6, 2, 3, 9])
        self.assertEqual(self.db.execute("SELECT * FROM authors").fetchall(), [])
        # A turn long ago brings nobody to the front, and an outage leaves it as it was.
        self.db.execute("INSERT INTO authors VALUES (7, '2019')")
        self.assertEqual(order([pr(10, 7, 2023), pr(4, 8, 2021)]), [4, 10])
        order()
        checker.no_turn(1, checker.had_turn(1))
        self.assertEqual(self.db.execute("SELECT * FROM authors").fetchall(), [(7, "2019")])
        self.db.execute("DELETE FROM authors")
        # The owner's own are one place each: nobody else has them wait.
        for p in prs[:3]:
            p.update(user={"login": dc.OWNER, "id": 7}, head=dict(p["head"], repo={"full_name": dc.REPO}))
        self.assertEqual(order(), [1, 2, 3, 4, 5, 6, 9])
        checker.had_turn(1)
        self.assertEqual(self.db.execute("SELECT * FROM authors").fetchall(), [])

    def test_trying_ends(self):
        """What never gives a result would otherwise take an hour of the queue four times a day."""
        d = FakeDroplet({"error": "no result"})
        d.metered = True
        dc.record(self.db, "main", self.main, "success", "")

        def again(d=d, others=True, **more):
            self.db.execute("UPDATE checks SET updated='2000-01-01T00:00:00Z' WHERE target='pr/3'")
            if others:
                self.checker(d).answered("pr/4")
            return self.checker(d).run(only="3", **more)

        def missed(n, seen=0):
            self.db.execute("INSERT OR REPLACE INTO misses VALUES ('pr/3',?,?,?)", (self.head, n, seen))
        for k in range(1, dc.MAX_TRIES):
            self.assertEqual(again(), {"pr/3": "error"}, k)
        # While nobody else has a result either, it can be the box, and that is not held against anybody.
        for _ in range(dc.MAX_TRIES):
            self.assertEqual(again(others=False), {"pr/3": "error"})
        self.gh.writes.clear()
        self.assertEqual(again(), {"pr/3": "failure"})
        final = dc.GAVE_UP % dc.MAX_TRIES + "droplet run failed: no result"
        self.assertEqual(dc.previous(self.db, "pr/3", self.head)[:2], ("failure", final))
        self.assertEqual([(b["state"], b["description"]) for _, path, b in self.gh.writes if "/statuses/" in path][-1], ("failure", final))
        self.assertFalse([w for w in self.gh.writes if "/comments" in w[1]])
        self.assertEqual(again(), {})
        self.assertEqual(again(recheck="3"), {"pr/3": "error"})
        dry = self.checker(d)
        for dry.dry_run, want in ((True, "error"), (False, "failure")):
            missed(dc.MAX_TRIES)
            self.assertEqual(dry.settled("pr/3", self.head, "error", "x")[0], want)
        # The same for one whose own check breaks this program, and never for main or for want of a machine.
        for target, tries, want in (("pr/3", dc.MAX_TRIES - 1, "failure"), ("pr/3", dc.MAX_TRIES - 2, "error"), ("main", 50, "error")):
            sha = self.head if target == "pr/3" else self.main
            for began in (False, True):
                with self.subTest(target=target, tries=tries, began=began):
                    self.db.execute("INSERT OR REPLACE INTO checks VALUES (?,?,'error',?,?,'')",
                                    (target, sha, dc.STARTED if began else "", 1))
                    missed(tries)
                    item = self.gh.responses["repos/%s/pulls/3" % dc.REPO] if target == "pr/3" else sha
                    self.assertEqual(self.checker(d).broken(target, item, ValueError("x"), tried=not began), want)
        # It is final only once GitHub has it.
        self.db.execute("INSERT OR REPLACE INTO checks VALUES ('pr/3',?,'error','',1,'')", (self.head,))
        missed(dc.MAX_TRIES - 1)
        refusing = self.checker(d)
        with unittest.mock.patch.object(refusing, "status", side_effect=RuntimeError):
            self.assertEqual(refusing.broken("pr/3", self.gh.responses["repos/%s/pulls/3" % dc.REPO], ValueError("x"), tried=True), "error")
        self.assertEqual(dc.previous(self.db, "pr/3", self.head)[0], "error")
        # What fails before the check has started doesn't count, and neither does want of a machine.
        self.assertEqual(self.checker(d).broken("pr/3", self.gh.responses["repos/%s/pulls/3" % dc.REPO], ValueError("x")), "error")
        missed(dc.MAX_TRIES - 1)
        self.assertEqual(again(FakeDroplet(None)), {"pr/3": "unreachable"})
        self.assertEqual(self.db.execute("SELECT n FROM misses").fetchall(), [(dc.MAX_TRIES - 1,)])
        # A new push starts again, and so does a result.
        self.db.execute("UPDATE misses SET sha='old'")
        self.assertEqual(again(), {"pr/3": "error"})
        self.assertEqual(self.db.execute("SELECT sha, n FROM misses").fetchall(), [(self.head, 1)])
        self.assertEqual(again(recheck=self.head[:8]), {"pr/3": "error"})
        self.assertEqual(self.db.execute("SELECT n FROM misses").fetchall(), [(1,)])
        self.assertEqual(again(FakeDroplet(self.result)), {"pr/3": "failure"})  # by the validator
        self.assertEqual(self.db.execute("SELECT n FROM misses").fetchall(), [])

    def test_giving_up_is_no_result_for_the_others(self):
        d = FakeDroplet({"error": "no result"})
        dc.record(self.db, "main", self.main, "success", "")
        self.db.execute("INSERT INTO misses VALUES ('pr/3',?,?,-1)", (self.head, dc.MAX_TRIES - 1))
        self.assertEqual(self.checker(d).run(only="3"), {"pr/3": "failure"})
        self.assertEqual(self.db.execute("SELECT * FROM answers").fetchall(), [])
        self.db.execute("DELETE FROM checks WHERE target='pr/3'")
        self.assertEqual(self.checker(FakeDroplet(self.result)).run(only="3"), {"pr/3": "failure"})  # by the validator
        self.checker(d).answered("pr/2")
        self.checker(d).answered("pr/3")
        self.assertEqual(self.db.execute("SELECT * FROM answers ORDER BY n").fetchall(), [("pr/2", 2), ("pr/3", 3)])

    def test_a_check_that_is_cut_off_every_time_ends_too(self):
        """The machine goes down in it, or systemd ends it: nobody is there to say so, and it must not go on for ever."""
        dc.record(self.db, "main", self.main, "success", "")
        cut, stop = FakeDroplet(self.result), type("Stop", (BaseException,), {})
        cut.run = unittest.mock.Mock(side_effect=stop)
        for k in range(dc.MAX_TRIES):
            self.checker(cut).answered("pr/4")
            with self.assertRaises(stop):
                self.checker(cut).run(only="3")
        self.checker(cut).answered("pr/4")
        self.assertEqual(self.checker(cut).run(only="3"), {"pr/3": "failure"})
        self.assertEqual(cut.run.call_count, dc.MAX_TRIES)
        self.assertEqual(dc.previous(self.db, "pr/3", self.head)[:2], ("failure", dc.GAVE_UP % dc.MAX_TRIES + "the check was cut off"))
        self.assertEqual(self.gh.writes[-1][2]["state"], "failure")
        # Main is tried for as long as it takes.
        self.db.execute("UPDATE checks SET state='error', description=? WHERE target='main'", (dc.STARTED,))
        self.db.execute("INSERT INTO misses VALUES ('main',?,?,-1)", (self.main, dc.MAX_TRIES))
        self.assertEqual(self.checker(FakeDroplet({"error": "no result"})).run(only="main"), {"main": "error"})

    def test_nobody_gives_up_because_of_main(self):
        """Main fails in the run of a pull request, though it passed by itself: only the owner can repair that."""
        d = FakeDroplet(dict(recorded("result-pull-3-merged.json"), runs=[failing_run()], baseline=failing_run()))
        d.metered = True
        dc.record(self.db, "main", self.main, "success", "")
        with unittest.mock.patch.object(dc, "scoped_verdict", return_value=("pending", "main is failing", [], [], [])):
            for _ in range(dc.MAX_TRIES + 1):
                self.db.execute("UPDATE checks SET updated='2000-01-01T00:00:00Z' WHERE target='pr/3'")
                self.checker(d).answered("pr/4")
                self.assertEqual(self.checker(d).run(only="3"), {"pr/3": "error"})
        # So it is if main's own tools don't build, its own data has no end, or something of a module that this
        # pull request doesn't touch is gone. And none of it counts later.
        self.db.execute("UPDATE checks SET updated='2000-01-01T00:00:00Z' WHERE target='pr/3'")
        unbuilt = FakeDroplet(dict(self.result, builds={"tools": {"ok": False}}))
        self.assertEqual(self.checker(unbuilt).run(only="3"), {"pr/3": "error"})
        self.assertIn("did not build", dc.previous(self.db, "pr/3", self.head)[1])
        good = dict(self.result, baseline=self.result["runs"][0])
        plan = {"notes": [], "merge_info": {"touched": ["new"], "problems": [], "notes": [], "conflicts": []}, "tools_label": "main's",
                "trust": "fork", "workspace": "src-main"}
        cut = {"exit": 137, "output": "Killed"}
        for result in (dict(good, builds={"tools": {"ok": False}}), dict(good, runs=[cut], baseline=cut)):
            for judge in (dc.scoped_verdict, dc.verdict)[:1 if result["builds"]["tools"]["ok"] else 2]:
                self.assertEqual((judge(plan, result)[0], plan.pop("mains")), ("error", True))
        for lost, mains in (({"dep"}, True), ({"dep", "new"}, False)):
            with unittest.mock.patch.object(dc, "attribute", return_value=({}, [], lost)):
                self.assertEqual((dc.scoped_verdict(plan, good)[0], plan.pop("mains")), ("error", mains))
        self.assertEqual(self.db.execute("SELECT * FROM misses").fetchall(), [])

    def test_too_much_is_the_pull_requests_failure_and_no_alarm(self):
        head = self.gh.responses["repos/%s/pulls/3" % dc.REPO]
        for error in (dc.TooMuch("git ls-tree: more than 5 bytes"), dc.GitFailed("git ls-tree: no end after 5 seconds")):
            over = isinstance(error, dc.TooMuch)
            checker = self.checker(FakeDroplet(self.result))
            self.assertEqual(checker.broken("pr/3", head, error), "failure" if over else "error")
            self.assertEqual(checker.broke, not over)
            self.assertEqual(dc.previous(self.db, "pr/3", self.head)[1],
                             "FAILED: more than this check takes: git ls-tree: more than 5 bytes" if over else
                             "the check itself broke: git ls-tree: no end after 5 seconds")
        checker = self.checker(FakeDroplet(self.result))
        self.assertEqual((checker.broken("main", self.main, dc.TooMuch("x")), checker.broke), ("error", True))
        # If main itself is too large, no pull request is to blame.
        self.db.execute("DELETE FROM checks")
        dc.record(self.db, "main", self.main, "success", "")
        with unittest.mock.patch.object(dc, "MAX_DATA", 5):
            self.assertEqual(self.checker(FakeDroplet(self.result)).run(only="3"), {"pr/3": "error"})
        with unittest.mock.patch.object(dc, "MAX_DATA", 5), self.assertRaises(dc.GitFailed) as raised:
            self.mirror.mains_files(self.main)
        self.assertNotIsInstance(raised.exception, dc.TooMuch)
        with unittest.mock.patch.object(self.mirror, "git", side_effect=dc.TooMuch("x")), self.assertRaises(dc.GitFailed) as raised:
            self.mirror.archive(self.main)
        self.assertNotIsInstance(raised.exception, dc.TooMuch)

    def test_what_other_programs_say_stays_in_the_log(self):
        secret = "/home/somebody/private: exit 1 on a box"
        self.assertEqual(dc.read_result(b"", 1, secret.encode())["error"], "no result (exit 1)")
        dc.record(self.db, "main", self.main, "success", "")
        for error, says in ((RuntimeError(secret), "its machine failed"), (subprocess.TimeoutExpired(secret, 1), "no end after 105 minutes"),
                            (None, "no result (exit 1)"), (OSError(secret), "the check itself broke: OSError")):
            d = FakeDroplet(self.result)
            d.run = unittest.mock.Mock(side_effect=error, return_value=dc.read_result(b"", 1, secret.encode()))
            self.db.execute("DELETE FROM checks WHERE target='pr/3'")
            self.gh.writes.clear()
            self.logs.clear()
            self.assertEqual(self.checker(d).run(only="3"), {"pr/3": "error"})
            self.assertIn(says, dc.previous(self.db, "pr/3", self.head)[1])
            self.assertNotIn("somebody", str(self.gh.writes))
            if not isinstance(error, subprocess.TimeoutExpired):
                self.assertIn("somebody", "\n".join(self.logs))
        self.checker(d).broken("pr/3", self.gh.responses["repos/%s/pulls/3" % dc.REPO], dc.GitFailed(secret, 128))
        self.assertEqual(dc.previous(self.db, "pr/3", self.head)[1], "the check itself broke: GitFailed")

    def test_the_token_is_for_gh_alone_and_this_machines_git_settings_for_nobody(self):
        self.mirror.renew()
        with tempfile.TemporaryDirectory() as home:
            write(home, ".gitconfig", "[merge]\n\trenames = false\n[core]\n\tattributesFile = %s/attributes\n" % home)
            write(home, ".config/git/attributes", "*.json merge=union\n")
            env = {"HOME": home, "GH_TOKEN": "t", "GIT_CONFIG_NOSYSTEM": "0"}
            with unittest.mock.patch.dict(os.environ, env):
                for name in ("XDG_CONFIG_HOME", "GIT_CONFIG_GLOBAL"):
                    os.environ.pop(name, None)
                self.assertEqual(self.mirror.run("config", "--get", "merge.renames")[0], 1)
                self.assertIn(b"unspecified", self.mirror.git("check-attr", "merge", "--", "a.json"))
                gh = dc.GitHub(os.environ.pop("GH_TOKEN"))
                with unittest.mock.patch.object(dc.subprocess, "run") as run:
                    run.return_value = subprocess.CompletedProcess([], 0, b"{}", b"")
                    gh.api("GET", "user")
                    self.assertEqual(run.call_args.kwargs["env"]["GH_TOKEN"], "t")
                    dc.GitHub().api("GET", "user")
                    self.assertIsNone(run.call_args.kwargs["env"])

    def turns(self):
        """Who had a turn this year."""
        return [n for n, in self.db.execute("SELECT pr FROM turns WHERE at > '2025' ORDER BY pr")]

    def test_what_is_a_turn(self):
        self.second()
        both = {n: p["head"]["sha"] for p in self.gh.responses["repos/%s/pulls?state=open" % dc.REPO] for n in [p["number"]]}
        with unittest.mock.patch.object(dc, "FETCH_TOTAL", -1):
            self.checker(FakeDroplet(self.result)).run()
        self.assertEqual(self.turns(), [])  # neither was fetched
        # Here but not checked is none, or a run that ends early would send those who wait to the end again and again.
        with unittest.mock.patch.object(dc, "RUN_TIME", -1):
            self.checker(FakeDroplet(self.result)).run()
        self.assertEqual([self.mirror.rev("refs/pull/%d" % n) for n in both], list(both.values()))
        self.assertEqual(self.turns(), [])
        self.checker(FakeDroplet(self.result, up=False)).run()
        self.assertEqual(self.turns(), [])
        self.assertEqual(self.checker(FakeDroplet(None)).run(only="3"), {"pr/3": "unreachable"})
        self.assertEqual(self.turns(), [])
        self.db.execute("INSERT INTO turns VALUES (3, '2021')")
        self.assertEqual(self.checker(FakeDroplet(None)).run(only="3"), {"pr/3": "unreachable"})
        self.assertEqual(self.db.execute("SELECT * FROM turns").fetchall(), [(3, "2021")])
        self.db.execute("DELETE FROM checks WHERE target != 'main'")
        dry = self.checker(FakeDroplet(self.result))
        dry.dry_run = True
        dry.run(only="3")
        self.assertEqual(self.turns(), [])
        # A head that moves had one, whether that was while it was fetched or later.
        self.gh.responses["repos/%s/pulls/3" % dc.REPO]["head"]["sha"] = "0" * 40
        self.assertEqual(self.checker(FakeDroplet(self.result)).run(only="3"), {"pr/3": None})
        self.assertEqual(self.turns(), [3])
        for error in (None, dc.GitFailed("no end after 120 seconds")):
            self.db.execute("DELETE FROM turns")
            for p in self.gh.responses["repos/%s/pulls?state=open" % dc.REPO]:
                p["head"]["sha"] = "0" * 40
            git_ = self.mirror.git

            def fails(*args, **more):
                if error and args[0] == "fetch" and "pull" in args[-1]:
                    raise error
                return git_(*args, **more)
            with unittest.mock.patch.object(self.mirror, "git", fails):
                self.checker(FakeDroplet(self.result)).run(only="2")
            self.assertEqual(self.turns(), [2, 3])

    def test_a_run_ends_before_it_is_stopped(self):
        self.second()
        d, now = FakeDroplet({"error": "no result"}), [0]
        real = d.run

        def slow(*args):
            now[0] += dc.RUN_TIME + 1
            return real(*args)
        with unittest.mock.patch.object(d, "run", slow), unittest.mock.patch.object(dc.time, "monotonic", lambda: now[0]):
            self.assertEqual(self.checker(d).run(), {"pr/2": "error"})
            self.assertIn("1 left for the next run", self.logs)
            self.assertEqual(self.checker(d).run(), {"pr/3": "error"})
            # Fetching is a part of the run.
            fetch = self.mirror.fetch

            def long(*args):
                now[0] += dc.RUN_TIME + 1
                return fetch(*args)
            with unittest.mock.patch.object(self.mirror, "fetch", long):
                self.assertEqual(self.checker(d).run(), {})
            self.assertIn("2 left for the next run", self.logs)
        with open(os.path.join(HERE, "systemd", "rattle-droplet-check.service")) as f:
            hours = int(re.search(r"^TimeoutStartSec=([0-9]+)h$", f.read(), re.M).group(1))
        self.assertLessEqual(dc.RUN_TIME + dc.BOX_TIME + 900, hours * 3600)
        self.assertGreaterEqual(dc.BOX_TIME, 3000 + 3000)  # the job's own limit, and as long to wait for a box

    def test_heads_have_limits_of_time_and_space(self):
        self.second()
        both = {2: "0" * 40, 3: "0" * 40}
        self.mirror.fetch({})
        for limit, value in (("FETCH_TOTAL", -1), ("MAX_MIRROR", 0)):
            asked, real = [], self.mirror.run

            def run(*args, **more):
                asked.append(args[-1].split(":")[0]) if args[0] == "fetch" else None
                return real(*args, **more)
            with unittest.mock.patch.object(dc, limit, value), unittest.mock.patch.object(self.mirror, "run", run):
                self.assertEqual(self.mirror.fetch(both), {})
            self.assertEqual(asked, ["+refs/heads/main"])
        self.mirror.fetch({3: self.head})
        write(self.mirror.path, "objects/pack/old.pack", "x" * 5000)
        size = self.mirror.size()
        self.assertGreater(size, 5000)
        with unittest.mock.patch.object(dc, "MAX_MIRROR", size + 1000):
            self.mirror.fetch({})
        self.assertEqual(self.mirror.rev("refs/pull/3"), self.head)
        with unittest.mock.patch.object(dc, "MAX_MIRROR", size - 1000):
            self.mirror.fetch({})
        with self.assertRaises(dc.GitFailed):
            self.mirror.rev("refs/pull/3")  # it started again
        self.assertEqual(self.mirror.rev("main"), self.main)
        self.assertEqual(glob.glob(glob.escape(self.mirror.path) + "*"), [self.mirror.path])

    def test_a_mirror_is_whole_or_not_there(self):
        """Whatever a run that is stopped was doing with it, also in the middle of deleting one."""
        self.mirror.fetch({3: self.head})
        for name, module in (("rmtree", dc.shutil), ("rename", dc.os), ("run", dc.subprocess)):
            stopped = 0
            for calls in range(5):
                real, left = getattr(module, name), [calls]

                def stop(*args, **more):
                    if not left[0]:
                        if name == "rmtree" and os.path.isdir(args[0]):
                            real(os.path.join(args[0], "refs"))
                        raise KeyboardInterrupt
                    left[0] -= 1
                    return real(*args, **more)
                with unittest.mock.patch.object(module, name, stop), unittest.mock.patch.object(dc, "MAX_MIRROR", 0):
                    try:
                        self.mirror.renew()
                    except KeyboardInterrupt:
                        stopped += 1
                self.mirror.fetch({})
                self.assertEqual(self.mirror.rev("main"), self.main)
                self.assertEqual(glob.glob(glob.escape(self.mirror.path) + "*"), [self.mirror.path])
            self.assertGreater(stopped, 1)

    def test_asking_for_conflicts_leaves_nothing_behind(self):
        for branch, text in (("one", "1\n" * 50), ("two", "2\n" * 50)):
            git("checkout", "-q", "-b", branch, self.main, cwd=self.up)
            write(self.up, "notes.txt", text)
            git("add", ".", cwd=self.up)
            git("commit", "-q", "-m", branch, cwd=self.up)
            git("update-ref", "refs/pull/%d/head" % (7 if branch == "one" else 8), "HEAD", cwd=self.up)
        heads = {n: git("rev-parse", "refs/pull/%d/head" % n, cwd=self.up) for n in (7, 8)}
        git("checkout", "-q", "main", cwd=self.up)
        self.assertEqual(self.mirror.fetch(heads), {})
        size = self.mirror.size()
        self.assertEqual(self.mirror.conflicted(heads[7], heads[8]), ["notes.txt"])
        self.assertEqual(self.mirror.conflicted(self.main, heads[8]), [])
        self.assertEqual(self.mirror.size(), size)

    def test_the_service_shows_when_this_program_fails(self):
        self.second()
        for error, code in ((ValueError("no JSON"), 1), (RuntimeError("the box is gone"), 0)):
            self.db.execute("DELETE FROM checks")
            given = []

            def github(token):
                given.append((token, os.environ.get("GH_TOKEN")))
                return self.gh
            with unittest.mock.patch.dict(os.environ, GH_TOKEN="t"), \
                    unittest.mock.patch.multiple(dc, GitHub=github, Burst=lambda: FakeDroplet(None), Mirror=lambda: self.mirror,
                                              open_db=lambda: self.db, HOST="burst", LOCK_PATH=os.path.join(self.t, "lock%d" % code)), \
                    unittest.mock.patch.object(FakeDroplet, "run", side_effect=error), \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(dc.main(["droplet_check.py", "run", "--only", "2"]), code)
            self.assertEqual(json.loads(out.getvalue().splitlines()[-1]), {"pr/2": "error"})
            self.assertEqual(given, [("t", None)])  # for gh, and out of reach of everything else that is started

    def test_git_keeps_to_its_limits(self):
        self.mirror.fetch({})
        with self.assertRaisesRegex(dc.TooMuch, "^git rev-list: more than 5 bytes$") as e:
            self.mirror.git("rev-list", "--all", limit=5)
        self.assertIsNone(e.exception.code)
        self.assertEqual(len(self.mirror.git("rev-parse", "main", limit=41)), 41)
        start = time.monotonic()
        with self.assertRaisesRegex(dc.GitFailed, "^git -c: no end after 1 seconds$") as e:
            self.mirror.git("-c", "alias.wait=!echo x; sleep 60", "wait", timeout=1)
        self.assertNotIsInstance(e.exception, dc.TooMuch)  # that can be this machine's doing
        fake = os.path.join(self.t, "bin")
        write(fake, "git", "#!/bin/sh\necho $$ > %s/first\nsleep 60 >/dev/null & echo $! > %s/second\nexec >&-\nwait\n" % (fake, fake))
        os.chmod(os.path.join(fake, "git"), 0o755)
        with unittest.mock.patch.dict(os.environ, PATH=fake + ":" + os.environ["PATH"]):
            with self.assertRaisesRegex(dc.GitFailed, "^git gc: no end after 1 seconds$"):  # its output is closed, and it still runs
                self.mirror.git("gc", timeout=1)
        self.assertLess(time.monotonic() - start, 30)
        for name in ("first", "second"):  # and what it started is gone too
            with open(os.path.join(fake, name)) as f:
                pid = int(f.read())
            for _ in range(50):
                try:
                    os.kill(pid, 0)
                except ProcessLookupError:
                    break
                time.sleep(0.1)
            else:
                self.fail("the %s process still runs" % name)
        with self.assertRaises(dc.GitFailed) as e:
            self.mirror.git("rev-parse", "--verify", "nothing")
        self.assertEqual(e.exception.code, 128)
        self.assertIn("fatal: Needed a single revision", str(e.exception))
        limits = self.mirror.git("-c", "alias.limits=!ulimit -d; ulimit -f", "limits").split()
        if sys.platform == "linux":
            self.assertEqual(int(limits[0]), dc.GIT_MEMORY >> 10)
            self.assertIn(int(limits[1]), (dc.GIT_FILE >> 10, dc.GIT_FILE >> 9))  # the shell's blocks are 512 or 1024 bytes

    def test_a_file_under_many_names_is_not_read_that_often(self):
        git("checkout", "-q", "-b", "many", self.main, cwd=self.up)
        for i in range(50):
            write(self.up, "modules/many/%d" % i, "x" * 1000)
        git("add", ".", cwd=self.up)
        git("commit", "-q", "-m", "many", cwd=self.up)
        self.mirror.fetch({})
        self.mirror.git("fetch", "-q", "origin", "many")
        head = git("rev-parse", "HEAD", cwd=self.up)
        whole = sum(map(len, self.mirror.data_files(head)[0].values()))
        real, asked = self.mirror.run, []

        def run(*args, **more):
            asked.append(args[0])
            return real(*args, **more)
        with unittest.mock.patch.object(self.mirror, "run", run):
            with unittest.mock.patch.object(dc, "MAX_DATA", whole - 1), self.assertRaisesRegex(dc.TooMuch, "the data paths hold more"):
                self.mirror.data_files(head)
            self.assertEqual(asked, ["ls-tree"])
            with unittest.mock.patch.object(dc, "MAX_DATA", whole):
                self.assertEqual(len(self.mirror.data_files(head)[0]), len(self.mirror.data_files(self.main)[0]) + 50)
            with unittest.mock.patch.object(dc, "MAX_LISTING", 200):
                for ask in (lambda: self.mirror.data_files(head), lambda: self.mirror.changed(self.main, head)):
                    with self.assertRaisesRegex(dc.GitFailed, "more than 200 bytes"):
                        ask()

    def test_no_common_history_is_not_a_guess(self):
        self.mirror.fetch({})
        empty = self.mirror.git("-c", "user.name=x", "-c", "user.email=x@example.invalid", "commit-tree", "-m", "x", self.main + "^{tree}")
        self.assertIsNone(self.mirror.merge_base(self.main, empty.decode().strip()))
        self.assertEqual(self.mirror.merge_base(self.main, self.main), self.main)
        with self.assertRaises(dc.GitFailed):
            self.mirror.merge_base(self.main, "0" * 40)

    def test_state_file_is_private(self):
        path = os.path.join(self.t, "state", "droplet-check.db")
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(os.path.dirname(path)).st_mode & 0o777, 0o700)


class StaleForkEndToEnd(unittest.TestCase):
    """PR #3's shape, in a real git repository: a fork branched before
    security/allowlist.json and main's catalogue fixes, conflicting with main
    in README.md and site/catalog.json."""

    MODS = ("rattle_dataframe", "rattle_machine_learning", "rattle_parallel")

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="droplet-check-stale-")
        up = os.path.join(self.t, "up")
        git("init", "-q", "-b", "main", up)
        write(up, "MODULE.bazel", "module(name = 'x')\n")
        write(up, "tools/validate/BUILD.bazel", "# main's tools\n")
        write(up, "README.md", "# registry\n\n- coilson\n")
        write(up, "bazel_registry.json", "{}\n")
        write(up, "modules/coilson/metadata.json", '{"versions": ["0.1.2"]}\n')
        write(up, "modules/coilson/0.1.2/source.json", '{"url": "u", "integrity": "i"}\n')
        write(up, "site/catalog.json", '{\n  "modules": {\n    "coilson": {"caveats": "old"}\n  }\n}\n')
        git("add", ".", cwd=up)
        git("commit", "-q", "-m", "base", cwd=up)
        # The fork: three new modules, their catalogue entries, a README line.
        git("checkout", "-q", "-b", "fork", cwd=up)
        cat = '{\n  "modules": {\n    "coilson": {"caveats": "old"},\n'
        for m in self.MODS:
            write(up, "modules/%s/metadata.json" % m, '{"versions": ["0.1.0"]}\n')
            write(up, "modules/%s/0.1.0/source.json" % m, '{"url": "%s", "integrity": "i"}\n' % m)
            cat += '    "%s": {"proof": "#![total]"},\n' % m
        write(up, "site/catalog.json", cat.rstrip(",\n") + "\n  }\n}\n")
        write(up, "README.md", "# registry\n\n- coilson\n- alex's three\n")
        git("add", ".", cwd=up)
        git("commit", "-q", "-m", "fork", cwd=up)
        self.head = git("rev-parse", "HEAD", cwd=up)
        git("update-ref", "refs/pull/3/head", self.head, cwd=up)
        # Main moves on: the allowlist, a catalogue fix, and its own README and catalogue lines.
        git("checkout", "-q", "main", cwd=up)
        self.allowlist = json.dumps({"entries": [{"module": "coilson", "version": "0.1.2", "finding": "cap-io",
                                                  "reason": "stdin/stdout in the cli helper"}]}, indent=2) + "\n"
        write(up, "security/allowlist.json", self.allowlist)
        write(up, "site/catalog.json", '{\n  "modules": {\n    "coilson": {"caveats": "Rust dialect, IO"},\n'
                                       '    "curdle": {"proof": "#![total]"}\n  }\n}\n')
        write(up, "modules/curdle/metadata.json", '{"versions": ["0.1.0"]}\n')
        write(up, "README.md", "# registry\n\n- coilson\n- curdle\n")
        git("add", ".", cwd=up)
        git("commit", "-q", "-m", "main moves on", cwd=up)
        self.main = git("rev-parse", "HEAD", cwd=up)
        self.mirror = dc.Mirror(os.path.join(self.t, "mirror.git"), "file://" + up)
        self.db = dc.open_db(os.path.join(self.t, "state", "droplet-check.db"))
        pr = recorded("pull-3.json")
        pr["head"]["sha"] = self.head
        listed = recorded("pulls-open.json")
        listed[0]["head"]["sha"] = self.head
        self.gh = FakeGitHub({
            "repos/%s/pulls?state=open" % dc.REPO: listed,
            "repos/%s/pulls/3" % dc.REPO: pr,
            "repos/%s/pulls/3/files" % dc.REPO: recorded("pull-3-files.json"),
            "repos/%s/issues/3/comments" % dc.REPO: [{"id": 7947979950, "user": {"login": dc.OWNER},
                                                     "body": dc.MARKER + "\\nold"}],
            "user": {"login": dc.OWNER},
        })
        self.logs = []

    def test_checked_as_a_merge_onto_main_and_judged_on_its_own_modules(self):
        d = FakeDroplet(recorded("result-pull-3-merged.json"))
        checker = dc.Checker(self.gh, d, self.mirror, self.db, log=self.logs.append, script=dc.remote_script())
        self.assertEqual(checker.run(only="3"), {"pr/3": "failure"})
        sent = d.bundles[0]
        with tarfile.open(fileobj=io.BytesIO(sent["data.tar"]), mode="r:") as t:
            data = {m.name: t.extractfile(m).read() for m in t.getmembers()}
        # main's allowlist, byte for byte, though the fork has none
        self.assertEqual(data["security/allowlist.json"], self.allowlist.encode())
        cat = json.loads(data["site/catalog.json"])["modules"]
        self.assertEqual(cat["coilson"], {"caveats": "Rust dialect, IO"})  # main's fix, not the fork's stale entry
        self.assertIn("curdle", cat)
        for m in self.MODS:
            self.assertEqual(cat[m], {"proof": "#![total]"})
            self.assertIn("modules/%s/0.1.0/source.json" % m, data)
        self.assertIn("modules/curdle/metadata.json", data)
        self.assertNotIn("README.md", data)
        with tarfile.open(fileobj=io.BytesIO(sent["baseline.tar"]), mode="r:") as t:
            self.assertNotIn("modules/rattle_parallel/metadata.json", t.getnames())
        self.assertIn("merge onto main %s: touched %s, 0 problem(s)" % (self.main[:7], ", ".join(self.MODS)),
                      self.logs)
        statuses = self.gh.statuses()
        self.assertEqual(statuses[-1], (self.head[:7], "failure",
                                        "3 modules: 0 problems, 12 disclosures needed; conflicts with main"))
        (method, path, body), = [w for w in self.gh.writes if "comments" in w[1]]
        self.assertEqual((method, path), ("PATCH", "repos/%s/issues/comments/7947979950" % dc.REPO))
        text = body["body"]
        self.assertIn("conflicts with main (`README.md`, `site/catalog.json`)", text)
        self.assertNotIn("#### `coilson`", text)
        self.assertEqual(text.count('"reason": ""'), 12)


    def test_a_pull_request_waits_for_main_and_is_not_paid_for_meanwhile(self):
        line = "  unacknowledged curdle@0.1.0 provenance-unavailable\n"
        result = dict(recorded("result-pull-3-merged.json"), runs=[failing_run(line)], baseline=failing_run(line))
        d = FakeDroplet(result)
        self.gh.responses["repos/%s/issues/3/comments" % dc.REPO] = []

        def poll():
            return dc.Checker(self.gh, d, self.mirror, self.db, log=self.logs.append, script=dc.remote_script()).run(only="3")

        def main_was(state, updated, sha=None):
            self.db.execute("INSERT OR REPLACE INTO checks VALUES ('main', ?, ?, 'x', 1, ?)", (sha or self.main, state, updated))
        for metered in (False, True):
            d.metered = metered
            self.db.execute("DELETE FROM checks")
            self.assertEqual(poll(), {"pr/3": "pending"})
            self.assertEqual(self.gh.statuses()[-1], (self.head[:7], "pending", "3 modules: 0 problems, 0 disclosures needed; "
                             "conflicts with main; main is failing, not this PR: checked again once main passes"))
            paid = len(d.bundles)
            # Polls cost nothing while main's own check has not passed since: not if it failed, passed before, or
            # passed on a commit that is not main's head.
            self.assertEqual(poll(), {})
            for state, updated, sha in (("failure", "2999-01-01T00:00:00Z", None), ("error", "2999-01-01T00:00:00Z", None),
                                        ("success", "2020-01-01T00:00:00Z", None), ("success", "2999-01-01T00:00:00Z", "a" * 40)):
                main_was(state, updated, sha)
                self.assertEqual(poll(), {}, state)
            self.assertEqual(len(d.bundles), paid)
            main_was("success", "2999-01-01T00:00:00Z")
            # Main passes by itself, and the same data failed here: there is nothing left to wait for.
            self.assertEqual(poll(), {"pr/3": "error"})
            # Nor does it wait for ever: main can recover without a commit.
            self.db.execute("DELETE FROM checks")
            self.assertEqual(poll(), {"pr/3": "pending"})
            self.assertEqual(poll(), {})
            for ago, want in ((dc.BURST_WAIT - 60, {}), (dc.BURST_WAIT + 60, {"pr/3": "pending"})):
                self.db.execute("UPDATE checks SET updated=?", (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - ago)),))
                self.assertEqual(poll(), want)
        # The one comment says why, though the pull request did not fail; it is posted once and then edited.
        comments = [(m, b["body"]) for m, p, b in self.gh.writes if "comments" in p]
        self.assertEqual([m for m, _ in comments], ["POST"] + ["PATCH"] * 5)
        self.assertIn("NO VERDICT YET", comments[0][1])
        self.assertIn("curdle@0.1.0 provenance-unavailable", comments[0][1])
        # Once main passes, it gets its verdict, and that is final.
        d.result = dict(result, runs=[failing_run()], baseline=failing_run())
        main_was("success", "2999-01-01T00:00:00Z")
        self.assertEqual(poll(), {"pr/3": "success"})
        self.assertEqual(poll(), {})
        # One that repairs main gets it at once.
        self.db.execute("DELETE FROM checks")
        main_was("failure", "2999-01-01T00:00:00Z")
        d.result = dict(result, runs=[failing_run()])
        self.assertEqual(poll(), {"pr/3": "success"})
        self.assertIn("; main is failing, and passes with this PR merged", self.gh.statuses()[-1][2])
        self.assertEqual(poll(), {})

    def test_a_wait_is_explained_even_with_nothing_to_note(self):
        line = "  unacknowledged curdle@0.1.0 provenance-unavailable\n"
        d = FakeDroplet(dict(recorded("result-pull-3-merged.json"), runs=[failing_run(line)], baseline=failing_run(line)))
        self.gh.responses["repos/%s/issues/3/comments" % dc.REPO] = []
        self.gh.responses["repos/%s/pulls/3" % dc.REPO]["mergeable"] = True
        with unittest.mock.patch.object(self.mirror, "conflicted", return_value=[]):
            dc.Checker(self.gh, d, self.mirror, self.db, log=self.logs.append, script=dc.remote_script()).run(only="3")
        body, = [b["body"] for m, p, b in self.gh.writes if "comments" in p]
        self.assertIn("NO VERDICT YET", body)
        self.assertNotIn("**Notes**", body)

    def test_waiting_for_main_uses_up_none_of_the_tries_of_a_box(self):
        line = "  unacknowledged curdle@0.1.0 provenance-unavailable\n"
        d = FakeDroplet(dict(recorded("result-pull-3-merged.json"), runs=[failing_run(line)], baseline=failing_run(line)))
        d.metered = True
        checker = dc.Checker(self.gh, d, self.mirror, self.db, log=self.logs.append, script=dc.remote_script())
        for _ in range(dc.BURST_TRIES):
            self.assertEqual(checker.run(only="3"), {"pr/3": "pending"})
            self.db.execute("UPDATE checks SET updated='2020-01-01T00:00:00Z'")
        d.result = {"error": "no result"}
        for _ in range(dc.BURST_TRIES):
            self.assertEqual(checker.run(only="3"), {"pr/3": "error"})
        self.assertEqual(checker.run(only="3"), {"pr/3": "waiting"})


    def test_what_could_be_the_boxs_own_address_is_not_posted_and_what_is_in_the_data_is(self):
        run = failing_run("  unacknowledged mimalloc@1.8.9.2 hatch-axiom:third_party/zlib/1.2.11.1/a.antt\n",
                          fetch={"exit": 1, "output": "FAIL a@1: cannot archive x: failed to connect to 100.64.0.1 port 443"})
        main = failing_run("  FAIL a@1: main's own\n", fetch={"exit": 1, "output": "FAIL b@1: failed to connect to 100.64.0.2"})
        d = FakeDroplet(dict(recorded("result-pull-3-merged.json"), runs=[run], fetch_upstream=run["fetch_upstream"],
                             notes=["m@1: download failed (from 100.64.0.3)"], baseline=main))
        dc.Checker(self.gh, d, self.mirror, self.db, log=self.logs.append, script=dc.remote_script()).run(only="3")
        body, = [b["body"] for m, p, b in self.gh.writes if "comments" in p]
        self.assertIn('"version": "1.8.9.2",\n  "finding": "hatch-axiom:third_party/zlib/1.2.11.1/a.antt"', body)
        self.assertEqual(body.count("failed to connect to <address> port 443"), 2)
        self.assertIn("download failed (from <address>)", body)
        self.assertIn("b@1: failed to connect to <address>", body)
        self.assertNotIn("100.64.", body)


class BurstBox(unittest.TestCase):
    """The `burst` route, with a stand-in for the burst command that runs the job here."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="burst-box-test-")
        stub = os.path.join(self.t, "bin", "burst")
        write(self.t, "bin/burst", """#!/bin/bash
echo "$@" | head -1 | cut -c1-30 >> "$HOME/calls"
[ "$1" = ls ] && exit "${BURST_LS:-0}"
exec bash -c "${@: -1}"
""")
        os.chmod(stub, 0o755)
        env = {"PATH": os.path.join(self.t, "bin") + ":" + os.environ["PATH"], "HOME": self.t}
        patch = unittest.mock.patch.dict(os.environ, env)
        patch.start()
        self.addCleanup(patch.stop)
        self.job = os.path.join(self.t, "job")

    def box(self):
        return dc.Burst(job=self.job)

    def test_the_job_runs_and_its_result_comes_back(self):
        script = (b"#!/usr/bin/env python3\nimport hashlib, json, os, sys\n"
                  b"assert hashlib.sha256(open(sys.argv[2], 'rb').read()).hexdigest() == sys.argv[3]\n"
                  b"print('DROPLET-CHECK-RESULT ' + json.dumps({'base': os.environ['DROPLET_CHECK_BASE'],"
                  b" 'toolchain': os.environ['DROPLET_CHECK_TOOLCHAIN']}))\n")
        r = self.box().run(script, b"bundle")
        self.assertEqual(r, {"base": self.t + "/registry-check", "toolchain": self.t + "/work/rattle/rattle"})
        with open(os.path.join(self.t, "calls")) as f:
            self.assertIn("run --fresh ", f.read())  # its own box, every time
        self.assertFalse(os.path.exists(self.job))

    def test_a_job_that_dies_is_an_error_not_a_verdict(self):
        r = self.box().run(b"import sys; sys.exit('boom')\n", b"bundle")
        self.assertEqual((r["error"], r["said"]), ("no result (exit 1)", "boom"))
        self.assertFalse(os.path.exists(self.job))

    def test_reachable(self):
        self.assertTrue(self.box().reachable())
        with unittest.mock.patch.dict(os.environ, {"BURST_LS": "1"}):
            self.assertFalse(self.box().reachable())
        with unittest.mock.patch.dict(os.environ, {"PATH": "/nonexistent"}):
            self.assertFalse(self.box().reachable())

    def refresh_site(self, site_exit):
        """refresh-site.sh over a stand-in checkout, whose generator writes a page and exits with site_exit."""
        co = os.path.join(self.t, "checkout")
        write(co, "tools/stats/stats.py", "import sys\nif 'export-site' in sys.argv: open(sys.argv[-1], 'w').close()\n")
        write(co, "site-stub", "#!/bin/bash\nmkdir -p $2 && echo page > $2/index.html\nexit %d\n" % site_exit)
        write(self.t, "bin/bazel", "#!/bin/bash\nmkdir -p bazel-bin/tools/site && cp site-stub bazel-bin/tools/site/site"
                                   " && chmod +x bazel-bin/tools/site/site\n")
        os.chmod(os.path.join(self.t, "bin", "bazel"), 0o755)
        for a in (["init", "-q"], ["add", "."], ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "x"]):
            subprocess.run(["git", "-C", co] + a, check=True)
        out = os.path.join(self.t, "public")
        p = subprocess.run(["bash", os.path.join(HERE, "..", "stats", "refresh-site.sh"), co, "--no-deploy"],
                           env=dict(os.environ, OUT=out), stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return p.returncode, os.path.exists(os.path.join(out, "index.html")), p.stdout.decode()

    def test_a_site_that_renders_is_brought_back(self):
        code, page, log = self.refresh_site(0)
        self.assertEqual((code, page), (0, True), log)

    def test_a_partly_rendered_site_is_never_used(self):
        code, page, log = self.refresh_site(3)
        self.assertNotEqual(code, 0, log)
        self.assertFalse(page, log)

    def test_the_remote_half_takes_its_paths_from_the_environment(self):
        out = subprocess.run([sys.executable, "-c", "import remote; print(remote.DISK_CACHE, remote.TOOLCHAIN)"], cwd=HERE,
                             env={"DROPLET_CHECK_DISK_CACHE": "/c", "DROPLET_CHECK_TOOLCHAIN": "/t"}, stdout=subprocess.PIPE)
        self.assertEqual(out.stdout.decode().split(), ["/c", "/t"])


class Remote(unittest.TestCase):
    """The droplet half's guards, without a droplet."""

    def tar(self, entries):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as t:
            for name, kind, extra in entries:
                info = tarfile.TarInfo(name)
                if kind == "file":
                    info.size = len(extra)
                    t.addfile(info, io.BytesIO(extra))
                else:
                    info.type = {"sym": tarfile.SYMTYPE, "lnk": tarfile.LNKTYPE, "fifo": tarfile.FIFOTYPE}[kind]
                    info.linkname = extra or ""
                    t.addfile(info)
        return buf.getvalue()

    def test_a_report_that_is_too_long_is_an_error_and_not_sent(self):
        base, mock = tempfile.mkdtemp(), unittest.mock
        names = ("data.tar", "tools.tar.gz", "baseline.tar", "main.tar.gz")
        job = {"id": "x", "sha256": {}, "tools_key": "k", "main_key": "k", "workspace": "w", "output_base": "o", "tools_label": "l"}
        bundle = self.tar([("job.json", "file", json.dumps(job).encode())] + [(n, "file", b"") for n in names])
        with mock.patch.object(remote, "REPORT", 5), mock.patch.object(remote, "homepage_problems", return_value=[]):
            for log, fits in (("x" * 5, True), ("x" * 6, False)):
                with mock.patch.object(remote, "sh", return_value=(1, log)):
                    if fits:
                        self.assertEqual(remote.fetch_upstream(base, base, base, []), {"exit": 1, "output": log})
                    else:
                        with self.assertRaisesRegex(remote.ReportTooLong, r"^the report of fetch_upstream.py is too long \(6 char"):
                            remote.fetch_upstream(base, base, base, [])
        for lengths, reports in (([5, 5, 5], 2), ([6], None), ([5, 6], None), ([5, 5, 6], None)):
            path = os.path.join(base, "bundle")
            with open(path, "wb") as f:
                f.write(bundle)
            with mock.patch.multiple(
                    remote, BASE=base, REPORT=5, extract=mock.DEFAULT,
                    fetch_upstream=mock.Mock(return_value={"exit": 0, "output": ""}),
                    build=mock.Mock(return_value={"ok": True, "bindir": "b", "log": ""}),
                    fetch_artifacts=mock.Mock(return_value={"fetched": 0, "reused": 0, "notes": [], "failed": [], "failed_versions": [], "unanswered": []}),
                    live_hooks=mock.Mock(return_value=[]), sh=mock.Mock(side_effect=[(1, "x" * n) for n in lengths])):
                result = remote.run(path, hashlib.sha256(bundle).hexdigest())
            if reports is None:
                self.assertEqual(result["error"], "the validator's report is too long (6 characters)")
                self.assertNotIn("x" * 6, json.dumps(result))
            else:
                self.assertEqual((result.get("error"), len(result["runs"])), (None, reports))

    def test_data_extraction_takes_only_plain_files_under_data_paths(self):
        d = tempfile.mkdtemp()
        good = self.tar([("modules/m/metadata.json", "file", b"{}"), ("site/catalog.json", "file", b"{}")])
        remote.extract(good, d, data_only=True, compressed=False)
        self.assertTrue(os.path.isfile(os.path.join(d, "modules/m/metadata.json")))
        for bad in ([("modules/m/source.json", "sym", "/etc/passwd")],
                    [("modules/m/source.json", "lnk", "modules/x")],
                    [("modules/m/fifo", "fifo", None)],
                    [("modules/../../x", "file", b"x")],
                    [("/etc/x", "file", b"x")],
                    [("tools/validate/BUILD.bazel", "file", b"x")],
                    [("site/app.js", "file", b"x")]):
            with self.assertRaises(ValueError, msg=bad):
                remote.extract(self.tar(bad), tempfile.mkdtemp(), data_only=True, compressed=False)

    def test_artifact_urls_are_github_release_assets_only(self):
        ok = "https://github.com/papaonlegs/rattle-time/releases/download/v0.1.0/rattle-time-0.1.0.tar.gz"
        self.assertTrue(remote.artifact_url_allowed(ok))
        self.assertTrue(remote.artifact_url_allowed(
            "https://github.com/Fx-0wner/.Fx_a-2.rt/releases/download/..V1.0_rc-1+b/.fx_A-1.0.0+b..tgz"))
        for bad in ("http://github.com/a/b/releases/download/v1/x.tar.gz",
                    "https://100.101.102.103/x.tar.gz",
                    "https://github.com.evil.example/a/b/releases/download/v1/x.tar.gz",
                    "https://github.com/../b/releases/download/v1/x.tar.gz",
                    "https://github.com/a/../releases/download/v1/x.tar.gz",
                    "https://github.com/a/.../releases/download/v1/x.tar.gz",
                    "https://github.com/a/b/archive/refs/tags/v1.tar.gz",
                    "https://raw.githubusercontent.com/a/b/main/x.tar.gz",
                    "file:///root/.ssh/id_ed25519"):
            self.assertFalse(remote.artifact_url_allowed(bad), bad)
        for odd in "\x00\x1f\x7f \n":  # nothing that can't be asked for: that would look like no answer
            self.assertFalse(remote.artifact_url_allowed(ok + odd + "x"), repr(odd))
        self.assertTrue(remote.redirect_allowed("https://release-assets.githubusercontent.com/x?sig=1"))
        self.assertFalse(remote.redirect_allowed("http://objects.githubusercontent.com/x"))
        self.assertFalse(remote.redirect_allowed("https://100.64.0.1/x"))
        self.assertFalse(remote.redirect_allowed("https://githubusercontent.com.evil.example/x"))

    def test_release_tags_and_asset_names_must_be_plain(self):
        base = "https://github.com/owner/.repo/releases/download/"
        for part in ("", ".", "..", "...", "v1%2Frc", "%2e%2e", "a/b", "v1:rc", "a@b", "é", "x\n"):
            for url in (base + part + "/a.tar.gz", base + "v1/" + part):
                self.assertFalse(remote.artifact_url_allowed(url), url)

    def test_fetch_artifacts_caches_only_verified_bytes(self):
        root, out, cache = tempfile.mkdtemp(), tempfile.mkdtemp(), tempfile.mkdtemp()
        good, url = b"artifact", "https://github.com/o/r/releases/download/v1/a.tar.gz"
        write(root, "modules/a/1/source.json", json.dumps({"url": url, "integrity": remote.integrity_of(good)}))
        write(root, "modules/b/1/source.json", json.dumps({"url": "https://example.com/b.tar.gz", "integrity": "x"}))
        write(root, "modules/c/1/source.json", json.dumps(
            {"url": "https://github.com/o/r/releases/download/v1/c.tar.gz", "integrity": "sha256-wrong"}))
        calls = []

        def fetch(u):
            calls.append(u)
            return good if u == url else b"other"
        r = remote.fetch_artifacts(root, out, cache, fetch)
        self.assertEqual(r["fetched"], 2)
        self.assertEqual(len(r["notes"]), 1)
        self.assertIn("b@1: not fetched", r["notes"][0])
        self.assertEqual(sorted(os.listdir(out)), ["a.tar.gz", "c.tar.gz"])  # c's bytes go to the validator...
        self.assertEqual(len(os.listdir(cache)), 1)  # ...but only a's are cached
        r = remote.fetch_artifacts(root, tempfile.mkdtemp(), cache, fetch)
        self.assertEqual((r["fetched"], r["reused"]), (1, 1))
        self.assertNotIn("https://example.com/b.tar.gz", calls)

    def test_an_odd_checksum_or_a_long_list_of_homepages_ends_nothing(self):
        root = tempfile.mkdtemp()
        write(root, "modules/a/1/source.json", '{"url": "https://github.com/o/r/releases/download/v1/a.tar.gz", "integrity": "\\ud800"}')
        r = remote.fetch_artifacts(root, tempfile.mkdtemp(), tempfile.mkdtemp(), lambda url: b"x")
        self.assertEqual((r["fetched"], r["failed"]), (1, []))
        for n, notes in ((remote.REPORT + 1, []), (5, ["provenance not fetched: xxxxx"])):
            said = []
            with unittest.mock.patch.object(remote, "homepage_problems", lambda data: ["x" * n]):
                if notes:
                    self.assertIsNone(remote.fetch_upstream("", root, "", said)["exit"])
                else:
                    self.assertRaises(remote.ReportTooLong, remote.fetch_upstream, "", root, "", said)
            self.assertEqual(said, notes)

    def test_a_burst_that_refuses_gave_no_box(self):
        """One that burst started is paid for, and one whose job printed something was there. How long it took says
        nothing: burst may have waited for its turn."""
        start, end = b"burst: starting fresh-1 (on DO, s, $0.036 an hour)\n", b"burst: the budget is used up"
        for code, out, said, refused in ((1, b"", end, True), (1, b"", start + end, False), (1, b"x", end, False),
                                         (0, b"", end, False), (None, None, None, True), (None, b"", end, True),
                                         (None, None, start, False), (None, b"x", end, False)):
            def run(cmd, **more):
                if code is None:
                    raise subprocess.TimeoutExpired(cmd, more["timeout"], out, said)
                return subprocess.CompletedProcess(cmd, code, out, said)
            burst = dc.Burst(job=os.path.join(tempfile.mkdtemp(), "job"))
            with unittest.mock.patch.object(dc.subprocess, "run", run):
                if refused:
                    self.assertIsNone(burst.run(b"script", b"bundle"))
                elif code is None:
                    self.assertRaises(subprocess.TimeoutExpired, burst.run, b"script", b"bundle")
                else:
                    self.assertIn("the budget is used up", burst.run(b"script", b"bundle")["said"])

    def test_what_is_nested_deeply_does_not_grow(self):
        deep = b'{"modules": {"m": ' + b"[" * 90 + b"1," * 5000 + b"1" + b"]" * 90 + b"}}"
        self.assertLess(len(dc._dump(dc._json(deep))), 2 * len(deep))

    def test_a_download_is_tried_three_times(self):
        root = tempfile.mkdtemp()
        for m in "abcd":
            write(root, "modules/%s/1/source.json" % m, json.dumps(
                {"url": "https://github.com/o/r/releases/download/v1/%s.tar.gz" % m, "integrity": "x"}))
        write(root, "modules/e/1/source.json", "[" * 300000)  # not a source.json at all, for the validator to say
        write(root, "modules/e/metadata.json", "[" * 300000)

        def run(*waits, slow=0, error=urllib.error.URLError("no answer"), gone=()):
            """How often each was tried, each wait, and the modules without a download. GitHub says of those in `gone`
            that there is no such file. b's works the third time, c's never, and d's is too large, whenever it is
            asked for."""
            tries, waited = collections.Counter(), []

            def fetch(url):
                m = url[-8]
                tries[m] += 1
                if m == "d":
                    raise ValueError("larger than 5 bytes")
                if m == "c" or m == "b" and tries[m] < 3:
                    clock[0] += slow
                    raise error
                return b"x"
            clock = [0]
            with unittest.mock.patch.object(remote, "WAITS", waits), \
                    unittest.mock.patch.object(remote.time, "monotonic", lambda: clock[0]), \
                    unittest.mock.patch.object(remote.time, "sleep", waited.append):
                r = remote.fetch_artifacts(root, tempfile.mkdtemp(), tempfile.mkdtemp(), fetch)
            why = {m: type(error).__name__ if tries[m] else "TimeoutError" for m in r["failed"]}
            if tries["d"]:
                why["d"] = "ValueError"
            self.assertEqual(r["notes"], ["%s@1: download failed (%s)" % n for n in why.items()])
            self.assertEqual(r["fetched"], 4 - len(why))
            self.assertEqual(r["failed_versions"], [m + "@1" for m in r["failed"]])
            self.assertEqual(r["unanswered"], [m + "@1" for m in r["failed"] if m not in gone])
            return dict(tries), waited, r["failed"]
        self.assertEqual(run(2, 10), ({"a": 1, "b": 3, "c": 3, "d": 1}, [2, 10, 2, 10], ["c"]))
        # A box without network waits 120 seconds in all, and then asks for nothing more.
        self.assertEqual(run(60, 60), ({"a": 1, "b": 3}, [60, 60], ["c", "d"]))
        self.assertEqual(run(60, 61), ({"a": 1, "b": 2, "c": 2}, [60, 60], ["b", "c", "d"]))
        self.assertEqual(run(2, 10, slow=20), ({"a": 1, "b": 3, "c": 3}, [2, 10, 2, 10], ["c", "d"]))  # with c's last try
        # The time that a try took before it failed counts too, and what is not there is asked for once.
        self.assertEqual(run(2, 10, slow=60), ({"a": 1, "b": 2}, [2], ["b", "c", "d"]))
        self.assertEqual(run(2, 10, slow=36), ({"a": 1, "b": 3, "c": 1}, [2, 10], ["c", "d"]))  # c's only try used up the rest
        for code, tries in ((404, 1), (410, 1), (414, 1), (451, 1), (403, 3), (408, 3), (425, 3), (429, 3), (503, 3)):
            e = urllib.error.HTTPError("https://x.example", code, "", {}, None)
            self.assertEqual(run(2, 10, error=e, gone="bc" if tries == 1 else "")[0], {"a": 1, "b": tries, "c": tries, "d": 1})
        self.assertEqual(remote.homepage_problems(root), [])

    def test_a_download_that_is_cut_off_has_failed(self):
        whole = b"x" * 100

        def reply(sent):
            raw = io.BytesIO(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n" + sent)
            response = http.client.HTTPResponse(unittest.mock.Mock(makefile=lambda mode: raw))
            response.begin()
            return unittest.mock.patch.object(urllib.request.OpenerDirector, "open", return_value=response)
        with reply(whole):
            self.assertEqual(remote.download("https://github.com/x"), whole)
        with reply(whole[:50]), self.assertRaises(http.client.IncompleteRead):
            remote.download("https://github.com/x")
        with reply(whole), unittest.mock.patch.object(remote, "MAX_ARTIFACT", 99), self.assertRaises(ValueError):
            remote.download("https://github.com/x")

    def test_a_file_name_that_cannot_be_saved_is_the_pull_requests_own(self):
        root, out = tempfile.mkdtemp(), tempfile.mkdtemp()
        for m, n in (("fits", 255), ("long", 256)):
            write(root, "modules/%s/1/source.json" % m, json.dumps(
                {"url": "https://github.com/o/r/releases/download/v1/" + "a" * n, "integrity": "x"}))
        r = remote.fetch_artifacts(root, out, tempfile.mkdtemp(), lambda url: b"x")
        self.assertEqual((os.listdir(out), r["failed"]), (["a" * 255], []))
        self.assertEqual(r["notes"], ["long@1: not fetched: the name of the file is too long to save it"])

    def test_what_a_run_sends_back(self):
        """remote.run itself, with everything that needs a box replaced."""
        base = tempfile.mkdtemp()
        plan = {"target": "pr/3", "sha": "a" * 40, "tools_key": "k", "tools_label": "main's", "workspace": "w", "output_base": "o",
                "differential": False}
        tools = io.BytesIO()
        with tarfile.open(fileobj=tools, mode="w:gz") as t:
            t.addfile(tarfile.TarInfo("MODULE.bazel"), io.BytesIO())
        data = dc.bundle(plan, tools.getvalue(), dc.pack({"modules/m/1/a": b"new"}), baseline=dc.pack({"modules/m/1/a": b"old"}))
        path = os.path.join(base, "bundle.tar")
        with open(path, "wb") as f:
            f.write(data)

        def which(d):
            with open(os.path.join(d, "modules/m/1/a")) as f:
                return f.read()

        def fetch_artifacts(root, out, cache):
            return {"fetched": 1, "reused": 0, "notes": [which(root) + " note"], "failed": [which(root)],
                    "failed_versions": [which(root) + "@1"], "unanswered": [which(root) + "@2"]}
        with unittest.mock.patch.multiple(
                remote, BASE=base, fetch_artifacts=fetch_artifacts, build=lambda *a: {"ok": True, "log": "", "bindir": "/b"},
                fetch_upstream=lambda tree, d, out, notes: {"exit": 1, "output": "FAIL %s@1.2.3.4: from 100.64.0.1" % which(d)},
                validate=lambda b, d, art, up: {"exit": 1, "output": "%s/modules/m/1.2.3.4 is %s" % (d, which(d))}):
            r = remote.run(path, hashlib.sha256(data).hexdigest())
        self.assertEqual([x["output"] for x in r["runs"]], ["modules/m/1.2.3.4 is new"])
        self.assertEqual((r["unfetched"], r["unfetched_versions"], r["unanswered"], r["fetch_upstream"], r["notes"]),
                         (["new"], ["new@1"], ["new@2"], {"exit": 1, "output": "FAIL new@1.2.3.4: from <address>"}, ["new note"]))
        self.assertEqual(r["baseline"], {"exit": 1, "output": "modules/m/1.2.3.4 is old", "unfetched": ["old"], "notes": ["old note"],
                                         "fetch_upstream": {"exit": 1, "output": "FAIL old@1.2.3.4: from <address>"}})
        self.assertEqual(os.listdir(os.path.join(base, "runs")), [])

    def test_homepages_that_climb_out_of_the_clone_cache_are_refused(self):
        root = tempfile.mkdtemp()
        write(root, "modules/a/metadata.json", json.dumps({"homepage": "https://github.com/../.."}))
        write(root, "modules/b/metadata.json", json.dumps({"homepage": "https://github.com/o/r"}))
        write(root, "modules/c/metadata.json", json.dumps({"homepage": "https://github.com/o/./tree/main/x"}))
        write(root, "modules/d/metadata.json", json.dumps({"homepage": "https://github.com/Fx-0wner/.Fx_a-2.rt"}))
        write(root, "modules/e/metadata.json", json.dumps({"homepage": "https://github.com/../up"}))
        write(root, "modules/f/metadata.json", json.dumps({"homepage": "https://github.com/o/..."}))
        bad = remote.homepage_problems(root)
        self.assertEqual([b.split(":")[0] for b in bad], ["a", "c", "e", "f"])

    def test_every_failing_line_of_fetch_upstream_is_sent(self):
        tree = tempfile.mkdtemp()
        write(tree, "tools/scan/fetch_upstream.py", "import sys\nprint('FAIL a@1: o/a has \\r no tag v1')\nprint('ok   b@1: fine')\n"
                                                    "print('skip x: no homepage\\n' * 500)\nsys.exit(1)\n")
        r = remote.fetch_upstream(tree, tempfile.mkdtemp(), tempfile.mkdtemp(), [])
        self.assertEqual(r["exit"], 1)
        self.assertEqual(r["output"].split("\n")[0], "FAIL a@1: o/a has \r no tag v1")
        self.assertNotIn("ok   b@1", r["output"])

    def test_live_hooks_are_found(self):
        d = tempfile.mkdtemp()
        write(d, "o/r/.git/hooks/pre-commit.sample", "")
        self.assertEqual(remote.live_hooks(d), [])
        write(d, "o/r/.git/hooks/post-checkout", "")
        self.assertEqual(len(remote.live_hooks(d)), 1)

    def test_scrub(self):
        self.assertEqual(remote.scrub("/r/run/data/modules/x: from 100.64.1.2", "/r/run/data"), "modules/x: from <address>")

    def test_what_is_scrubbed_in_a_result(self):
        """Everything that can name the machine; the validator's output only loses the run directory."""
        text = "/r/run/%s/modules/m/1.2.3.4: from 100.64.1.2"
        result = {"runs": [{"output": text % "data"}], "notes": [text % "x"], "differential": {"output": text % "tree"},
                  "fetch_upstream": {"output": text % "data"}, "builds": {"tools": {"log": text % "x"}},
                  "baseline": {"output": text % "baseline", "fetch_upstream": {"output": text % "baseline"}, "notes": [text % "x"]}}
        for data in (copy.deepcopy(result), dict(copy.deepcopy(result), baseline=None, differential=None)):
            remote.clean(data, "/r/run")
            exact, free = "modules/m/1.2.3.4: from 100.64.1.2", "modules/m/<address>: from <address>"
            self.assertEqual(data["runs"][0]["output"], exact)
            self.assertEqual((data["notes"], data["fetch_upstream"]["output"]), (["x/" + free], free))
            self.assertNotIn("100.64.1.2", data["builds"]["tools"]["log"])
            if data["baseline"]:
                self.assertEqual(data["differential"]["output"], free)
                self.assertEqual(data["baseline"], {"output": exact, "fetch_upstream": {"output": free}, "notes": ["x/" + free]})
        # The local half does the same again.
        here = dc.address_free(result)
        self.assertEqual((here["runs"], here["baseline"]["output"]), (result["runs"], result["baseline"]["output"]))
        here["runs"], here["baseline"]["output"] = [], ""
        self.assertNotIn("100.64.1.2", json.dumps(here))


if __name__ == "__main__":
    unittest.main()
