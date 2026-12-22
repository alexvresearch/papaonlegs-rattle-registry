#!/usr/bin/env python3
"""Tests for tools/droplet-check, against recorded GitHub responses and a fake droplet.

No network, no droplet, no Bazel: GitHub is answered from testdata/ (recorded
from the live API for open pull request #3, a fork's), the droplet by a fake
that keeps the bundle it was sent and answers with a recorded result, and the
repository by a local git repository built here.

    python3 -m unittest discover -s tools/droplet-check -v
"""

import copy
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.dont_write_bytecode = True

import droplet_check as dc  # noqa: E402
import remote  # noqa: E402

DATA = os.path.join(HERE, "testdata")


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

    def test_recorded_fork_pr_gets_mains_tools_and_a_conflict_note(self):
        pr, files = recorded("pull-3.json"), recorded("pull-3-files.json")
        self.assertFalse(dc.is_owner_pr(pr))
        plan = dc.plan_pr(pr, files, self.main_sha, self.main_key, self.pr_key)
        self.assertEqual(plan["trust"], "fork")
        self.assertEqual((plan["tools_sha"], plan["tools_key"]), (self.main_sha, self.main_key))
        self.assertFalse(plan["differential"])
        self.assertFalse(plan["compare_main"])
        self.assertEqual(len(plan["notes"]), 1)
        self.assertIn("conflicts with main", plan["notes"][0])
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
        self.assertEqual(plan["notes"], [])
        same = dc.plan_pr(pr, files, self.main_sha, self.main_key, self.main_key)
        self.assertEqual(same["workspace"], "src-main")
        self.assertFalse(same["compare_main"])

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
    def plan(self):
        return dc.plan_pr(recorded("pull-3.json"), recorded("pull-3-files.json"), "m" * 40, "k", "k2")

    def test_recorded_failure(self):
        state, desc, notes, blocks = dc.verdict(self.plan(), recorded("result-pull-3.json"))
        self.assertEqual(state, "failure")
        self.assertTrue(desc.startswith("FAILED: 2 problem(s), main's tools"), desc)
        self.assertIn("conflicts with main", desc)
        self.assertLessEqual(len(desc), 140)
        body = dc.comment_body(self.plan(), state, desc, notes, blocks)
        self.assertTrue(body.startswith(dc.MARKER))
        self.assertIn("<details>", body)
        self.assertIn("FAILED — 2 problem(s)", body)

    def test_unreachable_and_build_failures(self):
        self.assertEqual(dc.verdict(self.plan(), None)[:2], ("error", "droplet unreachable"))
        r = {"builds": {"tools": {"ok": False, "log": "ERROR: x"}}}
        self.assertEqual(dc.verdict(self.plan(), r)[0], "error")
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

    def test_fence_outgrows_backticks_in_output(self):
        self.assertEqual(dc.fence("a ```` b"), "`````")
        self.assertNotIn("10.1.2.3", dc.ipv4_free("from 10.1.2.3 and 100.64.0.1"))
        self.assertIn("rattle_x@1.2.3.4", dc.ipv4_free("rattle_x@1.2.3.4"))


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
        # pending, then the verdict, on the PR's head
        self.assertEqual([s[:2] for s in self.gh.statuses() if s[0] == self.head[:7]],
                         [(self.head[:7], "pending"), (self.head[:7], "failure")])
        posts = [b for m, p, b in self.gh.writes if p.endswith("/issues/3/comments")]
        self.assertEqual(len(posts), 1)
        body = posts[0]["body"]
        self.assertIn("were **not run**", body)
        self.assertIn("modules/m2/source.json (symlink)", body)
        self.assertIn("conflicts with main", body)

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

    def test_unreachable_droplet_reports_error_once_and_retries(self):
        down = FakeDroplet(self.result, up=False)
        self.assertEqual(self.checker(down).run(), {"main": "unreachable", "pr/3": "unreachable"})
        errors = [s for s in self.gh.statuses() if s[1] == "error"]
        self.assertEqual(sorted(e[2] for e in errors), ["droplet unreachable"] * 2)
        self.checker(down).run()
        self.assertEqual(len([s for s in self.gh.statuses() if s[1] == "error"]), 2)  # not posted again
        self.assertEqual(self.checker(FakeDroplet(self.result)).run(), {"main": "failure", "pr/3": "failure"})

    def test_state_file_is_private(self):
        path = os.path.join(self.t, "state", "droplet-check.db")
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(os.path.dirname(path)).st_mode & 0o777, 0o700)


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
        for bad in ("http://github.com/a/b/releases/download/v1/x.tar.gz",
                    "https://100.101.102.103/x.tar.gz",
                    "https://github.com.evil.example/a/b/releases/download/v1/x.tar.gz",
                    "https://github.com/../b/releases/download/v1/x.tar.gz",
                    "https://github.com/a/b/archive/refs/tags/v1.tar.gz",
                    "https://raw.githubusercontent.com/a/b/main/x.tar.gz",
                    "file:///root/.ssh/id_ed25519"):
            self.assertFalse(remote.artifact_url_allowed(bad), bad)
        self.assertTrue(remote.redirect_allowed("https://release-assets.githubusercontent.com/x?sig=1"))
        self.assertFalse(remote.redirect_allowed("http://objects.githubusercontent.com/x"))
        self.assertFalse(remote.redirect_allowed("https://100.64.0.1/x"))
        self.assertFalse(remote.redirect_allowed("https://githubusercontent.com.evil.example/x"))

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

    def test_homepages_that_climb_out_of_the_clone_cache_are_refused(self):
        root = tempfile.mkdtemp()
        write(root, "modules/a/metadata.json", json.dumps({"homepage": "https://github.com/../.."}))
        write(root, "modules/b/metadata.json", json.dumps({"homepage": "https://github.com/o/r"}))
        write(root, "modules/c/metadata.json", json.dumps({"homepage": "https://github.com/o/./tree/main/x"}))
        bad = remote.homepage_problems(root)
        self.assertEqual([b.split(":")[0] for b in bad], ["a", "c"])

    def test_live_hooks_are_found(self):
        d = tempfile.mkdtemp()
        write(d, "o/r/.git/hooks/pre-commit.sample", "")
        self.assertEqual(remote.live_hooks(d), [])
        write(d, "o/r/.git/hooks/post-checkout", "")
        self.assertEqual(len(remote.live_hooks(d)), 1)

    def test_scrub(self):
        self.assertEqual(remote.scrub("/r/run/data/modules/x: from 100.64.1.2", "/r/run/data"), "modules/x: from <address>")


if __name__ == "__main__":
    unittest.main()
