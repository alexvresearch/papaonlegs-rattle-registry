"""Cached permission checks in a synthetic Git history, with no network or build machine."""

import json
import os
import sqlite3
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import droplet_check as dc  # noqa: E402
import test_droplet_check as fixtures  # noqa: E402


ROOT = "repos/" + dc.REPO
COMMENT = ROOT + "/issues/comments/7"


class GitHub(fixtures.FakeGitHub):
    """Keep one editable report across polls and distinguish attempted writes from delivered ones."""

    def __init__(self, head):
        self.pr = dict(fixtures.recorded("pull-3.json"), mergeable=True, user={"login": "o", "id": 5},
                       head={"sha": head, "repo": {"full_name": "o/registry"}})
        self.comment = {"id": 7, "user": {"login": dc.OWNER}, "body": dc.MARKER + "\nPrevious report",
                        "html_url": "https://github.com/x/y/pull/3#issuecomment-7"}
        super().__init__({ROOT + "/pulls?state=open": [self.pr], ROOT + "/pulls/3": self.pr,
                          ROOT + "/issues/3/comments": [self.comment], COMMENT: self.comment,
                          "user": {"login": dc.OWNER}})
        self.refuse = set()
        self.attempted = []
        self.lookups = 0

    def api(self, method, path, body=None):
        if method == "GET" and path == dc.BCR_TREE:
            self.lookups += 1
        if method == "POST" and "/statuses/" in path:
            self.attempted.append(body["state"])
            if body["state"] in self.refuse:
                raise RuntimeError("status unavailable")
        if method == "PATCH" and "comment" in self.refuse:
            raise RuntimeError("comment unavailable")
        reply = super().api(method, path, body)
        if method == "PATCH" and path == COMMENT:
            self.comment.update(reply, body=body["body"])
        return reply


class CachedPermissions(unittest.TestCase):
    def setUp(self):
        local = mock.patch.dict(os.environ, GIT_ALLOW_PROTOCOL="file", GIT_CONFIG_NOSYSTEM="1",
                                GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0")
        local.start()
        self.addCleanup(local.stop)
        # Reuse Merging's repository and fake validator without inheriting its tests
        # or its check() helper, which explicitly requests a fresh build every time.
        repo = self.repo = fixtures.Merging()
        self.addCleanup(repo.doCleanups)
        repo.setUp()
        self.addCleanup(lambda: repo.db.close())
        self.path = os.path.join(repo.t, "state", "droplet-check.db")
        repo.droplet.metered = True
        self.validator = repo.droplet.run = mock.Mock(wraps=repo.droplet.run)
        repo.droplet.result["runs"] = [fixtures.failing_run("scan dep@1.1.0: caps=pure unconfined=0 partial=0\n")]
        repo.branch("author")
        self.head = repo.commit("add dep 1.1.0", {
            "modules/dep/metadata.json": repo.meta("1.0.0", "1.1.0"),
            "modules/dep/1.1.0/MODULE.bazel": 'module(name = "dep", version = "1.1.0")\n',
            "modules/dep/1.1.0/source.json": repo.SOURCE % "1.1.0",
            dc.CAPABILITIES: '{"dep": {"1.1.0": ["pure"]}}\n',
        })
        fixtures.git("update-ref", "refs/pull/3/head", self.head, cwd=repo.up)
        fixtures.git("checkout", "-q", "main", cwd=repo.up)
        self.gh = GitHub(self.head)
        self.merge = repo.mirror.merge = mock.Mock(wraps=repo.mirror.merge)
        self.moves = 0

    def owner(self, login):
        return self.repo.commit("transfer dep to " + login, {
            dc.CATALOG: '{"modules": {"dep": {"repo": "%s/dep"}}}\n' % login,
        })

    def advance(self):
        """Main moves on without touching any listing."""
        self.moves += 1
        return self.repo.commit("advance main", {"README.md": "text %d\n" % self.moves})

    def outage(self):
        return mock.patch.object(self.repo.mirror, "merge_base", side_effect=RuntimeError("git merge-base: unavailable"))

    def opened_by(self, login, repo):
        self.gh.pr["user"]["login"], self.gh.pr["head"]["repo"]["full_name"] = login, repo

    def move_head(self, sha):
        fixtures.git("update-ref", "refs/pull/3/head", sha, cwd=self.repo.up)

    def commit_to_the_branch(self, message, files):
        fixtures.git("checkout", "-q", "author", cwd=self.repo.up)
        sha = self.repo.commit(message, files)
        fixtures.git("checkout", "-q", "main", cwd=self.repo.up)
        return sha

    def saved_before_permissions(self, message, files):
        """The pull request has these files too, and a pass from before permissions were saved."""
        self.head = self.gh.pr["head"]["sha"] = self.commit_to_the_branch(message, files)
        self.move_head(self.head)
        dc.record(self.repo.db, "pr/3", self.head, "success", "passed")

    def list_a_new_module(self):
        self.saved_before_permissions("list fresh 1.0.0", {
            "modules/fresh/metadata.json": self.repo.meta("1.0.0"),
            "modules/fresh/1.0.0/MODULE.bazel": 'module(name = "fresh", version = "1.0.0")\n',
            "modules/fresh/1.0.0/source.json": self.repo.SOURCE % "fresh-1.0.0"})
        changed = fixtures.git("diff", "--name-only", "main", self.head, cwd=self.repo.up).split()
        with self.repo.db:
            self.repo.db.execute("INSERT INTO permissions VALUES ('pr/3',?,NULL,NULL,?,0)", (self.head, json.dumps(changed)))

    def permissions(self):
        return self.repo.db.execute("SELECT target, sha FROM permissions").fetchall()

    def states(self, **kwargs):
        return [status["state"] for status in self.poll(**kwargs)]

    def poll(self, *, builds=0, lookups=0, dry=False, recheck=None):
        # A separate invocation for every poll, including delivery retries.
        repo = self.repo
        repo.db.close()
        repo.db = dc.open_db(self.path)
        self.gh.writes.clear()
        self.gh.attempted.clear()
        self.gh.lookups = 0
        self.merge.reset_mock()
        self.validator.reset_mock()
        checker = dc.Checker(self.gh, repo.droplet, repo.mirror, repo.db, repo.logs.append, dry,
                             script=dc.remote_script())
        checker.run(only="3", recheck=recheck)
        self.assertEqual(self.validator.call_count, builds, repo.logs)
        self.assertEqual(self.gh.lookups, lookups)  # a version of a module that main has needs none
        return [body for _, path, body in self.gh.writes if path == ROOT + "/statuses/" + self.head]

    def green(self):
        statuses = self.poll(builds=1)
        self.assertTrue(statuses, self.repo.logs)
        self.assertEqual(statuses[-1]["state"], "success", self.repo.logs)
        self.assertEqual(self.gh.comment_writes(), [("PATCH", COMMENT)])
        self.assertEqual(statuses[-1]["target_url"], self.gh.comment["html_url"])
        self.assertIn("PASS", self.gh.comment["body"])
        return dc.previous(self.repo.db, "pr/3", self.head)

    def denied(self):
        statuses = self.poll()
        self.assertNotIn("success", self.gh.attempted)
        self.assertTrue(statuses, self.repo.logs)
        self.assertEqual(statuses[-1]["state"], "failure", self.repo.logs)
        self.assertEqual(self.gh.comment_writes(), [("PATCH", COMMENT)])
        self.assertEqual(statuses[-1]["target_url"], self.gh.comment["html_url"])
        body = self.gh.comment["body"]
        self.assertTrue(body.startswith(dc.MARKER))
        self.assertIn("dep", body)
        self.assertIn("maintainers", body)
        self.assertIn("--recheck", body)

    def test_a_change_of_owner_revokes_success_without_running_the_validator(self):
        self.green()
        self.owner("other")
        self.denied()
        self.assertIn("other/dep", self.gh.comment["body"])
        denial = self.gh.comment["body"]
        self.owner("o")
        self.poll()
        self.assertNotIn("success", self.gh.attempted)
        self.assertEqual(self.gh.comment["body"], denial)
        # Restored permission alone must never turn a confirmed denial green.
        self.assertEqual(self.poll(builds=1, recheck="3")[-1]["state"], "success")
        self.assertEqual(self.gh.comment_writes(), [("PATCH", COMMENT)])
        self.assertIn("PASS", self.gh.comment["body"])

    def test_a_repository_that_is_somebody_elses_by_now_revokes_success(self):
        self.green()
        self.gh.responses["repos/o/dep"] = {"full_name": "o/dep", "owner": {"id": 6}}
        self.advance()
        self.denied()

    def test_unchanged_inputs_do_not_repeat_the_merge(self):
        self.green()
        original = self.gh.comment["body"]
        self.poll()
        self.merge.assert_not_called()
        self.repo.commit("unrelated", {"README.md": "new text\n"})
        self.poll()
        self.merge.assert_called_once()
        self.poll()
        self.merge.assert_not_called()
        self.assertEqual(self.gh.comment["body"], original)

    def test_git_failure_retries_only_the_local_check_after_restart(self):
        paid = self.green()
        original = self.gh.comment["body"]
        self.repo.commit("advance main", {"README.md": "new text\n"})
        with self.outage() as git:
            for attempt in range(dc.BURST_TRIES + 1):
                statuses = self.poll()
                self.assertEqual(git.call_count, attempt + 1)
                self.assertEqual([s["state"] for s in statuses], [] if attempt else ["error"], self.repo.logs)
                self.assertNotIn("success", self.gh.attempted)
                self.assertEqual(dc.previous(self.repo.db, "pr/3", self.head)[2], paid[2])
                self.assertFalse(dc.cooling(self.repo.db, "pr/3", self.head))
        statuses = self.poll()
        self.assertEqual(statuses[-1]["state"], "success", self.repo.logs)
        self.merge.assert_called_once()
        self.assertEqual(self.gh.comment["body"], original)
        self.assertEqual(statuses[-1]["target_url"], self.gh.comment["html_url"])
        self.poll()
        self.merge.assert_not_called()

    def test_queued_success_is_never_sent_after_a_denial(self):
        self.gh.refuse.add("success")
        self.poll(builds=1)
        self.assertIn("success", self.gh.attempted)
        self.assertIn("PASS", self.gh.comment["body"])
        self.owner("other")
        self.gh.refuse = {"failure", "comment"}
        self.poll()
        self.assertNotIn("success", self.gh.attempted)
        self.assertIn("failure", self.gh.attempted)
        # Even if permission comes back before either write succeeds, retry the
        # saved failure and update the existing comment, never the stale green.
        self.owner("o")
        self.gh.refuse.clear()
        self.denied()
        self.assertIn("other/dep", self.gh.comment["body"])
        self.poll()
        self.assertEqual(self.gh.writes, [])

    def test_author_and_head_repository_are_freshness_inputs(self):
        self.green()
        self.gh.pr["user"]["id"] += 1
        self.poll()
        self.merge.assert_called_once()
        self.gh.pr["head"]["repo"]["full_name"] = "other/registry"
        self.poll()
        self.merge.assert_called_once()
        self.gh.pr["user"]["login"] = "stranger"
        self.denied()

    def test_a_comment_that_is_still_due_waits_for_permission(self):
        self.gh.refuse.add("comment")
        self.poll(builds=1)
        earlier = self.gh.comment["body"]
        self.gh.refuse.clear()
        self.advance()
        with self.outage():
            self.assertEqual(self.states(), ["error"])
        self.assertEqual(self.gh.comment["body"], earlier)
        statuses = self.poll()
        self.assertEqual(statuses[-1]["state"], "success")
        self.assertEqual(statuses[-1]["target_url"], self.gh.comment["html_url"])
        self.assertIn("PASS", self.gh.comment["body"])

    def test_permission_belongs_to_one_pass(self):
        self.green()
        self.assertEqual(self.permissions(), [("pr/3", self.head)])
        # GitHub refuses the running status, so this recheck is put off. It leaves nothing behind.
        self.gh.refuse.add("pending")
        self.poll(recheck="3")
        self.assertIsNone(dc.previous(self.repo.db, "pr/3", self.head))
        self.assertEqual(self.permissions(), [])
        self.gh.refuse.clear()
        self.green()
        dc.record(self.repo.db, "pr/3", self.head, "failure", "FAILED: 1 finding")
        self.assertEqual(self.permissions(), [])
        self.owner("other")
        self.assertEqual(self.states(builds=1, recheck="3")[-1], "failure")
        self.assertEqual(self.permissions(), [])

    def test_a_reply_that_does_not_match_the_list_is_not_judged(self):
        self.green()
        original, pr = self.gh.comment["body"], self.gh.pr
        for name, reply in (("closed", dict(pr, state="closed")),
                            ("another head", dict(pr, head=dict(pr["head"], sha="0" * 40))),
                            ("another author", dict(pr, user={"login": "stranger", "id": 6}))):
            with self.subTest(name):
                self.advance()
                self.gh.responses[ROOT + "/pulls/3"] = reply
                self.assertEqual(self.states(), ["error"])
                self.gh.responses[ROOT + "/pulls/3"] = pr
                self.assertEqual(self.states(), ["success"])
                self.assertEqual(self.gh.comment["body"], original)

    def test_an_author_without_a_login_is_not_judged(self):
        self.green()
        author = self.gh.pr["user"]
        for unknown in (None, {}, {"id": author["id"]}):
            with self.subTest(author=unknown):
                self.gh.pr["user"] = unknown
                self.assertEqual(self.states(), ["error"])
                self.gh.pr["user"] = author
                self.assertEqual(self.states(), ["success"])

    def test_a_head_that_moved_during_the_fetch_is_not_judged(self):
        self.green()
        newer = self.commit_to_the_branch("another head", {"README.md": "moved\n"})
        self.advance()
        self.move_head(newer)
        self.repo.mirror.fetch({3: newer})  # GitHub's list of pull requests can lag behind
        self.assertEqual(self.states(), ["error"])
        self.move_head(self.head)
        self.assertEqual(self.states(), ["success"])

    def test_the_registry_owner_keeps_permission(self):
        self.owner("other")  # nobody else may add this version
        self.opened_by(dc.OWNER, dc.REPO)
        self.green()
        self.advance()
        self.assertEqual(self.states(), [])
        self.merge.assert_called_once()

    def test_the_owners_account_or_repository_alone_is_no_change_of_tools(self):
        for login, repo in ((dc.OWNER, dc.OWNER + "/fork"), ("o", dc.REPO)):
            with self.subTest(login=login, repo=repo):
                self.owner(login)
                self.opened_by(login, repo)
                self.assertEqual(self.states(builds=1, recheck="3")[-1], "success", self.repo.logs)
                self.advance()
                self.assertEqual(self.states(), [])
                self.merge.assert_called_once()

    def test_other_tools_need_a_new_run_even_after_an_outage(self):
        ours, theirs = (dc.OWNER, dc.REPO), ("o", "o/registry")
        for before, after, outage in ((theirs, ours, False), (ours, theirs, False), (theirs, ours, True)):
            with self.subTest(before=before, outage=outage):
                self.opened_by(*before)
                self.assertEqual(self.states(builds=1, recheck="3")[-1], "success", self.repo.logs)
                self.opened_by(*after)
                if outage:
                    with self.outage():
                        self.assertEqual(self.states(), ["error"])
                self.assertEqual(self.states(), ["failure"])
                self.assertIn("changed the tools used for validation", self.gh.comment["body"])

    def test_a_saved_pass_with_a_link_is_refused(self):
        fixtures.git("checkout", "-q", "author", cwd=self.repo.up)
        os.symlink("metadata.json", os.path.join(self.repo.up, "modules/dep/link"))
        self.saved_before_permissions("a link", {})
        self.assertEqual(self.states(), ["failure"])
        self.assertIn("not regular files", self.gh.comment["body"])

    def test_new_names_are_compared_once(self):
        self.list_a_new_module()
        self.poll(lookups=1)
        self.advance()
        self.poll()
        self.advance()
        with self.outage():
            self.assertEqual(self.states(), ["error"])
        self.assertEqual(self.states(), ["success"])

    def test_a_refusal_does_not_wait_for_the_list_of_names(self):
        self.list_a_new_module()
        self.owner("other")
        self.denied()

    def test_legacy_success_is_checked_once(self):
        self.path = os.path.join(self.repo.t, "state", "legacy.db")
        db = sqlite3.connect(self.path)
        try:
            with db:
                db.execute("""CREATE TABLE checks (
                    target TEXT NOT NULL, sha TEXT NOT NULL, state TEXT NOT NULL, description TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0, updated TEXT NOT NULL, PRIMARY KEY (target, sha))""")
                db.execute("INSERT INTO checks VALUES (?, ?, 'success', 'passed', 1, '2000-01-01T00:00:00Z')",
                           ("pr/3", self.head))
        finally:
            db.close()
        self.assertEqual(self.states(builds=1)[-1], "success")
        self.poll()
        self.merge.assert_not_called()
        self.owner("other")
        self.denied()

    def reverted(self, change):
        """A branch holds a change that main doesn't have yet, undoes it, and passes for the rest of what it does.
        Then main gets that change with a merge commit, and git would now undo it there as well."""
        up = self.repo.up
        self.repo.branch("theirs")
        self.repo.commit("a change for main", change)
        self.repo.branch("undone", "theirs")
        fixtures.git("revert", "--no-edit", "HEAD", cwd=up)
        fixtures.git("checkout", "author", "--", "modules/dep/1.1.0", dc.CAPABILITIES, cwd=up)
        self.head = self.gh.pr["head"]["sha"] = self.repo.commit("add dep 1.1.0", {
            "modules/dep/metadata.json": self.repo.meta("1.0.0", "1.1.0")})
        self.move_head(self.head)
        fixtures.git("checkout", "-q", "main", cwd=up)
        self.green()
        self.gh.comment["body"] = "the pass"
        fixtures.git("merge", "-q", "--no-ff", "-m", "merge theirs", "theirs", cwd=up)

    def lists_evil_again(self):
        """Main has removed a module since the pass, and merging would list it again."""
        self.repo.commit("list evil", {"modules/evil/metadata.json": self.repo.meta("1.0.0"),
                                       "modules/evil/1.0.0/MODULE.bazel": 'module(name = "evil", version = "1.0.0")\n',
                                       "modules/evil/1.0.0/source.json": self.repo.SOURCE % "evil"})
        self.reverted({"modules/evil/metadata.json": None, "modules/evil/1.0.0/MODULE.bazel": None,
                       "modules/evil/1.0.0/source.json": None})

    def test_a_pass_that_would_now_list_a_removed_module_is_refused(self):
        self.lists_evil_again()
        self.assertEqual(self.states(), ["failure"], self.repo.logs)
        self.assertIn("the module `evil` again, which main had and removed", self.gh.comment["body"])

    def test_a_pass_ends_when_merging_would_now_undo_what_main_has_done(self):
        self.opened_by(dc.OWNER, dc.REPO)  # who may do that
        self.lists_evil_again()
        # The pull request now lists evil again, so that is what the validator has to judge.
        statuses = self.poll(builds=1, lookups=1)
        self.assertEqual(statuses[0]["state"], "pending")
        self.assertIn("evil", self.gh.comment["body"])
        self.assertEqual(self.poll(), [])

    def test_a_pass_from_before_the_files_were_saved_is_checked_again(self):
        """What a merge would undo by now can't be told without them."""
        self.opened_by(dc.OWNER, dc.REPO)
        self.lists_evil_again()
        with self.repo.db:
            self.repo.db.execute("DELETE FROM permissions")
        self.poll(builds=1, lookups=1)
        self.assertIn("evil", self.gh.comment["body"])

    def test_a_pass_that_would_now_drop_a_yank_is_refused(self):
        yanked = json.loads(self.repo.meta("1.0.0"))
        yanked["yanked_versions"] = {"1.0.0": "loses data"}
        self.reverted({"modules/dep/metadata.json": json.dumps(yanked, indent=1) + "\n"})
        self.assertEqual(self.states(), ["failure"], self.repo.logs)
        self.assertIn("yanked_versions", self.gh.comment["body"])
        self.assertEqual(self.poll(), [])

    def test_a_pass_that_would_now_undo_a_file_beside_the_data_is_refused(self):
        self.reverted({"README.md": "theirs\n"})
        self.assertEqual(self.states(), ["failure"], self.repo.logs)
        self.assertIn("README.md", self.gh.comment["body"])

    def test_a_conflict_alone_ends_no_pass(self):
        """GitHub doesn't merge it, and then the files that main has too count as changed."""
        self.repo.commit("the same badges", {dc.CAPABILITIES: '{"dep": {"1.1.0": ["pure"]}}\n'})
        self.green()
        self.repo.commit("add dep 1.0.1", {
            "modules/dep/metadata.json": self.repo.meta("1.0.0", "1.0.1"),
            "modules/dep/1.0.1/MODULE.bazel": 'module(name = "dep", version = "1.0.1")\n',
            "modules/dep/1.0.1/source.json": self.repo.SOURCE % "1.0.1"})
        self.assertEqual(self.poll(), [], self.repo.logs)
        self.assertEqual(dc.previous(self.repo.db, "pr/3", self.head)[0], "success")

    def test_a_file_that_main_had_for_a_while_is_no_other_file(self):
        self.green()
        for badges in ('{"dep": {"1.1.0": ["pure"]}}\n', None):
            self.repo.commit("badges", {dc.CAPABILITIES: badges})
            self.assertEqual(self.poll(), [], self.repo.logs)

    def test_a_pass_that_ends_takes_its_report_along(self):
        entry = {"module": "dep", "version": "1.1.0", "finding": "cap-net", "reason": "it is a client"}
        for entries in ([entry], []):
            self.repo.commit("exceptions", {dc.ALLOWLIST: json.dumps({"entries": entries}) + "\n"})
            if entries:
                self.green()
        with mock.patch.object(dc.Checker, "reconcile", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.poll()  # stopped before the new check
        for table in ("checks", "permissions", "reports"):
            self.assertEqual(self.repo.db.execute("SELECT * FROM %s WHERE target='pr/3'" % table).fetchall(), [], table)

    def test_a_pass_whose_version_main_has_published_since_is_refused(self):
        self.green()
        self.repo.commit("another dep 1.1.0", {
            "modules/dep/metadata.json": self.repo.meta("1.0.0", "1.1.0"),
            "modules/dep/1.1.0/MODULE.bazel": 'module(name = "dep", version = "1.1.0")\n# another\n',
            "modules/dep/1.1.0/source.json": self.repo.SOURCE % "another"})
        self.assertEqual(self.states(), ["failure"])
        self.assertIn("which main has published", self.gh.comment["body"])

    def test_a_pass_whose_version_main_has_removed_since_is_refused(self):
        self.green()
        self.repo.commit("dep 1.1.0", {"modules/dep/metadata.json": self.repo.meta("1.0.0", "1.1.0"),
                                       "modules/dep/1.1.0/source.json": self.repo.SOURCE % "bad"})
        self.repo.commit("remove it", {"modules/dep/metadata.json": self.repo.meta("1.0.0"), "modules/dep/1.1.0/source.json": None})
        self.assertEqual(self.states(), ["failure"])
        self.assertIn("which main had and removed", self.gh.comment["body"])

    def test_a_pass_ends_when_main_takes_back_an_exception(self):
        entry = {"module": "dep", "version": "1.1.0", "finding": "cap-net", "reason": "it is a client"}
        other = dict(entry, module="other")

        def allow(*entries, names=()):
            self.repo.commit("exceptions", {dc.ALLOWLIST: json.dumps({"bcr_modules": list(names), "entries": entries}) + "\n"})
        allow(entry, other, names=["platforms"])
        self.green()
        for again, change in ((False, lambda: allow(dict(entry, reason="worded better"), other, names=["platforms"])),
                              (False, lambda: allow(entry, names=["platforms", "rules_cc"])),
                              (True, lambda: allow(names=["platforms", "rules_cc"])),
                              (True, lambda: allow(names=["rules_cc"])),
                              (False, lambda: allow(entry, names=["rules_cc", "platforms"]))):
            with self.subTest(again=again):
                change()
                self.assertEqual(self.states(builds=int(again)), ["pending", "pending", "success"] if again else [])
        self.assertEqual(self.poll(), [])

    def test_an_exception_that_is_still_somewhere_is_not_withdrawn(self):
        def tree(*versions):
            entries = [{"module": "dep", "version": v, "finding": "cap-net", "reason": "it is a client"} for v in versions]
            return {dc.ALLOWLIST: json.dumps({"entries": entries}).encode()}
        for main, proposed, base, gone in (((), (), (), True), (("2",), ("2",), ("2",), True),
                                           (("1",), (), (), False),  # an old head that conflicts lacks what main has
                                           ((), ("1",), (), False),  # and one can bring it itself
                                           ((), ("1",), ("1",), True)):  # but not if it only has it from an older main
            self.assertEqual(dc.withdrawn(tree("1"), *map(lambda v: tree(*v), (main, proposed, base)), ["modules/dep/1/source.json"]), gone)

    def test_an_exception_counts_from_the_main_that_the_pass_was_last_held_against(self):
        """Also if that commit isn't there any more to compare with."""
        self.green()
        with self.repo.db:
            inputs = json.loads(self.repo.db.execute("SELECT inputs FROM permissions").fetchone()[0])
            inputs[1] = "0" * 40
            self.repo.db.execute("UPDATE permissions SET inputs=?", (json.dumps(inputs),))
        self.assertEqual(self.states(builds=1)[-1], "success")
        self.assertEqual(self.poll(), [])

    def test_a_slip_on_main_is_no_refusal(self):
        self.green()
        original = self.gh.comment["body"]
        good = {p: open(os.path.join(self.repo.up, p), encoding="utf-8").read()
                for p in ("modules/dep/metadata.json", dc.CATALOG, dc.ALLOWLIST)}
        for path, text in good.items():
            with self.subTest(path):
                self.repo.commit("a slip", {path: "{"})
                self.assertEqual(self.states(), ["error"])
                self.repo.commit("repaired", {path: text})
                self.assertEqual(self.states(), ["success"], self.repo.logs)
        os.symlink("metadata.json", os.path.join(self.repo.up, "modules/dep/link"))
        self.repo.commit("a link", {})
        self.assertEqual(self.states(), ["error"])
        os.unlink(os.path.join(self.repo.up, "modules/dep/link"))
        self.repo.commit("no link", {})
        self.assertEqual(self.states(), ["success"])
        self.assertEqual(self.gh.comment["body"], original)

    def test_what_repairs_main_is_checked_again_when_main_moves(self):
        good = open(os.path.join(self.repo.up, dc.ALLOWLIST), encoding="utf-8").read()
        self.opened_by(dc.OWNER, dc.REPO)
        self.repo.commit("a slip", {dc.ALLOWLIST: "{"})
        self.repo.branch("repair")
        self.head = self.gh.pr["head"]["sha"] = self.repo.commit("repaired", {dc.ALLOWLIST: good})
        self.move_head(self.head)
        fixtures.git("checkout", "-q", "main", cwd=self.repo.up)
        self.assertEqual(self.states(builds=1)[-1], "success", self.repo.logs)
        self.advance()
        self.assertEqual(self.states(builds=1)[-1], "success", self.repo.logs)
        self.assertEqual(self.poll(), [])
        # What doesn't repair all of it has to wait for that, and so has everybody else.
        self.opened_by("o", "o/registry")
        self.advance()
        self.assertEqual(self.states(), ["error"], self.repo.logs)
        self.opened_by(dc.OWNER, dc.REPO)
        self.assertEqual(self.states(builds=1)[-1], "success", self.repo.logs)
        link = os.path.join(self.repo.up, "modules/dep/link")
        os.symlink("metadata.json", link)
        self.repo.commit("a link", {})
        self.assertEqual(self.states(), ["error"], self.repo.logs)
        os.unlink(link)
        self.repo.commit("no link", {})
        self.assertEqual(self.states(builds=1)[-1], "success", self.repo.logs)
        self.repo.commit("a slip elsewhere", {dc.CATALOG: "{"})
        self.assertEqual(self.states(), ["error"], self.repo.logs)

    def test_the_second_look_has_a_limit_on_its_time(self):
        self.green()
        self.advance()
        with mock.patch.object(dc, "REFRESH_TIME", -1):
            self.assertEqual(self.states(), ["error"])
        self.assertIn("no end after", "".join(self.repo.logs))
        self.assertIsNone(self.repo.mirror.deadline)
        self.assertEqual(self.states(), ["success"])

    def test_a_pass_that_gets_no_look_in_this_run_is_held_back(self):
        self.green()
        self.advance()
        kept = lambda: self.repo.db.execute("SELECT unavailable FROM permissions").fetchall()  # noqa: E731
        with mock.patch.object(dc, "REFRESH_TOTAL", -1):
            self.assertEqual(self.states(), ["error"])
            self.merge.assert_not_called()
            self.assertEqual(kept(), [(dc.NOT_TRIED,)])
            self.assertEqual(self.states(), [])
            self.assertEqual(kept(), [(dc.NOT_TRIED + 1,)])  # it has waited longer than one that is new to this
        with self.outage():
            self.assertEqual(self.states(), [])
        self.assertEqual(kept(), [(1,)])
        with mock.patch.object(dc, "REFRESH_TOTAL", -1):
            self.assertEqual(self.states(), [])
        self.assertEqual(kept(), [(dc.NOT_TRIED,)])  # or those that take all the time would stay in front of it for ever
        self.assertEqual(self.states(), ["success"])

    def test_what_has_become_too_much_fails_and_says_why(self):
        self.green()
        self.advance()
        self.merge.side_effect = dc.TooMuch("a conflict with main that is in no single file; merge main into it, and resolve that")
        last = self.poll()[-1]
        self.assertEqual(last["state"], "failure", self.repo.logs)
        self.assertIn("merge main into it", last["description"])
        self.assertIn("FAILED: more than this check takes: a conflict with main", self.gh.comment["body"])
        self.assertNotIn("PASS", self.gh.comment["body"])
        self.assertEqual(self.poll(), [])

    def test_too_much_on_main_is_nobodys_fault(self):
        self.green()
        self.advance()
        with mock.patch.object(dc, "MAX_DATA", 1):
            self.assertEqual(self.states(), ["error"])
        self.assertEqual(dc.previous(self.repo.db, "pr/3", self.head)[0], "success")
        self.assertEqual(self.states(), ["success"])

    def test_a_refusal_and_its_report_are_saved_together(self):
        self.green()
        self.owner("other")
        with self.repo.db:
            self.repo.db.execute("CREATE TRIGGER full BEFORE INSERT ON reports BEGIN SELECT RAISE(ABORT, 'disk full'); END")
        with self.assertRaises(sqlite3.Error):
            self.poll()
        self.assertEqual(dc.previous(self.repo.db, "pr/3", self.head)[0], "success")
        with self.outage(), self.assertRaises(sqlite3.Error):
            self.poll()
        self.assertEqual(self.repo.db.execute("SELECT unavailable FROM permissions").fetchall(), [(0,)])
        with self.repo.db:
            self.repo.db.execute("DROP TRIGGER full")
        self.denied()

    def test_dry_run_leaves_the_real_revocation_due(self):
        self.green()
        self.owner("other")
        self.poll(dry=True)
        self.assertEqual(self.gh.writes, [])
        self.denied()


if __name__ == "__main__":
    unittest.main()
