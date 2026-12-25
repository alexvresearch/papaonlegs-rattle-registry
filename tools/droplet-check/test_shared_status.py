"""Status delivery when several open PRs use the same SHA. Local Git and synthetic services only."""

import copy
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import droplet_check as dc  # noqa: E402
import test_droplet_check as fixtures  # noqa: E402
import test_policy as policy  # noqa: E402


class GitHub(policy.GitHub):
    """Remember the last accepted status separately from the requests a poll attempted."""

    def __init__(self, sha):
        super().__init__(sha)
        other = copy.deepcopy(self.pr)
        other.update(number=4, user={"login": "stranger", "id": 6})
        other["head"]["repo"]["full_name"] = "stranger/registry"
        self.prs = {3: self.pr, 4: other}
        self.comments = {3: self.comment, 4: dict(self.comment, id=8,
                                                 html_url="https://github.com/x/y/pull/4#issuecomment-8")}
        self.responses.update({
            policy.ROOT + "/pulls/4": other,
            policy.ROOT + "/issues/4/comments": [self.comments[4]],
            policy.ROOT + "/issues/comments/8": self.comments[4],
        })
        self.open_prs(3, 4)
        self.sent, self.visible = [], {}
        self.lose = set()

    def open_prs(self, *numbers):
        for n, pr in self.prs.items():
            pr["state"] = "open" if n in numbers else "closed"
        self.responses[policy.ROOT + "/pulls?state=open"] = [self.prs[n] for n in numbers]

    def api(self, method, path, body=None):
        status = method == "POST" and "/statuses/" in path
        if status:
            sha = path.rsplit("/", 1)[1]
            self.sent.append((sha, copy.deepcopy(body)))
        reply = super().api(method, path, body)
        if status:
            self.visible[sha] = copy.deepcopy(body)
            if body["state"] in self.lose:
                raise TimeoutError("accepted status but lost reply")
        if method == "PATCH" and path == policy.ROOT + "/issues/comments/8":
            # The inherited one-PR stub always returns a link to PR 3.
            reply["html_url"] = self.comments[4]["html_url"]
            self.comments[4].update(reply, body=body["body"])
        return reply


class SharedStatus(unittest.TestCase):
    def setUp(self):
        # Merging's main lists o/dep. These PRs propose the very same version
        # with the very same files, but only o may add it.
        case = policy.CachedPermissions()
        self.addCleanup(case.doCleanups)
        case.setUp()
        self.repo, self.validator, self.path = case.repo, case.validator, case.path
        self.head = case.head
        self.gh = GitHub(self.head)
        fixtures.git("update-ref", "refs/pull/4/head", self.head, cwd=self.repo.up)
        main = fixtures.git("rev-parse", "main", cwd=self.repo.up)
        dc.record(self.repo.db, "main", main, "success", "already validated")

    def poll(self, builds=0, *, only=None, recheck=None, dry=False):
        # Start over with just Git and SQLite. Every delivery-only poll is free.
        repo = self.repo
        repo.db.close()
        repo.db = dc.open_db(self.path)
        self.gh.sent.clear()
        self.gh.writes.clear()
        self.validator.reset_mock()
        checker = dc.Checker(self.gh, repo.droplet, repo.mirror, repo.db, repo.logs.append, dry,
                             script=dc.remote_script())
        checker.run(only=only, recheck=recheck)
        self.assertEqual(self.validator.call_count, builds, repo.logs)
        for sha, body in self.gh.sent:
            self.assertEqual(body["context"], dc.CONTEXT)
            members = [pr for pr in self.gh.prs.values() if pr["state"] == "open" and pr["head"]["sha"] == sha]
            if len(members) > 1:
                self.assertNotIn("target_url", body)
        return [body["state"] for sha, body in self.gh.sent if sha == self.head]

    def visible(self, state, linked_pr=None):
        self.assertIn(self.head, self.gh.visible, self.repo.logs)
        body = self.gh.visible[self.head]
        self.assertEqual(body["state"], state, body)
        if linked_pr is None:
            self.assertNotIn("target_url", body)
        else:
            self.assertEqual(body["target_url"], self.gh.comments[linked_pr]["html_url"])

    def idle(self):
        """Another poll has nothing to check and nothing to send."""
        self.repo.logs.clear()
        self.assertEqual(self.poll(), [])
        self.assertRegex(self.repo.logs[0], "; 0 to check, 0 to deliver$")

    def owner_opens_the_second(self):
        """The registry owner may add this version, so both pull requests pass."""
        self.gh.prs[4]["user"]["login"] = dc.OWNER
        self.gh.prs[4]["head"]["repo"]["full_name"] = dc.REPO

    def moves_while_planning(self, number):
        """GitHub lists one head and then answers with another, so the check is put off without a status."""
        reply = copy.deepcopy(self.gh.prs[number])
        reply["head"]["sha"] = "0" * 40
        self.gh.responses[policy.ROOT + "/pulls/%d" % number] = reply

    def ancestry(self, failure):
        """Git cannot say which commits are on main, or can if `failure` is None. Counts how often it is asked."""
        run = self.repo.mirror.run

        def lookup(*args, **more):
            self.asked.append(args)
            if args == ("rev-list", "main") and failure is not None:
                if isinstance(failure, Exception):
                    raise failure
                return failure, b"", "fatal: object unavailable"
            return run(*args, **more)

        self.asked = []
        return mock.patch.object(self.repo.mirror, "run", lookup)

    def different_authors(self, *order):
        self.gh.open_prs(*order)
        self.assertEqual(self.poll(2), ["pending", "failure"])
        self.visible("failure")
        self.assertEqual(self.gh.visible[self.head]["description"], "Shared commit: failure for #4 of 2 open pull requests")
        self.assertEqual(dc.previous(self.repo.db, "pr/3", self.head)[0], "success")
        self.assertEqual(dc.previous(self.repo.db, "pr/4", self.head)[0], "failure")
        self.assertIn("PASS", self.gh.comments[3]["body"])
        self.assertNotIn("stranger", self.gh.comments[3]["body"])
        self.assertIn("FAILED", self.gh.comments[4]["body"])
        self.assertIn("stranger", self.gh.comments[4]["body"])
        sent = list(self.gh.sent)
        self.idle()
        self.gh.sent[:] = sent

    def test_passing_author_first(self):
        self.different_authors(3, 4)

    def test_failing_author_first(self):
        self.different_authors(4, 3)
        sent = [body["state"] for _, body in self.gh.sent]
        self.assertEqual(set(sent[sent.index("failure"):]), {"failure"})

    def test_restricted_recheck_cannot_post_a_pass_over_the_siblings_failure(self):
        self.different_authors(3, 4)
        denied = copy.deepcopy(self.gh.comments[4])
        self.assertLessEqual(set(self.poll(1, only="3", recheck="3")), {"failure"})
        self.visible("failure")
        self.assertEqual(self.gh.comments[4], denied)

    def test_restricted_run_cannot_reuse_stale_permission_for_an_unselected_sibling(self):
        self.owner_opens_the_second()
        self.poll(2)
        self.visible("success")
        # A renamed account loses the login-based permission. A restricted
        # run may defer checking the sibling, but cannot certify it as green.
        self.gh.prs[4]["user"]["login"] = "stranger"
        self.gh.prs[4]["head"]["repo"]["full_name"] = "stranger/registry"
        self.assertNotIn("success", self.poll(only="3"))
        self.assertNotEqual(self.gh.visible[self.head]["state"], "success")
        self.poll()
        self.visible("failure")
        self.assertIn("stranger", self.gh.comments[4]["body"])

    def test_new_sibling_blocks_green_until_both_have_passed(self):
        self.gh.open_prs(3)
        self.poll(1)
        self.visible("success", 3)
        # The second author is the registry owner on their own branch.
        self.owner_opens_the_second()
        self.gh.open_prs(3, 4)
        before = list(self.repo.db.iterdump())
        self.poll(only="3", dry=True)
        self.assertEqual(self.gh.writes, [])
        self.assertEqual(list(self.repo.db.iterdump()), before)
        self.assertNotIn("success", self.poll(only="3"))
        self.visible("pending")
        self.assertIsNone(dc.previous(self.repo.db, "pr/4", self.head))
        self.poll(1, only="4")
        self.visible("success")
        self.assertIn("PASS", self.gh.comments[4]["body"])
        self.gh.open_prs(4)
        self.poll()
        self.visible("success", 4)

    def test_error_beats_missing_and_failure_beats_error(self):
        self.repo.droplet.up = False
        self.poll(only="3")
        self.visible("error")
        self.repo.droplet.up = True
        self.assertNotIn("success", self.poll(1, only="3"))
        self.visible("pending")
        self.poll(1, only="4")
        self.visible("failure")
        self.repo.droplet.up = False
        self.assertLessEqual(set(self.poll(recheck="3")), {"failure"})
        self.visible("failure")

    def test_closure_and_reopening_restore_the_right_comment(self):
        self.different_authors(3, 4)
        comments = copy.deepcopy(self.gh.comments)
        self.gh.open_prs(3)
        self.poll()
        self.visible("success", 3)
        self.gh.open_prs(3, 4)
        self.poll()
        self.visible("failure")
        self.gh.open_prs(4)
        self.poll()
        self.visible("failure", 4)
        self.assertEqual(self.gh.comments, comments)

    def test_old_queued_success_cannot_escape_when_a_second_pr_opens(self):
        self.gh.open_prs(3)
        self.gh.refuse.add("success")
        self.assertIn("success", self.poll(1))
        self.gh.refuse.clear()
        self.gh.open_prs(3, 4)
        self.assertNotIn("success", self.poll(1))
        self.visible("failure")

    def test_only_main_does_not_flush_the_shared_delivery(self):
        self.gh.refuse.add("failure")
        self.assertIn("failure", self.poll(2))
        self.gh.refuse.clear()
        self.assertEqual(self.poll(only="main"), [])
        self.assertIn("failure", self.poll())
        self.visible("failure")
        self.assertEqual(self.poll(), [])

    def test_accepted_failure_with_lost_reply_must_be_replaced_after_closure(self):
        self.gh.open_prs(3)
        self.poll(1)
        self.visible("success", 3)
        self.gh.open_prs(3, 4)
        self.gh.lose.add("failure")
        self.poll(1, only="4")
        self.visible("failure")
        self.gh.lose.clear()
        self.gh.open_prs(3)
        self.assertEqual(set(self.poll()), {"success"})
        self.visible("success", 3)

    def test_moving_the_failing_head_retires_its_queued_status(self):
        self.gh.refuse.add("failure")
        self.assertIn("failure", self.poll(2))
        self.gh.refuse.clear()
        self.repo.branch("moved", "author")
        new = self.repo.commit("another head", {"README.md": "updated\n"})
        fixtures.git("update-ref", "refs/pull/4/head", new, cwd=self.repo.up)
        self.gh.prs[4]["head"]["sha"] = new
        self.assertEqual(set(self.poll(only="3")), {"success"})
        self.visible("success", 3)
        self.assertNotIn(new, self.gh.visible)
        self.assertIsNone(dc.previous(self.repo.db, "pr/4", new))

    def advance_main(self, files):
        sha = self.repo.commit("main advances", files)
        dc.record(self.repo.db, "main", sha, "success", "already validated")

    def test_closed_siblings_undelivered_success_cannot_override_a_permission_denial(self):
        self.owner_opens_the_second()
        self.gh.refuse.add("success")
        self.assertIn("success", self.poll(2))
        self.gh.open_prs(3)
        self.gh.refuse.clear()
        self.advance_main({dc.CATALOG: '{"modules": {"dep": {"repo": "other/dep"}}}\n'})
        self.assertEqual(self.poll(), ["failure"])
        self.visible("failure", 3)
        self.assertIn("other/dep", self.gh.comment["body"])
        self.assertEqual(self.poll(), [])

    def test_recovery_from_transient_lookup_cannot_hide_a_siblings_denial(self):
        self.different_authors(3, 4)
        self.advance_main({"README.md": "unrelated change\n"})
        with mock.patch.object(self.repo.mirror, "merge_base", side_effect=RuntimeError("Git unavailable")):
            self.assertLessEqual(set(self.poll()), {"failure"})
        self.assertLessEqual(set(self.poll()), {"failure"})
        self.visible("failure")
        self.gh.open_prs(3)
        self.poll()
        self.visible("success", 3)

    def test_ancestry_error_defers_delivery_without_paying_for_another_check(self):
        self.gh.open_prs(3)
        self.gh.refuse.add("success")
        self.assertIn("success", self.poll(1, only="3"))
        self.gh.refuse.clear()
        with self.ancestry(128):
            self.assertEqual(self.poll(only="3"), [])
        self.poll(only="3")
        self.visible("success", 3)

    def test_nothing_is_built_or_sent_while_the_ancestry_is_unknown(self):
        self.gh.open_prs(3)
        for failure in (128, dc.GitFailed("git rev-list: no end after 600 seconds"), OSError("no git here")):
            with self.subTest(failure=failure), self.ancestry(failure):
                self.assertEqual(self.poll(only="3"), [])
                self.assertIsNone(dc.previous(self.repo.db, "pr/3", self.head))
                self.assertEqual(self.asked.count(("rev-list", "main")), 1)
        self.assertEqual(self.poll(1, only="3"), ["pending", "success"])

    def two_heads(self):
        """The second pull request has a commit more."""
        self.owner_opens_the_second()
        fixtures.git("checkout", "-q", "author", cwd=self.repo.up)
        sha = self.gh.prs[4]["head"]["sha"] = self.repo.commit("one more", {"README.md": "more\n"})
        fixtures.git("checkout", "-q", "main", cwd=self.repo.up)
        fixtures.git("update-ref", "refs/pull/4/head", sha, cwd=self.repo.up)
        return sha

    def test_main_is_listed_once_a_run_and_no_head_is_walked(self):
        other = self.two_heads()
        self.poll(2)
        with self.ancestry(None):
            self.idle()
        self.assertEqual(self.asked.count(("rev-list", "main")), 1)
        # It costs nothing to ask for a head, however long its history: git only looks up where it stands.
        named = [a for a in self.asked if any(x in " ".join(a) for x in ("refs/pull/", self.head, other))]
        self.assertEqual({a[0] for a in named}, {"rev-parse"})

    def test_an_unknown_ancestry_is_asked_for_once_with_several_heads(self):
        self.two_heads()
        with self.ancestry(128):
            self.assertEqual(self.poll(), [])  # and nothing is built for either
        self.assertEqual(self.asked.count(("rev-list", "main")), 1)
        self.poll(2)
        self.idle()

    def test_an_upgrade_leaves_a_single_pull_requests_status_alone(self):
        self.gh.open_prs(3)
        self.poll(1)
        with self.repo.db:
            self.repo.db.execute("DROP TABLE commit_status")
        self.idle()
        self.visible("success", 3)

    def test_an_upgrade_knows_whose_pass_a_commit_shows(self):
        """The one that passed has been closed since, and another one has its commit now."""
        self.gh.open_prs(3)
        self.poll(1)
        with self.repo.db:
            self.repo.db.execute("DROP TABLE commit_status")
        self.gh.open_prs(4)
        self.moves_while_planning(4)
        self.assertEqual(self.poll(), ["pending"])
        self.assertEqual(self.poll(), [])

    def test_an_upgrade_with_a_commit_that_two_have(self):
        self.gh.open_prs(3, 4)
        dc.record(self.repo.db, "pr/3", self.head, "failure", "FAILED: 1 finding")
        dc.record(self.repo.db, "pr/4", self.head, "success", "passed")
        with self.repo.db:
            self.repo.db.execute("DROP TABLE commit_status")
        dc.open_db(self.path).close()  # which of the two GitHub shows is not on record
        self.assertEqual(self.repo.db.execute("SELECT owners, state, writes FROM commit_status WHERE sha=?", (self.head,)).fetchall(),
                         [("", None, 0)])
        self.gh.open_prs(3)
        self.assertEqual(self.poll(), ["failure"])
        self.idle()

    def test_a_withdrawal_that_github_refuses_shows(self):
        self.gh.open_prs(3)
        self.poll(1)
        with mock.patch.object(dc.Checker, "reconcile", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.poll(recheck="3")
        self.moves_while_planning(3)
        for refuse, broke in (({"pending"}, True), (set(), False)):
            self.gh.refuse = refuse
            checker = dc.Checker(self.gh, self.repo.droplet, self.repo.mirror, self.repo.db, self.repo.logs.append, script=dc.remote_script())
            checker.run(only="3")
            self.assertEqual(bool(checker.broke), broke)
        self.visible("pending")

    def test_a_shared_status_names_five_at_most(self):
        checker = dc.Checker(self.gh, None, self.repo.mirror, self.repo.db, self.repo.logs.append)
        checker._ancestry = {self.head: False}
        for n, says in ((5, "#1, #2, #3, #4, #5 of 5"), (7, "#1, #2, #3, #4, #5 and 2 more of 7")):
            checker._members = {self.head: {"pr/%d" % k for k in range(1, n + 1)}}
            for k in range(1, n + 1):
                dc.record(self.repo.db, "pr/%d" % k, self.head, "failure", "x")
            checker.publish("pr/3", self.head, "failure", "x")
            self.assertEqual(self.gh.visible[self.head]["description"], "Shared commit: failure for %s open pull requests" % says)

    def test_a_recheck_that_is_put_off_leaves_no_pass_behind(self):
        self.gh.open_prs(3)
        self.poll(1)
        with mock.patch.object(dc.Checker, "reconcile", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.poll(recheck="3")
        self.visible("success", 3)
        self.moves_while_planning(3)
        self.assertEqual(self.poll(), ["pending"])
        self.visible("pending")
        self.assertEqual(self.poll(), [])

    def test_the_last_status_that_github_takes_is_no_pass(self):
        """Anybody can open and close a second pull request of the same commit as often as they like."""
        self.different_authors(3, 4)
        writes = lambda: self.repo.db.execute("SELECT writes FROM commit_status WHERE sha=?", (self.head,)).fetchone()[0]  # noqa: E731
        self.assertEqual(writes(), 2)
        with mock.patch.object(dc, "MAX_STATUSES", 4):
            sent = []
            for k in range(8):
                self.gh.open_prs(*((3,) if k % 2 == 0 else (3, 4)))
                sent.append(self.poll())
            self.assertEqual(sent, [["success"], ["failure"], ["error"]] + [[]] * 5)
        self.visible("error")
        self.assertIn("push another", self.gh.visible[self.head]["description"])
        self.assertEqual(writes(), 5)
        # Main can still have its say.
        fixtures.git("merge", "--ff-only", "author", cwd=self.repo.up)
        with mock.patch.object(dc, "MAX_STATUSES", 4):
            self.poll(1, only="main")
        self.visible("success")

    def test_who_got_no_look_last_time_goes_first_and_who_broke_it_last(self):
        self.owner_opens_the_second()
        self.poll(2)
        for kept, order in (((0, 0), "34"), ((1, 0), "43"), ((0, dc.NOT_TRIED), "43"), ((1, dc.NOT_TRIED), "43"),
                            ((dc.NOT_TRIED, 1), "34"), ((dc.NOT_TRIED, dc.NOT_TRIED + 1), "43")):
            with self.repo.db:
                for n, x in zip("34", kept):
                    self.repo.db.execute("UPDATE permissions SET unavailable=? WHERE target=?", (x, "pr/" + n))
                    self.repo.db.execute("INSERT OR REPLACE INTO turns VALUES (?,?)", (int(n), "2000-01-01T00:00:0%sZ" % n))
            with mock.patch.object(dc.Checker, "refresh_permissions") as look:
                self.poll()
            self.assertEqual("".join(c.args[0][-1] for c in look.call_args_list), order, kept)

    def failed_to_run(self, target):
        """Its last run gave no result. An outage is something else: that status stays until there is a verdict."""
        with self.repo.db:
            self.repo.db.execute("UPDATE checks SET description='no result' WHERE target=? AND state='error'", (target,))

    def test_an_outage_is_said_until_there_is_a_verdict(self):
        self.gh.open_prs(3)
        self.repo.droplet.up = False
        self.assertEqual(self.poll(), ["error"])
        self.assertEqual(self.poll(), [])
        self.repo.droplet.up = True
        self.assertEqual(self.poll(1), ["success"])

    def test_a_retry_shows_as_pending(self):
        self.owner_opens_the_second()
        self.repo.droplet.up = False
        self.poll(only="3")
        self.failed_to_run("pr/3")
        self.repo.droplet.up = True
        self.poll(1, only="4")
        self.visible("error")
        self.assertEqual(self.poll(1, only="3"), ["pending", "success"])

    def test_a_sibling_without_confirmed_permission_is_an_error(self):
        self.owner_opens_the_second()
        self.poll(2)
        self.visible("success")
        self.advance_main({"README.md": "unrelated change\n"})
        reply = self.gh.responses.pop(policy.ROOT + "/pulls/4")
        self.assertEqual(self.poll(), ["error"])
        self.gh.responses[policy.ROOT + "/pulls/4"] = reply
        self.assertEqual(self.poll(), ["success"])
        self.idle()

    def test_a_shared_failure_no_longer_links_to_the_first_one(self):
        self.gh.open_prs(4)
        self.poll(1)
        self.visible("failure", 4)
        self.gh.open_prs(3, 4)
        self.assertEqual(self.poll(1), ["failure"])
        self.visible("failure")

    def test_lost_reply_to_the_first_shared_status(self):
        self.gh.open_prs(3)
        self.poll(1)
        self.gh.open_prs(3, 4)
        self.gh.lose.add("pending")
        self.poll(only="4")
        self.visible("pending")
        self.gh.lose.clear()
        self.gh.open_prs(3)
        self.assertEqual(self.poll(), ["success"])
        self.visible("success", 3)

    def test_lost_reply_to_a_running_status_gives_way_to_the_saved_error(self):
        self.gh.open_prs(3)
        self.repo.droplet.up = False
        self.poll()
        self.visible("error")
        self.failed_to_run("pr/3")
        self.repo.droplet.up = True
        self.gh.lose.add("pending")
        self.assertEqual(self.poll(), ["pending"])
        self.gh.lose.clear()
        self.repo.droplet.up = False
        self.assertEqual(self.poll(), ["error", "error"])  # the saved one, and then the new outage
        self.visible("error")

    def test_a_restricted_run_updates_the_shared_status_for_either_sibling(self):
        self.different_authors(3, 4)
        for number in (3, 4):
            with self.subTest(only=number):
                self.gh.open_prs(3)
                self.poll()
                self.visible("success", 3)
                self.gh.open_prs(3, 4)
                self.assertEqual(self.poll(only=str(number)), ["failure"])
                self.visible("failure")

    def test_an_old_pass_is_withdrawn_even_if_the_new_check_is_put_off(self):
        self.gh.open_prs(3)
        self.poll(1)
        self.gh.open_prs(3, 4)
        self.moves_while_planning(4)
        self.gh.refuse.add("pending")
        self.assertEqual(self.poll(only="4"), ["pending"])
        self.visible("success", 3)
        self.gh.refuse.clear()
        self.assertEqual(self.poll(only="4"), ["pending"])
        self.visible("pending")
        self.assertEqual(self.poll(only="4"), [])

    def test_an_old_failure_stays_while_the_new_check_is_put_off(self):
        self.gh.open_prs(4)
        self.poll(1)
        self.gh.open_prs(3, 4)
        self.moves_while_planning(3)
        self.assertEqual(self.poll(only="3"), [])
        self.visible("failure", 4)

    def test_only_main_can_publish_on_its_tip_and_ancestors(self):
        self.different_authors(3, 4)
        fixtures.git("merge", "--ff-only", "author", cwd=self.repo.up)
        self.poll(1, only="main")
        self.visible("success")
        authority = copy.deepcopy(self.gh.visible[self.head])
        for advance in (False, True):
            with self.subTest(ancestor=advance):
                if advance:
                    self.repo.commit("advance main", {"README.md": "advanced\n"})
                    self.poll(1, only="main")
                else:
                    self.idle()
                self.repo.droplet.up = False
                self.poll(recheck="4")
                self.repo.droplet.up = True
                self.assertEqual(self.gh.visible[self.head], authority)
                self.assertTrue(all(body == authority for sha, body in self.gh.sent if sha == self.head))

    def test_rechecking_a_pr_cannot_cancel_a_queued_main_success(self):
        self.different_authors(3, 4)
        fixtures.git("merge", "--ff-only", "author", cwd=self.repo.up)
        self.gh.refuse.add("success")
        self.assertIn("success", self.poll(1, only="main"))
        self.gh.refuse.clear()
        self.repo.droplet.up = False
        self.assertEqual(self.poll(recheck="4"), [])
        self.assertIn("success", self.poll(only="main"))
        self.visible("success")


if __name__ == "__main__":
    unittest.main()
