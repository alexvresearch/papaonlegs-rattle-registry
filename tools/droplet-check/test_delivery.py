"""Exercise the checker's delivery and retry policy without a network or a box."""

import copy
import os
import sqlite3
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import droplet_check as dc  # noqa: E402


HEAD, MAIN, NEXT = "a" * 40, "b" * 40, "c" * 40


class GitHub:
    """Keep accepted writes even when the caller never sees the reply."""

    def __init__(self):
        self.head, self.state = HEAD, "open"
        self.comments, self.writes, self.statuses = {}, [], []
        self.refuse, self.lose_reply = set(), False

    def detail(self):
        return {"number": 3, "user": {"login": "author"}, "state": self.state, "mergeable": True,
                "head": {"sha": self.head, "repo": {"full_name": "author/example"}}}

    def pages(self, path):
        if path.endswith("/pulls?state=open"):
            return [self.detail()] if self.state == "open" else []
        assert path.endswith("/issues/3/comments")
        if "search" in self.refuse:
            raise RuntimeError("search unavailable")
        return copy.deepcopy(list(self.comments.values()))

    def api(self, method, path, body=None):
        if method == "GET":
            if path == "user":
                return {"login": "checker"}
            if "/issues/comments/" in path:
                cid = int(path.rsplit("/", 1)[1])
                if "comment" in self.refuse or cid not in self.comments:
                    raise RuntimeError("comment unavailable")
                return copy.deepcopy(self.comments[cid])
            assert path.endswith("/pulls/3")
            if "read" in self.refuse:
                raise RuntimeError("pull request unavailable")
            return self.detail()
        if "/statuses/" in path:
            if body["description"] in self.refuse:
                raise RuntimeError("status refused")
            self.statuses.append((path.rsplit("/", 1)[1], body))
            return {}
        if method in self.refuse:
            raise RuntimeError("write refused")
        if method == "PATCH":
            cid = int(path.rsplit("/", 1)[1])
            if cid not in self.comments:
                raise RuntimeError("missing comment")
        else:
            assert method == "POST" and path.endswith("/issues/3/comments")
            cid = max(self.comments, default=0) + 1
        self.writes.append((method, cid))
        self.comments[cid] = dict(body, id=cid, user={"login": "checker"}, html_url="https://example.invalid/%d" % cid)
        if self.lose_reply:
            self.lose_reply = False
            raise TimeoutError("response lost")
        return self.comments[cid]


class Delivery(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = os.path.join(tmp.name, "state", "checks.db")
        self.db = dc.open_db(self.path)
        self.addCleanup(lambda: self.db.close())
        self.logs, self.gh = [], GitHub()
        self.box = mock.Mock(metered=True)
        self.box.reachable.return_value = True
        self.box.run.return_value = {}
        self.mirror = mock.Mock(spec=dc.Mirror)
        self.mirror.removed.return_value, self.mirror.named_since.return_value = set(), 0
        self.mirror.fetch.return_value = {}
        self.mirror.rev.side_effect = lambda ref: {"main": MAIN, "refs/pull/3": self.gh.head,
                                                   NEXT[:7]: NEXT}.get(ref, ref)
        self.mirror.first_parent.return_value = [MAIN]
        self.mirror.on_main.side_effect = lambda sha: NEXT.startswith(sha) or MAIN.startswith(sha)
        self.mirror.tools_key.return_value = "tools"
        self.mirror.archive.return_value = b"archive"
        self.mirror.data_files.return_value = ({}, [])
        self.decision = ("failure", "fix this", [], [], [])

    def poll(self, only="3", dry=False, recheck=None):
        # A new process opens the on-disk state on every poll.
        self.db.close()
        self.db = dc.open_db(self.path)
        checker = dc.Checker(self.gh, self.box, self.mirror, self.db, self.logs.append, dry, b"test")
        checker.trees = mock.Mock(return_value=(({}, {}, {}, []), [], []))
        self.checker = checker
        with mock.patch.object(dc, "scoped_verdict", return_value=self.decision), \
                mock.patch.object(dc, "verdict", return_value=("success", "passed", [], [])):
            return checker.run(only, recheck)

    def test_status_retry_keeps_the_comment_url(self):
        self.gh.refuse.add("fix this")
        self.poll()
        self.box.reachable.return_value = False
        self.poll()
        self.gh.refuse.clear()
        self.poll()
        self.assertEqual(self.gh.writes, [("POST", 1)])
        self.assertEqual(self.gh.statuses[-1][1]["state"], "failure")
        self.assertEqual(self.gh.statuses[-1][1]["target_url"], self.gh.comments[1]["html_url"])
        self.assertEqual(self.box.reachable.call_count, 1)
        self.assertEqual(self.poll(), {})

    def test_status_retry_omits_a_deleted_comment(self):
        self.gh.refuse.add("fix this")
        self.poll()
        self.gh.comments.clear()
        self.gh.refuse.clear()
        self.poll()
        self.assertEqual(self.gh.statuses[-1][1]["state"], "failure")
        self.assertNotIn("target_url", self.gh.statuses[-1][1])
        self.assertEqual(self.gh.writes, [("POST", 1)])
        self.assertEqual(self.box.run.call_count, 1)
        self.assertEqual(self.poll(), {})

    def test_status_retry_links_to_its_own_report_only(self):
        for change in ({"body": "about another commit"}, {"html_url": "https://example.invalid/moved"}):
            with self.subTest(change=change):
                self.gh.refuse.add("fix this")
                self.poll(recheck="3")
                self.gh.comments[1].update(change)
                self.gh.refuse.clear()
                self.poll()
                self.assertEqual(self.gh.statuses[-1][1]["state"], "failure")
                self.assertNotIn("target_url", self.gh.statuses[-1][1])

    def test_a_write_counts_only_with_githubs_own_reply(self):
        """An empty or odd answer can come from anything on the way there."""
        api = self.gh.api

        def altered(part, change):
            def answer(method, path, body=None):
                reply = api(method, path, body)
                return change(reply) if method != "GET" and part in path and body.get("state") != "pending" else reply
            return mock.patch.object(self.gh, "api", answer)
        for part, change in (("/statuses/", lambda r: None), ("/statuses/", lambda r: []),
                             ("/comments", lambda r: None), ("/comments", lambda r: dict(r, html_url="")),
                             ("/comments", lambda r: dict(r, html_url=None)), ("/comments", lambda r: dict(r, id=None))):
            with self.subTest(part=part, reply=change({})):
                with altered(part, change):
                    self.assertEqual(self.poll(recheck="3"), {"pr/3": "undelivered"})
                self.assertTrue(self.checker.broke)
                self.assertEqual(self.poll(), {"pr/3": "failure"})
                self.assertFalse(self.checker.broke)
                self.assertEqual(self.poll(), {})

    def test_unreadable_comment_does_not_block_the_final_status(self):
        self.gh.refuse.add("fix this")
        self.poll()
        self.gh.refuse = {"comment"}
        self.poll()
        self.assertEqual(self.gh.statuses[-1][1]["state"], "failure")
        self.assertNotIn("target_url", self.gh.statuses[-1][1])
        self.assertEqual(self.box.run.call_count, 1)

    def test_lost_post_reply_and_failed_search(self):
        self.gh.comments = {1: {"id": 1, "user": {"login": "someone"}, "body": dc.MARKER},
                            2: {"id": 2, "user": {"login": "checker"}, "body": "quoting " + dc.MARKER}}
        self.gh.lose_reply = True
        self.poll()
        self.gh.refuse.add("search")
        self.poll()
        self.gh.refuse.clear()
        self.poll()
        self.assertEqual(self.gh.writes, [("POST", 3), ("PATCH", 3)])
        self.assertEqual([b["state"] for _, b in self.gh.statuses], ["pending", "failure"])
        self.assertEqual(self.box.run.call_count, 1)

    def test_transient_patch_and_deleted_comment(self):
        self.poll()
        self.gh.head = NEXT
        self.gh.refuse.add("PATCH")
        self.poll()
        self.poll()
        self.assertEqual(self.gh.writes, [("POST", 1)])
        self.gh.refuse.clear()
        self.poll()
        self.assertIn(NEXT[:7], self.gh.comments[1]["body"])
        self.gh.comments.clear()
        self.poll(recheck="3")
        self.poll()
        self.assertEqual(self.gh.writes, [("POST", 1), ("PATCH", 1), ("POST", 1)])
        self.assertEqual(self.box.run.call_count, 3)

    def test_clean_pass_still_replaces_a_failure(self):
        self.poll()
        self.gh.refuse.add("PATCH")
        self.decision = ("success", "all good", [], [], [])
        self.poll(recheck="3")
        self.gh.refuse.clear()
        self.poll()
        self.assertIn("all good", self.gh.comments[1]["body"])
        self.assertEqual(self.box.run.call_count, 2)

    def test_no_comment_if_the_head_moves_during_the_build(self):
        def move(*args):
            self.gh.head = NEXT
            return {}
        self.box.run.side_effect = move
        self.poll()
        self.assertFalse(self.gh.writes)
        self.assertFalse(self.checker.broke)  # GitHub refused nothing
        self.poll()
        self.assertIn(NEXT[:7], self.gh.comments[1]["body"])
        self.gh.head = HEAD
        self.poll()
        self.assertIn(HEAD[:7], self.gh.comments[1]["body"])
        self.assertEqual(self.box.run.call_count, 2)

    def test_already_checked_head_returns(self):
        self.poll()
        self.gh.head = NEXT
        self.poll()
        self.gh.head = HEAD
        self.poll()
        self.assertIn(HEAD[:7], self.gh.comments[1]["body"])
        self.assertEqual(self.box.run.call_count, 2)

    def test_closed_between_search_and_write(self):
        search = self.gh.pages

        def close(path):
            if path.endswith("/comments"):
                self.gh.state = "closed"
            return search(path)
        self.gh.pages = close
        self.gh.refuse.add("fix this")
        self.poll()
        self.assertFalse(self.gh.writes)
        self.assertTrue(self.checker.broke)  # for the status, which GitHub did refuse
        self.gh.refuse.clear()

    def test_status_on_an_older_main_commit(self):
        self.mirror.first_parent.return_value = [MAIN, NEXT]
        dc.record(self.db, "main", "d" * 40, "success", "earlier")
        self.gh.refuse.add("passed")
        self.poll("main")
        self.mirror.first_parent.return_value = [MAIN]
        self.gh.refuse.clear()
        self.mirror.on_main.side_effect = lambda sha: sha == MAIN
        self.poll("main")
        self.assertEqual([s for s, b in self.gh.statuses if b["state"] == "success"], [MAIN])
        self.mirror.on_main.side_effect = None
        self.mirror.on_main.return_value = True
        self.poll("main")
        self.assertEqual([s for s, b in self.gh.statuses if b["state"] == "success"], [MAIN, NEXT])
        self.assertEqual(self.box.run.call_count, 2)

    def test_recheck_older_main_even_if_newer_head_is_done(self):
        for sha in (NEXT, MAIN):
            dc.record(self.db, "main", sha, "success", "done")
        self.poll("main", recheck=NEXT[:7])
        self.assertEqual([s for s, _ in self.gh.statuses], [NEXT, NEXT])

    def test_a_recheck_of_an_older_main_commit_outlasts_an_outage(self):
        for sha in (NEXT, MAIN):
            dc.record(self.db, "main", sha, "success", "done")
        self.box.reachable.return_value = False
        self.poll("main", recheck=NEXT[:7])
        self.assertFalse(self.box.run.called)
        self.box.reachable.return_value = True
        self.poll("main")
        self.assertEqual([s for s, b in self.gh.statuses if b["state"] == "success"], [NEXT])
        self.assertEqual(self.poll("main"), {})

    def test_recheck_cancels_old_delivery_and_respects_only(self):
        self.gh.refuse.add("POST")
        self.poll()
        self.gh.refuse.clear()
        self.poll("main")
        self.assertFalse(self.gh.writes)
        self.decision = ("success", "all good", [], [], [])
        self.poll(recheck=HEAD)
        self.poll()
        self.assertFalse(self.gh.writes)
        self.assertEqual(dc.previous(self.db, "pr/3", HEAD), ("success", "all good", 1))

    def test_invalid_recheck_preserves_checks(self):
        self.poll()
        for only, recheck in (("3", "%"), ("main", "3"), ("4", "3")):
            with self.subTest(only=only, recheck=recheck), self.assertRaises(ValueError):
                self.poll(only, recheck=recheck)
        self.assertTrue(dc.done(self.db, "pr/3", HEAD))

    def test_a_dry_run_can_recheck_whatever_the_last_result(self):
        """It keeps the old check, which must not stand in its way."""
        for state in ("success", "pending", "error"):
            for recheck in ("3", HEAD):
                with self.subTest(state=state, recheck=recheck):
                    for _ in range(dc.BURST_TRIES):
                        dc.record(self.db, "pr/3", HEAD, state, "earlier", tried=state == "error")
                    self.assertEqual(self.poll(dry=True, recheck=recheck), {"pr/3": "failure"})
                    self.assertEqual(dc.previous(self.db, "pr/3", HEAD)[:2], (state, "earlier"))
        self.assertEqual(self.box.run.call_count, 6)
        self.assertEqual((self.gh.statuses, self.gh.writes), ([], []))

    def test_a_recheck_by_commit_keeps_to_its_targets(self):
        dc.record(self.db, "main", MAIN, "success", "done")
        self.assertEqual(self.poll(None, recheck=HEAD), {"pr/3": "failure"})  # not a commit of main
        self.gh.head = MAIN
        self.poll()
        self.assertEqual(self.poll("3", recheck=MAIN), {"pr/3": "failure"})
        self.assertEqual(dc.previous(self.db, "main", MAIN), ("success", "done", 0))

    def test_outage_does_not_disable_a_cooldown(self):
        for _ in range(dc.BURST_TRIES):
            dc.record(self.db, "pr/3", HEAD, "error", "paid", tried=True)
        self.box.reachable.return_value = False
        self.poll(None)
        self.assertTrue(dc.cooling(self.db, "pr/3", HEAD))
        self.assertEqual(self.box.reachable.call_count, 1)

    def test_dry_run_never_changes_any_rows(self):
        self.gh.refuse.add("fix this")
        self.poll()
        before = list(self.db.iterdump())
        self.box.reachable.return_value = False
        self.poll(None, dry=True)
        self.poll(dry=True, recheck="3")
        self.assertEqual(list(self.db.iterdump()), before)

    def test_pending_retries_do_not_restart_the_wait_for_main(self):
        self.decision = "pending", "waiting for main", [], [], []
        self.gh.refuse.add("POST")
        self.poll()
        self.db.execute("UPDATE checks SET updated=strftime('%Y-%m-%dT%H:%M:%SZ','now','-5 hours')")
        self.db.commit()
        before = self.db.execute("SELECT * FROM checks").fetchall()
        self.poll()
        self.gh.refuse.clear()
        self.poll()
        self.assertEqual(self.db.execute("SELECT * FROM checks").fetchall(), before)
        self.assertEqual(self.box.run.call_count, 1)
        dc.record(self.db, "main", MAIN, "success", "recovered")
        self.decision = "success", "now passes", [], [], []
        self.poll()
        self.assertIn("now passes", self.gh.comments[1]["body"])
        self.assertEqual(self.box.run.call_count, 2)

    def test_replaying_errors_does_not_use_another_paid_try(self):
        self.decision = "error", "box failed", [], [], []
        self.gh.refuse.add("box failed")
        for _ in range(dc.BURST_TRIES):
            self.poll()
        self.assertTrue(dc.cooling(self.db, "pr/3", HEAD))
        self.gh.refuse.clear()
        self.poll()
        self.assertEqual(self.gh.statuses[-1][1]["description"], "box failed")
        self.assertEqual(self.box.run.call_count, dc.BURST_TRIES)
        self.assertTrue(dc.cooling(self.db, "pr/3", HEAD))

    def test_partial_logs_on_error_stay_out_of_github(self):
        run = {"exit": 124, "timeout": 1200, "output": "private log\nTime limit of 1200 seconds reached\n"}
        result = {"builds": {"tools": {"ok": True}}, "runs": [run], "baseline": run}
        self.decision = dc.scoped_verdict(dc.plan_pr(self.gh.detail(), [], MAIN, "k", "k"), result)
        self.assertIn("private log", self.decision[3][0][1])
        self.poll()
        self.assertEqual(self.gh.statuses[-1][1]["state"], "error")
        self.assertIn("timed out", self.gh.statuses[-1][1]["description"])
        self.assertNotIn("private log", str(self.gh.statuses))
        self.assertEqual(self.gh.writes, [])

    def test_newer_status_on_shared_sha_wins(self):
        self.gh.head = MAIN
        self.gh.refuse.add("fix this")
        self.poll()
        self.gh.refuse.clear()
        self.poll("main")
        self.poll()
        self.assertEqual(self.gh.statuses[-1][1]["state"], "success")
        self.assertEqual(self.box.run.call_count, 2)

    def test_deferred_main_is_checked_even_after_a_new_commit_passes(self):
        self.gh.refuse.add("running the Rattle validator")
        self.poll("main")
        self.assertFalse(self.box.run.called)
        self.mirror.rev.side_effect = lambda ref: NEXT
        self.mirror.first_parent.return_value = [NEXT, MAIN]
        original = self.gh.api

        def fail_old(method, path, body=None):
            if path.endswith("/" + MAIN):
                raise RuntimeError("not yet")
            return original(method, path, body)

        self.gh.refuse.clear()
        with mock.patch.object(self.gh, "api", fail_old):
            self.poll("main")
        self.poll("main")
        self.assertEqual([s for s, b in self.gh.statuses if b["state"] == "success"], [NEXT, MAIN])
        self.assertEqual(self.box.run.call_count, 2)
        self.assertEqual(self.poll("main"), {})

    def test_a_deferred_commit_gets_three_paid_tries_in_all(self):
        self.gh.refuse.add("running the Rattle validator")
        self.poll("main")
        self.gh.refuse.clear()
        self.mirror.rev.side_effect = lambda ref: NEXT
        self.mirror.first_parent.return_value = [NEXT]
        dc.record(self.db, "main", NEXT, "success", "passed")
        self.box.run.side_effect = ValueError("interrupted")
        for _ in range(dc.BURST_TRIES + 2):
            self.poll("main")
            self.db.execute("UPDATE checks SET updated='2020-01-01T00:00:00Z'")  # no cooldown in the way
            self.db.commit()
        self.assertEqual(self.box.run.call_count, dc.BURST_TRIES)

    def test_a_deferred_commit_that_main_dropped_is_not_checked(self):
        self.gh.refuse.add("running the Rattle validator")
        self.poll("main")
        self.gh.refuse.clear()
        self.mirror.rev.side_effect = lambda ref: NEXT
        self.mirror.first_parent.return_value = [NEXT]
        self.mirror.on_main.side_effect = lambda sha: sha == NEXT
        self.poll("main")
        self.assertEqual([s for s, b in self.gh.statuses if b["state"] == "success"], [NEXT])
        self.assertEqual(self.box.run.call_count, 1)

    def test_the_newest_check_of_the_same_commit_is_restored(self):
        self.gh.head = MAIN
        self.gh.refuse.add("fix this")
        self.poll()
        dc.record(self.db, "pr/4", MAIN, "failure", "an older one")
        dc.record(self.db, "main", MAIN, "success", "the newest one")
        dc.record(self.db, "pr/5", "d" * 40, "failure", "of another commit")
        self.db.execute("UPDATE reports SET need_status=1")  # as it was before those three
        self.db.commit()
        self.gh.head = NEXT
        self.gh.refuse.clear()
        self.poll(recheck="3")
        self.poll("main")
        self.assertEqual([b["description"] for s, b in self.gh.statuses if s == MAIN][-1], "the newest one")

    def test_a_shared_commit_gets_the_status_that_is_still_due(self):
        """Also if the pull request that it comes from is closed by now."""
        dc.record(self.db, "main", MAIN, "success", "done")
        dc.record(self.db, "pr/3", HEAD, "success", "fine")
        dc.record(self.db, "pr/4", HEAD, "failure", "a problem", report=True)
        self.poll(None)
        self.assertEqual([(s, b["description"]) for s, b in self.gh.statuses], [(HEAD, "a problem")])

    def test_a_status_for_a_shared_commit_leaves_the_comment_alone(self):
        self.gh.head = MAIN
        self.gh.refuse.update(("passed", "fix this", "POST"))
        self.poll(None)
        self.gh.head = NEXT
        self.gh.refuse.clear()
        self.poll()
        self.poll(None)
        self.assertEqual([b["state"] for s, b in self.gh.statuses if s == MAIN][-1], "failure")
        self.assertEqual(self.poll(None), {})
        self.assertEqual(self.gh.writes, [("POST", 1)])

    def test_an_outage_asks_the_box_once(self):
        self.box.reachable.return_value = False
        self.assertEqual(self.poll(None), {"main": "unreachable", "pr/3": "unreachable"})
        self.assertEqual(self.box.reachable.call_count, 1)

    def test_rechecking_one_pr_does_not_strand_another_at_its_old_head(self):
        self.gh.head = MAIN
        self.gh.refuse.update(("passed", "fix this"))
        self.poll(None)
        self.gh.head = NEXT
        self.gh.refuse.clear()
        self.poll(recheck="3")
        self.poll(None)
        self.assertEqual([b["state"] for s, b in self.gh.statuses if s == MAIN][-1], "success")
        self.assertEqual(self.box.run.call_count, 3)

    def test_restricted_recheck_restores_a_migrated_verdict(self):
        dc.record(self.db, "main", MAIN, "success", "before upgrade")
        self.gh.head = MAIN
        self.gh.refuse.add("fix this")
        self.poll()
        self.gh.head = NEXT
        self.gh.refuse.clear()
        self.poll(recheck="3")
        self.assertEqual([b["state"] for s, b in self.gh.statuses if s == MAIN], ["pending"])
        self.gh.refuse.add("before upgrade")
        self.poll("main")
        self.gh.refuse.clear()
        self.poll("main")
        statuses = [b for s, b in self.gh.statuses if s == MAIN]
        self.assertEqual([b["state"] for b in statuses], ["pending", "success"])
        self.assertEqual(statuses[-1]["description"], "before upgrade")
        self.assertNotIn("target_url", statuses[-1])
        self.assertEqual(self.poll(None), {})
        self.assertEqual(self.box.run.call_count, 2)

    def test_deferred_checks_share_the_main_spending_limit(self):
        self.gh.refuse.add("running the Rattle validator")
        self.poll("main")
        self.gh.refuse.clear()
        chain = [NEXT] + ["%040x" % n for n in range(1, dc.MAIN_BACKFILL)]
        self.mirror.rev.side_effect = lambda ref: NEXT
        self.mirror.first_parent.return_value = chain
        self.mirror.on_main.side_effect = lambda sha: sha == MAIN or sha in chain
        before = list(self.db.iterdump())
        self.poll("main", dry=True)
        self.assertEqual(list(self.db.iterdump()), before)
        self.box.run.reset_mock()
        self.poll("main")
        self.assertEqual(self.box.run.call_count, dc.MAIN_BACKFILL)
        self.assertTrue(dc.done(self.db, "main", NEXT))  # the head never waits behind older commits
        self.poll("main")
        self.assertCountEqual([s for s, b in self.gh.statuses if b["state"] == "success"], [MAIN] + chain)
        self.assertEqual(self.poll("main"), {})

    def test_a_refusal_is_said_once_but_said(self):
        """While burst goes on refusing, one status says so, and it is sent again until GitHub has it."""
        self.box.run.return_value = None
        self.gh.refuse.add(dc.UNREACHABLE)
        self.assertEqual(self.poll(), {"pr/3": "unreachable"})
        self.assertEqual([b["state"] for _, b in self.gh.statuses], ["pending"])
        self.gh.refuse.clear()
        for _ in range(dc.BURST_TRIES + 1):
            self.assertEqual(self.poll(), {"pr/3": "unreachable"})
        self.assertEqual([b["state"] for _, b in self.gh.statuses], ["pending", "error"])
        self.assertEqual(dc.previous(self.db, "pr/3", HEAD), ("error", dc.UNREACHABLE, 0))

    def test_deferred_head_cannot_exceed_its_attempt_limit_after_it_moves(self):
        for _ in range(dc.BURST_TRIES):
            dc.record(self.db, "main", MAIN, "error", "box failed", tried=True)
        self.db.execute("UPDATE checks SET updated='2020-01-01T00:00:00Z'")
        self.db.commit()
        self.gh.refuse.add("running the Rattle validator")
        self.poll("main")
        self.gh.refuse.clear()
        self.mirror.rev.side_effect = lambda ref: NEXT
        self.mirror.first_parent.return_value = [NEXT, MAIN]
        self.poll("main")
        self.assertEqual(self.box.run.call_count, 1)
        # A rejected request and a lost reply can look alike. Restore even a pre-upgrade error.
        self.assertEqual([(s, b["state"]) for s, b in self.gh.statuses],
                         [(MAIN, "error"), (NEXT, "pending"), (NEXT, "success")])

    def test_lost_running_reply_restores_an_exhausted_main_error(self):
        for _ in range(dc.BURST_TRIES):
            dc.record(self.db, "main", MAIN, "error", "box failed", tried=True, report=True)
        self.poll("main")  # Deliver the saved error during cooldown.
        self.db.execute("UPDATE checks SET updated='2020-01-01T00:00:00Z'")
        self.db.commit()
        before = self.db.execute("SELECT * FROM checks WHERE sha=?", (MAIN,)).fetchone()
        api = self.gh.api

        def lose_reply(method, path, body=None):
            reply = api(method, path, body)
            if path.endswith("/statuses/" + MAIN) and body["state"] == "pending":
                raise TimeoutError("response lost")
            return reply

        with mock.patch.object(self.gh, "api", lose_reply):
            self.assertEqual(self.poll("main"), {"main": "deferred"})
            self.assertTrue(self.checker.broke)
        self.assertFalse(self.box.run.called)
        self.mirror.rev.side_effect = lambda ref: NEXT
        self.mirror.first_parent.return_value = [NEXT, MAIN]
        self.gh.refuse.add("box failed")
        self.poll("main")
        self.gh.refuse.clear()
        self.poll("main")
        statuses = [b for s, b in self.gh.statuses if s == MAIN]
        self.assertEqual([b["state"] for b in statuses], ["error", "pending", "error"])
        self.assertEqual(statuses[-1]["description"], "box failed")
        self.assertEqual(self.db.execute("SELECT * FROM checks WHERE sha=?", (MAIN,)).fetchone(), before)
        self.assertEqual(self.poll("main"), {})
        self.assertEqual(self.box.run.call_count, 1)

    def test_new_backfill_starts_at_the_first_deferred_head(self):
        self.gh.refuse.add("running the Rattle validator")
        self.poll("main")
        self.gh.refuse.clear()
        self.mirror.rev.side_effect = lambda ref: NEXT
        self.mirror.first_parent.return_value = [NEXT, HEAD, MAIN, "d" * 40]
        self.poll("main")
        self.assertEqual([s for s, b in self.gh.statuses if b["state"] == "success"], [MAIN, HEAD, NEXT])

    def test_an_exception_can_deliver_its_status_during_cooldown(self):
        self.box.run.side_effect = ValueError("no JSON")
        self.gh.refuse.add("the check itself broke: ValueError: no JSON")
        for _ in range(dc.BURST_TRIES):
            self.poll()
        self.gh.refuse.clear()
        self.poll()
        self.assertEqual(self.gh.statuses[-1][1]["state"], "error")
        self.assertEqual(self.box.run.call_count, dc.BURST_TRIES)

    def test_a_deferred_older_commit_can_retry_a_paid_error(self):
        self.gh.refuse.add("running the Rattle validator")
        self.poll("main")
        self.gh.refuse.clear()
        self.mirror.rev.side_effect = lambda ref: NEXT
        self.mirror.first_parent.return_value = [NEXT, MAIN]
        dc.record(self.db, "main", NEXT, "success", "passed")
        self.box.run.side_effect = [ValueError("interrupted"), {}]
        self.poll("main")
        self.assertEqual(dc.previous(self.db, "main", MAIN)[::2], ("error", 1))
        self.poll("main")
        self.assertEqual(dc.previous(self.db, "main", MAIN)[0], "success")
        self.assertEqual(self.box.run.call_count, 2)
        self.assertEqual(self.poll("main"), {})

    def test_recheck_of_the_first_deferred_commit_preserves_the_boundary(self):
        self.gh.refuse.add("running the Rattle validator")
        self.poll("main")
        self.gh.refuse.clear()
        self.mirror.rev.side_effect = lambda ref: NEXT if ref == "main" else ref
        self.mirror.first_parent.return_value = [NEXT, HEAD, MAIN, "d" * 40]
        self.poll("main", recheck=MAIN)
        self.assertEqual([s for s, b in self.gh.statuses if b["state"] == "success"], [MAIN, HEAD, NEXT])

    def test_outage_skips_a_pr_that_moved_during_fetch(self):
        dc.record(self.db, "pr/4", HEAD, "success", "passed")
        self.box.reachable.return_value = False
        self.mirror.rev.side_effect = lambda ref: NEXT if ref == "refs/pull/3" else MAIN
        self.poll()
        self.assertIsNone(dc.previous(self.db, "pr/3", HEAD))
        self.assertEqual(self.gh.statuses, [])
        self.assertFalse(self.box.run.called)

    def test_an_old_main_sha_stays_eligible_after_both_heads_move(self):
        self.gh.head = MAIN
        self.gh.refuse.update(("passed", "fix this"))
        self.poll(None)
        self.gh.head = HEAD
        self.mirror.rev.side_effect = lambda ref: NEXT if ref == "main" else self.gh.head
        self.mirror.first_parent.return_value = [NEXT, MAIN]
        self.gh.refuse.clear()
        self.poll(None)
        self.assertEqual([b for s, b in self.gh.statuses if s == MAIN][-1]["state"], "failure")
        self.assertEqual(self.box.run.call_count, 4)

    def test_restricted_run_preserves_a_different_targets_url(self):
        self.gh.head = MAIN
        self.poll("main")
        self.gh.refuse.add("fix this")
        self.poll()
        self.gh.refuse.clear()
        self.assertEqual(self.poll("main"), {})
        self.poll()
        self.assertEqual(self.gh.statuses[-1][1]["target_url"], self.gh.comments[1]["html_url"])

    def test_shared_sha_stays_eligible_after_the_last_reporter_moves(self):
        self.gh.head = MAIN
        self.gh.refuse.update(("passed", "fix this"))
        self.poll(None)
        self.gh.head = NEXT
        self.gh.refuse.clear()
        self.poll(None)
        statuses = [b for s, b in self.gh.statuses if s == MAIN]
        self.assertEqual(statuses[-1]["state"], "failure")
        self.assertNotIn("target_url", statuses[-1])
        self.assertEqual(self.box.run.call_count, 3)

    def test_a_known_outage_does_not_count_planning_errors_as_paid_tries(self):
        self.gh.refuse.add("read")
        self.box.reachable.return_value = False
        for _ in range(dc.BURST_TRIES):
            self.poll(None)
        self.assertEqual(dc.previous(self.db, "pr/3", HEAD), ("error", dc.UNREACHABLE, 0))
        self.gh.refuse.clear()
        self.box.reachable.return_value = True
        self.assertEqual(self.poll(), {"pr/3": "failure"})

    def test_returning_to_a_head_cannot_link_to_an_intervening_comment(self):
        self.gh.refuse.add("fix this")
        self.poll()
        self.gh.head = NEXT
        self.poll()
        self.gh.head = HEAD
        self.gh.refuse = {"PATCH"}
        self.poll()
        self.assertEqual(self.gh.statuses[-1][0], HEAD)
        self.assertNotIn("target_url", self.gh.statuses[-1][1])
        self.assertIn(NEXT[:7], self.gh.comments[1]["body"])

    def test_lost_acknowledgement_after_successful_post(self):
        self.db.execute("CREATE TRIGGER full BEFORE INSERT ON comments BEGIN SELECT RAISE(ABORT, 'full'); END")
        self.db.commit()
        with self.assertRaises(sqlite3.Error):
            self.poll()
        self.assertTrue(dc.done(self.db, "pr/3", HEAD))
        self.db.execute("DROP TRIGGER full")
        self.db.commit()
        self.poll()
        self.assertEqual(self.gh.writes, [("POST", 1), ("PATCH", 1)])
        self.assertEqual(self.box.run.call_count, 1)
        self.assertEqual(self.gh.statuses[-1][1]["target_url"], self.gh.comments[1]["html_url"])

    def test_bounded_report_survives_restart_and_failed_freshness_read(self):
        self.decision = ("failure", "check this", [], [("output", "é" * 30000)] * 6, [])
        self.gh.refuse.add("POST")
        self.poll()
        stored, = self.db.execute("SELECT body FROM reports").fetchone()
        self.assertTrue(50000 < len(stored.encode()) <= dc.COMMENT)
        self.gh.refuse = {"read"}
        self.poll()
        self.assertFalse(self.gh.writes)
        self.gh.refuse.clear()
        self.poll()
        self.assertEqual(self.gh.comments[1]["body"], stored)
        self.assertEqual(self.box.run.call_count, 1)

    def test_existing_database_upgrades_without_losing_checks_or_comment_ids(self):
        dc.record(self.db, "pr/3", HEAD, "success", "old")
        self.db.execute("DROP TABLE reports")
        self.db.execute("INSERT INTO comments VALUES(3, 123)")
        self.db.commit()
        self.assertEqual(self.poll(), {})
        self.assertEqual(self.db.execute("SELECT * FROM comments").fetchall(), [(3, 123)])
        self.assertEqual(dc.previous(self.db, "pr/3", HEAD), ("success", "old", 0))
        self.assertFalse(self.box.run.called)

    def test_outbox_insert_and_verdict_are_atomic(self):
        self.db.execute("CREATE TRIGGER full BEFORE INSERT ON reports BEGIN SELECT RAISE(ABORT, 'full'); END")
        self.db.commit()
        with self.assertRaises(sqlite3.Error):
            self.poll(None)
        self.assertEqual(self.box.run.call_count, 1)
        self.assertFalse(self.db.in_transaction)
        # The try that was paid for counts, without its verdict.
        self.assertEqual(dc.previous(self.db, "main", MAIN), ("error", dc.STARTED, 1))
        self.assertEqual([b["state"] for _, b in self.gh.statuses], ["pending"])


if __name__ == "__main__":
    unittest.main()
