import io
import os
import tarfile
import tempfile
import unittest
from unittest import mock

import droplet_check as dc
import hosted
import remote

SHA = "a" * 40


class FakeGitHub:
    def __init__(self, pulls):
        self.pulls, self.asked = pulls, []

    def pages(self, path):
        self.asked.append(path)
        return self.pulls


def event(kind, branch="topic", owner="someone", sha=SHA):
    return {"workflow_run": {"event": kind, "head_sha": sha, "head_branch": branch,
                             "head_repository": {"owner": {"login": owner}}}}


class Targets(unittest.TestCase):
    def test_reads_the_two_forms(self):
        self.assertEqual(hosted.parse_target("main:" + SHA), ("main", SHA))
        self.assertEqual(hosted.parse_target("pr/12"), ("pr", 12))

    def test_refuses_anything_else(self):
        for text in ("main:abc", "main:" + SHA.upper(), "pr/", "pr/-1", "pr/1;ls", "pr/١", "12", "--event"):
            with self.assertRaises(ValueError, msg=text):
                hosted.parse_target(text)

    def test_a_push_to_main(self):
        self.assertEqual(hosted.from_event(event("push", "main"), FakeGitHub([])), [("main", SHA)])

    def test_a_push_elsewhere_is_nothing(self):
        self.assertEqual(hosted.from_event(event("push", "topic"), FakeGitHub([])), [])

    def test_a_pull_request_only_while_its_head_is_that_commit(self):
        gh = FakeGitHub([{"number": 7, "head": {"sha": SHA}}, {"number": 8, "head": {"sha": "b" * 40}}])
        self.assertEqual(hosted.from_event(event("pull_request"), gh), [("pr", 7)])

    def test_a_branch_name_stays_inside_the_query(self):
        gh = FakeGitHub([])
        hosted.from_event(event("pull_request", branch="x&state=closed#"), gh)
        self.assertIn("head=someone%3Ax%26state%3Dclosed%23", gh.asked[0])

    def test_other_events_are_nothing(self):
        self.assertEqual(hosted.from_event(event("schedule"), FakeGitHub([])), [])


class Environment(unittest.TestCase):
    def test_no_token_reaches_the_job_that_reads_submitted_data(self):
        secrets = {"GH_TOKEN": "x", "GITHUB_TOKEN": "y", "ACTIONS_RUNTIME_TOKEN": "z", "PATH": "/usr/bin"}
        with mock.patch.dict(os.environ, secrets, clear=True):
            env = hosted.Here("/w", "/t").environment()
        self.assertEqual(sorted(env), ["DROPLET_CHECK_BASE", "DROPLET_CHECK_DISK_CACHE",
                                       "DROPLET_CHECK_OUTPUT_BASES", "DROPLET_CHECK_TOOLCHAIN", "PATH"])


class Workflow(unittest.TestCase):
    def test_no_check_stops_for_a_validator_that_is_not_built_yet(self):
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".github", "workflows", "hosted-check.yml")
        with open(path, encoding="utf-8") as f:
            runs = [line.strip() for line in f if "run: python3 tools/droplet-check/hosted.py" in line]
        checks = [line for line in runs if "--key" not in line]
        self.assertEqual(len(checks), 2)  # after `validate`, and by hand
        for line in checks:
            self.assertIn("--build-missing", line)


class MainsTools(unittest.TestCase):
    def pr(self, owner):
        repo = dc.REPO if owner else "someone/fork"
        name = dc.REPO.split("/")[0] if owner else "someone"
        return {"head": {"sha": SHA, "repo": {"full_name": repo, "owner": {"login": name}}},
                "user": {"login": name}, "base": {"repo": {"full_name": dc.REPO}}}

    def test_an_owners_changed_tools_are_not_built(self):
        plan, seen = hosted.mains_tools(dc.plan_pr)
        out = plan(self.pr(True), ["tools/validate/src/main.rt"], "b" * 40, "mains", "theirs")
        self.assertEqual((out["tools_sha"], out["tools_key"], out["workspace"]), ("b" * 40, "mains", "src-main"))
        self.assertTrue(out["merge"])
        self.assertFalse(out["compare_main"])
        self.assertTrue(seen["branch_tools"])

    def test_the_label_stays_where_the_tools_are_mains(self):
        plan, _ = hosted.mains_tools(dc.plan_pr)
        out = plan(self.pr(True), ["modules/a/metadata.json"], "b" * 40, "mains", "mains")
        self.assertIn("the same as main's", out["tools_label"])
        self.assertEqual(out["tools_sha"], "b" * 40)

    def test_the_same_tools_plan_as_on_the_droplet(self):
        plan, seen = hosted.mains_tools(dc.plan_pr)
        out = plan(self.pr(True), ["modules/a/metadata.json"], "b" * 40, "mains", "mains")
        there = dc.plan_pr(self.pr(True), ["modules/a/metadata.json"], "b" * 40, "mains", "mains")
        self.assertEqual(dict(out, tools_sha=None), dict(there, tools_sha=None))
        self.assertFalse(seen["branch_tools"])

    def test_a_fork_plans_as_on_the_droplet(self):
        plan, seen = hosted.mains_tools(dc.plan_pr)
        args = (self.pr(False), ["tools/check/x.rt"], "b" * 40, "mains", "theirs")
        self.assertEqual(plan(*args), dc.plan_pr(*args))
        self.assertFalse(seen["branch_tools"])


def line(n):
    return 'HOSTED-CHECK-RESULT {"target": "main", "sha": "a", "n": %d}' % n


class Rows(unittest.TestCase):
    def test_reads_the_last_row_of_each_revision_from_a_log(self):
        log = "%s\nother\n%s\n" % (line(1), line(2))
        self.assertEqual(hosted.rows_of(log), [{"target": "main", "sha": "a", "n": 2}])

    def test_reads_a_log_as_gh_gives_it(self):
        log = "Check beside the droplet\tUNKNOWN STEP\t2026-12-29T09:00:00.1234567Z %s\r\n" % line(1)
        self.assertEqual(len(hosted.rows_of(log)), 1)

    def test_submitted_text_adds_no_row_and_no_command(self):
        forged = line(9)
        for text in (forged, "a\n" + forged, "a\r" + forged, "a\u2028" + forged, "x\ty\t" + forged,
                     "x\ty\t2026-12-29T09:00:00Z " + forged, "::error::x", "HOSTED-CHECK-RESULT {"):
            out = hosted.quoted(text)
            self.assertTrue(all(row.startswith("| ") for row in out.split("\n")), out)
            for prefix in ("", "job\tstep\t2026-12-29T09:00:00.1Z ", "2026-12-29T09:00:00.1Z "):
                log = "\n".join(prefix + row for row in out.split("\n"))
                self.assertEqual(hosted.rows_of(log), [], log)

    def test_no_verdict_yet_is_no_difference(self):
        self.assertIsNone(hosted.verdict_of("success", "x", None))
        self.assertTrue(hosted.verdict_of("success", "x", ("success", "x")))
        self.assertFalse(hosted.verdict_of("success", "x", ("failure", "x")))


class Names(unittest.TestCase):
    def test_a_taken_name_is_heard(self):
        class Fake:
            def check_names(self, target, sha, added, prev):
                return "failure" if dc.name_conflict_report(sha, []) else None

        checker, said, real = Fake(), {}, dc.name_conflict_report
        with mock.patch.object(dc, "name_conflict_report", lambda sha, conflicts: "REPORT"):
            hosted.names_heard(checker, said)
            self.assertEqual(checker.check_names("pr/1", SHA, [], None), "failure")
        self.assertEqual((said["desc"], said["body"]), (dc.BCR_CONFLICT, "REPORT"))
        self.assertIs(dc.name_conflict_report, real)


class Built(unittest.TestCase):
    def test_wants_the_binary(self):
        with tempfile.TemporaryDirectory() as work:
            self.assertFalse(hosted.built(work, "k"))
            os.makedirs(os.path.join(work, "check", "bin", "k"))
            open(os.path.join(work, "check", "bin", "k", "validate"), "w").close()
            self.assertTrue(hosted.built(work, "k"))


class Build(unittest.TestCase):
    def test_puts_the_validator_where_a_check_looks_and_sets_bazel_no_time(self):
        timeouts = []

        def bazel(cmd, cwd=None, env=None, timeout=1800):
            timeouts.append(timeout)
            out = os.path.join(cwd, "bazel-bin", "tools", "validate")
            os.makedirs(out)
            open(os.path.join(out, "validate"), "w").close()
            return 0, ""

        class Mirror:
            def tools_key(self, sha):
                return "k"

            def archive(self, sha):
                out = io.BytesIO()
                with tarfile.open(fileobj=out, mode="w:gz"):
                    pass
                return out.getvalue()

        with tempfile.TemporaryDirectory() as work, mock.patch.dict(os.environ), \
                mock.patch.object(remote, "BASE", os.path.join(work, "check")), \
                mock.patch.object(remote, "OUTPUT_BASES", os.path.join(work, "check", "output")), \
                mock.patch.object(remote, "sh", bazel), mock.patch("builtins.print"):
            self.assertTrue(hosted.build(work, "/toolchain", Mirror(), SHA))
            self.assertTrue(hosted.built(work, "k"))
            self.assertIs(remote.sh, bazel)
        self.assertEqual(timeouts, [None])


class Table(unittest.TestCase):
    def test_shows_a_difference(self):
        row = {"target": "pr/1", "sha": SHA, "onto": SHA, "here": ["success", "a|b"], "droplet": ["failure", "c"],
               "same_verdict": False, "same_bytes": None, "branch_tools": False}
        line = hosted.table([row]).splitlines()[-1]
        self.assertIn("**no**", line)
        self.assertNotIn("a|b", line)

    def test_names_the_droplet_context(self):
        self.assertIn("droplet", dc.CONTEXT)


if __name__ == "__main__":
    unittest.main()
