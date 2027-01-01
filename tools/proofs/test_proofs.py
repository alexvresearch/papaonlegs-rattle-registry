import io
import json
import os
import tarfile
import subprocess
import tempfile
import unittest
from unittest import mock

import proofs


def put(root, path, value):
    full = os.path.join(root, path)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w") as f:
        json.dump(value, f)


def registry(root):
    put(root, "modules/a/metadata.json", {"versions": ["1.0.0", "1.1.0"], "yanked_versions": {"1.0.0": "x"}})
    for version in ("1.0.0", "1.1.0"):
        put(root, "modules/a/%s/source.json" % version, {"url": "u", "integrity": "sha256-" + version})
    put(root, "modules/b/metadata.json", {"versions": ["0.1.0"]})
    put(root, "modules/b/0.1.0/source.json", {"url": "u", "integrity": "sha256-b"})
    put(root, "security/allowlist.json", {"entries": [
        {"module": "a", "version": "1.1.0", "finding": "hatch-ffi:src/x.rt"},
        {"module": "a", "version": "1.1.0", "finding": "cap-net"},
        {"module": "a", "version": "1.1.0", "finding": "build-local-path:MODULE.bazel"},
        {"module": "b", "version": "0.1.0", "finding": "hatch-axiom:x.antt"},
        {"module": "b", "version": "0.1.0", "finding": "hatch-logic:BUILD"},
        {"module": "b", "version": "0.1.0", "finding": "build-genrule:BUILD"}]})
    put(root, "security/capabilities.json", {"a": {"1.1.0": ["dialect", "net"]}})


def text(root, path, value):
    full = os.path.join(root, path)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w") as f:
        f.write(value)


def read(path):
    with open(path) as f:
        return f.read()


class Plan(unittest.TestCase):
    def test_takes_what_is_new_or_changed_and_no_yanked_version(self):
        with tempfile.TemporaryDirectory() as root:
            registry(root)
            self.assertEqual(proofs.plan(root, {}, 10), ["a@1.1.0", "b@0.1.0"])
            done = {"results": {"a": {"1.1.0": {"integrity": "sha256-1.1.0", "compiler": proofs.COMPILER}},
                                "b": {"0.1.0": {"integrity": "sha256-b", "compiler": "older"}}}}
            self.assertEqual(proofs.plan(root, done, 10), ["b@0.1.0"])
            self.assertEqual(proofs.plan(root, done, 10, everything=True), ["a@1.1.0", "b@0.1.0"])
            self.assertEqual(proofs.plan(root, done, 10, only=["a@1.1.0"]), ["a@1.1.0"])

    def test_each_run_starts_further_along(self):
        with tempfile.TemporaryDirectory() as root:
            registry(root)
            self.assertEqual([proofs.plan(root, {}, 1, turn=n) for n in range(3)],
                             [["a@1.1.0"], ["b@0.1.0"], ["a@1.1.0"]])

    def test_says_so_when_a_named_version_is_not_listed(self):
        with tempfile.TemporaryDirectory() as root:
            registry(root)
            for spec in ("a@1.0.0", "x@1"):
                with self.assertRaises(ValueError, msg=spec):
                    proofs.plan(root, {}, 10, only=[spec])


class Assumptions(unittest.TestCase):
    def test_every_hatch_and_what_runs_code(self):
        with tempfile.TemporaryDirectory() as root:
            registry(root)
            self.assertEqual(proofs.assumptions(root, "a", "1.1.0"), ["dialect", "hatch-ffi"])
            self.assertEqual(proofs.assumptions(root, "b", "0.1.0"), ["hatch-axiom", "hatch-logic"])
            self.assertEqual(proofs.runs_code(root, "a", "1.1.0"), [])
            self.assertEqual(proofs.runs_code(root, "b", "0.1.0"), ["build-genrule"])

    def test_dependencies_at_the_highest_version_that_is_named(self):
        with tempfile.TemporaryDirectory() as root:
            text(root, "modules/top/1/MODULE.bazel",
                 'bazel_dep(name = "mid", version = "1")\nbazel_dep(name = "leaf", version = "0.9.0")\n'
                 '# bazel_dep(name = "no", version = "1")\n'
                 'bazel_dep(name = "no", version = "1", dev_dependency = True)\nbazel_dep(name = "rattle")\n')
            text(root, "modules/mid/1/MODULE.bazel", 'bazel_dep(version = "0.10.0", name = "leaf")\n'
                                                     'bazel_dep(name = "platforms", version = "1.0.0")\n')
            for path in ("modules/leaf/0.9.0", "modules/leaf/0.10.0", "modules/no/1"):
                text(root, path + "/MODULE.bazel", "")
            self.assertEqual(proofs.dependencies(root, "top", "1"), {"mid": "1", "leaf": "0.10.0"})
            text(root, "modules/leaf/0.10.0/MODULE.bazel", 'bazel_dep(name = "top", version = "2")\n')
            text(root, "modules/top/2/MODULE.bazel", "")
            with self.assertRaises(ValueError):
                proofs.dependencies(root, "top", "1")


class Claims(unittest.TestCase):
    def test_counts_only_the_named_sources_outside_comments_and_strings(self):
        source = (b'/* requires */ let a = "requires \\" ensures"; let c = \'"\'; let r = r#"ensures"#;\n'
                  b"#![total]\n// ensures nothing\nfn f() ensures { true } {}\nfn g() requires { true } {}\n")
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w:gz") as tar:
            for path in ("x-1/src/lib.rt", "x-1/tests/t.rt", "x-1/src/lib.rs", "other/src/lib.rt"):
                info = tarfile.TarInfo(path)
                info.size = len(source)
                tar.addfile(info, io.BytesIO(source))
        self.assertEqual(proofs.claims(out.getvalue(), "x-1", {"src/lib.rt", "src/lib.rs"}), (2, ["total"]))
        self.assertEqual(proofs.claims(out.getvalue(), "x-1", set()), (0, []))


def rule(name, stack=("/b/external/rattle+/bazel/rules.bzl:343:16: <toplevel>",), proved=True, later=False, tags=(),
         unproved=(), needs=(), made=(), with_tests=None):
    attributes = [{"name": "proved", "booleanValue": proved}, {"name": "proves_on_build", "booleanValue": not later},
                  {"name": "tags", "stringListValue": list(tags)}, {"name": "unproved", "stringListValue": list(unproved)},
                  {"name": "srcs", "stringListValue": ["@a//p:x.rt"]}, {"name": "root", "stringValue": "@a//:r.rt"},
                  {"name": "with_tests", "stringValue": with_tests}]
    return json.dumps({"type": "RULE", "rule": {"name": name, "ruleClass": "_library", "definitionStack": list(stack),
                                               "attribute": attributes, "ruleInput": list(needs),
                                               "instantiationStack": list(made)}})


class Targets(unittest.TestCase):
    def test_only_rattles_own_rules_and_no_hand_run_ones(self):
        lines = [rule("good"), rule("off", proved=False), rule("later", later=True), rule("t", tags=["manual"]),
                 rule("own", stack=["own/defs.bzl:6:16: <toplevel>"]),
                 rule("relative", stack=["x/external/rattle+/bazel/rules.bzl:1:1: <toplevel>"]),
                 rule("nested", stack=["/b/external/a+/external/rattle+/bazel/rules.bzl:1:1: <toplevel>"]),
                 rule("two", stack=["/b/external/a+/d.bzl:1:1: <toplevel>",
                                    "/b/external/rattle+/bazel/rules.bzl:1:1: <toplevel>"])]
        self.assertEqual([(n, proved) for n, proved, _, _ in proofs.built_targets(lines)],
                         [("good", True), ("off", False), ("later", False)])
        self.assertEqual(proofs.built_targets(lines)[0][2:], (["@a//p:x.rt", "@a//:r.rt"], False))
        self.assertTrue(proofs.built_targets([rule("some", unproved=["m"])])[0][3])

    def test_leaves_out_what_needs_a_development_only_module(self):
        gone = "@@[unknown repo 'helper' requested from @@a+]//:helper"
        lines = [rule("@a//:a"),
                 rule("@a//sim:protocol", needs=["@a//:a", gone]), rule("@a//sim:program", needs=["@a//sim:protocol"]),
                 rule("@a//:other", needs=["@@[unknown repo 'nobody' requested from @@a+]//:nobody"]),
                 rule("@a//:tested", needs=["@a//:tested.tests"], with_tests="@a//:tested.tests"),
                 json.dumps({"type": "RULE", "rule": {"name": "@a//:tested.tests", "ruleClass": "_test",
                                                     "ruleInput": [gone]}})]
        self.assertEqual([t[0] for t in proofs.built_targets(lines, {"helper"}, "a")],
                         ["@a//:a", "@a//:other", "@a//:tested"])
        # The target of the module's own name stays, whatever it needs: a library nobody can build doesn't pass.
        self.assertEqual([t[0] for t in proofs.built_targets([rule("@a//:a", needs=[gone])], {"helper"}, "a")],
                         ["@a//:a"])
        # Another module's unknown repository of that name says nothing about this one.
        self.assertEqual(len(proofs.built_targets(lines, {"helper"}, "b")), 5)

    def test_only_a_package_that_wants_a_development_only_module_may_be_missing(self):
        def load(repo, module="a"):
            return ("ERROR: error loading package under directory '': error loading package '@@%s+//bench': Unable to "
                    "find package for @@[unknown repo '%s' requested from @@%s+ (did you mean 'x'?)]//rust:defs.bzl"
                    % (module, repo, module))
        warning = "WARNING: --keep_going specified, ignoring errors. Results may be inaccurate"
        self.assertTrue(proofs.only_dev_broke(load("helper") + "\n" + warning, {"helper"}, "a"))
        for errors in (load("nobody"), load("helper") + "\n" + load("nobody"), load("helper", "b"), warning, "",
                       load("helper") + "\nERROR: /x/BUILD.bazel:1:1: syntax error at 'x'"):
            self.assertFalse(proofs.only_dev_broke(errors, {"helper"}, "a"), errors)
        self.assertFalse(proofs.only_dev_broke(load("helper"), set(), "a"))
        # A dependency's package that loads this module's .bzl file is not this module's to lose.
        theirs = load("helper").replace("package '@@a+//bench'", "package '@@b+//bench'")
        self.assertFalse(proofs.only_dev_broke(theirs, {"helper"}, "a"))

    def test_a_transition_on_a_development_only_module_may_stop_a_file_of_the_modules_own(self):
        wants = "@@[unknown repo 'helper' requested from @@a+ (did you mean 'x'?)]"
        load = ("ERROR: error loading package '@@a+//bench': Unable to find package for %s//rust:defs.bzl" % wants)

        def trace(path="/o/external/a+/bench/levels.bzl", end="Error in transition: invalid transition output "
                  "'%s//rust:flag': no repo visible as @helper" % wants):
            return ('ERROR: Traceback (most recent call last):\n\tFile "%s", line 13, column 33, in <toplevel>\n'
                    "\t\tturn = transition(\n%s" % (path, end))
        progress = "Loading: 10 packages loaded\n    currently loading: @@a+//bench ... (2 packages)"
        self.assertTrue(proofs.only_dev_broke("\n".join((trace(), load, progress)), {"helper"}, "a"))
        # A traceback alone names no package to leave out.
        self.assertFalse(proofs.only_dev_broke(trace(), {"helper"}, "a"))
        for other in (trace(path="/o/external/b+/levels.bzl"),
                      trace(path="/o/external/a+/x.bzl\", line 1\n\tFile \"/o/external/b+/y.bzl"),
                      trace(end="Error in fail: %s" % wants),
                      trace(end="Error in transition: something else"),
                      trace(end="Error in transition: " + wants.replace("helper", "nobody")),
                      trace(end=""),
                      "ERROR: Traceback (most recent call last):"):
            self.assertFalse(proofs.only_dev_broke(other + "\n" + load, {"helper"}, "a"), other)

    def test_reads_which_repositories_are_for_development_only(self):
        text = """bazel_dep(name = "rattle")
        bazel_dep(name = "helper", version = "1", dev_dependency = True)
        bazel_dep(name = "renamed", version = "1", repo_name = "short", dev_dependency = True)
        bazel_dep(name = "both", version = "1")
        bazel_dep(name = "both", version = "1", dev_dependency = True)
        # bazel_dep(name = "comment", dev_dependency = True)
        """
        self.assertEqual(proofs.dev_only(text), {"helper", "short"})

    def test_leaves_out_test_and_example_folders(self):
        lines = [rule("@a//:a"), rule("@a//lib/testing:b"), rule("@a//tests/cases:cases"), rule("@a//x/examples:e"),
                 rule("@a//:tests"), rule("@a//benchmarks/x:x"), rule("@a//conformance:c")]
        self.assertEqual([t[0] for t in proofs.built_targets(lines)], ["@a//:a", "@a//lib/testing:b", "@a//:tests"])

    def test_the_modules_own_target_stays_in_a_benchmarks_folder_and_a_needed_one_is_built(self):
        lines = [rule("@a//benchmarks:a"), rule("@a//conformance:b"), rule("@b//benchmarks:a"),
                 rule("@a//:top", needs=["@a//conformance:helper"]), rule("@a//conformance:helper")]
        self.assertEqual([t[0] for t in proofs.built_targets(lines, name="a")],
                         ["@a//benchmarks:a", "@a//:top", "@a//conformance:helper"])

    def test_keeps_what_a_kept_target_needs_over_several_steps(self):
        alias = json.dumps({"type": "RULE", "rule": {"name": "@a//:via", "ruleClass": "alias",
                                                     "ruleInput": ["@a//testdata:helper"]}})
        lines = [rule("@a//:a", needs=["@a//:via", "@a//:r.rt", "@a//:a.tests"], with_tests="@a//:a.tests"),
                 rule("@a//:a.tests", tags=["manual"]), alias,
                 rule("@a//testdata:helper", proved=False, needs=["@a//tests:deeper"]),
                 rule("@a//tests:deeper", tags=["manual"]), rule("@a//tests:alone", proved=False),
                 rule("@a//:hand", tags=["manual"], needs=["@a//examples:e"]), rule("@a//examples:e")]
        self.assertEqual([(t[0], t[1]) for t in proofs.built_targets(lines)],
                         [("@a//:a", True), ("@a//testdata:helper", False), ("@a//tests:deeper", True)])

    def test_leaves_out_what_rattles_own_rattle_test_made(self):
        ours = ["a/BUILD.bazel:9:12: <toplevel>", "/b/external/rattle+/bazel/rules.bzl:536:13: rattle_test",
                "/b/external/rattle+/bazel/rules.bzl:521:18: _harness"]
        theirs = ["a/BUILD.bazel:3:1: <toplevel>", "/b/external/a+/defs.bzl:2:1: rattle_test"]
        nested = ["/b/external/a+/external/rattle+/bazel/rules.bzl:1:1: rattle_test"]
        lines = [rule("@a//:lib", with_tests="@a//:lib.tests", needs=["@a//:lib.tests"]),
                 rule("@a//:lib.tests", tags=["manual"]),
                 rule("@a//:t_harness", made=ours, proved=False, needs=["@a//:lib.tests"]),
                 rule("@a//:namesake", made=theirs, proved=False), rule("@a//:nested", made=nested),
                 rule("@a//:needed", made=ours), rule("@a//:user", needs=["@a//:needed", "@a//:user.tests"]),
                 rule("@a//:user.tests", tags=["manual"])]
        self.assertEqual([t[0] for t in proofs.built_targets(lines)],
                         ["@a//:lib", "@a//:namesake", "@a//:nested", "@a//:needed", "@a//:user", "@a//:user.tests"])

    def test_a_label_of_the_module_is_a_path_in_it(self):
        self.assertEqual(proofs.source_path("@a//p/q:x.rt", "a"), "p/q/x.rt")
        self.assertEqual(proofs.source_path("@@a+//:src/lib.rt", "a"), "src/lib.rt")
        self.assertIsNone(proofs.source_path("@ab//:x.rt", "a"))


class BazelAnswers(unittest.TestCase):
    def node(self, key, deps=()):
        return {"key": key, "name": key.split("@")[0], "version": key.split("@")[1] if "@" in key else "",
                "dependencies": list(deps)}

    def test_the_graph_names_listed_dependencies_and_what_else_could_run(self):
        rattle = self.node("rattle@_", [self.node("rules_cc@1.0")])
        dep = self.node("dep@1.2")
        module = self.node("a@1.0", [dep, self.node("outside@3.0"), self.node("other@2.0"),
                                     {"key": "rattle@_", "name": "rattle"}, {"key": "rules_cc@1.0", "name": "rules_cc"}])
        with tempfile.TemporaryDirectory() as root:
            for spec, text in (("a/1.0", 'u = use_repo_rule\nu("//:x.bzl", "repo")(name = "x")'),
                               ("dep/1.2", "renamed = use_extension"), ("other/1.0", ""), ("rules_cc/1.0", "")):
                os.makedirs(os.path.join(root, "modules", spec))
                with open(os.path.join(root, "modules", spec, "MODULE.bazel"), "w") as f:
                    f.write(text)
            deps, runs = proofs.graph_answers(self.node("<root>", [module, rattle]), "a", proofs.registry_modules(root))
        self.assertEqual(deps, {"dep": "1.2"})
        self.assertEqual(runs, ["a@1.0: MODULE.bazel uses an extension or a repository rule",
                                "dep@1.2: MODULE.bazel uses an extension or a repository rule",
                                "depends on other@2.0, which is not in this registry",
                                "depends on outside@3.0, which is not in this registry"])
        with self.assertRaisesRegex(RuntimeError, "no a in it"):
            proofs.graph_answers(self.node("<root>", [rattle]), "a", {})

    def test_the_rules_say_what_is_taken_for_granted_however_it_is_spelled(self):
        def line(name, cls="_library", stack=("/b/external/rattle+/bazel/rules.bzl:343:16: <toplevel>",), **values):
            attributes = [{"name": k, ("stringListValue" if isinstance(v, list) else "stringValue"): v}
                          for k, v in values.items()]
            return json.dumps({"type": "RULE", "rule": {"name": name, "ruleClass": cls, "attribute": attributes,
                                                       "definitionStack": list(stack)}})

        takes, runs = proofs.rule_answers([
            line("@a//:plain", logic="@rattle//bazel:checked_logic", axioms=[], unproved=[]),
            line("@a//:odd", axioms=["Prim.Axiom.lem"], logic="@a//:mine"),
            line("@@dep+//:part", unproved=["m"]),
            line("@a//:files", "filegroup", ()), line("@a//:g", "genrule", ()),
            line("@a//:own", "_library", ("/b/external/a+/defs.bzl:1:1: <toplevel>",)),
            line("@a//:alias", "alias", ("/b/external/a+/defs.bzl:1:1: <toplevel>",)),
            line("@a//:logic", "rattle_logic", ("/b/external/rattle+/bazel/proofs.bzl:9:1: <toplevel>",)),
            line("@a//:plain.tests", unproved=["tests"], axioms=["x.y"]),
            # A `select` leaves `logic` without a value; a foreign program's axioms are on a rule no user's build needs.
            line("@@two+//:picked", logic=None), line("@@three+//:prog", "_conditional_binary", axioms=["p::*"]),
            line("@@four+//a b:x", "filegroup", ()), line("@@five+//:x(1)", "filegroup", ())],
            {"@a//:plain", "@a//:odd", "@@dep+//:part", "@@two+//:picked"})
        self.assertEqual(takes, {"a": {"hatch-axioms", "hatch-logic"}, "dep": {"hatch-unproved"},
                                 "two": {"hatch-logic"}, "three": {"hatch-axioms"}})
        self.assertEqual(runs, {"a": {"the rule genrule", "the rule _library", "the rule alias"},
                                "four": {"an unusual package or target name"},
                                "five": {"an unusual package or target name"}})


class Network(unittest.TestCase):
    OPEN_THEN_CLOSED = {"curl": [0, 7], "getent": [0, 2], "server": ["41", "41"]}

    def close(self, **changes):
        answers = {k: list(v) for k, v in dict(self.OPEN_THEN_CLOSED, **changes).items()}
        ran = []

        def fake(command, **_):
            ran.append(command)
            tool = next((t for t in ("curl", "getent") if t in command), None)
            return subprocess.CompletedProcess(command, answers[tool].pop(0) if tool else 0, stdout="192.0.2.7")

        def server(*words, **_):
            return 0, answers["server"].pop(0), ""

        with mock.patch.object(proofs.subprocess, "run", fake), mock.patch.object(proofs, "bazel", server), \
                mock.patch.object(proofs.os.path, "exists", lambda path: True), \
                mock.patch("sys.stdout", new_callable=io.StringIO) as said:
            proofs.close_network("/w", "/s", "builder")
        return ran, said.getvalue()

    def test_both_firewalls_and_the_resolver_sockets_and_says_what_it_saw(self):
        ran, said = self.close()
        rules = [c for c in ran if c[2] in ("iptables", "ip6tables")]
        self.assertEqual([c[2] for c in rules], ["iptables"] * 3 + ["ip6tables"] * 3)
        self.assertTrue(all("builder" in c and "REJECT" in c for c in rules))
        self.assertEqual([c[-1] for c in ran if "setfacl" in c], list(proofs.RESOLVER_SOCKETS))
        self.assertIn("%s:443:192.0.2.7" % proofs.PROBE, [c for c in ran if "curl" in c][-1])
        self.assertEqual(said.count("network: builder "), 3)

    def test_stops_when_one_of_the_three_is_not_so(self):
        for changes in ({"curl": [6]}, {"curl": [0, 0]}, {"getent": [2]}, {"getent": [0, 0]},
                        {"server": ["41", "99"]}, {"server": [""]}):
            with self.assertRaises(RuntimeError, msg=changes):
                self.close(**changes)


class Project(unittest.TestCase):
    def test_depends_on_the_version_through_the_checkout_and_is_read_only_to_others(self):
        with tempfile.TemporaryDirectory() as top:
            work = os.path.join(top, "w")
            settings = proofs.project(work, top, "/t", "a", "1.1.0", "/c")
            self.assertIn('bazel_dep(name = "a", version = "1.1.0")', read(os.path.join(work, "MODULE.bazel")))
            self.assertIn("common --registry=file://%s\n" % top, read(settings))
            self.assertNotEqual(os.path.dirname(settings), work)
            for path in (work, settings, os.path.join(work, "MODULE.bazel")):
                self.assertEqual(os.stat(path).st_mode & 0o022, 0, path)

    def test_refuses_a_name_that_is_not_one(self):
        for spec in ('a")\nx@1', "a@1\n", "../a@1", "a@", "@1"):
            with self.assertRaises(ValueError, msg=spec):
                proofs.run(spec, "/nowhere", "/t", "/w")


class Why(unittest.TestCase):
    def test_keeps_the_errors_that_the_end_of_the_output_would_drop(self):
        out = proofs.why("ERROR: //:a failed\n" + "[1 / 2] ...\n" * 100 + "::add-mask::x")
        self.assertIn("| ERROR: //:a failed", out)
        self.assertTrue(all(line.startswith("| ") for line in out.split("\n")))


def completed(label, success=True):
    return json.dumps({"id": {"targetCompleted": {"label": label}}, "completed": {"success": True} if success else {}})


def step(label, code=1, spawn="NON_ZERO_EXIT"):
    return json.dumps({"id": {"actionCompleted": {"label": label}},
                       "action": {"exitCode": code, "failureDetail": {"spawn": {"code": spawn}}}})


class Unbuilt(unittest.TestCase):
    ASKED = ["@a//nn:nn", "@a//boros:boros", "@a//above:above"]

    def test_the_one_that_failed_the_one_that_needs_it_and_the_good_one_beside(self):
        events = ["half a li", completed("@@a+//boros:boros"), step("@@a+//nn:nn"),
                  completed("@@a+//nn:nn", False), completed("@@a+//above:above", False)]
        left = proofs.unbuilt(events, "a", self.ASKED)
        self.assertEqual(left, {"built": 1, "failed": ["//nn:nn"], "stopped": [], "blocked": ["//above:above"],
                                "unreported": []})
        self.assertEqual(proofs.judge(1, "ERROR", left), ("failed", proofs.FAILED))

    START = "failed: at least one target of this version didn't build with this registry's pinned compiler. "

    def note(self, named, events, asked=("@a//:a", "@a//nn:nn")):
        return proofs.failed_note("a", named, asked, proofs.unbuilt(events, "a", asked))

    def test_a_failed_row_says_what_came_of_the_target_with_the_modules_name(self):
        about = self.START + "Its target of the same name, //:a, "
        for events, says in (
                ([completed("@@a+//:a"), step("@@a+//nn:nn")], "built."),
                ([step("@@a+//:a")], "didn't build."),
                ([step("@@a+//nn:nn"), completed("@@a+//:a", False)],
                 "wasn't built, because something that it needs didn't build."),
                ([step("@@a+//:a", 137)], "was stopped from outside, so nothing is known about it.")):
            self.assertEqual(self.note(["//:a"], events), about + says)

    def test_a_target_that_the_events_say_nothing_about_is_not_known_and_not_blocked(self):
        events = [step("@@a+//nn:nn"), json.dumps({"id": {"targetCompleted": {"label": "@@a+//:a"}}, "aborted": {}})]
        for events in (events, events[:1], []):
            left = proofs.unbuilt(events, "a", ["@a//:a", "@a//nn:nn"])
            self.assertEqual((left["blocked"], "//:a" in left["unreported"]), ([], True))
            self.assertEqual(self.note(["//:a"], events),
                             self.START + "It is not known whether its target of the same name, //:a, was built.")

    def test_a_target_of_that_name_that_the_build_did_not_ask_for_is_not_known(self):
        self.assertEqual(self.note(["//testdata:a"], [step("@@a+//nn:nn")]),
                         self.START + "It is not known whether its target of the same name, //testdata:a, was built.")

    def test_says_what_came_of_each_target_of_that_name(self):
        self.assertEqual(self.note(["//:a", "//a:a"], [completed("@@a+//:a"), step("@@a+//a:a")],
                                   asked=("@a//:a", "@a//a:a")),
                         self.START + "Its target of the same name, //:a, built. "
                         "Its target of the same name, //a:a, didn't build.")

    def test_a_module_without_a_target_of_its_name_says_it_may_be_fine(self):
        self.assertEqual(self.note([], [step("@@a+//nn:nn")]), proofs.FAILED)

    def test_the_targets_of_the_modules_name_are_its_own_rules_in_any_package(self):
        def rule(name):
            return json.dumps({"type": "RULE", "rule": {"name": name, "ruleClass": "genrule"}})

        lines = [rule("@a//:a"), rule("@@a+//tools/x:a"), rule("@a//a:b"), rule("@@b+//:a"),
                 json.dumps({"type": "SOURCE_FILE", "sourceFile": {"name": "@a//src:a"}})]
        self.assertEqual(proofs.named_targets(lines, "a"), ["//:a", "//tools/x:a"])

    def test_a_dependency_is_named_with_its_module_and_rattles_library_is_not(self):
        left = proofs.unbuilt([step("@@b+//x:x"), step("@@rattle+//library/std:std")], "a", self.ASKED)
        self.assertEqual(left["failed"], ["b//x:x"])
        left = proofs.unbuilt([step("@@rattle+//library/std:std")], "a", self.ASKED)
        self.assertEqual(proofs.judge(1, "ERROR", left)[0], "no-result")

    def test_a_time_limit_or_a_killed_step_is_no_failure(self):
        for event in (step("@@a+//nn:nn", 137), step("@@a+//nn:nn", 1, "TIMEOUT"),
                      step("@@a+//nn:nn", 1, "OUT_OF_MEMORY")):
            left = proofs.unbuilt([event], "a", self.ASKED)
            self.assertEqual((left["failed"], left["stopped"]), ([], ["//nn:nn"]))
            self.assertEqual(proofs.judge(1, "ERROR", left)[0], "no-result")
        self.assertEqual(proofs.judge(None, "no end after 80 minutes", {}),
                         ("no-result", "no result: no end after 80 minutes. This says nothing about the version."))

    def test_only_a_build_step_of_its_own_makes_a_failure(self):
        for code, left in ((37, {"failed": ["//nn:nn"]}), (33, {}), (1, {}), (7, {})):
            self.assertEqual(proofs.judge(code, "ERROR: x", left)[0], "no-result", code)

    def test_a_third_partys_name_prints_as_plain_characters(self):
        self.assertEqual(proofs.shown("@@a+//p:x::y\n$z", "a"), "//p:x::y??z")


class Merge(unittest.TestCase):
    def row(self, folder, module, result, **more):
        put(folder, module + ".json", {"module": module, "version": "1", "result": result, "integrity": "i",
                                       "compiler": "c", "date": "d", "log": "from the log", "run": "u", **more})

    def test_a_failure_and_a_version_that_runs_code_wait_until_somebody_has_looked(self):
        with tempfile.TemporaryDirectory() as top:
            folder, into = os.path.join(top, "rows"), os.path.join(top, "proofs.json")
            os.makedirs(folder)
            self.row(folder, "good", "proved")
            self.row(folder, "bad", "failed")
            self.row(folder, "runs", "proved", look=["build-genrule"])
            self.assertEqual(proofs.merge(into, folder)[:2], (["good@1"], ["bad@1", "runs@1"]))
            entries = json.loads(read(into))["results"]
            self.assertEqual(sorted(entries), ["good"])
            self.assertNotIn("log", entries["good"]["1"])
            proofs.merge(into, folder, looked=["bad@1", "runs@1"])
            entries = json.loads(read(into))["results"]
            self.assertEqual(entries["bad"]["1"]["result"], "not-with-this-compiler")
            self.assertEqual(entries["bad"]["1"]["note"], proofs.FAILED)
            self.assertEqual(entries["runs"]["1"]["result"], "proved")
            self.assertEqual(entries["runs"]["1"]["look"], ["build-genrule"])

    def test_the_names_are_said_and_a_row_without_a_result_is_never_entered(self):
        with tempfile.TemporaryDirectory() as top:
            folder, into = os.path.join(top, "rows"), os.path.join(top, "proofs.json")
            os.makedirs(folder)
            self.row(folder, "bad", "failed", note=proofs.FAILED, targets=3, built_targets=1,
                     failed_targets=["//nn:nn"], blocked_targets=["//above:above"])
            self.row(folder, "slow", "no-result", note="no result: no end after 80 minutes.", targets=3)
            kept, held, told = proofs.merge(into, folder, looked=["bad@1", "slow@1"])
            self.assertEqual((kept, held), (["bad@1"], []))
            self.assertEqual(told, [
                "bad@1: " + proofs.FAILED + " 1 of 3 targets built. Failed to build: //nn:nn. "
                "Not built because something they need didn't build: //above:above.",
                "slow@1: no result: no end after 80 minutes."])
            entries = json.loads(read(into))["results"]
            self.assertEqual(sorted(entries), ["bad"])
            self.assertEqual(entries["bad"]["1"]["failed_targets"], ["//nn:nn"])


if __name__ == "__main__":
    unittest.main()
