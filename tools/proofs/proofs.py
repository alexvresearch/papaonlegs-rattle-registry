#!/usr/bin/env python3
"""Build every listed version with its proofs on, one at a time, and keep what came of it.

    proofs.py plan --results FILE [--limit N] [--turn N] [--only NAME@VERSION ...] [--all]
    proofs.py run NAME@VERSION --root REGISTRY --toolchain DIR --work DIR --out FILE [--disk-cache DIR]
    proofs.py selftest --toolchain DIR --work DIR [--disk-cache DIR]
    proofs.py merge --into FILE --from DIR [--looked NAME@VERSION ...]

In the compiler, building a target proves it, unless the target says `proved = False` or `proves_on_build = False`. So
a run is a plain build of a version's libraries and programs, from a small project that depends on it through this
registry. Only targets made by Rattle's own rules count, and only the contracts in the sources of those that the build
proved. `run` handles third-party code: the workflow gives it no token and no right to write, and one machine for one
version. `selftest` checks against targets of our own that the query and the build say what this file takes them to say.

Two kinds of row are **not** written into the results by themselves: a version that does not build (it may be our
fault), and one that brings code that runs while it is loaded or built. Somebody looks first; `--looked` then enters
them, a build that failed as not building with our compiler. A row is `failed` only when a build step of the version
failed by itself, and it names the targets. Everything else that ends badly, a time limit among them, is `no-result`,
which is never written.
"""
import argparse
import base64
import datetime
import glob
import hashlib
import io
import json
import os
import posixpath
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

COMPILER = "3237c1496bb7566637d2bacf51c67d8c984d4e56"
# A host that the builds fetch from anyway: `close_network` tries it before and after.
PROBE = "bcr.bazel.build"
RESOLVER_SOCKETS = ("/run/systemd/resolve/io.systemd.Resolve", "/run/dbus/system_bus_socket")
NAME = re.compile(r"[a-z]([a-z0-9._-]*[a-z0-9])?\Z")
VERSION = re.compile(r"[A-Za-z0-9._+-]+\Z")
CONTRACT = re.compile(rb"\b(ensures|requires)\b")
MARK = re.compile(rb"#!\[\s*(total|never_panics|never_overflows)\b")
# Comments, strings and characters, where the words above mean nothing.
TEXT = re.compile(rb'''//[^\n]*|/\*.*?\*/|\bb?r(#*)".*?"\1|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\\n])\'''', re.DOTALL)
# A target counts only if Rattle's own rules file, in the toolchain's repository, is where its rule is defined.
RATTLE_RULES = re.compile(r"/(?:(?!/external/).)*/external/rattle\+/bazel/rules\.bzl:\d+:\d+: <toplevel>\Z")
# A step of the macros that made a target, when it is Rattle's own `rattle_test`: another macro may have that name.
RATTLE_TEST = re.compile(RATTLE_RULES.pattern.replace("<toplevel>", "rattle_test"))
CAPABILITIES = ("unsafe", "dialect")
MAX_ARCHIVE = 64 << 20
BUILD_TIME = 80 * 60
# What a failed row says, here and wherever it is shown. The second sentence is replaced where the build says more.
MAY_BE_FINE = "The listed library itself may be fine."
FAILED = "failed: at least one target of this version didn't build with this registry's pinned compiler. " + MAY_BE_FINE
# A build step that ended like this was stopped from outside, which says nothing about the code.
STOPPED_CODES = (137, 143)
STOPPED = ("TIMEOUT", "OUT_OF_MEMORY")
NO_TARGETS = "no library or program of Rattle's rules found"


def read_json(path, default=None):
    try:
        with open(path, "rb") as f:
            return json.load(f)
    except FileNotFoundError:
        if default is None:
            raise
        return default


def listed(root):
    """(name, version, integrity) of every listed version that is not yanked."""
    out = []
    for name in sorted(os.listdir(os.path.join(root, "modules"))):
        metadata = read_json(os.path.join(root, "modules", name, "metadata.json"), {})
        yanked = metadata.get("yanked_versions") or {}
        for version in metadata.get("versions") or []:
            if version in yanked or not (NAME.match(name) and VERSION.match(version)):
                continue
            source = read_json(os.path.join(root, "modules", name, version, "source.json"))
            out.append((name, version, source["integrity"]))
    return out


def due(results, name, version, integrity):
    """Is there nothing yet about these bytes and this compiler?"""
    old = ((results.get("results") or {}).get(name) or {}).get(version)
    return not old or old.get("integrity") != integrity or old.get("compiler") != COMPILER


def plan(root, results, limit, only=(), everything=False, turn=0):
    """The versions of this run. `turn` moves the start along, so that the versions which wait for a look, and so
    stay due, never keep the others from being reached."""
    versions = [("%s@%s" % (name, version), name, version, integrity) for name, version, integrity in listed(root)]
    if only:
        unknown = sorted(set(only) - {v[0] for v in versions})
        if unknown:
            raise ValueError("not a listed version: %s" % " ".join(unknown))
        return [v[0] for v in versions if v[0] in only][:limit]
    out = [spec for spec, name, version, integrity in versions
           if everything or due(results, name, version, integrity)]
    if len(out) > limit:
        start = (turn * limit) % len(out)
        out = out[start:] + out[:start]
    return out[:limit]


def findings(root, name, version):
    """The kinds of thing that the scan found in a version and that the allowlist accepts."""
    entries = read_json(os.path.join(root, "security", "allowlist.json"), {}).get("entries", [])
    return {str(e.get("finding", "")).split(":")[0] for e in entries
            if e.get("module") == name and e.get("version") == version}


def assumptions(root, name, version):
    """What a proof of this version takes for granted."""
    found = {kind for kind in findings(root, name, version) if kind.startswith("hatch-")}
    caps = read_json(os.path.join(root, "security", "capabilities.json"), {})
    found.update(c for c in (caps.get(name) or {}).get(version, []) if c in CAPABILITIES)
    return sorted(found)


def runs_code(root, name, version):
    """What could run while the version is loaded or built. Its own MODULE.bazel overrides are ignored by Bazel."""
    return sorted(kind for kind in findings(root, name, version)
                  if kind.startswith("build-") and kind != "build-local-path")


def version_order(version):
    release, _, early = version.partition("-")

    def parts(text):
        return [(0, int(p), "") if p.isdigit() else (1, 0, p) for p in text.split(".")]

    return parts(release), not early, parts(early) if early else []


def named_deps(module_bazel):
    text = re.sub(r"#[^\n]*", "", module_bazel)
    for call in re.findall(r"\bbazel_dep\s*\(([^)]*)\)", text):
        name = re.search(r'\bname\s*=\s*"([^"]+)"', call)
        version = re.search(r'\bversion\s*=\s*"([^"]+)"', call)
        if name and version and not re.search(r"\bdev_dependency\s*=\s*True\b", call):
            yield name.group(1), version.group(1)


def dependencies(root, name, version):
    """{module: version} of what a build of this version takes from this registry: the highest that anything names."""
    best, seen, todo = {}, set(), [(name, version)]
    while todo:
        module, at = todo.pop()
        with open(os.path.join(root, "modules", module, at, "MODULE.bazel"), encoding="utf-8") as f:
            text = f.read()
        for dep in named_deps(text):
            if dep[0] == name and version_order(dep[1]) > version_order(version):
                raise ValueError("%s@%s builds on a newer version of itself: %s" % (name, version, dep[1]))
            if dep in seen or not (NAME.match(dep[0]) and VERSION.match(dep[1])) or not os.path.isfile(
                    os.path.join(root, "modules", dep[0], dep[1], "MODULE.bazel")):
                continue
            seen.add(dep)
            todo.append(dep)
            if dep[0] not in best or version_order(dep[1]) > version_order(best[dep[0]]):
                best[dep[0]] = dep[1]
    best.pop(name, None)
    return best


def fetch(url):
    request = urllib.request.Request(url, headers={"User-Agent": "rattle-registry-proofs/1"})
    with urllib.request.urlopen(request, timeout=120) as response:
        data = response.read(MAX_ARCHIVE + 1)
    if len(data) > MAX_ARCHIVE:
        raise ValueError("archive larger than %d bytes" % MAX_ARCHIVE)
    return data


def count(texts):
    """(contract clauses, crate marks) in Rattle source texts. Comments and strings are left out. The texts are the
    files that a proved target lists, so a contract in one that no module takes in is counted too; that is rare."""
    contracts, marks = 0, set()
    for source in texts:
        text = TEXT.sub(b" ", source)
        contracts += len(CONTRACT.findall(text))
        marks.update(m.decode() for m in MARK.findall(text))
    return contracts, sorted(marks)


def claims(archive, prefix, paths):
    """`count` over the archive's `.rt` files at `paths`, the sources of what was proved. Rust-dialect files carry
    no contracts."""
    texts = []
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:*") as tar:
        for member in tar:
            path = posixpath.normpath(member.name)
            if prefix:
                if not path.startswith(prefix.rstrip("/") + "/"):
                    continue
                path = path[len(prefix.rstrip("/")) + 1:]
            if path in paths and path.endswith(".rt") and member.isfile() and member.size < MAX_ARCHIVE:
                texts.append(tar.extractfile(member).read())
    return count(texts)


def source_path(label, name):
    """The path in the module of a source file's label, or None for another repository's file."""
    found = re.match(r"@@?%s\+?//([^:]*):(.+)\Z" % re.escape(name), label)
    return posixpath.join(found.group(1), found.group(2)) if found else None


# A target in one of these folders, like a hand-run one, may need what a user of the module never gets, so by itself
# it says nothing about what they build.
# Folders whose targets are not asked for. A row names what `benchmarks` and `conformance` cost it (`left_out`); the
# target with the module's own name stays even there.
TESTS_AND_EXAMPLES = {"tests", "test", "testdata", "examples", "benches"}
LEFT_OUT = TESTS_AND_EXAMPLES | {"benchmarks", "conformance"}
BY_FOLDER = "benchmarks or conformance folder"
BY_NEED = "needs a development-only module"
BY_LOAD = "its package didn't load without a development-only module"


def dev_only(module_bazel):
    """The names under which a module declares what only its own development needs. A user of it gets none of these."""
    text = re.sub(r"#[^\n]*", "", module_bazel)
    only, also = set(), set()
    for call in re.findall(r"\bbazel_dep\s*\(([^)]*)\)", text):
        name = re.search(r'\bname\s*=\s*"([^"]+)"', call)
        if name:
            renamed = re.search(r'\brepo_name\s*=\s*"([^"]+)"', call)
            dev = re.search(r"\bdev_dependency\s*=\s*True\b", call)
            (only if dev else also).add((renamed or name).group(1))
    return only - also


def out_of_reach(needs, tests, dev, name):
    """The rules of the module `name` that need, over any number of rules, something from one of the repositories `dev`.
    Bazel's query shows such an input as an unknown repository that the module asked for."""
    unknown = re.compile(r"\[unknown repo '([^' ]+)' requested from @@?%s\+" % re.escape(name or ""))
    lost = set()
    while True:
        # A crate names its own test build as an input, which may well need what only development has.
        more = {rule for rule, inputs in needs.items() if rule not in lost and any(
            label in lost or any(repo in dev for repo in unknown.findall(label))
            for label in inputs if label != tests.get(rule))}
        if not more:
            return lost
        lost |= more


def only_dev_broke(errors, dev, name):
    """Whether every error in `errors`, Bazel's answer to a query, comes from the module `name` wanting one of the
    repositories `dev`: a package of it that doesn't load, or a transition in a .bzl file of it. No user of the module
    can load such a package. At least one package has to be named, so that a row can say what it left out."""
    unknown = r"\[unknown repo '([^' ]+)' requested from @@?%s\+" % re.escape(name or "")

    def wants_dev(line):
        repos = set(re.findall(unknown, line))
        return bool(repos) and repos <= dev

    def package(report):
        packages = re.findall(r"error loading package '([^']*)'", report[0])
        return (report[0].startswith("ERROR: error loading package ") and wants_dev(report[0])
                and bool(packages) and all(p.startswith("@@%s+//" % name) for p in packages))

    def transition(report):
        files = [line for line in report if line.startswith("\tFile ")]
        ends = [line for line in report if line.startswith("Error")]
        return (report[0] == "ERROR: Traceback (most recent call last):"
                and bool(files) and all("/external/%s+/" % name in line for line in files)
                and len(ends) == 1 and ends[0].startswith("Error in transition: ") and wants_dev(ends[0]))

    # A traceback goes on over lines that start with a tab, and says on a line of its own what went wrong.
    said = []
    for line in errors.split("\n"):
        if line.startswith("ERROR:"):
            said.append([line])
        elif said and line.startswith(("\t", "Error")):
            said[-1].append(line)
    return any(map(package, said)) and all(package(report) or transition(report) for report in said)


def built_targets(lines, dev=frozenset(), name=None, folders_out=LEFT_OUT):
    """(label, proved, source labels, partly) of the libraries and programs that Rattle's own rules made, from a query's
    `streamed_jsonproto` lines over every rule of the module. Hand-run targets (tests and editing helpers), the programs
    of `rattle_test` and those in the folders `folders_out` are left out, unless a kept one needs them, over any number
    of rules: what is built for a target counts with it. `partly`: the target leaves modules out of its proof.
    A target of the module `name` that needs one of the development-only repositories `dev` is left out too: no user
    can build it. The target with the module's own name stays, so that a library nobody can build doesn't pass."""
    out, needs, tests, kept = [], {}, {}, []
    for line in lines:
        item = json.loads(line)
        rule = item.get("rule") or {}
        if item.get("type") != "RULE":
            continue
        needs[rule["name"]] = rule.get("ruleInput", [])
        stack = rule.get("definitionStack") or []
        if rule.get("ruleClass") not in ("_library", "_binary") or len(stack) != 1 or not RATTLE_RULES.match(stack[0]):
            continue
        attributes = {a["name"]: a for a in rule.get("attribute", [])}
        folders = rule["name"].partition("//")[2].partition(":")[0].split("/")
        tests[rule["name"]] = attributes.get("with_tests", {}).get("stringValue")
        out_here = folders_out.intersection(folders)
        if rule["name"].startswith("@%s//" % name) and rule["name"].rpartition(":")[2] == name:
            out_here -= {"benchmarks", "conformance"}
        if ("manual" not in attributes.get("tags", {}).get("stringListValue", []) and not out_here
                and not any(RATTLE_TEST.match(step) for step in rule.get("instantiationStack", []))):
            kept.append(rule["name"])
        proved = all(attributes.get(a, {}).get("booleanValue") is True for a in ("proved", "proves_on_build"))
        sources = list(attributes.get("srcs", {}).get("stringListValue", []))
        if attributes.get("root", {}).get("stringValue"):
            sources.append(attributes["root"]["stringValue"])
        partly = bool(attributes.get("unproved", {}).get("stringListValue"))
        out.append((rule["name"], proved, sources, partly))
    reached = set(kept)
    while kept:
        above = kept.pop()
        for label in needs.get(above, []):
            # A crate names its own test build as an input; that one isn't built for a user.
            if label not in reached and label != tests.get(above):
                reached.add(label)
                kept.append(label)
    lost = out_of_reach(needs, tests, dev, name) if dev else set()
    return [t for t in out if t[0] in reached and (t[0] not in lost or t[0].rpartition(":")[2] == name)]


def named_targets(lines, name):
    """`//package:target` of every rule of the module's own that has the module's name, whoever made the rule and
    whether or not the build asks for it, from the query over every rule of the module."""
    out = set()
    for line in lines:
        item = json.loads(line)
        if item.get("type") == "RULE":
            label = shown(item["rule"]["name"], name)
            if label.startswith("//") and label.rpartition(":")[2] == name:
                out.add(label)
    return sorted(out)


def project(work, root, toolchain, name, version, disk_cache=None, local=None, beside=None):
    """A project that depends on the one version, through this checkout as its registry (or on the folder `local`).
    `beside` has more folders, by module name, that stand for dependencies of it. Returns its Bazel settings file.
    Project and settings are ours, and the build's user can only read them."""
    os.makedirs(work)
    with open(os.path.join(work, "MODULE.bazel"), "w") as f:
        f.write('module(name = "proof_consumer")\n\n')
        if local:
            f.write('bazel_dep(name = "%s")\nlocal_path_override(\n    module_name = "%s",\n    path = %s,\n)\n\n'
                    % (name, name, json.dumps(os.path.abspath(local))))
        else:
            f.write('bazel_dep(name = "%s", version = "%s")\n\n' % (name, version))
        for other, folder in (beside or {}).items():
            f.write('local_path_override(\n    module_name = "%s",\n    path = %s,\n)\n\n'
                    % (other, json.dumps(os.path.abspath(folder))))
        f.write('bazel_dep(name = "rattle")\nlocal_path_override(\n    module_name = "rattle",\n    path = %s,\n)\n'
                % json.dumps(os.path.abspath(toolchain)))
    open(os.path.join(work, "BUILD.bazel"), "w").close()
    settings = os.path.abspath(work) + ".bazelrc"
    with open(settings, "w") as f:
        f.write("common --registry=file://%s\ncommon --registry=https://bcr.bazel.build\n" % os.path.abspath(root))
        # No lock file and no links: the project folder stays as we wrote it.
        f.write("common --lockfile_mode=off\nbuild --symlink_prefix=/\n")
        # Only Bazel's linux-sandbox enforces this, which these machines don't run: see `close_network`.
        f.write("build --sandbox_default_allow_network=false\n")
        if disk_cache:
            f.write("build --disk_cache=%s\n" % os.path.abspath(disk_cache))
    os.chmod(work, 0o755)
    for path in (os.path.join(work, "MODULE.bazel"), os.path.join(work, "BUILD.bazel"), settings):
        os.chmod(path, 0o644)
    return settings


def bazel(work, settings, *words, timeout=BUILD_TIME, user=None):
    # The build handles third-party files, so the workflow runs it as a user with no rights over this one.
    command = (["sudo", "-n", "-H", "-u", user, "--"] if user else []) + [
        "bazel", "--nosystem_rc", "--nohome_rc", "--noworkspace_rc", "--bazelrc=" + settings, *words]
    try:
        p = subprocess.run(command, cwd=work, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None, "", "no end after %d minutes" % (timeout // 60)
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")


def tail(text, lines):
    # The "| " keeps a line of a third party's from being read by GitHub as a command.
    return "\n".join("| " + line for line in text.rstrip().split("\n")[-lines:])


def why(errors):
    """What somebody needs to see first: what Bazel and the compiler call an error, then how it ended."""
    named = [line for line in errors.split("\n") if line.startswith(("ERROR:", "error"))][:20]
    return tail("\n".join(named), 20) + "\n| ...\n" + tail(errors, 20)


# Rules of Bazel's own that run nothing.
INERT = {"filegroup", "alias", "config_setting", "constraint_setting", "constraint_value", "platform", "test_suite"}
# A rule of Rattle's own, in whichever of its files, and the logic its targets are checked in unless they say another.
RATTLE_BZL = re.compile(RATTLE_RULES.pattern.replace("rules\\.bzl", "[^:]+\\.bzl"))
DEFAULT_LOGIC = ("@rattle//bazel:checked_logic", "@@rattle+//bazel:checked_logic")
# A package or target name of the plain kind. Bazel allows many more characters; a person looks at those.
PLAIN_NAME = re.compile(r"[A-Za-z0-9_./+=,@~-]*")


def registry_modules(root):
    """{(module, version): the MODULE.bazel that Bazel takes for it from this registry}."""
    found = glob.glob(os.path.join(glob.escape(root), "modules", "*", "*", "MODULE.bazel"))
    return {tuple(path.split(os.sep)[-3:-1]): path for path in found}


def named_in_module(path, spec):
    """[what a person should hear] about the MODULE.bazel at `path`, the one of `spec`. Bazel's graph leaves out an
    extension that nothing is taken from, though its code can run. A MODULE.bazel loads nothing, so it can't use one
    without writing one of these names, under whatever name it calls it then."""
    with open(path, "rb") as f:
        used = re.search(rb"use_extension|use_repo_rule", f.read())
    return ["%s: MODULE.bazel uses an extension or a repository rule" % spec] if used else []


def graph_answers(graph, name, ours):
    """(listed dependencies as {name: version}, what could run) from Bazel's resolved module graph of a project that
    depends on the module `name` and on rattle. What rattle brings by itself is not the module's doing. `ours` is as
    `registry_modules` gives it: a name alone doesn't say that Bazel took the version from this registry."""
    nodes = {}

    def walk(node):
        seen = nodes.setdefault(node["key"], {"name": node["name"], "version": node.get("version", ""), "deps": set()})
        for below in node.get("dependencies", []) + node.get("indirectDependencies", []) + node.get("cycles", []):
            seen["deps"].add(below["key"])
            walk(below)

    walk(graph)
    if not any(node["name"] == name for node in nodes.values()):
        raise RuntimeError("Bazel's graph has no %s in it" % name)
    brought, todo = set(), [k for k, n in nodes.items() if n["name"] == "rattle"]
    while todo:
        key = todo.pop()
        if key not in brought:
            brought.add(key)
            todo.extend(nodes[key]["deps"])
    deps, runs = {}, []
    for key, node in sorted(nodes.items()):
        if key in brought or key == graph["key"]:
            continue
        at = (node["name"], node["version"])
        if at not in ours:
            runs.append("depends on %s@%s, which is not in this registry" % at)
            continue
        if node["name"] != name:
            deps[node["name"]] = node["version"]
        runs.extend(named_in_module(ours[at], "%s@%s" % at))
    return deps, runs


def rule_answers(lines, built):
    """(assumptions, what could run) by repository name, from the query over every rule of the module and of the listed
    modules it needs: what Bazel says the targets in `built` take for granted, however their BUILD files spell it, and
    every rule that isn't Rattle's or idle, built or not."""
    takes, runs = {}, {}
    for line in lines:
        item = json.loads(line)
        if item.get("type") != "RULE":
            continue
        rule = item["rule"]
        repo = re.match(r"@@?([^/+]*)", rule["name"]).group(1)
        package, _, target = rule["name"].partition("//")[2].partition(":")
        if not (PLAIN_NAME.fullmatch(package) and PLAIN_NAME.fullmatch(target)):
            runs.setdefault(repo, set()).add("an unusual package or target name")
        stack = rule.get("definitionStack", [])
        if not (len(stack) == 1 and RATTLE_BZL.match(stack[0])):
            if stack or rule["ruleClass"] not in INERT:
                runs.setdefault(repo, set()).add("the rule %s" % rule["ruleClass"])
            continue
        # A test build leaves test modules unproved, which is nothing a user takes on. A program that calls foreign code
        # has its foreign `axioms` on the rule that makes its verdict, and nowhere else.
        if rule["name"] not in built and rule["ruleClass"] != "_conditional_binary":
            continue
        attributes = {a["name"]: a for a in rule.get("attribute", [])}
        found = takes.setdefault(repo, set())
        if attributes.get("axioms", {}).get("stringListValue"):
            found.add("hatch-axioms")
        # A `logic` that a `select` picks comes without a value, so only the default itself counts as the default.
        if "logic" in attributes and attributes["logic"].get("stringValue") not in DEFAULT_LOGIC:
            found.add("hatch-logic")
        if attributes.get("unproved", {}).get("stringListValue"):
            found.add("hatch-unproved")
    return takes, runs


def close_network(work, settings, user):
    """From here on `user` can reach no address outside this machine and look up no name, and still talks to its own
    Bazel server over the loopback. Each of the three is tried, printed for the run's log, and stops the job if not so."""
    def as_user(*words):
        return subprocess.run(["sudo", "-n", "-H", "-u", user, "--", *words], stdout=subprocess.PIPE, text=True)

    def reaches(*words):
        return as_user("curl", "-q", "-sS", "-o", "/dev/null", "--max-time", "20", "-w", "%{remote_ip}", *words,
                       "https://" + PROBE + "/")

    def server():
        code, said, errors = bazel(work, settings, "info", "server_pid", timeout=600, user=user)
        if code != 0 or not said.strip():
            raise RuntimeError("the build's user doesn't reach its Bazel server:\n" + tail(errors, 20))
        return said.strip()

    # Each is tried with the network open first: without that, a failure afterwards would say nothing.
    before, found, pid = reaches(), as_user("getent", "ahosts", PROBE), server()
    if before.returncode != 0 or not before.stdout or found.returncode != 0:
        raise RuntimeError("the build's user doesn't reach %s even with the network open" % PROBE)
    for tables in ("iptables", "ip6tables"):
        for rule in (["!", "-o", "lo"], ["-p", "udp", "--dport", "53"], ["-p", "tcp", "--dport", "53"]):
            subprocess.run(["sudo", "-n", tables, "-w", "-I", "OUTPUT", "-m", "owner", "--uid-owner", user, *rule,
                            "-j", "REJECT"], check=True)
    # The system's resolver also answers over these sockets, which no firewall rule sees.
    for path in RESOLVER_SOCKETS:
        if os.path.exists(path):
            subprocess.run(["sudo", "-n", "setfacl", "-m", "u:%s:---" % user, path], check=True)
    # By the address it had, so that it is the connection that fails and not the lookup.
    address = "[%s]" % before.stdout if ":" in before.stdout else before.stdout
    print("network: the next request has to fail", flush=True)
    if reaches("--resolve", "%s:443:%s" % (PROBE, address)).returncode == 0:
        raise RuntimeError("the build's user still reaches an outside address")
    print("network: %s can't reach the outside address %s" % (user, before.stdout))
    if as_user("getent", "ahosts", PROBE).returncode == 0:
        raise RuntimeError("the build's user still looks up names")
    print("network: %s can't look up the name %s" % (user, PROBE))
    if server() != pid:
        raise RuntimeError("the build's user no longer reaches the Bazel server that it had")
    print("network: %s still reaches its Bazel server (process %s) on the loopback" % (user, pid), flush=True)


def shown(label, name):
    """A label for the log, `//package:target` for one of the module's own. Only plain characters are printed: the
    names are a third party's."""
    repo, _, rest = label.lstrip("@").partition("//")
    repo = repo.split("+")[0]
    return re.sub(r"[^A-Za-z0-9_./+=,@~:-]", "?", ("" if repo == name else repo) + "//" + rest)


def unbuilt(events, name, labels):
    """What Bazel's file of build events says about the targets `labels` that were asked for. `built` counts those
    that did. `failed` have a build step of their own that failed, and `stopped` one that was killed or ran out of
    time or memory; either may be a target of a dependency. `blocked` are those asked for that have neither and that
    Bazel reported as completed without success: something that they need didn't build. `unreported` are those asked
    for that the events say nothing about. A step of Rattle's own library is in none: that isn't the version's
    doing."""
    failed, stopped, done, undone = set(), set(), set(), set()
    for line in events:
        try:
            event = json.loads(line)
        except ValueError:
            continue
        at = event.get("id", {})
        action = event.get("action", {})
        if at.get("actionCompleted", {}).get("label") and not action.get("success"):
            label = shown(at["actionCompleted"]["label"], name)
            if not label.startswith("rattle//"):
                outside = (action.get("exitCode") in STOPPED_CODES
                           or action.get("failureDetail", {}).get("spawn", {}).get("code") in STOPPED)
                (stopped if outside else failed).add(label)
        elif "targetCompleted" in at and "completed" in event:
            label = shown(at["targetCompleted"].get("label", ""), name)
            (done if event["completed"].get("success") else undone).add(label)
    asked = {shown(label, name) for label in labels}
    return {"built": len(asked & done), "failed": sorted(failed), "stopped": sorted(stopped - failed),
            "blocked": sorted((asked & undone) - done - failed - stopped),
            "unreported": sorted(asked - done - undone - failed - stopped)}


def judge(code, errors, left):
    """(result, what it says) of a build that didn't end well; `left` is what `unbuilt` found, if the build ran."""
    if code == 1 and left.get("failed"):
        return "failed", FAILED
    if code is None or errors == NO_TARGETS:
        why = errors
    elif left.get("stopped"):
        why = "a build step was killed or ran out of time or memory"
    else:
        why = "Bazel ended with exit code %d, and no build step of the version's failed" % code
    return "no-result", "no result: %s. This says nothing about the version." % why


def failed_note(name, named, labels, left):
    """What a failed row says. Where the module has targets of its own name, `named`, it says of each whether it was
    built, as `unbuilt` found it in `left` for the targets `labels` that were asked for."""
    asked = {shown(label, name) for label in labels}
    says = []
    for target in named:
        about = "Its target of the same name, %s, " % target
        if target in left["failed"]:
            says.append(about + "didn't build.")
        elif target in left["blocked"]:
            says.append(about + "wasn't built, because something that it needs didn't build.")
        elif target in left["stopped"]:
            says.append(about + "was stopped from outside, so nothing is known about it.")
        elif target in asked and target not in left["unreported"]:
            says.append(about + "built.")
        else:
            says.append("It is not known whether its target of the same name, %s, was built." % target)
    return FAILED.replace(MAY_BE_FINE, " ".join(says)) if says else FAILED


def said(row):
    """What a person reads about a row that isn't a plain result: first what it means, then the names."""
    lines = [row.get("note", FAILED)]
    if "built_targets" in row:
        lines.append("%d of %d targets built." % (row["built_targets"], row["targets"]))
    for key, head in (("failed_targets", "Failed to build"), ("stopped_targets", "Stopped from outside"),
                      ("blocked_targets", "Not built because something they need didn't build")):
        if row.get(key):
            lines.append("%s: %s." % (head, ", ".join(row[key])))
    return lines


def measure(work, settings, name, user=None, ours=(), found=None, dev=frozenset()):
    """(targets, exit code, errors) of the module `name` as the project in `work` sees it. `found` is filled with what
    Bazel itself says the version takes for granted and could run: `assumptions`, `dependency_assumptions` and `runs`;
    and `named`, its targets of its own name.
    All of that is asked before anything of the module's is built. After the build it also gets `unbuilt`."""
    # If the compiler's own library doesn't load here, that is our fault, and says nothing about this version.
    code, _, errors = bazel(work, settings, "build", "--nobuild", "@rattle//library/std", user=user)
    if code != 0:
        raise RuntimeError("the toolchain doesn't load here:\n" + tail(errors, 20))
    code, said, errors = bazel(work, settings, "mod", "graph", "--output=json",
                               timeout=600, user=user)
    if code != 0:
        return [], code, errors
    deps, runs = graph_answers(json.loads(said), name, ours)
    everywhere = " + ".join(["@%s//..." % name] + ["@@%s+//..." % d for d in sorted(deps)])
    code, said, errors = bazel(work, settings, "query", "--keep_going", "--output=streamed_jsonproto", "--proto:definition_stack",
                               "--proto:instantiation_stack", 'kind(" rule$", %s)' % everywhere, timeout=600, user=user)
    # 3: some packages didn't load and the others are answered for. That stands only where no user could load them.
    partial = code == 3 and only_dev_broke(errors, dev, name)
    lines = said.splitlines() if code == 0 or partial else []
    if found is not None:
        found["named"] = named_targets(lines, name)
    own = "@%s//" % name
    built = built_targets(lines, dev, name)
    targets = [t for t in built if t[0].startswith(own)]
    # {target: why it is left out}, for what neither the tests' nor the examples' folders account for.
    asked_before = {t[0] for t in built_targets(lines, folders_out=TESTS_AND_EXAMPLES)}
    without_dev = {t[0] for t in built_targets(lines, name=name)}
    built_labels = {t[0] for t in built}
    left = {shown(label, name): BY_FOLDER for label in asked_before - without_dev - built_labels
            if label.startswith(own)}
    left.update({shown(label, name): BY_NEED for label in without_dev - built_labels if label.startswith(own)})
    # Without a target of the module's own name there is no telling that the library itself was among those that loaded.
    if partial and any(target[0].rpartition(":")[2] == name for target in targets):
        left.update({"//%s:*" % package: BY_LOAD for package in re.findall(
            r"error loading package '@@?%s\+//([^']*)'" % re.escape(name), errors)})
        code = 0
    for label in sorted(left):
        print("left out: %s (%s)" % (label, left[label]), flush=True)
    if found is not None:
        found["left_out"] = left
    takes, rules = rule_answers(lines, {t[0] for t in built})
    if found is not None:
        found["assumptions"] = takes.pop(name, set())
        found["dependency_assumptions"] = {"%s@%s" % (d, deps[d]): takes[d] for d in deps if takes.get(d)}
        found["runs"] = runs + ["%s: %s" % (repo, what) for repo in sorted(rules) for what in sorted(rules[repo])]
    if code != 0 or not targets:
        return targets, code or 1, errors if code != 0 else NO_TARGETS
    labels = [target[0] for target in targets]
    if user:
        # Bazel fetches what it needs while it analyses, and compiles and proves afterwards. Only the first gets the
        # network. What fails here fails in the build again, which reports it.
        bazel(work, settings, "build", "--nobuild", "--keep_going", "--", *labels, user=user)
        close_network(work, settings, user)
    # The build's user writes this file, so the folder for it is open to them.
    folder = tempfile.mkdtemp(prefix="proof-events-")
    os.chmod(folder, 0o777)
    events = os.path.join(folder, "events.json")
    code, _, errors = bazel(work, settings, "build", "--color=no", "--curses=no", "--keep_going",
                            "--build_event_json_file=" + events, "--", *labels, user=user)
    try:
        with open(events, encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
    except OSError:
        lines = []
    shutil.rmtree(folder, ignore_errors=True)
    if found is not None:
        found["unbuilt"] = unbuilt(lines, name, labels)
    return targets, code, errors


def run(spec, root, toolchain, work, disk_cache=None, user=None):
    name, _, version = spec.partition("@")
    if not (NAME.match(name) and VERSION.match(version)):
        raise ValueError("not a NAME@VERSION: %r" % spec)
    source = read_json(os.path.join(root, "modules", name, version, "source.json"))
    out = {"module": name, "version": version, "integrity": source["integrity"], "compiler": COMPILER,
           "date": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d"),
           "assumptions": assumptions(root, name, version)}
    deps = sorted(dependencies(root, name, version).items())
    out["dependency_assumptions"] = {"%s@%s" % d: assumptions(root, *d) for d in deps if assumptions(root, *d)}
    look = runs_code(root, name, version) + ["%s@%s: %s" % (d + (kind,)) for d in deps for kind in runs_code(root, *d)]
    # Read before Bazel runs, so that nothing a version runs has a say in it. Bazel's graph is asked too, for the
    # dependencies that the text doesn't name.
    ours = registry_modules(root)
    look += [say for d in [(name, version)] + deps for say in named_in_module(ours[d], "%s@%s" % d)]
    archive = fetch(source["url"])
    algorithm, _, wanted = source["integrity"].partition("-")
    if algorithm not in ("sha256", "sha384", "sha512") or base64.b64encode(
            hashlib.new(algorithm, archive).digest()).decode() != wanted:
        raise ValueError("the archive is not the one the registry records")

    shutil.rmtree(work, ignore_errors=True)
    settings = project(work, root, toolchain, name, version, disk_cache)
    found = {}
    with open(ours[(name, version)], encoding="utf-8") as f:
        dev = dev_only(f.read())
    targets, code, errors = measure(work, settings, name, user, ours, found, dev)
    # The allowlist says what the scan read in the text; Bazel says what is so. A row gets both, so it only gets stricter.
    out["assumptions"] = sorted(set(out["assumptions"]) | found.get("assumptions", set()))
    for spec, more in found.get("dependency_assumptions", {}).items():
        out["dependency_assumptions"][spec] = sorted(set(out["dependency_assumptions"].get(spec, [])) | more)
    look += [say for say in found.get("runs", []) if say not in look]
    # Always there, also when empty: a row without it is from before anything but tests and examples was left out.
    out["left_out"] = found.get("left_out", {})
    if look:
        out["look"] = look
    out["targets"] = len(targets)
    out["unproved_targets"] = sum(1 for _, proved, _, _ in targets if not proved)
    out["partly_proved_targets"] = sum(1 for _, proved, _, partly in targets if proved and partly)
    # How Bazel ran the steps. For reading the run.
    ran = re.findall(r"^INFO: \d+ process(?:es)?: .*$", errors, re.M)
    if ran:
        out["processes"] = ran[-1]
    paths = {source_path(label, name) for _, proved, sources, _ in targets if proved for label in sources} - {None}
    out["contracts"], out["marks"] = claims(archive, source.get("strip_prefix", ""), paths)
    if code != 0:
        left = found.get("unbuilt", {})
        out["result"], out["note"] = judge(code, errors, left)
        if out["result"] == "failed":
            out["note"] = failed_note(name, found["named"], [target[0] for target in targets], left)
        if left.get("failed") or left.get("stopped"):
            out["built_targets"] = left["built"]
            for kind in ("failed", "stopped", "blocked"):
                if left[kind]:
                    out[kind + "_targets"] = left[kind]
        out["log"] = "\n".join(said(out)) + "\n" + why(errors)
        return out
    some_proved = out["unproved_targets"] < out["targets"]
    out["result"] = "proved" if some_proved and (out["contracts"] or out["marks"]) else "builds"
    return out


def _library_build(name, extra="", srcs='"lib.rt"'):
    return ('load("@rattle//bazel:rules.bzl", "rattle_library")\n\nrattle_library(\n    name = "%s",\n    root = "lib.rt",\n'
            '    srcs = [%s],\n%s    visibility = ["//visibility:public"],\n)\n' % (name, srcs, extra))


_CONTRACT = "pub fn same(x: u32) -> u32\n    ensures { result ≡ x }\n{\n    %s\n}\n"
# `selftest` writes these: a module with a proved target, two whose contracts a plain build doesn't check, one that
# leaves a module with a false contract out of its proof, and a rule
# of its own under the name that Rattle gives its libraries; and a module whose contract does not hold.
SELFTEST = {
    "good/MODULE.bazel": 'module(name = "proofs_selftest", version = "0.0.0")\nbazel_dep(name = "rattle")\n'
                         'bazel_dep(name = "proofs_selftest_dep", version = "0.0.0")\n'
                         'bazel_dep(name = "proofs_selftest_dev", version = "0.0.0", dev_dependency = True)\n',
    "good/devload/BUILD.bazel": 'load("@proofs_selftest_dev//:defs.bzl", "thing")\n\nthing(name = "devload")\n',
    # The same, with a file of the module's own beside it that stops at a transition on such a repository.
    "good/devturn/BUILD.bazel": 'load("@proofs_selftest_dev//:defs.bzl", "thing")\nload(":turn.bzl", "turn")\n\n'
                                'thing(name = "devturn")\n',
    "good/devturn/turn.bzl": 'def _flags(_settings, _attr):\n    return {}\n\n'
                             'turn = transition(implementation = _flags, inputs = [], '
                             'outputs = ["@proofs_selftest_dev//:flag"])\n',
    # In a folder that is left out: named in the row, and not asked for.
    "good/benchmarks/BUILD.bazel": _library_build("slow"),
    "good/benchmarks/lib.rt": "#![total]\n\npub fn same(x: u32) -> u32 {\n    x\n}\n",
    "good/named/BUILD.bazel": _library_build("proofs_selftest"),
    "good/named/lib.rt": "#![total]\n\npub fn same(x: u32) -> u32 {\n    x\n}\n",
    # What only its own development has, a user doesn't: this target and the one above it are not asked for.
    "good/devonly/BUILD.bazel": _library_build("devonly", '    deps = ["@proofs_selftest_dev//:proofs_selftest_dev"],\n'),
    "good/devonly/lib.rt": "#![total]\n\npub fn same(x: u32) -> u32 {\n    x\n}\n",
    "good/overdev/BUILD.bazel": _library_build("overdev", '    deps = ["//devonly"],\n'),
    "good/overdev/lib.rt": "#![total]\n\npub fn same(x: u32) -> u32 {\n    x\n}\n",
    # A dependency: its axiom is the row's, and naming `use_extension` under another name hides nothing.
    "dep/MODULE.bazel": 'module(name = "proofs_selftest_dep", version = "0.0.0")\nbazel_dep(name = "rattle")\n'
                        'renamed = use_extension\n',
    "dep/part/BUILD.bazel": _library_build("part", '    axioms = ["Prim.Axiom.lem"],\n'),
    "dep/part/lib.rt": "#![total]\n\npub fn same(x: u32) -> u32 {\n    x\n}\n",
    # A `logic` that a `select` picks, which Bazel's query gives no value. The build takes the default.
    "good/picked/BUILD.bazel": 'config_setting(\n    name = "opt",\n    values = {"compilation_mode": "opt"},\n)\n\n'
                               + _library_build("picked", '    logic = select({\n        ":opt": ":other",\n'
                                                          '        "//conditions:default": "@rattle//bazel:checked_logic",\n    }),\n'),
    "good/picked/lib.rt": "#![total]\n\npub fn same(x: u32) -> u32 {\n    x\n}\n",
    "good/proved/BUILD.bazel": _library_build("proved"),
    "good/proved/lib.rt": "#![total]\n\npub fn same(x: u32) -> u32 {\n    x\n}\n",
    "good/unproved/BUILD.bazel": _library_build("unproved", "    proved = False,\n"),
    "good/unproved/lib.rt": _CONTRACT % "x",
    "good/later/BUILD.bazel": _library_build("later", "    proves_on_build = False,\n"),
    "good/later/lib.rt": _CONTRACT % "x",
    "good/partly/BUILD.bazel": _library_build("partly", '    unproved = ["part"],\n', '"lib.rt", "part.rt"'),
    "good/partly/lib.rt": "#![total]\n\npub mod part;\n",
    "good/partly/part.rt": _CONTRACT % "x.saturating_add(1)",
    "good/own/BUILD.bazel": 'load(":defs.bzl", "lookalike")\n\nlookalike(name = "own")\n',
    "good/own/defs.bzl": "def _impl(ctx):\n    return []\n\n_library = rule(implementation = _impl)\n\n"
                         "def lookalike(name):\n    _library(name = name)\n",
    # What a kept library needs counts, also from a folder that is left out: through an alias, and unproved.
    "good/reaches/BUILD.bazel": _library_build("reaches", '    deps = ["//tests/via"],\n'),
    "good/reaches/lib.rt": "#![total]\n\npub fn same(x: u32) -> u32 {\n    x\n}\n",
    "good/tests/via/BUILD.bazel": 'alias(\n    name = "via",\n    actual = "//testdata/helper",\n'
                                  '    visibility = ["//visibility:public"],\n)\n',
    "good/testdata/helper/BUILD.bazel": _library_build("helper"),
    "good/testdata/helper/lib.rt": "#![total]\n\npub fn same(x: u32) -> u32 {\n    x\n}\n",
    "good/loose/BUILD.bazel": _library_build("loose", '    proved = False,\n    deps = ["//testdata/off"],\n'),
    "good/loose/lib.rt": _CONTRACT % "x",
    "good/testdata/off/BUILD.bazel": _library_build("off", "    proved = False,\n"),
    "good/testdata/off/lib.rt": _CONTRACT % "x",
    # What `rattle_test` makes serves only tests; a module's own macro of that name hides nothing.
    "good/tested/BUILD.bazel": _library_build("tested") + 'load("@rattle//bazel:rules.bzl", "rattle_test")\n\n'
                               'rattle_test(\n    name = "tested_test",\n    crate = ":tested",\n    proved = False,\n)\n',
    "good/tested/lib.rt": "#![total]\n\npub fn same(x: u32) -> u32 {\n    x\n}\n",
    "good/namesake/BUILD.bazel": 'load(":defs.bzl", "rattle_test")\n\nrattle_test(name = "namesake")\n',
    "good/namesake/defs.bzl": 'load("@rattle//bazel:rules.bzl", "rattle_library")\n\ndef rattle_test(name):\n'
                              '    rattle_library(name = name, root = "lib.rt", srcs = ["lib.rt"], proved = False)\n',
    "good/namesake/lib.rt": _CONTRACT % "x",
    # What Bazel says for a row: an axiom, a genrule (the lookalike above is the other rule of the module's own), and
    # nothing for Rattle's own rules, a program among them.
    "good/assumes/BUILD.bazel": _library_build("assumes", '    axioms = ["Prim.Axiom.lem"],\n'),
    "good/assumes/lib.rt": "#![total]\n\npub fn same(x: u32) -> u32 {\n    x\n}\n",
    "good/program/BUILD.bazel": 'load("@rattle//bazel:rules.bzl", "rattle_binary")\n\n'
                                'rattle_binary(\n    name = "program",\n    root = "main.rt",\n    srcs = ["main.rt"],\n)\n',
    "good/program/main.rt": "#![total]\n\nfn main() -> u8 {\n    0\n}\n",
    "good/made/BUILD.bazel": 'genrule(\n    name = "made",\n    outs = ["made.txt"],\n    cmd = "true > $@",\n)\n'
                              'filegroup(\n    name = "odd(1)",\n    srcs = [],\n)\n',
    "good/examples/alone/BUILD.bazel": _library_build("alone", "    proved = False,\n"),
    "good/examples/alone/lib.rt": _CONTRACT % "x",
    "wrong/MODULE.bazel": 'module(name = "proofs_selftest_wrong", version = "0.0.0")\nbazel_dep(name = "rattle")\n',
    "wrong/pkg/BUILD.bazel": _library_build("pkg"),
    "wrong/pkg/lib.rt": _CONTRACT % "x.saturating_add(1)",
    "wrong/above/BUILD.bazel": _library_build("above", '    deps = ["//pkg"],\n'),
    "wrong/above/lib.rt": "#![total]\n\npub fn same(x: u32) -> u32 {\n    x\n}\n",
    "wrong/beside/BUILD.bazel": _library_build("beside"),
    "wrong/beside/lib.rt": "#![total]\n\npub fn same(x: u32) -> u32 {\n    x\n}\n",
}


def selftest(toolchain, work, disk_cache=None):
    """Targets of our own, to see that the query and the build say what `run` takes them to say."""
    shutil.rmtree(work, ignore_errors=True)
    here = os.path.join(work, "good")
    for path, body in SELFTEST.items():
        full = os.path.join(work, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8") as f:
            f.write(body)

    def of(name, folder, **more):
        inner = os.path.join(work, name)
        settings = project(inner, work, toolchain, name, None, disk_cache, local=folder, beside=more.pop("beside", None))
        return measure(inner, settings, name, **more)

    found = {}
    dep = os.path.join(work, "dep")
    ours = {(module, "0.0.0"): os.path.join(folder, "MODULE.bazel")
              for module, folder in (("proofs_selftest", here), ("proofs_selftest_dep", dep))}
    with open(os.path.join(here, "MODULE.bazel"), encoding="utf-8") as f:
        dev = dev_only(f.read())
    targets, code, errors = of("proofs_selftest", here, beside={"proofs_selftest_dep": dep}, ours=ours, found=found,
                               dev=dev)
    seen = {label.split("//", 1)[1]: (proved, partly) for label, proved, _, partly in targets}
    expected = {"proved:proved": (True, False), "unproved:unproved": (False, False), "later:later": (False, False),
                "partly:partly": (True, True), "reaches:reaches": (True, False),
                "testdata/helper:helper": (True, False), "loose:loose": (False, False),
                "testdata/off:off": (False, False), "tested:tested": (True, False),
                "namesake:namesake": (False, False), "assumes:assumes": (True, False),
                "program:program": (True, False), "picked:picked": (True, False),
                "named:proofs_selftest": (True, False)}
    if code != 0 or seen != expected:
        raise AssertionError("the self-test saw %s, build exit %s\n%s" % (seen, code, tail(errors, 30)))
    says = (found.get("assumptions"), found.get("dependency_assumptions"), found.get("runs"))
    wanted = ({"hatch-axioms", "hatch-logic", "hatch-unproved"},
              {"proofs_selftest_dep@0.0.0": {"hatch-axioms"}},
              ["proofs_selftest_dep@0.0.0: MODULE.bazel uses an extension or a repository rule",
               "proofs_selftest: an unusual package or target name", "proofs_selftest: the rule _library",
               "proofs_selftest: the rule genrule"])
    if says != wanted:
        raise AssertionError("the self-test heard %s from Bazel, not %s" % (says, wanted))
    left = {"//devonly:devonly", "//overdev:overdev", "//devload:*", "//devturn:*", "//benchmarks:slow"}
    if set(found.get("left_out", {})) != left:
        raise AssertionError("the self-test left out %s, not %s" % (found.get("left_out"), sorted(left)))
    for label, proved, sources, partly in targets:
        if partly:
            continue
        texts = []
        for path in {source_path(s, "proofs_selftest") for s in sources} - {None}:
            with open(os.path.join(here, path), "rb") as f:
                texts.append(f.read())
        if count(texts) != ((0, ["total"]) if proved else (1, [])):
            raise AssertionError("the self-test counted %s in %s" % (count(texts), label))
    found = {}
    _, code, errors = of("proofs_selftest_wrong", os.path.join(work, "wrong"), found=found)
    if code != 1 or "goals that proofs/ doesn't answer" not in errors:
        raise AssertionError("a contract that doesn't hold was not refused: exit %s\n%s" % (code, tail(errors, 30)))
    # One that fails, one that needs it and a good one beside: the event file has to tell them apart.
    wanted = {"built": 1, "failed": ["//pkg:pkg"], "stopped": [], "blocked": ["//above:above"], "unreported": []}
    if found.get("unbuilt") != wanted:
        raise AssertionError("the self-test read %s from the build events, not %s" % (found.get("unbuilt"), wanted))


def merge(into, folder, looked=()):
    """Put the new results into the file. A row that waits for a look goes in only when somebody names it, and one
    without a result never. Also returns a line for each row that failed or has no result."""
    results = read_json(into, {})
    results.setdefault("results", {})
    kept, held, told = [], [], []
    for name in sorted(os.listdir(folder)):
        if not name.endswith(".json"):
            continue
        row = read_json(os.path.join(folder, name))
        spec = "%s@%s" % (row["module"], row["version"])
        if row["result"] in ("failed", "no-result"):
            row.setdefault("note", FAILED)
            told.append("%s: %s" % (spec, " ".join(said(row))))
        if row["result"] == "no-result":
            continue
        if (row["result"] == "failed" or row.get("look")) and spec not in looked:
            held.append(spec)
            continue
        if row["result"] == "failed":
            row["result"] = "not-with-this-compiler"
        entry = {k: row[k] for k in ("result", "integrity", "compiler", "date", "assumptions",
                                     "dependency_assumptions", "contracts", "marks", "targets",
                                     "unproved_targets", "partly_proved_targets", "look", "note",
                                     "built_targets", "failed_targets", "stopped_targets", "blocked_targets",
                                     "left_out")
                 if k in row}
        entry["run"] = row.get("run")
        results["results"].setdefault(row["module"], {})[row["version"]] = entry
        kept.append(spec)
    with open(into, "w") as f:
        json.dump(results, f, indent=1, sort_keys=True)
        f.write("\n")
    return kept, held, told


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="command", required=True)
    p = sub.add_parser("plan")
    p.add_argument("--root", default=".")
    p.add_argument("--results", default="site/proofs.json")
    p.add_argument("--limit", type=int, default=30)
    p.add_argument("--turn", type=int, default=0, help="moves the start along from one run to the next")
    p.add_argument("--only", default="", help="NAME@VERSION, several separated by spaces")
    p.add_argument("--all", action="store_true")
    r = sub.add_parser("run")
    r.add_argument("spec")
    for flag in ("--root", "--toolchain", "--work", "--out"):
        r.add_argument(flag, required=True)
    r.add_argument("--disk-cache")
    r.add_argument("--run-url")
    r.add_argument("--build-user", help="run Bazel as this user, through sudo")
    t = sub.add_parser("selftest")
    for flag in ("--toolchain", "--work"):
        t.add_argument(flag, required=True)
    t.add_argument("--disk-cache")
    m = sub.add_parser("merge")
    m.add_argument("--into", default="site/proofs.json")
    m.add_argument("--from", dest="folder", required=True)
    m.add_argument("--looked", nargs="*", default=[], help="held rows that somebody has looked at")
    a = ap.parse_args(argv[1:])
    if a.command == "plan":
        results = read_json(os.path.join(a.root, a.results), {})
        print(json.dumps(plan(a.root, results, min(a.limit, 250), a.only.split(), a.all, a.turn)))
    elif a.command == "run":
        row = run(a.spec, a.root, a.toolchain, a.work, a.disk_cache, a.build_user)
        row["run"] = a.run_url
        with open(a.out, "w") as f:
            json.dump(row, f, indent=1, sort_keys=True)
        if "note" in row:
            print("%s: %s" % (a.spec, "\n".join(said(row))))
        print("%s: %s%s" % (a.spec, row["result"], ", held for a look" if row.get("look") else ""))
        if row.get("processes"):
            print("| " + row["processes"])
    elif a.command == "selftest":
        selftest(a.toolchain, a.work, a.disk_cache)
        print("the self-test passed")
    else:
        kept, held, told = merge(a.into, a.folder, a.looked)
        print("entered %d; held back for a look: %s" % (len(kept), ", ".join(held) or "none"))
        if told:
            print("\n" + "\n".join("- " + line for line in told))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
