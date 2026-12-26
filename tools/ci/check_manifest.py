#!/usr/bin/env python3
"""Fail if a check exists on the Rattle side that CI does not make.

CI runs the Python copy in tools/ci, not the Rattle tools, so this checks,
statically, that the copy cannot silently fall behind:

  1. every string literal the Rattle shell can print (tools/validate/src/*.rt)
     is either a check's message in tools/ci/checks.json or listed there as
     not a check, and appears in the Python copy;
  2. every finding id tools/scan/src/lib.rt can report is covered by an id in
     checks.json `scan_findings`, and appears in tools/ci/scan.py;
  3. every validate check names a case in tools/check/testdata whose expected
     lines include its message, and every scan finding id is expected by some
     case in tools/scan/testdata, so run_fixtures.py proves CI rejects it.

    python3 -I tools/ci/check_manifest.py <repo-root> <check-fixtures-dir> <scan-fixtures-dir>
"""

import json
import os
import re
import sys

LITERAL = re.compile(r'"((?:[^"\\]|\\.)*)"')


def literals(path):
    src = open(path, encoding="utf-8").read()
    src = re.sub(r"//[^\n]*", "", src)
    src = re.sub(r"#!\[targets\([^)]*\)\]", "", src)
    out = []
    for raw in LITERAL.findall(src):
        s = raw.replace('\\"', '"').replace("\\n", "\n").replace("\\\\", "\\")
        if s not in out:
            out.append(s)
    return out


def main(argv):
    root, cfx, sfx = argv[1:4]
    with open(os.path.join(root, "tools", "ci", "checks.json"), encoding="utf-8") as f:
        manifest = json.load(f)
    py = ""
    for name in ("validate.py", "scan.py"):
        with open(os.path.join(root, "tools", "ci", name), encoding="utf-8") as f:
            py += f.read()
    problems = []

    messages = [c["rattle_message"] for c in manifest["validate"] if "rattle_message" in c]
    messages += [u["rattle_message"] for u in manifest["unreachable"]]
    others = set(manifest["not_checks"])
    shell = []
    for name in ("main.rt", "scan.rt"):
        shell += literals(os.path.join(root, "tools", "validate", "src", name))
    for s in shell:
        if s not in others and not any(s in m or m in s for m in messages):
            problems.append("tools/validate prints %r, which no check in checks.json accounts for" % s)
        for frag in s.split("\n"):
            if frag and frag not in py:
                problems.append("tools/validate prints %r; the Python copy never does" % frag)

    ids = manifest["scan_findings"]
    lib = os.path.join(root, "tools", "scan", "src", "lib.rt")
    src = re.sub(r"//[^\n]*", "", open(lib, encoding="utf-8").read())
    src = re.sub(r"#!\[targets\([^)]*\)\]", "", src)
    rattle_ids = set(re.findall(r'"([a-z][a-z0-9_]*-(?:[a-z0-9_-]*)?:?)"', src))
    rattle_ids |= set(re.findall(r'add\(&mut \w+, "([a-z_-]+)"', src))
    rattle_ids |= set(re.findall(r'failed\("([a-z_-]+)"\)', src))
    odd_calls = re.findall(r'\bodd\(&mut \w+, "([a-z-]+)"\)', src)
    rattle_ids |= set("tar-odd-header:" + what for what in odd_calls)
    if len(re.findall(r"(?<!fn )\bodd\(", src)) != len(odd_calls):
        problems.append("tools/scan calls odd() in a form that this check cannot read")
    rattle_ids |= set(s for s in shell if re.fullmatch(r"[a-z]+-[a-z-]+", s))
    # The suffix of each tar diagnostic is part of its ID. In particular,
    # “names” cannot stand in for “name” in either implementation.
    odd_prefix = "tar-odd-header:"
    python_odd = set(re.findall(r'"(tar-odd-header:[a-z-]+)"', py))
    for rid in sorted(rattle_ids | python_odd):
        if rid.startswith(odd_prefix) and rid != odd_prefix:
            if rid not in ids:
                problems.append("archive finding %r is missing from checks.json" % rid)
        elif not any(i == rid or i.startswith(rid) for i in ids):
            problems.append("tools/scan can report %r, which checks.json scan_findings does not list" % rid)
    for i in ids:
        if i.startswith(odd_prefix):
            if i not in python_odd or i not in rattle_ids:
                problems.append("archive finding %r needs both Python and Rattle implementations" % i)
            continue
        head, _, tail = i.partition("-")
        composed = ('"%s-' % head) in py and tail.rstrip(":-") in py  # "cap-" + "net"
        if i.rstrip(":-") not in py and not composed:
            problems.append("finding %r is in checks.json but tools/ci/scan.py never reports it" % i)

    with open(os.path.join(cfx, "cases.json")) as f:
        cases = {c["name"]: c for c in json.load(f)}
    for c in manifest["validate"]:
        case = cases.get(c["fixture"].split(":", 1)[1])
        if case is None:
            problems.append("check %s: no fixture %s" % (c["id"], c["fixture"]))
        elif case["pass"]:
            problems.append("check %s: its fixture is expected to pass" % c["id"])
        elif "rattle_message" in c and not any(c["rattle_message"].strip("\n") in w + "\n" or
                                                c["rattle_message"].split("\n")[0] in w
                                                for w in case["expect"]):
            problems.append("check %s: fixture %s does not expect its message" % (c["id"], c["fixture"]))

    with open(os.path.join(sfx, "cases.json")) as f:
        scan_cases = json.load(f)
    expected = [e.split(" ", 1)[-1] for c in scan_cases for e in c.get("expect", [])]
    # Only an allowlist entry brings this one about, so it is never unacknowledged.
    expected += [e.split(" ", 1)[-1] for c in scan_cases for e in c.get("expect_allowed", []) if "binary-set:" in e]
    for c in json.load(open(os.path.join(cfx, "cases.json"))):
        expected += [w.strip().split(" ", 2)[-1] for w in c["expect"]]
    for i in ids:
        if not any(e == i or e.startswith(i if i.endswith((":", "-")) else i + ":") for e in expected):
            problems.append("finding %r has no fixture that must produce it" % i)

    for p in problems:
        print("FAIL " + p)
    n = len(manifest["validate"]) + len(ids)
    if problems:
        print("%d problem(s)" % len(problems))
        return 1
    print("ok   %d validate checks and %d scan finding ids: each in the Rattle sources, the Python copy and a fixture"
          % (len(manifest["validate"]), len(ids)))
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 4:
        print(__doc__)
        sys.exit(2)
    sys.exit(main(sys.argv))
