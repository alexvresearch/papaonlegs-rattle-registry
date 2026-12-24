#!/usr/bin/env python3
"""Run a validator over the broken registries and check each is caught.

    python3 -I tools/check/testdata/run_fixtures.py <fixtures-dir> --python <repo-root>
    python3 -I tools/check/testdata/run_fixtures.py <fixtures-dir> --rattle <validate-binary>

A case with expected lines must exit non-zero and print each of them once, in
that order, and if it is marked `only`, no other failure; one without must pass.
Exits 1 if any expectation fails.
"""

import json
import os
import subprocess
import sys


def command(mode, tool):
    if mode == "--python":
        return [sys.executable, "-I", os.path.join(tool, "tools", "ci", "validate.py")]
    return [tool]


def args_for(case_dir, args):
    return [os.path.join(case_dir, a[1:]) if a.startswith("@") else a for a in args]


def main(argv):
    fx, mode, tool = argv[1], argv[2], argv[3]
    with open(os.path.join(fx, "cases.json")) as f:
        cases = json.load(f)
    bad = 0
    for case in cases:
        d = os.path.join(fx, case["name"])
        cmd = command(mode, tool) + [os.path.join(d, "registry")] + args_for(d, case["args"])
        run = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        out = run.stdout.decode("utf-8", "replace")
        problems = []
        if case["pass"]:
            if run.returncode != 0:
                problems.append("expected PASS, got exit %d" % run.returncode)
        else:
            if run.returncode == 0:
                problems.append("expected a failure, got exit 0")
            for want in case["expect"]:
                if want not in out.splitlines():
                    problems.append("missing line %r" % want)
            found = [line for line in out.splitlines() if line in case["expect"]]
            if not problems and found != case["expect"]:
                problems.append("expected lines repeated or out of order: %r" % found)
            others = [line for line in out.splitlines()
                      if line.startswith(("  FAIL ", "  unacknowledged ")) and line not in case["expect"]]
            if case["only"] and others:
                problems.append("other failures: %r" % others)
        if problems:
            bad += 1
            print("FAIL  %s: %s" % (case["name"], "; ".join(problems)))
            print(out)
        else:
            print("ok    %s%s" % (case["name"], "".join(": " + w.strip() for w in case["expect"])))
    print("%d case(s) failed" % bad if bad else "every check caught its broken registry")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
