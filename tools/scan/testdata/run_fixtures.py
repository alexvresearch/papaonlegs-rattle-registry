#!/usr/bin/env python3
"""Run a scanner over the fixture corpus and check it catches every case.

    python3 -I tools/scan/testdata/run_fixtures.py <fixtures-dir> <registry-root> --python
    python3 -I tools/scan/testdata/run_fixtures.py <fixtures-dir> <registry-root> --rattle <validate-binary>

Each case in cases.json lists findings that must be reported as unacknowledged (or, for
the passing case, as allowed), findings that must not appear, whole lines that
must, and whether the Python copy in tools/ci covers it (`ci`; it now covers
every case, provenance included). Exits 1 if any expectation fails.
"""

import json
import os
import subprocess
import sys


def main(argv):
    fx, root, mode = argv[1], argv[2], argv[3]
    with open(os.path.join(fx, "cases.json")) as f:
        cases = json.load(f)
    bad = 0
    for case in cases:
        if mode == "--python":
            if not case.get("ci"):
                print("skip  %s (not in the CI subset)" % case["name"])
                continue
            cmd = [sys.executable, "-I", os.path.join(root, "tools", "ci", "scan.py"), root]
        else:
            cmd = [argv[4], root]
        if case.get("upstream"):
            cmd += ["--upstream", os.path.join(fx, "upstream")]
        cmd += ["--catalog", os.path.join(fx, "catalog.json"), "--allowlist", os.path.join(fx, "allowlist.json")]
        for m, v, prefix, fn in case["fixtures"]:
            cmd += ["--fixture", m, v, prefix, os.path.join(fx, fn)]
        run = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        out = run.stdout.decode("utf-8", "replace")
        fails, allowed = [], []
        for line in out.splitlines():
            parts = line.strip().split(" ", 2)
            if len(parts) == 3 and parts[0] in ("unacknowledged", "allowed"):
                (fails if parts[0] == "unacknowledged" else allowed).append(parts[1] + " " + parts[2])

        def seen(want, lines):
            if " " in want:
                return want in lines
            return any(l.split(" ", 1)[1] == want for l in lines)

        problems = []
        for want in case.get("expect", []):
            if not seen(want, fails):
                problems.append("missed " + want)
        for want in case.get("expect_allowed", []):
            if not seen(want, allowed):
                problems.append("not reported as allowed: " + want)
        for want in case.get("lines", []):
            if want not in out.splitlines():
                problems.append("no line %r" % want)
        for want in case.get("absent", []):
            if seen(want, fails) or seen(want, allowed):
                problems.append("false positive " + want)
        if case.get("pass"):
            if run.returncode != 0:
                problems.append("expected PASS, got exit %d" % run.returncode)
        elif run.returncode == 0:
            problems.append("expected a failing exit status, got 0")
        if problems:
            bad += 1
            print("FAIL  %s: %s" % (case["name"], "; ".join(problems)))
            print(out)
        else:
            print("ok    %s (%d failing finding(s) reported)" % (case["name"], len(fails)))
    print("%d case(s) failed" % bad if bad else "every case caught")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
