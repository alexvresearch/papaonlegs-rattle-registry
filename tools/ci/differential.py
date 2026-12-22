#!/usr/bin/env python3
"""Prove the Python copy in tools/ci and the Rattle tools agree, byte for byte.

Runs the Rattle `validate` binary and tools/ci/validate.py on the same inputs
and compares stdout and exit status:

  * the registry itself: structure only; with --artifacts; and with
    --artifacts --scan --upstream (every check, provenance included);
  * every broken registry from tools/check/testdata/make_fixtures.py;
  * every malicious module from tools/scan/testdata/make_fixtures.py, through
    --fixture (with --upstream where the case has one).

Run it wherever Rattle is built (it is not run in CI, which cannot build
Rattle). Any difference is a bug in the Python copy: the Rattle tool is right.

    python3 -I tools/ci/differential.py <validate-binary> <registry-root>
        <artifacts-dir> <upstream-dir> <check-fixtures-dir> <scan-fixtures-dir>
"""

import json
import os
import subprocess
import sys


def run(cmd):
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return p.returncode, p.stdout


def main(argv):
    rattle, root, artifacts, upstream, cfx, sfx = argv[1:7]
    python = [sys.executable, "-I", os.path.join(root, "tools", "ci", "validate.py")]
    runs = [
        ("registry, structure only", [root]),
        ("registry, --artifacts", [root, "--artifacts", artifacts]),
        ("registry, --artifacts --scan --upstream", [root, "--artifacts", artifacts, "--scan", "--upstream", upstream]),
    ]
    with open(os.path.join(cfx, "cases.json")) as f:
        for case in json.load(f):
            d = os.path.join(cfx, case["name"])
            args = [os.path.join(d, a[1:]) if a.startswith("@") else a for a in case["args"]]
            runs.append(("check fixture " + case["name"], [os.path.join(d, "registry")] + args))
    with open(os.path.join(sfx, "cases.json")) as f:
        for case in json.load(f):
            args = [root, "--catalog", os.path.join(sfx, "catalog.json"),
                    "--allowlist", os.path.join(sfx, "allowlist.json")]
            if case.get("upstream"):
                args += ["--upstream", os.path.join(sfx, "upstream")]
            for m, v, prefix, fn in case["fixtures"]:
                args += ["--fixture", m, v, prefix, os.path.join(sfx, fn)]
            runs.append(("scan fixture " + case["name"], args))

    differ = 0
    lines = 0
    for name, args in runs:
        r = run([rattle] + args)
        p = run(python + args)
        lines += r[1].count(b"\n")
        if r == p:
            print("same  %s (exit %d, %d lines)" % (name, r[0], r[1].count(b"\n")))
            continue
        differ += 1
        print("DIFF  %s: rattle exit %d, python exit %d" % (name, r[0], p[0]))
        rl, pl = r[1].splitlines(), p[1].splitlines()
        for i in range(max(len(rl), len(pl))):
            a = rl[i] if i < len(rl) else b"<none>"
            b = pl[i] if i < len(pl) else b"<none>"
            if a != b:
                print("      line %d\n        rattle %r\n        python %r" % (i + 1, a, b))
                break
    print("%d of %d run(s) differ (%d lines compared)" % (differ, len(runs), lines) if differ
          else "all %d runs identical, byte for byte (%d lines)" % (len(runs), lines))
    return 1 if differ else 0


if __name__ == "__main__":
    if len(sys.argv) != 7:
        print(__doc__)
        sys.exit(2)
    sys.exit(main(sys.argv))
