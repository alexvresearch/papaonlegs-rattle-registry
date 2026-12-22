#!/usr/bin/env python3
"""Fetch what each registry entry claims to be, for `validate --scan --upstream`.

For every module version this writes `<out>/<module>@<version>.tar`, the
`git archive` of the commit the entry says it was cut from, and
`<out>/<module>@<version>.prefix`, the prefix inside that tar. The Rattle scan
then compares the artifact with it file by file, in memory.

Where the pin comes from:

  * first-party modules (no `mirror` in site/catalog.json): the tag
    `v<version>` of the repository in the module's `metadata.json` homepage;
  * mirrored modules: the commit in `mirror_pin` in site/catalog.json, which the
    `mirror-*` release notes also record; for a monorepo folder (a homepage of
    the form .../tree/<ref>/<path>) only that subtree is archived.

This only runs `git clone --no-checkout` and `git archive`, so nothing from the
fetched repositories is executed. It needs network access and `git`; it is a
helper for a maintainer's machine, not part of CI.

    python3 -I tools/scan/fetch_upstream.py <registry-root> <out-dir>
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

PREFIX = "upstream"


def git(*args, cwd=None):
    return subprocess.run(["git", *args], cwd=cwd, check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout


def main(root, out):
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(root, "site", "catalog.json"), "rb") as f:
        catalog = json.load(f).get("modules", {})
    clones = {}
    work = tempfile.mkdtemp(prefix="upstream-")
    status = 0
    mods = os.path.join(root, "modules")
    for module in sorted(os.listdir(mods)):
        with open(os.path.join(mods, module, "metadata.json"), "rb") as f:
            homepage = json.load(f).get("homepage", "")
        m = re.match(r"https://github\.com/([^/]+)/([^/]+)(?:/tree/[^/]+/(.+))?$", homepage)
        if not m:
            print("skip %s: homepage %r is not a GitHub repository" % (module, homepage))
            continue
        owner, repo, subtree = m.group(1), m.group(2), m.group(3)
        entry = catalog.get(module, {})
        for version in sorted(os.listdir(os.path.join(mods, module))):
            if not os.path.isdir(os.path.join(mods, module, version)):
                continue
            if entry.get("mirror"):
                pin = re.search(r"\b[0-9a-f]{40}\b", entry.get("mirror_pin", ""))
                if not pin:
                    print("FAIL %s@%s: mirrored, but mirror_pin names no commit" % (module, version))
                    status = 1
                    continue
                ref = pin.group(0)
            else:
                ref = "v" + version
            key = owner + "/" + repo
            if key not in clones:
                d = os.path.join(work, owner + "-" + repo)
                git("clone", "--quiet", "--filter=blob:none", "--no-checkout",
                    "https://github.com/%s/%s.git" % (owner, repo), d)
                clones[key] = d
            d = clones[key]
            tree = ref + (":" + subtree if subtree else "")
            try:
                data = git("archive", "--format=tar", "--prefix=%s/" % PREFIX, tree, cwd=d)
            except subprocess.CalledProcessError as e:
                print("FAIL %s@%s: cannot archive %s: %s" % (module, version, tree,
                                                             e.stderr.decode(errors="replace").strip()))
                status = 1
                continue
            base = os.path.join(out, "%s@%s" % (module, version))
            with open(base + ".tar", "wb") as f:
                f.write(data)
            with open(base + ".prefix", "w") as f:
                f.write(PREFIX + "\n")
            print("ok   %s@%s: %s %s" % (module, version, key, tree))
    shutil.rmtree(work, ignore_errors=True)
    return status


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(__doc__)
        sys.exit(2)
    sys.exit(main(sys.argv[1], sys.argv[2]))
