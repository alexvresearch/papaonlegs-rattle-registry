#!/usr/bin/env python3
"""Write PUBLIC/listed.js: when each version listed in the last week reached main.

    listed.py PUBLIC      (run from the root of a checkout with its history)

The time is that of the commit on main's own line (the merge) that first added the version's source.json. A pull
request's author doesn't choose it. The pages mark a version for 72 hours from then, by the reader's clock. Without
the history there is no file and so no mark; that never stops a deploy.
"""
import json
import os
import re
import subprocess
import sys
import time

KEEP = 7 * 24 * 3600
SOURCE = re.compile(r"modules/([a-z][a-z0-9._-]*)/([A-Za-z0-9._+-]+)/source\.json\Z")


def listed(log):
    """{NAME@VERSION: seconds} from the output of `log`, newest first, so the first time a file was added wins."""
    out, at = {}, None
    for line in log.splitlines():
        if line.startswith("@"):
            at = int(line[1:])
            continue
        found = SOURCE.match(line)
        if found and at is not None:
            out["%s@%s" % found.groups()] = at
    return out


def git(root, *words):
    return subprocess.run(["git", "-C", root, *words], check=True, capture_output=True, text=True).stdout


def write(root, public, now):
    """Write the file, or return False where the history to date the versions by isn't there."""
    out = os.path.join(public, "listed.js")
    if os.path.exists(out):
        os.remove(out)  # one from an earlier run isn't published again
    if git(root, "rev-parse", "--is-shallow-repository").strip() != "false":
        return False
    log = git(root, "log", "--first-parent", "--diff-merges=first-parent", "--no-renames", "--diff-filter=A",
              "--format=@%ct", "--name-only", "--", "modules")
    recent = {spec: at for spec, at in listed(log).items() if now - at < KEEP}
    with open(out, "w", encoding="utf-8") as f:
        f.write("window.LISTED = %s;\n" % json.dumps(recent, sort_keys=True))
    return True


def main(argv):
    if len(argv) != 1:
        sys.exit("usage: listed.py PUBLIC")
    try:
        written = write(".", argv[0], time.time())
    except (OSError, subprocess.CalledProcessError):
        written = False
    if not written:
        print("warning: no git history here to date the versions by: no mark on new versions", file=sys.stderr)


if __name__ == "__main__":
    main(sys.argv[1:])
