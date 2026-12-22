#!/usr/bin/env python3
"""A mirror pin must be on one of upstream's branches or tags.

GitHub serves commits from forks and pull requests through the parent
repository (as refs/pull/<n>/head, and by hash). This builds a local upstream
that does the same, and checks fetch_upstream.py archives a pin on a branch but
refuses one that only a pull-request ref reaches, even when an earlier run left
that commit in the cached clone, and that a homepage naming ".." cannot reach
outside the clone cache. No network.

    python3 -I tools/scan/testdata/test_fetch_upstream.py <repo-root>
"""

import json
import os
import subprocess
import sys
import tempfile


def git(*args, cwd=None):
    env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
               GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid",
               GIT_AUTHOR_DATE="2000-01-01T00:00:00Z", GIT_COMMITTER_DATE="2000-01-01T00:00:00Z")
    return subprocess.run(["git", *args], cwd=cwd, env=env, check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout.decode().strip()


def registry(root, pin):
    os.makedirs(os.path.join(root, "modules", "fx_m", "1.0.0"), exist_ok=True)
    os.makedirs(os.path.join(root, "site"), exist_ok=True)
    with open(os.path.join(root, "modules", "fx_m", "metadata.json"), "w") as f:
        json.dump({"homepage": "https://github.com/own/up", "versions": ["1.0.0"]}, f)
    with open(os.path.join(root, "site", "catalog.json"), "w") as f:
        json.dump({"modules": {"fx_m": {"mirror": True, "mirror_pin": pin}}}, f)


def run(script, root, out, cache, base):
    p = subprocess.run([sys.executable, "-I", script, root, out, "--cache", cache, "--github-base", base],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return p.returncode, p.stdout.decode(), os.path.exists(os.path.join(out, "fx_m@1.0.0.tar"))


def main(argv):
    script = os.path.join(argv[1], "tools", "scan", "fetch_upstream.py")
    t = tempfile.mkdtemp(prefix="fetch-upstream-test-")
    work = os.path.join(t, "work")
    git("init", "-q", "-b", "main", work)
    with open(os.path.join(work, "lib.rt"), "w") as f:
        f.write("pub fn f() {}\n")
    git("add", ".", cwd=work)
    git("commit", "-q", "-m", "upstream", cwd=work)
    good = git("rev-parse", "HEAD", cwd=work)
    with open(os.path.join(work, "lib.rt"), "a") as f:
        f.write("// only in a fork\n")
    git("commit", "-q", "-am", "fork", cwd=work)
    fork = git("rev-parse", "HEAD", cwd=work)
    git("reset", "-q", "--hard", good, cwd=work)
    base = os.path.join(t, "gh")
    bare = os.path.join(base, "own", "up.git")
    git("clone", "-q", "--bare", work, bare)
    # What GitHub does for a pull request from a fork.
    git("push", "-q", bare, "%s:refs/pull/1/head" % fork, cwd=work)
    git("config", "uploadpack.allowFilter", "true", cwd=bare)
    git("config", "uploadpack.allowAnySHA1InWant", "true", cwd=bare)
    url = "file://" + base
    bad = 0

    def check(name, ok, detail):
        nonlocal bad
        print(("ok    " if ok else "FAIL  ") + name + ("" if ok else ": " + detail))
        bad += 0 if ok else 1

    cache = os.path.join(t, "cache")
    r = os.path.join(t, "reg-good")
    registry(r, good)
    rc, out, made = run(script, r, os.path.join(t, "out-good"), cache, url)
    check("a pin on a branch is archived", rc == 0 and made, out)

    # Leave the fork commit in the cached clone, as a fetch by hash would.
    git("fetch", "-q", "origin", fork, cwd=os.path.join(cache, "own", "up"))
    r = os.path.join(t, "reg-fork")
    registry(r, fork)
    rc, out, made = run(script, r, os.path.join(t, "out-fork"), cache, url)
    check("a pin only a pull-request ref reaches is refused",
          rc != 0 and not made and "is on no branch or tag of own/up" in out, out)

    rc, out, made = run(script, r, os.path.join(t, "out-fork2"), os.path.join(t, "cache2"), url)
    check("... also from a fresh clone", rc != 0 and not made and "is on no branch or tag" in out, out)

    # Owner and repository name directories in the cache: ".." must not reach
    # outside it. Before this was checked, the cache's grandparent was rmtree'd.
    outer = os.path.join(t, "outer")
    deep = os.path.join(outer, "cache3")
    os.makedirs(deep)
    with open(os.path.join(outer, "keep"), "w") as f:
        f.write("must survive\n")
    r = os.path.join(t, "reg-dots")
    registry(r, good)
    with open(os.path.join(r, "modules", "fx_m", "metadata.json"), "w") as f:
        json.dump({"homepage": "https://github.com/../..", "versions": ["1.0.0"]}, f)
    rc, out, made = run(script, r, os.path.join(t, "out-dots"), deep, url)
    check("a homepage of https://github.com/../.. touches nothing outside the cache",
          os.path.exists(os.path.join(outer, "keep")) and not made and "is not a GitHub repository" in out, out)
    print("%d case(s) failed" % bad if bad else "every pin case behaves")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
