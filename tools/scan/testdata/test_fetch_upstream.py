#!/usr/bin/env python3
"""A mirror pin must be on one of upstream's branches or tags.

GitHub serves commits from forks and pull requests through the parent
repository (as refs/pull/<n>/head, and by hash). This builds a local upstream
that does the same, and checks fetch_upstream.py archives a pin on a branch but
refuses one that only a pull-request ref reaches, even when an earlier run left
that commit in the cached clone, and that a homepage naming ".." cannot reach
outside the clone cache. With a pin per version, each mirrored version is
compared with its own pin and every other one with its tag. No network.

    python3 -I tools/scan/testdata/test_fetch_upstream.py <repo-root>

It also checks that a module that cannot be read, or a network that fails (played by
a git that fails on cue), neither stops the script nor reads as something else.
"""

import json
import os
import runpy
import subprocess
import sys
import tarfile
import tempfile


def git(*args, cwd=None):
    env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
               GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid",
               GIT_AUTHOR_DATE="2000-01-01T00:00:00Z", GIT_COMMITTER_DATE="2000-01-01T00:00:00Z")
    return subprocess.run(["git", *args], cwd=cwd, env=env, check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout.decode().strip()


def registry(root, pin, versions=("1.0.0",), repo="own/up"):
    for v in versions:
        os.makedirs(os.path.join(root, "modules", "fx_m", v), exist_ok=True)
    os.makedirs(os.path.join(root, "site"), exist_ok=True)
    with open(os.path.join(root, "modules", "fx_m", "metadata.json"), "w") as f:
        json.dump({"homepage": "https://github.com/" + repo, "versions": list(versions)}, f)
    entry = {"repo": repo}
    if pin is not None:
        entry.update(mirror=True, mirror_pin=pin)
    with open(os.path.join(root, "site", "catalog.json"), "w") as f:
        json.dump({"modules": {"fx_m": entry}}, f)


def run(script, root, out, cache, base):
    p = subprocess.run([sys.executable, "-I", script, root, out, "--cache", cache, "--github-base", base],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return p.returncode, p.stdout.decode(), os.path.exists(os.path.join(out, "fx_m@1.0.0.tar"))


# A git whose network fails: the next `left` commands of the kind $FLAKY do not get through.
FLAKY_GIT = """#!/bin/sh
n=$(cat "$LEFT")
if [ "$1" = "$FLAKY" ] && [ "$n" -gt 0 ]; then
    echo $((n - 1)) > "$LEFT"
    if [ "$1" = archive ]; then
        printf "%s\\n" "fatal: unable to access 'x': no answer" "fatal: could not fetch 1234 from promisor remote" >&2
    else echo "fatal: unable to access 'x': no answer" >&2; echo "after $n ms" >&2; fi
    exit 128
fi
PATH=${PATH#*:}; export PATH
exec git "$@"
"""
# The script, but each wait is printed and not waited.
# Each command seems to take $SLOW seconds.
IMPATIENT = ("import itertools, os, runpy, sys, time; time.sleep = lambda s: print('waited %d' % s); del sys.argv[0]; "
             "time.monotonic = itertools.count(0, int(os.environ['SLOW'])).__next__; "
             "runpy.run_path(sys.argv[0], run_name='__main__')")


def run_flaky(kind, times, script, root, t, base, slow=0):
    """run(), without a cache, where the first `times` git commands of this kind fail; and how long each wait was."""
    d = tempfile.mkdtemp(dir=t)
    with open(os.path.join(d, "git"), "w") as f:
        f.write(FLAKY_GIT)
    os.chmod(os.path.join(d, "git"), 0o755)
    with open(os.path.join(d, "left"), "w") as f:
        f.write("%d\n" % times)
    env = dict(os.environ, PATH=d + ":" + os.environ["PATH"], FLAKY=kind, LEFT=os.path.join(d, "left"), SLOW=str(slow))
    p = subprocess.run([sys.executable, "-I", "-c", IMPATIENT, script, root, os.path.join(d, "out"), "--github-base", base],
                       env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    out = p.stdout.decode()
    return (p.returncode, out, os.path.exists(os.path.join(d, "out", "fx_m@1.0.0.tar")),
            [int(line.split()[1]) for line in out.splitlines() if line.startswith("waited ")])


def main(argv):
    with tempfile.TemporaryDirectory(prefix="fetch-upstream-test-") as t:
        return cases(os.path.join(argv[1], "tools", "scan", "fetch_upstream.py"), t)


def cases(script, t):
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

    # Malformed entries cannot be interpreted as an author's release.
    for title, modules in (("a non-object modules field", []), ("a null catalogue entry", {"fx_m": None})):
        r = tempfile.mkdtemp(dir=t)
        registry(r, good)
        with open(os.path.join(r, "site", "catalog.json"), "w") as f:
            json.dump({"modules": modules}, f)
        rc, out, made = run(script, r, tempfile.mkdtemp(dir=t), cache, url)
        check(title + " is refused before fetching", rc == 1 and not made and out.startswith("FAIL catalog:"), out)

    # Leave the fork commit in the cached clone, as a fetch by hash would.
    git("fetch", "-q", "origin", fork, cwd=os.path.join(cache, "own", "up"))
    r = os.path.join(t, "reg-fork")
    registry(r, fork)
    rc, out, made = run(script, r, os.path.join(t, "out-fork"), cache, url)
    check("a pin only a pull-request ref reaches is refused",
          rc != 0 and not made and "is on no branch or tag of own/up" in out, out)

    rc, out, made = run(script, r, os.path.join(t, "out-fork2"), os.path.join(t, "cache2"), url)
    check("... also from a fresh clone", rc != 0 and not made and "is on no branch or tag" in out, out)

    # One network error in hundreds of commands must not fail a run, nor read as something else.
    def released(versions=("1.0.0",), homepage="https://github.com/own/up"):
        """Use a fresh registry. The fetcher reads every version directory, even unlisted ones."""
        r = tempfile.mkdtemp(dir=t)
        registry(r, good)
        for v in versions:
            os.makedirs(os.path.join(r, "modules", "fx_m", v), exist_ok=True)
        with open(os.path.join(r, "modules", "fx_m", "metadata.json"), "w") as f:
            json.dump({"homepage": homepage, "versions": list(versions)}, f)
        with open(os.path.join(r, "site", "catalog.json"), "w") as f:
            f.write('{"modules": {}}')
        return r

    r = released()
    git("tag", "v1.0.0", good, cwd=bare)
    for kind in ("ls-remote", "clone", "fetch", "archive"):
        for times, waits in ((0, []), (1, [2]), (2, [2, 10])):
            rc, out, made, waited = run_flaky(kind, times, script, r, t, url)
            check("git %s failing %d time(s) in a row is tried again" % (kind, times),
                  rc == 0 and made and waited == waits, out)
        rc, out, made, waited = run_flaky(kind, 1000, script, r, t, url)
        check("... and failing for good is said to be that",
              rc == 1 and not made and waited == [2, 10] and "\nFAIL fx_m@1.0.0: fetch failed, so " in out
              and "no tag" not in out and "on no branch" not in out and out.count("\n") == 3, out)
    r = released(["1.0.%d" % n for n in range(40)])
    rc, out, made, waited = run_flaky("ls-remote", 1000, script, r, t, url)
    check("retry waits stop after 120 seconds but every version is tried",
          rc == 1 and out.count("fetch failed") == 40 and waited == [2, 10] * 10, out)
    rc, out, made, waited = run_flaky("ls-remote", 1000, script, r, t, url, slow=60)
    check("the time until a try fails is part of them",
          rc == 1 and out.count("fetch failed") == 40 and waited == [2], out)
    r = released(homepage="https://github.com/own/up/tree/main/no such promisor remote")
    rc, out, made, waited = run_flaky("none", 0, script, r, t, url)
    check("a folder that upstream does not have is no network error",
          rc == 1 and not made and waited == [] and out.startswith("FAIL fx_m@1.0.0: cannot archive ")
          and out.count("\n") == 1, out)
    r = released()
    git("tag", "-d", "v1.0.0", cwd=bare)
    rc, out, made, waited = run_flaky("none", 0, script, r, t, url)
    check("nor is a missing tag", rc == 1 and not made and waited == []
          and out == "FAIL fx_m@1.0.0: own/up has no tag v1.0.0\n", out)

    # A module that cannot be read must not stop the check of those after it.
    r = os.path.join(t, "reg-unread")
    registry(r, good)
    os.makedirs(os.path.join(r, "modules", "aa", "1.0.0"))
    at = os.path.join(r, "modules", "aa", "metadata.json")
    for name, text in (("missing", None), ("empty", ""), ("a trailing comma", '{"homepage": "",}'),
                       ("a list", "[]"), ("not text", '{"homepage": 5}'),
                       ("no argument for git", '{"homepage": "https://github.com/own/up/tree/x/a\\u0000b"}'),
                       ("half a character", '{"homepage": "https://github.com/own/up/tree/x/\\ud800"}'), ("too deep", "[" * 200000)):
        if text is not None:
            with open(at, "w") as f:
                f.write(text)
        with open(os.path.join(r, "site", "catalog.json"), "w") as f:
            json.dump({"modules": {"aa": {}, "fx_m": {"mirror": True, "mirror_pin": good}}}, f)
        rc, out, made = run(script, r, os.path.join(t, "out-unread-" + name), cache, url)
        check("a module whose metadata is %s fails alone" % name,
              rc == 1 and made and out.startswith("FAIL aa: ") and out.count("\n") == 2, out)

    with open(at, "w") as f:
        f.write('{"homepage": "https://github.com/own/up"}')
    for n, pin in enumerate((None, False, 12, [good], {"1.0.0": None})):
        with open(os.path.join(r, "site", "catalog.json"), "w") as f:
            json.dump({"modules": {"aa": {"mirror": True, "mirror_pin": pin},
                                   "fx_m": {"mirror": True, "mirror_pin": good}}}, f)
        rc, out, made = run(script, r, os.path.join(t, "out-pin-%d" % n), cache, url)
        check("a malformed mirror_pin (%s) fails only its own version" % type(pin).__name__,
              rc == 1 and made and out.startswith("FAIL aa@1.0.0: mirrored, but mirror_pin names no commit\n"
                                                  "ok   fx_m@1.0.0: ") and out.count("\n") == 2, out)

    # Owner and repository name directories in the cache: ".." must not reach
    # outside it. Before this was checked, the cache's grandparent was rmtree'd.
    outer = os.path.join(t, "outer")
    deep = os.path.join(outer, "cache3")
    os.makedirs(deep)
    with open(os.path.join(outer, "keep"), "w") as f:
        f.write("must survive\n")
    r = os.path.join(t, "reg-dots")
    for repo in ("../..", "../up", "own/..", "./up", "own/.", "own/..."):
        registry(r, good, repo=repo)
        rc, out, made = run(script, r, os.path.join(t, "out-dots"), deep, url)
        check("a homepage with %s is skipped before accessing a clone" % repo,
              os.path.exists(os.path.join(outer, "keep")) and not made and "is not a GitHub repository" in out, out)

    # Metadata chooses the owner and repository. Neither is permission to
    # overwrite an existing directory or write through a symlink.
    for repo in ("own/up", ".github/workflows"):
        occupied = tempfile.mkdtemp(dir=t)
        destination = os.path.join(occupied, repo)
        os.makedirs(destination)
        sentinel = os.path.join(destination, "keep")
        with open(sentinel, "w") as f:
            f.write("must survive\n")
        registry(r, good, repo=repo)
        rc, out, made = run(script, r, tempfile.mkdtemp(dir=t), occupied, url)
        check("an occupied cache directory survives " + repo,
              rc == 1 and not made and "refusing to reuse" in out and os.path.isfile(sentinel), out)

    registry(r, good)
    for component in ("own", "own/up", "own/up/.git"):
        linked = tempfile.mkdtemp(dir=t)
        path = os.path.join(linked, component)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        os.symlink(os.path.join(cache, component), path)
        rc, out, made = run(script, r, tempfile.mkdtemp(dir=t), linked, url)
        check("refuse a cache symlink at " + component,
              rc == 1 and not made and "refusing to reuse" in out, out)

    unrelated = tempfile.mkdtemp(dir=t)
    git("clone", "-q", "--no-checkout", work, os.path.join(unrelated, "own", "up"))
    rc, out, made = run(script, r, tempfile.mkdtemp(dir=t), unrelated, url)
    check("a different origin is refused even when it contains the pin",
          rc == 1 and not made and "refusing to reuse" in out, out)

    # A cached clone can have been created under another spelling of a
    # GitHub name. Check the reuse decision alone, without fetching.
    prepare_clone = runpy.run_path(script)["prepare_clone"]
    clone = os.path.join(unrelated, "own", "up")
    git("remote", "set-url", "origin", "https://github.com/Own/Up.git", cwd=clone)
    check("GitHub names are case insensitive",
          prepare_clone(clone, "https://github.com/own/up.git"), clone)
    check("other GitHub origins still fail",
          not prepare_clone(clone, "https://github.com/other/up.git"), clone)
    git("remote", "set-url", "origin", url + "/Own/Up.git", cwd=clone)
    check("a local clone URL remains case sensitive",
          not prepare_clone(clone, url + "/own/up.git"), clone)

    # Upstream then tags releases of its own: 2.0.0 on main and, before it,
    # 1.5.0. A pin per version sends each version to the right commit.
    def tag(version, text):
        with open(os.path.join(work, "lib.rt"), "a") as f:
            f.write(text)
        git("commit", "-q", "-am", version, cwd=work)
        git("tag", "v" + version, cwd=work)
        return git("rev-parse", "HEAD", cwd=work)

    later = tag("1.5.0", "// 1.5.0\n")
    tag("2.0.0", "// 2.0.0\n")
    git("push", "-q", "--tags", bare, "main", cwd=work)

    def lib(out_dir, version):
        try:
            with tarfile.open(os.path.join(out_dir, "fx_m@%s.tar" % version)) as tar:
                return tar.extractfile("upstream/lib.rt").read().decode().splitlines()[-1]
        except (OSError, KeyError):
            return None

    # Exercise the repository in probe-source-url-plain without a prebuilt archive.
    repo = "Fx-0wner/.Fx_a-2.rt"
    git("clone", "-q", "--bare", work, os.path.join(base, repo + ".git"))
    r, o = os.path.join(t, "reg-leading-dot"), os.path.join(t, "out-leading-dot")
    registry(r, None, ("2.0.0",), repo)
    rc, out, _ = run(script, r, o, cache, url)
    check("a matching homepage with a leading dot resolves the release tag",
          rc == 0 and lib(o, "2.0.0") == "// 2.0.0", out)

    r, o = os.path.join(t, "reg-mixed"), os.path.join(t, "out-mixed")
    registry(r, {"1.0.0": good + " (main)"}, ("1.0.0", "2.0.0"))
    rc, out, _ = run(script, r, o, cache, url)
    check("a version mirror_pin leaves out is compared with its tag",
          rc == 0 and lib(o, "2.0.0") == "// 2.0.0" and lib(o, "1.0.0") == "pub fn f() {}", out)

    r, o = os.path.join(t, "reg-each"), os.path.join(t, "out-each")
    registry(r, {"1.0.0": good, "2.0.0": later}, ("1.0.0", "2.0.0"))
    rc, out, _ = run(script, r, o, cache, url)
    check("a mirrored version is compared with its own pin, not its tag",
          rc == 0 and lib(o, "2.0.0") == "// 1.5.0" and lib(o, "1.0.0") == "pub fn f() {}", out)

    # The folder part is a case-sensitive Git path. The ref in the web link
    # does not replace the pinned commit when selecting its contents.
    folder = "packages/@Scope/文"
    os.makedirs(os.path.join(work, folder))
    with open(os.path.join(work, folder, "lib.rt"), "w") as f:
        f.write("// scoped library\n")
    git("add", "--", folder, cwd=work)
    git("commit", "-qm", "scoped library", cwd=work)
    scoped = git("rev-parse", "HEAD", cwd=work)
    git("push", "-q", bare, "main", cwd=work)
    r, o = tempfile.mkdtemp(dir=t), tempfile.mkdtemp(dir=t)
    registry(r, scoped, repo="own/up/tree/リリース/" + folder)
    rc, out, made = run(script, r, o, cache, url)
    check("a scoped UTF-8 subtree is archived verbatim from the pin",
          rc == 0 and made and lib(o, "1.0.0") == "// scoped library", out)

    r, o = os.path.join(t, "reg-neither"), os.path.join(t, "out-neither")
    registry(r, {"1.0.0": good}, ("1.0.0", "3.0.0"))
    rc, out, _ = run(script, r, o, cache, url)
    check("a version with neither a pin nor a tag is refused",
          rc != 0 and lib(o, "3.0.0") is None and "FAIL fx_m@3.0.0: own/up has no tag v3.0.0" in out, out)

    for name, pin, why in (("a pin that names no commit", {"1.0.0": "v1.5.0"}, "no commit"),
                           ("a pin that is not text", {"1.0.0": [good]}, "no commit"),
                           ("a pin that names two commits", {"1.0.0": good + " " + later}, "2 commits"),
                           ("a longer hex string", {"1.0.0": good + "0"}, "no commit")):
        r, o = tempfile.mkdtemp(dir=t), tempfile.mkdtemp(dir=t)
        registry(r, pin)
        rc, out, made = run(script, r, o, cache, url)
        check(name + " is refused, not taken for a tag",
              rc != 0 and not made and "mirror_pin names " + why in out, out)
    print("%d case(s) failed" % bad if bad else "every pin case behaves")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
