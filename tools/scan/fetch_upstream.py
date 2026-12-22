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

This only runs `git ls-remote`, `git clone --no-checkout`, `git fetch` and
`git archive`, so nothing from the fetched repositories is executed. It needs
network access and `git`. CI runs it on every pull request and push, and so does
a maintainer before `validate --scan --upstream`.

Each tag is first resolved to its commit with `git ls-remote`, and the archive
is made from that commit, so a moved tag is seen as moved. Every clone's
branches and tags are refreshed (and pruned) on every run, and a pin must be
reachable from one of them: GitHub serves commits from forks and pull requests
through the parent repository's URL, so a commit that is merely fetchable says
nothing about whether the project ever had it. With `--cache <dir>` the clones
are kept there and reused (CI caches them between runs); git names objects by
their hash, so a cached clone can only supply the commit that was asked for.

    python3 -I tools/scan/fetch_upstream.py <registry-root> <out-dir>
        [--cache <dir>] [--github-base <url>]

`--github-base` replaces https://github.com in clone URLs; the tests use it to
point at local repositories.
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


def resolve(url, tag):
    """The commit a tag names, peeled through an annotated tag, or None."""
    out = git("ls-remote", "--tags", url, "refs/tags/" + tag, "refs/tags/" + tag + "^{}").decode()
    plain = peeled = None
    for line in out.splitlines():
        sha, ref = line.split("\t", 1)
        if ref.endswith("^{}"):
            peeled = sha
        else:
            plain = sha
    return peeled or plain


def has_commit(d, sha):
    return subprocess.run(["git", "cat-file", "-e", sha + "^{commit}"], cwd=d,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0


def on_a_ref(d, sha):
    """Is `sha` reachable from one of upstream's branches or tags?"""
    if not has_commit(d, sha):
        return False
    refs = git("for-each-ref", "--contains", sha, "--format=%(refname)",
               "refs/remotes/origin", "refs/tags", cwd=d)
    return bool(refs.strip())


def main(root, out, cache=None, github="https://github.com"):
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(root, "site", "catalog.json"), "rb") as f:
        catalog = json.load(f).get("modules", {})
    work = cache or tempfile.mkdtemp(prefix="upstream-")
    os.makedirs(work, exist_ok=True)
    clones = {}
    status = 0
    mods = os.path.join(root, "modules")
    for module in sorted(os.listdir(mods)):
        if not os.path.isdir(os.path.join(mods, module)):
            continue
        with open(os.path.join(mods, module, "metadata.json"), "rb") as f:
            homepage = json.load(f).get("homepage", "")
        # Owner and repository become directories under the clone cache, so
        # neither may be "." or "..": a homepage of https://github.com/../..
        # would otherwise name (and rmtree) a directory outside it.
        m = re.match(r"https://github\.com/([A-Za-z0-9][A-Za-z0-9._-]*)/([A-Za-z0-9][A-Za-z0-9._-]*)"
                     r"(?:/tree/[^/]+/(.+))?$", homepage)
        if not m:
            print("skip %s: homepage %r is not a GitHub repository" % (module, homepage))
            continue
        owner, repo, subtree = m.group(1), m.group(2), m.group(3)
        url = "%s/%s/%s.git" % (github, owner, repo)
        key = owner + "/" + repo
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
                sha, ref = pin.group(0), pin.group(0)
            else:
                ref = "v" + version
                try:
                    sha = resolve(url, ref)
                except subprocess.CalledProcessError as e:
                    sha = None
                if not sha:
                    print("FAIL %s@%s: %s has no tag %s" % (module, version, key, ref))
                    status = 1
                    continue
            tree = sha + (":" + subtree if subtree else "")
            d = os.path.join(work, owner, repo)
            try:
                if key not in clones:
                    if not os.path.isdir(os.path.join(d, ".git")):
                        shutil.rmtree(d, ignore_errors=True)
                        git("clone", "--quiet", "--filter=blob:none", "--no-checkout", url, d)
                    # Upstream's branches and tags as they are now, and nothing
                    # else: no refs/pull/*, no commits fetched by hash.
                    git("fetch", "--quiet", "--prune", "--filter=blob:none", "origin",
                        "+refs/heads/*:refs/remotes/origin/*", "+refs/tags/*:refs/tags/*", cwd=d)
                    clones[key] = d
                if not on_a_ref(d, sha):
                    print("FAIL %s@%s: %s is on no branch or tag of %s" % (module, version, sha, key))
                    status = 1
                    continue
                data = git("archive", "--format=tar", "--prefix=%s/" % PREFIX, tree, cwd=d)
            except subprocess.CalledProcessError as e:
                print("FAIL %s@%s: cannot archive %s (%s): %s" % (module, version, tree, ref,
                                                                  e.stderr.decode(errors="replace").strip()))
                status = 1
                continue
            base = os.path.join(out, "%s@%s" % (module, version))
            with open(base + ".tar", "wb") as f:
                f.write(data)
            with open(base + ".prefix", "w") as f:
                f.write(PREFIX + "\n")
            print("ok   %s@%s: %s %s (%s)" % (module, version, key, tree, ref))
    if not cache:
        shutil.rmtree(work, ignore_errors=True)
    return status


if __name__ == "__main__":
    args = sys.argv[1:]
    opts = {}
    while len(args) > 2 and args[-2] in ("--cache", "--github-base"):
        opts[args[-2][2:]] = args[-1]
        args = args[:-2]
    if len(args) != 2:
        print(__doc__)
        sys.exit(2)
    sys.exit(main(args[0], args[1], opts.get("cache"), opts.get("github-base", "https://github.com")))
