#!/usr/bin/env python3
"""Fetch what each registry entry claims to be, for `validate --scan --upstream`.

For every module version this writes `<out>/<module>@<version>.tar`, the
`git archive` of the commit the entry says it was cut from, and
`<out>/<module>@<version>.prefix`, the prefix inside that tar. The Rattle scan
then compares the artifact with it file by file, in memory.

Where the pin comes from:

  * the author's own releases (no `mirror` in site/catalog.json, or a version
    that an object `mirror_pin` leaves out): the tag `v<version>` of the
    repository in the module's `metadata.json` homepage;
  * mirrored versions: the commit in `mirror_pin` in site/catalog.json, one
    text for every version or an object from version to text, which the
    `mirror-*` release notes also record; for a monorepo folder (a homepage of
    the form .../tree/<ref>/<path>) only that subtree is archived.

This inspects Git refs and configuration, uses `git clone --no-checkout` and
`git fetch`, and runs `git archive`. No fetched code is executed. It needs
network access and `git`. CI runs it on every pull request and push, and so does
a maintainer before `validate --scan --upstream`.

Each tag is first resolved to its commit with `git ls-remote`, and the archive
is made from that commit, so a moved tag is seen as moved. Every clone's
branches and tags are refreshed (and pruned) on every run, and a pin must be
reachable from one of them: GitHub serves commits from forks and pull requests
through the parent repository's URL, so a commit that is merely fetchable says
nothing about whether the project ever had it. With `--cache <dir>` the clones
are kept there and reused (CI caches them between runs). Use a dedicated
cache directory. An occupied path must contain a clone with the expected
origin. The fetcher never removes a path supplied by module metadata.

An unreadable module, a missing pin or a failed Git command gets a FAIL line
and the check continues with the next module or version. A Git command that
fails while talking to the server gets up to three attempts. The waits before
retries (2 seconds, then 10) share a 120-second budget across this invocation.
If a wait would exceed the remaining budget the command fails immediately.
Network failures start their diagnostic with "fetch failed".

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
import time

PREFIX = "upstream"
GITHUB = "https://github.com"
WAITS = [2, 10]     # seconds before the second and the third try
patience = [120]    # seconds left to wait in this run, so that one without network still ends


def talking(e):
    """Did this git command fail while it talked to the server? `git archive` does too: the clones have no files."""
    # An invalid tree diagnostic can repeat these words from the requested path.
    return e.cmd[1] in ("ls-remote", "clone", "fetch") or bool(re.search(
        rb"^fatal: could not fetch [0-9a-f]+ from promisor remote(?: .*)?$", e.stderr, re.MULTILINE))


def said(e):
    """What a failed git command printed, on one line."""
    return " ".join(e.stderr.decode(errors="replace").split())


def git(*args, cwd=None):
    for wait in WAITS + [None]:
        start = time.monotonic()
        try:
            return subprocess.run(["git", *args], cwd=cwd, check=True,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout
        except subprocess.CalledProcessError as e:
            patience[0] -= time.monotonic() - start
            if wait is None or wait > patience[0] or not talking(e):
                raise
        patience[0] -= wait
        time.sleep(wait)


def homepage_of(path):
    """The homepage in a module's metadata.json, or ValueError if the file has none to read."""
    try:
        with open(path, "rb") as f:
            homepage = json.load(f).get("homepage", "")
    except OSError:
        raise ValueError("there is no metadata.json") from None
    except (ValueError, RecursionError, AttributeError):
        raise ValueError("metadata.json is not a JSON object") from None
    if not isinstance(homepage, str):
        raise ValueError("the homepage in metadata.json is not text")
    if re.search("[\x00-\x1f\x7f\ud800-\udfff]", homepage):  # no argument for a command
        raise ValueError("the homepage in metadata.json holds a control character or half of one")
    return homepage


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


def prepare_clone(d, url):
    """Only write into a new directory or a clone of this exact repository."""
    if os.path.islink(os.path.dirname(d)) or os.path.islink(d):
        return False
    if not os.path.lexists(d):
        git("clone", "--quiet", "--filter=blob:none", "--no-checkout", url, d)
        return True
    metadata = os.path.join(d, ".git")
    if os.path.islink(metadata) or not os.path.isdir(metadata):
        return False
    origin = git("config", "--local", "--get-all", "remote.origin.url", cwd=d)
    expected = os.fsencode(url) + b"\n"
    # Older caches may retain the homepage's spelling on a case-insensitive
    # volume. Only GitHub treats owner and repository names this way.
    if url.startswith(GITHUB + "/"):
        return origin.lower() == expected.lower()
    return origin == expected


def on_a_ref(d, sha):
    """Is `sha` reachable from one of upstream's branches or tags?"""
    if not has_commit(d, sha):
        return False
    refs = git("for-each-ref", "--contains", sha, "--format=%(refname)",
               "refs/remotes/origin", "refs/tags", cwd=d)
    return bool(refs.strip())


# The commit a mirror_pin names: the rule registry_check commits_named uses, so
# what is compared here is what tools/validate accepted.
COMMIT = re.compile(r"(?<![0-9A-Za-z_])[0-9a-f]{40}(?![0-9A-Za-z_])")


def mirror_pin(entry, version):
    """The text saying which commit `version` was mirrored from, or None if it
    is not a mirror. `mirror_pin` is one text for every version, or an object
    from version to text; a version the object leaves out is the author's own
    release."""
    if not entry.get("mirror"):
        return None
    pin = entry.get("mirror_pin")
    if isinstance(pin, dict):
        if version not in pin:
            return None
        pin = pin[version]
    return pin if isinstance(pin, str) else ""


def main(root, out, cache=None, github=GITHUB):
    os.makedirs(out, exist_ok=True)
    try:
        with open(os.path.join(root, "site", "catalog.json"), "rb") as f:
            tree = json.load(f)
    except (OSError, ValueError):
        tree = None
    catalog = tree.get("modules") if isinstance(tree, dict) else None
    if not isinstance(catalog, dict) or not all(isinstance(entry, dict) for entry in catalog.values()):
        print("FAIL catalog: site/catalog.json must be valid JSON with a modules object whose entries are objects")
        return 1
    work = cache or tempfile.mkdtemp(prefix="upstream-")
    os.makedirs(work, exist_ok=True)
    clones = {}
    status = 0
    mods = os.path.join(root, "modules")
    for module in sorted(os.listdir(mods)):
        if not os.path.isdir(os.path.join(mods, module)):
            continue
        try:
            homepage = homepage_of(os.path.join(mods, module, "metadata.json"))
        except ValueError as e:
            print("FAIL %s: %s" % (module, e))
            status = 1
            continue
        # Match github_path in both validators. Owner and repository become
        # cache directories, so allow leading dots but never an all-dot part.
        m = re.fullmatch(r"https://github\.com/([A-Za-z0-9._+-]+)/([A-Za-z0-9._+-]+)"
                         r"(?:/tree/[^/]+/(.+))?", homepage)
        if not m or not m[1].strip(".") or not m[2].strip("."):
            print("skip %s: homepage %r is not a GitHub repository" % (module, homepage))
            continue
        owner, repo, subtree = m.group(1), m.group(2), m.group(3)
        if github == GITHUB:
            owner, repo = owner.lower(), repo.lower()
        url = "%s/%s/%s.git" % (github, owner, repo)
        key = owner + "/" + repo
        entry = catalog.get(module, {})
        if not isinstance(entry, dict):
            print("FAIL %s: its entry in site/catalog.json is not an object" % module)
            status = 1
            continue
        for version in sorted(os.listdir(os.path.join(mods, module))):
            if not os.path.isdir(os.path.join(mods, module, version)):
                continue
            pin = mirror_pin(entry, version)
            if pin is not None:
                named = COMMIT.findall(pin)
                if len(named) != 1:
                    print("FAIL %s@%s: mirrored, but mirror_pin names %s" % (
                        module, version, "%d commits" % len(named) if named else "no commit"))
                    status = 1
                    continue
                sha, ref = named[0], named[0]
            else:
                ref = "v" + version
                try:
                    sha = resolve(url, ref)
                except subprocess.CalledProcessError as e:
                    print("FAIL %s@%s: fetch failed, so the commit of tag %s of %s is not known: %s"
                          % (module, version, ref, key, said(e)))
                    status = 1
                    continue
                if not sha:
                    print("FAIL %s@%s: %s has no tag %s" % (module, version, key, ref))
                    status = 1
                    continue
            tree = sha + (":" + subtree if subtree else "")
            d = os.path.join(work, owner, repo)
            try:
                if key not in clones:
                    if not prepare_clone(d, url):
                        print("FAIL %s@%s: refusing to reuse cache path for %s" % (module, version, key))
                        status = 1
                        continue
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
                print("FAIL %s@%s: %scannot archive %s (%s): %s" % (
                    module, version, "fetch failed, so " if talking(e) else "", tree, ref, said(e)))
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
    sys.exit(main(args[0], args[1], opts.get("cache"), opts.get("github-base", GITHUB)))
