#!/usr/bin/env python3
"""Run the real Rattle validator on the build droplet, and report to GitHub.

CI runs tools/ci/validate.py, the Python port, because a hosted runner cannot
build Rattle. This runs the Rattle `tools/validate --artifacts --scan
--upstream` itself, on the maintainers' build droplet, for every revision of
every open pull request and for the newest commit of main, and posts the verdict
as the commit status `rattle-validate (droplet)`.

It runs on the maintainer's machine (a systemd user timer, every ten minutes),
not on the droplet and not in Actions: the droplet holds no GitHub token and
has no `gh`, and the repository has no self-hosted runner. This side

  * asks GitHub (through `gh`) what is open and what main is;
  * fetches the commits into a local bare mirror, and packs a trusted tree
    (main, or a pull request from the owner's own branch) and the data under
    test (modules/, bazel_registry.json, site/catalog.json, security/, regular
    files only) into one bundle. A pull request checked with main's tools is
    checked as a data-level merge onto main (merge_data), with main's own data
    alongside, so that only what it is responsible for counts (attribute);
  * ships the bundle and remote.py over `tailscale ssh`, checking sha256 on
    both ends, and runs remote.py under the droplet's lock;
  * posts the commit status. A failure, a wait for main or a pass with notes
    gets one PR comment. A clean pass updates an existing comment. Errors
    leave comments alone.

It never runs Bazel here. What is built on the droplet is only ever a trusted
tree: main's tools for main and for any pull request from a fork, and the pull
request's own tools only when it comes from a branch of this repository opened
by the owner.

    droplet_check.py run [--recheck <sha|pr-number>] [--only main|<pr-number>] [--dry-run]
    droplet_check.py status

State (which SHAs were checked) is in ~/.local/share/rattle-registry/
droplet-check.db, mode 0600 in a 0700 directory. Nothing from the stats
database there is read.
"""

import argparse
import calendar
import collections
import contextlib
import fcntl
import glob
import hashlib
import io
import json
import math
import os
import re
import resource
import secrets
import select
import shutil
import signal
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time
import traceback
import unicodedata
import urllib.parse

REPO = "papaonlegs/rattle-registry"
OWNER = "papaonlegs"
BCR_TREE = "repos/bazelbuild/bazel-central-registry/git/trees/main:modules"
CONTEXT = "rattle-validate (droplet)"
MARKER = "<!-- rattle-validate (droplet) -->"
# An ssh target, or "burst" for a throwaway box that exists only while there is something to check.
HOST = os.environ.get("DROPLET_CHECK_HOST", "burst")
BURST_SIZE = os.environ.get("DROPLET_CHECK_BURST_SIZE", "m")
BURST_TRIES = 3         # an error is retried every run, but each try on a burst box costs money, so after
BURST_WAIT = 6 * 3600   # this many wait this long. --recheck clears it.
MAX_TRIES = 6            # and after this many without a result a pull request has failed: trying is everybody's time
MOST_ERRORS = 20         # and after this many it has, though no other check had a result either
GAVE_UP = "no result in %d tries: push again, or ask a maintainer for another. "
LAST_AFTER = 2            # after this many checks of one head in a row without a verdict, it goes last in the queue
NO_VERDICT = "no verdict:"  # how the description of such a check starts
UNREACHABLE = "build machine unreachable"
STARTED = "started, and no result yet"  # what stays on record if this program or its machine dies during a check
FETCH_TIMEOUT = NO_VERDICT + " fetch_upstream.py exceeded its time limit"
BCR_UNAVAILABLE = "could not read the complete Bazel Central Registry module list, checking again next poll"
BCR_CONFLICT = "FAILED: new module name conflicts with the Bazel Central Registry"
POLICY_UNAVAILABLE = "could not verify current listing permissions, checking again next poll"
NOT_TRIED = 2  # in place of 1, and one more for each further run: there was no time left to look at what this pass rests on
POLICY_DENIED = "FAILED: listing permissions or published data changed, see the PR comment"
NO_JOB = (UNREACHABLE, BCR_UNAVAILABLE, BCR_CONFLICT)
DATA_REFUSED = "the droplet could not safely extract the data"
REMOTE_BASE = "/root/registry-check"
HERE = os.path.dirname(os.path.abspath(__file__))
STATE_DIR = os.path.expanduser("~/.local/share/rattle-registry")
DB_PATH = os.path.join(STATE_DIR, "droplet-check.db")
LOCK_PATH = os.path.join(STATE_DIR, "droplet-check.lock")
MIRROR = os.path.expanduser("~/.cache/rattle-registry/droplet-check/repo.git")
MAIN_COVERED = 100      # how far back the commits are looked for that a check of main's newest one counts for
GIT_MEMORY = 1536 << 20  # limits for each git command, as bytes and seconds
GIT_FILE = 1024 << 20
GIT_OUTPUT = 128 << 20
GIT_TIME = 600
FETCH_TIME = 120         # for the head of one pull request
FETCH_TOTAL = 900        # for the heads of one run; the rest wait for the next one
STALE_LOCK = 300         # a git lock that is older was left behind; the next run starts ten minutes later
REFRESH_TIME = 120       # for looking again at what one saved pass rests on
REFRESH_TOTAL = 900      # for all of them in one run; the rest wait for the next one, without their pass
MAX_STATUSES = 900       # for one commit: GitHub takes a thousand, and the last one must not be a pass by chance
MAX_MIRROR = 4 << 30     # bytes; a larger mirror is thrown away and fetched again
BOX_TIME = 105 * 60      # for one check: waiting for a box, starting it, and the 50 minutes that the job may take
RUN_TIME = 60 * 60       # no new check starts later than this into a run: systemd ends one after three hours
HAD_BOX = "DROPLET-CHECK-STARTED"  # the job's first line
MAX_LISTING = 16 << 20   # names of files
MAX_DATA = 64 << 20
MAX_JSON = 8 << 20      # of one file; Python needs twenty times as much for some
BLOCK = 20000
COMMENT = 65000         # bytes; GitHub takes 65,536 characters
BCR_ADDITIONS = 50
BCR_WIDTH = 160         # ASCII characters per displayed name, including any JSON quoting

DATA_PATHS = ("modules", "bazel_registry.json", "site/catalog.json", "security")
# The list of modules for readers. It changes with the data, and nothing is made from it.
MODULE_LIST = "MODULES.md"
# What the checks on GitHub run, always from the pull request's own files.
HOSTED_CHECKS = (".github", "tools/ci", "tools/check", "tools/scan", "tools/stats", "tools/droplet-check")
# The tree without any file. Git knows it in every repository.
EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
# Paths whose content decides what //tools/validate builds into.
BUILD_PATHS = ("tools", "third_party", "MODULE.bazel", "MODULE.bazel.lock", ".bazelrc",
               ".bazelversion", "BUILD", "BUILD.bazel", "REPO.bazel", "WORKSPACE", "WORKSPACE.bazel")


# ---------------------------------------------------------------------------
# Decisions (pure; tested against recorded API responses)
# ---------------------------------------------------------------------------

def is_owner_pr(pr):
    head = (pr.get("head") or {}).get("repo") or {}
    return head.get("full_name") == REPO and (pr.get("user") or {}).get("login") == OWNER


def within(path, places):
    return any(path == p or path.startswith(p + "/") for p in places)


def hosted(path):
    """Whether the checks on GitHub can run this file. They start Python in the main folder, so a Python file there, or
    in a new folder of it, can take the place of one of Python's own modules. So can a link to such a folder."""
    return (within(path, HOSTED_CHECKS) or path.endswith((".py", ".pyc", ".so")) and not within(path, ("tools", "site"))
            or path.isidentifier() and path != "LICENSE")


def beside_the_data(paths, owner):
    """What to say of the files a pull request changes that no validator looks at: (problems, notes)."""
    beside = [p for p in paths if p != MODULE_LIST and not within(p, DATA_PATHS)]
    if not beside:
        return [], []
    # What somebody runs comes first, so that it can't be behind the names that don't fit.
    beside.sort(key=lambda p: (not hosted(p), not within(p, (*BUILD_PATHS, "site", "firebase.json"))))
    shown = names(beside, 20)
    if len(shown.encode()) > 5200:  # leave room for the warning about untested tools too
        shown = names(beside)
    text = "It changes %s outside of the registry's data, which the validator does not look at: %s." % (
        plural(len(beside), "file"), shown)
    if any(map(hosted, beside)):
        text += (" The checks on GitHub ran with this pull request's own version of their code, so a pass there proves "
                 "nothing until somebody has read it.")
    if owner or not any(within(p, DATA_PATHS) for p in paths):
        return [], [text]
    return [text + " Changes to modules have to come without others: put these in a pull request of their own."], []


def headline(paths, info):
    """What a passing status says besides its counts: "" if there is nothing."""
    said = []
    beside = [p for p in paths if p != MODULE_LIST and not within(p, DATA_PATHS)]
    if beside:
        run = sum(map(hosted, beside))
        said.append("changes %s outside the data%s" % (plural(len(beside), "file"), ", %d run by CI" % run if run else ""))
    if (info or {}).get("accepted"):
        said.append("accepts findings itself")
    return ", ".join(said)


def plan_pr(pr, paths, main_sha, main_key, pr_key):
    """What to build, what to run and what to say, for one pull request revision
    that changes these paths. They come from git (Checker.trees), because GitHub's
    list of them ends at 3,000.

    `merge` is True when the pull request's data is checked as a data-level
    merge onto main (merge_data) and judged only on what it is responsible
    for (attribute): every pull request whose tools are main's. An owner's
    pull request that changes the tools keeps checking its own head with its
    own tools, as before."""
    sha = pr["head"]["sha"]
    problems, notes = beside_the_data(paths, is_owner_pr(pr))
    if is_owner_pr(pr):
        same = pr_key == main_key
        plan = {
            "trust": "owner",
            "tools_sha": sha,
            "tools_key": pr_key,
            "tools_label": "this pull request's own" + (" (the same as main's)" if same else ""),
            "workspace": "src-main" if same else "src-pr",
            "output_base": "registry-check" if same else "registry-check-pr",
            "compare_main": not same,
            "differential": True,
            "merge": same,
        }
    else:
        plan = {
            "trust": "fork" if ((pr.get("head") or {}).get("repo") or {}).get("full_name") != REPO else "other",
            "tools_sha": main_sha,
            "tools_key": main_key,
            "tools_label": "main's",
            "workspace": "src-main",
            "output_base": "registry-check",
            "compare_main": False,
            "differential": False,
            "merge": True,
        }
        tools = [p for p in paths if within(p, BUILD_PATHS)]  # what the validator is built from
        if tools:
            shown = names(tools)
            notes.insert(0, "This pull request changes the validator (%s). Those changes were **not run**: "
                         "a pull request that is not from the owner's own branch is checked with main's tools "
                         "on its data only, so a maintainer has to review the tool changes by hand." % shown)
    if pr.get("mergeable") is False and not plan["merge"]:
        notes.append("This pull request conflicts with main, so there is no merge result to check. Its head was "
                     "checked as it is; entries added to main since it branched are not in it. Rebase or merge "
                     "main and the new revision is checked again.")
    plan["sha"] = sha
    plan["main_sha"] = main_sha
    plan["mergeable"] = pr.get("mergeable")
    plan["problems"], plan["notes"] = problems, notes
    plan["paths"] = paths
    return plan


def plan_main(sha, key):
    return {"trust": "main", "sha": sha, "tools_sha": sha, "tools_key": key, "tools_label": "main's",
            "workspace": "src-main", "output_base": "registry-check", "compare_main": False,
            "differential": True, "merge": False, "problems": [], "notes": []}


# ---------------------------------------------------------------------------
# The data-level merge onto main (pure; tested)
# ---------------------------------------------------------------------------

CATALOG = "site/catalog.json"
ALLOWLIST = "security/allowlist.json"
CAPABILITIES = "security/capabilities.json"
# The module and version folders taken from a pull request. fetch_upstream.py prints these names as they are, and so
# does an older validator: with a space or a line break in one, its lines no longer say what they are about.
FOLDER = re.compile(r"[A-Za-z0-9._+-]+")


def module_of(path):
    """The module a data path belongs to, or None if it is not under modules/."""
    parts = path.split("/")
    return parts[1] if len(parts) >= 2 and parts[0] == "modules" and parts[1] else None


def unreadable(main, changed):
    """The first file of main's own data that a judgement about these changes needs and that can't be read, or None."""
    touched = {module_of(p) for p in changed} - {None}
    for path in (CATALOG, ALLOWLIST, CAPABILITIES, *("modules/%s/metadata.json" % m for m in sorted(touched))):
        if path in main:
            try:
                data = _json(main[path], strict=True)
            except ValueError:
                return path
            if not isinstance(data, dict) or not path.startswith("modules/") and shared_problem(path, data):
                return path
    return None


def withdrawn(before, main, proposed, base, changed):
    """Has main taken back an exception since `before` that this pass may rest on? One of its modules had it, or it is
    a name in `bcr_modules`, which any module may use. One that the pull request brings itself doesn't count."""
    touched = {module_of(p) for p in changed} - {None}

    def exceptions(tree):
        allowlist = obj_in(tree, ALLOWLIST)
        names, entries = allowlist.get("bcr_modules"), allowlist.get("entries")
        keys = {_allow_key(e) for e in entries} if isinstance(entries, list) else set()
        return ({n for n in names if isinstance(n, str)} if isinstance(names, list) else set()) | {
            k for k in keys if k and k[0] in touched}
    return bool(exceptions(before) - exceptions(main) - (exceptions(proposed) - exceptions(base)))


def added_modules(main, proposed, changed):
    """New directories in the proposed merge. An unchanged file on an old, conflicting head adds nothing."""
    def directories(paths):
        return {module_of(p) for p in paths if p.count("/") >= 2} - {None}
    return directories(p for p in changed if p in proposed) - directories(main)


def folded_name(name):
    return re.sub(r"[-_.]+", "_", name).lower()


def bcr_index(reply):
    """Read one complete, nonrecursive Git tree. Only subdirectories represent modules."""
    if not isinstance(reply, dict) or reply.get("truncated") is not False or not isinstance(reply.get("tree"), list):
        raise ValueError("missing or incomplete BCR tree")
    names, seen = {}, set()
    for entry in reply["tree"]:
        if not isinstance(entry, dict) or entry.get("type") not in ("blob", "tree"):
            raise ValueError("unrecognized BCR tree entry")
        path = entry.get("path")
        if (not isinstance(path, str) or path in ("", ".", "..") or "/" in path or not path.isprintable()
                or path in seen):
            raise ValueError("invalid BCR tree path")
        seen.add(path)
        if entry["type"] == "tree":
            names.setdefault(folded_name(path), path)
    if not names:
        raise ValueError("empty BCR module list")
    return names


def name_conflict_report(sha, conflicts):
    """A check before the validator runs needs its own report."""
    lines = [MARKER, "### Registry module names: FAILED", "", "Revision `%s`" % sha[:7], "",
             "Choose a different name for each module below. Its name matches a module in the Bazel Central Registry "
             "when case is ignored and each run of dots, hyphens or underscores counts as one underscore.", ""]
    lines += ["- %s matches %s" % (code(m), code(other)) for m, other in conflicts[:20]]
    if len(conflicts) > 20:
        lines.append("- and %d more" % (len(conflicts) - 20))
    return "\n".join(lines + ["", "The check stopped before running the Rattle validator.", ""])


def folders(tree):
    """{(module, version)} of the version folders with a file in them."""
    return {tuple(p.split("/")[1:3]) for p in tree if module_of(p) and p.count("/") > 2}


def folder_of(path):
    """The module folder of a path under modules/, with the version folder if the file is in one."""
    parts = path.split("/")
    return "/".join(parts[1:3] if len(parts) > 3 else parts[1:2])


def _finite(number):
    x = float(number)
    if not math.isfinite(x):
        raise ValueError("non-finite number")
    return x


class _Fields:
    """Keep object pairs until each value has passed the depth and UTF-8 checks."""
    __slots__ = ("pairs",)

    def __init__(self, pairs):
        self.pairs = pairs


def _checked(value, depth=0):
    if depth >= 100:
        raise ValueError("nested too deep")
    if isinstance(value, _Fields):
        result = {}
        for key, item in value.pairs:
            key.encode("utf-8")
            result.pop(key, None)  # As in tools/ci/compat.py, the last occurrence wins.
            result[key] = _checked(item, depth + 1)
        return result
    if isinstance(value, list):
        for i, item in enumerate(value):
            value[i] = _checked(item, depth + 1)
    elif isinstance(value, str):
        value.encode("utf-8")
    return value


def _json(data, *, strict=False):
    """Parsed JSON, None for a missing file; raises ValueError, also for data that would only break something later:
    too large for this machine once parsed, or nested so deep that it could be read and not written again."""
    if data is None:
        return None
    if len(data) > MAX_JSON:
        raise ValueError("too large")
    try:
        if strict:
            return _checked(json.loads(data.decode("utf-8"), parse_constant=_finite, parse_float=_finite,
                                       object_pairs_hook=_Fields))
        x = json.loads(data.decode("utf-8"))
    except RecursionError:
        raise ValueError("nested too deep") from None
    level = [x]
    for _ in range(100):
        level = [v for y in level if isinstance(y, (dict, list)) for v in (y.values() if isinstance(y, dict) else y)]
        if not level:
            return x
    raise ValueError("nested too deep")


def obj(x, key=None):
    """This, or what is under this key of it, if that is a JSON object, and an empty one otherwise."""
    if key is not None:
        x = x.get(key) if isinstance(x, dict) else None
    return x if isinstance(x, dict) else {}


def obj_in(tree, path, key=None):
    """The same for what a file of a tree holds."""
    try:
        return obj(_json(tree.get(path)), key)
    except ValueError:
        return {}


def _dump(obj):
    # JSON can spell half a surrogate pair and UTF-8 cannot: it stays spelled out, for the validator to judge.
    # No indentation: with it, a small file that is nested deeply grows a hundredfold.
    text = re.sub("[\ud800-\udfff]", lambda m: "\\u%04x" % ord(m.group()), json.dumps(obj, ensure_ascii=False, allow_nan=False))
    return (text + "\n").encode("utf-8")


def _canon(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False)


def shared_problem(path, data):
    """A missing value in a diff means deletion. Reject shapes that would be read as missing."""
    if not isinstance(data, dict):
        return "must be a JSON object"
    if path == CATALOG:
        if not isinstance(data.get("modules"), dict):
            return "must have a modules object"
        for m, entry in data["modules"].items():
            if not isinstance(entry, dict):
                return "must have an object for %s" % code(m)
            pin = entry.get("mirror_pin", "")
            pins = list(pin.values()) if isinstance(pin, dict) else [pin]
            if entry.get("mirror") and not (pins and all(isinstance(x, str) for x in pins)):
                return "must give %s a mirror pin that is text, or has text for each version" % code(m)
    elif path == ALLOWLIST:
        if not isinstance(data.get("entries"), list):
            return "must have an entries array"
        if not isinstance(data.get("bcr_modules", []), list):
            return "makes " + code("bcr_modules") + " something other than a list of names"
    else:
        for m, versions in data.items():
            if not isinstance(versions, dict) or not versions:
                return "must have a nonempty version map for %s" % code(m)
            for v, caps in versions.items():
                if not isinstance(caps, list) or not caps or not all(isinstance(x, str) for x in caps):
                    return "must list the capabilities of %s as text" % code("%s@%s" % (m, v))
    return None


def proposed_file(path, head):
    """Read a changed shared file in full, checking its shape before looking at individual entries."""
    if path not in head:
        raise ValueError("It deletes " + code(path) + ".")
    try:
        new = _json(head[path], strict=True)
    except ValueError:
        raise ValueError("%s with this pull request's changes is not valid JSON, or too large or nested too deep "
                         "for this check." % code(path)) from None
    problem = shared_problem(path, new)
    if problem:
        raise ValueError("%s %s." % (code(path), problem))
    return new


def shared_change(path, head, base, main, owner):
    """Check the proposed file before reducing it to per-entry edits."""
    new = proposed_file(path, head)
    repair = owner and path in base and base[path] == main.get(path)
    try:
        old = _json(base.get(path), strict=True)
    except ValueError:
        if not repair:
            raise ValueError("%s without this pull request's changes is not valid JSON, or too large or nested too deep "
                             "for this check." % code(path)) from None
        old = None
    replace = path in base and shared_problem(path, old) is not None
    if replace and not repair:
        raise ValueError("Only the owner can replace a malformed %s, and only if main still has the same file."
                         % code(path))
    if path == ALLOWLIST:
        extra = set(new) - {"entries", "bcr_modules", "_comment"}
        changed = [k for k in sorted(extra) if k not in obj(old) or _canon(new[k]) != _canon(old[k])]
        if changed:
            raise ValueError("It changes unrecognized keys in %s (%s)." % (code(path), names(changed)))
    again = repeats(path, head[path]) - repeats(path, base.get(path))
    if again:
        raise ValueError("It repeats something in %s that may stand there only once (%s)."
                         % (code(path), names([name for _, name in sorted(again)])))
    return new, old, replace


def comment_changed(new, old):
    return ("_comment" in new) != ("_comment" in obj(old)) or _canon(new.get("_comment")) != _canon(obj(old).get("_comment"))


def checked_bcr_names(allowlist):
    names = allowlist.get("bcr_modules", [])
    if not all(isinstance(x, str) for x in names):
        raise ValueError("The `bcr_modules` in %s must all be text." % code(ALLOWLIST))
    return names


def repeats(path, data):
    """What stands more than once in this JSON file, with the number of further copies: a key of one object, and in the
    allowlist an entry for the same finding or a name in `bcr_modules`. Whoever reads the file sees one of them."""
    out = collections.Counter()

    def fields(pairs):
        for key, n in collections.Counter(k for k, _ in pairs).items():
            out["key", key] += n - 1
        return dict(pairs)
    try:
        # Python refuses to convert a longer number, and other readers don't.
        x = json.loads(data.decode("utf-8"), object_pairs_hook=fields, parse_int=lambda n: int(n) if len(n) < 4000 else n)
    except (AttributeError, ValueError, RecursionError):  # main's can be missing or malformed
        return out
    if path == ALLOWLIST:
        for field, name in (("entries", lambda e: "%s@%s %s" % _allow_key(e) if _allow_key(e) else _canon(e)), ("bcr_modules", _canon)):
            items = obj(x).get(field)
            for item, n in collections.Counter(map(name, items if isinstance(items, list) else [])).items():
                out[field, item] += n - 1
    return out


def whole_file_notes(path, new, old, replace):
    """An owner repair or a run with the owner's own tools uses the file in full."""
    notes = []
    if path == ALLOWLIST:
        additions = set(checked_bcr_names(new))
        if not replace:
            additions -= {x for x in obj(old).get("bcr_modules", []) if isinstance(x, str)}
        if additions:
            shown = bcr_names(additions)
            if shown is None:
                raise ValueError("There are too many or too long `bcr_modules` names in %s." % code(path))
            notes.append("The %sallowlist names %s in `bcr_modules`. A maintainer should confirm each is needed."
                         % ("repaired " if replace else "", shown))
    if path == CATALOG:
        a, b = obj(new), obj(old)
        others = [k for k in sorted(a.keys() | b.keys()) if k != "modules" and
                  (k not in a or k not in b or _canon(a[k]) != _canon(b[k]))]
        if others:
            notes.append("It changes %s in %s." % (names(others), code(path)))
    if path == ALLOWLIST and comment_changed(new, old):
        notes.append("It changes `_comment` in %s." % code(path))
    if replace:
        notes.append("It replaces a malformed %s." % code(path))
    return notes


def repaired_modules(path, new, old):
    """Count changed entries even when the whole file has to be replaced."""
    if path == ALLOWLIST:
        # A whole-file replacement can add or remove one occurrence of an otherwise identical entry.
        counts = collections.Counter()
        for data, delta in ((old, -1), (new, 1)):
            entries = obj(data).get("entries")
            if isinstance(entries, list):
                for e in entries:
                    if isinstance(e, dict) and isinstance(e.get("module"), str):
                        counts[e["module"], _canon(e)] += delta
        return {m for (m, _), count in counts.items() if count}
    key = "modules" if path == CATALOG else None
    a, b = obj(old, key), obj(new, key)
    return {m for m in a.keys() | b.keys() if m not in a or m not in b or _canon(a[m]) != _canon(b[m])}


def _allow_key(e):
    if isinstance(e, dict) and all(isinstance(e.get(k), str) for k in ("module", "version", "finding")):
        return (e["module"], e["version"], e["finding"])
    return None


def changes_yanks(main, head, base, path):
    """Does this pull request change a yank to something main does not already have?"""
    def read(tree):
        if path not in tree:
            return {}
        meta = _json(tree[path])
        if not isinstance(meta, dict):
            raise ValueError("not a metadata object")
        return meta.get("yanked_versions", {})

    old = read(main)
    if path not in head:
        return old != {}  # deleting the module also removes yanks made since the branch point
    new = read(head)
    was = old if main.get(path) == base.get(path) else read(base)
    if not all(isinstance(x, dict) for x in (old, was, new)):
        return _canon(new) not in (_canon(was), _canon(old))

    # On a conflict the head can carry old reasons and omit recent yanks. Look at each entry
    # against the merge base, distinguishing a missing key from a key with a null reason.
    def reason(yanks, version):
        return _canon(yanks[version]) if version in yanks else None

    return any(reason(new, v) not in (reason(was, v), reason(old, v)) for v in was.keys() | new.keys())


def merge_data(main, head, base, changed, owner=False):
    """Lay a pull request's data changes over main's data.

    main, head, base and changed are Checker.trees': the plain data files of
    main as {path: bytes}, two trees whose difference is what the pull request
    changes, and every path that differs between these. Returns (files, info):

      files  main's data, with every changed file under modules/<m>/ taken from
             the head (or removed, if the head removed it), the head's
             site/catalog.json entries for those modules laid over main's key
             by key, and the head's new security/allowlist.json and
             security/capabilities.json entries for them added;
      info   {"touched": [modules], "problems": [...], "notes": [...],
              "accepted": [notes on the findings it accepts itself],
              "conflicts": [module files changed on both sides],
              "changed": versions_changed(main, files),
              "upstream_changed": versions_changed(main, files, upstream=True),
              "new_entries": the places in the merged allowlist of the entries that main's does not have,
              "catalogue_only": the modules of which every version counts as changed only for their catalogue entry}.

    A pull request that is not the owner's may change only the modules whose
    directories it changes. Adding, changing or removing allowlist entries,
    capabilities or catalogue entries of any other module, or changing or
    removing main's own allowlist entries or capabilities, is a problem and is
    not applied; so is a change to any other data file. It may accept a finding of
    a version of its own only if that is a disclosure (classify). Only the owner
    may change yanks, even in a new module. The owner's pull requests may
    change any entry, and each module whose entries they change
    counts as touched. Nobody's module or version folder is applied if its name
    is not a FOLDER; removing one is."""
    problems, notes, accepted, conflicts = [], [], [], []
    files = dict(main)
    refused = {p for p in changed if module_of(p) and p in head
               and not all(FOLDER.fullmatch(n) for n in folder_of(p).split("/"))}
    for name in sorted({folder_of(p) for p in refused}):
        problems.append("It adds or changes files in the folder %s of `modules/`: the names of modules and versions "
                        "may hold only letters, digits, `.`, `_`, `+` and `-`. That was not applied."
                        % code(name, quoted=True))
    changed = [p for p in changed if p not in refused]
    touched = {m for m in (module_of(p) for p in changed) if m}

    pairs, current = {}, {}
    for path in (CATALOG, ALLOWLIST, CAPABILITIES):
        if path not in changed:
            continue
        try:
            new, old, replace = shared_change(path, head, base, main, owner)
            if replace:
                notes[:0] = whole_file_notes(path, new, old, replace)
                touched |= repaired_modules(path, new, old)
                files[path] = head[path]
                continue
        except ValueError as e:
            problems.append("%s That was not applied." % e)
            continue
        # A conflicting merge uses the branch point for the diff, but applies it to main today.
        current[path] = old
        if main.get(path) != base.get(path):
            try:
                current[path] = _json(main.get(path), strict=True)
            except ValueError:
                current[path] = None
            if path in main and shared_problem(path, current[path]):
                problems.append("Main has changed %s and its current file is malformed. These edits were not applied."
                                % code(path))
                continue
        pairs[path] = new, old

    # Which entries of the shared files the head changes (base..head).
    cat_changes = {}
    if CATALOG in pairs:
        cat_h, cat_b = pairs[CATALOG]
        hm, bm = obj(cat_h, "modules"), obj(cat_b, "modules")
        for m in sorted(set(hm) | set(bm)):
            if m not in hm or m not in bm or _canon(hm[m]) != _canon(bm[m]):
                cat_changes[m] = hm.get(m)
        others = sorted(k for k in set(obj(cat_h)) | set(obj(cat_b))
                        if k != "modules" and (k not in cat_h or k not in obj(cat_b) or _canon(cat_h[k]) != _canon(cat_b[k])))
        if others:
            notes.append("Its changes to `site/catalog.json` outside `modules` (%s) were not applied."
                         % names(others))

    allow_added, allow_removed, bcr_added, bcr_removed = [], [], [], []
    if ALLOWLIST in pairs:
        al_h, al_b = pairs[ALLOWLIST]
        if comment_changed(al_h, al_b):
            notes.append("Changes to `_comment` in `security/allowlist.json` were left out.")

        def entries(a):
            e = a.get("entries") if isinstance(a, dict) else None
            return e if isinstance(e, list) else []

        def bcr(a):
            b = a.get("bcr_modules", []) if isinstance(a, dict) else []
            return b if isinstance(b, list) else None

        def beyond(xs, ys):
            have = {_canon(y) for y in ys}
            return [x for x in xs if _canon(x) not in have]
        he, be = entries(al_h), entries(al_b)
        allow_added, allow_removed = beyond(he, be), beyond(be, he)
        hb, bb = bcr(al_h) or [], bcr(al_b) or []
        bcr_added, bcr_removed = beyond(hb, bb), beyond(bb, hb)
        # The validator fails on a value that is not text, so it is not left out quietly.
        for x in bcr_added:
            if not isinstance(x, str):
                problems.append("It adds a value that is not text to `bcr_modules` in "
                                "`security/allowlist.json`; that was not applied.")
        bcr_added = [x for x in bcr_added if isinstance(x, str)]
    cap_changes = {}
    if CAPABILITIES in pairs:
        cap_h, cap_b = pairs[CAPABILITIES]
        for m in sorted(set(obj(cap_h)) | set(obj(cap_b))):
            vh, vb = obj(obj(cap_h).get(m)), obj(obj(cap_b).get(m))
            for v in sorted(set(vh) | set(vb)):
                if v not in vh or v not in vb or _canon(vh[v]) != _canon(vb[v]):
                    cap_changes.setdefault(m, {})[v] = vh.get(v)

    if owner:
        touched |= set(cat_changes) | set(cap_changes)
        touched |= {e["module"] for e in allow_added + allow_removed
                    if isinstance(e, dict) and isinstance(e.get("module"), str)}

    # modules/: file by file, so main's own changes to a touched module stay.
    for p in sorted(changed):
        if module_of(p) is None:
            continue
        if not owner and p.split("/")[2:] == ["metadata.json"]:
            try:
                if changes_yanks(main, head, base, p):
                    problems.append("It changes `yanked_versions` in %s. Only the registry owner may add, change or "
                                    "remove a yank. Open an issue to request a change. Report suspected malware "
                                    "privately as described in `SECURITY.md`." % code(p))
            except ValueError:
                problems.append("It is not possible to check `yanked_versions` in %s. The metadata must be a JSON "
                                "object within the check's size and nesting limits." % code(p))
        if main.get(p) != base.get(p) and head.get(p) != main.get(p):
            conflicts.append(p)
        if p in head:
            files[p] = head[p]
        else:
            files.pop(p, None)

    # site/catalog.json: the touched modules' entries, key by key.
    if cat_changes:
        cat = current[CATALOG]
        if not (isinstance(cat, dict) and isinstance(cat.get("modules"), dict)):
            problems.append("Main's `site/catalog.json` has no modules object, so this pull request's catalogue "
                            "entries could not be laid over it.")
        else:
            applied = False
            for m, entry in cat_changes.items():
                if m not in touched:
                    problems.append("It changes the `site/catalog.json` entry of %s, a module it does not "
                                    "touch; that was not applied." % code(m))
                    continue
                if entry is None:
                    cat["modules"].pop(m, None)
                else:
                    cat["modules"][m] = entry
                applied = True
            if applied:
                files[CATALOG] = _dump(cat)

    # security/allowlist.json: new entries for the touched modules only.
    if allow_added or allow_removed or bcr_added or bcr_removed:
        al = current[ALLOWLIST]
        if not (isinstance(al, dict) and isinstance(al.get("entries"), list)):
            problems.append("Main's `security/allowlist.json` has no entries array, so this pull request's "
                            "entries could not be added to it.")
        else:
            there = folders(files)
            # A replacement is dealt with below. A malformed entry has no key to replace, so only
            # remove the exact value the head deleted. Main may already have corrected it.
            added_keys = {_allow_key(e) for e in allow_added}
            removed_keys = {_allow_key(e) for e in allow_removed} - added_keys - {None}
            malformed = {_canon(e) for e in allow_removed if _allow_key(e) is None}
            applied = False
            kept, mains = [], {}
            for e in al["entries"]:
                k = _allow_key(e)
                remove = k in removed_keys if k is not None else _canon(e) in malformed
                if remove and owner:
                    applied = True
                    continue
                if remove and k is None:
                    problems.append("It removes a malformed entry from main's allowlist. That was not applied.")
                elif remove:
                    problems.append("It removes main's allowlist entry %s; that was not applied." % code("%s@%s %s" % k))
                if k is not None:
                    mains.setdefault(k, len(kept))
                kept.append(e)
            al["entries"] = kept
            for e in allow_added:
                k = _allow_key(e)
                m = e.get("module") if isinstance(e, dict) else None
                if not owner and (not isinstance(m, str) or m not in touched):
                    problems.append("It adds or changes an allowlist entry for %s, a module it does not touch; "
                                    "that was not applied." % code(m if isinstance(m, str) else "?"))
                    continue
                if k is not None and k in mains:
                    if _canon(al["entries"][mains[k]]) == _canon(e):
                        continue  # main already has this exact entry
                    if not owner:
                        problems.append("It changes main's allowlist entry %s; that was not applied."
                                        % code("%s@%s %s" % k))
                        continue
                    al["entries"][mains[k]] = e
                elif not owner and k is not None and k[:2] not in there:
                    # It could seem to be about something else than it is, or wait for a version that nobody has seen.
                    problems.append("It adds an allowlist entry for %s, a version that is not there; that was not applied."
                                    % code("%s@%s" % k[:2]))
                    continue
                elif not owner and k is not None and classify(k[2].replace("%", "%25"))[0] != "disclosure":
                    problems.append("It accepts %s itself. Only a maintainer of this registry may accept that finding. "
                                    "The entry was not applied. Explain why the module needs it so the registry owner "
                                    "can submit the exception and reviewed version together." % code("%s@%s %s" % k))
                    continue
                else:
                    al["entries"].append(e)
                    if not owner and k is not None:
                        accepted.append("It accepts %s itself, for this reason: %s"
                                        % (code("%s@%s %s" % k), code(str(e.get("reason")))))
                applied = True
            if bcr_added:
                have = al.get("bcr_modules") if isinstance(al.get("bcr_modules"), list) else []
                new = set(bcr_added) - {b for b in have if isinstance(b, str)}
                if new:
                    shown = bcr_names(new)
                    if shown is None:
                        problems.insert(0, "It requests %d new `bcr_modules` names. The check can show at most %d "
                                        "Unicode names, each up to %d characters with escapes. None of these "
                                        "additions were applied."
                                        % (len(new), BCR_ADDITIONS, BCR_WIDTH))
                    elif not owner:
                        # With a name there the scan passes over it in every module, so adding one accepts a problem.
                        problems.insert(0, "It adds %s to `bcr_modules` in `security/allowlist.json`. Only a maintainer of "
                                        "this registry may do that, so it was not applied. Explain why the module needs it."
                                        % shown)
                    else:
                        al["bcr_modules"] = have + sorted(new)
                        notes.insert(0, "It adds %s to `bcr_modules` in `security/allowlist.json`. A maintainer should "
                                     "confirm each is needed." % shown)
                        applied = True
            for b in bcr_removed:
                have = al.get("bcr_modules") if isinstance(al.get("bcr_modules"), list) else []
                if b in have and owner:
                    al["bcr_modules"] = [x for x in have if x != b]
                    applied = True
                elif b in have:
                    problems.append("It removes %s from `bcr_modules`; that was not applied."
                                    % code(b if isinstance(b, str) else json.dumps(b)))
            if applied:
                files[ALLOWLIST] = _dump(al)

    # security/capabilities.json: the touched modules' new versions only.
    if cap_changes:
        caps = obj(current[CAPABILITIES])
        applied = False
        for m, versions in cap_changes.items():
            for v, value in versions.items():
                on_main = isinstance(caps.get(m), dict) and v in caps[m]
                same = on_main and _canon(caps[m][v]) == _canon(value)
                if not owner and m not in touched:
                    problems.append("It changes the capabilities of %s in `security/capabilities.json`, a "
                                    "module it does not touch; that was not applied." % code("%s@%s" % (m, v)))
                elif not owner and on_main and not same:
                    problems.append("It changes main's capabilities for %s in `security/capabilities.json`; "
                                    "that was not applied." % code("%s@%s" % (m, v)))
                elif not same:
                    if value is None:
                        obj(caps.get(m)).pop(v, None)
                        if not caps.get(m):
                            caps.pop(m, None)
                    else:
                        if not isinstance(caps.get(m), dict):
                            caps[m] = {}
                        caps[m][v] = value
                    applied = True
        if applied:
            files[CAPABILITIES] = _dump(caps)

    # Every other data file stays main's (the owner's changes are taken).
    for p in sorted(changed):
        if module_of(p) is not None or p in (CATALOG, ALLOWLIST, CAPABILITIES):
            continue
        if not within(p, DATA_PATHS):
            continue
        if owner:
            if p in head:
                files[p] = head[p]
            else:
                files.pop(p, None)
        else:
            problems.append("It changes %s, which only a maintainer may change; that was not applied." % code(p))

    # An exception is for the bytes that somebody looked at. Main's entries can be older than a version of that name.
    had, has = folders(main), folders(files)
    came, went = has - had, had - has
    kept = {_canon(e) for e in allow_entries(files)}  # not those that the same change removes or replaces
    known = [_allow_key(e) for e in allow_entries(main) if _canon(e) in kept]
    early = [k for k in known if k and k[:2] in came and classify(k[2].replace("%", "%25"))[0] != "disclosure"]
    if early:
        shown = names(["%s@%s %s" % k for k in early])
        if owner:
            notes.append("Main's allowlist already accepted this for a version that main did not have: %s. Those entries "
                         "count for the new version too, so look at them again." % shown)
        else:
            problems.append("Main's allowlist has entries for a version that it does not have, left by an earlier one of "
                            "that name: %s. They were not meant for this one. The registry owner has to remove them, or "
                            "submit the version." % shown)
    late = [k for k in map(_allow_key, allow_entries(files)) if k and k[:2] in went]
    if late:
        notes.append("It removes a version and leaves its entries in the allowlist: %s. Remove them too, or they count "
                     "for the next version of that name." % names(["%s@%s %s" % k for k in late]))

    versions = versions_changed(main, files)
    mains = collections.Counter(map(_canon, allow_entries(main)))
    new_entries = []
    for n, e in enumerate(allow_entries(files)):
        mains[_canon(e)] -= 1
        if mains[_canon(e)] < 0:
            new_entries.append(n)
    others = versions_changed({**main, CATALOG: b"{}"}, {**files, CATALOG: b"{}"})
    return files, {"touched": sorted(touched), "problems": problems, "notes": notes, "accepted": accepted,
                   "conflicts": conflicts, "changed": versions, "new_entries": new_entries, "upstream_changed": versions_changed(main, files, upstream=True),
                   "catalogue_only": sorted(m for m in versions if None in versions[m] and None not in others.get(m, ()))}


def allow_entries(tree):
    try:
        x = _json(tree.get(ALLOWLIST))
    except ValueError:
        x = None
    x = x.get("entries") if isinstance(x, dict) else None
    return x if isinstance(x, list) else []


def versions_changed(main, merged, *, upstream=False):
    """{module: [versions]}: what differs between main's data and the merged data. Read from the two trees, so
    that nothing merge_data applies can be missing. None means every version. For fetch_upstream.py count
    changes to version files or where to fetch from. An allowlist entry cannot silence a fetch failure."""
    out = {}

    def add(module, *versions):
        out.setdefault(module, set()).update(versions)

    def both(path, key=None):
        for tree in (main, merged):
            x = obj_in(tree, path)
            yield x if key is None else x.get(key)

    for p in set(main) | set(merged):
        if module_of(p) is None or main.get(p) == merged.get(p):
            continue
        parts = p.split("/")
        if len(parts) > 3:
            add(parts[1], parts[2])
            continue
        if parts[2:] != ["metadata.json"]:
            if not upstream:
                add(parts[1], None)
            continue
        a, b = both(p)
        va, vb = a.get("versions"), b.get("versions")
        if _canon(a.get("homepage", "")) != _canon(b.get("homepage", "")):
            add(parts[1], None)
        elif upstream:
            continue  # fetch_upstream.py walks the version directories, not the metadata list.
        elif isinstance(va, list) and isinstance(vb, list):
            delta = {v for v in va if isinstance(v, str)} ^ {v for v in vb if isinstance(v, str)}
            if delta:
                out.setdefault(parts[1], set()).update(delta)
        else:
            add(parts[1], None)

    def catalog_value(modules, module):
        entry = modules.get(module, {})
        if upstream and isinstance(entry, dict):
            entry = {k: entry[k] for k in ("mirror", "mirror_pin") if k in entry}
        return _canon(entry)

    def pin(entry, version):
        value = obj(entry).get("mirror_pin") if obj(entry).get("mirror") else None
        return _canon(value.get(version) if isinstance(value, dict) else value)

    a, b = (x if isinstance(x, dict) else {} for x in both(CATALOG, "modules"))
    folders = {}  # {module: its version folders}, once for all, because there can be very many of either
    for p in (*main, *merged) if upstream else ():
        if p.count("/") > 2 and module_of(p):
            folders.setdefault(module_of(p), set()).add(p.split("/")[2])
    for m in set(a) | set(b):
        if catalog_value(a, m) != catalog_value(b, m) or (not upstream and (m in a) != (m in b)):
            if upstream and any(isinstance(obj(x.get(m)).get("mirror_pin"), dict) for x in (a, b)):
                # With a pin for each version, a new one says nothing about the others.
                add(m, *(v for v in folders.get(m, ()) if pin(a.get(m), v) != pin(b.get(m), v)))
            else:
                add(m, None)
    if upstream:
        return {m: sorted(vs, key=lambda v: (v is not None, v)) for m, vs in out.items()}
    a, b = ({_canon(e): e for e in x if _allow_key(e)} if isinstance(x, list) else {} for x in both(ALLOWLIST, "entries"))
    for k in set(a) ^ set(b):
        e = a.get(k) or b[k]
        add(e["module"], e["version"])
    a, b = both(CAPABILITIES)
    for m in set(a) | set(b):
        va, vb = (x.get(m) if isinstance(x.get(m), dict) else {} for x in (a, b))
        for v in set(va) | set(vb):
            if _canon(va.get(v)) != _canon(vb.get(v)):
                add(m, v)
    return {m: sorted(vs, key=lambda v: (v is not None, v)) for m, vs in out.items()}


# ---------------------------------------------------------------------------
# What a pull request does to what main has published (pure; tested)
# ---------------------------------------------------------------------------

WITHDRAWAL = "**It removes "


def only_the_url(old, new):
    """Does this source.json differ from main's in the value of `url` and in nothing else? Compared as text, so that no
    reader of JSON can find more in it than this one, such as a key that is there twice."""
    def around_url(data):
        url = obj(_json(data)).get("url")
        if not isinstance(url, str):
            raise ValueError
        # The object is valid. Walk its top-level members to locate the exact string token. The same
        # text might occur in another value, a key, or a nested object.
        text = data.decode("utf-8")
        decoder = json.JSONDecoder()

        def skip(i):
            while text[i] in " \t\n\r":
                i += 1
            return i

        i = skip(skip(0) + 1)  # opening brace
        around = None
        while True:
            key, i = decoder.raw_decode(text, i)
            start = skip(skip(i) + 1)  # colon
            _, i = decoder.raw_decode(text, start)
            if key == "url":
                if around is not None:
                    raise ValueError  # ambiguous even if both spellings give the same value
                around = text[:start], text[i:]
            i = skip(i)
            if text[i] == "}":
                return url.encode("utf-8"), around
            i = skip(i + 1)  # comma

    try:
        a, before = around_url(old)
        b, after = around_url(new)
        return a != b and before == after
    except ValueError:
        return False


def named_owner(repo, login):
    """Is this the login in the name of this repository?"""
    return isinstance(repo, str) and bool(login) and repo.split("/")[0].lower() == login.lower()


def data_but_for_capitals(path):
    """Does `path` differ only in capitals from where the registry keeps data?"""
    places = {x.casefold(): x for x in (*DATA_PATHS, ALLOWLIST, CAPABILITIES)}
    parts = path.split("/")
    starts = ("/".join(parts[:n]) for n in (1, 2))
    return any(places.get(start.casefold(), start) != start for start in starts)


def published(main, head, base, changed, author, owner=False, owned=None, once=()):
    """What a pull request does to the modules that main has: (problems, notes, the versions it removes).

    main, head, base and changed are merge_data's, and author is who opened it, as GitHub gives them. Whoever uses a
    version has pinned its hash, so its files stay as they are, byte for byte, whoever asks. Only the `url` in
    source.json may change, which is noted. The owner may remove a version, and change anything in the module's
    metadata.json and its `repo` in the catalogue: that is noted. Others may only add versions, and only
    to a module of theirs: main names them in its `maintainers`, by id, or by login if it has no id for them, or they
    own its `repo`. `once` are the files that main had and removed: a version's number is not used again."""
    problems, notes, removed = [], [], []
    changed = set(changed)
    after = {p: data for p, data in main.items() if p not in changed}
    after.update((p, head[p]) for p in changed if p in head)

    for p in sorted(changed & after.keys()):
        parts = p.split("/")
        if module_of(p) and (parts[2:] == ["metadata.json"] or parts[3:] == ["source.json"]):
            if len(after[p]) > MAX_JSON:
                problems.append("%s is too large for this check to read." % code(p))
                continue
            again = sorted(key for (_, key), n in repeats(p, after[p]).items() if n > 0)
            if again:
                problems.append("It repeats %s in %s. Each key may stand only once in its object, because programs "
                                "differ in what they make of a second one." % (names(again), code(p)))

    had, has = folders(main), folders(after)
    files = {}  # {module: {version: what is different in its folder}}; "" for what is in none
    for p in sorted(set(main) | set(after)):
        if module_of(p) and main.get(p) != after.get(p):
            parts = p.split("/")
            files.setdefault(parts[1], {}).setdefault(parts[2] if len(parts) > 3 else "", []).append(p)

    def dirs(tree):
        """The module and version folders with something in them."""
        return {"/".join(p.split("/")[1:n]) for p in tree if module_of(p) for n in (2, 3) if p.count("/") >= n}
    there = {n.lower(): n for n in dirs(main) & dirs(after)}
    for n in sorted(dirs(after) - dirs(main)):
        same = there.setdefault(n.lower(), n)
        if same != n and ("/" not in n or n.split("/")[0] == same.split("/")[0]):
            problems.append("It adds the folder %s, and %s %s. On a disk that does not tell upper from lower case, "
                            "such as a Mac's, they are the same." % (
                                code("modules/" + n), "main has" if same in dirs(main) else "also", code("modules/" + same)))

    def different(old, was, new):
        """The keys that the pull request changes the value of, and not to what main has by now."""
        def value(d, k):
            return _canon(d[k]) if k in d else None  # distinct from the JSON text "null"
        return [k for k in sorted(set(was) | set(new)) if value(new, k) not in (value(was, k), value(old, k))]

    def versions(meta):
        x = meta.get("versions")
        return [v for v in x if isinstance(v, str)] if isinstance(x, list) else []

    repos = [{m: e["repo"] for m, e in obj_in(t, CATALOG, "modules").items() if "repo" in obj(e)}
             for t in (main, base, after)]
    login = (author.get("login") or "").lower()

    def show_repo(entries, m):
        return code(_canon(entries[m])) if m in entries else "no value"

    def theirs(m, meta):
        people = meta.get("maintainers")
        people = [x for x in people if isinstance(x, dict)] if isinstance(people, list) else []
        if any(x.get("github_user_id") is not None and x["github_user_id"] == author.get("id") for x in people):
            return True
        # A login alone makes nobody a maintainer: whoever gives one up leaves it for anybody.
        if any(x.get("github_user_id") is not None and isinstance(x.get("github"), str) and x["github"].lower() == login
               for x in people):
            return False  # somebody else has this login now
        repo = repos[0].get(m)
        return bool(login) and named_owner(repo, login) and (owned is None or repo in owned)

    def problem_or_note(what, to_others, to_owner=""):
        (notes if owner else problems).append(what + (to_owner if owner else to_others))

    # Names that differ only in case are the same here too. A module can be there without a version.
    def modules(tree):
        return {p.split("/")[1] for p in tree if module_of(p) and p.count("/") > 1}
    old = {(m.lower(), v.lower()) for m, v in folders(once)}
    lost = {m.lower() for m in modules(once)} - {m.lower() for m in modules(main)}
    back = {m for m in modules(after) if m.lower() in lost}
    if back:
        problem_or_note("It publishes the module %s again, which main had and removed." % names(sorted(back)),
                        " A maintainer of this registry decides whether it comes back.")
    spelled = {}
    for m in sorted(modules(main)):
        spelled.setdefault(folded_name(m), []).append(m)
    for m in sorted(modules(after) - modules(main)):
        alike = spelled.setdefault(folded_name(m), [])
        same = next((n for n in alike if n.lower() != m.lower()), None)  # case alone is looked at above
        alike.append(m)
        if same:
            problem_or_note("It adds the module %s, and %s %s. The names differ only in case, dots, hyphens and "
                            "underscores, so one is easily taken for the other." % (
                                code(m), "main has" if same in modules(main) else "also", code(same)),
                            " Choose another name, or ask a maintainer of this registry.")
    again = sorted((m, v) for m, v in has - had if m not in back and (m.lower(), v.lower()) in old)
    if again:
        problem_or_note("It publishes %s again, which main had and removed." % names(["%s@%s" % x for x in again]),
                        " Whoever used that has pinned its hash, so the number is not free: publish it as a new version.")
    beside = [p for m, by_version in files.items() for p in by_version.get("", []) if p != "modules/%s/metadata.json" % m]
    if beside:
        problem_or_note("It changes %s." % names(beside), " In a module's folder, only `metadata.json` has its place beside "
                        "the versions; anything else is for a maintainer of this registry to change.")

    alike = sorted(p for p in changed if data_but_for_capitals(p))
    if alike:
        problem_or_note("It changes %s. That differs only in capitals from where this registry keeps its data, and on "
                        "a disk that does not tell upper from lower case, such as a Mac's, the two are the same." %
                        names(alike), " Give it another name.")

    repointed = set(different(*repos))
    # Like merge_data, count a change of mode too, even though it changes no bytes in a published version.
    touched = {m for m in (module_of(p) for p in changed) if m}
    if owner:
        touched.update(repointed)
    for m in sorted({module_of(p) for p in main} & touched):
        path = "modules/%s/metadata.json" % m
        old, was, new = (obj_in(t, path) for t in (main, base, after))
        if not owner and not theirs(m, old):
            problems.append("It changes %s, which main has already, and %s is not among its `maintainers` in main's `%s`, "
                            "nor the owner of its `repo` (%s; one that was made after main first named it doesn't count). "
                            "If the module is theirs, a maintainer of this registry adds "
                            "them to `maintainers` on main, and has this pull request checked again."
                            % (code(m), code(author.get("login") or "its author"), path, code(_canon(repos[0].get(m)))))
        before, now = versions(was), versions(new)
        before_set, now_set = set(before), set(now)
        gone = (before_set & set(versions(old))) - now_set
        for v, paths in files.get(m, {}).items():
            source = "modules/%s/%s/source.json" % (m, v)
            if (m, v) not in had:
                continue  # new, or no version
            if (m, v) not in has:
                gone.add(v)
            elif paths == [source] and only_the_url(main.get(source), after.get(source)):
                notes.append("It changes where %s is downloaded from, and nothing else about it: %s, and before that %s."
                             % tuple(code(x) for x in ("%s@%s" % (m, v), _json(after[source])["url"], _json(main[source])["url"])))
            else:
                problems.append("It changes %s, which main has published (%s). Whoever uses that version has pinned its "
                                "hash, so its files stay as they are: publish a new version instead. Only the `url` in "
                                "`source.json` may change." % (code("%s@%s" % (m, v)), names([p.split("/", 3)[3] for p in paths])))
        if gone:
            removed += ["%s@%s" % (m, v) for v in sorted(gone)]
            problem_or_note(WITHDRAWAL + "%s, which main has published.** " % names(removed[-len(gone):]),
                            "A version is withdrawn by the registry owner. Open an issue to request a yank, or report "
                            "suspected malware privately as described in `SECURITY.md`.",
                            "Whoever uses it can then no longer fetch it. That is meant for a malicious version, or one whose "
                            "author asks for it; any other is withdrawn with `yanked_versions`.")
            if path not in after and m not in repos[2]:
                continue  # removing the entire module is already reported as a withdrawal
        # merge_data handles non-owner changes to yanks, including on new modules.
        keys = different(old, was, new)
        yanked = [obj(x, "yanked_versions") for x in (old, was, new)]
        yanks = different(*yanked)
        if (now == new.get("versions") and len(now) == len(now_set)
                and [v for v in now if v in before_set] == [v for v in before if v in now_set]):
            keys = [k for k in keys if k != "versions"]
        if not owner:
            keys = [k for k in keys if k != "yanked_versions"]
        elif isinstance(new.get("yanked_versions", {}), dict) and not any(v in y for v in yanks for y in yanked[:2]):
            keys = [k for k in keys if k != "yanked_versions"]
            if yanks:
                notes.append("It yanks %s. Bazel normally refuses yanked versions when it reads the updated metadata. "
                             "The stated reason is %s."
                             % (names(["%s@%s" % (m, v) for v in yanks]), names([_canon(yanked[2][v]) for v in yanks])))
        if path in main and path not in after:
            problem_or_note("It removes `%s`." % path, " That is for a maintainer of this registry to change.")
        elif keys:
            problem_or_note("It changes %s in `%s`." % (names(keys), path),
                            " For a module that main has, a pull request may only add versions there. Other changes "
                            "are for the registry owner.")
        if m in repointed:
            problem_or_note("It changes the `repo` of %s in `site/catalog.json` from %s to %s."
                            % (code(m), show_repo(repos[0], m), show_repo(repos[2], m)),
                            " That is for a maintainer of this registry to change.")
    return problems, notes, removed


# ---------------------------------------------------------------------------
# What the pull request is responsible for (pure; tested)
# ---------------------------------------------------------------------------

SECURITY_MD = "https://github.com/%s/blob/main/SECURITY.md#acknowledging-a-finding" % REPO
# How every line that fails a validator run starts, whatever follows, and how a line starts that belongs to the
# one before it.
FAILING = ("  FAIL", "  unacknowledged")
CONTINUED = " " * 11
COUNT_DIGITS = 20  # A 64-bit validator count cannot need more, whatever Python's int limit.
# What the validator prints between the structure of the entries and the findings of the scan.
SCAN_HEADING = "malicious-code scan"
# Every line it prints that is not a failure, with SUMMARY and SCAN_SUMMARY. One that only starts like a heading or a
# summary is none of them: it can be what failed.
ESCAPED_REPORT = "Report uses percent-escaped names."
OTHER = re.compile(r"  (ok  |allowed|note) |scan \S+: caps=|%s( \(see SECURITY\.md\))?$|%s$"
                   % (SCAN_HEADING, re.escape(ESCAPED_REPORT)))
# A finding id ends with the line: the path in it may contain spaces.
FINDING = re.compile(r"^  (FAIL|unacknowledged) ([^\s@:]+)@([^\s:]+) (\S.*)$")
CHECK_FAIL = re.compile(r"^  FAIL ([^\s@:]+)(?:@([^\s:]+))?: (.*)$")
SCANNED = re.compile(r"^scan ([^\s@:]+)@([^\s:]+): caps=(\S+) unconfined=\d+ partial=\d+$")
STALE = re.compile(r"^  note stale allowlist entry ([^ @]+)@([^ ]+) (.+)$")
# These labels are also legal module names. Only the registry-wide messages
# use these prefixes. The allowlist also has a count of malformed entries.
GLOBAL_LABELS = {
    "registry": ("bazel_registry.json ", "modules/ "),
    "allowlist": ("security/allowlist.json ", "allowlist entry "),
    "catalog": ("site/catalog.json ",),
    "scan": ("--scan ",),
    "internal": ("per-finding and overall verdicts disagree",),
}
VERSION_ENDS = (": listed in metadata.json but has no directory",
                ": mirror_patch in site/catalog.json names a version metadata.json does not list")
MALFORMED_ENTRIES = re.compile(r"^  FAIL allowlist: (?:([0-9]{1,20})( entr\(y/ies\) .*)|allowlist entry ([0-9]{1,20})( .*))$")
BAD_BCR = "; bcr_modules is not a list of strings"  # at the end of the line that counts the malformed entries

RAW_VERSION = re.compile(r"^  FAIL ([^\s@:]+)@(.*): (.*)$", re.DOTALL)
UPSTREAM_FAIL = re.compile(r"^FAIL ([^\s@:]+)(?:@([^\s:]+))?: (.*)$")
# How the text of a fetch line starts if the network failed, and not what was asked for.
NOT_FETCHED = "fetch failed"
DISCLOSURES = ("claim-dialect-undisclosed", "claim-io-undisclosed", "claim-unsafe-undisclosed", "build-local-path",
               "tar-name-non-ascii")


# Characters that show nothing although Unicode counts them as marks, letters or symbols.
UNSEEN = r"\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u2800\u3164\ufe00-\ufe0e\uffa0\U000e0100-\U000e01ef"
# U+FE0F turns a symbol into an emoji, as keyboards write it. Behind anything else it shows nothing either.
EMOJI = r"(?<![\u203c-\u3299\U0001f000-\U0001faff])\ufe0f(?!\u20e3)"
# Those that a disk takes for plain ones, or that look like a plain letter or digit, or like `-`, `.`, `/` or `_`, only
# in another style. Left out are those that ordinary names have: a sharp s, double-struck letters, full-width marks.
PLAIN = "".join((
    r"\u0132\u0133\u01c4-\u01cc\u01f1-\u01f3\u0261",                      # two letters in one character, and another g
    r"\u017f\u212a\u037e\u1fef\ufb00-\ufb06",                             # a Mac's disk folds or normalizes these
    r"\u2010\u2011\u2024\u2025\u2044\u2212\u2215\u2571\u27cb\u29f8\ufe33\ufe34\ufe4d-\ufe4f\ufe52\ufe63\uff0d-\uff0f\uff3f",  # marks
    r"\uff21-\uff3a\uff41-\uff5a\u216c-\u216f\u217c-\u217f",                # full-width letters, Roman L C D M
    r"\U0001d400-\U0001d537\U0001d56c-\U0001d6a3",                      # mathematical letters, and those of them
    r"\u210a-\u210c\u210e\u2110-\u2113\u211b\u211c\u2128\u212c\u212d\u212f-\u2131\u2133\u2134\u2139",  # with older codes
    r"\U0001d7ce-\U0001d7d7\U0001d7e2-\U0001d7ff\U0001fbf0-\U0001fbf9"))   # digits
# Greek and Cyrillic letters that look like Latin ones. They count in a word that has a plain letter too, and a word of
# only such Cyrillic ones counts by itself. `_` ends a word, as in `λ_calculus`.
GREEK = (r"\u0391\u0392\u0395-\u0397\u0399\u039a\u039c\u039d\u039f\u03a1\u03a4\u03a5\u03a7\u03b1\u03b9\u03ba\u03bd\u03bf\u03c1\u03c5\u03c7"
         r"\u03f2\u03f3\u03f9")
CYRILLIC = (r"\u0405\u0406\u0408\u0410\u0412\u0415\u0417\u041a\u041c-\u041e\u0420-\u0425\u0430\u0433\u0435\u043a\u043e\u043f\u0440\u0441\u0443\u0445"
            r"\u0455\u0456\u0458\u04ae\u04af\u04bb\u04c0\u04cf\u0501\u050c\u051a-\u051d")
TWIN = re.compile("[%s%s]" % (GREEK, CYRILLIC))
# Roman numerals and full-width digits count next to a plain letter only: Chinese and Japanese names have them.
NUMERAL = r"[\u2160-\u217f\uff10-\uff19]"
# The dot over an i or j shows nothing.
LOOKALIKE = re.compile("[%s%s]|%s|[ij]\\u0307|[a-zA-Z]%s|%s[a-zA-Z]|(?:^|[:/])[%s]+(?:[./]|$)"
                       % (UNSEEN, PLAIN, EMOJI, NUMERAL, NUMERAL, CYRILLIC))


def lookalike(name):
    """Could a disk or a reader take this name for another one? True if it hides a character, has one that passes for a
    plain one, or mixes in a letter that looks like one of ours."""
    return bool(LOOKALIKE.search(name)) or any(
        re.search("[a-zA-Z]", word) and TWIN.search(word) for word in re.split(r"[\x00-/:-@\[-`{-\x7f]", name)) or any(
        not c.isprintable() if c.isascii() else unicodedata.category(c) != "Cs" and unicodedata.category(c)[0] in "CZ"
        for c in name)


def classify(finding):
    """("disclosure", None), or ("problem", what kind), for a scan finding id."""
    rule = finding.split(":", 1)[0]
    if rule == "tar-name-non-ascii":
        # The name is as printed, so what it hides may be percent-escaped.
        name = urllib.parse.unquote(finding, errors="surrogateescape")
        if lookalike(name):
            odd = sorted({c for c in name if not (c.isascii() and c.isprintable())})
            more = " and more" if len(odd) > 5 else ""
            return "problem", "a name that can pass for another, with %s%s" % (", ".join("U+%04X" % ord(c) for c in odd[:5]), more)
    if rule.startswith("cap-") or rule.startswith("hatch-") or rule in DISCLOSURES:
        return "disclosure", None
    # A report names each link but cannot tell us where a chain resolves.
    if rule == "tar-link":
        return "problem", "review the target and any intermediate links"
    for prefix, kind in (("provenance-", "provenance"), ("tar-", "archive or tar trick"),
                         ("text-", "text trick"), ("build-", "build-time execution"),
                         ("bazelrc-", "build-time execution"), ("claim-", "claim mismatch"),
                         ("new-cap-", "capability gained since the preceding version or last full release"),
                         ("new-hatch-", "proof escape hatch gained since the preceding version or last full release"),
                         ("artifact-", "integrity")):
        if rule.startswith(prefix):
            return "problem", kind
    if rule in ("binary", "binary-set", "blob", "file-large", "minified", "use-groups-large"):
        return "problem", "binary or opaque content"
    return "problem", "finding"


def scan_start(lines):
    """Where the scan's part of a validator's output starts (0 if there is no heading: all of it could be)."""
    # An older validator prints metadata verbatim before the heading. A version
    # can contain a newline and even an exact copy of the heading.
    headings = (SCAN_HEADING, SCAN_HEADING + " (see SECURITY.md)")
    return next((n for n in reversed(range(len(lines))) if lines[n] in headings), 0)


def failing_item(line, scan=True):
    """What one line of a validator's output says failed (or is stale), or None. Before the scan no line is a
    finding, though a version listed as `1.0.0 cap-x` makes one look like it."""
    m = FINDING.match(line) if scan else None
    # An interrupted report may have no scan heading. Prefer the two known
    # structural diagnostics to treating a raw version as an old FAIL finding.
    if m and not (m.group(1) == "FAIL" and line.endswith(VERSION_ENDS)):
        _, mod, ver, fid = m.groups()
        return {"type": "finding", "module": mod, "version": ver, "finding": fid,
                "key": "finding %s@%s %s" % (mod, ver, fid), "text": "%s@%s %s" % (mod, ver, fid)}
    m = STALE.match(line)
    if m:
        mod, ver, fid = m.groups()
        return {"type": "stale", "module": mod, "version": ver, "finding": fid,
                "key": "stale %s@%s %s" % (mod, ver, fid), "text": line.strip()}
    m = CHECK_FAIL.match(line)
    # These versions come directly from JSON. The final colon and space
    # precede the fixed diagnostic, even if the version contains that pair.
    if line.endswith(VERSION_ENDS):
        m = RAW_VERSION.match(line) or m
    if m:
        mod, ver, detail = m.groups()
        if ver is None and (detail.startswith(GLOBAL_LABELS.get(mod, ())) or
                            mod == "allowlist" and re.match(r"[0-9]+ entr\(y/ies\) ", detail)):
            mod = None
        text = line.strip()[len("FAIL "):].replace("\n", "\\n")
        item = {"type": "check", "module": mod, "version": ver, "key": "check " + line.strip(), "text": text}
        # Two lines about malformed allowlist entries hold a number that a repair of another entry changes: how many
        # there are, and the place of one in the list.
        malformed = MALFORMED_ENTRIES.match(line)
        if malformed:
            item["key"] = "check allowlist " + (malformed.group(2) or malformed.group(4))
            item["count"] = int(malformed.group(1)) if malformed.group(1) else 1
            item["place"] = int(malformed.group(3)) if malformed.group(3) else None
        return item
    if line.startswith(FAILING):
        return {"type": "unread", "module": None, "key": "unread " + line, "text": line.strip()}
    return None


def diagnostic_lines(lines, start):
    """Reassemble a raw version ending in a known diagnostic before the scan.
    An apparent success or note can be part of the version. Stop at each
    failure so it cannot disappear into the previous one. The ranges
    searched for the end of a version do not overlap."""
    n = 0
    boundary = start or len(lines)
    while n < len(lines):
        line = lines[n]
        if n < boundary and line.startswith("  FAIL ") and "@" in line:
            end = n + 1
            last = n
            while end < boundary and not lines[end].startswith(FAILING):
                if lines[end].endswith(VERSION_ENDS):
                    last = end  # The version can itself contain the diagnostic.
                end += 1
            if last > n:
                line = "\n".join(lines[n:last + 1])
                n = last
        yield n, line
        n += 1
    yield n, ""  # flush any continuation at end of output


def failing_items(output, upstream=""):
    """Every failing (or stale-allowlist) line of a validator run, with its
    continuation lines, and every failing line of fetch_upstream.py, as dicts
    with a `key` that compares across runs. `module` and `version` are the real
    ones, `label` and `printed` how the report writes them, which is escaped if
    it says so. A failing line in a form not known
    here is an item too ("unread"): one left out would pass for no failure."""
    items, last = [], None
    # The validator writes LF. Other whitespace belongs to the label.
    lines = output.split("\n")
    start = scan_start(lines)
    report_escaped = ESCAPED_REPORT in lines
    continued = []
    for n, line in diagnostic_lines(lines, start):
        if last and line.startswith(CONTINUED):
            continued.append(line.strip())
            continue
        if continued:
            last["text"] += "; " + "; ".join(continued)
            last["key"] += "\n" + "\n".join(continued)
            continued.clear()
        # This line can tell of two failures, and either can be repaired without the other.
        bcr = line.endswith(BAD_BCR) and MALFORMED_ENTRIES.match(line)
        last = failing_item(line[:-len(BAD_BCR)] if bcr else line, n >= start)
        if last and last["module"] is not None:
            last["label"], last["printed"] = last["module"], last["version"]
            if report_escaped:
                for k in ("module", "version"):
                    last[k] = last[k] and urllib.parse.unquote(last[k], errors="surrogateescape")
        if last and not (bcr and not last["count"]):
            items.append(last)
        if bcr:
            last = {"type": "check", "module": None, "version": None, "key": "check allowlist" + BAD_BCR,
                    "text": "allowlist: " + BAD_BCR[2:]}
            items.append(last)
    for line in (upstream or "").split("\n"):
        m = UPSTREAM_FAIL.match(line)
        if m:
            mod, ver, _ = m.groups()
            items.append({"type": "upstream", "module": mod, "version": ver,
                          "key": "upstream " + line.strip(), "text": line.strip()[len("FAIL "):]})
        elif line.startswith("FAIL"):
            items.append({"type": "unread", "module": None, "key": "unread " + line, "text": line.strip()})
    return items


def known_line(line):
    """Is this in a form the validator is known to print, for a failure or for anything else?"""
    return line.startswith(FAILING) or any(form.match(line) for form in (OTHER, SUMMARY, SCAN_SUMMARY))


def unknown_diagnostics(lines):
    """Compare whole diagnostics, so a hash belongs to the line above it even in an unfamiliar format."""
    block = []
    for line in lines:
        if line.startswith(CONTINUED):
            if block and line.strip():
                block.append(line)
            continue
        if block:
            yield "\n".join(block)
            block.clear()
        if line.strip() and not known_line(line):
            block.append(line)
    if block:
        yield "\n".join(block)


def badge_rows(output, scanned):
    """Collect scan results and which of them have evidence outside a diagnostic.

    Older validators print paths verbatim. A multiline allowed finding can
    be recognized from the actual allowlist, and stale entries are printed
    only after the last job. Keep *all* candidate values for the mismatch
    check so an ambiguous continuation cannot hide a contradictory row.
    """
    continuations = collections.defaultdict(list)
    entries = obj_in(scanned or {}, ALLOWLIST).get("entries")
    for entry in entries if isinstance(entries, list) else []:
        key = _allow_key(entry)
        if key:
            first, *rest = ("  allowed %s@%s %s" % key).split("\n")
            if rest:
                continuations[first].append(rest)

    lines = output.split("\n")
    found, evidence = {}, set()
    label, through = None, -1
    for n in range(scan_start(lines), len(lines)):
        line = lines[n]
        row = SCANNED.match(line)
        if row:
            found.setdefault(row.group(1, 2), []).append(row.group(3).split(","))
            if n > through:
                evidence.add(row.group(1, 2))
                label = "%s@%s" % row.group(1, 2)
        elif n <= through:
            continue
        elif line.startswith("  note stale allowlist entry "):
            break
        elif line.startswith("  allowed "):
            # An allowed finding always belongs to the preceding job.
            # Otherwise its apparent last line is not independent evidence.
            if not label or not line.startswith("  allowed " + label + " "):
                through = n + 1
            for rest in continuations.get(line, ()):
                if lines[n + 1:n + 1 + len(rest)] == rest:
                    through = max(through, n + len(rest))
    return found, evidence


def badges(output, capabilities, changed, files=None, scanned=None):
    """Where security/capabilities.json, which the site's badges are made from, does not say what this run's scan found
    about the versions a pull request changes (versions_changed), as problems. Check the proposed files even when
    the validator scanned the owner's branch directly. Without a tree, require a result for every named version."""
    if summary_line(output)[0] is None:
        return []  # it did not finish, and counts as failed for that
    # Without its artifact a version looks like one that can do nothing, and fails for that already.
    unread = {(i["module"], i["version"]) for i in failing_items(output)
              if i["type"] == "finding" and i["finding"] in ("artifact-missing", "artifact-not-gzip")}
    found, evidence = badge_rows(output, files if scanned is None else scanned)
    out = []
    for key in ((m, v) for m in sorted(changed) for v in changed[m] if v):
        entries, name = obj(capabilities, key[0]), code("%s@%s" % key)
        source = "modules/%s/%s/source.json" % key
        if files is not None and source not in files:
            if key[1] in entries:
                out.append("`security/capabilities.json` has an entry for %s, which is not there." % name)
            continue
        if files is not None and scanned is not None and scanned.get(source) != files[source]:
            out.append("The scan did not check the merged `source.json` for %s. Update the branch from main." % name)
            continue
        if key not in evidence:
            out.append("The scan has no result for %s, so its capabilities cannot be checked." % name)
            continue
        said = entries.get(key[1])
        other = [x for x in found[key] if x != said]
        if other and key not in unread:
            out.append("`security/capabilities.json` %s for %s, and the scan found %s. The site shows what that file says, "
                       "so it has to be the same." % ("has nothing" if said is None else "says " + code(_canon(said)), name,
                                                      code(_canon(other[0]))))
    return out


def run_items(run, main_output=None):
    """Everything a run failed on: its failing_items, and an item of type "run" for each failure that its exit
    statuses and its own counts tell of and no line read here does, naming the lines that could be about it:
    those in no form known here that main's run (`main_output`) does not print. `run` is a validator run with
    the output and exit status of its fetch_upstream.py as "upstream" and "upstream_exit"."""
    output, log = run.get("output", ""), run.get("upstream", "")
    fetched = run.get("upstream_exit", 0)
    # remote.py lists one reason per line when it declines to start the fetch.
    # Even a module whose name begins with FAIL is part of that list.
    header, _, reasons = log.partition("\n")
    refused = fetched is None and header == "refused to run fetch_upstream.py:" and bool(reasons.strip())
    items = failing_items(output, "" if refused else log)

    lines = output.split("\n")
    unknown = list(unknown_diagnostics(lines))

    def add(key, text, about=()):
        items.append({"type": "run", "module": None, "key": key, "text": text, "about": about})
    could_be = list(unknown)
    # Main can print more information. Only unmatched occurrences distinguish the PR's run.
    main = collections.Counter(unknown_diagnostics((main_output or "").split("\n")))
    extra = list((collections.Counter(unknown) - main).elements())
    new = names([line.strip() for line in extra])
    # Show main's own diagnostics in the report, but it has no extra lines relative to itself.
    unknown = [] if main_output is None else sorted(extra)
    new = new and "; it does not know " + new
    start = scan_start(lines)
    before, in_scan = (sum(line.startswith(FAILING) for line in part) for part in (lines[:start], lines[start:]))
    word, n = summary_line(output)
    m = next(filter(None, map(SCAN_SUMMARY.match, reversed(lines[start:]))), None)
    if m and len(m.group(2)) > COUNT_DIGITS:
        word, m = None, None  # no trustworthy summary of this run
    scan = int(m.group(2)) if m and m.group(1) == "FAILED" else 0
    # Each failure is one line, and the last line of all counts the whole scan as one more.
    structure = (n if word == "FAILED" else 0) - (scan > 0)
    if not start:  # no heading to tell them apart by
        before, in_scan = max(before + in_scan - scan, 0), min(before + in_scan, scan)
    if word is None or run.get("timeout"):
        last = output.rstrip("\n").split("\n")[-1]
        add("unfinished", "the validator did not finish (exit %s)%s"
            % (run.get("exit"), "; its last line is " + code(last) if last else ""))
    elif (structure, scan) != (before, in_scan):
        # A missing line can be the same after another, understood failure is fixed. But if we read
        # MORE failures than were counted, which counts contradict each other matters too.
        if before > structure or in_scan > scan:
            unknown = (word, before if before > structure else None, in_scan if in_scan > scan else None, unknown)
        add("count %d %d %s" % (structure - before, scan - in_scan, unknown),
            "the validator counted %d failure(s) in the entries and %d in the scan, and this check reads %d and %d "
            "in its output%s" % (structure, scan, before, in_scan, new), could_be)
    elif (run.get("exit") or m and m.group(1) == "FAILED") and not structure + scan:
        add("exit %s" % unknown, "the validator failed (exit %d) without saying on what%s" % (run.get("exit") or 0, new),
            could_be)
    if refused:
        for reason in reasons.split("\n"):
            if reason.strip():
                add("refused " + reason, "the droplet refused to run fetch_upstream.py: %s" % code(reason))
        return items
    # fetch_upstream.py exits with 1 for the lines it prints; any other failure is that it did not get through.
    upstream = log.rstrip("\n").split("\n")
    said = any(line.startswith("FAIL") for line in upstream)
    crashed = any(line.startswith("Traceback ") for line in upstream)
    if crashed or fetched not in (0, 1) or (fetched == 1 and not said):
        # stderr and stdout are combined. Buffered progress can appear after
        # the traceback. FAIL lines already count separately in failing_items.
        diagnostics = [line for line in upstream if line.strip() and not line.startswith(("skip ", "ok ", "FAIL"))]
        cause = "\n".join(diagnostics)
        why = diagnostics[-1] if diagnostics else upstream[-1] if upstream[-1] and not said else "exit %s" % fetched
        key = "unknown refusal " + log if fetched is None else "fetch %s %s" % (fetched, cause)
        add(key, "fetch_upstream.py did not finish, so where some of the modules come from was not "
                 "checked: %s" % code(why))
    return items


def is_escaped(run):
    """Does this report write out percent signs and characters that don't show?"""
    return ESCAPED_REPORT in run.get("output", "").split("\n")


def reads_catalogue(item):
    """Could this failing line depend on the module's catalogue entry? A lost artifact, for one, can't."""
    if item["type"] == "finding":
        return item["finding"].startswith("claim-")
    return item["type"] != "check" or CATALOG in item["text"]


NO_ARTIFACT = "artifact is not in the cache, so its integrity could not be checked"


def unfetched(run):
    """The modules of which the box says itself that it could not fetch something: a download that failed there, or a
    line of fetch_upstream.py that says so. More artifacts than it takes, or two of one name, are not among them."""
    lines = filter(None, map(UPSTREAM_FAIL.match, run.get("upstream", "").split("\n")))
    return set(run.get("unfetched", [])) | {m.group(1) for m in lines if m.group(3).startswith(NOT_FETCHED)}


def attribute(run, baseline, changed, upstream_changed=None, catalogue_only=(), new_entries=()):
    """Split what the merged tree's run failed on into this pull request's part and main's.

    Something is main's only if main's own data, under the same tools, fails on it too: as often as it does
    there, and never if it is about a version this pull request changes (`changed`, from versions_changed),
    which main's line says nothing about. Fetch lines use their own set of changes if known. For a module in
    `catalogue_only`, a change to all versions counts only for lines that can depend on the catalogue. An allowlist
    entry is main's only if its place is not in `new_entries`, and failures that no line tells of are main's only if
    no line in an unknown form, which could be about them, names a version this pull request changes.
    Without main's own run, everything is the pull request's. What is left about a version that it does not change is
    nobody's if the box could not fetch something of that module for one of the runs: it says that a check was not
    made, or main's run could not say it too. So is what a version that it does change lacks only because GitHub gave
    no answer about its artifact. Returns ({module: group}, main's failing items, the modules of
    nobody's items); the registry-wide group is under ""."""
    base = run_items(baseline) if baseline is not None else []
    on_main = [i for i in base if i["type"] != "stale"]
    left = collections.Counter()
    for i in base:
        left[i["key"]] += i.get("count", 1)
    changed = {m: set(vs) for m, vs in changed.items()}
    upstream_changed = changed if upstream_changed is None else {m: set(vs) for m, vs in upstream_changed.items()}
    # The box and address_free() take what looks like an address out of the fetch's lines, also out of a version.
    fetched = {(ipv4_free("%s@%s" % (m, v or "")), v is None) for m, vs in upstream_changed.items() for v in vs}
    named = {m if v is None else "%s@%s" % (m, v) for m, vs in changed.items() for v in vs}

    def names_a_change(text):
        words = re.findall(r"[\w.+-]+(?:@[\w.+-]+)?", text)
        return any(w in named or w.split("@")[0] in named for word in words for w in (word, word.rstrip(".")))

    def affected(item):
        """Does this line depend on something that the pull request changes?"""
        module, version = item["module"], item.get("version") or ""
        versions = changed.get(module, ())
        if item["type"] == "upstream":
            return ("%s@%s" % (module, version), False) in fetched or (module + "@", True) in fetched
        if item["type"] == "run":
            return any(map(names_a_change, item["about"]))
        if module in catalogue_only and item["type"] == "finding" and item["finding"].startswith("provenance-"):
            # Of a catalogue entry, only what the fetch reads too decides where a version comes from.
            return version in versions or not {None, version}.isdisjoint(upstream_changed.get(module, ()))
        return item.get("place") in new_entries or version in versions or None in versions and (
            module not in catalogue_only or reads_catalogue(item))

    report_escaped = is_escaped(run)
    groups, lost, shared = {}, set(), set()
    not_here = unfetched(run) | (unfetched(baseline) if baseline is not None else set())
    gone = {v.rpartition("@")[0] for v in run.get("unfetched_versions", [])}

    def seems_new(item):
        """Without an earlier version, whatever a version can do looks like something that it gained."""
        return item["type"] == "finding" and item["finding"].startswith(("new-cap-", "new-hatch-")) and item["module"] in gone
    unanswered = set(run.get("unanswered", []))

    def not_read(item):
        """Does this say only that the artifact isn't there?"""
        return "%s@%s" % (item["module"], item.get("version")) in unanswered and (
            item["type"] == "stale" or item["type"] == "finding" and item["finding"] == "artifact-missing" or
            item["type"] == "check" and item["text"].endswith(NO_ARTIFACT))
    diagnostics = []
    for i in run_items(run, baseline["output"] if baseline is not None else ""):
        theirs, n = affected(i), i.get("count", 1)
        if left[i["key"]] >= n and (i["type"] == "stale" or not theirs):
            left[i["key"]] -= n
            shared.add(i["key"])
            continue
        if not_read(i) or i["type"] != "stale" and i["module"] in not_here and (not theirs or seems_new(i)):
            lost.add(i["module"])
            continue
        g = groups.setdefault(i["module"] or "", {"problems": [], "disclosures": [], "notes": []})
        if "label" in i:
            g["label"] = i["label"]
        if i["type"] == "stale":
            g["notes"].append("allowlist entry %s matches no finding" % code("%s@%s %s" % (i["label"], i["printed"],
                                                                                          i["finding"])))
        elif i["type"] == "run":
            # A run can have many failing lines before its own final diagnostics.
            diagnostics.append(i["text"])
        elif i["type"] == "finding":
            kind, what = classify(i["finding"])
            if kind == "disclosure" and report_escaped and unescaped(i["finding"]) is None:
                g["problems"].append("invalid UTF-8, fix upstream: %s" % code(i["text"]))
            elif kind == "disclosure":
                g["disclosures"].append((i["printed"], i["finding"]))
            else:
                g["problems"].append("%s: %s" % (what, code(i["text"])))
        elif i["type"] == "unread":
            g["problems"].append("a failing line this check does not know: %s" % code(i["text"]))
        elif i["type"] == "upstream":
            what = "mirror pin not on a ref" if "on no branch or tag" in i["text"] else "provenance"
            g["problems"].append("%s: %s" % (what, code(i["text"])))
        else:
            what = "integrity" if any(s in i["text"] for s in ("integrity mismatch", "integrity is not", "artifact")) else "structure"
            g["problems"].append("%s: %s" % (what, code(i["text"])))
    if diagnostics:
        groups[""]["problems"][:0] = diagnostics
    for item in on_main:
        item["confirmed"] = item["key"] in shared
        item["affected"] = affected(item)
    return groups, on_main, lost


def whole(run, result):
    """A validator run, with the output of the fetch_upstream.py before it and the modules a download failed for."""
    fetched = result.get("fetch_upstream") or {}
    return dict(run, upstream=fetched.get("output", ""), upstream_exit=fetched.get("exit", 0),
                upstream_timeout=fetched.get("timeout"), unanswered=result.get("unanswered", []),
                unfetched=result.get("unfetched", []), unfetched_versions=result.get("unfetched_versions", []))


def no_verdict(modules):
    """The description of an error that comes only from what the box could not fetch for these modules."""
    more = " and %d more" % (len(modules) - 3) if len(modules) > 3 else ""
    return NO_VERDICT + " something could not be fetched on the box for %s%s; checked again" % (
        ", ".join(sorted(modules)[:3]), more)


def unescaped(text):
    """What an escaped report writes as `text`, or None if that is not UTF-8: no allowlist entry can name it."""
    try:
        return urllib.parse.unquote(text, errors="strict")
    except UnicodeDecodeError:
        return None


def allowlist_stub(module, disclosures, room=BLOCK, *, report_escaped=False):
    """The entries to paste into security/allowlist.json, with each reason left to write, and how many of the last
    ones are left out because they don't fit. An entry is never cut: it would name another finding. An escaped report
    writes out percent signs and characters that don't show, and an entry needs the original."""
    out = []
    for v, f in disclosures:
        entry = ""
        m, v, f = (unescaped(x) if report_escaped else x for x in (module, v, f))
        if len(f) <= room:  # an entry is longer than its finding
            entry = printable(json.dumps({"module": m, "version": v, "finding": f, "reason": ""}, indent=2), "\n")
        room -= len(entry.encode()) + 2
        if not entry or room < 0:
            break
        out.append(entry)
    return ",\n".join(out), len(disclosures) - len(out)


def escaped(text, keep=""):
    """How each character of `text` is shown. Those that don't print are written out, and so is every 80th backtick
    in a row: cmark-gfm takes at most 80 around a span and 255 around a block. That escape is JSON's as well, so a
    pasted allowlist entry still names exactly the finding it came from."""
    out, ticks = [], 0
    for c in text:
        ticks = (ticks + 1) % 80 if c == "`" else 0
        if c == "`":
            out.append(c if ticks else r"\u0060")
        else:
            out.append(c if c.isprintable() or c in keep else c.encode("unicode_escape").decode())
    return out


def printable(text, keep=""):
    return "".join(escaped(text, keep))


def code(text, limit=300, *, quoted=False):
    """`text` as a Markdown code span on one line, cut if it is very long. The owner's token posts the comment,
    and anyone can open a pull request: every string that comes from one goes through this, or into a fenced
    block, so that nothing in it is live."""
    # Neither JSON quoting nor printable shortens its input. One extra character tells us whether to show an ellipsis.
    text = text[:limit + 1]
    text = printable(json.dumps(text) if quoted else text) or " "
    if len(text) > limit:
        text = text[:limit] + "…"
    ticks = "`" * (max([len(m) for m in re.findall(r"`+", text)] + [0]) + 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return ticks + pad + text + pad + ticks


def names(texts, limit=10):
    """The first of these strings as code spans, and how many more there are."""
    more = len(texts) - limit
    return ", ".join(code(t, 120) for t in texts[:limit]) + (" and %d more" % more if more > 0 else "")


def bcr_names(new):
    """Show every distinct addition in full, or apply none. Quote unusual names
    so that e.g. spaces, literal backslashes and escapes can be told apart.
    Even a full list fits comfortably in the first bullet of the merge notes."""
    if len(new) > BCR_ADDITIONS:
        return None
    out = []
    for name in sorted(new):
        if len(name) > BCR_WIDTH or re.search(r"[\ud800-\udfff]", name):
            return None
        shown = name if FOLDER.fullmatch(name) else json.dumps(name).replace("`", r"\u0060")
        if len(shown) > BCR_WIDTH:
            return None
        out.append(code(shown))
    return ", ".join(out)


def bounded(items, room=12000, render=str):
    """Budget one source of bullets at a time, including the list markers and newlines."""
    out = []
    for item in items:
        item = render(item)
        room -= len(item.encode()) + 3
        if room < 0:
            return out + ["and %d more" % (len(items) - len(out))]
        out.append(item)
    return out


def plan_notes(plan):
    """Give withdrawals first place without spending the other notices' budget."""
    withdrawals, others = [], []
    for note in plan["notes"]:
        (withdrawals if note.startswith(WITHDRAWAL) else others).append(note)
    return bounded(withdrawals) + bounded(others)


def bullets(items, room=12000):
    return ["- " + item for item in bounded(items, room)]


def problems_heading(problems):
    return "**Problems** (%d): these have to be fixed, or explained to a maintainer." % len(problems)


def plural(n, word):
    return "%d %s%s" % (n, word, "" if n == 1 else "s")


def scoped_verdict(plan, result):
    """(state, description, notes, blocks, sections) for a pull request checked
    as a data-level merge onto main. sections are the markdown lines of the
    per-module report."""
    merge = plan.get("merge_info") or {"touched": [], "problems": [], "notes": [], "conflicts": []}
    notes = plan_notes(plan) + bounded(merge["notes"])
    nonplain = plan.get("nonplain")
    blocks = []
    if result is None:
        return "error", UNREACHABLE, notes, blocks, []
    if result.get("error"):
        return "error", "droplet run failed: " + result["error"], notes, blocks, []
    if result.get("refused"):
        reason = [code(result["refused"])] + ([nonplain] if nonplain else [])
        return "failure", DATA_REFUSED, reason + notes, blocks, []
    builds = result.get("builds", {})
    if not builds.get("tools", {}).get("ok"):
        blocks.append(("Bazel build of the tools (last lines)", builds.get("tools", {}).get("log", "")))
        plan["mains"] = True
        return "error", "main's tools/validate did not build on the droplet", notes, blocks, []
    if result.get("live_hooks"):
        notes.append("The droplet's clone cache has %d git hook(s) that are not samples; a maintainer should look."
                     % result["live_hooks"])
    if (result.get("fetch_upstream") or {}).get("timeout"):
        # How long it takes is up to the network, and what it didn't get to looks like a failure of the data.
        blocks.append(("fetch_upstream.py problems (provenance)", result["fetch_upstream"].get("output", "")))
        return "error", FETCH_TIMEOUT, notes, blocks, []
    runs = result.get("runs", [])
    if not runs:
        return "error", "the validator did not run", notes, blocks, []

    run = whole(runs[0], result)
    title = "Rattle `tools/validate --artifacts --scan --upstream` on the merged data, %s tools" % plan["tools_label"]
    blocks.append((title, run["output"]))
    if run["upstream_exit"] != 0:
        blocks.append(("fetch_upstream.py problems (provenance)", run["upstream"]))
    passes = run["exit"] == 0 and summary_line(run["output"])[0] == "PASS"
    baseline = result.get("baseline")
    main_fails = False
    if baseline is not None:
        baseline = whole(baseline, baseline)
    if baseline is not None and baseline["upstream_timeout"]:
        # What main's own data fails is not known then.
        if not passes or run["upstream_exit"] != 0 or reports_failures(run["output"]):
            # Both fetches share the time, so this can be up to the pull request: it counts as a try.
            return "error", FETCH_TIMEOUT, notes, blocks, []
        notes.append("No completed comparison because fetch_upstream.py exceeded its time limit on main's own data.")
        baseline = None
    if baseline is not None:
        if baseline.get("timeout") or baseline.get("exit", 0) < 0 or summary_line(baseline["output"])[0] is None:
            # Keep both logs for a dry run. Only the description goes to GitHub on error.
            blocks.append(("unfinished validator run on main's own data", baseline["output"]))
            if baseline.get("timeout"):
                data = "both the merged data and main's own data" if run.get("timeout") else "main's own data"
                desc = "the validator timed out on " + data
            else:
                desc = "the validator did not finish on main's own data"
                if isinstance(baseline.get("exit"), int):
                    desc += " (exit %d)" % baseline["exit"]
            if not passes or reports_failures(run["output"]):
                plan["mains"] = True
                return "error", desc, notes, blocks, []
            notes.append("No completed comparison because " + desc + ".")
            baseline = None  # nor does what it printed until then say that main fails
        else:
            main_fails = baseline.get("exit") != 0 or summary_line(baseline["output"])[0] == "FAILED"
    changed = merge.get("changed") or {}
    groups, on_main, lost = attribute(run, baseline, changed, merge.get("upstream_changed"),
                                      merge.get("catalogue_only") or (), merge.get("new_entries") or ())
    if lost:
        notes.append("Something could not be fetched on the box for %s. What follows from that is not counted here."
                     % names(sorted(lost), 5))
    if nonplain or merge["problems"]:
        registry = groups.setdefault("", {"problems": [], "disclosures": [], "notes": []})
        registry["problems"][:0] = [nonplain] if nonplain else []
        registry["merge"] = merge["problems"]

    # Two identical contradictory PASS reports can leave no problems attributed to the PR.
    # The merged run still has no passing verdict. A genuinely clean run can repair main.
    if on_main:
        if not main_fails and reports_failures(baseline["output"]):
            main_fails = True
        if passes and reports_failures(run["output"]):
            passes = False

    n_prob = sum(len(g["problems"]) + len(g.get("merge", ())) for g in groups.values())
    n_disc = sum(len(g["disclosures"]) for g in groups.values())
    mods = sorted(set(merge["touched"]) | {m for m in groups if m})
    desc = "%s: %s, %s needed" % (plural(len(mods), "module"), plural(n_prob, "problem"),
                                  plural(n_disc, "disclosure"))
    conflicted = plan.get("conflicted_files") or []
    if plan.get("mergeable") is False or conflicted:
        desc += "; conflicts with main"
        shown = " (%s)" % names(conflicted) if conflicted else ""
        notes.append("This pull request conflicts with main%s. Its data was checked as a merge onto main all the "
                     "same, so the conflict changes nothing below, but it has to be resolved before merging."
                     % shown)
    if merge["conflicts"]:
        notes.append("Files of the modules it touches that main has also changed since it branched (this pull "
                     "request's version was used): %s" % names(merge["conflicts"]))
    ok = n_prob == 0 and n_disc == 0
    diff = result.get("differential")
    diff_block = []
    if plan.get("differential"):
        if diff is None:
            notes.append("The differential (Rattle vs tools/ci Python port) did not run.")
            ok = False
        else:
            if diff["exit"] != 0:
                notes.append("The Python port in tools/ci disagrees with the Rattle validator: %s"
                             % code(diff["output"].strip().split("\n")[-1]))
                ok = False
                desc += "; Python port differs"
            diff_block.append(("tools/ci/differential.py: Rattle binary vs the Python port", diff["output"]))
    # A run that failed is never a success, whatever the lines above were taken for: if none of them is the pull
    # request's, it has no verdict yet, and none if the box could not fetch what it needs. One that passed is a
    # success even if main fails, or nothing could repair main.
    state = "failure" if not ok else "error" if lost else "success" if passes else "pending"
    if main_fails and state != "pending":
        # A fetch lost only on main is not a repair by a PR that adds a different version.
        # Preserve failures confirmed by both runs and ones whose inputs actually changed.
        missing = unfetched(baseline) - unfetched(run)
        on_main = [i for i in on_main if i["confirmed"] or i["affected"] or i["module"] not in missing]
        main_fails = bool(on_main)
    if state == "error":
        desc = no_verdict(lost)
        plan["mains"] = not lost & set(merge["touched"])
    elif state == "pending":
        desc += "; main is failing, not this PR: checked again once main passes"
    elif main_fails:
        desc += "; main is failing too" if state == "failure" else "; main is failing, and passes with this PR merged"

    # A long comment is cut at the end, so every problem comes before any disclosure, and main's state between them.
    def heading(m):
        return ["", "#### " + (code(m) if m else "Registry-wide")]
    sections = []
    for m in sorted(groups):
        g = groups[m]
        # What was not applied has room of its own: the lines before it are as long as a pull request makes them.
        lists = [part for part in (g["problems"], g.get("merge")) if part]
        if lists:
            sections += heading(m) + ["", problems_heading(sum(lists, [])), ""]
            for part in lists:
                sections += bullets(part)
    if state == "success" and not any(g["notes"] for g in groups.values()):
        sections = ["", "Nothing to fix: every module this pull request touches checks out."]

    if main_fails:
        listed = sorted({i["text"] for i in on_main})
        plan["main_failing"], plan["main_lines"] = sorted({i["module"] or "the registry" for i in on_main}), listed[:20]
        if state == "failure":
            what = (". Those are main's to fix, and count against this pull request only where they are about a "
                    "version it changes.")
        elif not passes:
            what = (", and this pull request adds nothing to that. There is no verdict while its own run fails on "
                    "them too; it is checked again once main passes.")
        else:
            what = ", but with this pull request merged everything passes."
        sections += ["", "#### main is failing" + (", not this pull request" if state == "pending" else ""), "",
                     "Main's own data fails the same tools (%s, below)%s" % (plural(len(listed), "line"), what)]
        blocks.append(("what main's own data fails on", "\n".join(listed)))

    for m in sorted(groups):
        g = groups[m]
        if g["disclosures"] or g["notes"]:
            sections += heading(m)
        if g["disclosures"]:
            sections += ["", "**Disclosures needed** (%d): not a sign of anything wrong, but each has to be "
                         "acknowledged in `security/allowlist.json` with a reason a reviewer can check "
                         "([SECURITY.md](%s))." % (len(g["disclosures"]), SECURITY_MD), ""]
            sections += bullets([code("%s@%s %s" % (g["label"], v, f)) for v, f in g["disclosures"]])
            if any(f.startswith("claim-") for _, f in g["disclosures"]):
                sections += ["", "A `claim-*-undisclosed` finding is better fixed by saying it in the module's "
                             "`caveats` in `site/catalog.json` than by an allowlist entry."]
            stub, left = allowlist_stub(g["label"], g["disclosures"], report_escaped=is_escaped(run))
            f = fence(stub)
            if stub:
                sections += ["", "<details><summary>Entries to add to <code>security/allowlist.json</code> "
                             "(write each <code>reason</code>: what the code does, and why that is expected)</summary>",
                             "", f + "json", stub, f, "", "</details>"]
            if left:
                sections += ["", "%d more %s too long to show here." % (left, "entry is" if left == 1 else "entries are")]
        if g["notes"]:
            sections += [""] + bullets(["note: " + n for n in g["notes"]])

    notes += bounded(merge.get("accepted", []), 4000)
    notes += bounded(result.get("notes", []), 8000, code)
    return state, desc, notes, blocks + diff_block, sections


SUMMARY = re.compile(r"^(PASS|FAILED) — (\d+) (check|problem)")
SCAN_SUMMARY = re.compile(r"^(PASS|FAILED) - (\d+) ")


def reports_failures(output):
    return any(line.startswith(FAILING + ("FAILED - ",)) for line in output.split("\n"))


def summary_line(output):
    for line in reversed(output.split("\n")):
        m = SUMMARY.match(line)
        if m:
            if len(m.group(2)) > COUNT_DIGITS:
                break
            return m.group(1), int(m.group(2))
    return None, None


def verdict(plan, result):
    """(state, description, notes, blocks) for a remote result.

    state is a commit-status state; blocks are (title, text) shown collapsed."""
    notes = plan_notes(plan)
    blocks = []
    if result is None:
        return "error", UNREACHABLE, notes, blocks
    if result.get("error"):
        return "error", "droplet run failed: " + result["error"], notes, blocks
    if result.get("refused"):
        return "failure", DATA_REFUSED, notes + [code(result["refused"])], blocks
    builds = result.get("builds", {})
    if not builds.get("tools", {}).get("ok"):
        log = builds.get("tools", {}).get("log", "")
        blocks.append(("Bazel build of the tools (last lines)", log))
        if plan["trust"] == "owner" and plan["workspace"] == "src-pr":
            return "failure", "this PR's tools/validate does not build", notes, blocks
        plan["mains"] = True
        return "error", "main's tools/validate did not build on the droplet", notes, blocks
    if result.get("live_hooks"):
        notes.append("The droplet's clone cache has %d git hook(s) that are not samples; a maintainer should look."
                     % result["live_hooks"])
    fu = result.get("fetch_upstream") or {}
    if fu.get("exit"):
        blocks.append(("fetch_upstream.py problems (provenance)", fu.get("output", "")))
    if fu.get("timeout"):
        return "error", FETCH_TIMEOUT, notes, blocks
    runs = result.get("runs", [])
    if not runs:
        return "error", "the validator did not run", notes, blocks
    first = runs[0]
    word, n = summary_line(first["output"])
    title = "Rattle `tools/validate --artifacts --scan --upstream`, %s tools" % plan["tools_label"]
    blocks.insert(0, (title, first["output"]))
    contradictory = word == "PASS" and reports_failures(first["output"])
    ok = first["exit"] == 0 and word == "PASS" and not first.get("timeout") and not contradictory
    if len(runs) > 1:
        other = runs[1]
        w2, _ = summary_line(other["output"])
        other_contradictory = w2 == "PASS" and reports_failures(other["output"])
        if first.get("timeout") or other.get("timeout"):
            who = "main's validator" if other.get("timeout") else "this pull request's validator"
            if first.get("timeout") and other.get("timeout"):
                who = "both validators"
            notes.append("The comparison did not finish because %s timed out." % who)
        elif not word or not w2:
            notes.append("The comparison did not finish because a validator returned no summary.")
        elif first["exit"] < 0 or other["exit"] < 0:
            notes.append("The comparison did not finish because a validator was stopped by a signal.")
        elif contradictory or other_contradictory:
            who = "main's validator" if other_contradictory else "this pull request's validator"
            if contradictory and other_contradictory:
                who = "both validators"
            notes.append("The comparison is inconclusive because %s reported failures despite a PASS summary." % who)
        elif (other["exit"] == 0 and w2 == "PASS") != ok:
            notes.append("main's tools disagree with this pull request's tools on this data: main's say **%s**. "
                         "The verdict above is from the pull request's own tools." % w2)
        blocks.append(("for comparison: the same data under main's tools", other["output"]))
    diff = result.get("differential")
    diff_ok = True
    if plan.get("differential"):
        if diff is None:
            notes.append("The differential (Rattle vs tools/ci Python port) did not run.")
            diff_ok = False
        else:
            diff_ok = diff["exit"] == 0
            if not diff_ok:
                notes.append("The Python port in tools/ci disagrees with the Rattle validator: %s"
                             % code(diff["output"].strip().split("\n")[-1]))
            blocks.append(("tools/ci/differential.py: Rattle binary vs the Python port", diff["output"]))
    notes += bounded(result.get("notes", []), 8000, code)
    tools = "main's tools" if plan["tools_label"] == "main's" else "PR's own tools"
    # On main the box can be at fault, too, and a failure there is final: nobody can push a new head for it.
    unfinished = "error" if plan["trust"] == "main" else "failure"
    if first.get("timeout"):
        return unfinished, "the validator timed out, " + tools, notes, blocks
    if first["exit"] < 0:
        return unfinished, "the validator stopped on signal %d, %s" % (-first["exit"], tools), notes, blocks
    if ok and diff_ok:
        desc = "PASS: %s checks, %s" % (n, tools)
        if notes:
            desc += ", with notes"
        return "success", desc, notes, blocks
    if not ok and diff_ok:
        run = whole(first, result)
        failed = {i["module"] for i in run_items(run) if i["type"] != "stale"}
        if failed and failed <= unfetched(run):
            plan["mains"] = "touched" in plan and not failed & plan["touched"]
            return "error", no_verdict(failed), notes, blocks
    if contradictory:
        desc = "FAILED: validator reported failures despite a PASS summary, " + tools
    elif not ok:
        desc = "FAILED: %s problem(s), %s" % (n, tools) if word == "FAILED" else "FAILED (exit %d), %s" % (first["exit"], tools)
        if word is None and first["exit"] == 0:
            desc = "FAILED: validator returned no summary, " + tools
    else:
        desc = "validator passes, but the Python port differs"
    if any("conflicts with main" in x for x in notes):
        desc += "; conflicts with main"
    return "failure", desc, notes, blocks


def fence(text):
    run = max([len(m) for m in re.findall(r"`+", text)] + [2])
    return "`" * (run + 1)


def clip(text, limit=BLOCK):
    """A log for its fenced block, with its middle cut out if it is too long as shown. What is cut is counted in the
    log's own characters. An arbitrarily large middle is neither copied nor escaped."""
    end = len(text)
    while end and text[end - 1] == "\n":
        end -= 1
    first, last = limit // 2, limit - limit // 2
    if end <= limit:
        head = tail = escaped(text[:end], "\n\t")
        if sum(map(len, head)) <= limit:
            return "".join(head)
    else:
        head, tail = escaped(text[:first], "\n\t"), escaped(text[end - last:end], "\n\t")

    def fit(shown, room):
        """As many of these as there is room for."""
        for n, c in enumerate(shown):
            if len(c) > room:
                return shown[:n]
            room -= len(c)
        return shown
    head, tail = fit(head, first), fit(tail[::-1], last)[::-1]
    return "%s\n[... %d characters cut ...]\n%s" % ("".join(head), end - len(head) - len(tail), "".join(tail))


def comment_body(plan, state, desc, notes, blocks, sections=None):
    head = {"success": "PASS", "failure": "FAILED", "error": "ERROR", "pending": "NO VERDICT YET"}.get(state, state)
    if plan.get("merge"):
        main7 = (plan.get("main_sha") or plan["tools_sha"])[:7]
        who = {"owner": "a pull request from the owner's own branch",
               "fork": "a pull request from a fork",
               "other": "not the owner's pull request"}[plan["trust"]]
        lines = [MARKER,
                 "### Rattle validator on the build droplet: %s" % head,
                 "",
                 "Revision `%s`, %s. **%s.**" % (plan["sha"][:7], who, desc),
                 "",
                 "Its data was checked as a merge onto main (`%s`), with main's tools: main's registry, with this "
                 "pull request's changes to the modules it adds or changes laid over it (their files, catalogue "
                 "entries and new allowlist entries). Only what it is responsible for counts: what main's own data "
                 "also fails on is not this pull request's, unless it is about a version this pull request changes. "
                 "**Problems** need a fix or maintainer review. **Disclosures** are "
                 "not a sign of anything wrong, but each has to be acknowledged, with a reason, before the module "
                 "is served." % main7,
                 "",
                 "This is the real Rattle `tools/validate`, built on the maintainers' build machine; CI's `validate` "
                 "job runs its Python port on the pull request as it is. This comment is edited for each new "
                 "revision rather than posted again."]
    else:
        who = {"owner": "a pull request from the owner's own branch: it was checked with its own tools",
               "fork": "a pull request from a fork: its data was checked with main's tools (main at `%s`)" % plan["tools_sha"][:7],
               "other": "not the owner's pull request: its data was checked with main's tools (main at `%s`)" % plan["tools_sha"][:7],
               "main": "main"}[plan["trust"]]
        lines = [MARKER,
                 "### Rattle validator on the build droplet: %s" % head,
                 "",
                 "Revision `%s`, %s. %s." % (plan["sha"][:7], who, desc),
                 "",
                 "This is the real Rattle `tools/validate`, built on the maintainers' build machine; CI's `validate` job "
                 "runs its Python port. This comment is edited for each new revision rather than posted again."]
    if notes:
        # Both verdicts already limited each source of notes independently.
        lines += ["", "**Notes**", ""] + ["- " + n for n in notes]
    if sections:
        lines += sections
    for title, text in blocks:
        text = clip(text)
        f = fence(text)
        lines += ["", "<details><summary>%s</summary>" % title, "", f + "text", text, f, "", "</details>"]
    body = "\n".join(lines) + "\n"
    if len(body.encode()) > COMMENT:
        # After a whole line, because half a code span is live Markdown.
        lines[4:4] = ["**This report is too long for one comment, so its end is missing.**", ""]
        body = "\n".join(lines).encode()[:COMMENT].rpartition(b"\n")[0].decode() + "\n"
    return body


def ipv4_free(text):
    return re.sub(r"(?<![@\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])", "<address>", text)


def address_free(result):
    """A result without anything shaped like an address in the texts that could hold the box's own: logs, git's
    messages, errors. remote.py did so too. What the validator printed, and the versions without an answer that are
    compared with it, are only what is in the data, and have to stay as they are: a version can look like an address, and the entries to paste are made from it."""
    if result is None:
        return None  # both verdicts report the machine as unreachable

    def clean(x):
        if isinstance(x, dict):
            return {k: clean(v) for k, v in x.items()}
        if isinstance(x, list):
            return [clean(v) for v in x]
        return ipv4_free(x) if isinstance(x, str) else x
    out = {k: v if k in ("runs", "baseline", "unanswered") else clean(v) for k, v in result.items()}
    if out.get("baseline"):
        out["baseline"] = dict(clean(out["baseline"]), output=out["baseline"]["output"])
    return out


# ---------------------------------------------------------------------------
# GitHub, through gh
# ---------------------------------------------------------------------------

class GitHubFailed(RuntimeError):
    """GitHub gave no answer, or refused: not the doing of the pull request that is being checked."""


class GitHub:
    def __init__(self, token=None):
        self.env = dict(os.environ, GH_TOKEN=token) if token else None

    def api(self, method, path, body=None):
        cmd = ["gh", "api", "--method", method, "-H", "Accept: application/vnd.github+json", path]
        if body is not None:
            cmd += ["--input", "-"]
        try:
            p = subprocess.run(cmd, input=json.dumps(body).encode() if body is not None else None,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120, env=self.env)
        except subprocess.TimeoutExpired:
            raise GitHubFailed("gh api %s %s: no answer after 120 seconds" % (method, path)) from None
        if p.returncode != 0:
            raise GitHubFailed("gh api %s %s: %s" % (method, path, p.stderr.decode(errors="replace").strip()))
        return json.loads(p.stdout) if p.stdout.strip() else None

    def pages(self, path):
        """Every item of a list. One pull request that closes while the pages are read moves the later ones up, past
        where the next page starts, so a list of them that needs more than one page is read until nothing new comes."""
        first = self.read_pages(path)
        if "/pulls?" not in path or len(first) < 100:
            return first
        found = {p["number"]: p for p in first}
        for _ in range(3):
            before = len(found)
            for p in self.read_pages(path):
                found.setdefault(p["number"], p)
            if len(found) == before:
                break
        return list(found.values())

    def read_pages(self, path):
        out, page = [], 1
        sep = "&" if "?" in path else "?"
        while True:
            got = self.api("GET", "%s%sper_page=100&page=%d" % (path, sep, page))
            out += got
            if len(got) < 100:
                return out
            page += 1


# ---------------------------------------------------------------------------
# The local mirror
# ---------------------------------------------------------------------------

class Moved(RuntimeError):
    """The pull request was closed, or got another head, while its check ran."""


class GitFailed(RuntimeError):
    """`code` is git's exit status, or None if this program stopped it."""
    def __init__(self, what, code=None):
        super().__init__(what)
        self.code = code


class TooMuch(GitFailed):
    """What a pull request holds is over a limit, and will be the next time too."""


def git_limits():
    """What git reads is a pull request's doing: with folders in folders, a small push can list more files than fit in
    any memory. Without a limit the kernel would stop this program, before it could note whose fault that was."""
    for what, most in ((resource.RLIMIT_DATA, GIT_MEMORY), (resource.RLIMIT_FSIZE, GIT_FILE)):
        hard = resource.getrlimit(what)[1]
        resource.setrlimit(what, (most if hard == resource.RLIM_INFINITY else min(most, hard), hard))


def end(p):
    """Stop a command and what it started. git tidies up after a SIGTERM."""
    for how in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(p.pid, how)
        except OSError:
            pass
        try:
            p.wait(5)
        except subprocess.TimeoutExpired:
            pass


class Mirror:
    def __init__(self, path=MIRROR, url="https://github.com/%s.git" % REPO):
        self.path, self.url, self.env = path, url, {}
        self.deadline = None  # when every command has to be done, whatever its own limit
        self._mains = None    # main's commits, False if git could not list them, or None before anyone asked

    def run(self, *args, data=b"", limit=GIT_OUTPUT, timeout=GIT_TIME):
        """(exit status, output, error output) of a git command that keeps to the limits, or GitFailed."""
        out, until = bytearray(), min(time.monotonic() + timeout, self.deadline or float("inf"))
        with tempfile.TemporaryFile() as given, tempfile.TemporaryFile() as said:
            given.write(data)
            given.seek(0)
            # Whatever this machine's own git is set to must not change what a merge gives.
            p = subprocess.Popen(["git", "-c", "core.attributesFile=/dev/null", "-C", self.path, *args], stdin=given,
                                 stdout=subprocess.PIPE, stderr=said,
                                 env=dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
                                          GIT_ATTR_NOSYSTEM="1", **self.env), start_new_session=True, preexec_fn=git_limits if sys.platform == "linux" else None)
            try:
                while True:
                    if not select.select([p.stdout], [], [], max(0, until - time.monotonic()))[0]:
                        raise GitFailed("git %s: no end after %d seconds" % (args[0], timeout))
                    part = os.read(p.stdout.fileno(), 1 << 20)
                    if not part:
                        break
                    out += part
                    if len(out) > limit:
                        raise TooMuch("git %s: more than %d bytes" % (args[0], limit))
                try:
                    p.wait(max(1, until - time.monotonic()))
                except subprocess.TimeoutExpired:
                    raise GitFailed("git %s: no end after %d seconds" % (args[0], timeout)) from None
            finally:
                if p.poll() is None:
                    end(p)
                p.stdout.close()
            said.seek(max(0, said.seek(0, os.SEEK_END) - 4000))
            return p.returncode, bytes(out), said.read().decode(errors="replace").strip()

    @contextlib.contextmanager
    def scratch(self):
        """In here, what git writes goes to a folder that is deleted afterwards: a merge writes each file that it
        makes, however large, and nobody needs those later."""
        with tempfile.TemporaryDirectory() as new:
            self.env = {"GIT_OBJECT_DIRECTORY": new,
                        "GIT_ALTERNATE_OBJECT_DIRECTORIES": os.path.join(self.path, "objects")}
            try:
                yield
            finally:
                self.env = {}

    def git(self, *args, **more):
        code, out, said = self.run(*args, **more)
        if code != 0:
            raise GitFailed("git %s: %s" % (args[0], said or "exit %d" % code), code)
        return out

    def sweep(self):
        """Delete what a fetch that was stopped left: only one run at a time uses this mirror. With the lock of a ref
        still there, no later run could fetch it. Git may tidy up at the same time, but holds no lock for long."""
        root = glob.escape(self.path)
        for f in glob.glob(os.path.join(root, "objects", "pack", "tmp_*")):
            with contextlib.suppress(FileNotFoundError):
                os.unlink(f)
        for f in glob.glob(os.path.join(root, "*.lock")) + glob.glob(os.path.join(root, "refs", "**", "*.lock"), recursive=True):
            with contextlib.suppress(FileNotFoundError):
                if time.time() - os.lstat(f).st_mtime > STALE_LOCK:
                    os.unlink(f)

    def size(self):
        total = 0
        for folder, _, files in os.walk(self.path):
            for f in files:
                with contextlib.suppress(FileNotFoundError):
                    total += os.lstat(os.path.join(folder, f)).st_size
        return total

    def renew(self):
        """Start again if there is no mirror, or one that has grown too large: it holds every head there ever was, and
        is only a copy. Whenever this is stopped, there is a whole mirror or none."""
        old, new = self.path + ".old", self.path + ".new"
        if os.path.isdir(self.path) and self.size() > MAX_MIRROR:
            shutil.rmtree(old, ignore_errors=True)
            os.rename(self.path, old)
        if not os.path.isdir(self.path):
            shutil.rmtree(new, ignore_errors=True)
            os.makedirs(new)
            subprocess.run(["git", "init", "-q", "--bare", new], check=True)
            subprocess.run(["git", "-C", new, "remote", "add", "origin", self.url], check=True)
            os.rename(new, self.path)
        shutil.rmtree(old, ignore_errors=True)

    def fetch(self, prs, skip=lambda n, sha: False, missed=lambda n: None):
        """Get main, and then each {pull request: head} that is not here yet by itself and in this order, so that a
        huge one takes nobody else's time. `skip` is asked once main is here, and `missed` hears of each one that was
        asked for and isn't here now. Returns {pull request: why its head could not be fetched}. What the limits on
        time and space leave out is in neither place, and has its turn in a later run."""
        self.renew()
        self.sweep()
        self.git("fetch", "-q", "--no-tags", "origin", "+refs/heads/main:refs/heads/main")
        self._mains = None
        failed, until = {}, time.monotonic() + FETCH_TOTAL
        for n, sha in prs.items():
            ref = "refs/pull/%d" % n
            try:
                if self.rev(ref) == sha:
                    continue
            except GitFailed:
                pass
            if time.monotonic() > until or self.size() > MAX_MIRROR:
                break
            if skip(n, sha):
                continue
            try:
                self.git("fetch", "-q", "--no-tags", "origin", "+%s/head:%s" % (ref, ref), timeout=FETCH_TIME)
                if self.rev(ref) != sha:
                    missed(n)
            except GitFailed as e:
                missed(n)
                self.sweep()
                # GitHub creates refs/pull/<n>/head a moment after the pull request: leave that one to the next run.
                if "couldn't find remote ref" not in str(e):
                    failed[n] = e
        return failed

    def rev(self, ref):
        return self.git("rev-parse", "--verify", "-q", ref + "^{commit}").decode().strip()

    def first_parent(self, sha, n):
        return self.git("rev-list", "--first-parent", "-n", str(n), sha).decode().split()

    def has(self, sha):
        """Is this commit here?"""
        code, _, said = self.run("rev-parse", "--verify", "-q", sha + "^{commit}")
        if code not in (0, 1):
            raise GitFailed("git rev-parse: " + (said or "exit %d" % code), code)
        return code == 0

    def on_main(self, sha):
        """Whether main has this commit. Git lists main's own once a run: what a pull request's history holds takes no time."""
        if self._mains is None:
            self._mains = False  # one try, whatever comes of it
            self._mains = set(self.git("rev-list", "main").decode().split())
        if self._mains is False:
            raise GitFailed("git could not list main's commits in this run")
        return sha in self._mains

    def tools_key(self, sha):
        parts = []
        for p in BUILD_PATHS:
            r = subprocess.run(["git", "-C", self.path, "rev-parse", "--verify", "-q", "%s:%s" % (sha, p)],
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            parts.append("%s=%s" % (p, r.stdout.decode().strip() or "-"))
        return hashlib.sha256("\n".join(parts).encode()).hexdigest()[:20]

    def archive(self, sha):
        """A trusted tree (main, or the owner's branch), for building."""
        try:
            return self.git("archive", "--format=tar.gz", sha)
        except TooMuch as e:
            raise GitFailed(str(e)) from None

    def merge_base(self, a, b):
        """Only a clean exit 1 means no common history. The fallback cannot see deletions."""
        code, out, said = self.run("merge-base", a, b)
        if code == 1 and not out and not said:
            return None
        if code == 0 and not said and re.fullmatch(rb"[0-9a-f]{40}\n?", out):
            return out.decode().strip()
        raise GitFailed("git merge-base: " + (said or "unexpected result (exit %d)" % code), code)

    def several_bases(self, a, b):
        """Whether they have more than one merge base, so that the diff from one can hide what merging would undo."""
        return self.git("merge-base", "--all", a, b).count(b"\n") > 1

    def changed(self, base, head):
        """Every path the diff base..head adds, changes or removes (renames as both)."""
        out = self.git("diff", "--name-only", "-z", "--no-renames", "--no-ext-diff", "--no-textconv", base, head,
                       limit=MAX_LISTING)
        return sorted(p.decode("utf-8", "replace") for p in out.split(b"\0") if p)

    def merge(self, a, b):
        """What git makes of merging b into a: (the tree, []), or (None, the files that conflict)."""
        code, out, said = self.run("merge-tree", "--write-tree", "--name-only", "--no-messages", a, b, limit=MAX_LISTING)
        if code not in (0, 1):
            raise GitFailed("git merge-tree: %s" % (said or "exit %d" % code), code)
        tree, *files = [l for l in out.decode("utf-8", "replace").split("\n") if l]
        if code and not files:
            # Or it would look like none. Git can't tell where a new file belongs if one side has split its folder in two.
            raise TooMuch("a conflict with main that is in no single file; merge main into it, and resolve that")
        return None if code else tree, files

    def removed(self, main):
        """Every file under modules/ that main had once and removed. What a branch did before it was merged is not main's."""
        try:
            out = self.git("log", "--first-parent", "--diff-merges=first-parent", "--diff-filter=D", "--no-renames", "--no-ext-diff",
                           "--format=", "--name-only", "-z", main, "--", "modules", limit=MAX_LISTING)
        except TooMuch as e:
            raise GitFailed("main: %s" % e) from None  # no pull request's doing
        return {p.decode("utf-8", "replace") for p in out.split(b"\0") if p}

    def named_since(self, main, repo):
        """When main's catalogue first had this `repo`, in capitals or not, in seconds, or None."""
        out = self.git("log", "--first-parent", "--diff-merges=first-parent", "--no-ext-diff", "--no-textconv", "--format=%ct",
                       "-s", "-i", "-S" + json.dumps(repo), main, "--", CATALOG)
        return min(map(int, out.split()), default=None)

    def mains_files(self, sha):
        """data_files of main. If those are too large, that is no pull request's doing."""
        try:
            return self.data_files(sha)
        except TooMuch as e:
            raise GitFailed("main: %s" % e) from None

    def data_files(self, sha):
        """The data paths of `sha`: ({path: bytes} of regular files, [what was left out]).

        Read from the object database rather than `git archive`, so the
        pull request's .gitattributes play no part, and a symlink or submodule
        is reported instead of being shipped."""
        listing = self.git("ls-tree", "-r", "-l", "-z", "--full-tree", sha, "--", *DATA_PATHS, limit=MAX_LISTING)
        files, odd, total = [], [], 0
        for rec in listing.split(b"\0"):
            if not rec:
                continue
            meta, path = rec.split(b"\t", 1)
            mode, kind, obj, size = meta.split()
            name = path.decode("utf-8", "replace")
            if kind == b"blob" and mode in (b"100644", b"100755"):
                files.append((name, obj.decode()))
                total += int(size)
            else:
                odd.append("%s (%s)" % (name, {b"120000": "symlink", b"160000": "submodule"}.get(mode, mode.decode())))
        if total > MAX_DATA:  # one file can stand under any number of names, so ask before reading them
            raise TooMuch("the data paths hold more than %d bytes" % MAX_DATA)
        out_files = {}
        if files:
            req = "".join(o + "\n" for _, o in files).encode()
            out = self.git("cat-file", "--batch", data=req)
            pos = 0
            for name, obj in files:
                nl = out.index(b"\n", pos)
                size = int(out[pos:nl].split()[2])
                out_files[name] = out[nl + 1: nl + 1 + size]
                pos = nl + 1 + size + 1
        return out_files, odd


def pack(files):
    """{path: bytes} as an uncompressed tar of regular files, in path order."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as t:
        for name in sorted(files):
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(files[name]), 0o644, 0
            t.addfile(info, io.BytesIO(files[name]))
    return buf.getvalue()


# ---------------------------------------------------------------------------
# The droplet, over tailscale ssh
# ---------------------------------------------------------------------------

def remote_script():
    with open(os.path.join(HERE, "remote.py"), "rb") as f:
        return f.read()


def q(s):
    return "'" + s.replace("'", "'\\''") + "'"


def read_result(stdout, returncode, stderr):
    for line in stdout.decode("utf-8", "replace").splitlines():
        if line.startswith("DROPLET-CHECK-RESULT "):
            result = json.loads(line[len("DROPLET-CHECK-RESULT "):])
            return result if isinstance(result, dict) else {"error": "the answer was not an object"}
    # What burst or ssh said is about this machine, so it is for the log and not for everybody.
    return {"error": "no result (exit %d)" % returncode, "said": stderr.decode(errors="replace")[-300:].strip()}


def answer_to(sha, result):
    """The box's answer, if it is one to the bundle with this hash. A bundle holds a random value, so no other job
    has the same."""
    if result.get("error") or result.get("bundle") == sha:
        return result
    return {"error": "the answer was not to this job"}


def no_box(stdout, stderr):
    """Did this `burst run` end without a box, because there was none or no money for one? Then nothing was paid for.
    burst says when it starts one, and the job says that it runs."""
    return not stdout and not re.search(rb"^burst: starting ", stderr or b"", re.M)


class Burst:
    """A box from `burst`, new for each check and destroyed after it, so a verdict never depends on what
    ran there before. burst copies the job folder there, and queues while another job has the box.

    The box has the Rattle toolchain at ~/work/rattle and a warm disk cache at ~/bazel-disk; the job
    runs as an ordinary user, and the box holds no credentials."""
    metered = True

    def __init__(self, size=BURST_SIZE, job=None):
        self.size = size
        self.job = job or os.path.join(STATE_DIR, "burst-job")

    def reachable(self):
        try:
            return subprocess.run(["burst", "ls"], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  timeout=60).returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            return False

    def run(self, script, bundle):
        shutil.rmtree(self.job, ignore_errors=True)
        os.makedirs(self.job, mode=0o700)
        name = "remote-%s.py" % hashlib.sha256(script).hexdigest()
        for path, data in ((name, script), ("bundle.tar", bundle)):
            with open(os.path.join(self.job, path), "wb") as f:
                f.write(data)
        cmd = ("umask 077 && export DROPLET_CHECK_BASE=$HOME/registry-check "
               "DROPLET_CHECK_OUTPUT_BASES=$HOME/registry-check/output "
               "DROPLET_CHECK_DISK_CACHE=$HOME/bazel-disk DROPLET_CHECK_TOOLCHAIN=$HOME/work/rattle/rattle && "
               "mkdir -p $DROPLET_CHECK_BASE/bin $DROPLET_CHECK_BASE/runs $DROPLET_CHECK_BASE/cache "
               "$DROPLET_CHECK_OUTPUT_BASES && echo '%s  %s' | sha256sum -c --quiet && "
               "timeout 3000 python3 -I %s run bundle.tar %s") % (
            hashlib.sha256(script).hexdigest(), name, name, hashlib.sha256(bundle).hexdigest())
        try:
            # Long, because it may have to wait its turn. Killing burst stops the job on the box too.
            p = subprocess.run(["burst", "run", "--fresh", "--size", self.size, "--", "echo %s; %s" % (HAD_BOX, cmd)],
                               cwd=self.job, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=BOX_TIME)
        except subprocess.TimeoutExpired as e:
            if no_box(e.stdout, e.stderr):
                return None
            raise
        finally:
            shutil.rmtree(self.job, ignore_errors=True)
        if p.returncode != 0 and no_box(p.stdout, p.stderr):
            return None
        return answer_to(hashlib.sha256(bundle).hexdigest(), read_result(p.stdout, p.returncode, p.stderr))


class Droplet:
    metered = False

    def __init__(self, host=HOST):
        self.host = host

    def ssh(self, cmd, data=None, timeout=120):
        return subprocess.run(["tailscale", "ssh", self.host, "--", cmd], input=data,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)

    def reachable(self):
        try:
            return self.ssh("true", timeout=45).returncode == 0
        except subprocess.TimeoutExpired:
            return False

    def upload(self, name, data):
        """Write `data` to <base>/incoming/<name>; True once the droplet's sha256 agrees."""
        want = hashlib.sha256(data).hexdigest()
        path = "%s/incoming/%s" % (REMOTE_BASE, name)
        for _ in range(3):
            p = self.ssh("umask 077 && mkdir -p %s/incoming && cat > %s.part && mv %s.part %s && sha256sum %s"
                         % (REMOTE_BASE, q(path), q(path), q(path), q(path)), data=data, timeout=600)
            if p.returncode == 0 and p.stdout.decode().split()[:1] == [want]:
                return path
        raise RuntimeError("upload of %s did not arrive intact" % name)

    def run(self, script, bundle):
        sp = self.upload("remote-%s.py" % hashlib.sha256(script).hexdigest(), script)
        bsha = hashlib.sha256(bundle).hexdigest()
        bp = self.upload("bundle-%s.tar" % bsha[:16], bundle)
        cmd = ("export PATH=/usr/local/bin:$PATH && umask 077 && mkdir -p {b}/bin {b}/runs {b}/cache && "
               "echo {ss}  {sp} | sha256sum -c --quiet && "
               "flock -w 3000 {b}/lock timeout 3000 python3 -I {sp} run {bp} {bs}").format(
            b=REMOTE_BASE, ss=hashlib.sha256(script).hexdigest(), sp=q(sp), bp=q(bp), bs=bsha)
        p = self.ssh(cmd, timeout=BOX_TIME)
        return answer_to(bsha, read_result(p.stdout, p.returncode, p.stderr))


def bundle(plan, tools_tgz, data, main_tgz=None, main_key=None, baseline=None):
    parts = {"tools.tar.gz": tools_tgz, "data.tar": data}
    if main_tgz is not None:
        parts["main.tar.gz"] = main_tgz
    if baseline is not None:
        parts["baseline.tar"] = baseline
    job = {"id": "%s-%s" % (plan.get("target", "x").replace("/", "-"), plan["sha"][:12]),
           "tools_key": plan["tools_key"], "tools_label": plan["tools_label"],
           "workspace": plan["workspace"], "output_base": plan["output_base"],
           "differential": plan["differential"], "main_key": main_key, "nonce": secrets.token_hex(16),
           "sha256": {k: hashlib.sha256(v).hexdigest() for k, v in parts.items()}}
    parts["job.json"] = json.dumps(job, sort_keys=True).encode()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for name in ("job.json", "tools.tar.gz", "data.tar", "main.tar.gz", "baseline.tar"):
            if name in parts:
                info = tarfile.TarInfo(name)
                info.size, info.mode, info.mtime = len(parts[name]), 0o600, 0
                t.addfile(info, io.BytesIO(parts[name]))
    return buf.getvalue()


# ---------------------------------------------------------------------------
# State
# ---------------------------------------------------------------------------

def open_db(path=DB_PATH):
    d = os.path.dirname(path)
    os.makedirs(d, mode=0o700, exist_ok=True)
    os.chmod(d, 0o700)
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    os.close(fd)
    os.chmod(path, 0o600)
    db = sqlite3.connect(path)
    db.execute("""CREATE TABLE IF NOT EXISTS checks (
        target TEXT NOT NULL, sha TEXT NOT NULL, state TEXT NOT NULL, description TEXT NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0, updated TEXT NOT NULL, PRIMARY KEY (target, sha))""")
    db.execute("""CREATE TABLE IF NOT EXISTS comments (pr INTEGER PRIMARY KEY, comment_id INTEGER NOT NULL)""")
    db.execute("CREATE TABLE IF NOT EXISTS turns (pr INTEGER PRIMARY KEY, at TEXT NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS authors (id INTEGER PRIMARY KEY, at TEXT NOT NULL)")  # the same for people
    # Errors of a pull request that count for giving up, and how many results there had been at the last one. In
    # `answers`, the number of the last result of each target.
    db.execute("CREATE TABLE IF NOT EXISTS misses (target TEXT PRIMARY KEY, sha TEXT NOT NULL, n INTEGER NOT NULL, seen INTEGER NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS answers (target TEXT PRIMARY KEY, n INTEGER NOT NULL)")
    # Checks of a pull request's head in a row that ended without a verdict (Checker.queue).
    db.execute("CREATE TABLE IF NOT EXISTS unclear (target TEXT PRIMARY KEY, sha TEXT NOT NULL, n INTEGER NOT NULL)")
    # All errors of a pull request that main isn't the reason for.
    db.execute("CREATE TABLE IF NOT EXISTS errors (target TEXT PRIMARY KEY, sha TEXT NOT NULL, n INTEGER NOT NULL)")
    # Older commits of main that a maintainer asked for with --recheck, until they have had their check.
    db.execute("CREATE TABLE IF NOT EXISTS asked_main (sha TEXT PRIMARY KEY)")
    # A successful run and permission to reuse it are separate facts. A
    # temporary policy lookup error cannot consume a build or start a cooldown.
    db.execute("""CREATE TABLE IF NOT EXISTS permissions (
        target TEXT NOT NULL, sha TEXT NOT NULL, inputs TEXT, additions TEXT, changed TEXT,
        unavailable INTEGER NOT NULL, PRIMARY KEY (target, sha))""")
    # Keep one rendered report per check. A PR can return to an older head.
    db.execute("""CREATE TABLE IF NOT EXISTS reports (
        target TEXT NOT NULL, sha TEXT NOT NULL, body TEXT, create_comment INTEGER NOT NULL,
        need_comment INTEGER NOT NULL, need_status INTEGER NOT NULL, url TEXT, PRIMARY KEY (target, sha))""")
    # The checker posts one context. GitHub shares its status across all PRs
    # with this SHA, even though their reports and permissions are independent.
    # NULL means the last write might have succeeded without a reply.
    with db:
        db.execute("BEGIN IMMEDIATE")
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='commit_status'").fetchone():
            db.execute("CREATE TABLE commit_status (sha TEXT PRIMARY KEY, owners TEXT NOT NULL, state TEXT, "
                       "writes INTEGER NOT NULL)")
            db.execute("""INSERT INTO commit_status SELECT sha, CASE COUNT(*) WHEN 1 THEN MIN(target) ELSE '' END,
                          CASE COUNT(*) WHEN 1 THEN MIN(state) END, 0 FROM checks GROUP BY sha""")
    return db


def done(db, target, sha):
    r = db.execute("SELECT state FROM checks WHERE target=? AND sha=?", (target, sha)).fetchone()
    return r is not None and r[0] in ("success", "failure")


def previous(db, target, sha):
    return db.execute("SELECT state, description, attempts FROM checks WHERE target=? AND sha=?",
                      (target, sha)).fetchone()


def cooling(db, target, sha, now=None):
    """Has this failed to run often enough, recently enough, to stop paying for another try yet?"""
    r = db.execute("SELECT state, attempts, updated, description FROM checks WHERE target=? AND sha=?",
                   (target, sha)).fetchone()
    if r is None or r[0] != "error" or r[1] < BURST_TRIES or r[3] in NO_JOB:
        return False
    last = calendar.timegm(time.strptime(r[2], "%Y-%m-%dT%H:%M:%SZ"))
    return (time.time() if now is None else now) - last < BURST_WAIT


def waiting(db, target, sha, main_sha, now=None):
    """Has this no verdict because main was failing ("pending"), with nothing to show that main passes now? It is
    checked again once main's own check has passed since. Main can also recover without a new commit, when a tag
    or a download it needs comes back, so after BURST_WAIT it is checked again anyway."""
    r = db.execute("SELECT state, updated FROM checks WHERE target=? AND sha=?", (target, sha)).fetchone()
    if r is None or r[0] != "pending":
        return False
    if db.execute("SELECT 1 FROM checks WHERE target='main' AND sha=? AND state='success' AND updated>?",
                  (main_sha, r[1])).fetchone():
        return False
    last = calendar.timegm(time.strptime(r[1], "%Y-%m-%dT%H:%M:%SZ"))
    return (time.time() if now is None else now) - last < BURST_WAIT


def permission_inputs(main, pr):
    """Change the format version when the rules for admitting authors change."""
    user, head = pr.get("user") or {}, pr.get("head") or {}
    return json.dumps([1, main, user.get("id"), user.get("login"), (head.get("repo") or {}).get("full_name")])


def record(db, target, sha, state, desc, tried=False, refund=False, *, report=False, body=None, create=False,
           permissions=None):
    """Save a check and any delivery work in one transaction. attempts counts the tries since the last one that gave a
    result. A try counts from its start, so one that never ends does too, and is taken back (`refund`) if it turns out
    that there was no machine. What fails before that costs nothing and doesn't count, unless the pull request is the
    reason (`tried`)."""
    prev = previous(db, target, sha)
    began = prev is not None and prev[1] == STARTED
    attempts = (prev[2] if prev and prev[0] == "error" else 0) + (desc == STARTED or tried and not began) - refund
    with db:
        db.execute("INSERT OR REPLACE INTO checks VALUES (?,?,?,?,?,?)",
                   (target, sha, state, desc, attempts, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())))
        if target != "main" and desc != STARTED and desc not in NO_JOB:  # neither of those is the end of a check
            n = db.execute("SELECT n FROM unclear WHERE target=? AND sha=?", (target, sha)).fetchone()
            db.execute("DELETE FROM unclear WHERE target=?", (target,))
            if desc.startswith(NO_VERDICT):
                db.execute("INSERT INTO unclear VALUES (?,?,?)", (target, sha, (n or [0])[0] + 1))
        db.execute("DELETE FROM permissions WHERE target=? AND sha=?", (target, sha))
        if permissions is not None:
            inputs, additions, changed = permissions
            db.execute("INSERT INTO permissions VALUES (?,?,?,?,?,0)",
                       (target, sha, inputs, json.dumps(sorted(additions)), json.dumps(sorted(changed))))
        db.execute("DELETE FROM reports WHERE target=? AND sha=?", (target, sha))
        # An older commit that was asked for stays until it has a result or has had its tries, also after a paid error.
        if target == "main" and (state != "error" or attempts >= BURST_TRIES):
            db.execute("DELETE FROM asked_main WHERE sha=?", (sha,))
        if report:
            db.execute("INSERT INTO reports VALUES (?,?,?,?,?,1,NULL)", (target, sha, body, create, body is not None))


def posted(db, target, sha, desc):
    """Is this error the last thing that was recorded, and has GitHub got it?"""
    prev = previous(db, target, sha)
    return prev is not None and prev[:2] == ("error", desc) and not db.execute(
        "SELECT 1 FROM reports WHERE target=? AND sha=? AND need_status", (target, sha)).fetchone()


# ---------------------------------------------------------------------------
# One pass
# ---------------------------------------------------------------------------

class Checker:
    def __init__(self, gh, droplet, mirror, db, log=print, dry_run=False, script=None):
        self.gh, self.droplet, self.mirror, self.db, self.log = gh, droplet, mirror, db, log
        self.dry_run = dry_run
        self.script = script if script is not None else remote_script()
        self._me = None
        self.broke = False  # did this program itself fail in a check, or a write to GitHub?
        self.unposted = set()  # (target, sha) whose comment is still due after a refusal
        self._authors = {}  # {pull request: its author's id}, for those that share their author's place in the queue
        self._bcr = None

    def me(self):
        if self._me is None:
            self._me = self.gh.api("GET", "user")["login"]
        return self._me

    def status(self, sha, state, desc, url=None):
        body = {"state": state, "context": CONTEXT, "description": ipv4_free(desc)[:140]}
        if url:
            body["target_url"] = url
        self.log("status %s %s: %s" % (sha[:7], state, body["description"]))
        if not self.dry_run:
            reply = self.gh.api("POST", "repos/%s/statuses/%s" % (REPO, sha), body)
            if not isinstance(reply, dict):
                raise ValueError("invalid status reply")

    def on_main(self, sha):
        """An unsuccessful Git lookup cannot transfer a commit to a PR."""
        if sha not in self._ancestry:
            try:
                self._ancestry[sha] = self.mirror.on_main(sha)
            except (RuntimeError, OSError):
                self.log("%s: cannot confirm main ancestry, deferring status" % sha[:7])
                self._ancestry[sha] = None
        return self._ancestry[sha]

    def shared_state(self, sha, running=None):
        """The one state of a commit, and the numbers of the open pull requests that have it."""
        states = {}
        for target in self._members[sha]:
            row = previous(self.db, target, sha)
            if target == running or row is None:
                state = "pending"
            elif self.db.execute("SELECT 1 FROM permissions WHERE target=? AND sha=? AND unavailable",
                                 (target, sha)).fetchone():
                state = "error"
            else:
                state = row[0]
            states.setdefault(state, []).append(int(target.split("/")[1]))
        return next((s, sorted(states[s])) for s in ("failure", "error", "pending", "success") if s in states)

    def last_status(self, sha):
        return self.db.execute("SELECT owners, state FROM commit_status WHERE sha=?", (sha,)).fetchone()

    def writes(self, sha):
        return (self.db.execute("SELECT writes FROM commit_status WHERE sha=?", (sha,)).fetchone() or [0])[0]

    def publish(self, target, sha, state, desc, url=None, *, running=False):
        """Resolve the SHA immediately before each write, including running and retry statuses."""
        if self.dry_run:
            return self.status(sha, state, desc, url)
        owners = "main"
        if target != "main":
            authority = self.on_main(sha)
            if authority is None:
                raise RuntimeError("unknown status owner")
            if authority:
                return  # Only a main run may change the status. PR comments are independent.
            members = self._members[sha]
            owners = ",".join(sorted(members))
            if len(members) > 1:
                state, numbers = self.shared_state(sha, target if running else None)
                desc = "Shared commit: %s for %s%s of %d open pull requests" % (
                    state, ", ".join("#%d" % n for n in numbers[:5]),
                    " and %d more" % (len(numbers) - 5) if numbers[5:] else "", len(members))
                url = None
            withheld = state == "success" and any((t, sha) in self.unposted for t in members)
            if withheld:
                state, desc, url = "error", "the report could not be posted: " + desc, None
            if (len(members) > 1 or withheld) and self.last_status(sha) == (owners, state):
                return
            if self.writes(sha) >= MAX_STATUSES:
                if (self.last_status(sha) or [None, None])[1] == "error":
                    return
                state, desc, url = "error", "GitHub takes no more statuses for this commit: push another one", None
        # A lost acknowledgement must invalidate even a previously confirmed
        # result. After a crash, recompute from current owners and verdicts.
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO commit_status VALUES (?,?,NULL,?)", (sha, owners, self.writes(sha) + 1))
        self.status(sha, state, desc, url)
        with self.db:
            self.db.execute("UPDATE commit_status SET state=? WHERE sha=?", (state, sha))

    def reconcile(self, heads):
        """Queue ownership changes even when every current check has already finished."""
        # targets() delivers a main status only if the commit is on main.
        rows = self.db.execute("""SELECT c.sha FROM checks c JOIN commit_status s USING(sha)
                                WHERE c.target='main' AND s.owners!='main'""").fetchall()
        with self.db:
            for sha, in rows:
                self.queue_status(("main", sha))
        for sha in set(heads.values()):
            if self.on_main(sha) is not False:
                continue
            members = self._members[sha]
            last = self.last_status(sha)
            owners = ",".join(sorted(members))
            if not last and not any(previous(self.db, t, sha) for t in members):
                # A new head: say at once that it waits for its turn.
                target = next((t for t in members if t in heads), None)
                if target:
                    try:
                        self.publish(target, sha, "pending", "waiting for the Rattle validator")
                    except sqlite3.Error:
                        raise
                    except Exception as e:  # noqa: BLE001
                        self.log("%s: status still due (%s)" % (sha[:7], type(e).__name__))
                        self.broke = True
                continue
            if len(members) > 1:
                if last == (owners, self.shared_state(sha)[0]):
                    continue
            elif not last or (last[0] == owners and last[1] is not None
                              and not (last[1] == "success" != self.shared_state(sha)[0])):
                continue  # a pass without a verdict behind it is withdrawn below, as a recheck that was put off leaves it
            for target in members:
                if target in heads and previous(self.db, target, sha):
                    with self.db:
                        self.queue_status((target, sha))
                    break
            else:
                # The selected PR is new or being rechecked. Withdraw any old
                # green before planning its build, even if planning is deferred.
                if last and last[1] in (None, "success"):
                    target = next(t for t in members if t in heads)
                    try:
                        self.publish(target, sha, "pending", "waiting for the Rattle validator", running=True)
                    except sqlite3.Error:
                        raise
                    except Exception as e:  # noqa: BLE001
                        self.log("%s: status still due (%s)" % (sha[:7], type(e).__name__))
                        self.broke = True

    def new_heads(self, only):
        """Heads pushed while an item ran are said to be waiting before the next one begins. What goes wrong here
        leaves the rest of the poll, and every verdict, as it is."""
        if self.dry_run:
            return
        try:
            found = {}
            for p in self.gh.pages("repos/%s/pulls?state=open" % REPO):
                found.setdefault(p["head"]["sha"], {})["pr/%d" % p["number"]] = p["number"]
            for sha, targets in found.items():
                if sha in self._members or self.on_main(sha) is not False or self.last_status(sha):
                    continue  # known when the poll began, on main, or said already
                selected = sorted(t for t, n in targets.items() if only in (None, str(n)))
                if selected and not any(previous(self.db, t, sha) for t in targets):
                    self._members[sha] = set(targets)
                    self.publish(selected[0], sha, "pending", "waiting for the Rattle validator")
        except Exception as e:  # noqa: BLE001
            self.log("new heads: status still due (%s)" % type(e).__name__)
            self.broke = True

    def comment(self, pr, sha, body, create):
        """Use the cached ID, or find our own report. A missing reply need not mean a missing write."""
        row = self.db.execute("SELECT comment_id FROM comments WHERE pr=?", (pr,)).fetchone()
        cid = row[0] if row else None
        if cid is None:
            for c in self.gh.pages("repos/%s/issues/%d/comments" % (REPO, pr)):
                if (c.get("body") or "").startswith(MARKER) and (c.get("user") or {}).get("login") == self.me():
                    cid = c["id"]
                    break
        if cid is None and not create:
            return None
        detail = self.gh.api("GET", "repos/%s/pulls/%d" % (REPO, pr))
        if detail["state"] != "open" or detail["head"]["sha"] != sha:
            raise Moved("pull request closed or moved")
        if cid is None:
            reply = self.gh.api("POST", "repos/%s/issues/%d/comments" % (REPO, pr), {"body": body})
        else:
            try:
                reply = self.gh.api("PATCH", "repos/%s/issues/comments/%d" % (REPO, cid), {"body": body})
            except RuntimeError:
                # It could have been deleted. Require a fresh search before creating a replacement.
                with self.db:
                    self.db.execute("DELETE FROM comments WHERE pr=?", (pr,))
                raise
        if not isinstance(reply, dict):
            raise ValueError("invalid comment reply")
        return reply

    def comment_matches(self, target, body, url):
        """A cached link can outlive its comment, or point at a different revision."""
        pr = int(target.split("/")[1])
        row = self.db.execute("SELECT comment_id FROM comments WHERE pr=?", (pr,)).fetchone()
        if not row:
            return False
        try:
            reply = self.gh.api("GET", "repos/%s/issues/comments/%d" % (REPO, row[0]))
            return reply["id"] == row[0] and reply["html_url"] == url and reply["body"] == body
        except sqlite3.Error:
            raise
        except Exception:  # noqa: BLE001 - an unavailable comment must not block the status
            return False

    def deliver(self, target, sha, status_only=False):
        """Retry either GitHub write without changing the recorded verdict, age or attempt count."""
        key, moved = (target, sha), False
        state, desc, _ = previous(self.db, *key)
        body, create, comment, status, url = self.db.execute(
            "SELECT body, create_comment, need_comment, need_status, url FROM reports WHERE target=? AND sha=?", key
        ).fetchone()
        if self.db.execute("SELECT 1 FROM permissions WHERE target=? AND sha=? AND unavailable", key).fetchone():
            state, desc = "error", POLICY_UNAVAILABLE
            status_only = True  # hold the cached success comment until we have permission again
        if status_only:
            # The SHA is still current elsewhere, but this PR no longer owns its report.
            comment, url = False, None
        elif status and url and not comment and not self.comment_matches(target, body, url):
            self.log("%s %s: could not confirm the comment, sending status without a link" % (target, sha[:7]))
            url = None
        self.unposted.discard((target, sha))
        if comment:
            pr = int(target.split("/")[1])
            # A single editable comment serves all revisions. Even a write whose reply goes missing
            # can supersede the report for an older head. Restore that report if its head returns.
            url = None
            with self.db:
                self.db.execute("UPDATE reports SET need_comment=1, url=NULL WHERE target=? AND body IS NOT NULL",
                                (target,))
            try:
                reply = self.comment(pr, sha, body, create)
                if reply is not None:
                    cid, url = reply["id"], reply["html_url"]
                    if not isinstance(cid, int) or not isinstance(url, str) or not url:
                        raise ValueError("invalid comment reply")
            except sqlite3.Error:
                raise
            except Exception as e:  # noqa: BLE001 - a GitHub failure must not turn a verdict into a new check
                self.log("%s %s: comment still due (%s)" % (target, sha[:7], type(e).__name__))
                moved = isinstance(e, Moved)
                if create and not moved:
                    self.unposted.add((target, sha))
                    if state == "success" and not status:  # due again
                        with self.db:
                            self.db.execute("UPDATE reports SET need_status=1 WHERE target=? AND sha=?", key)
                        status = True
            else:
                with self.db:
                    if reply is not None:
                        self.db.execute("INSERT OR REPLACE INTO comments VALUES (?,?)", (pr, cid))
                    self.db.execute("UPDATE reports SET need_comment=0, url=? WHERE target=? AND sha=?", (url, *key))
                comment = False
        if status:
            try:
                self.publish(target, sha, state, desc, url)
            except sqlite3.Error:
                raise
            except Exception as e:  # noqa: BLE001
                self.log("%s %s: status still due (%s)" % (target, sha[:7], type(e).__name__))
            else:
                if key not in self.unposted or state != "success":  # else success is still to be posted
                    with self.db:
                        self.db.execute("UPDATE reports SET need_status=0 WHERE target=? AND sha=?", key)
                    status = False
        if comment or status:
            # A later run tries again, but if GitHub goes on refusing, the service has to show it. A pull request that
            # moved is no refusal.
            self.broke |= status or not moved
            return "undelivered"
        return state

    def targets(self, only=None, recheck=None):
        """Separate deliveries from checks still due: main's newest commit, the pull requests, and then the older
        commits of main that were asked for."""
        number = recheck is not None and re.fullmatch(r"[1-9][0-9]{0,5}", recheck)
        if number:
            if only not in (None, recheck):
                raise ValueError("--only and --recheck name different targets")
            only = recheck
        elif recheck is not None and not re.fullmatch(r"[0-9a-fA-F]{7,40}", recheck):
            raise ValueError("--recheck needs a PR number or 7 to 40 hex digits")
        prs = self.gh.pages("repos/%s/pulls?state=open" % REPO)

        def named(n, sha):
            return bool(recheck) and (str(n) == recheck or sha.startswith(recheck.lower()))

        def due(n, sha):
            target = "pr/%d" % n
            return named(n, sha) or not done(self.db, target, sha) and not cooling(self.db, target, sha)

        prs = self.queue(prs, due)

        def skip(n, sha):
            return not named(n, sha) and waiting(self.db, "pr/%d" % n, sha, self.mirror.rev("main"))

        def passed(n, sha):
            return (previous(self.db, "pr/%d" % n, sha) or [None])[0] == "success"
        # Those that passed come last: refresh_permissions reads them again, and they are here unless the mirror is new.
        wanted, again = ({p["number"]: p["head"]["sha"] for p in prs if which(p["number"], p["head"]["sha"])}
                         for which in (due, passed))
        failed = self.mirror.fetch({**wanted, **again}, skip, lambda n: self.had_turn(n) if n in wanted else None)
        main = self.mirror.rev("main")
        self._ancestry = {main: True}
        self._members = {}
        for p in prs:
            self._members.setdefault(p["head"]["sha"], set()).add("pr/%d" % p["number"])
        heads = {"pr/%d" % p["number"]: p["head"]["sha"] for p in prs if only in (None, str(p["number"]))}
        out, forced, deliveries = [], set(), []
        if recheck:
            if number:
                target = "pr/" + recheck
                if target in heads:
                    forced.add((target, heads[target]))
                where, args = "target=?", (target,)
            else:
                missing = [p["head"]["sha"] for p in prs if p["number"] in failed and p["head"]["sha"].startswith(recheck.lower())]
                sha = missing[0] if missing else self.mirror.rev(recheck.lower())
                if only in (None, "main") and not missing and self.mirror.on_main(sha):
                    out.append(("main", sha))
                forced.update((target, head) for target, head in heads.items() if head == sha)
                forced.update(out)
                where, args = "sha=?", (sha,)
                if only is not None:
                    where += " AND target=?"
                    args += ("main" if only == "main" else "pr/" + only,)
            if not self.dry_run:
                with self.db:
                    self.db.execute("DELETE FROM reports WHERE " + where, args)
                    self.db.execute("DELETE FROM checks WHERE " + where, args)
                    self.db.execute("DELETE FROM misses WHERE " + where, args)
                    self.db.execute("DELETE FROM errors WHERE " + where, args)
                    self.db.execute("DELETE FROM unclear WHERE " + where, args)
                    self.db.execute("DELETE FROM permissions WHERE " + where, args)
                    # Only the newest commit of main is checked by itself: keep this one, also if this try fails.
                    self.db.executemany("INSERT OR IGNORE INTO asked_main VALUES (?)", [(s,) for _, s in out])
        if not self.dry_run:
            # A restricted poll still depends on the eligibility of every
            # author sharing a selected head. Deliver only selected reports.
            selected = set(heads.values())
            # First those that got no look, longest first, and last those that broke it: they may do so every time.
            missed = {(target, sha): -n if n >= NOT_TRIED else n for target, sha, n in
                      self.db.execute("SELECT target, sha, unavailable FROM permissions")}
            until, self._main_data = time.monotonic() + REFRESH_TOTAL, {}
            for p in sorted(prs, key=lambda p: missed.get(("pr/%d" % p["number"], p["head"]["sha"]), 0)):
                if p["head"]["sha"] in selected:
                    self.refresh_permissions("pr/%d" % p["number"], p, main, time.monotonic() > until)
            self.reconcile(heads)
            for target, sha in self.db.execute("SELECT target, sha FROM reports WHERE need_comment OR need_status"):
                if heads.get(target) == sha:
                    deliveries.append((target, sha, False))
                elif target == "main" and only in (None, "main") and self.on_main(sha):
                    deliveries.append((target, sha, True))
        older = []
        if only in (None, "main"):
            # Of main's commits only the newest is checked, and that counts for those before it (covered). One of those
            # is checked by itself only if somebody asked, and it waits behind the pull requests.
            asked = [sha for sha, in self.db.execute("SELECT sha FROM asked_main ORDER BY rowid")]
            asked += [sha for _, sha in out]  # asked just now, which a dry run doesn't keep
            older = [("main", sha) for sha in dict.fromkeys(asked) if sha != main and self.on_main(sha)]
            out = [] if done(self.db, "main", main) and ("main", main) not in forced else [("main", main)]
        for p in prs:
            if only not in (None, str(p["number"])):
                continue
            target, sha = "pr/%d" % p["number"], p["head"]["sha"]
            if (target, sha) in forced and p["number"] not in failed:
                out.append((target, p))
            elif (target, sha) not in forced and done(self.db, target, sha):
                continue
            elif (target, sha) not in forced and waiting(self.db, target, sha, main):
                self.log("%s %s: main was failing; checked again once it passes" % (target, sha[:7]))
            elif p["number"] in failed:
                self.broken(target, p, failed[p["number"]], tried=True)
            else:
                out.append((target, p))
        return main, out + older, deliveries, forced

    def covered(self, sha):
        """The commits of main that a check of its newest one, `sha`, counts for, newest first: itself and those before
        it on main's first-parent line, back to the last that has a result of its own. The second value says whether
        that one was found within MAIN_COVERED commits."""
        chain = self.mirror.first_parent(sha, MAIN_COVERED)
        for k in range(1, len(chain)):
            if done(self.db, "main", chain[k]):
                return chain[:k], True
        return chain or [sha], False

    def queue(self, prs, due):
        """In which order they are looked at. Whoever had their last turn the longest ago goes first, whatever they
        pushed since. One without a turn yet queues from when it was opened. So neither those who take long nor new ones
        can keep the others waiting, and neither can somebody with many: theirs share one place, except the owner's.
        A head that came to no verdict LAST_AFTER times in a row goes behind all others, until it is pushed to or a
        check of it ends another way."""
        turns, authors = (dict(self.db.execute("SELECT * FROM " + t)) for t in ("turns", "authors"))
        self._authors = {p["number"]: p["user"]["id"] for p in prs if (p.get("user") or {}).get("id") and not is_owner_pr(p)}

        last = set(self.db.execute("SELECT target, sha FROM unclear WHERE n>=?", (LAST_AFTER,)))

        def place(p):
            own = turns.get(p["number"]) or p.get("created_at") or ""
            return (("pr/%d" % p["number"], p["head"]["sha"]) in last,
                    max(own, authors.get(self._authors.get(p["number"])) or ""), own, p["number"])
        left, out = [p for p in prs if due(p["number"], p["head"]["sha"])], []
        while left:
            out.append(min(left, key=place))
            left.remove(out[-1])
            if out[-1]["number"] in self._authors:
                authors[self._authors[out[-1]["number"]]] = "later %09d" % len(out)  # after every date
        there = {p["number"] for p in out}
        return out + [p for p in prs if p["number"] not in there]

    def had_turn(self, pr):
        """A check is a turn, whatever comes of it, and so is a head that can't be fetched or has moved. One that is
        here and waits to be checked keeps its place, and an outage is no turn. Returns what no_turn needs."""
        if self.dry_run:
            return None
        now, author = time.time(), self._authors.get(pr)  # to the millisecond, because several can have one within a second
        at = "%s.%03dZ" % (time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(now)), now % 1 * 1000)
        last = (self.db.execute("SELECT * FROM turns WHERE pr=?", (pr,)).fetchall(),
                self.db.execute("SELECT * FROM authors WHERE id=?", (author,)).fetchall())
        self.db.execute("INSERT OR REPLACE INTO turns VALUES (?,?)", (pr, at))
        if author:
            self.db.execute("INSERT OR REPLACE INTO authors VALUES (?,?)", (author, at))
        self.db.commit()
        return last

    def no_turn(self, pr, last):
        """Undo had_turn: there was no box."""
        if not self.dry_run:
            self.db.execute("DELETE FROM turns WHERE pr=?", (pr,))
            self.db.execute("DELETE FROM authors WHERE id=?", (self._authors.get(pr),))
            self.db.executemany("INSERT INTO turns VALUES (?,?)", last[0])
            self.db.executemany("INSERT INTO authors VALUES (?,?)", last[1])
            self.db.commit()

    def main_data(self, sha):
        """Mirror.data_files of a commit of main: many passes were saved with the same one."""
        if sha not in self._main_data:
            self._main_data[sha] = self.mirror.data_files(sha)
        return self._main_data[sha]

    def refresh_permissions(self, target, item, main, late=False):
        """Re-evaluate listing policy locally, never the paid validator. If main has moved so that the scan and the
        build could now end differently, the pass is dropped, and the pull request is checked again in its turn."""
        sha = item["head"]["sha"]
        key = target, sha
        prev = previous(self.db, *key)
        if prev is None or prev[0] != "success":
            return
        inputs = permission_inputs(main, item)
        old = self.db.execute("SELECT inputs, additions, changed, unavailable FROM permissions WHERE target=? AND sha=?",
                              key).fetchone()
        prior, names, paths, unavailable = old or (None, None, None, 0)
        if prior == inputs and not unavailable:
            return
        again, problems = None, []
        self.mirror.deadline = time.monotonic() + REFRESH_TIME
        try:
            if late:
                raise RuntimeError("no time left in this run")
            if self.mirror.rev("refs/pull/%d" % item["number"]) != sha:
                raise RuntimeError("head moved during fetch")
            detail = self.gh.api("GET", "repos/%s/pulls/%d" % (REPO, item["number"]))
            if (detail.get("state") != "open" or detail["head"]["sha"] != sha
                    or permission_inputs(main, detail) != inputs or not (detail.get("user") or {}).get("login")):
                raise RuntimeError("pull request changed while checking permissions")
            trees, odd, conflicts = self.trees(main, sha)
            # A slip of the owner's on main is not the author's fault, and must not be final.
            broken = ", ".join(self.main_data(main)[1]) or unreadable(trees[0], trees[3])
            if broken:
                if not is_owner_pr(detail) or conflicts or odd or unreadable(trees[1], trees[3]):
                    raise RuntimeError("main itself is broken: %s" % broken)
                return self.drop(key, "main is broken, and this repairs it")
            owner = is_owner_pr(detail)
            problems, _, _ = published(*trees, detail["user"], owner=owner, once=self.mirror.removed(main),
                                       owned=() if owner else self.owned(trees, detail["user"], main))
            if not owner:
                problems += merge_data(*trees)[1]["problems"] + beside_the_data(trees[3], owner)[0]
            if odd:
                problems.append("The proposed registry data includes files that are not regular files.")
            if prior:
                _, before, _, login, repo = json.loads(prior)
                if owner != (login == OWNER and repo == REPO):
                    problems.append("The owner of the PR or its source repository changed the tools used for validation.")
                # A branch can hold a change of main's from before it was merged, and undo it: until then git shows neither.
                if not conflicts and not set(trees[3]) <= set(json.loads(paths)):
                    again = "merging it now changes other files"
                elif not self.mirror.has(before) or withdrawn(self.main_data(before)[0], *trees):
                    again = "main has taken back an exception"
            if paths is None:
                again = "nobody knows which files it changed then"  # it passed before they were saved
            additions = added_modules(trees[0], trees[1], trees[3])
            current = json.dumps(sorted(additions))
            if not problems and not again and current != names:
                conflicts = self.name_conflicts(additions)
                if conflicts is None:
                    raise RuntimeError("incomplete BCR response")
                for local, upstream in conflicts:
                    problems.append("New module %s conflicts with %s in the Bazel Central Registry."
                                    % (code(local), code(upstream)))
        except TooMuch as exc:
            again = "it is now more than this check takes (%s)" % exc  # and the check says so, before it pays for a box
        except Exception as exc:  # noqa: BLE001 - an incomplete policy check is retried without a build
            self.log("%s %s: permissions unavailable (%s)" % (target, sha[:7], printable("%s: %s" % (type(exc).__name__, exc))[:200]))
            with self.db:
                self.db.execute("INSERT OR REPLACE INTO permissions VALUES (?,?,?,?,?,?)",
                                (*key, prior, names, paths, max(unavailable + 1, NOT_TRIED) if late else 1))
                if not unavailable:
                    self.queue_status(key)
            return
        finally:
            self.mirror.deadline = None
        if problems:
            body = "\n".join([MARKER, "### Registry permissions: FAILED", "",
                              "Revision `%s` against main `%s`" % (sha[:7], main[:7]), "",
                              *bullets(problems), "",
                              "After correcting the listing, ask a registry maintainer to run `--recheck %d`."
                              % item["number"], ""])
            # Retire any undelivered pass together with saving the denial.
            # Permission returning on main alone must never promote it to green.
            with self.db:
                self.db.execute("DELETE FROM permissions WHERE target=? AND sha=?", key)
                self.db.execute("UPDATE checks SET state='failure', description=?, updated=? WHERE target=? AND sha=?",
                                (POLICY_DENIED, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), *key))
                self.db.execute("INSERT OR REPLACE INTO reports VALUES (?,?,?,1,1,1,NULL)", (*key, body))
            return
        if again:
            return self.drop(key, again)
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO permissions VALUES (?,?,?,?,?,0)",
                            (*key, inputs, current, paths or json.dumps(sorted(trees[3]))))
            if unavailable:
                self.queue_status(key)

    def drop(self, key, why):
        """This pass has lost its grounds."""
        self.log("%s %s: %s, so it is checked again" % (key[0], key[1][:7], why))
        with self.db:
            for table in ("checks", "permissions", "reports"):
                self.db.execute("DELETE FROM %s WHERE target=? AND sha=?" % table, key)

    def queue_status(self, key):
        """Keep the original comment and URL, including on database upgrades."""
        self.db.execute("INSERT INTO reports VALUES (?,?,NULL,0,0,1,NULL) "
                        "ON CONFLICT(target,sha) DO UPDATE SET need_status=1", key)

    def name_conflicts(self, added):
        """None means the comparison could not finish. An empty list means it passed."""
        if not added:
            return []
        if self._bcr is None:
            try:
                self._bcr = bcr_index(self.gh.api("GET", BCR_TREE))
            except (RuntimeError, OSError, subprocess.TimeoutExpired, ValueError) as e:
                self.log("Bazel Central Registry lookup failed (%s)" % type(e).__name__)
                self._bcr = {}  # Share the outage as well as a good answer for this poll.
        if not self._bcr:
            return None
        conflicts = []
        for name in sorted(added):
            match = self._bcr.get(folded_name(name))
            if match is not None:
                conflicts.append((name, match))
        return conflicts

    def check_names(self, target, sha, added, prev):
        """Return an early verdict, or None to go ahead with the validator."""
        conflicts = self.name_conflicts(added)
        if conflicts is None:
            state, desc, body = "error", BCR_UNAVAILABLE, None
        elif conflicts:
            state, desc, body = "failure", BCR_CONFLICT, name_conflict_report(sha, conflicts)
        else:
            return None
        if self.dry_run:
            self.log(body or desc)
        elif not (state == "error" and prev and prev[1] == desc):
            record(self.db, target, sha, state, desc, report=True, body=body, create=body is not None)
            return self.deliver(target, sha)
        return state

    def check(self, target, item, main_sha, offline=False, force=False):
        sha = item if target == "main" else item["head"]["sha"]
        prev = previous(self.db, target, sha)
        if not force and self.droplet.metered and cooling(self.db, target, sha):
            self.log("%s %s failed to run %d times; waiting before the next try" % (target, sha[:7], prev[2]))
            return "waiting"
        if target != "main":
            # Even an outage status is shared by every PR at this SHA.
            try:
                fetched = self.mirror.rev("refs/pull/%d" % item["number"])
            except RuntimeError:
                fetched = None
            if fetched != sha:
                self.log("#%d: its head isn't here yet; next run" % item["number"])
                return
        if target != "main" and prev and prev[1] == STARTED:
            state, desc = self.settled(target, sha, "error", "the check was cut off")
            if state != "error":  # nobody was there to say it
                record(self.db, target, sha, state, desc, report=True)
                return self.deliver(target, sha)
            if not self.dry_run:
                record(self.db, target, sha, state, desc)  # counted, and once is enough
        if offline or not self.droplet.reachable():
            if not self.dry_run and not (prev and prev[1] == UNREACHABLE):
                record(self.db, target, sha, "error", UNREACHABLE, report=True)
                self.deliver(target, sha)
            return "unreachable"
        last = self.had_turn(item["number"]) if target != "main" else None
        main_key = self.mirror.tools_key(main_sha)
        if target == "main":
            plan = plan_main(item, self.mirror.tools_key(item))
            pr = None
        else:
            pr = item["number"]
            detail = self.gh.api("GET", "repos/%s/pulls/%d" % (REPO, pr))
            if detail.get("mergeable") is None:
                time.sleep(3)
                detail = self.gh.api("GET", "repos/%s/pulls/%d" % (REPO, pr))
            sha = detail["head"]["sha"]
            if sha != item["head"]["sha"]:
                self.log("#%d moved while planning; next run" % pr)
                return
            trees, odd, conflicts = self.trees(main_sha, sha)
            author = detail.get("user") or {}
            owned = () if is_owner_pr(detail) else self.owned(trees, author, main_sha)  # if GitHub gives no answer, nothing is paid for yet
            added = added_modules(trees[0], trees[1], trees[3])
            early = self.check_names(target, sha, added, prev)
            if early is not None:
                if not self._bcr:
                    self.no_turn(pr, last)  # nobody's place in the queue depends on another registry
                return early
            plan = plan_pr(detail, trees[3], main_sha, main_key, self.mirror.tools_key(sha))
            plan["conflicted_files"] = conflicts
            plan["touched"] = {module_of(p) for p in trees[3]} - {None}
        plan["target"] = target
        self.log("check %s %s (%s tools, %s)" % (target, sha[:7], plan["tools_label"], plan["trust"]))
        span = ""  # the commits of main that this check counts for, if there is more than one
        if target == "main" and sha == main_sha:
            commits, bounded_by_result = self.covered(sha)
            if len(commits) > 1:
                span = "%s to %s" % (commits[-1][:7], sha[:7])  # the first and the last of them
                self.log("main: this check counts for %d commits, %s%s; the older ones are not checked by themselves" % (
                    len(commits), span, "" if bounded_by_result else " and maybe more before them"))
        # While burst refuses, which can last for weeks, one status says so: GitHub takes a thousand for one commit.
        said = posted(self.db, target, sha, UNREACHABLE)
        try:
            if not said:
                self.publish(target, sha, "pending", "running the Rattle validator", running=True)
        except sqlite3.Error:
            raise
        except Exception as e:  # noqa: BLE001
            self.log("%s %s: could not post the running status (%s)" % (target, sha[:7], type(e).__name__))
            if target == "main" and not self.dry_run and prev and prev[2] >= BURST_TRIES:
                # GitHub may have accepted pending before the reply was lost. Main's newest commit is retried anyway,
                # but once main moves no more attempts are allowed for this one: keep a retry of its status.
                with self.db:
                    self.queue_status(("main", sha))
            self.broke = True
            return "deferred"  # no paid work yet, so do not start or extend a cooldown
        if not self.dry_run:
            record(self.db, target, sha, "error", STARTED)  # if this can't be saved, no box is paid for

        baseline, problems, removed, owner = None, plan["problems"], [], plan["trust"] == "owner"
        if pr is not None:
            rewritten, notes, removed = published(*trees, author, owner=owner, owned=owned, once=self.mirror.removed(main_sha))
            problems += rewritten
            unclear = bool(plan["conflicted_files"]) and self.mirror.several_bases(main_sha, sha)
            if unclear:
                problems.append("It conflicts with main, and git finds more than one point where the two parted, so it can't "
                                "be told what merging it would undo. Merge main into it and resolve the conflict.")
            plan["notes"] += notes
        shared = []
        if plan["merge"]:
            files, info = merge_data(*trees, owner=owner)
            proposed, changed_versions = files, info["changed"]
            plan["merge_info"], baseline = info, pack(trees[0])
        else:
            files, odd = self.mirror.data_files(sha)
            if pr is not None:
                # An owner's new tools run on the branch, but badges are
                # published from Git's merge. On conflict trees() instead
                # compares the branch itself with its merge base.
                proposed, changed_versions = trees[1], versions_changed(trees[2], trees[1])
                # The merge determines which paths the PR changes. The validator reads the actual head.
                main, merged, base, changed = trees
                for path in (CATALOG, ALLOWLIST, CAPABILITIES):
                    if path not in changed:
                        continue
                    try:
                        # The validator reads the head, but only the merge shows what the PR changes. Main may
                        # have changed or removed since what the head still has.
                        read = proposed_file(path, files)
                        if path == ALLOWLIST:
                            checked_bcr_names(read)
                        new, old, replace = shared_change(path, merged, base, main, owner)
                        plan["notes"][:0] = whole_file_notes(path, new, old, replace)
                    except ValueError as e:
                        shared.append(str(e))
                problems += shared
        if odd:
            warning = "The data paths hold entries that are not plain files, which the droplet does not take: " + names(odd)
            if plan["merge"]:
                plan["nonplain"] = warning
            else:
                problems.insert(0, warning)
        if plan["merge"]:
            self.log("merge onto main %s: touched %s, %d problem(s)" % (
                main_sha[:7], ", ".join(info["touched"]) or "none", len(info["problems"]) + len(problems) + bool(odd)))
        tools = self.mirror.archive(plan["tools_sha"])
        main_tgz = self.mirror.archive(main_sha) if plan["compare_main"] else None
        try:
            result = self.droplet.run(self.script, bundle(plan, tools, pack(files), main_tgz, main_key, baseline))
        except subprocess.TimeoutExpired:
            result = {"error": "no end after %d minutes" % (BOX_TIME // 60)}
        except RuntimeError as e:
            result = {"error": "its machine failed", "said": str(e)}
        if result and result.get("said"):
            self.log("%s %s: %s" % (target, sha[:7], printable(str(result["said"]))))
        if result is None:
            if target != "main":
                self.no_turn(item["number"], last)
            if not self.dry_run:
                record(self.db, target, sha, "error", UNREACHABLE, refund=True, report=not said)
                if not said:
                    self.deliver(target, sha)
            return "unreachable"
        result = address_free(result)
        if pr is not None and result is not None and result.get("runs"):
            problems += badges(result["runs"][0]["output"], obj_in(proposed, CAPABILITIES), changed_versions,
                               proposed, scanned=files)
        sections = None
        if plan["merge"]:
            info["problems"][:0] = problems  # first, so that a long list of entries can't push them out of the comment
            state, desc, notes, blocks, sections = scoped_verdict(plan, result)
        else:
            state, desc, notes, blocks = verdict(plan, result)
            if problems:
                sections = ["", problems_heading(problems), ""] + bullets(problems)
                if state == "success":
                    state = "failure"
                    desc = "FAILED: " + ("data paths hold symlinks or submodules" if odd else
                                         "it changes what main has published" if rewritten else
                                         "resolve the conflict with main first" if unclear else
                                         "shared registry data is malformed" if shared else
                                         "security/capabilities.json does not match the scan")
        main_row, mains = previous(self.db, "main", main_sha), state == "pending" or plan.get("mains")
        if state == "pending" and main_row and main_row[0] == "success":
            # Main passed by itself, and isn't checked again: there is nothing to wait for.
            # What it needs may have gone since: whoever reads this has to know where to look.
            state, desc = "error", NO_VERDICT + " main passed by itself, but failed in this run (%s); checked again" % (
                names(plan.get("main_failing") or ["see the log"], 3))
            for line in plan.get("main_lines") or ():
                self.log("main: %s" % printable(line))
        if removed and state != "error":
            desc = "removes %s%s; %s" % (", ".join(removed[:2]), " and %d more" % (len(removed) - 2) if removed[2:] else "", desc)
        said = headline(plan.get("paths") or (), plan.get("merge_info")) if pr is not None else ""
        if state == "success" and said:
            desc += "; " + said
        if span and state == "failure":
            desc = "covers %s: %s" % (span, desc)  # first, so that the status can't cut it off
            self.log("main: FAILED, the cause is in %s; check one of them by itself with: --only main --recheck SHA" % span)
        if self.dry_run:
            self.log(comment_body(plan, state, desc, notes, blocks, sections))
            return state
        body = None
        if pr is not None and state != "error":
            body = comment_body(plan, state, desc, notes, blocks, sections)
        elif pr is not None and not mains:  # what main needs is not the pull request's to bring back
            state, desc = self.settled(target, sha, state, desc)
        permission = (permission_inputs(main_sha, detail), added, trees[3]) if pr is not None and state == "success" else None
        record(self.db, target, sha, state, desc, report=True, body=body, create=state != "success" or bool(notes),
               permissions=permission)
        if not self.dry_run and state in ("success", "failure") and not desc.startswith(GAVE_UP.split("%")[0]):
            self.answered(target)
        return self.deliver(target, sha)

    def owned(self, trees, author, main_sha):
        """The `repo` of each module that this changes and that is the author's by GitHub's word too. Main has only the
        name, and whoever gives up a login leaves it for anybody, while GitHub sends the old name on to the new one,
        until somebody makes another repository of that name. So it has to be older than its place on main."""
        mods = {module_of(p) for p in trees[3]} - {None}
        repos = {r for r in (obj(obj_in(trees[0], CATALOG, "modules").get(m)).get("repo") for m in mods) if isinstance(r, str)}
        out = set()
        for repo in sorted(r for r in repos if named_owner(r, author.get("login"))):
            if not re.fullmatch(r"[A-Za-z0-9-]+/(?!\.+$)[A-Za-z0-9._-]+", repo):
                continue
            try:
                there = self.gh.api("GET", "repos/" + repo)
            except RuntimeError as e:
                if "HTTP 404" not in str(e):
                    raise
                continue
            if there["owner"]["id"] == author.get("id") and there["full_name"].lower() == repo.lower():
                since = self.mirror.named_since(main_sha, repo)
                if since is not None and calendar.timegm(time.strptime(there["created_at"], "%Y-%m-%dT%H:%M:%SZ")) <= since:
                    out.add(repo)
        return out

    def trees(self, main_sha, sha):
        """What a pull request changes: ((main, head, base, changed) for merge_data and published, the entries of head
        that are not plain files, the files that conflict).

        head is what git makes of merging the pull request, and base main itself. The diff from their merge base, which
        GitHub shows, is not enough: a branch can have several, and then the one that git picks can leave out that a
        merge undoes what main has got since. Only if the merge conflicts, so that nobody can merge it as it is, head is
        the pull request's own and base the merge base."""
        main, _ = self.mirror.mains_files(main_sha)
        base = self.mirror.merge_base(main_sha, sha)
        if base is None:
            # No common history, so git would not merge it. It is judged as if its files were laid over main's.
            head, odd = self.mirror.data_files(sha)
            return (main, head, main, self.mirror.changed(EMPTY_TREE, sha)), odd, []
        with self.mirror.scratch():  # the tree is there only in here
            tree, conflicts = self.mirror.merge(main_sha, sha)
            if tree is not None:
                head, odd = self.mirror.data_files(tree)
                return (main, head, main, self.mirror.changed(main_sha, tree)), odd, []
        head, odd = self.mirror.data_files(sha)
        return (main, head, self.mirror.data_files(base)[0], self.mirror.changed(base, sha)), odd, conflicts

    def settled(self, target, sha, state, desc):
        """This error, or a failure if there have been enough: each try can take an hour of a box and of the queue. An
        error counts only if some other check has had a result since the last one that did. Without that it can be the
        box, main or an outage, which is nobody's fault here, and nobody is kept waiting by the tries either. But they
        cost money, so there is an end to those too: with the waits, MOST_ERRORS take about four days."""
        if self.dry_run:
            return state, desc
        n, seen = self.db.execute("SELECT n, seen FROM misses WHERE target=? AND sha=?", (target, sha)).fetchone() or (0, -1)
        results = self.db.execute("SELECT max(n) FROM answers").fetchone()[0] or 0  # an own one ended the count
        if results > seen:
            n += 1
            self.db.execute("INSERT OR REPLACE INTO misses VALUES (?,?,?,?)", (target, sha, n, results))
        every = (self.db.execute("SELECT n FROM errors WHERE target=? AND sha=?", (target, sha)).fetchone() or [0])[0] + 1
        self.db.execute("INSERT OR REPLACE INTO errors VALUES (?,?,?)", (target, sha, every))
        self.db.commit()
        if n < MAX_TRIES and every < MOST_ERRORS:
            return state, desc
        return "failure", GAVE_UP % (n if n >= MAX_TRIES else every) + desc

    def answered(self, target):
        """A box gave this one a result."""
        self.db.execute("DELETE FROM misses WHERE target=?", (target,))
        self.db.execute("DELETE FROM errors WHERE target=?", (target,))
        self.db.execute("INSERT OR REPLACE INTO answers VALUES (?,(SELECT coalesce(max(n),0)+1 FROM answers))", (target,))
        self.db.commit()

    def broken(self, target, item, error, tried=False):
        """Record that this check broke, and say so if that works and is new. One that had started counts as a try,
        because a box may have been paid for, and so does one that what it checks made fail (`tried`): after
        BURST_TRIES of them it waits like any other error. A
        pull request that is over a limit has failed, and this program hasn't."""
        sha = item if target == "main" else item["head"]["sha"]
        over = target != "main" and isinstance(error, TooMuch)
        self.broke |= not over
        self.log("%s %s: the check broke\n%s" % (target, sha[:7], printable("".join(traceback.format_exception(error)), "\n")))
        if not self.dry_run:
            # The words of another program are for the log: they can name what is on this machine.
            own = isinstance(error, GitFailed) and error.code is None
            state, desc = "error", "the check itself broke: " + (str(error) if own else type(error).__name__)
            before = previous(self.db, target, sha)
            said = posted(self.db, target, sha, desc)  # GitHub takes a thousand statuses for one commit
            record(self.db, target, sha, state, desc, tried, report=not said)
            if over:
                state, desc = "failure", "FAILED: more than this check takes: %s" % error
            elif target != "main" and (tried or before is not None and before[1] == STARTED):
                state, desc = self.settled(target, sha, state, desc)
            if state != "error":
                # A comment that is there can still say PASS, from before main moved.
                record(self.db, target, sha, state, desc, report=True, create=False, body="\n".join([
                    MARKER, "### Rattle validator on the build droplet: FAILED", "", "Revision `%s`" % sha[:7], "", *bullets([desc]), ""]))
            if state != "error" or not said:
                self.deliver(target, sha)
            return state
        return "error"

    def run(self, only=None, recheck=None):
        results, offline, began = {}, False, time.monotonic()
        self._bcr = None
        main, todo, deliveries, forced = self.targets(only, recheck)
        self.log("main is %s; %d to check, %d to deliver" % (main[:7], len(todo), len(deliveries)))
        for target, sha, status_only in deliveries:
            results[target] = self.deliver(target, sha, status_only)
        for k, (target, item) in enumerate(todo):
            if time.monotonic() - began > RUN_TIME:
                self.log("%d left for the next run" % (len(todo) - k))
                break
            if k:
                self.new_heads(only)
            sha = item if target == "main" else item["head"]["sha"]
            try:
                r = self.check(target, item, main, offline, (target, sha) in forced)
            except sqlite3.Error:
                raise  # without durable state, another check could spend money twice
            except Exception as e:  # noqa: BLE001 - one pull request must not stop the check of the others
                r = self.broken(target, item, e, tried=not isinstance(e, GitHubFailed))
            results[target] = r
            if r == "unreachable":
                offline = True
        return results


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--recheck", help="check this SHA (or every revision of this PR number) again")
    r.add_argument("--only", help="'main', or a pull request number")
    r.add_argument("--dry-run", action="store_true", help="run on the droplet but post nothing, record nothing")
    sub.add_parser("status")
    a = ap.parse_args(argv[1:])
    os.umask(0o077)
    db = open_db()
    if a.cmd == "status":
        for row in db.execute("SELECT updated, target, substr(sha,1,7), state, description FROM checks ORDER BY updated"):
            print("  ".join(str(x) for x in row))
        return 0
    lock = open(LOCK_PATH, "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print("another droplet check is running; leaving it to finish")
        return 0
    checker = Checker(GitHub(os.environ.pop("GH_TOKEN", None)), Burst() if HOST == "burst" else Droplet(), Mirror(), db, dry_run=a.dry_run)
    print(json.dumps(checker.run(a.only, a.recheck), sort_keys=True))
    return 1 if checker.broke else 0  # so that the service shows it


if __name__ == "__main__":
    sys.exit(main(sys.argv))
