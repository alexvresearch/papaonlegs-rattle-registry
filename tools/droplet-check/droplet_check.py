#!/usr/bin/env python3
"""Run the real Rattle validator on the build droplet, and report to GitHub.

CI runs tools/ci/validate.py, the Python port, because a hosted runner cannot
build Rattle. This runs the Rattle `tools/validate --artifacts --scan
--upstream` itself, on the maintainers' build droplet, for every revision of
every open pull request and every push to main, and posts the verdict as the
commit status `rattle-validate (droplet)`.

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
  * posts the commit status and, on a failure or a pass with notes, one PR
    comment per pull request, edited in place on later revisions.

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
import fcntl
import hashlib
import io
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import time
import unicodedata
import urllib.parse

REPO = "papaonlegs/rattle-registry"
OWNER = "papaonlegs"
CONTEXT = "rattle-validate (droplet)"
MARKER = "<!-- rattle-validate (droplet) -->"
# An ssh target, or "burst" for a throwaway box that exists only while there is something to check.
HOST = os.environ.get("DROPLET_CHECK_HOST", "burst")
BURST_SIZE = os.environ.get("DROPLET_CHECK_BURST_SIZE", "m")
BURST_TRIES = 3         # an error is retried every run, but each try on a burst box costs money, so after
BURST_WAIT = 6 * 3600   # this many wait this long. --recheck clears it.
UNREACHABLE = "build machine unreachable"
REMOTE_BASE = "/root/registry-check"
HERE = os.path.dirname(os.path.abspath(__file__))
STATE_DIR = os.path.expanduser("~/.local/share/rattle-registry")
DB_PATH = os.path.join(STATE_DIR, "droplet-check.db")
LOCK_PATH = os.path.join(STATE_DIR, "droplet-check.lock")
MIRROR = os.path.expanduser("~/.cache/rattle-registry/droplet-check/repo.git")
MAIN_BACKFILL = 10
MAX_DATA = 64 << 20
BLOCK = 20000

DATA_PATHS = ("modules", "bazel_registry.json", "site/catalog.json", "security")
# Paths whose content decides what //tools/validate builds into.
BUILD_PATHS = ("tools", "third_party", "MODULE.bazel", "MODULE.bazel.lock", ".bazelrc",
               ".bazelversion", "BUILD", "BUILD.bazel", "REPO.bazel", "WORKSPACE", "WORKSPACE.bazel")


# ---------------------------------------------------------------------------
# Decisions (pure; tested against recorded API responses)
# ---------------------------------------------------------------------------

def is_owner_pr(pr):
    head = (pr.get("head") or {}).get("repo") or {}
    return head.get("full_name") == REPO and (pr.get("user") or {}).get("login") == OWNER


def changed_build_paths(files):
    """Files a pull request changes that would change the validator itself."""
    out = []
    for f in files:
        for name in {f.get("filename"), f.get("previous_filename")} - {None}:
            top = name.split("/", 1)[0]
            if top in BUILD_PATHS or name in BUILD_PATHS:
                out.append(name)
    return sorted(set(out))


def plan_pr(pr, files, main_sha, main_key, pr_key):
    """What to build, what to run and what to say, for one pull request revision.

    `merge` is True when the pull request's data is checked as a data-level
    merge onto main (merge_data) and judged only on what it is responsible
    for (attribute): every pull request whose tools are main's. An owner's
    pull request that changes the tools keeps checking its own head with its
    own tools, as before."""
    sha = pr["head"]["sha"]
    notes = []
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
        tools = changed_build_paths(files)
        if tools:
            shown = ", ".join("`%s`" % t for t in tools[:8]) + (" and %d more" % (len(tools) - 8) if len(tools) > 8 else "")
            notes.append("This pull request changes the validator (%s). Those changes were **not run**: "
                         "a pull request that is not from the owner's own branch is checked with main's tools "
                         "on its data only, so a maintainer has to review the tool changes by hand." % shown)
    if pr.get("mergeable") is False and not plan["merge"]:
        notes.append("This pull request conflicts with main, so there is no merge result to check. Its head was "
                     "checked as it is; entries added to main since it branched are not in it. Rebase or merge "
                     "main and the new revision is checked again.")
    plan["sha"] = sha
    plan["main_sha"] = main_sha
    plan["mergeable"] = pr.get("mergeable")
    plan["notes"] = notes
    return plan


def plan_main(sha, key):
    return {"trust": "main", "sha": sha, "tools_sha": sha, "tools_key": key, "tools_label": "main's",
            "workspace": "src-main", "output_base": "registry-check", "compare_main": False,
            "differential": True, "merge": False, "notes": []}


# ---------------------------------------------------------------------------
# The data-level merge onto main (pure; tested)
# ---------------------------------------------------------------------------

CATALOG = "site/catalog.json"
ALLOWLIST = "security/allowlist.json"
CAPABILITIES = "security/capabilities.json"


def module_of(path):
    """The module a data path belongs to, or None if it is not under modules/."""
    parts = path.split("/")
    return parts[1] if len(parts) >= 2 and parts[0] == "modules" and parts[1] else None


def _json(data):
    """Parsed JSON, None for a missing file; raises ValueError."""
    if data is None:
        return None
    return json.loads(data.decode("utf-8"))


def _dump(obj):
    return (json.dumps(obj, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def _canon(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False)


def _allow_key(e):
    if isinstance(e, dict) and all(isinstance(e.get(k), str) for k in ("module", "version", "finding")):
        return (e["module"], e["version"], e["finding"])
    return None


def merge_data(main, head, base, changed, owner=False):
    """Lay a pull request's data changes over main's data.

    main, head and base are {path: bytes} of the plain data files of main, the
    pull request's head and their merge base; changed is every path the diff
    base..head touches. Returns (files, info):

      files  main's data, with every changed file under modules/<m>/ taken from
             the head (or removed, if the head removed it), the head's
             site/catalog.json entries for those modules laid over main's key
             by key, and the head's new security/allowlist.json and
             security/capabilities.json entries for them added;
      info   {"touched": [modules], "problems": [...], "notes": [...],
              "conflicts": [module files changed on both sides]}.

    A pull request that is not the owner's may change only the modules whose
    directories it changes. Adding, changing or removing allowlist entries,
    capabilities or catalogue entries of any other module, or changing or
    removing main's own allowlist entries or capabilities, is a problem and is
    not applied; so is a change to any other data file. The owner's pull
    requests may change any entry, and each module whose entries they change
    counts as touched."""
    problems, notes, conflicts = [], [], []
    files = dict(main)
    touched = {m for m in (module_of(p) for p in changed) if m}

    def load(tree, path, what):
        try:
            return _json(tree.get(path)), True
        except ValueError:
            problems.append("`%s` at this pull request's %s is not valid JSON, so none of its changes were "
                            "applied." % (path, what))
            return None, False

    def obj(x, key=None):
        if key is not None:
            x = x.get(key) if isinstance(x, dict) else None
        return x if isinstance(x, dict) else {}

    # Which entries of the shared files the head changes (base..head).
    cat_changes = {}
    if CATALOG in changed:
        (cat_h, ok_h), (cat_b, ok_b) = load(head, CATALOG, "head"), load(base, CATALOG, "merge base")
        if ok_h and ok_b:
            hm, bm = obj(cat_h, "modules"), obj(cat_b, "modules")
            for m in sorted(set(hm) | set(bm)):
                if _canon(hm.get(m)) != _canon(bm.get(m)):
                    cat_changes[m] = hm.get(m)
            others = sorted(k for k in set(obj(cat_h)) | set(obj(cat_b))
                            if k != "modules" and _canon(obj(cat_h).get(k)) != _canon(obj(cat_b).get(k)))
            if others:
                notes.append("Its changes to `site/catalog.json` outside `modules` (%s) were not applied."
                             % ", ".join("`%s`" % k for k in others))

    allow_added, allow_removed, bcr_added, bcr_removed = [], [], [], []
    if ALLOWLIST in changed:
        (al_h, ok_h), (al_b, ok_b) = load(head, ALLOWLIST, "head"), load(base, ALLOWLIST, "merge base")
        if ok_h and ok_b and al_h is None:
            problems.append("It deletes `security/allowlist.json`; that was not applied.")
        elif ok_h and ok_b:
            def entries(a):
                e = a.get("entries") if isinstance(a, dict) else None
                return e if isinstance(e, list) else []

            def bcr(a):
                b = a.get("bcr_modules") if isinstance(a, dict) else None
                return [x for x in b if isinstance(x, str)] if isinstance(b, list) else []
            he, be = entries(al_h), entries(al_b)
            hc, bc = [_canon(e) for e in he], [_canon(e) for e in be]
            allow_added = [e for e, c in zip(he, hc) if c not in bc]
            allow_removed = [e for e, c in zip(be, bc) if c not in hc]
            bcr_added = sorted(set(bcr(al_h)) - set(bcr(al_b)))
            bcr_removed = sorted(set(bcr(al_b)) - set(bcr(al_h)))

    cap_changes = {}
    if CAPABILITIES in changed:
        (cap_h, ok_h), (cap_b, ok_b) = load(head, CAPABILITIES, "head"), load(base, CAPABILITIES, "merge base")
        if ok_h and ok_b:
            for m in sorted(set(obj(cap_h)) | set(obj(cap_b))):
                vh, vb = obj(obj(cap_h).get(m)), obj(obj(cap_b).get(m))
                for v in sorted(set(vh) | set(vb)):
                    if _canon(vh.get(v)) != _canon(vb.get(v)):
                        cap_changes.setdefault(m, {})[v] = vh.get(v)

    if owner:
        touched |= set(cat_changes) | set(cap_changes)
        touched |= {e["module"] for e in allow_added + allow_removed
                    if isinstance(e, dict) and isinstance(e.get("module"), str)}

    # modules/: file by file, so main's own changes to a touched module stay.
    for p in sorted(changed):
        if module_of(p) is None:
            continue
        if main.get(p) != base.get(p) and head.get(p) != main.get(p):
            conflicts.append(p)
        if p in head:
            files[p] = head[p]
        else:
            files.pop(p, None)

    # site/catalog.json: the touched modules' entries, key by key.
    if cat_changes:
        try:
            cat = _json(main.get(CATALOG))
        except ValueError:
            cat = None
        if not (isinstance(cat, dict) and isinstance(cat.get("modules"), dict)):
            problems.append("Main's `site/catalog.json` has no modules object, so this pull request's catalogue "
                            "entries could not be laid over it.")
        else:
            applied = False
            for m, entry in cat_changes.items():
                if m not in touched:
                    problems.append("It changes the `site/catalog.json` entry of `%s`, a module it does not "
                                    "touch; that was not applied." % m)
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
        try:
            al = _json(main.get(ALLOWLIST))
        except ValueError:
            al = None
        if not (isinstance(al, dict) and isinstance(al.get("entries"), list)):
            problems.append("Main's `security/allowlist.json` has no entries array, so this pull request's "
                            "entries could not be added to it.")
        else:
            def index():
                out = {}
                for i, x in enumerate(al["entries"]):
                    if _allow_key(x) is not None:
                        out.setdefault(_allow_key(x), i)
                return out
            mains = index()
            added_keys = {_allow_key(e) for e in allow_added}
            applied = False
            for e in allow_removed:
                k = _allow_key(e)
                if k is None or k not in mains or k in added_keys:
                    continue  # malformed, already gone from main, or a change (reported below)
                if owner:
                    al["entries"] = [x for x in al["entries"] if _allow_key(x) != k]
                    mains = index()
                    applied = True
                else:
                    problems.append("It removes main's allowlist entry `%s@%s %s`; that was not applied." % k)
            for e in allow_added:
                k = _allow_key(e)
                m = e.get("module") if isinstance(e, dict) else None
                if not owner and m not in touched:
                    problems.append("It adds or changes an allowlist entry for `%s`, a module it does not touch; "
                                    "that was not applied." % (m if isinstance(m, str) else "?"))
                    continue
                if k is not None and k in mains:
                    if _canon(al["entries"][mains[k]]) == _canon(e):
                        continue  # main already has this exact entry
                    if not owner:
                        problems.append("It changes main's allowlist entry `%s@%s %s`; that was not applied." % k)
                        continue
                    al["entries"][mains[k]] = e
                else:
                    al["entries"].append(e)
                applied = True
            if bcr_added:
                have = al.get("bcr_modules") if isinstance(al.get("bcr_modules"), list) else []
                new = [b for b in bcr_added if b not in have]
                if new:
                    al["bcr_modules"] = have + new
                    notes.append("It adds %s to `bcr_modules` in `security/allowlist.json`; a maintainer should "
                                 "confirm each is needed." % ", ".join("`%s`" % b for b in new))
                    applied = True
            for b in bcr_removed:
                have = al.get("bcr_modules") if isinstance(al.get("bcr_modules"), list) else []
                if b in have and owner:
                    al["bcr_modules"] = [x for x in have if x != b]
                    applied = True
                elif b in have:
                    problems.append("It removes `%s` from `bcr_modules`; that was not applied." % b)
            if applied:
                files[ALLOWLIST] = _dump(al)

    # security/capabilities.json: the touched modules' new versions only.
    if cap_changes:
        try:
            caps = _json(main.get(CAPABILITIES))
        except ValueError:
            caps = None
        caps = caps if isinstance(caps, dict) else {}
        applied = False
        for m, versions in cap_changes.items():
            for v, value in versions.items():
                on_main = isinstance(caps.get(m), dict) and v in caps[m]
                same = on_main and _canon(caps[m][v]) == _canon(value)
                if not owner and m not in touched:
                    problems.append("It changes the capabilities of `%s@%s` in `security/capabilities.json`, a "
                                    "module it does not touch; that was not applied." % (m, v))
                elif not owner and on_main and not same:
                    problems.append("It changes main's capabilities for `%s@%s` in `security/capabilities.json`; "
                                    "that was not applied." % (m, v))
                elif not same:
                    if value is None:
                        obj(caps.get(m)).pop(v, None)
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
        if not any(p == d or p.startswith(d + "/") for d in DATA_PATHS):
            continue
        if owner:
            if p in head:
                files[p] = head[p]
            else:
                files.pop(p, None)
        else:
            problems.append("It changes `%s`, which only a maintainer may change; that was not applied." % p)

    return files, {"touched": sorted(touched), "problems": problems, "notes": notes, "conflicts": conflicts}


# ---------------------------------------------------------------------------
# What the pull request is responsible for (pure; tested)
# ---------------------------------------------------------------------------

SECURITY_MD = "https://github.com/%s/blob/main/SECURITY.md#acknowledging-a-finding" % REPO
ESCAPED_REPORT = "Report uses percent-escaped names."
FINDING = re.compile(r"^  (FAIL|unacknowledged) ([^ @:]+)@([^ :]+) (\S.*)$")
CHECK_FAIL = re.compile(r"^  FAIL (.+?): (.*)$")
STALE = re.compile(r"^  note stale allowlist entry ([^ @:]+)@([^ :]+) (\S.*)$")
UPSTREAM_FAIL = re.compile(r"^FAIL ([^\s@]+)@([^\s:]+): (.*)$")
GLOBAL_LABELS = ("registry", "allowlist", "catalog", "scan", "internal")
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
    if rule in ("binary", "blob", "file-large", "minified", "use-groups-large"):
        return "problem", "binary or opaque content"
    return "problem", "finding"


def failing_items(output, upstream=""):
    """Every failing (or stale-allowlist) line of a validator run, with its
    continuation lines, and every failing line of fetch_upstream.py, as dicts
    with a `key` that compares across runs."""
    items = []
    for line in output.splitlines():
        if line.startswith("           ") and items and items[-1]["type"] == "check":
            items[-1]["text"] += "; " + line.strip()
            items[-1]["key"] += "\n" + line.strip()
            continue
        # Before "unacknowledged", a finding and a structural error
        # shared the FAIL prefix. Prefer a diagnostic after a colon and
        # space over suggesting a bogus disclosure for an old label.
        m = None if line.startswith("  FAIL ") and ": " in line else FINDING.match(line)
        if m:
            _, mod, ver, fid = m.groups()
            items.append({"type": "finding", "module": mod, "version": ver, "finding": fid,
                          "key": "finding %s@%s %s" % (mod, ver, fid), "text": "%s@%s %s" % (mod, ver, fid)})
            continue
        m = STALE.match(line)
        if m:
            mod, ver, fid = m.groups()
            items.append({"type": "stale", "module": mod, "version": ver, "finding": fid,
                          "key": "stale %s@%s %s" % (mod, ver, fid), "text": line.strip()})
            continue
        m = CHECK_FAIL.match(line)
        if m:
            label, text = m.groups()
            mod = label.split("@", 1)[0]
            items.append({"type": "check", "module": None if label in GLOBAL_LABELS else mod,
                          "key": "check " + line.strip(), "text": "%s: %s" % (label, text)})
    for line in (upstream or "").splitlines():
        m = UPSTREAM_FAIL.match(line)
        if m:
            mod, ver, text = m.groups()
            items.append({"type": "upstream", "module": mod, "version": ver,
                          "key": "upstream " + line.strip(), "text": "%s@%s: %s" % (mod, ver, text)})
    return items


def code_span(text):
    """A Markdown code span that even runs of backticks cannot close."""
    delim = "`" * (1 + max((len(m) for m in re.findall(r"`+", text)), default=0))
    pad = " " if text.startswith(("`", " ")) or text.endswith(("`", " ")) else ""
    return delim + pad + text + pad + delim


def attribute(run, baseline, touched):
    """Split the merged tree's failing lines into this pull request's and main's.

    A line is the pull request's unless main's own data, under the same tools,
    prints it too. Without a baseline, the lines of the touched modules and the
    registry-wide lines are the pull request's. Returns ({module: group},
    main's failing items); the registry-wide group is under ""."""
    escaped = ESCAPED_REPORT in run.get("output", "").splitlines()
    mine = failing_items(run.get("output", ""), run.get("upstream", ""))
    # Compare and group by the original module name. Retain the printed
    # label for display and for decoding copyable allowlist entries.
    for item in mine:
        mod = item.get("module")
        item["identity"] = (urllib.parse.unquote(mod, errors="surrogateescape")
                            if mod is not None and escaped and item["type"] != "upstream" else mod)
    if baseline is not None:
        base = failing_items(baseline.get("output", ""), baseline.get("upstream", ""))
        main_keys = {i["key"] for i in base}
        pr = [i for i in mine if i["key"] not in main_keys]
        on_main = [i for i in base if i["type"] != "stale"]
    else:
        ours = [i["identity"] is None or i["identity"] in touched for i in mine]
        pr = [i for i, o in zip(mine, ours) if o]
        on_main = [i for i, o in zip(mine, ours) if not o and i["type"] != "stale"]
    groups = {}
    for i in pr:
        g = groups.setdefault(i["identity"] or "", {"problems": [], "disclosures": [], "notes": []})
        if i["type"] != "upstream" and i["module"] is not None:
            g["label"] = i["module"]
        if i["type"] == "stale":
            key = "%s@%s %s" % (i["module"], i["version"], i["finding"])
            g["notes"].append("allowlist entry %s matches no finding" % code_span(key))
        elif i["type"] == "finding":
            kind, what = classify(i["finding"])
            if kind == "disclosure" and escaped and not allowlist_stubs(
                    i["module"], [(i["version"], i["finding"])], escaped=True):
                g["problems"].append("invalid UTF-8, fix upstream: " + code_span(i["text"]))
            elif kind == "disclosure":
                g["disclosures"].append((i["version"], i["finding"]))
            else:
                g["problems"].append("%s: %s" % (what, code_span(i["text"])))
        elif i["type"] == "upstream":
            what = "mirror pin not on a ref" if "on no branch or tag" in i["text"] else "provenance"
            g["problems"].append("%s: %s" % (what, i["text"]))
        else:
            what = "integrity" if ("integrity mismatch" in i["text"] or "integrity is not" in i["text"] or "artifact" in i["text"]) else "structure"
            g["problems"].append("%s: %s" % (what, i["text"]))
    return groups, on_main


def allowlist_stubs(module, disclosures, *, escaped):
    """The entries to paste into security/allowlist.json, with each reason left to write."""
    entries = []
    for version, finding in disclosures:
        # The report escapes literal percent signs and hidden characters.
        # JSON needs the original string. Invalid bytes cannot be acknowledged.
        try:
            mod, ver, raw = (urllib.parse.unquote(x, errors="strict") if escaped else x
                             for x in (module, version, finding))
        except UnicodeDecodeError:
            continue
        entries.append(json.dumps({"module": mod, "version": ver, "finding": raw, "reason": ""}, indent=2))
    return entries


def plural(n, word):
    return "%d %s%s" % (n, word, "" if n == 1 else "s")


def scoped_verdict(plan, result):
    """(state, description, notes, blocks, sections) for a pull request checked
    as a data-level merge onto main. sections are the markdown lines of the
    per-module report."""
    notes = list(plan["notes"])
    merge = plan.get("merge_info") or {"touched": [], "problems": [], "notes": [], "conflicts": []}
    notes += merge["notes"]
    blocks = []
    if result is None:
        return "error", UNREACHABLE, notes, blocks, []
    if result.get("error"):
        return "error", "droplet run failed: " + result["error"], notes, blocks, []
    if result.get("refused"):
        return "failure", "data refused: not plain files", notes + [result["refused"]], blocks, []
    builds = result.get("builds", {})
    if not builds.get("tools", {}).get("ok"):
        blocks.append(("Bazel build of the tools (last lines)", builds.get("tools", {}).get("log", "")))
        return "error", "main's tools/validate did not build on the droplet", notes, blocks, []
    notes += result.get("notes", [])
    if result.get("live_hooks"):
        notes.append("The droplet's clone cache has %d git hook(s) that are not samples; a maintainer should look."
                     % result["live_hooks"])
    runs = result.get("runs", [])
    if not runs:
        return "error", "the validator did not run", notes, blocks, []
    run = dict(runs[0], upstream=(result.get("fetch_upstream") or {}).get("output", ""))
    baseline = result.get("baseline")
    if baseline is not None:
        baseline = dict(baseline, upstream=(baseline.get("fetch_upstream") or {}).get("output", ""))
    word, _ = summary_line(run["output"])
    groups, on_main = attribute(run, baseline, merge["touched"])

    def group(m):
        return groups.setdefault(m, {"problems": [], "disclosures": [], "notes": []})
    if merge["problems"]:
        group("")["problems"][:0] = merge["problems"]
    if word is None:
        group("")["problems"].append("the validator did not finish (exit %d); see its output below" % run["exit"])

    n_prob = sum(len(g["problems"]) for g in groups.values())
    n_disc = sum(len(g["disclosures"]) for g in groups.values())
    mods = sorted(set(merge["touched"]) | {m for m in groups if m})
    desc = "%s: %s, %s needed" % (plural(len(mods), "module"), plural(n_prob, "problem"),
                                  plural(n_disc, "disclosure"))
    conflicted = plan.get("conflicted_files") or []
    if plan.get("mergeable") is False or conflicted:
        desc += "; conflicts with main"
        shown = (" (%s)" % ", ".join("`%s`" % f for f in conflicted[:10])) if conflicted else ""
        notes.append("This pull request conflicts with main%s. Its data was checked as a merge onto main all the "
                     "same, so the conflict changes nothing below, but it has to be resolved before merging."
                     % shown)
    if merge["conflicts"]:
        notes.append("Files of the modules it touches that main has also changed since it branched (this pull "
                     "request's version was used): %s" % ", ".join("`%s`" % c for c in merge["conflicts"][:10]))
    main_failing = bool(on_main) or (baseline is not None and baseline.get("exit") not in (0, None))
    if main_failing:
        desc += "; main is failing, not this PR"

    escaped = ESCAPED_REPORT in run["output"].splitlines()
    sections = []
    for m in sorted(groups, key=lambda k: (k == "", k)):
        g = groups[m]
        label = g.get("label", m.replace("%", "%25") if escaped else m)
        if not (g["problems"] or g["disclosures"] or g["notes"]):
            continue
        sections += ["", "#### %s" % (code_span(label) if m else "Registry-wide")]
        if g["problems"]:
            sections += ["", "**Problems** (%d): these have to be fixed, or explained to a maintainer."
                         % len(g["problems"]), ""]
            sections += ["- " + p for p in g["problems"]]
        if g["disclosures"]:
            sections += ["", "**Disclosures needed** (%d): not a sign of anything wrong, but each has to be "
                         "acknowledged in `security/allowlist.json` with a reason a reviewer can check "
                         "([SECURITY.md](%s))." % (len(g["disclosures"]), SECURITY_MD), ""]
            sections += ["- " + code_span("%s@%s %s" % (label, v, f)) for v, f in g["disclosures"]]
            if any(f.startswith("claim-") for _, f in g["disclosures"]):
                sections += ["", "A `claim-*-undisclosed` finding is better fixed by saying it in the module's "
                             "`caveats` in `site/catalog.json` than by an allowlist entry."]
            entries = allowlist_stubs(label, g["disclosures"], escaped=escaped)
            if len(entries) < len(g["disclosures"]):
                sections += ["", "Names with invalid UTF-8 must be fixed upstream. They have no JSON entry below."]
            if entries:
                stub = ",\n".join(entries)
                f = fence(stub)
                sections += ["", "<details><summary>Entries to add to <code>security/allowlist.json</code> "
                             "(write each <code>reason</code>: what the code does, and why that is expected)</summary>",
                             "", f + "json", stub, f, "", "</details>"]
        if g["notes"]:
            sections += [""] + ["- note: " + n for n in g["notes"]]
    if not sections:
        sections = ["", "Nothing to fix: every module this pull request touches checks out."]

    if main_failing:
        listed = sorted({i["text"] for i in on_main})
        sections += ["", "#### main is failing, not this pull request", "",
                     "Main's own data fails the same tools (%s, below). They are not this pull request's to fix "
                     "and do not count against it." % plural(len(listed), "line")]
        if listed:
            blocks.append(("main's own failures (not this pull request's)", "\n".join(listed)))

    title = "Rattle `tools/validate --artifacts --scan --upstream` on the merged data, %s tools" % plan["tools_label"]
    blocks.insert(0, (title, run["output"]))
    fu = result.get("fetch_upstream") or {}
    if fu.get("exit"):
        blocks.append(("fetch_upstream.py problems (provenance)", fu.get("output", "")))
    ok = n_prob == 0 and n_disc == 0
    diff = result.get("differential")
    if plan.get("differential"):
        if diff is None:
            notes.append("The differential (Rattle vs tools/ci Python port) did not run.")
            ok = False
        else:
            last = diff["output"].strip().splitlines()[-1:] or [""]
            if diff["exit"] != 0:
                notes.append("The Python port in tools/ci disagrees with the Rattle validator: %s" % last[0])
                ok = False
                desc += "; Python port differs"
            blocks.append(("tools/ci/differential.py: Rattle binary vs the Python port (%s)" % last[0],
                           diff["output"]))
    return ("success" if ok else "failure"), desc, notes, blocks, sections


SUMMARY = re.compile(r"^(PASS|FAILED) — (\d+) (check|problem)")


def summary_line(output):
    for line in reversed(output.splitlines()):
        m = SUMMARY.match(line)
        if m:
            return m.group(1), int(m.group(2))
    return None, None


def verdict(plan, result):
    """(state, description, notes, blocks) for a remote result.

    state is a commit-status state; blocks are (title, text) shown collapsed."""
    notes = list(plan["notes"])
    blocks = []
    if result is None:
        return "error", UNREACHABLE, notes, blocks
    if result.get("error"):
        return "error", "droplet run failed: " + result["error"], notes, blocks
    if result.get("refused"):
        return "failure", "data refused: not plain files", notes + [result["refused"]], blocks
    builds = result.get("builds", {})
    if not builds.get("tools", {}).get("ok"):
        log = builds.get("tools", {}).get("log", "")
        blocks.append(("Bazel build of the tools (last lines)", log))
        if plan["trust"] == "owner" and plan["workspace"] == "src-pr":
            return "failure", "this PR's tools/validate does not build", notes, blocks
        return "error", "main's tools/validate did not build on the droplet", notes, blocks
    notes += result.get("notes", [])
    if result.get("live_hooks"):
        notes.append("The droplet's clone cache has %d git hook(s) that are not samples; a maintainer should look."
                     % result["live_hooks"])
    fu = result.get("fetch_upstream") or {}
    if fu.get("exit"):
        blocks.append(("fetch_upstream.py problems (provenance)", fu.get("output", "")))
    runs = result.get("runs", [])
    if not runs:
        return "error", "the validator did not run", notes, blocks
    first = runs[0]
    word, n = summary_line(first["output"])
    title = "Rattle `tools/validate --artifacts --scan --upstream`, %s tools" % plan["tools_label"]
    blocks.insert(0, (title, first["output"]))
    ok = first["exit"] == 0
    if len(runs) > 1:
        other = runs[1]
        w2, _ = summary_line(other["output"])
        if (other["exit"] == 0) != ok:
            notes.append("main's tools disagree with this pull request's tools on this data: main's say **%s**. "
                         "The verdict above is from the pull request's own tools." % (w2 or "exit %d" % other["exit"]))
        blocks.append(("for comparison: the same data under main's tools", other["output"]))
    diff = result.get("differential")
    diff_ok = True
    if plan.get("differential"):
        if diff is None:
            notes.append("The differential (Rattle vs tools/ci Python port) did not run.")
            diff_ok = False
        else:
            diff_ok = diff["exit"] == 0
            last = diff["output"].strip().splitlines()[-1:] or [""]
            if not diff_ok:
                notes.append("The Python port in tools/ci disagrees with the Rattle validator: %s" % last[0])
            blocks.append(("tools/ci/differential.py: Rattle binary vs the Python port (%s)" % last[0], diff["output"]))
    tools = "main's tools" if plan["tools_label"] == "main's" else "PR's own tools"
    if ok and diff_ok:
        desc = "PASS: %s checks, %s" % (n, tools) if n is not None else "PASS, " + tools
        if notes:
            desc += ", with notes"
        return "success", desc, notes, blocks
    if not ok:
        desc = "FAILED: %s problem(s), %s" % (n, tools) if word == "FAILED" else "FAILED (exit %d), %s" % (first["exit"], tools)
    else:
        desc = "validator passes, but the Python port differs"
    if any("conflicts with main" in x for x in notes):
        desc += "; conflicts with main"
    return "failure", desc, notes, blocks


def fence(text):
    run = max([len(m) for m in re.findall(r"`+", text)] + [2])
    return "`" * (run + 1)


def clip(text, limit=BLOCK):
    if len(text) <= limit:
        return text
    head = text[: limit // 2]
    tail = text[-limit // 2:]
    return "%s\n[... %d characters cut ...]\n%s" % (head, len(text) - len(head) - len(tail), tail)


def comment_body(plan, state, desc, notes, blocks, sections=None):
    head = {"success": "PASS", "failure": "FAILED", "error": "ERROR"}.get(state, state)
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
                 "entries and new allowlist entries). Only what it is responsible for counts: anything main's own "
                 "data also fails is not this pull request's. **Problems** need a fix or maintainer review. **Disclosures** are "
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
        lines += ["", "**Notes**", ""] + ["- " + n for n in notes]
    if sections:
        lines += sections
    for title, text in blocks:
        text = clip(text.rstrip("\n"))
        f = fence(text)
        lines += ["", "<details><summary>%s</summary>" % title, "", f + "text", text, f, "", "</details>"]
    body = "\n".join(lines) + "\n"
    return body[:65000]


def ipv4_free(text):
    return re.sub(r"(?<![@\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])", "<address>", text)


# ---------------------------------------------------------------------------
# GitHub, through gh
# ---------------------------------------------------------------------------

class GitHub:
    def api(self, method, path, body=None):
        cmd = ["gh", "api", "--method", method, "-H", "Accept: application/vnd.github+json", path]
        if body is not None:
            cmd += ["--input", "-"]
        p = subprocess.run(cmd, input=json.dumps(body).encode() if body is not None else None,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
        if p.returncode != 0:
            raise RuntimeError("gh api %s %s: %s" % (method, path, p.stderr.decode(errors="replace").strip()))
        return json.loads(p.stdout) if p.stdout.strip() else None

    def pages(self, path):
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

class Mirror:
    def __init__(self, path=MIRROR, url="https://github.com/%s.git" % REPO):
        self.path, self.url = path, url

    def git(self, *args, data=None):
        p = subprocess.run(["git", "-C", self.path, *args], input=data, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=600)
        if p.returncode != 0:
            raise RuntimeError("git %s: %s" % (args[0], p.stderr.decode(errors="replace").strip()))
        return p.stdout

    def fetch(self, prs):
        if not os.path.isdir(self.path):
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
            subprocess.run(["git", "init", "-q", "--bare", self.path], check=True)
            self.git("remote", "add", "origin", self.url)
        refs = ["+refs/heads/main:refs/heads/main"] + ["+refs/pull/%d/head:refs/pull/%d" % (n, n) for n in prs]
        try:
            self.git("fetch", "-q", "--no-tags", "origin", *refs)
        except RuntimeError:
            # GitHub creates refs/pull/<n>/head a moment after the pull request:
            # fetch one by one, and leave any that is not there yet to the next run.
            self.git("fetch", "-q", "--no-tags", "origin", refs[0])
            for r in refs[1:]:
                try:
                    self.git("fetch", "-q", "--no-tags", "origin", r)
                except RuntimeError:
                    pass

    def rev(self, ref):
        return self.git("rev-parse", "--verify", "-q", ref + "^{commit}").decode().strip()

    def first_parent(self, sha, n):
        return self.git("rev-list", "--first-parent", "-n", str(n), sha).decode().split()

    def on_main(self, sha):
        return subprocess.run(["git", "-C", self.path, "merge-base", "--is-ancestor", sha, "main"]).returncode == 0

    def tools_key(self, sha):
        parts = []
        for p in BUILD_PATHS:
            r = subprocess.run(["git", "-C", self.path, "rev-parse", "--verify", "-q", "%s:%s" % (sha, p)],
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            parts.append("%s=%s" % (p, r.stdout.decode().strip() or "-"))
        return hashlib.sha256("\n".join(parts).encode()).hexdigest()[:20]

    def archive(self, sha):
        """A trusted tree (main, or the owner's branch), for building."""
        return self.git("archive", "--format=tar.gz", sha)

    def merge_base(self, a, b):
        try:
            return self.git("merge-base", a, b).decode().strip() or None
        except RuntimeError:
            return None

    def changed(self, base, head):
        """Every path the diff base..head adds, changes or removes (renames as both)."""
        out = self.git("diff", "--name-only", "-z", "--no-renames", "--no-ext-diff", "--no-textconv", base, head)
        return sorted(p.decode("utf-8", "replace") for p in out.split(b"\0") if p)

    def conflicted(self, a, b):
        """The files a merge of a and b would conflict in ([] if none), or None
        if this git cannot say."""
        p = subprocess.run(["git", "-C", self.path, "merge-tree", "--write-tree", "--name-only", "--no-messages",
                            a, b], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=600)
        if p.returncode not in (0, 1):
            return None
        lines = [l for l in p.stdout.decode("utf-8", "replace").splitlines() if l]
        return lines[1:] if p.returncode == 1 else []

    def data_files(self, sha):
        """The data paths of `sha`: ({path: bytes} of regular files, [what was left out]).

        Read from the object database rather than `git archive`, so the
        pull request's .gitattributes play no part, and a symlink or submodule
        is reported instead of being shipped."""
        listing = self.git("ls-tree", "-r", "-z", "--full-tree", sha, "--", *DATA_PATHS)
        files, odd = [], []
        for rec in listing.split(b"\0"):
            if not rec:
                continue
            meta, path = rec.split(b"\t", 1)
            mode, kind, obj = meta.split()
            name = path.decode("utf-8", "replace")
            if kind == b"blob" and mode in (b"100644", b"100755"):
                files.append((name, obj.decode()))
            else:
                odd.append("%s (%s)" % (name, {b"120000": "symlink", b"160000": "submodule"}.get(mode, mode.decode())))
        out_files = {}
        total = 0
        if files:
            req = "".join(o + "\n" for _, o in files).encode()
            out = self.git("cat-file", "--batch", data=req)
            pos = 0
            for name, obj in files:
                nl = out.index(b"\n", pos)
                size = int(out[pos:nl].split()[2])
                out_files[name] = out[nl + 1: nl + 1 + size]
                pos = nl + 1 + size + 1
                total += size
                if total > MAX_DATA:
                    raise RuntimeError("data paths exceed %d bytes" % MAX_DATA)
        return out_files, odd

    def data_tar(self, sha):
        """The data paths of `sha` as a tar of regular files, and what was left out."""
        files, odd = self.data_files(sha)
        return pack(files), odd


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
            return json.loads(line[len("DROPLET-CHECK-RESULT "):])
    return {"error": "no result (exit %d): %s" % (returncode, stderr.decode(errors="replace")[-300:].strip())}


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
            p = subprocess.run(["burst", "run", "--fresh", "--size", self.size, "--", cmd], cwd=self.job,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=9000)
        finally:
            shutil.rmtree(self.job, ignore_errors=True)
        return read_result(p.stdout, p.returncode, p.stderr)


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
               "flock -w 3600 {b}/lock timeout 3000 python3 -I {sp} run {bp} {bs}").format(
            b=REMOTE_BASE, ss=hashlib.sha256(script).hexdigest(), sp=q(sp), bp=q(bp), bs=bsha)
        p = self.ssh(cmd, timeout=7200)
        return read_result(p.stdout, p.returncode, p.stderr)


def bundle(plan, tools_tgz, data, main_tgz=None, main_key=None, baseline=None):
    parts = {"tools.tar.gz": tools_tgz, "data.tar": data}
    if main_tgz is not None:
        parts["main.tar.gz"] = main_tgz
    if baseline is not None:
        parts["baseline.tar"] = baseline
    job = {"id": "%s-%s" % (plan.get("target", "x").replace("/", "-"), plan["sha"][:12]),
           "tools_key": plan["tools_key"], "tools_label": plan["tools_label"],
           "workspace": plan["workspace"], "output_base": plan["output_base"],
           "differential": plan["differential"], "main_key": main_key,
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
    db.commit()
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
    if r is None or r[0] != "error" or r[1] < BURST_TRIES or r[3] == UNREACHABLE:
        return False
    last = calendar.timegm(time.strptime(r[2], "%Y-%m-%dT%H:%M:%SZ"))
    return (time.time() if now is None else now) - last < BURST_WAIT


def record(db, target, sha, state, desc):
    """attempts counts the tries that reached a machine: an unreachable one started nothing and cost nothing."""
    prev = previous(db, target, sha)
    db.execute("INSERT OR REPLACE INTO checks VALUES (?,?,?,?,?,?)",
               (target, sha, state, desc, (prev[2] if prev else 0) + (desc != UNREACHABLE),
                time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())))
    db.commit()


# ---------------------------------------------------------------------------
# One pass
# ---------------------------------------------------------------------------

class Checker:
    def __init__(self, gh, droplet, mirror, db, log=print, dry_run=False, script=None):
        self.gh, self.droplet, self.mirror, self.db, self.log = gh, droplet, mirror, db, log
        self.dry_run = dry_run
        self.script = script if script is not None else remote_script()
        self._me = None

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
            self.gh.api("POST", "repos/%s/statuses/%s" % (REPO, sha), body)

    def comment(self, pr, body, create):
        """Edit this tool's one comment on the pull request, or create it; its URL."""
        row = self.db.execute("SELECT comment_id FROM comments WHERE pr=?", (pr,)).fetchone()
        cid = row[0] if row else None
        if cid is None:
            for c in self.gh.pages("repos/%s/issues/%d/comments" % (REPO, pr)):
                if (c.get("user") or {}).get("login") == self.me() and MARKER in (c.get("body") or ""):
                    cid = c["id"]
                    break
        if self.dry_run:
            self.log("comment on #%d (%s)" % (pr, "edit %s" % cid if cid else "new" if create else "none"))
            return None
        c = None
        if cid is not None:
            try:
                c = self.gh.api("PATCH", "repos/%s/issues/comments/%d" % (REPO, cid), {"body": body})
            except RuntimeError:
                c = None  # deleted by someone: post a new one if there is something to say
        if c is None and create:
            c = self.gh.api("POST", "repos/%s/issues/%d/comments" % (REPO, pr), {"body": body})
        if c is None:
            return None
        self.db.execute("INSERT OR REPLACE INTO comments VALUES (?,?)", (pr, c["id"]))
        self.db.commit()
        self.log("comment on #%d: %s" % (pr, c.get("html_url")))
        return c.get("html_url")

    def targets(self, only=None, recheck=None):
        """[(target, plan-input)] still to check, oldest main commit first."""
        prs = self.gh.pages("repos/%s/pulls?state=open" % REPO)
        self.mirror.fetch([p["number"] for p in prs])
        main = self.mirror.rev("main")
        out = []
        if recheck:
            if re.fullmatch(r"\d{1,6}", recheck):
                self.db.execute("DELETE FROM checks WHERE target=?", ("pr/" + recheck,))
                only = only or recheck
            else:
                rows = self.db.execute("SELECT target FROM checks WHERE sha LIKE ?", (recheck + "%",)).fetchall()
                self.db.execute("DELETE FROM checks WHERE sha LIKE ?", (recheck + "%",))
                if not rows and len(recheck) >= 7 and self.mirror.on_main(recheck):
                    out.append(("main", self.mirror.rev(recheck)))
            self.db.commit()
        if only in (None, "main"):
            chain = self.mirror.first_parent(main, MAIN_BACKFILL)
            seen = self.db.execute("SELECT count(*) FROM checks WHERE target='main'").fetchone()[0]
            todo = []
            for sha in chain:
                if done(self.db, "main", sha):
                    break
                todo.append(sha)
                if not seen:
                    break  # first run: main's head only, no backfill of history
            out += [("main", s) for s in reversed(todo) if ("main", s) not in out]
        for p in prs:
            if only not in (None, str(p["number"])):
                continue
            if not done(self.db, "pr/%d" % p["number"], p["head"]["sha"]):
                out.append(("pr/%d" % p["number"], p))
        return main, out

    def check(self, target, item, main_sha):
        main_key = self.mirror.tools_key(main_sha)
        if target == "main":
            plan = plan_main(item, self.mirror.tools_key(item))
            pr = None
        else:
            pr = item["number"]
            try:
                fetched = self.mirror.rev("refs/pull/%d" % pr)
            except RuntimeError:
                fetched = None
            if fetched != item["head"]["sha"]:
                self.log("#%d moved while fetching; next run" % pr)
                return
            detail = self.gh.api("GET", "repos/%s/pulls/%d" % (REPO, pr))
            if detail.get("mergeable") is None:
                time.sleep(3)
                detail = self.gh.api("GET", "repos/%s/pulls/%d" % (REPO, pr))
            files = self.gh.pages("repos/%s/pulls/%d/files" % (REPO, pr))
            sha = detail["head"]["sha"]
            if sha != item["head"]["sha"]:
                self.log("#%d moved while planning; next run" % pr)
                return
            plan = plan_pr(detail, files, main_sha, main_key, self.mirror.tools_key(sha))
        plan["target"] = target
        sha = plan["sha"]
        self.log("check %s %s (%s tools, %s)" % (target, sha[:7], plan["tools_label"], plan["trust"]))

        prev = previous(self.db, target, sha)
        if self.droplet.metered and cooling(self.db, target, sha):
            self.log("%s %s failed to run %d times; waiting before the next try" % (target, sha[:7], prev[2]))
            return "waiting"
        if not self.droplet.reachable():
            if not (prev and prev[1] == UNREACHABLE):
                self.status(sha, "error", UNREACHABLE)
            record(self.db, target, sha, "error", UNREACHABLE)
            return "unreachable"
        self.status(sha, "pending", "running the Rattle validator")

        baseline = None
        if plan.get("merge"):
            data, odd, baseline = self.merged(plan, sha, main_sha)
        else:
            data, odd = self.mirror.data_tar(sha)
        if odd:
            plan["notes"].append("The data paths hold entries that are not plain files, which the droplet does "
                                 "not take: " + ", ".join("`%s`" % o for o in odd[:10]))
        tools = self.mirror.archive(plan["tools_sha"])
        main_tgz = self.mirror.archive(main_sha) if plan["compare_main"] else None
        try:
            result = self.droplet.run(self.script, bundle(plan, tools, data, main_tgz, main_key, baseline))
        except (RuntimeError, subprocess.TimeoutExpired) as e:
            result = {"error": str(e)[:200]}
        sections = None
        if plan.get("merge"):
            state, desc, notes, blocks, sections = scoped_verdict(plan, result)
        else:
            state, desc, notes, blocks = verdict(plan, result)
        if odd and state == "success":
            state, desc = "failure", "FAILED: data paths hold symlinks or submodules"
        if self.dry_run:
            self.log(comment_body(plan, state, desc, notes, blocks, sections))
        url = None
        if pr is not None and state != "error":
            body = ipv4_free(comment_body(plan, state, desc, notes, blocks, sections))
            url = self.comment(pr, body, create=(state == "failure" or bool(notes)))
        self.status(sha, state, desc, url)
        if not self.dry_run:
            record(self.db, target, sha, state, desc)
        return state

    def merged(self, plan, sha, main_sha):
        """(merged data tar, non-plain entries of the head, main's data tar) for a
        pull request checked as a data-level merge onto main; fills
        plan["merge_info"] and plan["conflicted_files"]."""
        main_files, _ = self.mirror.data_files(main_sha)
        head_files, odd = self.mirror.data_files(sha)
        base = self.mirror.merge_base(main_sha, sha)
        if base is None:
            # No common history: everything the head has is a change.
            base_files, changed = {}, sorted(set(head_files) | {o.rsplit(" (", 1)[0] for o in odd})
        else:
            base_files, _ = self.mirror.data_files(base)
            changed = self.mirror.changed(base, sha)
        files, info = merge_data(main_files, head_files, base_files, changed, owner=plan["trust"] == "owner")
        plan["merge_info"] = info
        plan["merge_base"] = base
        plan["conflicted_files"] = self.mirror.conflicted(main_sha, sha) or []
        self.log("merge onto main %s: touched %s, %d problem(s)" % (
            main_sha[:7], ", ".join(info["touched"]) or "none", len(info["problems"])))
        return pack(files), odd, pack(main_files)

    def run(self, only=None, recheck=None):
        main, todo = self.targets(only, recheck)
        self.log("main is %s; %d to check" % (main[:7], len(todo)))
        results = {}
        for target, item in todo:
            r = self.check(target, item, main)
            results[target] = r
            if r == "unreachable":
                # Mark the rest too, so each shows why it has no verdict yet.
                for t2, i2 in todo:
                    if t2 not in results:
                        sha = i2 if t2 == "main" else i2["head"]["sha"]
                        prev = previous(self.db, t2, sha)
                        if not (prev and prev[1] == UNREACHABLE):
                            self.status(sha, "error", UNREACHABLE)
                        record(self.db, t2, sha, "error", UNREACHABLE)
                        results[t2] = "unreachable"
                break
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
    results = Checker(GitHub(), Burst() if HOST == "burst" else Droplet(), Mirror(), db, dry_run=a.dry_run).run(a.only, a.recheck)
    print(json.dumps(results, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
