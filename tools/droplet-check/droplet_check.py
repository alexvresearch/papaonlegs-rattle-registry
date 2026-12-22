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
    files only) into one bundle;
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
import fcntl
import hashlib
import io
import json
import os
import re
import sqlite3
import subprocess
import sys
import tarfile
import time

REPO = "papaonlegs/rattle-registry"
OWNER = "papaonlegs"
CONTEXT = "rattle-validate (droplet)"
MARKER = "<!-- rattle-validate (droplet) -->"
HOST = os.environ.get("DROPLET_CHECK_HOST", "root@ubuntu-c-16-nyc1")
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
    """What to build, what to run and what to say, for one pull request revision."""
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
        }
        tools = changed_build_paths(files)
        if tools:
            shown = ", ".join("`%s`" % t for t in tools[:8]) + (" and %d more" % (len(tools) - 8) if len(tools) > 8 else "")
            notes.append("This pull request changes the validator (%s). Those changes were **not run**: "
                         "a pull request that is not from the owner's own branch is checked with main's tools "
                         "on its data only, so a maintainer has to review the tool changes by hand." % shown)
    if pr.get("mergeable") is False:
        notes.append("This pull request conflicts with main, so there is no merge result to check. Its head was "
                     "checked as it is; entries added to main since it branched are not in it. Rebase or merge "
                     "main and the new revision is checked again.")
    plan["sha"] = sha
    plan["notes"] = notes
    return plan


def plan_main(sha, key):
    return {"trust": "main", "sha": sha, "tools_sha": sha, "tools_key": key, "tools_label": "main's",
            "workspace": "src-main", "output_base": "registry-check", "compare_main": False,
            "differential": True, "notes": []}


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
        return "error", "droplet unreachable", notes, blocks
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


def comment_body(plan, state, desc, notes, blocks):
    head = {"success": "PASS", "failure": "FAILED", "error": "ERROR"}.get(state, state)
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

    def data_tar(self, sha):
        """The data paths of `sha` as a tar of regular files, and what was left out.

        Built from the object database rather than `git archive`, so the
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
        buf = io.BytesIO()
        total = 0
        with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as t:
            if files:
                req = "".join(o + "\n" for _, o in files).encode()
                out = self.git("cat-file", "--batch", data=req)
                pos = 0
                for name, obj in files:
                    nl = out.index(b"\n", pos)
                    size = int(out[pos:nl].split()[2])
                    blob = out[nl + 1: nl + 1 + size]
                    pos = nl + 1 + size + 1
                    total += size
                    if total > MAX_DATA:
                        raise RuntimeError("data paths exceed %d bytes" % MAX_DATA)
                    info = tarfile.TarInfo(name)
                    info.size, info.mode, info.mtime = size, 0o644, 0
                    t.addfile(info, io.BytesIO(blob))
        return buf.getvalue(), odd


# ---------------------------------------------------------------------------
# The droplet, over tailscale ssh
# ---------------------------------------------------------------------------

def remote_script():
    with open(os.path.join(HERE, "remote.py"), "rb") as f:
        return f.read()


def q(s):
    return "'" + s.replace("'", "'\\''") + "'"


class Droplet:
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
        for line in p.stdout.decode("utf-8", "replace").splitlines():
            if line.startswith("DROPLET-CHECK-RESULT "):
                return json.loads(line[len("DROPLET-CHECK-RESULT "):])
        return {"error": "no result (exit %d): %s" % (p.returncode, p.stderr.decode(errors="replace")[-300:].strip())}


def bundle(plan, tools_tgz, data, main_tgz=None, main_key=None):
    parts = {"tools.tar.gz": tools_tgz, "data.tar": data}
    if main_tgz is not None:
        parts["main.tar.gz"] = main_tgz
    job = {"id": "%s-%s" % (plan.get("target", "x").replace("/", "-"), plan["sha"][:12]),
           "tools_key": plan["tools_key"], "tools_label": plan["tools_label"],
           "workspace": plan["workspace"], "output_base": plan["output_base"],
           "differential": plan["differential"], "main_key": main_key,
           "sha256": {k: hashlib.sha256(v).hexdigest() for k, v in parts.items()}}
    parts["job.json"] = json.dumps(job, sort_keys=True).encode()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for name in ("job.json", "tools.tar.gz", "data.tar", "main.tar.gz"):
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


def record(db, target, sha, state, desc):
    prev = previous(db, target, sha)
    db.execute("INSERT OR REPLACE INTO checks VALUES (?,?,?,?,?,?)",
               (target, sha, state, desc, (prev[2] if prev else 0) + 1,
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
        if not self.droplet.reachable():
            if not (prev and prev[1] == "droplet unreachable"):
                self.status(sha, "error", "droplet unreachable")
            record(self.db, target, sha, "error", "droplet unreachable")
            return "unreachable"
        self.status(sha, "pending", "running the Rattle validator on the build droplet")

        data, odd = self.mirror.data_tar(sha)
        if odd:
            plan["notes"].append("The data paths hold entries that are not plain files, which the droplet does "
                                 "not take: " + ", ".join("`%s`" % o for o in odd[:10]))
        tools = self.mirror.archive(plan["tools_sha"])
        main_tgz = self.mirror.archive(main_sha) if plan["compare_main"] else None
        try:
            result = self.droplet.run(self.script, bundle(plan, tools, data, main_tgz, main_key))
        except (RuntimeError, subprocess.TimeoutExpired) as e:
            result = {"error": str(e)[:200]}
        state, desc, notes, blocks = verdict(plan, result)
        if odd and state == "success":
            state, desc = "failure", "FAILED: data paths hold symlinks or submodules"
        if self.dry_run:
            self.log(comment_body(plan, state, desc, notes, blocks))
        url = None
        if pr is not None and state != "error":
            body = ipv4_free(comment_body(plan, state, desc, notes, blocks))
            url = self.comment(pr, body, create=(state == "failure" or bool(notes)))
        self.status(sha, state, desc, url)
        if not self.dry_run:
            record(self.db, target, sha, state, desc)
        return state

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
                        if not (prev and prev[1] == "droplet unreachable"):
                            self.status(sha, "error", "droplet unreachable")
                        record(self.db, t2, sha, "error", "droplet unreachable")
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
    results = Checker(GitHub(), Droplet(), Mirror(), db, dry_run=a.dry_run).run(a.only, a.recheck)
    print(json.dumps(results, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
