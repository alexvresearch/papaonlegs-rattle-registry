#!/usr/bin/env python3
"""The droplet half of tools/droplet-check: build the validator, run it, print a result.

This file is shipped to the build droplet by droplet_check.py on every run
(content-addressed, its sha256 checked before it is executed) and run there as

    flock <base>/lock timeout <s> python3 -I remote-<sha256>.py run <bundle.tar> <sha256>

under the droplet-wide lock, so only one check runs at a time. It needs
nothing but Python's standard library, git, curl-free HTTPS (urllib) and the
Rattle toolchain the droplet already has. It holds no credentials and talks to
nothing but github.com: the result goes back on stdout, and the local side
posts it to GitHub.

The bundle is an uncompressed tar of at most five members, each checked by name:

  job.json      what to do (see Job below);
  tools.tar.gz  `git archive` of a TRUSTED tree: main, or a pull request from
                the owner's own branch. Only this is ever built or executed;
  data.tar      the registry data under test: modules/, bazel_registry.json,
                site/catalog.json and security/, regular files only. It is
                read, never executed;
  main.tar.gz   (owner pull requests whose tools differ from main's) main's
                tree, so the data is also judged by main's tools for comparison.
  baseline.tar  (pull requests checked as a merge onto main) main's own data,
                validated by the same binary, so the local side can tell
                what the pull request is responsible for from what main
                already fails. Read like data.tar, never executed.

What runs on untrusted data, and why it is safe to run as root:

  * the validator binary built from a trusted tree, which reads files and
    prints lines (artifacts are opened in memory, never extracted);
  * fetch_upstream.py from the same trusted tree, which only runs git
    ls-remote, clone --no-checkout, fetch and archive. A fresh clone has only
    the sample hooks from git's own template, and no checkout means no
    post-checkout hook either; this file additionally sets core.hooksPath to
    /dev/null, allows only the https transport, and reports any non-sample
    hook it finds in the clone cache;
  * downloads of release artifacts, restricted to https://github.com/<o>/<r>/
    releases/download/... and redirects to github.com or *.githubusercontent.com
    over https, so a pull request cannot point the droplet at the tailnet.
"""

import base64
import errno
import hashlib
import http.client
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = os.environ.get("DROPLET_CHECK_BASE", "/root/registry-check")
OUTPUT_BASES = os.environ.get("DROPLET_CHECK_OUTPUT_BASES", "/root/.cache/bazel")
DISK_CACHE = os.environ.get("DROPLET_CHECK_DISK_CACHE", "/root/.cache/bazel-disk")
TOOLCHAIN = os.environ.get("DROPLET_CHECK_TOOLCHAIN", "/root/rattle-src/rattle")
JOBS = "4"
UA = "rattle-registry-droplet-check/1"
MAX_ARTIFACT = 64 << 20
MAX_ARTIFACTS = 400
WAITS = (2, 10)         # seconds before the second and the third try of a download
MAX_DATA = 64 << 20

# Data paths: the only parts of a pull request the droplet takes from an
# untrusted head. Everything else (tools/, BUILD files, MODULE.bazel) comes
# from a trusted tree.
DATA_PATHS = ("modules/", "bazel_registry.json", "site/catalog.json", "security/")

# As in both validators' github_path, leading dots are fine but each
# component of the release URL must contain at least one non-dot character.
NAME = r"\.*[A-Za-z0-9_+-][A-Za-z0-9._+-]*"
ARTIFACT_URL = re.compile(rf"https://github\.com/{NAME}/{NAME}/releases/download/{NAME}/{NAME}")
HOMEPAGE = re.compile(r"https://github\.com/([^/]+)/([^/]+)(?:/tree/[^/]+/(.+))?$")
SAFE_NAME = re.compile(NAME)
DEPTH = 64  # folders in a data path; tarfile makes them one inside the other, so a deep one would end this program
FETCH_TIME = 1800  # seconds for both runs of fetch_upstream.py together, so that the job can still report
REPORT = 4 * 1024 * 1024  # characters; main's whole registry takes a few hundred thousand
IPV4 = re.compile(r"(?<![@\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")


# ---------------------------------------------------------------------------
# Pure helpers (unit-tested in test_droplet_check.py)
# ---------------------------------------------------------------------------

def is_data_path(name):
    return any(name == p or (p.endswith("/") and name.startswith(p)) for p in DATA_PATHS)


def safe_members(tar, data_only):
    """The members of `tar` that may be extracted, or raise ValueError.

    Only regular files and directories, relative, with no "..", and (for the
    untrusted data tar) only under the data paths. A symlink in a pull
    request's data could otherwise make the validator read, and the comment
    print, a file from the droplet.
    """
    out = []
    for m in tar.getmembers():
        name = m.name
        while name.startswith("./"):
            name = name[2:]
        if name in ("", "."):
            continue
        parts = name.split("/")
        if name.startswith("/") or ".." in parts or "\\" in name or "\0" in name:
            raise ValueError("unsafe path in archive: %r" % m.name)
        if not (m.isreg() or m.isdir()):
            if data_only:
                raise ValueError("not a regular file or directory: %r" % m.name)
            if m.issym() or m.islnk():
                # A trusted tree may carry symlinks, but never ones that leave it.
                target = m.linkname
                if target.startswith("/") or ".." in os.path.normpath(
                        os.path.join(os.path.dirname(name), target)).split("/"):
                    raise ValueError("link leaves the tree: %r -> %r" % (m.name, target))
            else:
                raise ValueError("unsupported member type: %r" % m.name)
        if data_only and not m.isdir() and not is_data_path(name.rstrip("/")):
            raise ValueError("not a data path: %r" % m.name)
        if data_only and len(parts) > DEPTH:
            raise ValueError("a path of %d parts, and the limit is %d: %r" % (len(parts), DEPTH, m.name[:200]))
        m.name = name
        out.append(m)
    return out


def extract(data, dest, data_only, compressed):
    os.makedirs(dest, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz" if compressed else "r:") as t:
        members = safe_members(t, data_only)
        for m in members:
            m.mode = (m.mode & 0o755) | (0o700 if m.isdir() else 0o600)
            m.uid = m.gid = 0
            m.uname = m.gname = "root"
        try:
            t.extractall(dest, members=members, filter="fully_trusted" if not data_only else "data")
        except OSError as e:
            # Only a name inside the data tree can be the author's to fix. Failure to
            # create the tree itself, a full disk or a broken tools tree is the box's.
            if not data_only or e.errno not in (errno.ENAMETOOLONG, errno.ENOTDIR, errno.EISDIR, errno.EEXIST):
                raise
            prefix = os.path.join(dest, "")
            name = os.fsdecode(e.filename or "")
            if name and not name.startswith(prefix):
                raise
            where = repr(name[len(prefix):]) if name else "a data path"
            raise ValueError("cannot write %s (%s)" % (where, os.strerror(e.errno))) from None


def homepage_problems(root):
    """Homepages fetch_upstream.py would turn into cache paths it should not."""
    bad = []
    mods = os.path.join(root, "modules")
    for module in sorted(os.listdir(mods)) if os.path.isdir(mods) else []:
        try:
            with open(os.path.join(mods, module, "metadata.json"), "rb") as f:
                homepage = json.load(f).get("homepage", "")
        except (OSError, ValueError, AttributeError, RecursionError):
            continue
        if not isinstance(homepage, str):
            continue
        m = HOMEPAGE.match(homepage)
        if m and not (SAFE_NAME.fullmatch(m.group(1)) and SAFE_NAME.fullmatch(m.group(2))):
            bad.append("%s: homepage %r names a path outside the clone cache" % (module, homepage))
    return bad


def sources(root):
    """(module, version, url, integrity) for every source.json that parses."""
    out = []
    mods = os.path.join(root, "modules")
    for module in sorted(os.listdir(mods)) if os.path.isdir(mods) else []:
        mdir = os.path.join(mods, module)
        if not os.path.isdir(mdir):
            continue
        for version in sorted(os.listdir(mdir)):
            p = os.path.join(mdir, version, "source.json")
            try:
                with open(p, "rb") as f:
                    s = json.load(f)
                url, integrity = s["url"], s["integrity"]
            except (OSError, ValueError, KeyError, TypeError, RecursionError):
                continue
            if isinstance(url, str) and isinstance(integrity, str):
                out.append((module, version, url, integrity))
    return out


def artifact_url_allowed(url):
    return bool(ARTIFACT_URL.fullmatch(url))


def redirect_allowed(url):
    u = urllib.parse.urlsplit(url)
    host = (u.hostname or "").lower()
    return u.scheme == "https" and (host == "github.com" or host.endswith(".githubusercontent.com"))


def integrity_of(data):
    return "sha256-" + base64.b64encode(hashlib.sha256(data).digest()).decode()


def scrub(text, *prefixes, addresses=True):
    """Drop run-directory prefixes and anything shaped like an IPv4 address."""
    for p in prefixes:
        if p:
            text = text.replace(p.rstrip("/") + "/", "")
    return IPV4.sub("<address>", text) if addresses else text


def clean(result, run_dir):
    """Scrub everything in a result that can name this machine: logs, git's messages, errors. The validator's
    output names only what is in the data, and stays exact but for the run directory: a version or a folder can
    look like an address, and the allowlist entries people paste are made from it."""
    for r in result["runs"]:
        r["output"] = scrub(r["output"], run_dir + "/data", run_dir, addresses=False)
    if result.get("baseline"):
        b = result["baseline"]
        b["output"] = scrub(b["output"], run_dir + "/baseline", run_dir, addresses=False)
        if b.get("fetch_upstream"):
            b["fetch_upstream"]["output"] = scrub(b["fetch_upstream"]["output"], run_dir + "/baseline",
                                                  run_dir + "/tree", run_dir)
        b["notes"] = [scrub(n, run_dir) for n in b.get("notes", [])]
    for k in ("differential", "fetch_upstream"):
        if result.get(k):
            result[k]["output"] = scrub(result[k]["output"], run_dir + "/data", run_dir + "/tree", run_dir)
    for b in result.get("builds", {}).values():
        b["log"] = scrub(b["log"], BASE)
    result["notes"] = [scrub(n, run_dir) for n in result["notes"]]


# ---------------------------------------------------------------------------
# IO
# ---------------------------------------------------------------------------

class Redirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not redirect_allowed(newurl):
            raise urllib.error.URLError("redirect to a host this tool does not fetch from")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download(url):
    opener = urllib.request.build_opener(Redirects)
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with opener.open(req, timeout=60) as r:
        data = r.read(MAX_ARTIFACT + 1)
        if len(data) > MAX_ARTIFACT:
            raise ValueError("larger than %d bytes" % MAX_ARTIFACT)
        if r.length:  # read(n) says nothing when the connection ends early
            raise http.client.IncompleteRead(data, r.length)
    return data


def patient(fetch, budget=120):
    """Try each download up to three times. All calls share `budget` seconds for tries that failed and the waits after
    them. Once that is used up nothing more is asked for, so a box without network ends too. What is too large or not
    there fails at once."""
    def again(url):
        nonlocal budget
        if budget <= 0:
            raise TimeoutError("the time for downloads that fail is used up")
        for wait in (*WAITS, None):
            start = time.monotonic()
            try:
                return fetch(url)
            except ValueError:
                raise  # this script's own limit on the size
            except Exception as e:  # noqa: BLE001 - the last try's error is the one reported
                budget -= time.monotonic() - start
                if wait is None or wait > budget or answered(e):
                    raise
            budget -= wait
            time.sleep(wait)
    return again


def answered(e):
    """Does this error say that there is no such file, or not for us? Then asking again changes nothing. The other
    codes ask for patience, and GitHub sends some of them for a while to whoever asks a lot."""
    code = getattr(e, "code", None)
    return isinstance(code, int) and 400 <= code < 500 and code not in (403, 408, 425, 429)


def fetch_artifacts(root, out, cache, fetch=download):
    """Copy each entry's artifact into `out` under its URL basename, as CI does.

    Cached under sha256(integrity + " " + url); cached bytes are re-hashed and
    only reused when they still match. Bytes that do not match are still handed
    to the validator (so it reports the mismatch) but are not cached. "failed" has
    the modules of the downloads that did not work, "failed_versions" their versions, and "unanswered" those of which
    GitHub did not say that there is no such file."""
    os.makedirs(out, exist_ok=True)
    os.makedirs(cache, exist_ok=True)
    notes, failed, failed_versions, unanswered, fetched, reused = [], set(), [], [], 0, 0
    fetch = patient(fetch)
    entries = sources(root)
    if len(entries) > MAX_ARTIFACTS:
        notes.append("%d artifacts is more than the droplet fetches (%d); the rest are missing"
                     % (len(entries), MAX_ARTIFACTS))
        entries = entries[:MAX_ARTIFACTS]
    for module, version, url, integrity in entries:
        if not artifact_url_allowed(url):
            notes.append("%s@%s: not fetched: the droplet only fetches https://github.com/<owner>/<repo>"
                         "/releases/download/... URLs" % (module, version))
            continue
        name = url.rsplit("/", 1)[-1]
        if len(name.encode("utf-8", "replace")) > 255:
            notes.append("%s@%s: not fetched: the name of the file is too long to save it" % (module, version))
            continue
        key = hashlib.sha256(("%s %s" % (integrity, url)).encode("utf-8", "surrogatepass")).hexdigest()
        cached = os.path.join(cache, key)
        data = None
        if os.path.isfile(cached):
            with open(cached, "rb") as f:
                data = f.read()
            if integrity_of(data) == integrity:
                reused += 1
            else:
                os.unlink(cached)
                data = None
        if data is None:
            try:
                data = fetch(url)
                fetched += 1
            except Exception as e:  # noqa: BLE001 - any failure is reported, not fatal
                notes.append("%s@%s: download failed (%s)" % (module, version, type(e).__name__))
                if not isinstance(e, ValueError):
                    failed.add(module)
                    failed_versions.append("%s@%s" % (module, version))
                    if not answered(e):
                        unanswered.append("%s@%s" % (module, version))
                continue
            if integrity_of(data) == integrity:
                with open(cached + ".part", "wb") as f:
                    f.write(data)
                os.replace(cached + ".part", cached)
        with open(os.path.join(out, name), "wb") as f:
            f.write(data)
    return {"fetched": fetched, "reused": reused, "notes": notes, "failed": sorted(failed),
            "failed_versions": failed_versions, "unanswered": unanswered}


def git_env():
    env = dict(os.environ)
    env.update({
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_COUNT": "5",
        "GIT_CONFIG_KEY_0": "core.hooksPath", "GIT_CONFIG_VALUE_0": "/dev/null",
        "GIT_CONFIG_KEY_1": "protocol.allow", "GIT_CONFIG_VALUE_1": "never",
        "GIT_CONFIG_KEY_2": "protocol.https.allow", "GIT_CONFIG_VALUE_2": "always",
        # A server that stops talking is a failed try, after a minute.
        "GIT_CONFIG_KEY_3": "http.lowSpeedLimit", "GIT_CONFIG_VALUE_3": "1000",
        "GIT_CONFIG_KEY_4": "http.lowSpeedTime", "GIT_CONFIG_VALUE_4": "60",
    })
    return env


def live_hooks(clones):
    """Hooks in the clone cache that git would run: there should be none."""
    found = []
    for dirpath, dirnames, filenames in os.walk(clones):
        if os.path.basename(dirpath) == "hooks" and os.path.basename(os.path.dirname(dirpath)) == ".git":
            found += [os.path.join(dirpath, f) for f in filenames if not f.endswith(".sample")]
            dirnames[:] = []
    return found


def sh(cmd, cwd=None, env=None, timeout=1800):
    p = subprocess.run(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       timeout=timeout)
    return p.returncode, p.stdout.decode("utf-8", "replace")


def tail(text, n=40):
    return "\n".join(text.rstrip("\n").split("\n")[-n:])


def build(tree_tgz, key, workspace, output_base):
    """Build //tools/validate from a trusted tree; cache the binary by key.

    The workspace path is fixed per output base, so Bazel stays incremental:
    the tree is replaced in place and only what changed is rebuilt."""
    bindir = os.path.join(BASE, "bin", key)
    binary = os.path.join(bindir, "validate")
    if os.path.isfile(binary) and os.path.isfile(os.path.join(bindir, "tree.tar.gz")):
        return {"key": key, "built": False, "ok": True, "log": "", "bindir": bindir}
    shutil.rmtree(workspace, ignore_errors=True)
    extract(tree_tgz, workspace, data_only=False, compressed=True)
    env = dict(os.environ, PATH="/usr/local/bin:/usr/bin:/bin")
    t0 = time.time()
    rc, log = sh(["bazel", "--output_base=" + output_base, "--max_idle_secs=900",
                  "build", "--jobs=" + JOBS, "--disk_cache=" + DISK_CACHE,
                  "--override_module=rattle=" + TOOLCHAIN, "--color=no", "--curses=no",
                  "//tools/validate"], cwd=workspace, env=env, timeout=2400)
    took = int(time.time() - t0)
    if rc != 0:
        return {"key": key, "built": True, "ok": False, "log": tail(log), "bindir": None, "seconds": took}
    tmp = bindir + ".part"
    shutil.rmtree(tmp, ignore_errors=True)
    os.makedirs(tmp)
    shutil.copy2(os.path.join(workspace, "bazel-bin", "tools", "validate", "validate"), os.path.join(tmp, "validate"))
    with open(os.path.join(tmp, "tree.tar.gz"), "wb") as f:
        f.write(tree_tgz)
    shutil.rmtree(bindir, ignore_errors=True)
    os.replace(tmp, bindir)
    prune_bins(keep=6)
    return {"key": key, "built": True, "ok": True, "log": "", "bindir": bindir, "seconds": took}


def prune_bins(keep):
    d = os.path.join(BASE, "bin")
    entries = sorted((os.path.getmtime(os.path.join(d, e)), e) for e in os.listdir(d) if not e.endswith(".part"))
    for _, e in entries[:-keep]:
        shutil.rmtree(os.path.join(d, e), ignore_errors=True)


class ReportTooLong(Exception):
    """Archives decide how long a report is, and the machine that reads the result is small."""


def limited(what, out):
    if len(out) > REPORT:
        raise ReportTooLong("%s is too long (%d characters)" % (what, len(out)))


def check_data(what, cmd, timeout, env=None):
    """A check that hits its own limit is an unfinished run. Keep the output up to that point."""
    try:
        rc, out = sh(cmd, env=env, timeout=timeout)
        limited(what, out)
    except subprocess.TimeoutExpired as e:
        out = (e.output or b"").decode("utf-8", "replace")
        if out and not out.endswith("\n"):
            out += "\n"
        limited(what, out)
        return {"exit": 124, "timeout": timeout, "output": out + "Time limit of %d seconds reached\n" % timeout}
    return {"exit": rc, "output": out}


def fetch_upstream(tools_tree, data, out, notes, timeout=FETCH_TIME):
    bad = homepage_problems(data)
    if bad:
        limited("the list of refused homepages", "\n".join(bad))
        notes += ["provenance not fetched: " + b for b in bad]
        return {"exit": None, "output": "refused to run fetch_upstream.py:\n" + "\n".join(bad)}
    result = check_data("the report of fetch_upstream.py", [
        sys.executable, "-I", "-u", os.path.join(tools_tree, "tools", "scan", "fetch_upstream.py"),
        data, out, "--cache", os.path.join(BASE, "cache", "clones")], env=git_env(), timeout=timeout)
    result["output"] = "\n".join(l for l in result["output"].rstrip("\n").split("\n") if not l.startswith("ok "))
    return result


def validate(binary, data, artifacts, upstream):
    return check_data("the validator's report", [binary, data, "--artifacts", artifacts, "--scan", "--upstream", upstream],
                      timeout=1200)


def run(bundle_path, want_sha):
    try:
        return _run(bundle_path, want_sha)
    except subprocess.TimeoutExpired as e:
        # Only building the tools, making fixtures and the differential can reach here.
        return {"error": "preparing or comparing the tools exceeded %s seconds" % e.timeout}
    except OSError as e:
        # Do not post the box's paths or the command line.
        return {"error": "the box reported %s" % errno.errorcode.get(e.errno, type(e).__name__)}


def _run(bundle_path, want_sha):
    with open(bundle_path, "rb") as f:
        bundle = f.read()
    got = hashlib.sha256(bundle).hexdigest()
    if got != want_sha:
        return {"error": "bundle checksum mismatch: the upload was truncated or altered"}
    parts = {}
    with tarfile.open(fileobj=io.BytesIO(bundle), mode="r:") as t:
        for m in t.getmembers():
            if m.isreg() and m.name in ("job.json", "tools.tar.gz", "data.tar", "main.tar.gz", "baseline.tar"):
                parts[m.name] = t.extractfile(m).read()
    job = json.loads(parts["job.json"])
    for name, digest in job["sha256"].items():
        if hashlib.sha256(parts.get(name, b"")).hexdigest() != digest:
            return {"error": "member %s does not match its checksum" % name}

    run_dir = os.path.join(BASE, "runs", re.sub(r"[^A-Za-z0-9._-]", "_", job["id"]))
    shutil.rmtree(run_dir, ignore_errors=True)
    os.makedirs(run_dir)
    result = {"id": job["id"], "bundle": want_sha, "notes": [], "runs": [], "differential": None}
    try:
        data = os.path.join(run_dir, "data")
        try:
            extract(parts["data.tar"], data, data_only=True, compressed=False)
        except (ValueError, tarfile.TarError) as e:
            result["refused"] = "the pull request's data could not be taken safely: %s" % e
            return result

        builds = []
        tools = build(parts["tools.tar.gz"], job["tools_key"], os.path.join(BASE, job["workspace"]),
                      os.path.join(OUTPUT_BASES, job["output_base"]))
        builds.append(("tools", tools))
        main = None
        if "main.tar.gz" in parts:
            main = build(parts["main.tar.gz"], job["main_key"], os.path.join(BASE, "src-main"),
                         os.path.join(OUTPUT_BASES, "registry-check"))
            builds.append(("main", main))
        result["builds"] = {k: {x: v[x] for x in ("key", "built", "ok", "log", "seconds") if x in v}
                            for k, v in builds}
        if not tools["ok"]:
            return result

        # This job's own trusted tree (not the one cached beside a reused
        # binary, whose data may be older): fetch_upstream.py, the Python port
        # and the fixtures come from it.
        tree = os.path.join(run_dir, "tree")
        extract(parts["tools.tar.gz"], tree, data_only=False, compressed=True)
        artifacts = os.path.join(run_dir, "artifacts")
        art = fetch_artifacts(data, artifacts, os.path.join(BASE, "cache", "artifacts"))
        result["artifacts"] = {"fetched": art["fetched"], "reused": art["reused"]}
        result["notes"] += art["notes"]
        result["unfetched"], result["unfetched_versions"] = art["failed"], art["failed_versions"]
        result["unanswered"] = art["unanswered"]
        upstream = os.path.join(run_dir, "upstream")
        start = time.monotonic()
        result["fetch_upstream"] = fetch_upstream(tree, data, upstream, result["notes"])
        fetch_left = max(60, int(FETCH_TIME - (time.monotonic() - start)))
        result["live_hooks"] = len(live_hooks(os.path.join(BASE, "cache", "clones")))
        if result["fetch_upstream"].get("timeout"):
            return result  # there is no verdict without it, so nothing more is worth the time

        r = validate(os.path.join(tools["bindir"], "validate"), data, artifacts, upstream)
        r["tools"] = job["tools_label"]
        result["runs"].append(r)
        if "baseline.tar" in parts:
            # Main's own data under the same binary: what main already fails.
            bdata = os.path.join(run_dir, "baseline")
            try:
                extract(parts["baseline.tar"], bdata, data_only=True, compressed=False)
            except (ValueError, tarfile.TarError) as e:
                # First, because the check cuts the end of a long list of notes.
                result["notes"].insert(0, "main's data could not be taken, so nothing is attributed to main: %s" % e)
                return result
            bart = fetch_artifacts(bdata, os.path.join(run_dir, "artifacts-baseline"),
                                   os.path.join(BASE, "cache", "artifacts"))
            bup = os.path.join(run_dir, "upstream-baseline")
            bnotes = []
            bfu = fetch_upstream(tree, bdata, bup, bnotes, fetch_left)
            b = validate(os.path.join(tools["bindir"], "validate"), bdata, os.path.join(run_dir, "artifacts-baseline"), bup)
            b["fetch_upstream"] = bfu
            b["notes"] = bart["notes"] + bnotes
            b["unfetched"] = bart["failed"]
            result["baseline"] = b
        if main and main["ok"]:
            r = validate(os.path.join(main["bindir"], "validate"), data, artifacts, upstream)
            r["tools"] = "main"
            result["runs"].append(r)

        if job.get("differential"):
            cfx, sfx = os.path.join(run_dir, "cfx"), os.path.join(run_dir, "sfx")
            rc1, l1 = sh([sys.executable, "-I", os.path.join(tree, "tools/check/testdata/make_fixtures.py"), cfx])
            rc2, l2 = sh([sys.executable, "-I", os.path.join(tree, "tools/scan/testdata/make_fixtures.py"), sfx])
            if rc1 or rc2:
                result["differential"] = {"exit": 1, "output": tail(l1 + l2)}
            else:
                rc, out = sh([sys.executable, "-I", os.path.join(tree, "tools/ci/differential.py"),
                              os.path.join(tools["bindir"], "validate"), tree, artifacts, upstream, cfx, sfx],
                             timeout=1800)
                result["differential"] = {"exit": rc, "output": out}
        return result
    except ReportTooLong as e:
        result["error"] = str(e)
        return result
    finally:
        clean(result, run_dir)
        shutil.rmtree(run_dir, ignore_errors=True)
        try:
            os.unlink(bundle_path)
        except OSError:
            pass


def main(argv):
    if len(argv) == 4 and argv[1] == "run":
        os.umask(0o077)
        # Earlier versions of this script, shipped by earlier runs.
        me = os.path.basename(argv[0])
        incoming = os.path.dirname(os.path.abspath(argv[0]))
        for f in os.listdir(incoming):
            if f.startswith("remote-") and f.endswith(".py") and f != me:
                os.unlink(os.path.join(incoming, f))
        result = run(argv[2], argv[3])
        sys.stdout.write("\nDROPLET-CHECK-RESULT " + json.dumps(result, sort_keys=True) + "\n")
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
