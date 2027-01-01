#!/usr/bin/env python3
"""Standard-library copy of tools/validate, for hosted CI.

THE AUTHORITATIVE VALIDATOR IS tools/validate, WRITTEN IN RATTLE, with its
judgements in tools/check and tools/scan. A hosted GitHub runner cannot build
Rattle (the toolchain takes hours to bootstrap and publishes no release) and this
public repository deliberately has no self-hosted runner, so CI runs this copy
instead. It makes every check tools/validate makes, in the same order, and
prints the same bytes:

    python3 -I tools/ci/validate.py <root> [--artifacts <dir>] [--scan]
        [--upstream <dir>] [--allowlist FILE] [--catalog FILE]
        [--fixture <module> <version> <prefix> <tar.gz>]...

JSON, gzip and tar are read with tools/ci/compat.py, which follows coilson,
rattle_gzip and rattle_tar rather than Python's own libraries. `--scan` runs
tools/ci/scan.py. tools/ci/differential.py runs both validators over the
registry and every fixture and fails on any byte of difference; if they
disagree, the Rattle tool is right and this script has a bug.
tools/ci/checks.json lists every check, and tools/ci/check_manifest.py fails CI
if the Rattle sources gain a check this copy does not make.
"""

import base64
import hashlib
import importlib.util
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True  # importing compat.py must not write into the checkout


def _load(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


compat = _load("compat")
scan = _load("scan")


# ---------------------------------------------------------------------------
# tools/check/src/lib.rt
# ---------------------------------------------------------------------------

def _text(tree, name):
    v = tree.get(name) if isinstance(tree, dict) else None
    return v.encode() if isinstance(v, str) else None


def parse_source(data):
    """(integrity, url, strip_prefix) or None."""
    tree = compat.json_or_none(data)
    if tree is None:
        return None
    integrity = _text(tree, "integrity")
    url = _text(tree, "url")
    if integrity is None or url is None:
        return None
    prefix = _text(tree, "strip_prefix")
    return integrity, url, prefix if prefix is not None else b""


def source_is_plain(data):
    """registry_check::source_is_plain: no member but the three the checks
    read, each as text and at most once."""
    tree = compat.json_or_none(data, unique_root=True)
    return isinstance(tree, dict) and all(
        k in ("url", "integrity", "strip_prefix") and isinstance(v, str) for k, v in tree.items())


def yanks_are_plain(data, versions):
    """registry_check::yanks_are_plain: `yanked_versions` is absent, or one object that gives listed versions, each
    once, a reason in words."""
    tree = compat.json_or_none(data, pairs=True)
    if not isinstance(tree, compat.Pairs):
        return True
    found = [value for name, value in tree if name == "yanked_versions"]
    if len(found) > 1 or not all(isinstance(value, compat.Pairs) for value in found):
        return False
    keys = [name.encode() for value in found for name, _ in value]
    return (len(set(keys)) == len(keys) and all(key in versions for key in keys)
            and all(isinstance(why, str) and len(re.findall("[a-zA-Z0-9]", why)) >= 10
                    for value in found for _, why in value))


def parse_versions(data):
    tree = compat.json_or_none(data)
    if not isinstance(tree, dict):
        return None
    items = tree.get("versions")
    if not isinstance(items, list) or not all(isinstance(x, str) for x in items):
        return None
    return [x.encode() for x in items]


def registry_version(version):
    """Bazel Version.parse, excluding overrides and stripped +build suffixes."""
    if not re.fullmatch(rb"[A-Za-z0-9.]+(?:-[A-Za-z0-9.-]+)?", version):
        return False
    maximum = b"18446744073709551615"
    for part in version.replace(b"-", b".", 1).split(b"."):
        if not part:
            return False
        if part.isdigit():
            digits = part.lstrip(b"0")
            if (len(digits), digits) > (len(maximum), maximum):
                return False
    return True


def unlisted(versions, version):
    """Only a readable versions array can say a version is absent."""
    return versions is not None and version not in versions


COMMIT = re.compile(rb"(?<![0-9A-Za-z_])[0-9a-f]{40}(?![0-9A-Za-z_])")


def one_commit(pin):
    return isinstance(pin, str) and len(COMMIT.findall(pin.encode())) == 1


GITHUB_PATH = re.compile(rb"https://github\.com((?:/[A-Za-z0-9._+-]+)+)")
OWN_REPOSITORY = b"papaonlegs/rattle-registry"


def github_path(url):
    """registry_check::github_path: the parts of the path in
    https://github.com/<part>/<part>/..., all plain and none only dots, or []
    for anything else."""
    m = GITHUB_PATH.fullmatch(url)
    parts = m[1].split(b"/")[1:] if m else []
    return parts if all(part.strip(b".") for part in parts) else []


def release_repository(url):
    """registry_check::release_repository: the `owner/repo` in
    https://github.com/<owner>/<repo>/releases/download/<tag>/<file>, in lower
    case, or None for anything else."""
    parts = github_path(url)
    return b"/".join(parts[:2]).lower() if len(parts) == 6 and parts[2:4] == [b"releases", b"download"] else None


def homepage_agrees(metadata, repo):
    """registry_check::homepage_agrees: homepage is https://github.com/<repo>,
    or .../tree/<branch>/<folder> in it, if the catalogue names a repo."""
    tree = compat.json_or_none(metadata)
    if tree is None or not repo:
        return True
    fields = (_text(tree, "homepage") or b"").split(b"/", 5)
    parts = github_path(b"/".join(fields[:5]))
    if len(parts) != 2 or b"/".join(parts).lower() != repo:
        return False
    if len(fields) == 5:
        return True
    # The fetcher uses the folder verbatim, including scopes and literal
    # UTF-8. Percent decoding could select a different folder.
    suffix = fields[5].split(b"/")
    return (len(suffix) >= 3 and suffix[0] == b"tree" and
            all(p.strip(b".") and re.fullmatch(rb"[A-Za-z0-9._+~!$&'()*,;=:@\x80-\xff-]+", p)
                for p in suffix[1:]))


def host_agrees(covered, version, repository):
    """registry_check::host_agrees: a version is a mirror exactly when this
    registry hosts its archive. `covered` is from mirror_pin_shape."""
    return covered is None or (repository == OWN_REPOSITORY) == (covered is True or version in covered)


def release_agrees(covered, repo, version, repository):
    """registry_check::release_agrees: a version that is not a mirror is a
    release in the module's own repository, if the catalogue names one, which
    it has to beside an object mirror_pin."""
    return covered is True or version in (covered or []) or not (repo or covered) or repository == repo


def catalog_entry(catalog, module):
    """The module's entry in the catalogue, as main parsed it, or None."""
    mods = catalog.get("modules") if isinstance(catalog, dict) else None
    entry = mods.get(module) if isinstance(mods, dict) else None
    return entry if isinstance(entry, dict) else None


def orphan_mirrors(catalog, known):
    """Catalogue entries with mirror data but no module directory."""
    mods = catalog.get("modules") if isinstance(catalog, dict) else None
    if not isinstance(mods, dict):
        return []
    return [name for name, entry in mods.items() if name not in known and isinstance(entry, dict)
            and (entry.get("mirror", False) is not False or "mirror_pin" in entry or "mirror_patch" in entry)]


def mirror_pin_shape(catalog, module, versions):
    """registry_check::mirror_pin_shape: (disagree, wrong_form, unknown pin
    keys, mirror_patch keys that are not mirrors, which versions are mirrors:
    True for all, a list, or None if there is no catalogue to ask, and the
    module's own repository in lower case)."""
    mods = catalog.get("modules") if isinstance(catalog, dict) else None
    if not isinstance(mods, dict) or (module in mods and not isinstance(mods[module], dict)):
        return False, False, [], [], None, b""
    entry = mods.get(module)
    if entry is None:
        return False, False, [], [], [], b""
    mirror, pinned, pin = entry.get("mirror", False), "mirror_pin" in entry, entry.get("mirror_pin")
    disagree = type(mirror) is not bool or mirror != pinned or (mirror and versions == [])
    if isinstance(pin, dict):
        wrong = not pin or any(not one_commit(v) for v in pin.values())
        unknown = [k.encode() for k in pin if unlisted(versions, k.encode())]
        covered = [k.encode() for k in pin]
    else:
        wrong, unknown = pinned and not one_commit(pin), []
        covered = True if pinned else []
    patch = entry.get("mirror_patch")
    unmirrored = [k.encode() for k in (patch if isinstance(patch, dict) else {}) if not unlisted(versions, k.encode())
                  and not (k in pin if isinstance(pin, dict) else pinned or mirror is True)]
    return disagree, wrong, unknown, unmirrored, covered, (_text(entry, "repo") or b"").lower()


def mirror_patch_shape(catalog, module, versions):
    """registry_check::mirror_patch_shape: (wrong_form, unknown keys)."""
    entry = catalog_entry(catalog, module)
    if entry is None or "mirror_patch" not in entry:
        return False, []
    patch = entry["mirror_patch"]
    if not isinstance(patch, dict):
        return True, []
    wrong = any(not isinstance(v, str) for v in patch.values())
    unknown = [k.encode() for k in patch if unlisted(versions, k.encode())]
    return wrong, unknown


def _digit(c):
    return 48 <= c <= 57


def _lower(c):
    return 97 <= c <= 122


def _letter(c):
    return _lower(c) or 65 <= c <= 90


def approval_owner(url):
    """registry_check::approval_owner: the owner in
    https://github.com/<owner>/<repo>/(issues|pull)/<n>, optionally followed by
    #issuecomment-<id>, or None."""
    head = b"https://github.com/"
    if not url.startswith(head):
        return None
    state, owner, repo_not_dots = 0, bytearray(), False
    kind, number, fragment = bytearray(), bytearray(), bytearray()
    for c in url[len(head):]:
        if state == 0:
            if c == 47 and owner:
                state = 1
            elif _letter(c) or _digit(c) or c == 45:
                owner.append(c)
            else:
                return None
        elif state == 1:
            if c == 47 and repo_not_dots:
                state = 2
            elif _letter(c) or _digit(c) or c in (45, 95):
                repo_not_dots = True
            elif c != 46:
                return None
        elif state == 2:
            if c == 47 and bytes(kind) in (b"issues", b"pull"):
                state = 3
            elif _lower(c):
                kind.append(c)
            else:
                return None
        elif state == 3:
            if c == 35 and number:
                state = 4
            elif _digit(c):
                number.append(c)
            else:
                return None
        elif state == 4:
            if _digit(c) and bytes(fragment) == b"issuecomment-":
                state = 5
            elif _lower(c) or c == 45:
                fragment.append(c)
            else:
                return None
        elif not _digit(c):
            return None
    return bytes(owner) if state == 5 or (state == 3 and number) else None


def author_approval_shape(catalog, module):
    """registry_check::author_approval_shape: (bad_link, wrong_owner)."""
    entry = catalog_entry(catalog, module)
    if entry is None or "author_approval" not in entry:
        return False, False
    url = entry["author_approval"]
    owner = approval_owner(url.encode()) if isinstance(url, str) else None
    if owner is None:
        return True, False
    repo = _text(entry, "repo") or b""
    wrong_owner = b"/" not in repo or repo.split(b"/", 1)[0] != owner
    return False, wrong_owner


def _after(text, needle):
    i = text.find(needle)
    return 0 if i < 0 else i + len(needle)


def _quoted(text, at):
    if at >= len(text) or text[at] != 34:
        return None
    end = text.find(b'"', at + 1)
    return None if end < 0 else text[at + 1:end]


def _starlark_string(text, key):
    at = _after(text, key)
    if at == 0:
        return None
    guard = 0
    while at < len(text) and guard < 64:
        if text[at] in b" =\t\n\r":
            at += 1
            guard += 1
        else:
            guard = 64
    return _quoted(text, at)


def module_decl(text):
    """The name and version in the module(...) call, never a bazel_dep."""
    open_ = _after(text, b"module(")
    if open_ == 0:
        return None, None
    depth = 1
    close = len(text)
    for i in range(open_, len(text)):
        c = text[i]
        if c == 40 and depth < len(text):
            depth += 1
        elif c == 41:
            if depth > 0:
                depth -= 1
            if depth == 0 and close == len(text):
                close = i
    block = text[open_:close]
    return _starlark_string(block, b"name"), _starlark_string(block, b"version")


def integrity_of(data):
    return b"sha256-" + base64.b64encode(hashlib.sha256(data).digest())


_B64 = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")


def integrity_well_formed(s):
    if len(s) != 7 + 44 or s[:7] != b"sha256-":
        return False
    return all(c in _B64 for c in s[7:-1]) and s[-1] == 61


GOOD, INTEGRITY_MISMATCH, NOT_GZIP, GUNZIP_FAILED, MODULE_MISSING, MODULE_DIFFERS = range(6)


def verify_artifact(archive, source, recorded):
    integrity, _url, prefix = source
    if integrity_of(archive) != integrity:
        return INTEGRITY_MISMATCH
    if not compat.is_gzip(archive):
        return NOT_GZIP
    tar = compat.gunzip(archive)
    if tar is None:
        return GUNZIP_FAILED
    wanted = (prefix + b"/" if prefix else b"") + b"MODULE.bazel"
    found = compat.tar_read_file(tar, wanted)
    if found is None:
        return MODULE_MISSING
    return GOOD if found == recorded else MODULE_DIFFERS


def _reason_length(obj):
    r = obj.get("reason") if isinstance(obj, dict) else None
    if not isinstance(r, str):
        return 0
    return len(re.findall("[a-zA-Z0-9]", r))


def allowlist_shape(data):
    """(parsed, entries, bad, bad_bcr)."""
    tree = compat.json_or_none(data)
    items = tree.get("entries") if isinstance(tree, dict) else None
    if not isinstance(items, list):
        return False, 0, [], False
    bad = []
    for i, e in enumerate(items):
        ok = all(_text(e, k) for k in ("module", "version", "finding")) and _reason_length(e) >= 10
        if not ok:
            bad.append(i)
    bcr = tree.get("bcr_modules", [])
    bad_bcr = not isinstance(bcr, list) or not all(isinstance(x, str) for x in bcr)
    return True, len(items), bad, bad_bcr


# ---------------------------------------------------------------------------
# tools/validate/src/main.rt
# ---------------------------------------------------------------------------

class Report:
    def __init__(self):
        self.out = bytearray()
        self.problems = 0
        self.checked = 0

    def say(self, s):
        self.out += s.encode() if isinstance(s, str) else s

    # Locations are preformatted so only the separator is a literal @.
    def ok(self, where, detail):
        self.say("  ok   %s: %s\n" % (where, detail))
        self.checked += 1

    def fail(self, where, detail):
        self.say("  FAIL %s: %s\n" % (where, detail))
        self.problems += 1

    def check_version_syntax(self, label, version):
        if not registry_version(version):
            self.fail(label, "use a Bazel version without +build, with nonempty dot-separated ASCII alphanumeric identifiers, hyphens only for prereleases, and numeric identifiers below 2^64")


def shown(s):
    """A name or value from the registry's files as main.rt's `text` prints
    it: on one line, so that it can't look like another line of the report."""
    return scan.as_text(s.encode() if isinstance(s, str) else s, " :@")


def read(path):
    try:
        with open(path, "rb") as f:
            return f.read()
    except (OSError, ValueError):  # ValueError: the path has a NUL
        return None


def subdirs(path):
    """Sorted names of real subdirectories: like read_dir's file_type, a
    symlink to a directory is not one."""
    names = []
    try:
        with os.scandir(path) as it:
            for e in it:
                try:
                    if e.is_dir(follow_symlinks=False):
                        e.name.encode("utf-8")
                        names.append(e.name)
                except (OSError, UnicodeEncodeError):
                    pass
    except OSError:
        pass
    return sorted(names, key=lambda n: n.encode())


# What a Rattle project already means by these names: Rattle itself and the crates it comes with, and this registry's
# own modules. A listed module of one would take its place without a word.
RESERVED = (b"rattle", b"rattle_registry_tools", b"rattle_registry_mcp", b"std", b"core", b"alloc", b"os", b"access",
            b"global", b"heap", b"linux_calls")


def reserved(name):
    """Is it one of them, when case is ignored and each run of dots, hyphens or underscores counts as one underscore?"""
    return re.sub(rb"[-_.]+", b"_", name.encode()).lower() in RESERVED


def only_entry_files(path):
    """Does the folder of a version hold its two files and nothing else?"""
    try:
        return set(os.listdir(path)) <= {"MODULE.bazel", "source.json"}
    except OSError:
        return False


def basename(url):
    return url.rsplit(b"/", 1)[-1]


def text_of(b):
    try:
        return b.decode("utf-8")
    except UnicodeDecodeError:
        return "<not utf-8>"


def check_version(report, root, module, version, versions, covered, repo, artifacts):
    label = scan.scan_label(module, version)
    before = report.problems
    report.check_version_syntax(label, version.encode())
    vdir = os.path.join(root, "modules", module, version)
    source_bytes = read(vdir + "/source.json")
    if source_bytes is None:
        return report.fail(label, "no source.json")
    module_bytes = read(vdir + "/MODULE.bazel")
    if module_bytes is None:
        return report.fail(label, "no MODULE.bazel")
    if not only_entry_files(vdir):
        report.fail(label, "a version's folder must hold MODULE.bazel and source.json, which are what the checks read, and nothing else")
    source = parse_source(source_bytes)
    if source is None:
        return report.fail(label, "source.json is not valid JSON, or lacks url or integrity")
    if not source_is_plain(source_bytes):
        report.fail(label, "source.json permits only url, integrity and strip_prefix, each at most once and as text")
    if not integrity_well_formed(source[0]):
        return report.fail(label, "integrity is not a well-formed sha256-<base64> string")
    repository = release_repository(source[1])
    if repository is None:
        return report.fail(label, "url in source.json must be the https link to one GitHub release asset, exactly github.com/<owner>/<repo>/releases/download/<tag>/<file>, in plain letters, digits and - . _ +")

    if not source[1].endswith((b".tar.gz", b".tgz")):  # registry_check::unpacks_as_tar_gz
        report.fail(label, "the file that url in source.json names must end in .tar.gz or .tgz: Bazel unpacks an archive by its name, and the checks read it as a gzipped tar")

    name, ver = module_decl(module_bytes)
    if name is None:
        return report.fail(label, "MODULE.bazel declares no name")
    if name != module.encode():
        report.say('  FAIL ' + label + ': MODULE.bazel declares name "' + shown(name)
                   + '", expected "' + shown(module) + '"\n')
        report.problems += 1
        return
    if ver is None:
        return report.fail(label, "MODULE.bazel declares no version")
    if ver != version.encode():
        report.say('  FAIL ' + label + ': MODULE.bazel declares version "' + shown(ver)
                   + '", expected "' + shown(version) + '"\n')
        report.problems += 1
        return

    if unlisted(versions, version.encode()):
        return report.fail(label, "not listed in metadata.json versions")

    if not host_agrees(covered, version.encode(), repository):
        return report.fail(label, "its url in source.json and mirror_pin in site/catalog.json disagree: a version has a pin exactly when its archive is hosted in this registry's own repository")
    if not release_agrees(covered, repo, version.encode(), repository):
        return report.fail(label, "this version is not a mirror, so its url in source.json must be a release asset of the module's own repository (repo in site/catalog.json)")

    if artifacts is None:
        if versions is None or report.problems != before:
            return
        return report.ok(label, "structure fine (integrity unchecked: no --artifacts)")
    archive = read(artifacts + "/" + text_of(basename(source[1])))
    if archive is None:
        return report.fail(label, "artifact is not in the cache, so its integrity could not be checked")
    v = verify_artifact(archive, source, module_bytes)
    if v == GOOD:
        report.say("  ok   %s: integrity matches, and the archive's MODULE.bazel is the recorded one\n" % label)
        report.checked += 1
    elif v == INTEGRITY_MISMATCH:
        report.say("  FAIL " + label + ": integrity mismatch\n           recorded " + shown(source[0])
                   + "\n           actual   " + shown(integrity_of(archive)) + "\n")
        report.problems += 1
    elif v == NOT_GZIP:
        report.fail(label, "the artifact is not a gzip member")
    elif v == GUNZIP_FAILED:
        report.fail(label, "the artifact would not decompress")
    elif v == MODULE_MISSING:
        report.fail(label, "the archive has no MODULE.bazel at strip_prefix — strip_prefix is likely wrong")
    else:
        report.fail(label, "the archive's MODULE.bazel differs from the one recorded here — the entry has drifted from its source")


def scan_jobs(root, dir_):
    """One job per version directory whose source.json parses, as scan_jobs."""
    jobs = []
    mods = os.path.join(root, "modules")
    for module in subdirs(mods):
        for version in subdirs(os.path.join(mods, module)):
            data = read(os.path.join(mods, module, version, "source.json"))
            s = parse_source(data) if data is not None else None
            if s is not None:
                jobs.append((module, version, text_of(s[2]), dir_ + "/" + text_of(basename(s[1]))))
    return jobs


def main(argv):
    root = "."
    artifacts = None
    do_scan = False
    upstream = None
    allowlist = None
    catalog = None
    fixtures = []
    i = 1
    while i < len(argv):
        a = argv[i]
        if a == "--artifacts" and i + 1 < len(argv):
            artifacts = argv[i + 1]
            i += 2
        elif a == "--scan":
            do_scan = True
            i += 1
        elif a == "--upstream" and i + 1 < len(argv):
            upstream = argv[i + 1]
            i += 2
        elif a == "--allowlist" and i + 1 < len(argv):
            allowlist = argv[i + 1]
            i += 2
        elif a == "--catalog" and i + 1 < len(argv):
            catalog = argv[i + 1]
            i += 2
        elif a == "--fixture" and i + 4 < len(argv):
            fixtures.append(tuple(argv[i + 1:i + 5]))
            do_scan = True
            i += 5
        else:
            root = a
            i += 1

    report = Report()
    allowlist_path = allowlist if allowlist is not None else root + "/security/allowlist.json"
    catalog_path = catalog if catalog is not None else root + "/site/catalog.json"
    modules_dir = root + "/modules"
    modules = subdirs(modules_dir)

    if fixtures:
        out, failures, _ = scan.run(fixtures, modules, catalog_path, allowlist_path, upstream, True)
        sys.stdout.buffer.write(out)
        return 0 if failures == 0 else 1

    if read(root + "/bazel_registry.json") is not None:
        report.ok("registry", "bazel_registry.json is present")
    else:
        report.fail("registry", "bazel_registry.json is missing")

    data = read(allowlist_path)
    if data is None:
        report.fail("allowlist", "security/allowlist.json is missing")
    else:
        parsed, entries, bad, bad_bcr = allowlist_shape(data)
        if not parsed:
            report.fail("allowlist", "security/allowlist.json is not an object with an entries array")
        elif bad or bad_bcr:
            report.say("  FAIL allowlist: %d entr(y/ies) lack module, version, finding or a reason with ten letters (a to z) or digits or more" % len(bad))
            if bad_bcr:
                report.say("; bcr_modules is not a list of strings")
            report.say("\n")
            report.problems += 1
        else:
            report.say("  ok   allowlist: %d entr(y/ies), each with a module, version, finding and reason\n" % entries)
            report.checked += 1

    catalog = compat.json_or_none(read(catalog_path) or b"")
    # None of the per-module checks can say anything about a catalogue that does
    # not parse, so it is a failure of its own. A scan reports it below.
    if not (do_scan and artifacts is not None) and not scan.catalog_parses(catalog):
        report.fail("catalog", "site/catalog.json must be valid JSON with a modules object whose entries are objects")

    if not modules:
        report.fail("registry", "modules/ has no module directories")
    for name in orphan_mirrors(catalog, modules):
        report.fail(shown(name), "mirror data in site/catalog.json has no matching module directory")

    for module in modules:
        data = read(modules_dir + "/" + module + "/metadata.json")
        metadata = b""  # the metadata itself, once its versions could be read
        if reserved(module):
            report.fail(shown(module), "the name is reserved for what comes with Rattle and this registry itself: choose another")
        if data is None:
            report.fail(shown(module), "missing metadata.json")
            versions = None
        else:
            versions = parse_versions(data)
            if versions is None:
                report.fail(shown(module), "metadata.json must be valid JSON with a versions array of strings")
            else:
                report.say("  ok   %s: metadata lists %d version(s)\n" % (shown(module), len(versions)))
                report.checked += 1
                metadata = data
        on_disk = subdirs(modules_dir + "/" + module)
        for v in versions or []:
            if v not in [d.encode() for d in on_disk]:
                label = scan.scan_label(module, v.decode())
                report.check_version_syntax(label, v)
                report.say("  FAIL " + label + ": listed in metadata.json but has no directory\n")
                report.problems += 1
        disagree, wrong_form, unknown, unmirrored, covered, repo = mirror_pin_shape(catalog, module, versions)
        if disagree:
            report.fail(shown(module), 'mirror and mirror_pin in site/catalog.json disagree: a module with a mirrored version has "mirror": true and a mirror_pin, any other has neither')
        if wrong_form:
            report.fail(shown(module), "mirror_pin in site/catalog.json must be text, or an object from at least one version to text, and each text must name exactly one commit, as 40 lowercase hex digits")
        for k in unknown:
            report.say("  FAIL " + shown(module) + "@" + shown(k) +
                       ": mirror_pin in site/catalog.json names a version metadata.json does not list\n")
            report.problems += 1
        for k in unmirrored:
            report.say("  FAIL " + shown(module) + "@" + shown(k) +
                       ": mirror_patch in site/catalog.json names a version that is not a mirror\n")
            report.problems += 1
        wrong_form, unknown = mirror_patch_shape(catalog, module, versions)
        if wrong_form:
            report.fail(shown(module), "mirror_patch in site/catalog.json must be an object from version to text, one entry per modified version")
        for k in unknown:
            report.say("  FAIL " + shown(module) + "@" + shown(k) +
                       ": mirror_patch in site/catalog.json names a version metadata.json does not list\n")
            report.problems += 1
        bad_link, wrong_owner = author_approval_shape(catalog, module)
        if bad_link:
            report.fail(shown(module), "author_approval in site/catalog.json must be the https link to one GitHub issue, pull request or comment, github.com/<owner>/<repo>/issues/<n> (or pull/<n>), optionally with #issuecomment-<id>")
        if wrong_owner:
            report.fail(shown(module), "author_approval in site/catalog.json links outside the upstream owner's repositories (the owner in repo)")
        keys = [scan.version_key(v.decode()) for v in versions or [] if registry_version(v)]
        if any(not a < b for a, b in zip(keys, keys[1:])):
            report.fail(shown(module), "versions in metadata.json must be in Bazel's order, lowest first and each once: the site shows the last one as the newest")
        if not homepage_agrees(metadata, repo):
            report.fail(shown(module), "homepage in metadata.json must be the https link to the repository that site/catalog.json names, github.com/<repo>, or to a folder in it, github.com/<repo>/tree/<ref>/<folder>. Use literal path segments without spaces, percent escapes, query or fragment")
        if versions is not None and not yanks_are_plain(metadata, versions):
            report.fail(shown(module), "yanked_versions in metadata.json must be one object that gives listed versions, each once, a reason with ten letters (a to z) or digits or more")
        for v in on_disk:
            check_version(report, root, module, v, versions, covered, repo, artifacts)

    if do_scan:
        if artifacts is not None:
            report.say("\nmalicious-code scan (see SECURITY.md)\n")
            out, failures, _ = scan.run(scan_jobs(root, artifacts), modules, catalog_path,
                                     allowlist_path, upstream, False)
            report.say(out)
            if failures > 0:
                report.problems += 1
        else:
            report.fail("scan", "--scan needs --artifacts: the scan reads every artifact")

    report.say("\n")
    if report.problems == 0:
        report.say("PASS — %d check(s), every module entry checks out\n" % report.checked)
    else:
        report.say("FAILED — %d problem(s)\n" % report.problems)
    sys.stdout.buffer.write(bytes(report.out))
    return 0 if report.problems == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
