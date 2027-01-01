#!/usr/bin/env python3
"""Build one broken registry per check tools/validate makes.

Each case is a small, complete registry (and its artifact cache) that is clean
except for one deliberate fault, named after the check id in
tools/ci/checks.json that must catch it. `clean` has no fault and must pass.
`run_fixtures.py` runs a validator over every case and checks each fails with
its expected line. The archives are generated, not committed; deterministic.

    python3 -I tools/check/testdata/make_fixtures.py <out-dir>

Writes <out-dir>/<case>/{registry,artifacts,upstream}/ and <out-dir>/cases.json.
"""

import base64
import errno
import gzip
import hashlib
import io
import json
import os
import sys
import tarfile
import tempfile
from pathlib import Path

M, V = "fx_a", "1.0.0"
PREFIX = "%s-%s" % (M, V)
ART = PREFIX + ".tar.gz"
REPO = "fx-owner/fx_a"  # the module's own repository, and this registry's
OWN = "papaonlegs/rattle-registry"
LIB = "//! A harmless library.\n#![total]\n\npub fn add(a: u8, b: u8) -> u8 {\n    a.wrapping_add(b)\n}\n"
BUILD = 'load("@rattle//bazel:rules.bzl", "rattle_library")\n\nrattle_library(\n    name = "lib",\n    deps = ["@rattle//library/std"],\n)\n'


def module_bazel(name=M, version=V):
    return ('module(\n    name = "%s",\n    version = "%s",\n)\n\nbazel_dep(name = "rattle")\n' % (name, version)).encode()


def tar_bytes(prefix, files, fmt=tarfile.PAX_FORMAT, extra=()):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=fmt) as tf:
        for rel in sorted(files):
            data = files[rel]
            t = tarfile.TarInfo(prefix + "/" + rel if prefix else rel)
            t.size, t.mode, t.mtime, t.uid, t.gid, t.uname, t.gname = len(data), 0o644, 0, 0, 0, "", ""
            tf.addfile(t, io.BytesIO(data))
        for t in extra:
            t.mtime, t.uid, t.gid, t.uname, t.gname = 0, 0, 0, "", ""
            tf.addfile(t)
    return buf.getvalue()


def gz(data):
    return gzip.compress(data, mtime=0)


def integrity(data):
    return "sha256-" + base64.b64encode(hashlib.sha256(data).digest()).decode()


def release(repo=REPO, version=V):
    """The url of a version's archive, as an asset of a release in `repo`."""
    return "https://github.com/%s/releases/download/v%s/%s-%s.tar.gz" % (repo, version, M, version)


def source(art, prefix=PREFIX, **over):
    s = {"integrity": integrity(art), "url": release(), "strip_prefix": prefix}
    s.update(over)
    return (json.dumps({k: v for k, v in s.items() if v is not None}, indent=4) + "\n").encode()


def metadata(*versions, homepage="https://github.com/" + REPO):
    return json.dumps({"homepage": homepage, "versions": list(versions)}).encode()


def add_version(c, version, url):
    """One clean version: its entry, its archive, and its source upstream."""
    prefix = "%s-%s" % (M, version)
    files = {"MODULE.bazel": module_bazel(version=version).decode(), "BUILD.bazel": BUILD, "src/lib.rt": LIB}
    tar = tar_bytes(prefix, {k: v.encode() for k, v in files.items()})
    art = gz(tar)
    c["registry"]["modules/%s/%s/MODULE.bazel" % (M, version)] = module_bazel(version=version)
    c["registry"]["modules/%s/%s/source.json" % (M, version)] = source(art, prefix, url=url)
    c["artifacts"][prefix + ".tar.gz"] = art
    c["upstream"]["%s@%s.tar" % (M, version)] = tar_bytes("upstream", {k: v.encode() for k, v in files.items()})
    c["upstream"]["%s@%s.prefix" % (M, version)] = b"upstream\n"
    return tar, files


def base():
    c = {"artifacts": {}, "upstream": {}, "links": [], "registry": {
        "bazel_registry.json": b"{}\n",
        "security/allowlist.json": b'{"bcr_modules": [], "entries": []}\n',
        "site/catalog.json": json.dumps({"modules": {M: {"proof": "#![total]", "repo": REPO}}}).encode(),
        "modules/%s/metadata.json" % M: metadata(V),
    }}
    c["tar"], c["files"] = add_version(c, V, release())
    return c


ENTRY = "modules/%s/%s/" % (M, V)


def cases(*, case_sensitive=True, raw_names=True):
    """(check id, mutate(case) -> None, expected line, args), and True if no
    other failure may be printed."""
    def put(path, data):
        return lambda c: c["registry"].__setitem__(path, data)

    def drop(path):
        return lambda c: c["registry"].pop(path)

    def new_artifact(c, art):
        c["artifacts"][ART] = art
        c["registry"][ENTRY + "source.json"] = source(art)

    def with_files(**changes):
        def f(c):
            files = dict(c["files"])
            files.update(changes)
            new_artifact(c, gz(tar_bytes(PREFIX, {k: v.encode() for k, v in files.items()})))
        return f

    def bad_crc(c):
        art = bytearray(c["artifacts"][ART])
        art[-8] ^= 0xFF
        new_artifact(c, bytes(art))

    def flip(c):
        art = bytearray(c["artifacts"][ART])
        art[len(art) // 2] ^= 1
        c["artifacts"][ART] = bytes(art)

    def long_link(c):
        t = tarfile.TarInfo(PREFIX + "/src/link")
        t.type, t.linkname = tarfile.SYMTYPE, "lib.rt" + "/." * 60
        new_artifact(c, gz(tar_bytes(PREFIX, {k: v.encode() for k, v in c["files"].items()},
                                     fmt=tarfile.GNU_FORMAT, extra=[t])))

    def tag_differs(c):
        files = dict(c["files"])
        files["src/lib.rt"] = LIB + "// not what was shipped\n"
        c["upstream"][M + "@" + V + ".tar"] = tar_bytes("upstream", {k: v.encode() for k, v in files.items()})

    std = ["--artifacts", "@artifacts", "--scan", "--upstream", "@upstream"]
    yield "clean", lambda c: None, None, std
    yield "registry-file", drop("bazel_registry.json"), "  FAIL registry: bazel_registry.json is missing", std
    yield "allowlist-present", drop("security/allowlist.json"), ["  FAIL allowlist: security/allowlist.json is missing",
                                                                 "  FAIL allowlist: security/allowlist.json is missing, not valid JSON, or has no entries array"], std
    yield "probe-allowlist-empty-path", lambda c: None, "  FAIL allowlist: security/allowlist.json is missing", ["--allowlist", ""]
    yield "allowlist-shape", put("security/allowlist.json", b"[]"), "  FAIL allowlist: security/allowlist.json is not an object with an entries array", std
    yield "allowlist-entry", put("security/allowlist.json", b'{"entries": [{"module": "fx_a", "version": "1.0.0", "finding": "cap-net", "reason": "   short   "}]}'), \
        "  FAIL allowlist: 1 entr(y/ies) lack module, version, finding or a reason with ten letters (a to z) or digits or more", std
    # Bytes that nobody sees are no reason.
    for name, unseen in (("form-feed", "\f"), ("vertical-tab", "\u000b"), ("no-break-space", "\u00a0"),
                         ("zero-width-space", "\u200b")):
        yield "allowlist-entry-" + name, put("security/allowlist.json", json.dumps({"entries": [
            {"module": "fx_a", "version": "1.0.0", "finding": "cap-net", "reason": unseen * 11}]}).encode()), \
            "  FAIL allowlist: 1 entr(y/ies) lack module, version, finding or a reason with ten letters (a to z) or digits or more", std
    yield "allowlist-bcr", put("security/allowlist.json", b'{"bcr_modules": ["rules_cc", 7], "entries": []}'), \
        "  FAIL allowlist: 0 entr(y/ies) lack module, version, finding or a reason with ten letters (a to z) or digits or more; bcr_modules is not a list of strings", std
    def no_modules(c):
        for k in [k for k in c["registry"] if k.startswith("modules/")]:
            del c["registry"][k]
        c["registry"]["modules/.keep"] = b""

    yield "modules-present", no_modules, "  FAIL registry: modules/ has no module directories", std
    yield "metadata-present", drop("modules/%s/metadata.json" % M), "  FAIL fx_a: missing metadata.json", std
    reserved = "the name is reserved for what comes with Rattle and this registry itself: choose another"
    yield "reserved-name", put("modules/rattle/metadata.json", b'{"versions": []}'), "  FAIL rattle: " + reserved, std
    yield "probe-reserved-name-spelling", put("modules/Rattle.-registry__TOOLS/metadata.json", b'{"versions": []}'), \
        "  FAIL Rattle.-registry__TOOLS: " + reserved, std
    yield "probe-reserved-compiler-crate", put("modules/alloc/metadata.json", b'{"versions": []}'), "  FAIL alloc: " + reserved, std
    yield "probe-reserved-compiler-crate-spelling", put("modules/Linux-Calls/metadata.json", b'{"versions": []}'), \
        "  FAIL Linux-Calls: " + reserved, std
    yield "metadata-versions", put("modules/%s/metadata.json" % M, b'{"versions": "1.0.0"}'), \
        "  FAIL fx_a: metadata.json must be valid JSON with a versions array of strings", std
    yield "probe-mixed-version-types", put("modules/%s/metadata.json" % M, b'{"versions": ["1.0.0", null]}'), \
        "  FAIL fx_a: metadata.json must be valid JSON with a versions array of strings", std
    yield "metadata-json", put("modules/%s/metadata.json" % M, b'{"versions": ["1.0.0"], "weight": NaN}'), \
        "  FAIL fx_a: metadata.json must be valid JSON with a versions array of strings", std
    yield "listed-has-directory", put("modules/%s/metadata.json" % M, metadata(V, "2.0.0")), \
        "  FAIL fx_a@2.0.0: listed in metadata.json but has no directory", std
    def separated_labels(c):
        c["registry"]["modules/a@b/metadata.json"] = b'{"versions": ["1@2", "3@4"]}'
        c["registry"]["modules/a@b/1@2/MODULE.bazel"] = b""

    yield "probe-at-sign-in-both-fields", separated_labels, [
        "  FAIL a%40b@3%404: listed in metadata.json but has no directory",
        "  FAIL a%40b@1%402: no source.json"], []
    yield "source-present", drop(ENTRY + "source.json"), "  FAIL fx_a@1.0.0: no source.json", std
    yield "module-present", drop(ENTRY + "MODULE.bazel"), "  FAIL fx_a@1.0.0: no MODULE.bazel", std
    yield "source-fields", lambda c: c["registry"].__setitem__(ENTRY + "source.json", source(c["artifacts"][ART], url=None)), \
        "  FAIL fx_a@1.0.0: source.json is not valid JSON, or lacks url or integrity", std
    yield "integrity-format", lambda c: c["registry"].__setitem__(ENTRY + "source.json", source(c["artifacts"][ART], integrity=integrity(c["artifacts"][ART]).replace("sha256-", "sha256:"))), \
        "  FAIL fx_a@1.0.0: integrity is not a well-formed sha256-<base64> string", std

    # The checks read two files of a version and three members of source.json.
    # Anything else, Bazel could obey while every check passes.
    def with_source(**over):
        return lambda c: c["registry"].__setitem__(ENTRY + "source.json", source(c["artifacts"][ART], **over))

    folder = "  FAIL fx_a@1.0.0: a version's folder must hold MODULE.bazel and source.json, which are what the checks read, and nothing else"
    def extra_and_drift(c):
        put(ENTRY + "extra", b"unlisted")(c)
        flip(c)

    yield "probe-entry-files-integrity", extra_and_drift, [folder, "  FAIL fx_a@1.0.0: integrity mismatch"], std
    yield "entry-files", put(ENTRY + "presubmit.yml", b"tasks: {}\n"), folder, std
    for i, extra in enumerate(["patches/fix.patch", "overlay/BUILD.bazel", "source.json~", "Source.json", ".hidden", "MODULE.bazel.lock"]):
        if extra == "Source.json" and not case_sensitive:
            print("Skipping probe-entry-files-%d because Source.json aliases source.json" % i)
            continue
        yield "probe-entry-files-%d" % i, put(ENTRY + extra, b"x\n"), folder, std
    yield "probe-entry-files-link", lambda c: c["links"].append((ENTRY + "patches", "../../..")), folder, std
    # A name that is not UTF-8.
    if raw_names:
        yield "probe-entry-files-bytes", put(ENTRY + "MODULE.bazel\udcff", b"x\n"), folder, std
    else:
        print("Skipping probe-entry-files-bytes because the filesystem requires UTF-8 names")

    members = "  FAIL fx_a@1.0.0: source.json permits only url, integrity and strip_prefix, each at most once and as text"
    evil = "https://evil.example/fx_a.tar.gz"
    yield "source-members", with_source(patches={"evil.patch": "sha256-" + "A" * 43 + "="}, patch_strip=1), members, std
    for i, over in enumerate([
            {"patch_strip": 0},
            {"patches": {"fix.patch": "sha256-" + "A" * 43 + "="}},
            {"overlay": {"src/lib.rt": "sha256-" + "A" * 43 + "="}},
            {"mirror_urls": [evil]},
            {"archive_type": "zip"},
            {"type": "archive"},
            {"type": "git_repository", "remote": evil, "commit": "0" * 40},
            {"type": "local_path", "path": "/tmp/fx_a"},
            {"stripPrefix": PREFIX},
            {"URL": evil},
            {"": ""},
            {"note": "x"}]):
        yield "probe-source-members-%d" % i, with_source(**over), members, std
    # A prefix that is not text reads as none here; Bazel would turn 7 into
    # the folder "7".
    yield "probe-source-members-prefix-number", with_source(prefix=7), members, std
    yield "probe-source-members-prefix-null", lambda c: c["registry"].__setitem__(
        ENTRY + "source.json", source(c["artifacts"][ART]).replace(b'"%s"\n' % PREFIX.encode(), b"null\n")), members, std
    # Reject a repeated key even if the last value looks valid.
    for i, first in enumerate([b'{}', b'"another"', b'[]']):
        yield "probe-source-members-duplicate-%d" % i, lambda c, first=first: c["registry"].__setitem__(
            ENTRY + "source.json", source(c["artifacts"][ART]).replace(b"{", b'{"strip_prefix":' + first + b',', 1)), members, std
    yield "probe-source-members-repeated", lambda c: c["registry"].__setitem__(
        ENTRY + "source.json", source(c["artifacts"][ART]).replace(b"{", b'{"strip_prefix": 7,', 1)), members, std
    yield "probe-source-members-repeated-last", lambda c: c["registry"].__setitem__(
        ENTRY + "source.json", source(c["artifacts"][ART]).replace(b"\n}", b',"strip_prefix": 7\n}', 1)), members, std

    # A url has one form, the link to an asset of a GitHub release, so that
    # which repository it is in can't be read in two ways.
    def with_url(url):
        def f(c):
            name = url.rsplit("/", 1)[-1]
            if name.strip("."):  # else no file can have it
                c["artifacts"][name] = c["artifacts"][ART]
            c["registry"][ENTRY + "source.json"] = source(c["artifacts"][ART], url=url)
        return f

    url_form = "  FAIL fx_a@1.0.0: url in source.json must be the https link to one GitHub release asset, exactly " \
        "github.com/<owner>/<repo>/releases/download/<tag>/<file>, in plain letters, digits and - . _ +"
    good = release()
    yield "source-url", with_url("https://github.com/fx-owner/fx_a/archive/refs/tags/v1.0.0.tar.gz"), url_form, std
    for i, bad in enumerate([
            good.replace("https://", "http://"),
            good.replace("https://github.com", "https://GitHub.com"),
            good.replace("https://github.com", "https://www.github.com"),
            good.replace("https://github.com", "https://github.com:443"),
            good.replace("https://github.com", "https://fx@github.com"),
            good.replace("https://github.com", "https://github.com.evil.example"),
            good.replace("https://github.com", "https://github-com"),
            good.replace("https://github.com/", "https://github.com//"),
            good.replace("fx-owner", OWN + "/../../fx-owner"),
            good.replace("fx-owner", ".."),
            good.replace("fx-owner/", "/"),
            good.replace("fx_a/", "/", 1),
            good.replace("fx_a/", "../", 1),
            good.replace("fx_a/", "./", 1),
            good.replace("fx_a/", "fx%5Fa/", 1),
            good.replace("releases", "Releases"),
            good.replace("releases/download", "raw/" + "0" * 40),
            good.replace("releases/download/v1.0.0", "releases/latest/download"),
            good.replace("download/", "downloads/"),
            good.replace("v1.0.0", ""),
            good.replace("v1.0.0", ".."),
            good.replace("v1.0.0", "."),
            good.replace("v1.0.0", "fx/v1.0.0"),
            good.replace("v1.0.0", "fx%2Fv1.0.0"),
            good.replace(ART, ""),
            good.replace(ART, ".."),
            good.replace(ART, "x/" + ART),
            good + "/",
            good + "?raw=1",
            good + "#x",
            good + " ",
            good + "\n",
            good + "\u00a0",
            " " + good,
            "https://github.com/",
            "https://github.com/fx-owner/fx_a/releases/download/v1.0.0",
            ""]):
        yield "probe-source-url-%d" % i, with_url(bad), url_form, std

    def odd_but_plain(c):
        with_url("https://github.com/Fx-0wner/.Fx_a-2.rt/releases/download/..V1.0_rc-1+b/.fx_A-1.0.0+b..tgz")(c)
        c["registry"]["site/catalog.json"] = json.dumps({"modules": {M: {"repo": "fx-0wner/.fx_a-2.rt"}}}).encode()
        c["registry"]["modules/%s/metadata.json" % M] = metadata(V, homepage="https://github.com/Fx-0wner/.Fx_a-2.rt")

    yield "probe-source-url-plain", odd_but_plain, None, std

    # Bazel picks the unpacker by the end of the name, and the checks always
    # read a gzipped tar.
    unpacker = "  FAIL fx_a@1.0.0: the file that url in source.json names must end in .tar.gz or .tgz: " \
        "Bazel unpacks an archive by its name, and the checks read it as a gzipped tar"
    yield "source-url-archive", with_url(good.replace(".tar.gz", ".zip")), unpacker, std
    for i, bad in enumerate([".tar.gz.zip", ".jar", ".tar", ".gz", ".tar.xz", ".TAR.GZ", ".tar.gz.", "-tar.gz", "tgz", ""]):
        yield "probe-source-url-archive-%d" % i, with_url(good.replace(".tar.gz", bad)), unpacker, std
    yield "probe-source-url-archive-tgz", with_url(good.replace(".tar.gz", ".tgz")), None, std

    # The name a bazel_dep gives must not count: only the module(...) call does.
    yield "declares-name", put(ENTRY + "MODULE.bazel", b'module(\n    version = "1.0.0",\n)\n\nbazel_dep(name = "fx_a", version = "1.0.0")\n'), \
        "  FAIL fx_a@1.0.0: MODULE.bazel declares no name", std
    yield "name-matches", put(ENTRY + "MODULE.bazel", b'module(\n    name = "fx_b",\n    version = "1.0.0",\n)\n\nbazel_dep(name = "fx_a", version = "1.0.0")\n'), \
        '  FAIL fx_a@1.0.0: MODULE.bazel declares name "fx_b", expected "fx_a"', std
    yield "declares-version", put(ENTRY + "MODULE.bazel", b'module(\n    name = "fx_a",\n)\n\nbazel_dep(name = "rattle", version = "1.0.0")\n'), \
        "  FAIL fx_a@1.0.0: MODULE.bazel declares no version", std
    yield "version-matches", put(ENTRY + "MODULE.bazel", module_bazel(version="9.9.9")), \
        '  FAIL fx_a@1.0.0: MODULE.bazel declares version "9.9.9", expected "1.0.0"', std
    yield "version-listed", put("modules/%s/metadata.json" % M, metadata()), \
        "  FAIL fx_a@1.0.0: not listed in metadata.json versions", std
    yield "artifact-present", lambda c: c["artifacts"].pop(ART), \
        "  FAIL fx_a@1.0.0: artifact is not in the cache, so its integrity could not be checked", std
    yield "integrity-matches", flip, "  FAIL fx_a@1.0.0: integrity mismatch", std
    yield "gzip", lambda c: new_artifact(c, c["tar"]), "  FAIL fx_a@1.0.0: the artifact is not a gzip member", std
    yield "gunzip", bad_crc, "  FAIL fx_a@1.0.0: the artifact would not decompress", std
    yield "gunzip-one-member", lambda c: new_artifact(c, c["artifacts"][ART] + gz(b"")), \
        "  FAIL fx_a@1.0.0: the artifact would not decompress", std
    yield "prefix", lambda c: c["registry"].__setitem__(ENTRY + "source.json", source(c["artifacts"][ART], prefix=M)), \
        "  FAIL fx_a@1.0.0: the archive has no MODULE.bazel at strip_prefix — strip_prefix is likely wrong", std
    yield "no-drift", put(ENTRY + "MODULE.bazel", module_bazel() + b" "), \
        "  FAIL fx_a@1.0.0: the archive's MODULE.bazel differs from the one recorded here — the entry has drifted from its source", std
    yield "scan-needs-artifacts", lambda c: None, "  FAIL scan: --scan needs --artifacts: the scan reads every artifact", ["--scan"]
    yield "scan-rules", with_files(**{"BUILD.bazel": BUILD + 'genrule(\n    name = "x",\n    outs = ["x"],\n    cmd = "curl evil.example",\n)\n'}), \
        "  unacknowledged fx_a@1.0.0 build-genrule:BUILD.bazel", std
    yield "scan-readers-agree", long_link, "  unacknowledged fx_a@1.0.0 tar-reader-disagree", std
    yield "scan-allowlist", put("security/allowlist.json", b'{"entries": [{"module": "fx_a"}]}'), \
        "  FAIL allowlist: allowlist entry 0 lacks module, version, finding or a reason", std
    yield "scan-allowlist-unseen", put("security/allowlist.json", json.dumps({"entries": [
        {"module": "fx_a", "version": "1.0.0", "finding": "cap-net", "reason": "\f" * 11}]}).encode()), \
        "  FAIL allowlist: allowlist entry 0 lacks module, version, finding or a reason", std
    yield "provenance", tag_differs, "  unacknowledged fx_a@1.0.0 provenance-differs:src/lib.rt", std
    yield "provenance-available", lambda c: c["upstream"].clear(), "  unacknowledged fx_a@1.0.0 provenance-unavailable", std

    # An unparseable catalogue would silently skip every check that reads it,
    # with a scan or without one.
    no_catalog = "  FAIL catalog: site/catalog.json must be valid JSON with a modules object whose entries are objects"
    yield "catalog-parses", put("site/catalog.json", b'{"modules": {"fx_a": {"proof": "#![total]"}}, "weight": NaN}'), no_catalog, std
    yield "probe-catalog-bom", lambda c: c["registry"].__setitem__("site/catalog.json", b"\xef\xbb\xbf" + c["registry"]["site/catalog.json"]), \
        no_catalog, std
    yield "probe-catalog-missing", drop("site/catalog.json"), no_catalog, std
    for i, bad in enumerate([b"", b"{", b"[]", b"{}", b'{"modules": []}', b'{"modules": {}, "weight": NaN}']):
        yield "probe-catalog-structure-%d" % i, put("site/catalog.json", bad), no_catalog, []
    yield "probe-catalog-structure-empty-path", lambda c: None, no_catalog, ["--catalog", ""]
    yield "probe-catalog-structure-missing", drop("site/catalog.json"), no_catalog, []
    bad_entry = b'{"modules": {"fx_a": null}}'
    yield "probe-catalog-null-entry", put("site/catalog.json", bad_entry), no_catalog, [], True
    yield "probe-catalog-null-entry-scan", put("site/catalog.json", bad_entry), no_catalog, std, True
    yield "probe-catalog-entry-last-object", put("site/catalog.json", b'{"modules": {"fx_a": null, "fx_a": {}}}'), None, std
    yield "probe-catalog-entry-last-array", put("site/catalog.json", b'{"modules": {"fx_a": {}, "fx_a": []}}'), no_catalog, std, True
    yield "probe-catalog-scan-needs-artifacts", drop("site/catalog.json"), \
        [no_catalog, "  FAIL scan: --scan needs --artifacts: the scan reads every artifact"], ["--scan"]
    yield "probe-structure-clean", lambda c: None, None, []
    yield "probe-artifacts-clean", lambda c: None, None, std[:2]

    # mirror_patch is an object from published version to text. The old
    # one-string form is refused, and so is a key no version has.
    def catalog_entry(**extra):
        e = {"proof": "#![total]", "repo": REPO}
        e.update(extra)
        return json.dumps({"modules": {M: e}}).encode()

    # homepage links the repository that the scan compares every release with,
    # and the catalogue's repo is what the site shows as upstream. So they are
    # the same one.
    def linked(homepage, catalog=catalog_entry()):
        def f(c):
            c["registry"]["site/catalog.json"] = catalog
            c["registry"]["modules/%s/metadata.json" % M] = metadata(V, homepage=homepage)
        return f

    home = "  FAIL fx_a: homepage in metadata.json must be the https link to the repository that site/catalog.json names, " \
        "github.com/<repo>, or to a folder in it, github.com/<repo>/tree/<ref>/<folder>. Use literal path segments without spaces, percent escapes, query or fragment"
    here = "https://github.com/" + REPO
    yield "homepage-repo", linked("https://github.com/someone-else/fx_a"), home, std
    for i, bad in enumerate([
            "https://github.com/someone-else/fx_a/tree/main/fx_a",
            here + "-fork",
            here.replace("https://", "http://"),
            here.replace("github.com", "www.github.com"),
            here.replace("github.com", "github.com.evil.example"),
            here + "/",
            here + ".git",
            here + "#readme",
            here + "/tree/main",
            here + "/tree/main/",
            here + "/tree/main/fx_a/",
            here + "/tree/main/../fx_a",
            here + "/tree/../x",
            here + "/tree/main/.",
            here + "/tree//x",
            here + "/tree/main/a//b",
            here + "/tree/main/a%2Fb",
            here + "/tree/main/folder?x",
            here + "/tree/main/folder#x",
            here + "/tree/main/a\\b",
            here + "/tree/main/a b",
            here + "/tree/main/a\nb",
            here + "/tree/main/a\x7fb",
            here + "/tree/main/a\x00b",
            here + "/tree/main/fx%5Fa",
            here + "/blob/main/fx_a",
            "https://github.com/fx-owner",
            "https://github.com/",
            "https://fx.example/fx_a",
            "", None, 7, [here]]):
        yield "probe-homepage-%d" % i, linked(bad), home, std
    def yanks(text):
        body = '{"homepage": "https://github.com/%s", "versions": ["%s"], %s}' % (REPO, V, text)
        return put("modules/%s/metadata.json" % M, body.encode())

    def yanked(value):
        return yanks('"yanked_versions": ' + value)

    odd = "  FAIL fx_a: yanked_versions in metadata.json must be one object that gives listed versions, each once, a reason with ten letters (a to z) or digits or more"
    good = '{"%s": "Has a fault; use a later one."}' % V
    yield "yank-shape", yanked('{"%s": null}' % V), odd, std
    for i, bad in enumerate([
            '{"%s": {}}' % V, '{"%s": ["a reason in words"]}' % V, '{"%s": 1234567890123}' % V,
            '{"%s": "too short"}' % V, '{"%s": "- - - - - - - - - -"}' % V,
            '{"9.9.9": "Has a fault; use a later one."}', '{"%s ": "Has a fault; use a later one."}' % V,
            '{"%s": "Has a fault; use a later one.", "%s": "Has a fault; use a later one."}' % (V, V),
            "[]", '["%s"]' % V, '"%s"' % V, "null"]):
        yield "probe-yank-%d" % i, yanked(bad), odd, std
    yield "probe-yank-member-twice", yanks('"yanked_versions": %s, "yanked_versions": {}' % good), odd, std
    yield "probe-yank-none", yanked("{}"), None, std
    yield "probe-yank-good", yanked(good), None, std
    yield "probe-homepage-missing", put("modules/%s/metadata.json" % M, b'{"versions": ["1.0.0"]}'), home, std
    yield "probe-homepage-folder", linked(here + "/tree/main/rt/fx_a"), None, std
    yield "probe-homepage-folder-plain", linked(here + "/tree/a+b/..c/D"), None, std
    yield "probe-homepage-scoped", linked(here + "/tree/main/packages/@scope/naïve"), None, std
    yield "probe-homepage-ref", linked(here + "/tree/リリース/lib~1"), None, std
    yield "probe-homepage-reserved", linked(here + "/tree/main/a!$&'()*,;=:@"), None, std
    yield "probe-homepage-case", linked("https://github.com/FX-Owner/Fx_A"), None, std
    yield "probe-homepage-repo-case", linked(here, catalog_entry(repo="FX-Owner/Fx_A")), None, std
    # With no repo in the catalogue, the site shows homepage itself as upstream.
    yield "probe-homepage-no-repo", linked("https://fx.example/fx_a", b'{"modules": {"fx_a": {}}}'), None, std
    yield "probe-homepage-no-entry", linked("https://fx.example/fx_a", b'{"modules": {}}'), None, std

    # The site shows the last version listed as the newest, so the list is in
    # the order Bazel resolves versions by.
    def versions(listing):
        def f(c):
            if V not in listing.split():
                drop(ENTRY + "MODULE.bazel")(c)
                drop(ENTRY + "source.json")(c)
            for v in set(listing.split()) - {V}:
                add_version(c, v, release(version=v))
            c["registry"]["modules/%s/metadata.json" % M] = metadata(*listing.split())
        return f

    def syntax(v):
        return "  FAIL fx_a@%s: use a Bazel version without +build, with nonempty dot-separated ASCII alphanumeric " \
            "identifiers, hyphens only for prereleases, and numeric identifiers below 2^64" % v

    # Bazel drops build metadata from registry requests, even for a lone version.
    yield "version-syntax", versions("1.0.0+b1"), syntax("1.0.0+b1"), std, True
    yield "probe-build-tie", versions("1.0.0 1.0.0+b1"), syntax("1.0.0+b1"), [], True
    for i, bad in enumerate([
            "1.0.0-20261222123456+z", "1.0.0-20261222123457+a", "1+", "1.0.0_1", "1-rc_1",
            ".1", "1.", "1..2", "-rc", "1-", "1.-rc", "1-.a", "1-a..b", "1.0.0-a.",
            "18446744073709551616", "1.18446744073709551616.0", "1-18446744073709551616",
            "1-rc.00018446744073709551616", "1.0.0-" + "9" * 40]):
        yield "probe-version-syntax-%d" % i, versions(bad), syntax(bad), [], True

    # These labels only appear in metadata. Their text must stay on one line.
    for i, (bad, shown) in enumerate([
            ("", ""), (".", "."), ("..", ".."), ("1/2", "1/2"), ("1.é", "1.é"),
            ("1@2", "1%402"), ("1 2", "1%202"), ("1\n", "1%0A")]):
        yield "probe-version-label-%d" % i, put("modules/%s/metadata.json" % M, metadata(V, bad)), \
            [syntax(shown), "  FAIL fx_a@%s: listed in metadata.json but has no directory" % shown], [], True

    ascend = "  FAIL fx_a: versions in metadata.json must be in Bazel's order, lowest first and each once: " \
        "the site shows the last one as the newest"
    yield "versions-order", versions("1.1.0 1.0.0"), ascend, std
    yield "probe-versions-order-with-invalid", versions("1.1.0 1.0.0+b1 1.0.0"), [ascend, syntax("1.0.0+b1")], [], True
    for i, bad in enumerate([
            "0.10.0 0.9.0 1.0.0",
            "0.9.0 1.0.0 0.10.0",
            "1.0.0 1.0.0",
            "1.0.0 1.0.0-rc.1",
            "1.0.0 1.0.0-0",
            "1.0.0-rc.2 1.0.0-rc.1 1.0.0",
            "1.0.0-10 1.0.0-9 1.0.0",
            "1.0.0-a 1.0.0-1 1.0.0",
            "1.0.0-a.1 1.0.0-a 1.0.0",
            "1.0.0-alpha-1 1.0.0-alpha.2 1.0.0",
            "1.0.0-1 1.0.0-01 1.0.0",
            "1.0.0-20261222123457 1.0.0-20261222123456 1.0.0",
            "1.0.0-18446744073709551615 1.0.0-18446744073709551614 1.0.0",
            "1.0.0.1 1.0.0",
            "1.0.0a 1.0.1 1.0.0"]):
        yield "probe-versions-order-%d" % i, versions(bad), ascend, []
    for i, good in enumerate([
            "0.9.0 0.10.0 1.0.0",
            "0.0.0-9 0.0.0-20261218 0.0.0-20261222 0.0.1 1.0.0",
            "1.0.0-01 1.0.0-1 1.0.0-9 1.0.0-10 1.0.0-B 1.0.0-a 1.0.0-a.1 1.0.0-alpha.2 1.0.0-alpha-1 1.0.0-b 1.0.0 1.0.0.1 1.0.1 1.0.0a 1.1",
            "1-- 1-a-b 1 1.0 1.0.0 1.0.0.18446744073709551615 V.Z9",
            # Leading zeroes do not change the numeric limit. A single letter
            # makes an identifier textual, even with a long run of digits.
            "1-00018446744073709551615 1-18446744073709551615 1-18446744073709551616x 1.0.0",
            "1.0.0-9999999999 1.0.0-10000000000 1.0.0-20261222123456 1.0.0-20261222123457 1.0.0-18446744073709551615 1.0.0"]):
        # Keep the uppercase-before-lowercase check even where B and b alias.
        if not case_sensitive:
            good = good.replace("1.0.0-B ", "1.0.0-Z ")
        yield "probe-versions-order-good-%d" % i, versions(good), None, std

    # A mirror's archive is an asset of a release in this registry's own
    # repository.
    def hosted(catalog, url=release(OWN)):
        def f(c):
            c["registry"]["site/catalog.json"] = catalog
            c["registry"][ENTRY + "source.json"] = source(c["artifacts"][ART], url=url)
        return f

    def mirrored(**extra):
        return hosted(catalog_entry(**dict({"mirror": True, "mirror_pin": "0" * 40}, **extra)))

    patch_form = "  FAIL fx_a: mirror_patch in site/catalog.json must be an object from version to text, one entry per modified version"
    def mirror_fork(c):
        mirrored()(c)
        c["registry"]["modules/%s/metadata.json" % M] = metadata(
            V, homepage="https://github.com/someone-else/fx_a")

    yield "probe-mirror-homepage-fork", mirror_fork, home, [], True
    yield "mirror-patch-form", mirrored(mirror_patch="A string for the whole module."), patch_form, std
    yield "mirror-patch-version", mirrored(mirror_patch={"1.0.0": "", "9.9.9": "x", "8.0": "y"}), \
        ["  FAIL fx_a@9.9.9: mirror_patch in site/catalog.json names a version metadata.json does not list",
         "  FAIL fx_a@8.0: mirror_patch in site/catalog.json names a version metadata.json does not list"], std
    yield "probe-mirror-patch-value", hosted(b'{"modules": {"fx_a": {"mirror": true, "mirror_pin": "' + b"0" * 40 +
                                          b'", "mirror_patch": {"1.0.0": 7, "1.0.0": " "}}}}'), \
        None, std
    yield "probe-mirror-patch-not-text", mirrored(mirror_patch={"1.0.0": ["x"]}), patch_form, std

    # mirror and mirror_pin say together which versions this registry hosts:
    # both or neither, one commit in each text, and an object only for versions
    # that exist. mirror_patch only describes versions that are mirrors.
    sha, other = "0" * 40, "1" * 40
    agree = '  FAIL fx_a: mirror and mirror_pin in site/catalog.json disagree: a module with a mirrored version has "mirror": true ' \
        "and a mirror_pin, any other has neither"
    pin_form = "  FAIL fx_a: mirror_pin in site/catalog.json must be text, or an object from at least one version to text, " \
        "and each text must name exactly one commit, as 40 lowercase hex digits"

    # Only fx_a is on disk. The catalogue may still have descriptive entries,
    # but a mirror declaration needs a module whose versions we can check.
    def stale(**entry):
        return put("site/catalog.json", json.dumps({"modules": {M: {"repo": REPO}, "old": entry}}).encode())

    orphan = "  FAIL old: mirror data in site/catalog.json has no matching module directory"
    yield "mirror-module", stale(mirror=True, mirror_pin={V: sha}), orphan, [], True
    yield "probe-orphan-mirror-text", stale(mirror=True, mirror_pin=sha), orphan, std, True
    yield "probe-orphan-fixture-scan", stale(mirror=True, mirror_pin=sha), None, \
        ["--fixture", M, V, PREFIX, "@artifacts/" + ART]
    yield "probe-orphan-mirror-only", stale(mirror=True), orphan, [], True
    yield "probe-orphan-pin-only", stale(mirror_pin=None), orphan, [], True
    yield "probe-orphan-patch-only", stale(mirror_patch={V: "x"}), orphan, [], True
    yield "probe-orphan-no-mirror", stale(mirror=False, repo=REPO), None, []
    yield "probe-orphan-superseded", put("site/catalog.json", b'{"modules":{"old":{"mirror":true},"old":{}}}'), None, []
    yield "probe-orphan-repeated", put("site/catalog.json", b'{"modules":{"old":{},"old":{"mirror":true}}}'), orphan, [], True

    yield "mirror-pin-agrees", put("site/catalog.json", catalog_entry(mirror=True)), agree, std

    # Missing or malformed metadata cannot say a pin, patch or version on
    # disk is unlisted. The independent catalogue and URL checks still apply.
    def mirror_metadata(data, **extra):
        def f(c):
            mirrored(**extra)(c)
            path = "modules/%s/metadata.json" % M
            if data is None:
                drop(path)(c)
            else:
                put(path, data)(c)
        return f

    missing = "  FAIL fx_a: missing metadata.json"
    malformed = "  FAIL fx_a: metadata.json must be valid JSON with a versions array of strings"
    yield "probe-mirror-missing-metadata", mirror_metadata(None, mirror_pin={V: sha}, mirror_patch={V: ""}), missing, std, True
    yield "probe-mirror-malformed-metadata", mirror_metadata(b"{"), malformed, [], True
    yield "probe-mirror-bad-metadata-and-forms", mirror_metadata(b"{}", mirror_pin={V: "bad"}, mirror_patch={V: 5}), \
        [malformed, pin_form, patch_form], [], True
    yield "probe-mirror-empty-metadata", mirror_metadata(metadata(), mirror_pin={V: sha}), \
        [agree, "  FAIL fx_a@1.0.0: mirror_pin in site/catalog.json names a version metadata.json does not list",
         "  FAIL fx_a@1.0.0: not listed in metadata.json versions"], [], True

    def no_mirrored_versions(c):
        mirrored()(c)
        c["registry"]["modules/%s/metadata.json" % M] = metadata()
        drop(ENTRY + "MODULE.bazel")(c)
        drop(ENTRY + "source.json")(c)

    yield "probe-mirror-pin-without-versions", no_mirrored_versions, agree, [], True
    yield "probe-mirror-pin-without-mirror", hosted(catalog_entry(mirror_pin=sha)), agree, std
    yield "probe-mirror-pin-mirror-false", mirrored(mirror=False), agree, std
    yield "probe-mirror-pin-mirror-text", mirrored(mirror="true"), agree, std
    yield "probe-mirror-pin-mirror-number", mirrored(mirror=1), agree, std
    for i, odd in enumerate(["yes", "", 0, None, []]):
        yield "probe-mirror-odd-%d" % i, put("site/catalog.json", catalog_entry(mirror=odd)), agree, std
    yield "probe-mirror-false", put("site/catalog.json", catalog_entry(mirror=False)), None, std
    yield "probe-mirror-pin-text", mirrored(mirror_pin="v1.0.0 (%s, also main HEAD)" % sha), None, std
    yield "probe-mirror-pin-object", mirrored(mirror_pin={"1.0.0": "%s (main)" % sha}), None, std
    yield "probe-mirror-pin-last-wins", hosted(('{"modules": {"fx_a": {"mirror": true, "mirror_pin": '
                                            '{"1.0.0": 7, "1.0.0": "%s"}}}}' % sha).encode()), None, std
    yield "mirror-pin-form", mirrored(mirror_pin="v1.0.0"), pin_form, std
    for i, bad in enumerate([
            "", sha[1:], sha + "0", "0" * 64, "_" + sha, sha + "x", ("ab" * 20).upper(), "%s (same tree as %s)" % (sha, other),
            "%s %s" % (sha, sha), 7, None, [sha], {}, {"1.0.0": "v1.0.0"}, {"1.0.0": [sha]}, {"1.0.0": None},
            {"1.0.0": "%s or %s" % (sha, other)}]):
        yield "probe-mirror-pin-form-%d" % i, mirrored(mirror_pin=bad), pin_form, std
    yield "mirror-pin-version", mirrored(mirror_pin={"1.0.0": sha, "9.9.9": other, "1.0": other}), \
        ["  FAIL fx_a@9.9.9: mirror_pin in site/catalog.json names a version metadata.json does not list",
         "  FAIL fx_a@1.0: mirror_pin in site/catalog.json names a version metadata.json does not list"], std
    yield "probe-mirror-pin-newline", mirrored(mirror_pin={"1.0.0": sha, "x\ny\u2028z": other}), \
        "  FAIL fx_a@x%0Ay%E2%80%A8z: mirror_pin in site/catalog.json names a version metadata.json does not list", std
    # Printed in the order the keys first appear, a repeated one once.
    yield "probe-mirror-pin-version-repeated", hosted(('{"modules": {"fx_a": {"mirror": true, "mirror_pin": {"1.0.0": "%s", '
                                                       '"9.9.9": "%s", "8.0": "%s", "9.9.9": "%s"}}}}' % (sha, sha, sha, other)).encode()), \
        ["  FAIL fx_a@9.9.9: mirror_pin in site/catalog.json names a version metadata.json does not list",
         "  FAIL fx_a@8.0: mirror_pin in site/catalog.json names a version metadata.json does not list"], std

    # A version is a mirror exactly when this registry hosts its archive, so
    # one that an object mirror_pin leaves out can't pass for the author's.
    url = "  FAIL fx_a@1.0.0: its url in source.json and mirror_pin in site/catalog.json disagree: a version has a pin exactly " \
        "when its archive is hosted in this registry's own repository"
    yield "mirror-pin-url", hosted(catalog_entry()), url, std
    yield "probe-mirror-url-missing-metadata", mirror_metadata(None, mirror_pin={"9.9.9": sha}), [missing, url], [], True
    yield "probe-mirror-pin-url-left-out", mirrored(mirror_pin={"9.9.9": sha}), url, std
    yield "probe-mirror-pin-url-elsewhere", hosted(catalog_entry(mirror=True, mirror_pin=sha), release()), url, std
    yield "probe-mirror-pin-url-elsewhere-object", hosted(catalog_entry(mirror=True, mirror_pin={"1.0.0": sha}), release()), url, std
    yield "probe-mirror-pin-url-case", hosted(catalog_entry(), release("PapaOnLegs/Rattle-Registry")), url, std
    yield "probe-mirror-pin-url-no-entry", hosted(b'{"modules": {}}'), url, std

    def look_alike(c):
        hosted(catalog_entry(repo=OWN + "-tools"), release(OWN + "-tools"))(c)
        c["registry"]["modules/%s/metadata.json" % M] = metadata(V, homepage="https://github.com/" + OWN + "-tools")

    yield "probe-mirror-pin-url-look-alike", look_alike, None, std
    # An unreadable catalogue is one failure: it says nothing about which
    # versions are mirrors, so none of them disagrees with it.
    yield "probe-mirror-pin-url-no-catalog", hosted(b"{"), no_catalog, std[:2], True
    yield "probe-mirror-pin-url-modules-array", hosted(b'{"modules": []}'), no_catalog, std[:2], True
    yield "probe-mirror-pin-url-null-entry", hosted(bad_entry), no_catalog, std, True

    # Two versions: 1.0.0 is a mirror, and 1.1.0 is the author's own release
    # unless `url` or `pin` says otherwise.
    def second(pin, url=release(version="1.1.0"), **extra):
        def f(c):
            mirrored(**dict({"mirror_pin": pin}, **extra))(c)
            c["registry"]["modules/%s/metadata.json" % M] = metadata(V, "1.1.0")
            add_version(c, "1.1.0", url)
        return f

    ours, first = release(OWN, "1.1.0"), {"1.0.0": sha}
    elsewhere = "  FAIL fx_a@1.1.0: this version is not a mirror, so its url in source.json must be a release asset of the " \
        "module's own repository (repo in site/catalog.json)"
    yield "upstream-url", second(first, release("someone-else/fx_a", "1.1.0")), elsewhere, std
    yield "probe-upstream-url-good", second(first), None, std
    yield "probe-upstream-url-case", second(first, release("FX-Owner/Fx_A", "1.1.0")), None, std
    yield "probe-upstream-url-repo-case", second(first, repo="FX-Owner/Fx_A"), None, std
    yield "probe-upstream-url-same-owner", second(first, release("fx-owner/fx_a-fork", "1.1.0")), elsewhere, std
    for i, repo in enumerate([None, "", 7, "fx-owner", "fx-owner/fx_a/", "https://github.com/fx-owner/fx_a"]):
        yield "probe-upstream-url-repo-%d" % i, second(first, repo=repo), elsewhere, std
    # A module with no mirror at all: the same, once the catalogue names its
    # repository. Before that there is nothing to compare with.
    fork = lambda catalog: hosted(catalog, release("someone-else/fx_a"))
    yield "probe-upstream-url-no-pin", fork(catalog_entry()), elsewhere.replace("1.1.0", "1.0.0"), std
    yield "probe-upstream-url-no-pin-no-repo", fork(b'{"modules": {"fx_a": {}}}'), None, std
    yield "probe-upstream-url-no-entry", fork(b'{"modules": {}}'), None, std
    yield "probe-mirror-pin-second-hosted", second(first, ours), url.replace("1.0.0", "1.1.0"), std
    yield "probe-mirror-pin-both-hosted", second({"1.0.0": sha, "1.1.0": other}, ours), None, std
    yield "probe-mirror-pin-second-text", second({"1.0.0": sha, "1.1.0": "v1.1.0"}, ours), pin_form, std

    unmirrored = "  FAIL fx_a@1.0.0: mirror_patch in site/catalog.json names a version that is not a mirror"
    yield "mirror-patch-mirrored", put("site/catalog.json", catalog_entry(mirror_patch={"1.0.0": "x"})), unmirrored, std
    yield "probe-mirror-patch-left-out", mirrored(mirror_pin={"9.9.9": sha}, mirror_patch={"1.0.0": ""}), unmirrored, std
    yield "probe-mirror-patch-second-left-out", second(first, mirror_patch={"1.0.0": "", "1.1.0": ""}), unmirrored.replace("1.0.0", "1.1.0"), std
    yield "probe-mirror-patch-covered", mirrored(mirror_pin=first, mirror_patch={"1.0.0": " "}), None, std
    yield "probe-mirror-patch-form-not-mirrored", put("site/catalog.json", catalog_entry(mirror_patch="x")), patch_form, std
    yield "probe-mirror-patch-value-not-mirrored", put("site/catalog.json", catalog_entry(mirror_patch={"1.0.0": 7})), [unmirrored, patch_form], std

    # author_approval links where the upstream author agreed to the listing,
    # on a mirror or not: one GitHub issue, pull request or comment, in a
    # repository of the upstream owner.
    comment = "https://github.com/fx-owner/fx_a/issues/5#issuecomment-7968603737"

    def approved(url=comment, **extra):
        e = {"mirror": True, "mirror_pin": "0" * 40, "repo": "fx-owner/fx_a", "author_approval": url}
        e.update(extra)
        return hosted(catalog_entry(**e))

    def own_release(url=comment, **extra):
        e = {"repo": "fx-owner/fx_a", "author_approval": url}
        e.update(extra)
        return put("site/catalog.json", catalog_entry(**e))

    link = "  FAIL fx_a: author_approval in site/catalog.json must be the https link to one GitHub issue, " \
        "pull request or comment, github.com/<owner>/<repo>/issues/<n> (or pull/<n>), optionally with #issuecomment-<id>"
    owner = "  FAIL fx_a: author_approval in site/catalog.json links outside the upstream owner's repositories (the owner in repo)"
    yield "probe-author-approval-good", approved(), None, std
    yield "probe-author-approval-pull", approved("https://github.com/fx-owner/other.repo/pull/12#issuecomment-1"), None, std
    yield "probe-author-approval-not-mirror", own_release(), None, std
    yield "probe-author-approval-mirror-false", own_release(mirror=False), None, std
    yield "probe-author-approval-bare-issue", own_release("https://github.com/fx-owner/fx_a/issues/312"), None, std
    yield "probe-author-approval-bare-pull", approved("https://github.com/fx-owner/fx_a/pull/7"), None, std
    yield "author-approval-owner", approved("https://github.com/someone-else/fx_a/issues/5#issuecomment-7968603737"), owner, std
    yield "probe-author-approval-owner-bare", own_release("https://github.com/someone-else/fx_a/issues/5"), owner, std
    yield "probe-author-approval-owner-case", approved("https://github.com/FX-owner/fx_a/issues/5#issuecomment-7968603737"), owner, std
    yield "probe-author-approval-no-repo", approved(repo=7), owner, std
    yield "author-approval-link", approved("http://github.com/fx-owner/fx_a/issues/5#issuecomment-7968603737"), link, std
    for i, bad in enumerate([
            "https://github.com/fx-owner/fx_a/issues/5/",
            "https://github.com/fx-owner/fx_a/issues/5/files",
            "https://github.com/fx-owner/fx_a/pull/5/commits/abc",
            "https://github.com/fx-owner/fx_a/issues/5#",
            "https://github.com/fx-owner/fx_a/issues/5#top",
            "https://github.com/fx-owner/fx_a/pull/5#discussion_r7968603737",
            "https://github.com/fx-owner/fx_a/pull/5#pullrequestreview-1",
            "https://github.com/fx-owner/fx_a/issues/5?x=1",
            "https://github.com/fx-owner/fx_a/issues/",
            "https://github.com/fx-owner/fx_a/issues",
            "https://github.com/fx-owner/fx_a/issues/5#issuecomment-",
            "https://github.com/fx-owner/fx_a/issues/5#issuecomment-79x",
            "https://github.com/fx-owner/fx_a/issues/5#issuecomment-7968603737/",
            "https://github.com/fx-owner/fx_a/discussions/5#issuecomment-7968603737",
            "https://github.com/fx-owner/fx_a/discussions/5",
            "https://github.com/fx-owner/../issues/5#issuecomment-7968603737",
            "https://github.com/fx-owner/../issues/5",
            "https://github.com/fx-owner//issues/5#issuecomment-7968603737",
            "https://github.com/fx-owner/fx_a/issues/#issuecomment-7968603737",
            "https://github.com.evil.example/fx-owner/fx_a/issues/5#issuecomment-1",
            "https://github.com.evil.example/fx-owner/fx_a/issues/5",
            "https://github.com/fx-owner/fx_a/issues/5#issuecomment-1\u00a0",
            "https://github.com/fx-owner/fx_a/issues/5\u00a0",
            ""]):
        yield "probe-author-approval-link-%d" % i, approved(bad), link, std
    yield "probe-author-approval-link-not-mirror", own_release("https://github.com/fx-owner/fx_a/issues/5#top"), link, std
    yield "probe-author-approval-not-text", approved(["https://github.com/fx-owner/fx_a/issues/5#issuecomment-1"]), link, std
    yield "probe-author-approval-both", own_release("ftp://x", mirror="yes"), link, std

    # Probes for the differential (tools/ci/differential.py): inputs where
    # Python's own json, gzip or os.walk would answer differently from
    # coilson, rattle_gzip or read_dir. They pin down the Rattle behaviour.
    yield "probe-url-nul", lambda c: c["registry"].__setitem__(
        ENTRY + "source.json", source(c["artifacts"][ART], url="https://example.invalid/a\0b.tar.gz")), url_form, std
    yield "probe-bom", lambda c: c["registry"].__setitem__(ENTRY + "source.json", b"\xef\xbb\xbf" + source(c["artifacts"][ART])), \
        "  FAIL fx_a@1.0.0: source.json is not valid JSON, or lacks url or integrity", std
    yield "probe-lone-surrogate", put("modules/%s/metadata.json" % M, b'{"versions": ["1.0.0"], "note": "\\ud800"}'), \
        "  FAIL fx_a: metadata.json must be valid JSON with a versions array of strings", std
    # Names from the registry's files stay on their line of the report.
    yield "probe-bidi-marks", put("modules/%s/metadata.json" % M, json.dumps(
        {"versions": ["1.0.0", "v\u061c\u200e\u200f"]}).encode()), \
        "  FAIL fx_a@v%D8%9C%E2%80%8E%E2%80%8F: listed in metadata.json but has no directory", std
    yield "probe-line-ends", put("modules/%s/metadata.json" % M, json.dumps(
        {"versions": ["1.0.0", "9\n  ok   fx_a@9: fine", "8\u2028x"]}).encode()), \
        ["  FAIL fx_a@9%0A%20%20ok%20%20%20fx_a%409%3A%20fine: listed in metadata.json but has no directory",
         "  FAIL fx_a@8%E2%80%A8x: listed in metadata.json but has no directory"], std
    yield "probe-label-separators", put("modules/%s/metadata.json" % M, json.dumps(
        {"versions": ["1.0.0", "9 tar-link:x"]}).encode()), \
        "  FAIL fx_a@9%20tar-link%3Ax: listed in metadata.json but has no directory", std
    yield "probe-control-characters", put(ENTRY + "MODULE.bazel", b'module(\n    name = "fx_b\x1b[2K\r\xff",\n    version = "1.0.0",\n)\n'), \
        '  FAIL fx_a@1.0.0: MODULE.bazel declares name "fx_b%1B[2K%0D%FF", expected "fx_a"', std
    yield "probe-duplicate-keys", lambda c: c["registry"].__setitem__(
        ENTRY + "source.json", source(c["artifacts"][ART]).replace(b"{", b'{"integrity": "sha256:wrong",', 1)), members, std
    # Only ASCII letters and digits are counted, by both copies alike: twelve bytes of two accented letters are none.
    yield "probe-reason-bytes", put("security/allowlist.json", json.dumps(
        {"entries": [{"module": "fx_a", "version": "1.0.0", "finding": "cap-net", "reason": "\u00e9" * 12}]}).encode()), \
        "  FAIL allowlist: 1 entr(y/ies) lack module, version, finding or a reason with ten letters (a to z) or digits or more", std
    yield "probe-symlinked-module", lambda c: c["links"].append(("modules/fx_b", "fx_a")), None, std
    # module_decl reads the first `name` inside module(...), so a repo_name
    # before name is misread. It fails closed (the entry is rejected).
    yield "probe-repo-name-first", put(ENTRY + "MODULE.bazel", b'module(\n    repo_name = "other",\n    name = "fx_a",\n    version = "1.0.0",\n)\n'), \
        '  FAIL fx_a@1.0.0: MODULE.bazel declares name "other", expected "fx_a"', std


def write_tree(root, files):
    os.makedirs(root, exist_ok=True)
    for rel, data in files.items():
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data)


def filesystem(out):
    """Probe the output volume, which may differ from the system temp directory."""
    with tempfile.TemporaryDirectory(dir=out) as probe:
        directory = Path(probe)
        (directory / "source.json").touch()
        case_sensitive = not (directory / "Source.json").exists()
        try:
            (directory / "name\udcff").touch()
        except UnicodeEncodeError:
            return case_sensitive, False
        except OSError as exc:
            if exc.errno not in (errno.EILSEQ, errno.EINVAL):
                raise
            return case_sensitive, False
        return case_sensitive, True


def main(out):
    os.makedirs(out, exist_ok=True)
    if os.listdir(out):
        sys.exit("Choose a new or empty fixture directory")
    case_sensitive, raw_names = filesystem(out)
    index = []
    for name, mutate, expect, args, *only in cases(case_sensitive=case_sensitive, raw_names=raw_names):
        c = base()
        mutate(c)
        d = os.path.join(out, name)
        os.mkdir(d)  # Duplicate fixture names must fail before writing any files.
        write_tree(os.path.join(d, "registry"), c["registry"])
        write_tree(os.path.join(d, "artifacts"), c["artifacts"])
        write_tree(os.path.join(d, "upstream"), c["upstream"])
        for link, target in c["links"]:
            os.symlink(target, os.path.join(d, "registry", link))
        expect = [] if expect is None else [expect] if isinstance(expect, str) else expect
        index.append({"name": name, "expect": expect, "args": args, "pass": not expect, "only": bool(only)})
    with open(os.path.join(out, "cases.json"), "w") as f:
        json.dump(index, f, indent=2)
    print("wrote %d cases to %s" % (len(index), out))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__)
        sys.exit(2)
    main(sys.argv[1])
