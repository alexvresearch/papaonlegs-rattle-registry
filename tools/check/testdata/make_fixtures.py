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
import gzip
import hashlib
import io
import json
import os
import shutil
import sys
import tarfile

M, V = "fx_a", "1.0.0"
PREFIX = "%s-%s" % (M, V)
ART = PREFIX + ".tar.gz"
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


def source(art, prefix=PREFIX, **over):
    s = {"integrity": integrity(art), "url": "https://example.invalid/releases/" + ART, "strip_prefix": prefix}
    s.update(over)
    return (json.dumps({k: v for k, v in s.items() if v is not None}, indent=4) + "\n").encode()


def base():
    files = {"MODULE.bazel": module_bazel().decode(), "BUILD.bazel": BUILD, "src/lib.rt": LIB}
    tar = tar_bytes(PREFIX, {k: v.encode() for k, v in files.items()})
    art = gz(tar)
    reg = {
        "bazel_registry.json": b"{}\n",
        "security/allowlist.json": b'{"bcr_modules": [], "entries": []}\n',
        "site/catalog.json": json.dumps({"modules": {M: {"proof": "#![total]"}}}).encode(),
        "modules/%s/metadata.json" % M: json.dumps({"homepage": "https://example.invalid", "versions": [V]}).encode(),
        "modules/%s/%s/MODULE.bazel" % (M, V): module_bazel(),
        "modules/%s/%s/source.json" % (M, V): source(art),
    }
    upstream = {M + "@" + V + ".tar": tar_bytes("upstream", {k: v.encode() for k, v in files.items()}),
                M + "@" + V + ".prefix": b"upstream\n"}
    return {"registry": reg, "artifacts": {ART: art}, "upstream": upstream, "tar": tar, "files": files, "links": []}


ENTRY = "modules/%s/%s/" % (M, V)


def cases():
    """(check id, mutate(case) -> None, expected line, args)."""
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
    yield "allowlist-shape", put("security/allowlist.json", b"[]"), "  FAIL allowlist: security/allowlist.json is not an object with an entries array", std
    yield "allowlist-entry", put("security/allowlist.json", b'{"entries": [{"module": "fx_a", "version": "1.0.0", "finding": "cap-net", "reason": "   short   "}]}'), \
        "  FAIL allowlist: 1 entr(y/ies) lack module, version, finding or a reason of ten or more bytes", std
    yield "allowlist-bcr", put("security/allowlist.json", b'{"bcr_modules": ["rules_cc", 7], "entries": []}'), \
        "  FAIL allowlist: 0 entr(y/ies) lack module, version, finding or a reason of ten or more bytes; bcr_modules is not a list of strings", std
    def no_modules(c):
        for k in [k for k in c["registry"] if k.startswith("modules/")]:
            del c["registry"][k]
        c["registry"]["modules/.keep"] = b""

    yield "modules-present", no_modules, "  FAIL registry: modules/ has no module directories", std
    yield "metadata-present", drop("modules/%s/metadata.json" % M), "  FAIL fx_a: missing metadata.json", std
    yield "metadata-versions", put("modules/%s/metadata.json" % M, b'{"versions": "1.0.0"}'), \
        "  FAIL fx_a: metadata.json is not valid JSON, or has no versions array", std
    yield "metadata-json", put("modules/%s/metadata.json" % M, b'{"versions": ["1.0.0"], "weight": NaN}'), \
        "  FAIL fx_a: metadata.json is not valid JSON, or has no versions array", std
    yield "listed-has-directory", put("modules/%s/metadata.json" % M, b'{"versions": ["1.0.0", "2.0.0"]}'), \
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
    # The name a bazel_dep gives must not count: only the module(...) call does.
    yield "declares-name", put(ENTRY + "MODULE.bazel", b'module(\n    version = "1.0.0",\n)\n\nbazel_dep(name = "fx_a", version = "1.0.0")\n'), \
        "  FAIL fx_a@1.0.0: MODULE.bazel declares no name", std
    yield "name-matches", put(ENTRY + "MODULE.bazel", b'module(\n    name = "fx_b",\n    version = "1.0.0",\n)\n\nbazel_dep(name = "fx_a", version = "1.0.0")\n'), \
        '  FAIL fx_a@1.0.0: MODULE.bazel declares name "fx_b", expected "fx_a"', std
    yield "declares-version", put(ENTRY + "MODULE.bazel", b'module(\n    name = "fx_a",\n)\n\nbazel_dep(name = "rattle", version = "1.0.0")\n'), \
        "  FAIL fx_a@1.0.0: MODULE.bazel declares no version", std
    yield "version-matches", put(ENTRY + "MODULE.bazel", module_bazel(version="9.9.9")), \
        '  FAIL fx_a@1.0.0: MODULE.bazel declares version "9.9.9", expected "1.0.0"', std
    yield "version-listed", put("modules/%s/metadata.json" % M, b'{"versions": []}'), \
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
    yield "provenance", tag_differs, "  unacknowledged fx_a@1.0.0 provenance-differs:src/lib.rt", std
    yield "provenance-available", lambda c: c["upstream"].clear(), "  unacknowledged fx_a@1.0.0 provenance-unavailable", std

    # An unparseable catalogue would silently skip every claim check.
    yield "catalog-parses", put("site/catalog.json", b'{"modules": {"fx_a": {"proof": "#![total]"}}, "weight": NaN}'), \
        "  FAIL catalog: site/catalog.json is missing, not valid JSON, or has no modules object", std
    yield "probe-catalog-bom", lambda c: c["registry"].__setitem__("site/catalog.json", b"\xef\xbb\xbf" + c["registry"]["site/catalog.json"]), \
        "  FAIL catalog: site/catalog.json is missing, not valid JSON, or has no modules object", std
    yield "probe-catalog-missing", drop("site/catalog.json"), \
        "  FAIL catalog: site/catalog.json is missing, not valid JSON, or has no modules object", std

    # mirror_patch is an object from published version to text. The old
    # one-string form is refused, and so is a key no version has.
    def catalog_entry(**extra):
        e = {"proof": "#![total]"}
        e.update(extra)
        return json.dumps({"modules": {M: e}}).encode()

    yield "mirror-patch-form", put("site/catalog.json", catalog_entry(mirror_patch="A string for the whole module.")), \
        "  FAIL fx_a: mirror_patch in site/catalog.json must be an object from version to text, one entry per modified version", std
    yield "mirror-patch-version", put("site/catalog.json", catalog_entry(mirror_patch={"1.0.0": "", "9.9.9": "x", "8.0": "y"})), \
        ["  FAIL fx_a@9.9.9: mirror_patch in site/catalog.json names a version metadata.json does not list",
         "  FAIL fx_a@8.0: mirror_patch in site/catalog.json names a version metadata.json does not list"], std
    yield "probe-mirror-patch-value", put("site/catalog.json", b'{"modules": {"fx_a": {"mirror_patch": {"1.0.0": 7, "1.0.0": "ok"}}}}'), \
        None, std
    yield "probe-mirror-patch-not-text", put("site/catalog.json", catalog_entry(mirror_patch={"1.0.0": ["x"]})), \
        "  FAIL fx_a: mirror_patch in site/catalog.json must be an object from version to text, one entry per modified version", std

    # author_approval links where the upstream author agreed to the listing,
    # on a mirror or not: one GitHub issue, pull request or comment, in a
    # repository of the upstream owner.
    comment = "https://github.com/fx-owner/fx_a/issues/5#issuecomment-7968603737"

    def approved(url=comment, **extra):
        e = {"mirror": True, "mirror_pin": "0" * 40, "repo": "fx-owner/fx_a", "author_approval": url}
        e.update(extra)
        return put("site/catalog.json", catalog_entry(**e))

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
    yield "probe-author-approval-mirror-false", approved(mirror=False), None, std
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
        ENTRY + "source.json", source(c["artifacts"][ART], url="https://example.invalid/a\0b.tar.gz")), \
        "  FAIL fx_a@1.0.0: artifact is not in the cache, so its integrity could not be checked", std
    yield "probe-bom", lambda c: c["registry"].__setitem__(ENTRY + "source.json", b"\xef\xbb\xbf" + source(c["artifacts"][ART])), \
        "  FAIL fx_a@1.0.0: source.json is not valid JSON, or lacks url or integrity", std
    yield "probe-lone-surrogate", put("modules/%s/metadata.json" % M, b'{"versions": ["1.0.0"], "note": "\\ud800"}'), \
        "  FAIL fx_a: metadata.json is not valid JSON, or has no versions array", std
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
        ENTRY + "source.json", source(c["artifacts"][ART]).replace(b"{", b'{"integrity": "sha256:wrong",', 1)), None, std
    yield "probe-reason-bytes", put("security/allowlist.json", json.dumps(
        {"entries": [{"module": "fx_a", "version": "1.0.0", "finding": "cap-net", "reason": "\u00e9" * 6}]}).encode()), None, std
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


def main(out):
    shutil.rmtree(out, ignore_errors=True)
    os.makedirs(out)
    index = []
    for name, mutate, expect, args in cases():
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
        index.append({"name": name, "expect": expect, "args": args, "pass": not expect})
    with open(os.path.join(out, "cases.json"), "w") as f:
        json.dump(index, f, indent=2)
    print("wrote %d cases to %s" % (len(index), out))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__)
        sys.exit(2)
    main(sys.argv[1])
