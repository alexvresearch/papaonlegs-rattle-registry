#!/usr/bin/env python3
"""Toolchain-free subset of the registry's malicious-code scan.

THE AUTHORITATIVE SCANNER IS tools/scan, WRITTEN IN RATTLE. This script exists
only because a hosted GitHub runner cannot build Rattle (bootstrapping takes
hours) and this public repository deliberately has no self-hosted runner. It
runs on every pull request and covers, on every artifact:

  1. build-time code execution in MODULE.bazel / BUILD / .bzl / .bazelrc
  2. the capability greps (fs, net, process, env, os, io, unsafe, dialect),
     the proof-mark claims in site/catalog.json, and the version-to-version
     capability diff
  3. proof escape hatches (axioms, unproved modules, proved = False, FFI)
  5. tarball hygiene (prefix, paths, links, special files, modes, binaries,
     size, blobs, minified lines)
  6. text tricks (bidi controls, zero-width characters, mixed-script words)

It does NOT check provenance against upstream (item 7); only tools/scan does.

The rules are kept byte-for-byte in step with tools/scan/src/lib.rt: both read
the archive with the same minimal ustar walk, strip comments with the same
state machine, and print the same finding ids, so the two outputs can be
diffed. If they disagree, the Rattle tool is right and this script has a bug.
Standard library only, Python 3.8+, no network.

    python3 -I tools/ci/scan.py <registry-root> --artifacts <dir>
        [--capabilities-out FILE] [--check-capabilities FILE]
        [--allowlist FILE] [--catalog FILE]
        [--fixture <module> <version> <prefix> <tar.gz>]...
"""

import gzip
import json
import os
import sys

# ---------------------------------------------------------------------------
# Constants shared with tools/scan (keep in step)
# ---------------------------------------------------------------------------

LARGE_FILE = 1048576  # bytes
OCTAL_CAP = 1099511627776
BLOB_RUN = 256  # bytes of base64/hex with no break
MINIFIED_LINE = 1000  # bytes in one line of a code file

CAP_ORDER = ["dialect", "unsafe", "fs", "net", "process", "env", "os", "io"]
IO_CAPS = {"fs", "net", "process", "env", "os", "io"}

TRUSTED_REGISTRIES = [
    "https://raw.githubusercontent.com/papaonlegs/rattle-registry/main",
    "https://rattle.onle.gs",
    "https://rattle-registry-261221.web.app",
    "https://bcr.bazel.build",
]

DANGEROUS_FLAGS = [
    "action_env", "host_action_env", "repo_env", "test_env", "run_under",
    "workspace_status_command", "override_module", "override_repository",
    "credential_helper", "downloader_config", "experimental_downloader_config",
    "distdir", "script_path",
]
DANGEROUS_FLAG_PREFIXES = ["remote", "bes_", "experimental_remote"]

# Starlark calls that run or fetch something at build time.
BUILD_CALLS = [
    ("genrule", "build-genrule"),
    ("sh_binary", "build-sh"),
    ("sh_test", "build-sh"),
    ("sh_library", "build-sh"),
    ("run_shell", "build-run-shell"),
    ("actions.run", "build-actions-run"),
    ("execute", "build-execute"),
    ("repository_rule", "build-repository-rule"),
    ("module_extension", "build-module-extension"),
    ("use_extension", "build-extension-use"),
    ("use_repo_rule", "build-extension-use"),
    ("download", "build-download"),
    ("download_and_extract", "build-download"),
    ("local_path_override", "build-local-path"),
    ("local_repository", "build-local-path"),
    ("new_local_repository", "build-local-path"),
    ("git_override", "build-remote-source"),
    ("archive_override", "build-remote-source"),
    ("http_archive", "build-remote-source"),
    ("http_file", "build-remote-source"),
    ("git_repository", "build-remote-source"),
    ("register_toolchains", "build-register-toolchains"),
    ("register_execution_platforms", "build-register-toolchains"),
    ("rattle_logic", "hatch-logic"),
]

FFI_PROCESS = [b"posix_spawn", b"posix_spawnp", b"fork", b"vfork", b"execve", b"execv", b"execvp", b"system", b"popen", b"kill"]
FFI_NET = [b"socket", b"connect", b"bind", b"accept", b"sendto", b"recvfrom"]
FFI_FS = [b"open", b"openat", b"creat", b"unlink", b"unlinkat", b"rename", b"renameat", b"mkdir", b"rmdir"]

BINARY_EXTS = [".so", ".a", ".o", ".dylib", ".dll", ".exe", ".jar", ".whl",
               ".zip", ".class", ".pyc", ".tar", ".tgz", ".gz", ".xz", ".bz2",
               ".7z", ".wasm"]
CODE_EXTS = [".rt", ".rs", ".bzl", ".py", ".sh", ".js", ".antt"]
SKIP_DIRS = {"tests", "test", "testdata", "examples", "benches"}


# ---------------------------------------------------------------------------
# Archive walk
# ---------------------------------------------------------------------------

def octal(b):
    v = 0
    seen = False
    for c in b:
        if c == 0 or c == 32:
            break
        if c < 48 or c > 55:
            return None
        if v >= OCTAL_CAP:
            return None
        v = v * 8 + (c - 48)
        seen = True
    return v if seen else 0


def cstr(b):
    i = b.find(b"\0")
    return b if i < 0 else b[:i]


def checksum_ok(h):
    want = octal(h[148:156])
    if want is None:
        return False
    uns = 0
    sig = 0
    for i, c in enumerate(h):
        if 148 <= i < 156:
            c = 32
        uns += c
        sig += c - 256 if c >= 128 else c
    return want == uns or want == sig


def pax_records(data):
    """PAX records `<len> <key>=<value>\n`; strict decimal lengths."""
    out = {}
    at_ = 0
    while at_ < len(data):
        record = data[at_:]
        sp = record.find(b" ")
        if sp < 0:
            break
        digits = record[:sp]
        if not digits or any(c < 48 or c > 57 for c in digits) or len(digits) > 9:
            break
        n = int(digits)
        if n == 0 or n > len(data) - at_ or sp + 1 >= n:
            break
        body = record[sp + 1:n - 1]
        eq = body.find(b"=")
        if eq > 0:
            out[body[:eq]] = body[eq + 1:]
        at_ += n
    return out


def walk(tar):
    """Return (members, problems). Each member is a dict."""
    members = []
    problems = []
    at = 0
    pname = None
    plink = None
    while at + 512 <= len(tar):
        h = tar[at:at + 512]
        if h == b"\0" * 512:
            rest = tar[at:]
            if rest.count(0) != len(rest):
                problems.append("tar-trailing")
            return members, problems
        if not checksum_ok(h):
            problems.append("tar-bad-header")
            return members, problems
        kind = h[156]
        size = octal(h[124:136])
        mode = octal(h[100:108])
        if size is None or mode is None:
            problems.append("tar-bad-header")
            return members, problems
        start = at + 512
        run = (size + 511) // 512 * 512
        if run > len(tar) - start:
            problems.append("tar-bad-header")
            return members, problems
        data = tar[start:start + size]
        if kind == ord("x"):
            recs = pax_records(data)
            if b"path" in recs:
                pname = recs[b"path"]
            if b"linkpath" in recs:
                plink = recs[b"linkpath"]
        elif kind == ord("g"):
            pass
        elif kind == ord("L"):
            pname = cstr(data)
        elif kind == ord("K"):
            plink = cstr(data)
        else:
            name = cstr(h[0:100])
            if h[257:262] == b"ustar":
                pre = cstr(h[345:500])
                if pre:
                    name = pre + b"/" + name
            if pname is not None:
                name = pname
            link = cstr(h[157:257])
            if plink is not None:
                link = plink
            members.append({"name": name, "kind": kind, "mode": mode,
                            "link": link, "data": data})
            pname = None
            plink = None
        at = start + run
    if at < len(tar):
        problems.append("tar-trailing")
    return members, problems


# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

def contained(path):
    """No absolute path and no '..' segment."""
    if not path or path[:1] == b"/":
        return False
    return b".." not in path.split(b"/")


def seg_kind(seg):
    """0: empty or `.`; 1: `..` (up); 2: a name (down)."""
    if seg in (b"", b"."):
        return 0
    return 1 if seg == b".." else 2


def resolves_inside(base_dir, target):
    """Walking the segments of `base_dir` and then `target` from the root,
    the depth never goes above the root. An empty or absolute target fails."""
    if not target or target[:1] == b"/":
        return False
    depth = 0
    for k in [seg_kind(x) for x in base_dir.split(b"/")] + [seg_kind(x) for x in target.split(b"/")]:
        if k == 1:
            if depth == 0:
                return False
            depth -= 1
        elif k == 2:
            depth += 1
    return True


def dirname(rel):
    i = rel.rfind(b"/")
    return b"" if i < 0 else rel[:i]


def basename(rel):
    i = rel.rfind(b"/")
    return rel if i < 0 else rel[i + 1:]


def shipped(rel):
    return not any(seg in SKIP_DIRS for seg in rel.decode("utf-8", "replace").split("/")[:-1])


# ---------------------------------------------------------------------------
# Comment stripping (same state machine as tools/scan)
# ---------------------------------------------------------------------------

def is_ident(c):
    return (48 <= c <= 57) or (65 <= c <= 90) or (97 <= c <= 122) or c == 95 or c >= 128


CODE, LINE, BLOCK, STR, RAWOPEN, RAW, RAWCLOSE, CHARESC, TRIPLE = range(9)


def at(s, i):
    return s[i] if 0 <= i < len(s) else 0


def utf8_len(lead):
    if lead >= 240:
        return 4
    if lead >= 224:
        return 3
    if lead >= 192:
        return 2
    return 1


def strip_rust(text):
    """Remove // and nested /* */ comments, and the contents of string and
    char literals, one byte at a time. A literal survives as "" or ''."""
    out = bytearray()
    mode = CODE
    depth = hashes = seen = 0
    i = 0
    n = len(text)
    while i < n:
        c = at(text, i)
        d = at(text, i + 1)
        adv = 1
        if mode == CODE:
            if c == 47 and d == 47:
                mode = LINE
                adv = 2
            elif c == 47 and d == 42:
                mode = BLOCK
                depth = 1
                adv = 2
            elif c == 34:
                out += b'""'
                mode = STR
            elif c == 114 and (d == 34 or d == 35) and (
                    i == 0 or not is_ident(at(text, i - 1)) or at(text, i - 1) == 98):
                mode = RAWOPEN
                hashes = 0
            elif c == 39:
                if d == 92:
                    mode = CHARESC
                    seen = 0
                    adv = 2
                elif i + 1 < n:
                    ln = utf8_len(d)
                    if at(text, i + 1 + ln) == 39 and i + 1 + ln < n:
                        out += b"''"
                        adv = 2 + ln
                    else:
                        out.append(c)
                else:
                    out.append(c)
            else:
                out.append(c)
        elif mode == LINE:
            if c == 10:
                out.append(10)
                mode = CODE
        elif mode == BLOCK:
            if c == 47 and d == 42:
                depth += 1
                adv = 2
            elif c == 42 and d == 47:
                depth = depth - 1 if depth > 0 else 0
                adv = 2
                if depth == 0:
                    mode = CODE
            elif c == 10:
                out.append(10)
        elif mode == STR:
            if c == 92:
                adv = 2
            elif c == 34:
                mode = CODE
        elif mode == RAWOPEN:
            if c == 35:
                hashes += 1
            elif c == 34:
                out += b'""'
                mode = RAW
            else:
                out.append(c)
                mode = CODE
        elif mode == RAW:
            if c == 34:
                if hashes == 0:
                    mode = CODE
                else:
                    mode = RAWCLOSE
                    seen = 0
        elif mode == RAWCLOSE:
            if c == 35:
                seen += 1
                if seen >= hashes:
                    mode = CODE
            elif c == 34:
                seen = 0
            else:
                mode = RAW
        elif mode == CHARESC:
            if c == 39:
                out += b"''"
                mode = CODE
            elif seen >= 10:
                mode = CODE
            else:
                seen += 1
        i = i + adv if adv <= n - i else n
    return bytes(out)


def strip_hash_comments(text):
    """Starlark and .bazelrc: drop `#` comments, keep strings intact."""
    out = bytearray()
    mode = CODE
    quote = 0
    i = 0
    n = len(text)
    while i < n:
        c = at(text, i)
        d = at(text, i + 1)
        e = at(text, i + 2)
        adv = 1
        if mode == CODE:
            if c == 35:
                mode = LINE
            elif c == 34 or c == 39:
                quote = c
                if d == c and e == c:
                    mode = TRIPLE
                    out += bytes([c, c, c])
                    adv = 3
                else:
                    mode = STR
                    out.append(c)
            else:
                out.append(c)
        elif mode == LINE:
            if c == 10:
                out.append(10)
                mode = CODE
        elif mode == STR:
            out.append(c)
            if c == 92:
                if i + 1 < n:
                    out.append(d)
                adv = 2
            elif c == quote:
                mode = CODE
        else:
            if c == 92:
                out.append(c)
                if i + 1 < n:
                    out.append(d)
                adv = 2
            elif c == quote and d == quote and e == quote:
                out += bytes([c, c, c])
                adv = 3
                mode = CODE
            else:
                out.append(c)
        i = i + adv if adv <= n - i else n
    return bytes(out)


def strip_antt(text):
    """AnTT: `--` line comments and nested `{- -}` block comments."""
    out = bytearray()
    mode = CODE
    depth = 0
    i = 0
    n = len(text)
    while i < n:
        c = at(text, i)
        d = at(text, i + 1)
        adv = 1
        if mode == CODE:
            if c == 123 and d == 45:
                mode = BLOCK
                depth = 1
                adv = 2
            elif c == 45 and d == 45:
                mode = LINE
                adv = 2
            else:
                out.append(c)
        elif mode == LINE:
            if c == 10:
                out.append(10)
                mode = CODE
        else:
            if c == 123 and d == 45:
                depth += 1
                adv = 2
            elif c == 45 and d == 125:
                depth = depth - 1 if depth > 0 else 0
                adv = 2
                if depth == 0:
                    mode = CODE
            elif c == 10:
                out.append(10)
        i = i + adv if adv <= n - i else n
    return bytes(out)


def squeeze(text):
    return bytes(c for c in text if c not in (32, 9, 10, 13))


def words(text):
    out = []
    cur = bytearray()
    for c in text:
        if is_ident(c):
            cur.append(c)
        else:
            if cur:
                out.append(bytes(cur))
                cur = bytearray()
    if cur:
        out.append(bytes(cur))
    return out


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------

def is_text(data):
    if b"\0" in data:
        return False
    try:
        data.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


def binary_kind(rel, data):
    if data[:4] == b"\x7fELF":
        return True
    if data[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe",
                    b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return True
    if data[:8] == b"!<arch>\n":
        return True
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        return True
    if data[:2] == b"\x1f\x8b":
        return True
    if data[:6] in (b"\xfd7zXZ\x00", b"7z\xbc\xaf\x27\x1c"):
        return True
    if data[:4] == b"\x00asm":
        return True
    if not is_text(data) and (data[:2] == b"MZ" or data[:3] == b"BZh"):
        return True
    low = rel.lower()
    return any(low.endswith(e.encode()) for e in BINARY_EXTS)


def is_code(rel):
    b = basename(rel)
    if b in (b"BUILD", b"BUILD.bazel", b"MODULE.bazel", b"WORKSPACE",
             b"WORKSPACE.bazel") or b.endswith(b"bazelrc"):
        return True
    return any(b.endswith(e.encode()) for e in CODE_EXTS)


def is_starlark(rel):
    b = basename(rel)
    return b in (b"BUILD", b"BUILD.bazel", b"MODULE.bazel", b"WORKSPACE",
                 b"WORKSPACE.bazel") or b.endswith(b".bzl")


def is_bazelrc(rel):
    return basename(rel).endswith(b"bazelrc")


def text_tricks(data):
    found = set()
    n = len(data)
    for i in range(n):
        if data[i] == 0xE2 and i + 2 < n:
            a, b = data[i + 1], data[i + 2]
            if a == 0x80 and 0xAA <= b <= 0xAE:
                found.add("text-bidi")
            if a == 0x81 and 0xA6 <= b <= 0xA9:
                found.add("text-bidi")
            if a == 0x80 and 0x8B <= b <= 0x8D:
                found.add("text-zero-width")
            if a == 0x81 and b == 0xA0:
                found.add("text-zero-width")
        if data[i] == 0xEF and i > 0 and i + 2 < n and data[i + 1] == 0xBB and data[i + 2] == 0xBF:
            found.add("text-zero-width")
    # Mixed-script words: ASCII letters together with Cyrillic or Greek letters.
    for w in words(data):
        ascii_letter = any((65 <= c <= 90) or (97 <= c <= 122) for c in w)
        if not ascii_letter:
            continue
        j = 0
        while j < len(w):
            c = w[j]
            if 0xD0 <= c <= 0xD3:  # U+0400..U+04FF Cyrillic
                found.add("text-mixed-script")
                break
            if (c == 0xCD and j + 1 < len(w) and w[j + 1] >= 0xB0) or c == 0xCE or c == 0xCF:
                found.add("text-mixed-script")  # U+0370..U+03FF Greek
                break
            j += 1
    return found


def blob(data):
    b64 = 0
    hexr = 0
    up = lo = dg = False
    for c in data:
        is_hex = (48 <= c <= 57) or (65 <= c <= 70) or (97 <= c <= 102)
        is_b64 = (48 <= c <= 57) or (65 <= c <= 90) or (97 <= c <= 122) or c in (43, 47, 61)
        if is_hex:
            hexr += 1
            if hexr >= BLOB_RUN:
                return True
        else:
            hexr = 0
        if is_b64:
            b64 += 1
            up = up or 65 <= c <= 90
            lo = lo or 97 <= c <= 122
            dg = dg or 48 <= c <= 57
            if b64 >= BLOB_RUN and up and lo and dg:
                return True
        else:
            b64 = 0
            up = lo = dg = False
    return False


def minified(data):
    run = 0
    for c in data:
        if c == 10:
            run = 0
        else:
            run += 1
            if run > MINIFIED_LINE:
                return True
    return False


def occurs_after(sq, needle, rule):
    """Some occurrence of `needle` whose previous byte is not an identifier
    byte (rule 0) or is a `.` (rule 1)."""
    at_ = sq.find(needle)
    while at_ >= 0:
        prev = sq[at_ - 1] if at_ > 0 else 32
        if rule == 0 and not is_ident(prev):
            return True
        if rule == 1 and prev == 46:
            return True
        at_ = sq.find(needle, at_ + 1)
    return False


METHODS = ("execute", "download", "download_and_extract", "run_shell")


def find_calls(stripped):
    """The rule ids of build-time calls in comment-stripped Starlark."""
    found = set()
    sq = squeeze(stripped)
    for name, rule in BUILD_CALLS:
        if occurs_after(sq, name.encode() + b"(", 1 if name in METHODS else 0):
            found.add(rule)
    if occurs_after(sq, b"cc_deps=", 0):
        found.add("build-cc-deps")
    return found


def at_byte(s, i):
    return s[i] if 0 <= i < len(s) else 0


def list_value(sq, key):
    """For `key=[...]` in squeezed text: True if some such list is non-empty."""
    needle = key + b"=["
    at = sq.find(needle)
    while at >= 0:
        prev = sq[at - 1] if at > 0 else 32
        if not is_ident(prev):
            if at_byte(sq, at + len(needle)) != 93:
                return True
        at = sq.find(needle, at + 1)
    return False


def flag_false(sq, key):
    return occurs_after(sq, key + b"=False", 0)


def bazel_deps(sq):
    out = []
    needle = b'bazel_dep(name="'
    at = sq.find(needle)
    while at >= 0:
        prev = sq[at - 1] if at > 0 else 32
        end = sq.find(b'"', at + len(needle))
        if end < 0:
            break
        if not is_ident(prev):
            out.append(sq[at + len(needle):end])
        at = sq.find(needle, end)
    return out


def bazelrc_findings(stripped):
    found = set()
    for tok in stripped.replace(b"\t", b" ").replace(b"\r", b" ").replace(b"\n", b" ").split(b" "):
        if not tok.startswith(b"--"):
            continue
        name = tok[2:]
        val = b""
        eq = name.find(b"=")
        if eq >= 0:
            val = name[eq + 1:]
            name = name[:eq]
        if name.startswith(b"no") and name[2:].decode("utf-8", "replace") in DANGEROUS_FLAGS:
            name = name[2:]
        s = name.decode("utf-8", "replace")
        if s == "registry":
            if val.decode("utf-8", "replace").rstrip("/") not in TRUSTED_REGISTRIES:
                found.add("bazelrc-registry")
        elif s in DANGEROUS_FLAGS or any(s.startswith(p) for p in DANGEROUS_FLAG_PREFIXES) or s.startswith("@"):
            found.add("bazelrc-flag:" + s)
    return found


def expand_std_groups(sq):
    """Squeezed Rust text with every `std::{a,b::c}` group written out as
    `std::a` and `std::b::c`, appended to the text after a newline."""
    extra = bytearray()
    needle = b"std::{"
    at = sq.find(needle)
    while at >= 0:
        j = at + len(needle)
        depth = 1
        item = bytearray()
        while j < len(sq) and depth > 0:
            c = sq[j]
            if c == 123:
                depth += 1
                item.append(c)
            elif c == 125:
                depth -= 1
                if depth == 0:
                    break
                item.append(c)
            elif c == 44 and depth == 1:
                extra += b"\nstd::" + item
                item = bytearray()
            else:
                item.append(c)
            j += 1
        extra += b"\nstd::" + item
        at = sq.find(needle, at + 1)
    return sq + extra


def capabilities(rel, data):
    caps = set()
    if rel.endswith(b".rs"):
        caps.add("dialect")
    code = expand_std_groups(squeeze(strip_rust(data)))
    ws = set(words(strip_rust(data)))
    if b"#![dialect(Rust)]" in code:
        caps.add("dialect")
    if b"unsafe" in ws or b'extern"' in code or b"externfn" in code or b"asmfn" in code or b"intrinsics::" in code:
        caps.add("unsafe")
    ffi = b'extern"' in code or b"externfn" in code or b"asmfn" in code
    if b"std::fs" in code or b"std::os::fd" in code or b"std::os::unix::fs" in code or (
            ffi and any(w in ws for w in FFI_FS)):
        caps.add("fs")
    if b"std::net" in code or b"std::os::unix::net" in code or (ffi and any(w in ws for w in FFI_NET)):
        caps.add("net")
    if (ffi and any(w in ws for w in FFI_PROCESS)) or (b"std::process" in code and (b"Command" in ws or b"Child" in ws or b"Stdio" in ws)) or b"std::signal" in code:
        caps.add("process")
    if b"std::env" in code:
        caps.add("env")
    if b"std::os::linux" in code or b"std::os::raw" in code or b"std::os::unix::process" in code \
            or b"std::os::unix::io" in code:
        caps.add("os")
    if b"#[unconfined]" in code or b"std::io" in code:
        caps.add("io")
    hatches = set()
    if b'extern"' in code or b"externfn" in code or b"asmfn" in code:
        hatches.add("hatch-ffi")
    return caps, hatches, code.count(b"#[unconfined]"), code.count(b"#[partial]")


def crate_root_mark(code):
    if b"#![total]" in code:
        return "total"
    if b"#![total(derives)]" in code:
        return "derives"
    if b"#![never_panics]" in code:
        return "never_panics"
    return "none"


def version_key(v):
    parts = []
    for p in v.replace("-", ".").split(".")[:4]:
        digits = "".join(ch for ch in p if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    while len(parts) < 4:
        parts.append(0)
    return parts


class Version:
    def __init__(self, module, version):
        self.module = module
        self.version = version
        self.findings = set()
        self.caps = set()
        self.hatches = set()
        self.unconfined = 0
        self.partial = 0


def scan_archive(v, tar, prefix, catalog_entry, known_modules, bcr):
    members, problems = walk(tar)
    v.findings.update(problems)
    lib_roots = []
    pre = prefix.encode()
    for m in members:
        name = m["name"]
        kind = m["kind"]
        if name.rstrip(b"/") == pre:
            if kind != ord("5"):
                v.findings.add("tar-outside-prefix:" + name.decode("utf-8", "replace"))
            continue
        if not name.startswith(pre + b"/"):
            v.findings.add("tar-outside-prefix:" + name.decode("utf-8", "replace"))
            rel = name
        else:
            rel = name[len(pre) + 1:]
        rs = rel.rstrip(b"/").decode("utf-8", "replace")
        if not contained(name):
            v.findings.add("tar-unsafe-path:" + rs)
        if kind == ord("2"):
            if not resolves_inside(dirname(rel.rstrip(b"/")), m["link"]):
                v.findings.add("tar-link-escape:" + rs)
        elif kind == ord("1"):
            link = m["link"]
            if not (link.startswith(pre + b"/") and contained(link)):
                v.findings.add("tar-link-escape:" + rs)
        elif kind not in (0, ord("0"), ord("5"), ord("7")):
            v.findings.add("tar-special:" + rs)
        if m["mode"] & 0o7000:
            v.findings.add("tar-setuid:" + rs)
        if kind not in (0, ord("0"), ord("7")):
            continue
        data = m["data"]
        if m["mode"] & 0o111 and not data.startswith(b"#!"):
            v.findings.add("tar-exec-nonscript:" + rs)
        if len(data) > LARGE_FILE:
            v.findings.add("file-large:" + rs)
        if binary_kind(rel, data):
            v.findings.add("binary:" + rs)
            continue
        if not is_text(data):
            continue
        for t in text_tricks(data):
            v.findings.add(t + ":" + rs)
        if blob(data):
            v.findings.add("blob:" + rs)
        if is_code(rel) and minified(data):
            v.findings.add("minified:" + rs)
        if is_starlark(rel):
            st = strip_hash_comments(data)
            sq = squeeze(st)
            for rule in find_calls(st):
                v.findings.add(rule + ":" + rs)
                if rule.startswith("hatch-"):
                    v.hatches.add(rule)
            for dep in bazel_deps(sq):
                d = dep.decode("utf-8", "replace")
                if d != "rattle" and d not in known_modules and d not in bcr:
                    v.findings.add("build-dep-external:" + d)
            if list_value(sq, b"axioms"):
                v.findings.add("hatch-axioms:" + rs)
                v.hatches.add("hatch-axioms")
            if list_value(sq, b"unproved") or list_value(sq, b"unproved_tests"):
                v.findings.add("hatch-unproved:" + rs)
                v.hatches.add("hatch-unproved")
            if flag_false(sq, b"proved") or flag_false(sq, b"proves_on_build"):
                v.findings.add("hatch-proved-false:" + rs)
                v.hatches.add("hatch-proved-false")
        if is_bazelrc(rel):
            for f in bazelrc_findings(strip_hash_comments(data)):
                v.findings.add(f + ":" + rs)
        if rel.endswith(b".antt"):
            st = strip_antt(data)
            ws = words(st.replace(b".", b" "))
            if b"axiom" in ws or b"Prim.Axiom" in squeeze(st):
                v.findings.add("hatch-axiom:" + rs)
                v.hatches.add("hatch-axiom")
        if rel.endswith(b".rt") or rel.endswith(b".rs"):
            caps, hatches, unc, par = capabilities(rel, data)
            for h in hatches:
                v.findings.add(h + ":" + rs)
                v.hatches.add(h)
            if shipped(rel):
                v.caps.update(caps)
                v.unconfined += unc
                v.partial += par
                b = basename(rel)
                if (b == b"lib.rt" or b == b"lib.rs") and basename(dirname(rel)) == b"src":
                    mark = crate_root_mark(squeeze(strip_rust(data)))
                    if rel.endswith(b".rs"):
                        mark = "none"
                    lib_roots.append((rs, mark))
    for c in v.caps:
        v.findings.add("cap-" + c)
    if catalog_entry is not None:
        claim_checks(v, catalog_entry, lib_roots)


def says_io(caveats):
    """`IO` where the byte before is not an ASCII letter."""
    i = caveats.find(b"IO")
    while i >= 0:
        prev = caveats[i - 1] if i > 0 else 32
        if not ((65 <= prev <= 90) or (97 <= prev <= 122)):
            return True
        i = caveats.find(b"IO", i + 1)
    return False


def claim_checks(v, entry, lib_roots):
    proof = entry.get("proof", "")
    caveats = entry.get("caveats", "")
    total = "#![total]" in proof
    never = "#![never_panics]" in proof
    if not (total or never):
        return
    for rs, mark in lib_roots:
        ok = mark == "total" or (never and not total and mark == "never_panics")
        if not ok and mark == "derives" and "total(derives)" in caveats:
            ok = True
        if not ok and "not total" in caveats:
            ok = True
        if not ok:
            v.findings.add("claim-root-mark:" + rs)
    if v.caps & IO_CAPS and not says_io(caveats.encode()):
        v.findings.add("claim-io-undisclosed")
    if "unsafe" in v.caps and "unsafe" not in caveats:
        v.findings.add("claim-unsafe-undisclosed")
    if "dialect" in v.caps and "dialect" not in caveats:
        v.findings.add("claim-dialect-undisclosed")


def diff_versions(versions):
    ordered = sorted(versions, key=lambda x: version_key(x.version))
    for prev, cur in zip(ordered, ordered[1:]):
        for c in cur.caps - prev.caps:
            cur.findings.add("new-cap-" + c)
        for h in cur.hatches - prev.hatches:
            cur.findings.add("new-" + h)


# ---------------------------------------------------------------------------
# Allowlist
# ---------------------------------------------------------------------------

def load_allowlist(path, problems):
    try:
        with open(path, "rb") as f:
            doc = json.loads(f.read())
    except (OSError, ValueError):
        problems.append("security/allowlist.json is missing or not valid JSON")
        return {}, []
    allow = {}
    entries = doc.get("entries") if isinstance(doc, dict) else None
    if not isinstance(entries, list):
        problems.append("security/allowlist.json has no entries array")
        return {}, []
    for i, e in enumerate(entries):
        ok = isinstance(e, dict) and all(isinstance(e.get(k), str) and e.get(k) for k in
                                         ("module", "version", "finding", "reason"))
        if not ok or len(e["reason"].strip()) < 10:
            problems.append("allowlist entry %d lacks module, version, finding or a reason" % i)
            continue
        allow[(e["module"], e["version"], e["finding"])] = e["reason"]
    bcr = doc.get("bcr_modules", []) if isinstance(doc, dict) else []
    if not isinstance(bcr, list) or not all(isinstance(x, str) for x in bcr):
        problems.append("allowlist bcr_modules must be a list of strings")
        bcr = []
    return allow, bcr


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main(argv):
    root = "."
    artifacts = None
    caps_out = None
    caps_check = None
    catalog_path = None
    allowlist_path = None
    fixtures = []
    i = 1
    while i < len(argv):
        a = argv[i]
        if a == "--artifacts" and i + 1 < len(argv):
            artifacts = argv[i + 1]
            i += 2
        elif a == "--capabilities-out" and i + 1 < len(argv):
            caps_out = argv[i + 1]
            i += 2
        elif a == "--check-capabilities" and i + 1 < len(argv):
            caps_check = argv[i + 1]
            i += 2
        elif a == "--catalog" and i + 1 < len(argv):
            catalog_path = argv[i + 1]
            i += 2
        elif a == "--allowlist" and i + 1 < len(argv):
            allowlist_path = argv[i + 1]
            i += 2
        elif a == "--fixture" and i + 4 < len(argv):
            fixtures.append(tuple(argv[i + 1:i + 5]))
            i += 5
        else:
            root = a
            i += 1

    problems = []
    allow, bcr = load_allowlist(allowlist_path or os.path.join(root, "security", "allowlist.json"), problems)
    with open(catalog_path or os.path.join(root, "site", "catalog.json"), "rb") as f:
        catalog = json.loads(f.read()).get("modules", {})
    mods_dir = os.path.join(root, "modules")
    known = set(d for d in os.listdir(mods_dir) if os.path.isdir(os.path.join(mods_dir, d)))

    by_module = {}
    jobs = []
    if fixtures:
        for module, version, prefix, path in fixtures:
            jobs.append((module, version, prefix, path))
    else:
        if artifacts is None:
            print("scan: --artifacts <dir> is required (the scan reads every artifact)")
            return 2
        for module in sorted(known):
            mdir = os.path.join(mods_dir, module)
            for version in sorted(os.listdir(mdir)):
                src = os.path.join(mdir, version, "source.json")
                if not os.path.isfile(src):
                    continue
                with open(src, "rb") as f:
                    s = json.loads(f.read())
                name = s["url"].rsplit("/", 1)[-1]
                jobs.append((module, version, s.get("strip_prefix", ""),
                             os.path.join(artifacts, name)))

    for module, version, prefix, path in jobs:
        v = Version(module, version)
        try:
            with open(path, "rb") as f:
                raw = f.read()
        except OSError:
            v.findings.add("artifact-missing")
            raw = None
        if raw is not None:
            try:
                tar = gzip.decompress(raw)
            except (OSError, EOFError, ValueError):
                v.findings.add("artifact-not-gzip")
                tar = None
            if tar is not None:
                scan_archive(v, tar, prefix, catalog.get(module), known, set(bcr))
        by_module.setdefault(module, []).append(v)

    for vs in by_module.values():
        diff_versions(vs)

    fail = 0
    allowed_n = 0
    used = set()
    capmap = {}
    lines = []
    for module in sorted(by_module):
        for v in sorted(by_module[module], key=lambda x: version_key(x.version)):
            label = "%s@%s" % (v.module, v.version)
            caps = [c for c in CAP_ORDER if c in v.caps] or ["pure"]
            capmap.setdefault(v.module, {})[v.version] = caps
            lines.append("scan %s: caps=%s unconfined=%d partial=%d" % (
                label, ",".join(caps), v.unconfined, v.partial))
            for fid in sorted(v.findings):
                key = (v.module, v.version, fid)
                if key in allow:
                    used.add(key)
                    allowed_n += 1
                    lines.append("  allowed %s %s" % (label, fid))
                else:
                    fail += 1
                    lines.append("  FAIL %s %s" % (label, fid))
    for p in problems:
        fail += 1
        lines.append("  FAIL allowlist: " + p)
    if not fixtures:
        for key in sorted(set(allow) - used):
            if key[2].startswith("provenance-"):
                continue  # only tools/scan checks provenance
            lines.append("  note stale allowlist entry %s@%s %s" % key)

    if caps_out:
        with open(caps_out, "w") as f:
            json.dump(capmap, f, indent=2, sort_keys=True)
            f.write("\n")
    if caps_check:
        try:
            with open(caps_check, "rb") as f:
                committed = json.loads(f.read())
        except (OSError, ValueError):
            committed = None
        if committed != capmap:
            fail += 1
            lines.append("  FAIL %s is out of date; regenerate it with --capabilities-out" % caps_check)

    print("\n".join(lines))
    print()
    if fail == 0:
        print("PASS - %d allowlisted finding(s), no unallowlisted finding" % allowed_n)
        return 0
    print("FAILED - %d unallowlisted finding(s)" % fail)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
